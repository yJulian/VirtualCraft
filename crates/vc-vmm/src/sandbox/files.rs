//! File access of the confined VM process on Windows.
//!
//! *In the VM process*, the file functions of kernel32 that Rust's standard
//! library imports are replaced in this program's import table: each call
//! first goes to Windows, and where the restricted token is refused, to the
//! supervisor, which opens the file and hands it over. So disks, snapshots,
//! the TPM state and shared folders need no special code (Chromium's sandbox
//! works the same way). Reading and writing uses the handle directly.
//! (`remove_dir_all` uses the native API and is not covered; the VMM has no
//! use for it.)
//!
//! *In the supervisor*, [`open`] and [`rename`] check the request against
//! the [policy](super::policy). The VM process may be hostile, so they only
//! trust canonical paths, and open an entry relative to its folder's handle.

use std::cell::Cell;
use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, IntoRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::*;
use windows::Win32::Storage::FileSystem::*;

use super::broker::{Broker, Reply, Request};
use super::policy::Access;
use super::windows::{owned, raw};

/// The arguments of `CreateFileW`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenRequest {
    pub path: PathBuf,
    pub access: u32,
    pub share: u32,
    pub disposition: u32,
    pub flags: u32,
    /// `CreateDirectoryW` instead.
    pub make_dir: bool,
}

impl OpenRequest {
    pub fn read(path: &Path) -> OpenRequest {
        OpenRequest { path: path.into(), access: GENERIC_READ.0, share: SHARE_ALL, disposition: 3, flags: 0, make_dir: false }
    }
}

fn denied() -> io::Error {
    io::Error::from_raw_os_error(ERROR_ACCESS_DENIED.0 as i32)
}

// ============================================================= supervisor

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: HANDLE,
    name: *const UnicodeString,
    attributes: u32,
    security: *const c_void,
    qos: *const c_void,
}

#[repr(C)]
#[derive(Default)]
struct IoStatus {
    status: isize,
    information: usize,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateFile(
        file: *mut HANDLE,
        access: u32,
        object: *const ObjectAttributes,
        io: *mut IoStatus,
        allocation: *const i64,
        attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const c_void,
        ea_len: u32,
    ) -> i32;
    fn NtSetInformationFile(file: HANDLE, io: *mut IoStatus, data: *const c_void, len: u32, class: u32) -> i32;
    fn NtQueryVolumeInformationFile(file: HANDLE, io: *mut IoStatus, data: *mut c_void, len: u32, class: u32) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

fn nt_result(status: i32) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: a pure conversion.
    Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32))
}

const READ_RIGHTS: u32 = GENERIC_READ.0 | GENERIC_EXECUTE.0 | FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
const WRITE_RIGHTS: u32 = READ_RIGHTS | GENERIC_WRITE.0 | FILE_GENERIC_WRITE.0 | DELETE.0;
/// On a folder: adding entries behind the supervisor's back.
const FOLDER_WRITE: u32 = GENERIC_WRITE.0 | FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0;
const SHARE_ALL: u32 = 7;

const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x20_0000;
const NT_OPEN: u32 = 1;
const NT_CREATE: u32 = 2;

/// An entry of an open folder. Opened relative to that folder, so that no
/// link can lead elsewhere between the check and the use.
struct Entry {
    folder: File,
    name: Vec<u16>,
    /// Canonical path.
    path: PathBuf,
}

impl Entry {
    fn find(path: &Path) -> io::Result<Entry> {
        if !path.is_absolute() {
            return Err(denied());
        }
        let Some(folder) = path.parent() else {
            // The root of a drive: the entry is the open folder itself.
            let folder = open_folder(path)?;
            let path = final_path(&folder)?;
            return Ok(Entry { folder, name: Vec::new(), path });
        };
        let name: Vec<u16> = path.file_name().ok_or_else(denied)?.encode_wide().collect();
        // No streams ("file:stream"), and nothing that Win32 would normalize.
        let odd = [b':', b'/', b'\\', 0].map(u16::from);
        if name.iter().any(|c| odd.contains(c)) || matches!(name.last(), Some(0x20 | 0x2E)) {
            return Err(denied());
        }
        let folder = open_folder(folder)?;
        let path = final_path(&folder)?.join(OsString::from_wide(&name));
        Ok(Entry { folder, name, path })
    }

    /// Also returns whether the entry existed.
    fn open(&self, access: u32, attributes: u32, share: u32, disposition: u32, options: u32) -> io::Result<(File, bool)> {
        let bytes = u16::try_from(self.name.len() * 2).map_err(|_| denied())?;
        let name = UnicodeString { length: bytes, maximum: bytes, buffer: self.name.as_ptr() };
        let object = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root: raw(&self.folder),
            name: &name,
            attributes: 0x40, // OBJ_CASE_INSENSITIVE
            security: std::ptr::null(),
            qos: std::ptr::null(),
        };
        let mut file = HANDLE::default();
        let mut io = IoStatus::default();
        let none = std::ptr::null();
        // SAFETY: all structures live across the call.
        nt_result(unsafe {
            NtCreateFile(&mut file, access, &object, &mut io, none, attributes, share, disposition, options, none.cast(), 0)
        })?;
        const FILE_CREATED: usize = 2;
        Ok((owned(file).into(), io.information != FILE_CREATED))
    }

    /// The tag if the entry is a link or another reparse point.
    fn reparse_tag(&self) -> Option<u32> {
        let options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT;
        let (file, _) = self.open(FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0, 0, SHARE_ALL, NT_OPEN, options).ok()?;
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: the buffer has the size of the structure.
        unsafe { GetFileInformationByHandleEx(raw(&file), FileAttributeTagInfo, (&raw mut info).cast(), size_of_val(&info) as u32) }.ok()?;
        (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0).then_some(info.ReparseTag)
    }
}

/// Without FILE_SHARE_DELETE: nobody renames or replaces it meanwhile.
fn open_folder(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_TRAVERSE.0 | SYNCHRONIZE.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: the buffer is passed with its length.
        let n = unsafe { GetFinalPathNameByHandleW(raw(file), &mut buf, GETFINALPATHNAMEBYHANDLE_FLAGS(0)) } as usize;
        match n {
            0 => return Err(io::Error::last_os_error()),
            n if n < buf.len() => return Ok(OsString::from_wide(&buf[..n]).into()),
            n => buf.resize(n + 1, 0),
        }
    }
}

/// A symbolic link or junction ("name surrogate"), not e.g. a cloud file.
fn is_link(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}

/// Opens a file for the VM process; also returns whether it existed.
pub fn open(broker: &Broker, r: &OpenRequest) -> io::Result<(File, bool)> {
    let entry = Entry::find(&r.path)?;
    let flag = |f: FILE_FLAGS_AND_ATTRIBUTES| r.flags & f.0 != 0;
    let mut options = if flag(FILE_FLAG_OVERLAPPED) { 0 } else { FILE_SYNCHRONOUS_IO_NONALERT };
    match entry.reparse_tag() {
        Some(tag) if is_link(tag) && !flag(FILE_FLAG_OPEN_REPARSE_POINT) && !r.make_dir => {
            // The user's own link, e.g. a disk that was moved to another
            // drive. The target has no links in its path any more.
            let target = Entry::find(&entry.path.canonicalize()?)?;
            if target.path == entry.path || target.reparse_tag().is_some_and(is_link) {
                return Err(denied());
            }
            return open(broker, &OpenRequest { path: target.path, ..r.clone() });
        }
        // Cloud files and the like need their driver to open them.
        Some(tag) if !is_link(tag) => {}
        _ => options |= FILE_OPEN_REPARSE_POINT,
    }
    let disposition = match r.disposition {
        _ if r.make_dir => NT_CREATE,
        1 => NT_CREATE, // CREATE_NEW
        2 => 5,         // CREATE_ALWAYS: overwrite or create
        3 => NT_OPEN,   // OPEN_EXISTING
        4 => 3,         // OPEN_ALWAYS: open or create
        5 => 4,         // TRUNCATE_EXISTING: overwrite
        _ => return Err(denied()),
    };
    if r.access & !WRITE_RIGHTS != 0 {
        return Err(denied());
    }
    let deletes = r.access & DELETE.0 != 0 || flag(FILE_FLAG_DELETE_ON_CLOSE);
    let writes = r.access & !READ_RIGHTS != 0 || disposition != NT_OPEN || deletes;
    if !broker.allows(&entry.path, if writes { Access::Write } else { Access::Read }) || deletes && !broker.movable(&entry.path) {
        return Err(denied());
    }
    for (win32, nt) in [
        (FILE_FLAG_WRITE_THROUGH, 0x2),
        (FILE_FLAG_SEQUENTIAL_SCAN, 0x4),
        (FILE_FLAG_NO_BUFFERING, 0x8),
        (FILE_FLAG_RANDOM_ACCESS, 0x800),
        (FILE_FLAG_DELETE_ON_CLOSE, 0x1000),
    ] {
        if flag(win32) {
            options |= nt;
        }
    }
    options |= match (r.make_dir, flag(FILE_FLAG_BACKUP_SEMANTICS)) {
        (true, _) => FILE_DIRECTORY_FILE,
        (false, true) => FILE_OPEN_FOR_BACKUP_INTENT,
        (false, false) => FILE_NON_DIRECTORY_FILE,
    };
    const FILE_ATTRIBUTES: u32 = 0x3FFF;
    let access = r.access | SYNCHRONIZE.0 | FILE_READ_ATTRIBUTES.0;
    let (file, existed) = entry.open(access, r.flags & FILE_ATTRIBUTES, r.share & SHARE_ALL, disposition, options)?;
    // Attributes: they also allow to turn an empty folder into a junction,
    // which programs outside the sandbox would follow.
    let refused = FOLDER_WRITE | if broker.in_bundle(&entry.path) { FILE_WRITE_ATTRIBUTES.0 } else { 0 };
    if !r.make_dir && r.access & refused != 0 && file.metadata()?.is_dir() {
        return Err(denied());
    }
    Ok((file, existed))
}

/// Renames a file or folder for the VM process.
pub fn rename(broker: &Broker, from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    let (from, to) = (Entry::find(from)?, Entry::find(to)?);
    if ![&from, &to].iter().all(|e| broker.allows(&e.path, Access::Write) && broker.movable(&e.path)) {
        return Err(denied());
    }
    let options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT;
    let (file, _) = from.open(DELETE.0 | SYNCHRONIZE.0, 0, SHARE_ALL, NT_OPEN, options)?;
    // FILE_RENAME_INFORMATION: flags, root folder at 8, length at 16, name at 20.
    let set = |class: u32, flags: u32| {
        let mut info = vec![0u64; (20 + to.name.len() * 2 + 2).div_ceil(8)];
        let mut io = IoStatus::default();
        // SAFETY: the offsets are those of the 64-bit structure, inside `info`.
        unsafe {
            let p = info.as_mut_ptr().cast::<u8>();
            p.cast::<u32>().write(flags);
            p.add(8).cast::<HANDLE>().write(raw(&to.folder));
            p.add(16).cast::<u32>().write(to.name.len() as u32 * 2);
            std::ptr::copy_nonoverlapping(to.name.as_ptr(), p.add(20).cast(), to.name.len());
            nt_result(NtSetInformationFile(raw(&file), &mut io, p.cast(), size_of_val(&info[..]) as u32, class))
        }
    };
    // FileRenameInformationEx with POSIX semantics (replaces open files and
    // read-only ones), then the old way: not every file system has it.
    const POSIX: u32 = 0x2 | 0x40;
    set(65, u32::from(replace) | POSIX).or_else(|_| set(10, u32::from(replace)))
}

// ============================================================= VM process

static INSTALLED: AtomicBool = AtomicBool::new(false);

pub fn installed() -> bool {
    INSTALLED.load(Ordering::Relaxed)
}

type Bool = i32;
type RawHandle = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn VirtualProtect(p: *mut c_void, len: usize, protect: u32, old: *mut u32) -> Bool;
}

/// The original of a replaced function.
struct Original(&'static str, std::sync::OnceLock<usize>);

impl Original {
    const fn new(name: &'static str) -> Self {
        Original(name, std::sync::OnceLock::new())
    }

    fn load(&self) -> Option<usize> {
        let name = format!("{}\0", self.0);
        // SAFETY: kernel32 is always loaded; the name is NUL-terminated.
        let p = unsafe { GetProcAddress(GetModuleHandleW(windows::core::w!("kernel32.dll").0) as *mut c_void, name.as_ptr()) };
        (!p.is_null()).then(|| *self.1.get_or_init(|| p as usize))
    }

    fn address(&self) -> usize {
        *self.1.get().expect("hook without original")
    }
}

/// Declares the replacements: the original function, callable under
/// `original::<name>`, and the table `install` works with.
macro_rules! hooks {
    ($($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty;)*) => {
        #[allow(non_upper_case_globals)]
        mod original {
            use super::*;
            $(
                pub static $name: Original = Original::new(stringify!($name));
            )*
        }
        #[allow(non_snake_case)]
        mod call {
            use super::*;
            $(
                pub unsafe fn $name($($arg: $ty),*) -> $ret {
                    let f: unsafe extern "system" fn($($ty),*) -> $ret = std::mem::transmute(original::$name.address());
                    f($($arg),*)
                }
            )*
        }
        const HOOKS: &[(&Original, *const c_void)] = &[$((&original::$name, hook::$name as *const c_void)),*];
    };
}

hooks! {
    CreateFileW(path: *const u16, access: u32, share: u32, security: *const c_void, disposition: u32, flags: u32, template: RawHandle) -> RawHandle;
    CreateDirectoryW(path: *const u16, security: *const c_void) -> Bool;
    RemoveDirectoryW(path: *const u16) -> Bool;
    DeleteFileW(path: *const u16) -> Bool;
    MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> Bool;
    CopyFileExW(from: *const u16, to: *const u16, progress: Option<CopyProgress>, data: *const c_void, cancel: *mut Bool, flags: u32) -> Bool;
    SetFileInformationByHandle(file: RawHandle, class: i32, info: *const c_void, len: u32) -> Bool;
    GetFileAttributesW(path: *const u16) -> u32;
    SetFileAttributesW(path: *const u16, attributes: u32) -> Bool;
    FindFirstFileExW(path: *const u16, level: i32, data: *mut WIN32_FIND_DATAW, op: i32, filter: *const c_void, flags: u32) -> RawHandle;
    FindNextFileW(find: RawHandle, data: *mut WIN32_FIND_DATAW) -> Bool;
    FindClose(find: RawHandle) -> Bool;
    GetDiskFreeSpaceExW(path: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> Bool;
}

type CopyProgress =
    unsafe extern "system" fn(i64, i64, i64, i64, u32, u32, RawHandle, RawHandle, *const c_void) -> u32;

/// Puts the replacements into the import table of this program. Libraries
/// (graphics, audio, ...) keep the original functions.
pub fn install() -> Result<()> {
    for (original, _) in HOOKS {
        ensure!(original.load().is_some(), "{} is missing in kernel32.dll", original.0);
    }
    let mut found = vec![0usize; HOOKS.len()];
    // SAFETY: walks the import directory of this program as the loader
    // mapped it; the other threads do not exist yet.
    unsafe {
        let base = GetModuleHandleW(std::ptr::null()) as *mut u8;
        let u32_at = |offset: usize| base.add(offset).cast::<u32>().read_unaligned() as usize;
        const IMPORT_DIRECTORY: usize = 24 + 112 + 8; // in the 64-bit headers
        let imports = u32_at(u32_at(0x3C) + IMPORT_DIRECTORY);
        // Descriptors of 20 bytes: names at 0, addresses at 16.
        for descriptor in (imports..).step_by(20).take_while(|d| u32_at(d + 16) != 0) {
            let (names, addresses) = (u32_at(descriptor), u32_at(descriptor + 16));
            if names == 0 {
                continue;
            }
            for i in 0.. {
                let name = base.add(names + i * 8).cast::<u64>().read();
                if name == 0 {
                    break;
                }
                if name >> 63 != 0 {
                    continue; // by number
                }
                let name = std::ffi::CStr::from_ptr(base.add(name as usize + 2).cast()).to_bytes();
                let Some(at) = HOOKS.iter().position(|(o, _)| o.0.as_bytes() == name) else { continue };
                let slot = base.add(addresses + i * 8).cast::<*const c_void>();
                let mut old = 0;
                const PAGE_READWRITE: u32 = 4;
                ensure!(VirtualProtect(slot.cast(), 8, PAGE_READWRITE, &mut old) != 0, "the import table is not writable");
                slot.write(HOOKS[at].1);
                VirtualProtect(slot.cast(), 8, old, &mut old);
                found[at] += 1;
            }
        }
    }
    // The standard library of a later Rust version may use other functions;
    // the ones nothing works without have to be there.
    for name in ["CreateFileW", "FindFirstFileExW", "SetFileInformationByHandle"] {
        let at = HOOKS.iter().position(|(o, _)| o.0 == name).expect("listed");
        ensure!(found[at] > 0, "this program does not import {name}");
    }
    INSTALLED.store(true, Ordering::Relaxed);
    Ok(())
}

/// Set while a thread talks to the supervisor, so that nothing it does then
/// comes back here.
fn asking() -> bool {
    BUSY.with(Cell::get)
}

thread_local!(static BUSY: Cell<bool> = const { Cell::new(false) });

fn ask(request: Request) -> io::Result<Reply> {
    BUSY.with(|b| b.set(true));
    let reply = super::ask(request);
    BUSY.with(|b| b.set(false));
    let reply = reply?;
    match (reply.code, reply.error.is_empty()) {
        (0, true) => Ok(reply),
        (0, false) => Err(denied()),
        (code, _) => Err(io::Error::from_raw_os_error(code)),
    }
}

fn last_error() -> WIN32_ERROR {
    // SAFETY: no preconditions.
    unsafe { GetLastError() }
}

fn set_error(e: &io::Error) {
    // SAFETY: as above.
    unsafe { SetLastError(WIN32_ERROR(e.raw_os_error().unwrap_or(ERROR_ACCESS_DENIED.0 as i32) as u32)) };
}

/// Runs `with` if Windows has just refused access; otherwise, and if that
/// fails too, the error is left as the last error.
fn on_denied<T>(with: impl FnOnce() -> io::Result<T>) -> Option<T> {
    let e = last_error();
    if e != ERROR_ACCESS_DENIED || asking() {
        return None;
    }
    with().inspect_err(set_error).ok()
}

/// # Safety
/// `p` is a NUL-terminated string.
unsafe fn path_arg(p: *const u16) -> io::Result<PathBuf> {
    let path = PathBuf::from(OsString::from_wide(windows::core::PCWSTR(p).as_wide()));
    // Devices and pipes are not the supervisor's business.
    let text = path.as_os_str().to_string_lossy();
    if text.starts_with(r"\\.\") || path.to_str().is_none() {
        return Err(denied());
    }
    std::path::absolute(path)
}

/// Has the supervisor open a file.
fn brokered(r: OpenRequest) -> io::Result<(File, bool)> {
    let reply = ask(Request::Open(r))?;
    // SAFETY: the supervisor put this handle into our process for us.
    Ok((unsafe { File::from_raw_handle(reply.handle as *mut c_void) }, reply.existed))
}

fn open_existing(path: PathBuf, access: u32, flags: u32) -> io::Result<File> {
    let r = OpenRequest { path, access, share: SHARE_ALL, disposition: 3, flags: flags | FILE_FLAG_BACKUP_SEMANTICS.0, make_dir: false };
    brokered(r).map(|(f, _)| f)
}

fn delete(path: PathBuf, dir: bool) -> io::Result<()> {
    let file = open_existing(path, DELETE.0 | FILE_READ_ATTRIBUTES.0, FILE_FLAG_OPEN_REPARSE_POINT.0)?;
    if file.metadata()?.is_dir() != dir {
        return Err(if dir { io::Error::from_raw_os_error(ERROR_DIRECTORY.0 as i32) } else { denied() });
    }
    // As DeleteFileW does it: gone at once even if somebody has it open.
    let posix = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_INFO_EX_FLAGS(FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0) };
    let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the structures match their classes.
    unsafe {
        call::SetFileInformationByHandle(raw(&file).0, FileDispositionInfoEx.0, (&raw const posix).cast(), size_of_val(&posix) as u32) != 0
            || call::SetFileInformationByHandle(raw(&file).0, FileDispositionInfo.0, (&raw const plain).cast(), size_of_val(&plain) as u32) != 0
    }
    .then_some(())
    .ok_or_else(io::Error::last_os_error)
}

fn copy(from: PathBuf, to: PathBuf) -> io::Result<(File, File, u64)> {
    let (mut from, mut to) = (File::open(from)?, File::create(to)?);
    let n = io::copy(&mut from, &mut to)?;
    Ok((from, to, n))
}

/// An open folder listing that stands in for the handle of `FindFirstFile`.
struct Listing {
    folder: File,
    buffer: Vec<u64>,
    /// Offset of the next entry; `None`: read more.
    next: Option<usize>,
    started: bool,
}

/// Listings are told from real handles by this table.
static LISTINGS: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

impl Listing {
    fn open(folder: PathBuf) -> io::Result<Listing> {
        let folder = open_existing(folder, FILE_LIST_DIRECTORY.0 | SYNCHRONIZE.0, 0)?;
        Ok(Listing { folder, buffer: vec![0; 8192], next: None, started: false })
    }

    fn read(&mut self) -> io::Result<WIN32_FIND_DATAW> {
        let at = match self.next {
            Some(at) => at,
            None => {
                let class = if self.started { FileIdBothDirectoryInfo } else { FileIdBothDirectoryRestartInfo };
                let len = size_of_val(&self.buffer[..]) as u32;
                // SAFETY: the buffer is passed with its length.
                unsafe { GetFileInformationByHandleEx(raw(&self.folder), class, self.buffer.as_mut_ptr().cast(), len) }
                    .map_err(super::windows::win_error)?;
                self.started = true;
                0
            }
        };
        let mut data = WIN32_FIND_DATAW::default();
        // SAFETY: the kernel filled the buffer with linked entries; `at` is
        // the offset of one, and its name follows it.
        unsafe {
            let e = &*self.buffer.as_ptr().cast::<u8>().add(at).cast::<FILE_ID_BOTH_DIR_INFO>();
            self.next = (e.NextEntryOffset != 0).then_some(at + e.NextEntryOffset as usize);
            data.dwFileAttributes = e.FileAttributes;
            // The tag of a reparse point.
            data.dwReserved0 = if e.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 { e.EaSize } else { 0 };
            let time = |t: i64| FILETIME { dwLowDateTime: t as u32, dwHighDateTime: (t >> 32) as u32 };
            (data.ftCreationTime, data.ftLastAccessTime, data.ftLastWriteTime) = (time(e.CreationTime), time(e.LastAccessTime), time(e.LastWriteTime));
            (data.nFileSizeHigh, data.nFileSizeLow) = ((e.EndOfFile >> 32) as u32, e.EndOfFile as u32);
            let name = std::slice::from_raw_parts(e.FileName.as_ptr(), e.FileNameLength as usize / 2);
            let n = name.len().min(data.cFileName.len() - 1);
            data.cFileName[..n].copy_from_slice(&name[..n]);
        }
        Ok(data)
    }
}

/// The replacements. Same contracts as the functions they are named after.
#[allow(non_snake_case)]
mod hook {
    use super::*;

    pub unsafe extern "system" fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: RawHandle,
    ) -> RawHandle {
        let h = call::CreateFileW(path, access, share, security, disposition, flags, template);
        if h != INVALID_HANDLE_VALUE.0 {
            return h;
        }
        let opened = on_denied(|| {
            let r = OpenRequest { path: path_arg(path)?, access, share, disposition, flags, make_dir: false };
            brokered(r)
        });
        let Some((file, existed)) = opened else { return h };
        // Callers of OPEN_ALWAYS and CREATE_ALWAYS look at this.
        SetLastError(if existed && matches!(disposition, 2 | 4) { ERROR_ALREADY_EXISTS } else { ERROR_SUCCESS });
        file.into_raw_handle()
    }

    pub unsafe extern "system" fn CreateDirectoryW(path: *const u16, security: *const c_void) -> Bool {
        let r = call::CreateDirectoryW(path, security);
        if r != 0 {
            return r;
        }
        on_denied(|| {
            let access = FILE_READ_ATTRIBUTES.0;
            brokered(OpenRequest { path: path_arg(path)?, access, share: SHARE_ALL, disposition: 1, flags: 0, make_dir: true })
        })
        .is_some()
        .into()
    }

    pub unsafe extern "system" fn RemoveDirectoryW(path: *const u16) -> Bool {
        let r = call::RemoveDirectoryW(path);
        if r != 0 {
            return r;
        }
        on_denied(|| delete(path_arg(path)?, true)).is_some().into()
    }

    pub unsafe extern "system" fn DeleteFileW(path: *const u16) -> Bool {
        let r = call::DeleteFileW(path);
        if r != 0 {
            return r;
        }
        on_denied(|| delete(path_arg(path)?, false)).is_some().into()
    }

    pub unsafe extern "system" fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> Bool {
        let r = call::MoveFileExW(from, to, flags);
        if r != 0 {
            return r;
        }
        let replace = flags & MOVEFILE_REPLACE_EXISTING.0 != 0;
        on_denied(|| ask(Request::Rename { from: path_arg(from)?, to: path_arg(to)?, replace })).is_some().into()
    }

    pub unsafe extern "system" fn CopyFileExW(
        from: *const u16,
        to: *const u16,
        progress: Option<CopyProgress>,
        data: *const c_void,
        cancel: *mut Bool,
        flags: u32,
    ) -> Bool {
        let r = call::CopyFileExW(from, to, progress, data, cancel, flags);
        if r != 0 {
            return r;
        }
        let done = on_denied(|| copy(path_arg(from)?, path_arg(to)?));
        let Some((from, to, n)) = done else { return 0 };
        // `std::fs::copy` takes the number of bytes from the callback.
        if let Some(f) = progress {
            f(n as i64, n as i64, n as i64, n as i64, 1, 0, raw(&from).0, raw(&to).0, data);
        }
        1
    }

    pub unsafe extern "system" fn SetFileInformationByHandle(file: RawHandle, class: i32, info: *const c_void, len: u32) -> Bool {
        let r = call::SetFileInformationByHandle(file, class, info, len);
        if r != 0 || ![FileRenameInfo.0, FileRenameInfoEx.0].contains(&class) || (len as usize) < size_of::<FILE_RENAME_INFO>() {
            return r;
        }
        // `std::fs::rename`: the target folder is refused to this process.
        on_denied(|| {
            let info = &*info.cast::<FILE_RENAME_INFO>();
            let replace = if class == FileRenameInfo.0 { info.Anonymous.ReplaceIfExists } else { info.Anonymous.Flags & 1 != 0 };
            let name = std::slice::from_raw_parts(info.FileName.as_ptr(), info.FileNameLength as usize / 2);
            let name = name.split(|c| *c == 0).next().unwrap_or_default();
            let to = std::path::absolute(OsString::from_wide(name))?;
            let source = std::mem::ManuallyDrop::new(File::from_raw_handle(file));
            ask(Request::Rename { from: final_path(&source)?, to, replace })
        })
        .is_some()
        .into()
    }

    pub unsafe extern "system" fn GetFileAttributesW(path: *const u16) -> u32 {
        let r = call::GetFileAttributesW(path);
        if r != INVALID_FILE_ATTRIBUTES {
            return r;
        }
        on_denied(|| {
            use std::os::windows::fs::MetadataExt;
            let file = open_existing(path_arg(path)?, FILE_READ_ATTRIBUTES.0, FILE_FLAG_OPEN_REPARSE_POINT.0)?;
            Ok(file.metadata()?.file_attributes())
        })
        .unwrap_or(r)
    }

    pub unsafe extern "system" fn SetFileAttributesW(path: *const u16, attributes: u32) -> Bool {
        let r = call::SetFileAttributesW(path, attributes);
        if r != 0 {
            return r;
        }
        on_denied(|| {
            let file = open_existing(path_arg(path)?, FILE_WRITE_ATTRIBUTES.0, 0)?;
            // Zero would mean "leave as it is".
            let info = FILE_BASIC_INFO { FileAttributes: attributes.max(FILE_ATTRIBUTE_NORMAL.0 * u32::from(attributes == 0)), ..Default::default() };
            let ok = call::SetFileInformationByHandle(raw(&file).0, FileBasicInfo.0, (&raw const info).cast(), size_of_val(&info) as u32);
            (ok != 0).then_some(()).ok_or_else(io::Error::last_os_error)
        })
        .is_some()
        .into()
    }

    pub unsafe extern "system" fn FindFirstFileExW(
        path: *const u16,
        level: i32,
        data: *mut WIN32_FIND_DATAW,
        op: i32,
        filter: *const c_void,
        flags: u32,
    ) -> RawHandle {
        let h = call::FindFirstFileExW(path, level, data, op, filter, flags);
        if h != INVALID_HANDLE_VALUE.0 {
            return h;
        }
        on_denied(|| {
            let path = PathBuf::from(OsString::from_wide(windows::core::PCWSTR(path).as_wide()));
            // Only whole folders are listed (`std::fs::read_dir`).
            if path.file_name() != Some(OsStr::new("*")) {
                return Err(denied());
            }
            let folder = path.parent().ok_or_else(denied)?;
            let mut listing = Box::new(Listing::open(std::path::absolute(folder)?)?);
            data.write(listing.read()?);
            let p = Box::into_raw(listing);
            LISTINGS.lock().unwrap().push(p as usize);
            Ok(p.cast())
        })
        .unwrap_or(h)
    }

    pub unsafe extern "system" fn FindNextFileW(find: RawHandle, data: *mut WIN32_FIND_DATAW) -> Bool {
        if !LISTINGS.lock().unwrap().contains(&(find as usize)) {
            return call::FindNextFileW(find, data);
        }
        // The caller owns the listing until FindClose, as with a real handle.
        match (*find.cast::<Listing>()).read() {
            Ok(d) => {
                data.write(d);
                1
            }
            Err(e) => {
                set_error(&e); // ERROR_NO_MORE_FILES at the end
                0
            }
        }
    }

    pub unsafe extern "system" fn FindClose(find: RawHandle) -> Bool {
        let mut listings = LISTINGS.lock().unwrap();
        let Some(at) = listings.iter().position(|l| *l == find as usize) else {
            drop(listings);
            return call::FindClose(find);
        };
        listings.swap_remove(at);
        drop(Box::from_raw(find.cast::<Listing>()));
        1
    }

    pub unsafe extern "system" fn GetDiskFreeSpaceExW(path: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> Bool {
        let r = call::GetDiskFreeSpaceExW(path, available, total, free);
        if r != 0 {
            return r;
        }
        on_denied(|| {
            let folder = open_existing(path_arg(path)?, FILE_LIST_DIRECTORY.0 | SYNCHRONIZE.0, 0)?;
            /// FILE_FS_FULL_SIZE_INFORMATION
            #[repr(C)]
            #[derive(Default)]
            struct Size {
                total: i64,
                available: i64,
                free: i64,
                sectors: u32,
                bytes: u32,
            }
            let mut s = Size::default();
            let mut io = IoStatus::default();
            nt_result(NtQueryVolumeInformationFile(raw(&folder), &mut io, (&raw mut s).cast(), size_of::<Size>() as u32, 7))?;
            for (p, units) in [(available, s.available), (total, s.total), (free, s.free)] {
                if !p.is_null() {
                    p.write(units as u64 * u64::from(s.sectors) * u64::from(s.bytes));
                }
            }
            Ok(())
        })
        .is_some()
        .into()
    }
}
