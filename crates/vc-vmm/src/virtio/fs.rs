//! virtio-fs: a host directory shared with the guest through a FUSE server
//! (protocol 7.31, as spoken by Linux `virtiofs`; Windows guests use the
//! virtio-win `viofs` driver with WinFsp).
//!
//! Queue 0 is the high-priority queue (FORGET), queue 1 the request queue.
//! A request is a `fuse_in_header` plus arguments in the device-readable
//! buffers; the reply (`fuse_out_header` plus body) goes into the
//! device-writable ones.
//!
//! The file system is a thin layer over NTFS: node ids map to host paths
//! (kept up to date on rename), permissions are synthesized, and nothing
//! outside the shared root is ever touched (names are validated, reparse
//! points are hidden and every parent directory is re-checked against the
//! canonical root).

use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use host::{read_at, share_all, write_at};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use super::{VirtioDevice, Virtqueue};
use crate::memory::GuestMemory;

// Linux errno values (FUSE replies carry them negated). Some are only
// needed to translate Windows error codes.
const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
#[cfg_attr(not(windows), allow(dead_code))]
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
#[cfg_attr(not(windows), allow(dead_code))]
const EFBIG: i32 = 27;
#[cfg_attr(not(windows), allow(dead_code))]
const ENOSPC: i32 = 28;
const EROFS: i32 = 30;
const ENAMETOOLONG: i32 = 36;
const ENOSYS: i32 = 38;
#[cfg_attr(not(windows), allow(dead_code))]
const ENOTEMPTY: i32 = 39;

const ROOT: u64 = 1;
const IN_HEADER: usize = 40;
const ATTR_SIZE: usize = 88;
const ENTRY_SIZE: usize = 128;
/// Seconds the guest may cache names and attributes (host-side changes show
/// up after at most this long).
const VALID_SECS: u64 = 1;
const MAX_WRITE: u32 = 1 << 20;

// Windows file attribute / open flags

// FUSE opcodes
const OP_LOOKUP: u32 = 1;
const OP_FORGET: u32 = 2;
const OP_GETATTR: u32 = 3;
const OP_SETATTR: u32 = 4;
const OP_MKDIR: u32 = 9;
const OP_UNLINK: u32 = 10;
const OP_RMDIR: u32 = 11;
const OP_RENAME: u32 = 12;
const OP_OPEN: u32 = 14;
const OP_READ: u32 = 15;
const OP_WRITE: u32 = 16;
const OP_STATFS: u32 = 17;
const OP_RELEASE: u32 = 18;
const OP_FSYNC: u32 = 20;
const OP_FLUSH: u32 = 25;
const OP_INIT: u32 = 26;
const OP_OPENDIR: u32 = 27;
const OP_READDIR: u32 = 28;
const OP_RELEASEDIR: u32 = 29;
const OP_FSYNCDIR: u32 = 30;
const OP_ACCESS: u32 = 34;
const OP_CREATE: u32 = 35;
const OP_DESTROY: u32 = 38;
const OP_BATCH_FORGET: u32 = 42;
const OP_READDIRPLUS: u32 = 44;
const OP_RENAME2: u32 = 45;

// SETATTR valid bits
const SET_MODE: u32 = 1;
const SET_SIZE: u32 = 8;
const SET_ATIME: u32 = 16;
const SET_MTIME: u32 = 32;
const SET_ATIME_NOW: u32 = 128;
const SET_MTIME_NOW: u32 = 256;

// INIT flags
const INIT_ASYNC_READ: u32 = 1;
const INIT_BIG_WRITES: u32 = 1 << 5;
const INIT_DO_READDIRPLUS: u32 = 1 << 13;
const INIT_MAX_PAGES: u32 = 1 << 22;

const O_ACCMODE: u32 = 3;
const O_WRONLY: u32 = 1;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;
const RENAME_NOREPLACE: u32 = 1;

const DT_DIR: u32 = 4;
const DT_REG: u32 = 8;

fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()))
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8).map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
}

/// Maps a host I/O error to a Linux errno.
fn errno(e: &io::Error) -> i32 {
    #[cfg(windows)]
    let mapped = match e.raw_os_error() {
        Some(2) | Some(3) => Some(ENOENT),           // file / path not found
        Some(5) | Some(1314) => Some(EACCES),        // access denied, privilege not held
        Some(19) => Some(EROFS),                     // write protected
        Some(32) | Some(33) | Some(170) => Some(EBUSY), // sharing / lock violation
        Some(39) | Some(112) | Some(1450) => Some(ENOSPC), // disk full
        Some(80) | Some(183) => Some(EEXIST),
        Some(87) | Some(123) | Some(161) => Some(EINVAL),
        Some(145) => Some(ENOTEMPTY),
        Some(206) => Some(ENAMETOOLONG),
        Some(223) => Some(EFBIG),
        Some(267) => Some(ENOTDIR),
        _ => None,
    };
    // A Linux host already speaks the guest's errno.
    #[cfg(target_os = "linux")]
    let mapped = e.raw_os_error().filter(|&n| n > 0);
    #[cfg(not(any(windows, target_os = "linux")))]
    let mapped: Option<i32> = None;
    mapped.unwrap_or(match e.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::PermissionDenied => EACCES,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::InvalidInput => EINVAL,
        _ => EIO,
    })
}

fn io_err(e: io::Error) -> i32 {
    errno(&e)
}

fn is_reparse(md: &Metadata) -> bool {
    host::is_link(md)
}

/// Names the guest may create or look up: no separators, no stream or
/// device syntax, nothing Windows would silently rewrite.
fn valid_name(name: &str) -> Result<(), i32> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(EINVAL);
    }
    if name.len() > 255 {
        return Err(ENAMETOOLONG);
    }
    if name.chars().any(|c| (c as u32) < 0x20 || "/\\:*?\"<>|".contains(c)) {
        return Err(EINVAL);
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(EINVAL);
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        return Err(EINVAL);
    }
    Ok(())
}

fn time_parts(t: io::Result<SystemTime>) -> (u64, u32) {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn from_unix(sec: u64, nsec: u32) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::new(sec, nsec.min(999_999_999)))
}

struct Node {
    path: PathBuf,
    nlookup: u64,
}

#[derive(Clone)]
struct DirItem {
    name: String,
    dir: bool,
}

enum Handle {
    File { file: File, writable: bool },
    Dir { path: PathBuf, items: Vec<DirItem> },
}

/// Requester identity: files appear to belong to whoever asks.
#[derive(Clone, Copy)]
struct Ctx {
    uid: u32,
    gid: u32,
}

type Reply = Result<Option<Vec<u8>>, i32>;

/// The FUSE server and virtio-fs device for one shared directory.
pub struct Fs {
    tag: String,
    root: PathBuf,
    read_only: bool,
    nodes: HashMap<u64, Node>,
    by_path: HashMap<PathBuf, u64>,
    next_node: u64,
    handles: HashMap<u64, Handle>,
    next_fh: u64,
}

impl Fs {
    pub fn new(tag: &str, path: &Path, read_only: bool) -> Result<Self> {
        anyhow::ensure!(!tag.is_empty() && tag.len() <= 36, "the mount tag must be 1 to 36 bytes");
        let root = path.canonicalize().with_context(|| format!("shared folder {}", path.display()))?;
        anyhow::ensure!(root.is_dir(), "{} is not a directory", root.display());
        let mut fs = Fs {
            tag: tag.to_string(),
            root: root.clone(),
            read_only,
            nodes: HashMap::new(),
            by_path: HashMap::new(),
            next_node: ROOT + 1,
            handles: HashMap::new(),
            next_fh: 1,
        };
        fs.nodes.insert(ROOT, Node { path: root.clone(), nlookup: 1 });
        fs.by_path.insert(root, ROOT);
        Ok(fs)
    }

    // ---- paths and nodes ----

    fn node_path(&self, id: u64) -> Result<PathBuf, i32> {
        self.nodes.get(&id).map(|n| n.path.clone()).ok_or(ENOENT)
    }

    /// Fails unless the directory holding `path` still lies inside the root
    /// (a directory may have been swapped for a junction since the lookup).
    fn check_inside(&self, path: &Path) -> Result<(), i32> {
        let parent = path.parent().ok_or(EACCES)?;
        let canon = parent.canonicalize().map_err(io_err)?;
        if canon.starts_with(&self.root) {
            Ok(())
        } else {
            Err(EACCES)
        }
    }

    fn child_path(&self, parent: u64, name: &[u8]) -> Result<PathBuf, i32> {
        let name = std::str::from_utf8(name).map_err(|_| EINVAL)?;
        valid_name(name)?;
        let dir = self.node_path(parent)?;
        let path = dir.join(name);
        self.check_inside(&path)?;
        Ok(path)
    }

    /// Metadata of an existing path inside the root; reparse points count as absent.
    fn stat(&self, path: &Path) -> Result<Metadata, i32> {
        let md = fs::symlink_metadata(path).map_err(io_err)?;
        if is_reparse(&md) {
            return Err(ENOENT);
        }
        Ok(md)
    }

    fn mode_of(&self, path: &Path, md: &Metadata) -> u32 {
        let ro = self.read_only || md.permissions().readonly();
        if md.is_dir() {
            0o040000 | if ro { 0o555 } else { 0o755 }
        } else {
            let exec = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| ["exe", "bat", "cmd", "com", "sh"].iter().any(|x| e.eq_ignore_ascii_case(x)));
            0o100000 | match (ro, exec) {
                (true, true) => 0o555,
                (true, false) => 0o444,
                (false, true) => 0o755,
                (false, false) => 0o644,
            }
        }
    }

    fn attr(&self, id: u64, path: &Path, md: &Metadata, ctx: Ctx) -> Vec<u8> {
        let mut a = Vec::with_capacity(ATTR_SIZE);
        let size = if md.is_dir() { 4096 } else { md.len() };
        let (at, atn) = time_parts(md.accessed());
        let (mt, mtn) = time_parts(md.modified());
        let (ct, ctn) = time_parts(md.created());
        a.extend_from_slice(&id.to_le_bytes());
        a.extend_from_slice(&size.to_le_bytes());
        a.extend_from_slice(&size.div_ceil(512).to_le_bytes());
        a.extend_from_slice(&at.to_le_bytes());
        a.extend_from_slice(&mt.to_le_bytes());
        a.extend_from_slice(&ct.max(mt).to_le_bytes());
        a.extend_from_slice(&atn.to_le_bytes());
        a.extend_from_slice(&mtn.to_le_bytes());
        a.extend_from_slice(&(if ct >= mt { ctn } else { mtn }).to_le_bytes());
        a.extend_from_slice(&self.mode_of(path, md).to_le_bytes());
        a.extend_from_slice(&(if md.is_dir() { 2u32 } else { 1 }).to_le_bytes());
        a.extend_from_slice(&ctx.uid.to_le_bytes());
        a.extend_from_slice(&ctx.gid.to_le_bytes());
        a.extend_from_slice(&0u32.to_le_bytes()); // rdev
        a.extend_from_slice(&4096u32.to_le_bytes()); // blksize
        a.extend_from_slice(&0u32.to_le_bytes());
        a
    }

    fn attr_out(&self, id: u64, path: &Path, md: &Metadata, ctx: Ctx) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&VALID_SECS.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(self.attr(id, path, md, ctx));
        out
    }

    /// `fuse_entry_out` for `path`, taking a lookup reference on its node.
    fn entry(&mut self, path: &Path, ctx: Ctx) -> Result<Vec<u8>, i32> {
        let md = self.stat(path)?;
        let id = match self.by_path.get(path) {
            Some(&id) => id,
            None => {
                let id = self.next_node;
                self.next_node += 1;
                self.nodes.insert(id, Node { path: path.to_path_buf(), nlookup: 0 });
                self.by_path.insert(path.to_path_buf(), id);
                id
            }
        };
        if let Some(n) = self.nodes.get_mut(&id) {
            n.nlookup += 1;
        }
        let mut out = Vec::with_capacity(ENTRY_SIZE);
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // generation
        out.extend_from_slice(&VALID_SECS.to_le_bytes());
        out.extend_from_slice(&VALID_SECS.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(self.attr(id, path, &md, ctx));
        Ok(out)
    }

    fn forget(&mut self, id: u64, n: u64) {
        if id == ROOT {
            return;
        }
        let Some(node) = self.nodes.get_mut(&id) else { return };
        node.nlookup = node.nlookup.saturating_sub(n);
        if node.nlookup == 0 {
            let node = self.nodes.remove(&id).unwrap();
            if self.by_path.get(&node.path) == Some(&id) {
                self.by_path.remove(&node.path);
            }
        }
    }

    /// Drops the nodes at and below `path` (the file is gone or replaced).
    fn drop_paths(&mut self, path: &Path) {
        let gone: Vec<u64> = self.nodes.iter().filter(|(_, n)| n.path.starts_with(path)).map(|(&i, _)| i).collect();
        for id in gone {
            if let Some(n) = self.nodes.remove(&id) {
                self.by_path.remove(&n.path);
            }
        }
    }

    /// Re-points the nodes at and below `old` to `new` after a rename.
    fn rename_paths(&mut self, old: &Path, new: &Path) {
        self.drop_paths(new);
        let moved: Vec<u64> = self.nodes.iter().filter(|(_, n)| n.path.starts_with(old)).map(|(&i, _)| i).collect();
        for id in moved {
            let node = self.nodes.get_mut(&id).unwrap();
            let rel = node.path.strip_prefix(old).unwrap().to_path_buf();
            self.by_path.remove(&node.path);
            node.path = if rel.as_os_str().is_empty() { new.to_path_buf() } else { new.join(rel) };
            self.by_path.insert(node.path.clone(), id);
        }
    }

    fn writable_share(&self) -> Result<(), i32> {
        if self.read_only {
            Err(EROFS)
        } else {
            Ok(())
        }
    }

    fn new_handle(&mut self, h: Handle) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, h);
        fh
    }

    fn open_file(&self, path: &Path, flags: u32, create: Option<bool>) -> Result<File, i32> {
        let acc = flags & O_ACCMODE;
        let writable = acc != 0 || create.is_some();
        let mut o = OpenOptions::new();
        share_all(o.read(acc != O_WRONLY).write(writable));
        match create {
            Some(true) => {
                o.read(true).create_new(true);
            }
            Some(false) => {
                o.read(true).create(true);
            }
            None => {}
        }
        if writable && flags & O_TRUNC != 0 && create != Some(true) {
            o.truncate(true);
        }
        o.open(path).map_err(io_err)
    }

    fn open_out(fh: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&fh.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    // ---- request dispatch ----

    /// Handles one FUSE request; `None` for requests without a reply.
    /// `max_out` is the room the guest left for the reply.
    pub fn handle(&mut self, req: &[u8], max_out: usize) -> Option<Vec<u8>> {
        if req.len() < IN_HEADER {
            return None;
        }
        let op = u32_at(req, 4);
        let unique = u64_at(req, 8);
        let node = u64_at(req, 16);
        let ctx = Ctx { uid: u32_at(req, 24), gid: u32_at(req, 28) };
        let body = &req[IN_HEADER..];
        let (error, data) = match self.dispatch(op, node, ctx, body, max_out.saturating_sub(16)) {
            Ok(None) => return None,
            Ok(Some(d)) => (0, d),
            Err(e) => (-e, Vec::new()),
        };
        let mut out = Vec::with_capacity(16 + data.len());
        out.extend_from_slice(&((16 + data.len()) as u32).to_le_bytes());
        out.extend_from_slice(&error.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend(data);
        Some(out)
    }

    fn dispatch(&mut self, op: u32, node: u64, ctx: Ctx, body: &[u8], room: usize) -> Reply {
        let some = |v: Vec<u8>| Ok(Some(v));
        match op {
            OP_INIT => some(self.init(body)),
            OP_DESTROY => {
                self.handles.clear();
                some(Vec::new())
            }
            OP_FORGET => {
                self.forget(node, u64_at(body, 0));
                Ok(None)
            }
            OP_BATCH_FORGET => {
                let count = u32_at(body, 0) as usize;
                for i in 0..count {
                    let at = 8 + i * 16;
                    if at + 16 > body.len() {
                        break;
                    }
                    self.forget(u64_at(body, at), u64_at(body, at + 8));
                }
                Ok(None)
            }
            OP_LOOKUP => {
                let path = self.child_path(node, cstr(body))?;
                some(self.entry(&path, ctx)?)
            }
            OP_GETATTR => {
                let path = self.node_path(node)?;
                let md = if u32_at(body, 0) & 1 != 0 {
                    match self.handles.get(&u64_at(body, 8)) {
                        Some(Handle::File { file, .. }) => file.metadata().map_err(io_err)?,
                        _ => self.stat(&path)?,
                    }
                } else {
                    self.stat(&path)?
                };
                some(self.attr_out(node, &path, &md, ctx))
            }
            OP_SETATTR => some(self.setattr(node, ctx, body)?),
            OP_MKDIR => {
                self.writable_share()?;
                let path = self.child_path(node, cstr(body.get(8..).unwrap_or(&[])))?;
                fs::create_dir(&path).map_err(io_err)?;
                some(self.entry(&path, ctx)?)
            }
            OP_UNLINK | OP_RMDIR => {
                self.writable_share()?;
                let path = self.child_path(node, cstr(body))?;
                let md = self.stat(&path)?;
                if op == OP_UNLINK {
                    if md.is_dir() {
                        return Err(EISDIR);
                    }
                    fs::remove_file(&path).map_err(io_err)?;
                } else {
                    if !md.is_dir() {
                        return Err(ENOTDIR);
                    }
                    fs::remove_dir(&path).map_err(io_err)?;
                }
                self.drop_paths(&path);
                some(Vec::new())
            }
            OP_RENAME | OP_RENAME2 => {
                self.writable_share()?;
                let (skip, flags) = if op == OP_RENAME2 { (16, u32_at(body, 8)) } else { (8, 0) };
                let rest = body.get(skip..).unwrap_or(&[]);
                let old_name = cstr(rest);
                let new_name = cstr(rest.get(old_name.len() + 1..).unwrap_or(&[]));
                if flags & !RENAME_NOREPLACE != 0 {
                    return Err(EINVAL);
                }
                let from = self.child_path(node, old_name)?;
                let to = self.child_path(u64_at(body, 0), new_name)?;
                self.stat(&from)?;
                if flags & RENAME_NOREPLACE != 0 && fs::symlink_metadata(&to).is_ok() {
                    return Err(EEXIST);
                }
                fs::rename(&from, &to).map_err(io_err)?;
                self.rename_paths(&from, &to);
                some(Vec::new())
            }
            OP_OPEN => {
                let flags = u32_at(body, 0);
                let path = self.node_path(node)?;
                if (flags & O_ACCMODE != 0 || flags & O_TRUNC != 0) && self.read_only {
                    return Err(EROFS);
                }
                if self.stat(&path)?.is_dir() {
                    return Err(EISDIR);
                }
                let file = self.open_file(&path, flags, None)?;
                let fh = self.new_handle(Handle::File { file, writable: flags & O_ACCMODE != 0 });
                some(Self::open_out(fh))
            }
            OP_CREATE => {
                self.writable_share()?;
                let flags = u32_at(body, 0);
                let path = self.child_path(node, cstr(body.get(16..).unwrap_or(&[])))?;
                // A link the host placed here is hidden from the guest; opening
                // it for creation would follow it out of the shared folder.
                if fs::symlink_metadata(&path).is_ok_and(|md| is_reparse(&md)) {
                    return Err(EACCES);
                }
                let file = self.open_file(&path, flags, Some(flags & O_EXCL != 0))?;
                let mut out = self.entry(&path, ctx)?;
                let fh = self.new_handle(Handle::File { file, writable: true });
                out.extend(Self::open_out(fh));
                some(out)
            }
            OP_READ => {
                let (fh, off, size) = (u64_at(body, 0), u64_at(body, 8), u32_at(body, 16) as usize);
                let Some(Handle::File { file, .. }) = self.handles.get(&fh) else { return Err(EBADF) };
                // The guest picks size and room: neither decides what is allocated.
                let mut buf = vec![0u8; size.min(room).min(MAX_WRITE as usize)];
                // Offsets beyond what a file can have end there.
                if off.checked_add(buf.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
                    return Err(EINVAL);
                }
                let mut got = 0;
                while got < buf.len() {
                    match read_at(file, &mut buf[got..], off + got as u64) {
                        Ok(0) => break,
                        Ok(n) => got += n,
                        Err(e) => return Err(io_err(e)),
                    }
                }
                buf.truncate(got);
                some(buf)
            }
            OP_WRITE => {
                let (fh, off, size) = (u64_at(body, 0), u64_at(body, 8), u32_at(body, 16) as usize);
                self.writable_share()?;
                let Some(Handle::File { file, writable }) = self.handles.get(&fh) else { return Err(EBADF) };
                if !writable {
                    return Err(EBADF);
                }
                let data = body.get(40..).unwrap_or(&[]);
                let data = &data[..size.min(data.len())];
                if off.checked_add(data.len() as u64).is_none_or(|end| end > i64::MAX as u64) {
                    return Err(EINVAL);
                }
                let mut done = 0;
                while done < data.len() {
                    match write_at(file, &data[done..], off + done as u64) {
                        Ok(0) => return Err(EIO),
                        Ok(n) => done += n,
                        Err(e) => return Err(io_err(e)),
                    }
                }
                let mut out = Vec::new();
                out.extend_from_slice(&(done as u32).to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                some(out)
            }
            OP_FLUSH => some(Vec::new()),
            OP_FSYNC => {
                if let Some(Handle::File { file, writable: true }) = self.handles.get(&u64_at(body, 0)) {
                    file.sync_all().map_err(io_err)?;
                }
                some(Vec::new())
            }
            OP_FSYNCDIR => some(Vec::new()),
            OP_RELEASE | OP_RELEASEDIR => {
                self.handles.remove(&u64_at(body, 0));
                some(Vec::new())
            }
            OP_OPENDIR => {
                let path = self.node_path(node)?;
                if !self.stat(&path)?.is_dir() {
                    return Err(ENOTDIR);
                }
                let items = list_dir(&path)?;
                let fh = self.new_handle(Handle::Dir { path, items });
                some(Self::open_out(fh))
            }
            OP_READDIR | OP_READDIRPLUS => some(self.readdir(node, ctx, body, room, op == OP_READDIRPLUS)?),
            OP_STATFS => some(statfs(&self.root)),
            OP_ACCESS => {
                let path = self.node_path(node)?;
                self.stat(&path)?;
                if u32_at(body, 0) & 2 != 0 {
                    self.writable_share()?;
                }
                some(Vec::new())
            }
            // Extended attributes, locks, links, device nodes, ...: not supported.
            _ => Err(ENOSYS),
        }
    }

    fn init(&mut self, body: &[u8]) -> Vec<u8> {
        let minor = u32_at(body, 4).min(31);
        let kernel_flags = u32_at(body, 12);
        let flags = (INIT_ASYNC_READ | INIT_BIG_WRITES | INIT_DO_READDIRPLUS | INIT_MAX_PAGES) & kernel_flags;
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&minor.to_le_bytes());
        out.extend_from_slice(&u32_at(body, 8).to_le_bytes()); // max_readahead
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes()); // max_background
        out.extend_from_slice(&12u16.to_le_bytes()); // congestion_threshold
        out.extend_from_slice(&MAX_WRITE.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // time_gran (ns)
        out.extend_from_slice(&((MAX_WRITE / 4096) as u16).to_le_bytes()); // max_pages
        out.extend_from_slice(&0u16.to_le_bytes());
        out.resize(64, 0);
        out
    }

    fn setattr(&mut self, node: u64, ctx: Ctx, body: &[u8]) -> Result<Vec<u8>, i32> {
        let valid = u32_at(body, 0);
        let path = self.node_path(node)?;
        let md = self.stat(&path)?;
        if valid & (SET_MODE | SET_SIZE | SET_ATIME | SET_MTIME | SET_ATIME_NOW | SET_MTIME_NOW) != 0 {
            self.writable_share()?;
        }
        let want_ro = (valid & SET_MODE != 0 && !md.is_dir()).then(|| u32_at(body, 68) & 0o222 == 0);
        if want_ro == Some(false) && md.permissions().readonly() {
            let mut p = md.permissions();
            p.set_readonly(false);
            fs::set_permissions(&path, p).map_err(io_err)?;
        }
        if valid & SET_SIZE != 0 {
            if md.is_dir() {
                return Err(EISDIR);
            }
            let size = u64_at(body, 16);
            match self.handles.get(&u64_at(body, 8)) {
                Some(Handle::File { file, writable: true }) if valid & 64 != 0 => file.set_len(size).map_err(io_err)?,
                _ => {
                    let f = share_all(OpenOptions::new().write(true)).open(&path).map_err(io_err)?;
                    f.set_len(size).map_err(io_err)?;
                }
            }
        }
        if valid & (SET_ATIME | SET_MTIME | SET_ATIME_NOW | SET_MTIME_NOW) != 0 {
            let mut times = fs::FileTimes::new();
            if valid & SET_ATIME_NOW != 0 {
                times = times.set_accessed(SystemTime::now());
            } else if valid & SET_ATIME != 0 {
                times = times.set_accessed(from_unix(u64_at(body, 32), u32_at(body, 56)).ok_or(EINVAL)?);
            }
            if valid & SET_MTIME_NOW != 0 {
                times = times.set_modified(SystemTime::now());
            } else if valid & SET_MTIME != 0 {
                times = times.set_modified(from_unix(u64_at(body, 40), u32_at(body, 60)).ok_or(EINVAL)?);
            }
            let f = host::open_for_times(&path).map_err(io_err)?;
            f.set_times(times).map_err(io_err)?;
        }
        if want_ro == Some(true) && !md.permissions().readonly() {
            let mut p = fs::metadata(&path).map_err(io_err)?.permissions();
            p.set_readonly(true);
            fs::set_permissions(&path, p).map_err(io_err)?;
        }
        let md = self.stat(&path)?;
        Ok(self.attr_out(node, &path, &md, ctx))
    }

    fn readdir(&mut self, node: u64, ctx: Ctx, body: &[u8], room: usize, plus: bool) -> Result<Vec<u8>, i32> {
        let (fh, offset, size) = (u64_at(body, 0), u64_at(body, 8) as usize, u32_at(body, 16) as usize);
        let limit = size.min(room);
        let Some(Handle::Dir { path, items }) = self.handles.get_mut(&fh) else { return Err(EBADF) };
        let dir = path.clone();
        if offset == 0 {
            *items = list_dir(&dir)?; // rewinddir: look again
        }
        let batch: Vec<DirItem> = items.iter().skip(offset).take(512).cloned().collect();
        let dir_id = self.by_path.get(&dir).copied().unwrap_or(node);
        let mut out = Vec::new();
        for (i, item) in batch.iter().enumerate() {
            let child = dir.join(&item.name);
            let name = item.name.as_bytes();
            let dirent_len = (24 + name.len()).next_multiple_of(8);
            let total = dirent_len + if plus { ENTRY_SIZE } else { 0 };
            if out.len() + total > limit {
                break;
            }
            let special = offset + i < 2;
            let mut entry = vec![0u8; ENTRY_SIZE]; // nodeid 0: no entry for this name
            let mut ino = match self.by_path.get(&child) {
                Some(&id) => id,
                None => (1 << 63) | (name.iter().fold(0xcbf29ce484222325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x100000001b3)) >> 1),
            };
            if special {
                ino = dir_id;
            } else if plus {
                if let Ok(e) = self.entry(&child, ctx) {
                    ino = u64_at(&e, 0);
                    entry = e;
                }
            }
            if plus {
                out.extend(entry);
            }
            out.extend_from_slice(&ino.to_le_bytes());
            out.extend_from_slice(&((offset + i + 1) as u64).to_le_bytes());
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(&(if item.dir { DT_DIR } else { DT_REG }).to_le_bytes());
            out.extend_from_slice(name);
            out.resize(out.len() + dirent_len - 24 - name.len(), 0);
        }
        Ok(out)
    }
}

/// Snapshot of a directory: `.`, `..`, then the entries by name. Reparse
/// points and names the guest could not use are left out.
fn list_dir(path: &Path) -> Result<Vec<DirItem>, i32> {
    let mut items = Vec::new();
    for e in fs::read_dir(path).map_err(io_err)? {
        let Ok(e) = e else { continue };
        let Ok(md) = e.metadata() else { continue };
        let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
        if is_reparse(&md) || valid_name(&name).is_err() {
            continue;
        }
        items.push(DirItem { name, dir: md.is_dir() });
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    let mut all = vec![DirItem { name: ".".into(), dir: true }, DirItem { name: "..".into(), dir: true }];
    all.extend(items);
    Ok(all)
}

/// NUL-terminated name at the start of `b`.
fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// `fuse_statfs_out` from the volume holding `root`.
fn statfs(root: &Path) -> Vec<u8> {
    let (total, free, avail) = host::disk_space(root).unwrap_or((0, 0, 0));
    const BS: u64 = 4096;
    let mut out = Vec::with_capacity(80);
    for v in [total / BS, free / BS, avail / BS, 1 << 20, 1 << 20] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&(BS as u32).to_le_bytes());
    out.extend_from_slice(&255u32.to_le_bytes());
    out.extend_from_slice(&(BS as u32).to_le_bytes());
    out.resize(80, 0);
    out
}

impl VirtioDevice for Fs {
    fn device_type(&self) -> u16 {
        26
    }

    fn pci_class(&self) -> u32 {
        0x01_80_00 // mass storage, other
    }

    fn features(&self) -> u64 {
        0
    }

    fn num_queues(&self) -> usize {
        2 // hiprio + one request queue
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 40];
        let tag = self.tag.as_bytes();
        cfg[..tag.len().min(36)].copy_from_slice(&tag[..tag.len().min(36)]);
        cfg[36..40].copy_from_slice(&1u32.to_le_bytes()); // num_request_queues
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let q = &mut queues[queue];
        let mut used = false;
        while let Some(chain) = q.pop(mem) {
            let request = chain.read_all(mem);
            let written = match self.handle(&request, chain.writable_len()) {
                Some(reply) => chain.write_all(mem, &reply),
                None => 0,
            };
            q.push_used(mem, chain.head, written as u32);
            used = true;
        }
        used
    }

    fn reset(&mut self) {
        self.handles.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("vc-fs-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn req(op: u32, node: u64, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((IN_HEADER + body.len()) as u32).to_le_bytes());
        m.extend_from_slice(&op.to_le_bytes());
        m.extend_from_slice(&7u64.to_le_bytes());
        m.extend_from_slice(&node.to_le_bytes());
        m.extend_from_slice(&1000u32.to_le_bytes());
        m.extend_from_slice(&1000u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(body);
        m
    }

    /// Runs a request; returns (errno, body).
    fn call(fs: &mut Fs, op: u32, node: u64, body: &[u8]) -> (i32, Vec<u8>) {
        let r = fs.handle(&req(op, node, body), 1 << 20).expect("reply");
        assert_eq!(u32_at(&r, 0) as usize, r.len());
        assert_eq!(u64_at(&r, 8), 7);
        (-(u32_at(&r, 4) as i32), r[16..].to_vec())
    }

    fn name(n: &str) -> Vec<u8> {
        let mut v = n.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn create(fs: &mut Fs, parent: u64, n: &str) -> (i32, u64, u64) {
        let mut b = Vec::new();
        b.extend_from_slice(&2u32.to_le_bytes()); // O_RDWR
        b.extend_from_slice(&0o644u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend(name(n));
        let (e, d) = call(fs, OP_CREATE, parent, &b);
        if e != 0 {
            return (e, 0, 0);
        }
        (0, u64_at(&d, 0), u64_at(&d, ENTRY_SIZE))
    }

    fn write(fs: &mut Fs, fh: u64, off: u64, data: &[u8]) -> i32 {
        let mut b = Vec::new();
        b.extend_from_slice(&fh.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&[0u8; 20]);
        b.extend_from_slice(data);
        call(fs, OP_WRITE, 0, &b).0
    }

    fn read(fs: &mut Fs, fh: u64, off: u64, size: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&fh.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&[0u8; 20]);
        let (e, d) = call(fs, OP_READ, 0, &b);
        assert_eq!(e, 0);
        d
    }

    fn lookup(fs: &mut Fs, parent: u64, n: &str) -> (i32, u64) {
        let (e, d) = call(fs, OP_LOOKUP, parent, &name(n));
        (e, if e == 0 { u64_at(&d, 0) } else { 0 })
    }

    fn readdir_names(fs: &mut Fs, dir: u64, plus: bool) -> Vec<String> {
        let (e, d) = call(fs, OP_OPENDIR, dir, &[0; 8]);
        assert_eq!(e, 0);
        let fh = u64_at(&d, 0);
        let mut b = Vec::new();
        b.extend_from_slice(&fh.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&65536u32.to_le_bytes());
        b.extend_from_slice(&[0u8; 20]);
        let (e, d) = call(fs, if plus { OP_READDIRPLUS } else { OP_READDIR }, dir, &b);
        assert_eq!(e, 0);
        let mut names = Vec::new();
        let mut at = 0;
        while at < d.len() {
            if plus {
                at += ENTRY_SIZE;
            }
            let len = u32_at(&d, at + 16) as usize;
            names.push(String::from_utf8(d[at + 24..at + 24 + len].to_vec()).unwrap());
            at += (24 + len).next_multiple_of(8);
        }
        call(fs, OP_RELEASEDIR, dir, &fh.to_le_bytes());
        names
    }

    #[test]
    fn init_and_config() {
        let t = Tmp::new("init");
        let mut fs = Fs::new("share", &t.0, false).unwrap();
        let mut b = Vec::new();
        for v in [7u32, 31, 131072, u32::MAX] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let (e, d) = call(&mut fs, OP_INIT, 0, &b);
        assert_eq!(e, 0);
        assert_eq!(d.len(), 64);
        assert_eq!((u32_at(&d, 0), u32_at(&d, 4)), (7, 31));
        let mut cfg = [0u8; 40];
        fs.read_config(0, &mut cfg);
        assert_eq!(&cfg[..5], b"share");
        assert_eq!(u32_at(&cfg, 36), 1);
        assert_eq!(fs.device_type(), 26);
    }

    #[test]
    fn create_write_read_readdir() {
        let t = Tmp::new("rw");
        let mut fs = Fs::new("t", &t.0, false).unwrap();
        let (e, id, fh) = create(&mut fs, ROOT, "hello.txt");
        assert_eq!(e, 0);
        assert!(id > ROOT);
        assert_eq!(write(&mut fs, fh, 0, b"hello world"), 0);
        assert_eq!(read(&mut fs, fh, 6, 100), b"world");
        call(&mut fs, OP_RELEASE, id, &fh.to_le_bytes());
        assert_eq!(fs::read(t.0.join("hello.txt")).unwrap(), b"hello world");

        let (e, d) = call(&mut fs, OP_GETATTR, id, &[0; 16]);
        assert_eq!(e, 0);
        assert_eq!(u64_at(&d, 16 + 8), 11); // size
        assert_eq!(lookup(&mut fs, ROOT, "hello.txt"), (0, id));
        assert_eq!(lookup(&mut fs, ROOT, "nope.txt").0, ENOENT);

        let (e, _) = call(&mut fs, OP_MKDIR, ROOT, &[&[0o755u32.to_le_bytes(), [0; 4]].concat()[..], &name("sub")].concat());
        assert_eq!(e, 0);
        assert_eq!(readdir_names(&mut fs, ROOT, false), [".", "..", "hello.txt", "sub"]);
        assert_eq!(readdir_names(&mut fs, ROOT, true), [".", "..", "hello.txt", "sub"]);
    }

    #[test]
    fn rename_unlink_rmdir() {
        let t = Tmp::new("mv");
        let mut fs = Fs::new("t", &t.0, false).unwrap();
        let (_, sub) = {
            let b = [&[0o755u32.to_le_bytes(), [0; 4]].concat()[..], &name("d")].concat();
            let (e, d) = call(&mut fs, OP_MKDIR, ROOT, &b);
            assert_eq!(e, 0);
            (e, u64_at(&d, 0))
        };
        let (_, f, fh) = create(&mut fs, sub, "a");
        write(&mut fs, fh, 0, b"x");
        call(&mut fs, OP_RELEASE, f, &fh.to_le_bytes());

        // move d/a to a2 in the root: the node follows the file
        let b = [&ROOT.to_le_bytes()[..], &name("a"), &name("a2")].concat();
        assert_eq!(call(&mut fs, OP_RENAME, sub, &b).0, 0);
        assert!(t.0.join("a2").exists());
        assert_eq!(call(&mut fs, OP_GETATTR, f, &[0; 16]).0, 0);
        assert_eq!(lookup(&mut fs, ROOT, "a2"), (0, f));

        // renaming a directory re-paths its children
        let (_, g, gh) = create(&mut fs, sub, "inner");
        call(&mut fs, OP_RELEASE, g, &gh.to_le_bytes());
        let b = [&ROOT.to_le_bytes()[..], &name("d"), &name("d2")].concat();
        assert_eq!(call(&mut fs, OP_RENAME, ROOT, &b).0, 0);
        assert_eq!(call(&mut fs, OP_GETATTR, g, &[0; 16]).0, 0);
        assert!(t.0.join("d2").join("inner").exists());

        // RENAME2 NOREPLACE
        let b = [&ROOT.to_le_bytes()[..], &1u32.to_le_bytes(), &[0u8; 4], &name("a2"), &name("d2")].concat();
        assert_eq!(call(&mut fs, OP_RENAME2, ROOT, &b).0, EEXIST);

        assert_eq!(call(&mut fs, OP_RMDIR, ROOT, &name("d2")).0, ENOTEMPTY);
        assert_eq!(call(&mut fs, OP_UNLINK, ROOT, &name("d2")).0, EISDIR);
        assert_eq!(call(&mut fs, OP_UNLINK, sub, &name("inner")).0, 0);
        assert_eq!(call(&mut fs, OP_RMDIR, ROOT, &name("d2")).0, 0);
        assert_eq!(call(&mut fs, OP_UNLINK, ROOT, &name("a2")).0, 0);
        assert_eq!(readdir_names(&mut fs, ROOT, false), [".", ".."]);
    }

    #[test]
    fn setattr_truncate_and_times() {
        let t = Tmp::new("setattr");
        let mut fs = Fs::new("t", &t.0, false).unwrap();
        let (_, id, fh) = create(&mut fs, ROOT, "f");
        write(&mut fs, fh, 0, b"0123456789");
        let mut b = vec![0u8; 88];
        b[0..4].copy_from_slice(&(SET_SIZE | SET_MTIME).to_le_bytes());
        b[16..24].copy_from_slice(&4u64.to_le_bytes());
        b[40..48].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        let (e, d) = call(&mut fs, OP_SETATTR, id, &b);
        assert_eq!(e, 0);
        assert_eq!(u64_at(&d, 16 + 8), 4);
        assert_eq!(u64_at(&d, 16 + 32), 1_000_000_000); // mtime
        call(&mut fs, OP_RELEASE, id, &fh.to_le_bytes());
    }

    #[test]
    fn path_escape_refused() {
        let t = Tmp::new("escape");
        let share = t.0.join("share");
        fs::create_dir(&share).unwrap();
        fs::write(t.0.join("secret.txt"), b"s").unwrap();
        let mut fs = Fs::new("t", &share, false).unwrap();
        for bad in ["..", ".", "..\\secret.txt", "../secret.txt", "a/b", "C:", "x:y", "NUL", "com1.txt", "trail.", ""] {
            assert_ne!(call(&mut fs, OP_LOOKUP, ROOT, &name(bad)).0, 0, "{bad}");
            assert_ne!(create(&mut fs, ROOT, bad).0, 0, "{bad}");
        }
        assert_ne!(call(&mut fs, OP_UNLINK, ROOT, &name("..\\secret.txt")).0, 0);
        assert!(t.0.join("secret.txt").exists());
        let b = [&ROOT.to_le_bytes()[..], &name("a"), &name("..\\x")].concat();
        assert_ne!(call(&mut fs, OP_RENAME, ROOT, &b).0, 0);
        // unknown node ids
        assert_eq!(call(&mut fs, OP_LOOKUP, 999, &name("x")).0, ENOENT);
    }

    #[cfg(unix)]
    #[test]
    fn creating_over_a_host_symlink_does_not_follow_it() {
        let t = Tmp::new("symlink-create");
        let (share, outside) = (t.0.join("share"), t.0.join("outside"));
        fs::create_dir_all(&share).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink("../outside/secret.txt", share.join("linkfile")).unwrap();
        std::os::unix::fs::symlink("../outside", share.join("linkdir")).unwrap();
        let mut fs = Fs::new("t", &share, false).unwrap();
        // The links are invisible, and so no name to create a file under.
        assert_eq!(lookup(&mut fs, ROOT, "linkfile").0, ENOENT);
        for name in ["linkfile", "linkdir"] {
            assert_ne!(create(&mut fs, ROOT, name).0, 0, "{name}");
        }
        assert_ne!(call(&mut fs, OP_UNLINK, ROOT, &name("linkfile")).0, 0);
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"secret");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    }

    #[test]
    fn offsets_sizes_and_times_of_the_guest_are_bounded() {
        let t = Tmp::new("bounds");
        let mut fs = Fs::new("t", &t.0, false).unwrap();
        let (e, id, fh) = create(&mut fs, ROOT, "f.txt");
        assert_eq!(e, 0);
        assert_eq!(write(&mut fs, fh, 0, b"data"), 0);
        // An offset at the end of the 64-bit range is an error, not an overflow.
        assert_eq!(write(&mut fs, fh, u64::MAX - 1, b"data"), EINVAL);
        let mut b = Vec::new();
        b.extend_from_slice(&fh.to_le_bytes());
        b.extend_from_slice(&u64::MAX.to_le_bytes());
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&[0u8; 20]);
        assert_eq!(call(&mut fs, OP_READ, 0, &b).0, EINVAL);
        // A read of 4 GiB in a reply buffer of 4 GiB gets at most one write's worth.
        b[8..16].copy_from_slice(&0u64.to_le_bytes());
        b[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let r = fs.handle(&req(OP_READ, 0, &b), usize::MAX).unwrap();
        assert_eq!(r.len(), 16 + 4);
        // Times that SystemTime cannot hold.
        let mut s = vec![0u8; 88];
        s[0..4].copy_from_slice(&SET_MTIME.to_le_bytes());
        s[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(call(&mut fs, OP_SETATTR, id, &s).0, EINVAL);
    }

    #[test]
    fn junction_is_hidden() {
        let t = Tmp::new("junction");
        let share = t.0.join("share");
        let outside = t.0.join("outside");
        fs::create_dir_all(&share).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"s").unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(share.join("link"))
            .arg(&outside)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            return; // cannot create junctions here
        }
        let mut fs = Fs::new("t", &share, false).unwrap();
        assert_eq!(lookup(&mut fs, ROOT, "link").0, ENOENT);
        assert_eq!(readdir_names(&mut fs, ROOT, false), [".", ".."]);
        assert_eq!(lookup(&mut fs, ROOT, "link").0, ENOENT);
    }

    #[test]
    fn read_only_share() {
        let t = Tmp::new("ro");
        fs::write(t.0.join("f.txt"), b"data").unwrap();
        let mut fs = Fs::new("t", &t.0, true).unwrap();
        let (e, id) = lookup(&mut fs, ROOT, "f.txt");
        assert_eq!(e, 0);
        // reading works
        let (e, d) = call(&mut fs, OP_OPEN, id, &0u32.to_le_bytes());
        assert_eq!(e, 0);
        let fh = u64_at(&d, 0);
        assert_eq!(read(&mut fs, fh, 0, 10), b"data");
        assert_eq!(write(&mut fs, fh, 0, b"x"), EROFS);
        // everything that changes something is refused
        assert_eq!(call(&mut fs, OP_OPEN, id, &2u32.to_le_bytes()).0, EROFS);
        assert_eq!(create(&mut fs, ROOT, "new").0, EROFS);
        assert_eq!(call(&mut fs, OP_UNLINK, ROOT, &name("f.txt")).0, EROFS);
        assert_eq!(call(&mut fs, OP_MKDIR, ROOT, &[&[0u8; 8][..], &name("d")].concat()).0, EROFS);
        let mut b = vec![0u8; 88];
        b[0..4].copy_from_slice(&SET_SIZE.to_le_bytes());
        assert_eq!(call(&mut fs, OP_SETATTR, id, &b).0, EROFS);
        let b = [&ROOT.to_le_bytes()[..], &name("f.txt"), &name("g.txt")].concat();
        assert_eq!(call(&mut fs, OP_RENAME, ROOT, &b).0, EROFS);
        assert_eq!(fs::read(t.0.join("f.txt")).unwrap(), b"data");
        // mode shows no write bits
        let (_, d) = call(&mut fs, OP_GETATTR, id, &[0; 16]);
        assert_eq!(u32_at(&d, 16 + 60) & 0o222, 0);
    }

    #[test]
    fn forget_and_statfs_and_unsupported() {
        let t = Tmp::new("misc");
        let mut fs = Fs::new("t", &t.0, false).unwrap();
        let (_, id, fh) = create(&mut fs, ROOT, "f");
        call(&mut fs, OP_RELEASE, id, &fh.to_le_bytes());
        // FORGET has no reply
        assert!(fs.handle(&req(OP_FORGET, id, &1u64.to_le_bytes()), 100).is_none());
        assert_eq!(call(&mut fs, OP_GETATTR, id, &[0; 16]).0, ENOENT);
        let (e, d) = call(&mut fs, OP_STATFS, ROOT, &[]);
        assert_eq!((e, d.len()), (0, 80));
        assert!(u64_at(&d, 0) > 0);
        assert_eq!(call(&mut fs, 22, ROOT, &[]).0, ENOSYS); // GETXATTR
    }
}

/// What differs between Windows and Unix hosts.
mod host {
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::path::Path;

    /// Lets other programs (and our other handles) read, write and delete
    /// the file while it is open – the Unix behaviour.
    #[cfg(windows)]
    pub fn share_all(o: &mut OpenOptions) -> &mut OpenOptions {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(7)
    }

    #[cfg(unix)]
    pub fn share_all(o: &mut OpenOptions) -> &mut OpenOptions {
        o
    }

    #[cfg(windows)]
    pub fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
        std::os::windows::fs::FileExt::seek_read(f, buf, off)
    }

    #[cfg(unix)]
    pub fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(f, buf, off)
    }

    #[cfg(windows)]
    pub fn write_at(f: &File, data: &[u8], off: u64) -> io::Result<usize> {
        std::os::windows::fs::FileExt::seek_write(f, data, off)
    }

    #[cfg(unix)]
    pub fn write_at(f: &File, data: &[u8], off: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(f, data, off)
    }

    /// Symbolic link, junction or other reparse point (never followed).
    #[cfg(windows)]
    pub fn is_link(md: &Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        const ATTR_REPARSE_POINT: u32 = 0x400;
        md.file_attributes() & ATTR_REPARSE_POINT != 0
    }

    #[cfg(unix)]
    pub fn is_link(md: &Metadata) -> bool {
        md.file_type().is_symlink()
    }

    /// A handle to a file or directory for `File::set_times`.
    #[cfg(windows)]
    pub fn open_for_times(path: &Path) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // directories too
        OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(7)
            .open(path)
    }

    /// `futimens` needs ownership, not a writable descriptor, so a plain
    /// open works for directories and read-only files.
    #[cfg(unix)]
    pub fn open_for_times(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    /// `(total, free, available to the user)` bytes of the volume holding `path`.
    #[cfg(windows)]
    pub fn disk_space(path: &Path) -> Option<(u64, u64, u64)> {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(dir: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        // SAFETY: `wide` is NUL-terminated and the out-pointers are valid for the call.
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) } != 0;
        ok.then_some((total, free, avail))
    }

    #[cfg(unix)]
    pub fn disk_space(path: &Path) -> Option<(u64, u64, u64)> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: zeroed POD out-struct, NUL-terminated path.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return None;
        }
        let bs = s.f_frsize as u64;
        Some((s.f_blocks as u64 * bs, s.f_bfree as u64 * bs, s.f_bavail as u64 * bs))
    }
}
