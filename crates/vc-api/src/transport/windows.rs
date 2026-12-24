//! Named pipe `\\.\pipe\virtualcraft-api-<user SID>`.
//!
//! * The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`:
//!   if somebody else already owns the name, the server refuses to start.
//! * An explicit security descriptor lets only the current user in (no
//!   SYSTEM, no Administrators, no "Everyone"); remote clients are rejected.
//! * The handles are not inheritable, so a VMM started by the server does
//!   not keep the connection alive.
//! * All I/O is overlapped, which gives reads, writes and the wait for a
//!   client a timeout without extra threads.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::IntoRawHandle;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use crate::LockExt;
use std::time::{Duration, Instant};

use super::{Listener, Stream};

type Handle = *mut c_void;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[repr(C)]
struct TokenUser {
    sid: *mut c_void,
    attributes: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(name: *const u16, open_mode: u32, pipe_mode: u32, max_instances: u32, out_buf: u32, in_buf: u32, default_timeout: u32, sa: *const SecurityAttributes) -> Handle;
    fn ConnectNamedPipe(h: Handle, ov: *mut Overlapped) -> i32;
    fn CreateEventW(sa: *const c_void, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
    fn ResetEvent(h: Handle) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetOverlappedResult(h: Handle, ov: *mut Overlapped, transferred: *mut u32, wait: i32) -> i32;
    fn CancelIoEx(h: Handle, ov: *mut Overlapped) -> i32;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut Overlapped) -> i32;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut Overlapped) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn GetNamedPipeServerProcessId(h: Handle, pid: *mut u32) -> i32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: u32, info: *mut c_void, len: u32, ret_len: *mut u32) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, revision: u32, sd: *mut *mut c_void, size: *mut u32) -> i32;
}

const PIPE_ACCESS_DUPLEX: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 8;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
const ERROR_PIPE_BUSY: u32 = 231;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 8;
const TOKEN_USER_CLASS: u32 = 1;

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn last_error() -> io::Error {
    // SAFETY: plain call.
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// String form of the user SID of a token handle.
fn token_sid(token: Handle) -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: the first call only asks for the size.
    unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut len) };
    // u64 elements: TOKEN_USER holds pointers and needs 8-byte alignment.
    let mut buf = vec![0u64; (len.max(64) as usize).div_ceil(8)];
    // SAFETY: buf is large enough for TOKEN_USER plus the SID.
    if unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len) } == 0 {
        return Err(last_error());
    }
    // SAFETY: the buffer starts with a TOKEN_USER whose SID lives inside it.
    let sid = unsafe { (*(buf.as_ptr() as *const TokenUser)).sid };
    let mut text: *mut u16 = null_mut();
    // SAFETY: sid is valid; text is freed with LocalFree below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(last_error());
    }
    let mut n = 0;
    // SAFETY: NUL-terminated string from the API.
    unsafe {
        while *text.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

/// SID of the current user.
pub fn current_user_sid() -> io::Result<String> {
    let mut token: Handle = null_mut();
    // SAFETY: current process pseudo handle; token closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    let r = token_sid(token);
    // SAFETY: token was opened above.
    unsafe { CloseHandle(token) };
    r
}

fn process_user_sid(pid: u32) -> io::Result<String> {
    // SAFETY: handles are closed on every path.
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return Err(last_error());
        }
        let mut token: Handle = null_mut();
        let ok = OpenProcessToken(p, TOKEN_QUERY, &mut token);
        let err = (ok == 0).then(last_error);
        CloseHandle(p);
        if let Some(e) = err {
            return Err(e);
        }
        let r = token_sid(token);
        CloseHandle(token);
        r
    }
}

pub fn default_endpoint() -> String {
    match current_user_sid() {
        Ok(sid) => format!(r"\\.\pipe\virtualcraft-api-{sid}"),
        Err(_) => r"\\.\pipe\virtualcraft-api".to_string(),
    }
}

fn pipe_path(endpoint: &str) -> String {
    if endpoint.starts_with(r"\\.\pipe\") {
        endpoint.to_string()
    } else {
        format!(r"\\.\pipe\{endpoint}")
    }
}

/// Runs one overlapped operation to completion or timeout. `r` is the
/// return value of the call that started it.
fn finish(h: Handle, ov: &mut Overlapped, r: i32, timeout: Duration) -> io::Result<u32> {
    if r == 0 {
        // SAFETY: plain call.
        let e = unsafe { GetLastError() };
        if e != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
    }
    let mut n = 0u32;
    // SAFETY: ov stays alive until the operation has completed or was cancelled and reaped.
    unsafe {
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        match WaitForSingleObject(ov.event, ms) {
            WAIT_OBJECT_0 => {
                if GetOverlappedResult(h, ov, &mut n, 0) == 0 {
                    return Err(last_error());
                }
                Ok(n)
            }
            WAIT_TIMEOUT => {
                CancelIoEx(h, ov);
                if GetOverlappedResult(h, ov, &mut n, 1) != 0 {
                    return Ok(n); // completed just before the cancel
                }
                let e = GetLastError();
                if e == ERROR_OPERATION_ABORTED {
                    Err(io::ErrorKind::TimedOut.into())
                } else {
                    Err(io::Error::from_raw_os_error(e as i32))
                }
            }
            _ => Err(last_error()),
        }
    }
}

struct Channel {
    event: Handle,
}

// SAFETY: an event handle can be used from any thread.
unsafe impl Send for Channel {}

pub struct PipeStream {
    h: Handle,
    read: Mutex<Channel>,
    write: Mutex<Channel>,
}

// SAFETY: the pipe handle is used for at most one read and one write at a time
// (guarded by the mutexes); CancelIoEx/CloseHandle are thread-safe.
unsafe impl Send for PipeStream {}
unsafe impl Sync for PipeStream {}

impl PipeStream {
    /// Takes ownership of `h`: it is closed again if this fails.
    fn new(h: Handle) -> io::Result<Self> {
        // SAFETY: manual-reset events that we reset ourselves; everything created here is closed on failure.
        unsafe {
            let r = CreateEventW(null(), 1, 0, null());
            let w = if r.is_null() { null_mut() } else { CreateEventW(null(), 1, 0, null()) };
            if r.is_null() || w.is_null() {
                let e = last_error();
                if !r.is_null() {
                    CloseHandle(r);
                }
                CloseHandle(h);
                return Err(e);
            }
            Ok(PipeStream { h, read: Mutex::new(Channel { event: r }), write: Mutex::new(Channel { event: w }) })
        }
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        // SAFETY: we own all three handles. Closing the server end (without
        // DisconnectNamedPipe) lets the client read what is still buffered.
        unsafe {
            CloseHandle(self.h);
            CloseHandle(self.read.get_mut().unwrap_or_else(|p| p.into_inner()).event);
            CloseHandle(self.write.get_mut().unwrap_or_else(|p| p.into_inner()).event);
        }
    }
}

impl Stream for PipeStream {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let ch = self.read.relock();
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: ch.event };
        let len = buf.len().min(1 << 20) as u32;
        // SAFETY: buf and ov outlive the operation (finish waits for completion).
        let r = unsafe {
            ResetEvent(ch.event);
            ReadFile(self.h, buf.as_mut_ptr(), len, null_mut(), &mut ov)
        };
        match finish(self.h, &mut ov, r, timeout) {
            Ok(n) => Ok(n as usize),
            Err(e) if matches!(e.raw_os_error().map(|c| c as u32), Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA)) => Ok(0),
            Err(e) => Err(e),
        }
    }

    fn write_all(&self, data: &[u8], timeout: Duration) -> io::Result<()> {
        let ch = self.write.relock();
        let deadline = Instant::now() + timeout;
        let mut rest = data;
        while !rest.is_empty() {
            let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: ch.event };
            let len = rest.len().min(1 << 20) as u32;
            // SAFETY: as in read.
            let r = unsafe {
                ResetEvent(ch.event);
                WriteFile(self.h, rest.as_ptr(), len, null_mut(), &mut ov)
            };
            let left = deadline.saturating_duration_since(Instant::now());
            let n = finish(self.h, &mut ov, r, left)? as usize;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[n..];
        }
        Ok(())
    }

    fn close(&self) {
        // SAFETY: cancels everything pending on the handle; the handle itself is closed on drop.
        unsafe { CancelIoEx(self.h, null_mut()) };
    }
}

struct PipeServer {
    name: Vec<u16>,
    path: String,
    descriptor: *mut c_void,
    next: Handle,
    event: Handle,
}

// SAFETY: only used from the accept thread.
unsafe impl Send for PipeServer {}

impl PipeServer {
    fn create_instance(&self, first: bool) -> io::Result<Handle> {
        let sa = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: self.descriptor, inherit: 0 };
        let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: name is NUL-terminated, sa is valid for the call.
        let h = unsafe { CreateNamedPipeW(self.name.as_ptr(), mode, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 64 << 10, 64 << 10, 0, &sa) };
        if h as isize == -1 {
            return Err(last_error());
        }
        Ok(h)
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        // SAFETY: we own these.
        unsafe {
            CloseHandle(self.next);
            CloseHandle(self.event);
            LocalFree(self.descriptor);
        }
    }
}

/// Whether this process runs with administrator rights (elevated token).
pub fn is_elevated() -> bool {
    let mut token: Handle = null_mut();
    let mut elevation = 0u32;
    let mut len = 0u32;
    // SAFETY: plain calls; the token is closed again.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let ok = GetTokenInformation(token, 20 /* TokenElevation */, (&mut elevation as *mut u32).cast(), 4, &mut len);
        CloseHandle(token);
        ok != 0 && elevation != 0
    }
}

pub fn listen(endpoint: &str, allow_elevated: bool) -> io::Result<Box<dyn Listener>> {
    // The pipe admits every process of this user, elevated or not: an elevated server
    // would hand administrator rights (starting VMs, reading and writing files) to
    // any non-elevated program of the same user.
    if !allow_elevated && is_elevated() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to serve the API with administrator rights: it would give every program of this user those rights; run it without elevation"));
    }
    let sid = current_user_sid()?;
    let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
    let mut descriptor: *mut c_void = null_mut();
    // SAFETY: sddl is NUL-terminated; the descriptor is freed in Drop.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, null_mut()) } == 0 {
        return Err(last_error());
    }
    let path = pipe_path(endpoint);
    // SAFETY: plain call.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    let mut server = PipeServer { name: wide(&path), path, descriptor, next: null_mut(), event };
    // Fails with "access denied" if the name already exists: nobody can squat on it.
    let shown = server.path.clone();
    server.next = server.create_instance(true).map_err(|e| {
        if e.raw_os_error() == Some(5) || e.raw_os_error() == Some(231) {
            io::Error::new(io::ErrorKind::AddrInUse, format!("{shown} is already in use (another API server running?)"))
        } else {
            e
        }
    })?;
    Ok(Box::new(server))
}

impl Listener for PipeServer {
    fn accept(&mut self, timeout: Duration) -> io::Result<Option<Box<dyn Stream>>> {
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: self.event };
        // SAFETY: ov outlives the operation.
        let r = unsafe {
            ResetEvent(self.event);
            ConnectNamedPipe(self.next, &mut ov)
        };
        // A client that connected before this call: the pipe is ready.
        let connected = r == 0 && unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if !connected {
            match finish(self.next, &mut ov, r, timeout) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(None),
                Err(e) => {
                    // E.g. a client that connected and left again before we got here
                    // (ERROR_NO_DATA): the instance is useless now. Replace it, so that
                    // one broken instance cannot make every later accept fail.
                    let fresh = self.create_instance(false)?;
                    // SAFETY: the old instance is ours and unused.
                    unsafe { CloseHandle(std::mem::replace(&mut self.next, fresh)) };
                    return if e.raw_os_error() == Some(ERROR_NO_DATA as i32) { Ok(None) } else { Err(e) };
                }
            }
        }
        // Ready the next instance before handing this one out, so that clients never see "no pipe".
        let ready = self.next;
        self.next = self.create_instance(false)?;
        Ok(Some(Box::new(PipeStream::new(ready)?)))
    }

    fn endpoint(&self) -> String {
        self.path.clone()
    }
}

/// Connects as a client. The server must run as the same user (checked
/// via its process token) and cannot impersonate us.
pub fn connect(endpoint: &str, timeout: Duration) -> io::Result<Box<dyn Stream>> {
    let path = pipe_path(endpoint);
    let deadline = Instant::now() + timeout;
    let file = loop {
        let r = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&path);
        match r {
            Ok(f) => break f,
            Err(e) if Instant::now() < deadline && e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    };
    let h = file.into_raw_handle();
    let stream = PipeStream::new(h)?;
    let mut pid = 0u32;
    // SAFETY: h is a pipe handle.
    if unsafe { GetNamedPipeServerProcessId(h, &mut pid) } == 0 {
        return Err(last_error());
    }
    let server = process_user_sid(pid).map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("cannot verify the server process: {e}")))?;
    if server != current_user_sid()? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the pipe is served by another user"));
    }
    Ok(Box::new(stream))
}
