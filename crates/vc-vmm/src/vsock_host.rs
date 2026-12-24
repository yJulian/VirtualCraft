//! The host endpoint of virtio-vsock: a named pipe of the current user.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    PIPE_UNLIMITED_INSTANCES,
};
use windows::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::virtio::vsock::{HostStream, Hub};

const PIPE_BUFFER: u32 = 64 * 1024;

/// The endpoint (the pipe goes with the process).
pub struct Endpoint;

/// Opens the endpoint and serves its clients on a thread of its own.
pub fn listen(path: &Path, hub: Arc<Hub>) -> Result<Endpoint> {
    let name = HSTRING::from(path.as_os_str());
    let security = Security::current_user()?;
    // Fails if the name exists: somebody else would get our clients.
    let mut next = create(&name, &security, true).with_context(|| format!("open {}", path.display()))?;
    std::thread::Builder::new().name("vsock-accept".into()).spawn(move || loop {
        let connected = next.connect();
        // The next instance exists before this client is served, so another
        // one does not find the pipe missing.
        let client = loop {
            match create(&name, &security, false) {
                Ok(pipe) => break std::mem::replace(&mut next, pipe),
                Err(e) => {
                    eprintln!("vsock: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        };
        match connected {
            Ok(()) => hub.client(Arc::new(client)),
            Err(e) => eprintln!("vsock: {e}"),
        }
    })?;
    Ok(Endpoint)
}

/// Access for the user of this process and nobody else.
struct Security(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is only read after it was created.
unsafe impl Send for Security {}

impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion function with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

impl Security {
    fn current_user() -> Result<Security> {
        let sids = [Some(current_sid()?), crate::sandbox::own_sid()];
        let entries: String = sids.into_iter().flatten().map(|s| format!("(A;;GA;;;{s})")).collect();
        let sddl = HSTRING::from(format!("D:P{entries}"));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sd` receives a LocalAlloc block that `Security` frees.
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut sd, None) }
            .context("access rights of the pipe")?;
        Ok(Security(sd))
    }
}

/// The user of this process as `S-1-…`.
fn current_sid() -> Result<String> {
    // SAFETY: the buffer has the size the first call asked for and is
    // aligned for TOKEN_USER; the SID points into it.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = Owned(token);
        let mut len = 0;
        let _ = GetTokenInformation(token.0, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).max(std::mem::size_of::<TOKEN_USER>()).div_ceil(8)];
        GetTokenInformation(token.0, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len)?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let sid = text.to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(sid?)
    }
}

struct Owned(HANDLE);

// SAFETY: a handle may be used from any thread.
unsafe impl Send for Owned {}
unsafe impl Sync for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// One instance of the pipe. Overlapped, because a read that waits would
/// otherwise keep writes on the same handle waiting too. The messages mean
/// nothing except for the empty one, which ends a direction: pipes have no
/// other sign for that, and a byte pipe drops it if nobody is reading.
struct Pipe {
    handle: Owned,
    /// Events of the read and the write in progress.
    read: Mutex<Owned>,
    write: Mutex<Owned>,
    closed: AtomicBool,
}

fn create(name: &HSTRING, security: &Security, first: bool) -> io::Result<Pipe> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0 .0,
        bInheritHandle: false.into(),
    };
    let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: name and attributes live across the call.
    let handle = unsafe {
        CreateNamedPipeW(
            name,
            mode,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            Some(&attributes),
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    let handle = Owned(handle);
    // SAFETY: no preconditions.
    let event = || unsafe { CreateEventW(None, true, false, None) }.map(|e| Mutex::new(Owned(e))).map_err(win_error);
    Ok(Pipe { handle, read: event()?, write: event()?, closed: AtomicBool::new(false) })
}

impl Pipe {
    fn connect(&self) -> io::Result<()> {
        // SAFETY: the OVERLAPPED lives until the operation is done (`run`).
        match self.run(&self.read, |o| unsafe { ConnectNamedPipe(self.handle.0, Some(o)) }) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED.0 as i32) => Ok(()),
            r => r.map(|_| ()),
        }
    }

    /// Starts an operation and waits for its end; returns the bytes moved.
    fn run(
        &self,
        event: &Mutex<Owned>,
        start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
    ) -> io::Result<usize> {
        let event = event.lock().unwrap();
        let mut overlapped = OVERLAPPED { hEvent: event.0, ..Default::default() };
        let o: *mut OVERLAPPED = &mut overlapped;
        if let Err(e) = start(o) {
            if ![ERROR_IO_PENDING, ERROR_MORE_DATA].iter().any(|c| c.to_hresult() == e.code()) {
                return Err(win_error(e));
            }
        }
        // `close` may have come before the operation began.
        if self.closed.load(Ordering::SeqCst) {
            // SAFETY: cancels only this operation.
            let _ = unsafe { CancelIoEx(self.handle.0, Some(o)) };
        }
        let mut n = 0;
        // SAFETY: waits until the kernel no longer uses `overlapped`.
        match unsafe { GetOverlappedResult(self.handle.0, o, &mut n, true) } {
            // The message goes on with the next read.
            Err(e) if e.code() != ERROR_MORE_DATA.to_hresult() => Err(win_error(e)),
            _ => Ok(n as usize),
        }
    }
}

/// The Win32 code instead of the HRESULT around it.
fn win_error(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

impl HostStream for Pipe {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `run` returns after the kernel is done with `buf`.
        self.run(&self.read, |o| unsafe { ReadFile(self.handle.0, Some(buf), None, Some(o)) })
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        // SAFETY: as in `read`.
        self.run(&self.write, |o| unsafe { WriteFile(self.handle.0, Some(data), None, Some(o)) })
    }

    /// An empty message, read as nothing. Clients end their direction in the
    /// same way.
    fn finish_writing(&self) {
        let _ = self.write(&[]);
    }

    /// The handle itself goes with the last user of the stream. No
    /// `DisconnectNamedPipe`: it would throw away what the client has not
    /// read yet.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // SAFETY: cancels the operations in progress on our handle.
        let _ = unsafe { CancelIoEx(self.handle.0, None) };
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::System::Pipes::SetNamedPipeHandleState;

    use super::*;

    #[test]
    fn pipe_answers_and_is_not_shared() {
        let path = format!(r"\\.\pipe\virtualcraft-test-{}-vsock", std::process::id());
        let _endpoint = listen(Path::new(&path), Arc::default()).unwrap();
        assert!(listen(Path::new(&path), Arc::default()).is_err(), "the name is taken");
        for _ in 0..3 {
            let mut c = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
            c.write_all(b"HELLO\n").unwrap();
            let mut answer = Vec::new();
            // Whether std reports the end or an error, the data comes first.
            let _ = c.read_to_end(&mut answer);
            assert!(answer.starts_with(b"ERR "), "{answer:?}");
        }
        // The end of one direction, both ways.
        let security = Security::current_user().unwrap();
        let name = format!("{path}-2");
        let pipe = create(&HSTRING::from(&name), &security, true).unwrap();
        let client = std::thread::spawn(move || {
            let mut c = std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
            let mode = PIPE_READMODE_MESSAGE;
            // SAFETY: a valid handle and mode.
            unsafe { SetNamedPipeHandleState(HANDLE(c.as_raw_handle()), Some(&mode), None, None) }.unwrap();
            c.write_all(b"abcd").unwrap();
            assert_eq!(c.write(&[]).unwrap(), 0);
            let mut all = String::new();
            c.read_to_string(&mut all).unwrap(); // Ok: the pipe still exists
            c.write_all(b"after").unwrap();
            all
        });
        pipe.connect().unwrap();
        let mut buf = [0u8; 16];
        assert_eq!((pipe.read(&mut buf[..3]).unwrap(), &buf[..3]), (3, &b"abc"[..]), "part of a message");
        assert_eq!((pipe.read(&mut buf).unwrap(), buf[0]), (1, b'd'));
        assert_eq!(pipe.read(&mut buf).unwrap(), 0);
        assert_eq!(pipe.write(b"answer").unwrap(), 6);
        pipe.finish_writing();
        assert_eq!(pipe.read(&mut buf).unwrap(), 5);
        assert_eq!(client.join().unwrap(), "answer");
        assert!(pipe.read(&mut buf).is_err(), "the client is gone");
        assert!(current_sid().unwrap().starts_with("S-1-"));
    }
}
