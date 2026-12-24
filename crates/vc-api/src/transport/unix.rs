//! Unix socket in `$XDG_RUNTIME_DIR/virtualcraft` (mode 0600, directory
//! 0700). The peer's uid is checked on every connection.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Listener, Stream};

fn uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

pub fn default_endpoint() -> String {
    let dir = match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("virtualcraft"),
        None => PathBuf::from(format!("/tmp/virtualcraft-{}", uid())),
    };
    dir.join("api.sock").to_string_lossy().into_owned()
}

/// The directory must belong to us and be closed to everyone else.
fn check_dir(dir: &Path) -> io::Result<()> {
    // symlink_metadata: a symlink planted at the path is not a directory of ours.
    let m = std::fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != uid() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not a directory of the current user", dir.display())));
    }
    if m.mode() & 0o077 != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} must not be accessible to other users (mode 0700)", dir.display())));
    }
    Ok(())
}

fn prepare_dir(dir: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        Err(e) => return Err(e),
    }
    check_dir(dir)
}

fn peer_uid(s: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred/len are valid for SO_PEERCRED.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

struct UnixServer {
    listener: UnixListener,
    path: PathBuf,
}

/// (`_allow_elevated` matters on Windows only.)
pub fn listen(endpoint: &str, _allow_elevated: bool) -> io::Result<Box<dyn Listener>> {
    let path = PathBuf::from(endpoint);
    let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "endpoint has no directory"))?;
    prepare_dir(dir)?;
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        if !m.file_type().is_socket() || m.uid() != uid() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} exists and is not our socket", path.display())));
        }
        // A live server owns it; a dead one left the file behind.
        if UnixStream::connect(&path).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "the API server is already running"));
        }
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(UnixServer { listener, path }))
}

impl Drop for UnixServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Listener for UnixServer {
    fn accept(&mut self, timeout: Duration) -> io::Result<Option<Box<dyn Stream>>> {
        let mut pfd = libc::pollfd { fd: self.listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
        if n <= 0 {
            return Ok(None);
        }
        match self.listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                if peer_uid(&s)? != uid() {
                    return Ok(None);
                }
                Ok(Some(Box::new(UnixConn(s))))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn endpoint(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

struct UnixConn(UnixStream);

impl Stream for UnixConn {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match (&self.0).read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            r => r,
        }
    }

    fn write_all(&self, data: &[u8], timeout: Duration) -> io::Result<()> {
        self.0.set_write_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        match (&self.0).write_all(data) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            r => r,
        }
    }

    fn close(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// Connects as a client; refuses a socket that is not ours.
pub fn connect(endpoint: &str, timeout: Duration) -> io::Result<Box<dyn Stream>> {
    let path = Path::new(endpoint);
    if let Some(dir) = path.parent() {
        check_dir(dir)?;
    }
    let deadline = std::time::Instant::now() + timeout;
    let s = loop {
        match UnixStream::connect(path) {
            Ok(s) => break s,
            Err(e) if std::time::Instant::now() < deadline && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    };
    if peer_uid(&s)? != uid() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the server belongs to another user"));
    }
    Ok(Box::new(UnixConn(s)))
}
