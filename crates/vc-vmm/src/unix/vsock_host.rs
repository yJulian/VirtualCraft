//! The host endpoint of virtio-vsock: a Unix socket of the current user.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};

use crate::virtio::vsock::{HostStream, Hub};

/// The endpoint; its file disappears with it.
pub struct Endpoint {
    path: PathBuf,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The endpoint opened before the sandbox closed.
static PREPARED: Mutex<Option<(PathBuf, Result<UnixListener>)>> = Mutex::new(None);

/// Opens the endpoint for a later [`listen`]: the sandboxed VM process can
/// no longer do it, nor may it have threads before.
pub fn prepare(path: &Path) {
    *PREPARED.lock().unwrap() = Some((path.to_path_buf(), bind(path)));
}

/// Opens the endpoint and serves its clients on a thread of its own.
pub fn listen(path: &Path, hub: Arc<Hub>) -> Result<Endpoint> {
    let prepared = PREPARED.lock().unwrap().take_if(|(p, _)| p == path);
    let listener = prepared.map_or_else(|| bind(path), |(_, l)| l)?;
    let endpoint = Endpoint { path: path.to_path_buf() };
    std::thread::Builder::new().name("vsock-accept".into()).spawn(move || {
        for stream in listener.incoming() {
            match stream {
                // The permissions apply only after the socket was created,
                // and not on every file system.
                Ok(s) if same_user(&s) => hub.client(Arc::new(Client(s))),
                Ok(_) => eprintln!("vsock: refused a client of another user"),
                Err(e) => {
                    eprintln!("vsock: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(200)); // out of files?
                }
            }
        }
    })?;
    Ok(endpoint)
}

fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).context("create the socket's folder")?;
    }
    // Left over from a VM process that was killed.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).with_context(|| format!("open {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).context("restrict the socket")?;
    Ok(listener)
}

/// Whether the client belongs to the user of this process (or is root, who
/// could read the VM's memory anyway).
fn same_user(stream: &UnixStream) -> bool {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the kernel to write to.
    let r = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    // SAFETY: no preconditions.
    r == 0 && (cred.uid == unsafe { libc::geteuid() } || cred.uid == 0)
}

struct Client(UnixStream);

impl HostStream for Client {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match (&self.0).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        loop {
            match (&self.0).write(data) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }

    fn finish_writing(&self) {
        let _ = self.0.shutdown(Shutdown::Write);
    }

    fn close(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_is_private_and_answers() {
        let dir = std::env::temp_dir().join(format!("vc-vsock-{}", std::process::id()));
        let path = dir.join("test.vsock");
        for _ in 0..2 {
            // The second time over a file left behind.
            let endpoint = listen(&path, Arc::default()).unwrap();
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path), mode(&dir)), (0o600, 0o700));
            let mut c = UnixStream::connect(&path).unwrap();
            c.write_all(b"HELLO\n").unwrap();
            let mut answer = String::new();
            c.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("ERR "));
            std::mem::forget(endpoint);
        }
        drop(Endpoint { path: path.clone() });
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
