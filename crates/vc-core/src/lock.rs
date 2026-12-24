//! Advisory exclusive file locks that the operating system drops with the
//! process (also when it crashes): no stale lock files.
//!
//! Windows: the file is opened without sharing. Unix: `flock`. The handle is
//! not inherited by child processes (std opens files close-on-exec / not
//! inheritable), so a VM process started while a lock is held does not keep it.

use std::fs::{self, File};
use std::path::Path;

/// Takes the lock on `path` (created if missing); `Ok(None)` if somebody else holds it.
/// The lock lasts as long as the returned file is open.
#[cfg(windows)]
pub fn try_lock(path: &Path) -> std::io::Result<Option<File>> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match fs::OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
pub fn try_lock(path: &Path) -> std::io::Result<Option<File>> {
    use std::os::fd::AsRawFd;
    let f = fs::OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    // SAFETY: plain system call on a descriptor we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(f));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_is_refused_until_the_first_is_dropped() {
        let dir = std::env::temp_dir().join(format!("vc-lock-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.lock");
        let first = try_lock(&path).unwrap().expect("free");
        assert!(try_lock(&path).unwrap().is_none());
        drop(first);
        assert!(try_lock(&path).unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}
