//! Local transport: a named pipe on Windows, a Unix socket on Linux.
//!
//! Both are reachable by the current user only. A [`Stream`] reads and
//! writes with timeouts so that no thread can hang on a stalled client.

use std::io;
use std::time::Duration;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::{connect, default_endpoint, listen};
#[cfg(windows)]
pub use windows::{connect, current_user_sid, default_endpoint, is_elevated, listen};

/// One connection. `read` returns `Ok(0)` at end of stream and an error of
/// kind `TimedOut` if nothing arrived within `timeout`.
pub trait Stream: Send + Sync {
    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    fn write_all(&self, data: &[u8], timeout: Duration) -> io::Result<()>;
    /// Ends the connection; pending reads and writes fail.
    fn close(&self);
}

/// Accepts connections.
pub trait Listener: Send {
    /// Waits up to `timeout` for a client.
    fn accept(&mut self, timeout: Duration) -> io::Result<Option<Box<dyn Stream>>>;
    /// Where clients connect (for messages).
    fn endpoint(&self) -> String;
}
