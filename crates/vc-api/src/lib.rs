//! VirtualCraft local API: JSON-RPC 2.0 over a named pipe (Windows) or a
//! Unix socket (Linux), reachable by the current user only. See
//! `docs/api.md`.

pub mod client;
pub mod events;
pub mod jobs;
pub mod methods;
pub mod protocol;
pub mod server;
pub mod signals;
pub mod transport;

pub use client::Client;
pub use protocol::{ApiError, ErrorCode, PROTOCOL_MAJOR, PROTOCOL_MINOR};
pub use server::{Config, Server};

/// Locking that survives a panic elsewhere: everything guarded here stays
/// valid (`()`, maps and lists that are updated in single steps).
pub(crate) trait LockExt<T> {
    fn relock(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> LockExt<T> for std::sync::Mutex<T> {
    fn relock(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::LockExt;

    #[test]
    fn relock_survives_a_poisoned_mutex() {
        let m = std::sync::Arc::new(std::sync::Mutex::new(5));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison it");
        })
        .join();
        assert!(m.lock().is_err());
        assert_eq!(*m.relock(), 5);
    }
}
