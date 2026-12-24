//! Ctrl+C / termination handling for `api serve` (no dependency needed).

use std::sync::atomic::{AtomicBool, Ordering};

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// True once Ctrl+C (or SIGTERM) was received.
pub fn stop_requested() -> bool {
    REQUESTED.load(Ordering::Relaxed)
}

#[cfg(windows)]
pub fn install() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    unsafe extern "system" fn handler(_kind: u32) -> i32 {
        REQUESTED.store(true, Ordering::Relaxed);
        1
    }
    // SAFETY: registers a handler that only sets an atomic.
    unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

#[cfg(unix)]
pub fn install() {
    extern "C" fn handler(_sig: libc::c_int) {
        REQUESTED.store(true, Ordering::Relaxed);
    }
    // SAFETY: the handler only sets an atomic.
    unsafe {
        libc::signal(libc::SIGINT, handler as extern "C" fn(libc::c_int) as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
}

/// See [`vc_core::process::protect_std_handles`].
pub fn protect_std_handles() {
    vc_core::process::protect_std_handles();
}
