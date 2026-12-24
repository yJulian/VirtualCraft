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

/// Makes the standard handles non-inheritable. A process started with
/// piped output passes those pipes on to every child that inherits "all
/// inheritable handles" (Rust's `Command` does); a VMM started by the server
/// would then keep the caller's pipe open for as long as it runs. Children
/// that get explicit stdio (as VM processes do) are not affected.
pub fn protect_std_handles() {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(which: u32) -> *mut c_void;
            fn SetHandleInformation(h: *mut c_void, mask: u32, flags: u32) -> i32;
        }
        const HANDLE_FLAG_INHERIT: u32 = 1;
        // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
        for which in [-10i32 as u32, -11i32 as u32, -12i32 as u32] {
            // SAFETY: plain calls; invalid or missing handles just fail.
            unsafe {
                let h = GetStdHandle(which);
                if !h.is_null() && h as isize != -1 {
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
                }
            }
        }
    }
}
