//! What the VM process does when Windows shuts down or the user signs out
//! (`startup.on_host_shutdown` in `vm.toml`).
//!
//! VM processes outlive the GUI, so the VMM itself listens: a hidden
//! top-level window (message-only windows get no session messages) receives
//! `WM_QUERYENDSESSION` / `WM_ENDSESSION`.
//!
//! * `WM_QUERYENDSESSION`: if an action is configured, register a shutdown
//!   block reason (Windows shows "Saving the state of VM ..." and waits for
//!   the process instead of killing it after a few seconds) and agree.
//! * `WM_ENDSESSION(TRUE)`: the session really ends. Run the action in this
//!   handler, then drop the block reason:
//!   - `save`: pause the VM, take a live snapshot (memory + devices + disks)
//!     and mark it as the state the next start resumes from (the VM stays
//!     paused until the process exits, so disks and state cannot diverge);
//!   - `shutdown`: ACPI power button, wait for the guest (90 s), then power off.
//!   Without a VHDX-only bundle `save` falls back to `shutdown`.
//! * `WM_ENDSESSION(FALSE)`: another program vetoed; drop the block reason.
//!
//! Not verifiable without actually shutting Windows down; the action itself
//! ([`run_action`]) is also reachable from the monitor command `vc-host-shutdown`
//! (`{"action": "save" | "shutdown"}`) for testing.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use vc_core::autosnap::{self, Reason};
use vc_core::config::HostShutdown;
use vc_core::{snapshot, VmBundle};

use crate::vm::{RunState, StopReason};
use crate::vmm::{CurrentVm, LiveVm};

/// How long a guest may take to shut down before it is powered off.
const GUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(90);

struct Ctx {
    current: CurrentVm,
    quit: Arc<AtomicBool>,
    bundle: PathBuf,
}

static CTX: OnceLock<Ctx> = OnceLock::new();

/// Starts the listener thread. Does nothing useful for VMs without the setting
/// (the policy is read when the session ends, so GUI changes apply to a
/// running VM).
pub fn spawn(current: CurrentVm, quit: Arc<AtomicBool>, bundle: PathBuf) {
    if CTX.set(Ctx { current, quit, bundle }).is_err() {
        return;
    }
    let _ = std::thread::Builder::new().name("host-shutdown".into()).spawn(|| {
        if let Err(e) = message_loop() {
            eprintln!("Host shutdown handling is not available: {e:#}");
        }
    });
}

/// Performs `action` on the running VM now; returns when the VM is stopped
/// (or, for `Nothing`, immediately).
pub fn run_action(action: HostShutdown) -> Result<()> {
    let ctx = CTX.get().ok_or_else(|| anyhow::anyhow!("not initialised"))?;
    let Some(vm) = ctx.current.lock().unwrap().clone() else { return Ok(()) };
    let bundle = VmBundle::open(&ctx.bundle)?;
    let action = match action {
        HostShutdown::Save if !snapshot::supported(&bundle) => {
            eprintln!("Cannot save the state (needs writable VHDX disks inside the bundle): shutting the guest down instead");
            HostShutdown::Shutdown
        }
        a => a,
    };
    match action {
        HostShutdown::Nothing => {}
        HostShutdown::Save => {
            let t = Instant::now();
            vm.pause_sync()?;
            let name = autosnap::snapshot_name(Reason::HostShutdown, chrono::Utc::now());
            let s = snapshot::create_live(&bundle, &name, &mut LiveVm(&vm))?;
            snapshot::mark_auto(&bundle, s.id)?;
            snapshot::set_resume(&bundle, s.id)?;
            eprintln!("State saved for Windows shutdown in {:.1} s", t.elapsed().as_secs_f64());
            ctx.quit.store(true, Ordering::SeqCst);
            vm.stop(StopReason::HostQuit);
        }
        HostShutdown::Shutdown => {
            vm.request_shutdown();
            let deadline = Instant::now() + GUEST_SHUTDOWN_TIMEOUT;
            while Instant::now() < deadline {
                if ctx.current.lock().unwrap().is_none() || vm.state() == RunState::Stopping {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            eprintln!("The guest did not shut down in time: powering off");
            ctx.quit.store(true, Ordering::SeqCst);
            vm.stop(StopReason::HostQuit);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- Win32

#[cfg(not(windows))]
fn message_loop() -> Result<()> {
    anyhow::bail!("only implemented for Windows hosts so far")
}

#[cfg(windows)]
use win::message_loop;

/// The hidden window that receives the session messages.
#[cfg(windows)]
mod win {
use std::ffi::c_void;

use super::*;

type Hwnd = isize;
type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassW {
    style: u32,
    wnd_proc: WndProc,
    cls_extra: i32,
    wnd_extra: i32,
    instance: isize,
    icon: isize,
    cursor: isize,
    background: isize,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: isize,
        instance: isize,
        param: *const c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn ShutdownBlockReasonCreate(hwnd: Hwnd, reason: *const u16) -> i32;
    fn ShutdownBlockReasonDestroy(hwnd: Hwnd) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn SetProcessShutdownParameters(level: u32, flags: u32) -> i32;
}

const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn configured_action() -> HostShutdown {
    CTX.get()
        .and_then(|c| VmBundle::open(&c.bundle).ok())
        .map(|b| b.config.startup.on_host_shutdown)
        .unwrap_or_default()
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_QUERYENDSESSION => {
            if configured_action() != HostShutdown::Nothing {
                let name = CTX.get().and_then(|c| VmBundle::open(&c.bundle).ok()).map(|b| b.config.name).unwrap_or_default();
                let reason = wide(&format!("VirtualCraft is looking after the virtual machine \"{name}\""));
                ShutdownBlockReasonCreate(hwnd, reason.as_ptr());
            }
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                let action = configured_action();
                if action != HostShutdown::Nothing {
                    if let Err(e) = run_action(action) {
                        eprintln!("Windows shutdown action failed: {e:#}");
                    }
                }
            }
            ShutdownBlockReasonDestroy(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub(super) fn message_loop() -> Result<()> {
    // SAFETY: plain Win32 calls; the window and its class live as long as the
    // process, the message loop runs on the thread that created the window.
    unsafe {
        // Be asked early (levels 0x100..=0x4FF are for applications, higher
        // means earlier; the default is 0x280) so there is time for the action.
        SetProcessShutdownParameters(0x4FF, 0);
        let instance = GetModuleHandleW(std::ptr::null());
        let class = wide("VirtualCraftVmmShutdown");
        let wc = WndClassW {
            style: 0,
            wnd_proc,
            cls_extra: 0,
            wnd_extra: 0,
            instance,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: std::ptr::null(),
            class_name: class.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            anyhow::bail!("RegisterClassW failed");
        }
        let title = wide("VirtualCraft VM process");
        // A top-level window that is never shown.
        let hwnd = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), 0, 0, 0, 0, 0, 0, 0, instance, std::ptr::null());
        if hwnd == 0 {
            anyhow::bail!("CreateWindowExW failed");
        }
        let mut msg: Msg = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
}
