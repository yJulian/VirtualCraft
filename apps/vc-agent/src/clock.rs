//! The guest's clock: after a live snapshot was restored (or after a long
//! pause) the host sends "Time_Synchronize", as to open-vm-tools, and the
//! agent steps Windows' clock to the host's time.
//!
//! Setting the clock needs a privilege that the agent in the user's session
//! normally does not have. The installation therefore also registers the
//! same program as a service (`--clock-service`, LocalSystem) that attaches
//! as its own tools application and does nothing else.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::time::Duration;

use super::{backdoor_call, log, tools_loop, Regs, MAGIC};

const CMD_GETTIMEFULL: u32 = 46;
const SERVICE_NAME: &str = "VirtualCraftClock";
/// 1601 to 1970 in 100 ns units (FILETIME epoch).
const FILETIME_UNIX: i64 = 116_444_736_000_000_000;

#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[derive(Default)]
struct SystemTime([u16; 8]);

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    service_type: u32,
    state: u32,
    accepted: u32,
    exit_code: u32,
    specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

type ServiceMain = extern "system" fn(u32, *mut *mut u16);
type HandlerEx = extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

#[repr(C)]
struct ServiceTableEntry {
    name: *const u16,
    main: Option<ServiceMain>,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemTimePreciseAsFileTime(time: *mut FileTime);
    fn FileTimeToSystemTime(time: *const FileTime, out: *mut SystemTime) -> i32;
    fn SetSystemTime(time: *const SystemTime) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: HandlerEx, context: *mut c_void) -> *mut c_void;
    fn SetServiceStatus(handle: *mut c_void, status: *const ServiceStatus) -> i32;
}

/// The host's time (µs since 1970, UTC) and the error it tolerates (µs).
fn host_time() -> Option<(i64, i64)> {
    let (eax, r) = backdoor_call(Regs { ecx: CMD_GETTIMEFULL, ..Default::default() });
    let secs = (r.esi as i64) << 32 | r.edx as i64;
    (eax == MAGIC && secs > 0).then(|| (secs * 1_000_000 + r.ebx as i64, r.ecx as i64))
}

fn guest_time() -> i64 {
    let mut t = FileTime::default();
    // SAFETY: t is a FILETIME.
    unsafe { GetSystemTimePreciseAsFileTime(&mut t) };
    (((t.high as i64) << 32 | t.low as i64) - FILETIME_UNIX) / 10
}

/// Whether a clock at `guest` is to be set to `host` (µs), by the rules of
/// open-vm-tools: a slow one beyond `max_lag`, a fast one only if `backward`.
fn needs_step(guest: i64, host: i64, max_lag: i64, backward: bool) -> bool {
    host - guest > max_lag || (backward && guest > host)
}

/// The FILETIME of `us` microseconds since 1970.
fn file_time(us: i64) -> FileTime {
    let t = (us * 10 + FILETIME_UNIX) as u64;
    FileTime { low: t as u32, high: (t >> 32) as u32 }
}

/// Handles "Time_Synchronize <0|1>" (1: also set a fast clock back).
fn synchronize(command: &str) -> String {
    let backward = command.split_whitespace().nth(1) == Some("1");
    let Some((host, max_lag)) = host_time() else { return "ERROR The host does not tell the time".into() };
    let guest = guest_time();
    if !needs_step(guest, host, max_lag, backward) {
        return "OK ".into();
    }
    let mut st = SystemTime::default();
    // SAFETY: both structures are valid; SetSystemTime enables the privilege itself.
    let ok = unsafe { FileTimeToSystemTime(&file_time(host), &mut st) != 0 && SetSystemTime(&st) != 0 };
    if !ok {
        let e = std::io::Error::last_os_error();
        log(&format!("clock {} ms off, not set: {e}", (guest - host) / 1000));
        return format!("ERROR Setting the clock failed: {e}");
    }
    log(&format!("clock set, it was {} ms off", (guest - host) / 1000));
    "OK ".into()
}

/// The command in the user's session: the service sets the clock; without it
/// (older installation) the agent tries, which works for an elevated one.
pub fn user_command(command: &str) -> String {
    std::thread::sleep(Duration::from_secs(2));
    // Once the service was here only milliseconds are left: never step back for them.
    match host_time() {
        Some((host, max_lag)) if (guest_time() - host).abs() <= max_lag => "OK ".into(),
        _ => synchronize(command),
    }
}

fn service_command(command: &str) -> String {
    match command.split_whitespace().next().unwrap_or("") {
        "reset" => "OK ATR vc-clock".into(),
        "ping" | "Capabilities_Register" => "OK ".into(),
        "Time_Synchronize" => synchronize(command),
        _ => "ERROR Unknown command".into(),
    }
}

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn report(state: u32) {
    const WIN32_OWN_PROCESS: u32 = 0x10;
    const ACCEPT_STOP_SHUTDOWN: u32 = 0x5;
    let running = state == RUNNING;
    let status = ServiceStatus {
        service_type: WIN32_OWN_PROCESS,
        state,
        accepted: if running { ACCEPT_STOP_SHUTDOWN } else { 0 },
        exit_code: 0,
        specific_exit_code: 0,
        check_point: 0,
        wait_hint: 0,
    };
    let handle = STATUS.load(Ordering::SeqCst);
    if !handle.is_null() {
        // SAFETY: the handle comes from RegisterServiceCtrlHandlerExW.
        unsafe { SetServiceStatus(handle, &status) };
    }
}

const STOPPED: u32 = 1;
const RUNNING: u32 = 4;

extern "system" fn handler(control: u32, _event: u32, _data: *mut c_void, _context: *mut c_void) -> u32 {
    const STOP_CONTROL: u32 = 1;
    const INTERROGATE: u32 = 4;
    const SHUTDOWN: u32 = 5;
    match control {
        STOP_CONTROL | SHUTDOWN => {
            STOP.store(true, Ordering::SeqCst);
            0
        }
        INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

fn service_name() -> Vec<u16> {
    SERVICE_NAME.encode_utf16().chain([0]).collect()
}

extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    // SAFETY: valid name; the handler is a static function.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(service_name().as_ptr(), handler, std::ptr::null_mut()) };
    STATUS.store(handle, Ordering::SeqCst);
    report(RUNNING);
    if super::vmware_platform() {
        tools_loop(service_command, Duration::from_secs(1), &STOP);
    } else {
        log("clock service: not running on a VirtualCraft/VMware-compatible platform");
    }
    report(STOPPED);
}

/// Runs as the Windows service `VirtualCraftClock`.
pub fn run_service() {
    let name = service_name();
    let table = [
        ServiceTableEntry { name: name.as_ptr(), main: Some(service_main) },
        ServiceTableEntry { name: std::ptr::null(), main: None },
    ];
    // SAFETY: a table ended by an empty entry that lives through the call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        log(&format!("clock service: {}", std::io::Error::last_os_error()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_like_open_vm_tools() {
        assert!(needs_step(0, 200_000, 100_000, false), "behind");
        assert!(!needs_step(0, 50_000, 100_000, true), "behind within the limit");
        assert!(!needs_step(1, 0, 100_000, false), "ahead, not allowed to step back");
        assert!(needs_step(1, 0, 100_000, true));
    }

    #[test]
    fn times_convert_to_system_time() {
        let mut st = SystemTime::default();
        // SAFETY: valid structures.
        assert_ne!(unsafe { FileTimeToSystemTime(&file_time(1_766_538_000_250_000), &mut st) }, 0);
        // 2025-12-24 01:00:00.250 UTC, a Wednesday
        assert_eq!(st.0, [2025, 12, 3, 24, 1, 0, 0, 250]);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as i64;
        assert!((guest_time() - now).abs() < 1_000_000);
    }
}
