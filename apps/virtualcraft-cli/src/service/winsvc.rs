//! The Windows service: registration with the service control manager (SCM)
//! and the service entry point. Hand-written FFI like the rest of the tree.
//!
//! # Which account
//!
//! The service runs as **the user's own account** (a password is handed to
//! the SCM; never `LocalSystem`):
//!
//! * the library (`%APPDATA%`/`%LOCALAPPDATA%`/`VIRTUALCRAFT_HOME`), the
//!   DPAPI-protected TPM keys and the per-user settings belong to that user: a
//!   virtual account (`NT SERVICE\...`) or LocalService would see another,
//!   empty profile and could not unwrap the keys;
//! * WHPX needs no administrator rights;
//! * the API pipe is named after the account's SID and admits only it, so the
//!   user's GUI and CLI reach the service's API - and nothing else does;
//! * `vc-api` refuses to serve in an elevated process. A service logon of an
//!   administrator is never filtered by UAC, so the account must be a
//!   standard user; `install` says so.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use vc_core::tpmkey::Passphrase;

use super::registration::{self, DESCRIPTION, DISPLAY_NAME};
use super::stopseq::StopKind;
use super::{Host, Params, StopSignal};

type Handle = *mut c_void;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct ServiceStatusProcess {
    status: ServiceStatus,
    process_id: u32,
    service_flags: u32,
}

#[repr(C)]
struct ServiceTableEntry {
    name: *const u16,
    proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
struct QueryServiceConfig {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path: *mut u16,
    load_order_group: *mut u16,
    tag_id: u32,
    dependencies: *mut u16,
    service_start_name: *mut u16,
    display_name: *mut u16,
}

#[repr(C)]
struct ServiceDescription {
    description: *mut u16,
}

#[repr(C)]
struct ScAction {
    kind: u32,
    delay: u32,
}

#[repr(C)]
struct ServiceFailureActions {
    reset_period: u32,
    reboot_msg: *mut u16,
    command: *mut u16,
    actions: u32,
    sc_actions: *mut ScAction,
}

#[repr(C)]
struct LsaUnicodeString {
    length: u16,
    max_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct LsaObjectAttributes {
    length: u32,
    root: Handle,
    name: *mut LsaUnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn CreateServiceW(
        scm: Handle,
        name: *const u16,
        display: *const u16,
        access: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary: *const u16,
        group: *const u16,
        tag: *mut u32,
        deps: *const u16,
        account: *const u16,
        password: *const u16,
    ) -> Handle;
    fn OpenServiceW(scm: Handle, name: *const u16, access: u32) -> Handle;
    fn CloseServiceHandle(h: Handle) -> i32;
    fn DeleteService(h: Handle) -> i32;
    fn QueryServiceStatusEx(h: Handle, level: u32, buf: *mut u8, len: u32, needed: *mut u32) -> i32;
    fn QueryServiceConfigW(h: Handle, cfg: *mut QueryServiceConfig, len: u32, needed: *mut u32) -> i32;
    fn ChangeServiceConfig2W(h: Handle, level: u32, info: *const c_void) -> i32;
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32, context: *mut c_void) -> isize;
    fn SetServiceStatus(h: isize, status: *const ServiceStatus) -> i32;
    fn LogonUserW(user: *const u16, domain: *const u16, password: *const u16, logon_type: u32, provider: u32, token: *mut Handle) -> i32;
    fn LookupAccountNameW(system: *const u16, name: *const u16, sid: *mut u8, sid_len: *mut u32, domain: *mut u16, domain_len: *mut u32, usage: *mut u32) -> i32;
    fn LsaOpenPolicy(system: *mut LsaUnicodeString, attrs: *mut LsaObjectAttributes, access: u32, handle: *mut Handle) -> u32;
    fn LsaAddAccountRights(policy: Handle, sid: *mut c_void, rights: *mut LsaUnicodeString, count: u32) -> u32;
    fn LsaClose(policy: Handle) -> u32;
    fn LsaNtStatusToWinError(status: u32) -> u32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn SetStdHandle(which: u32, h: Handle) -> i32;
}

#[link(name = "secur32")]
extern "system" {
    fn GetUserNameExW(format: u32, buf: *mut u16, len: *mut u32) -> u8;
}

const SC_MANAGER_CONNECT: u32 = 0x1;
const SC_MANAGER_CREATE_SERVICE: u32 = 0x2;
const SERVICE_QUERY_CONFIG: u32 = 0x1;
const SERVICE_QUERY_STATUS: u32 = 0x4;
const DELETE: u32 = 0x10000;
const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_ERROR_NORMAL: u32 = 1;
const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
const SERVICE_CONFIG_FAILURE_ACTIONS: u32 = 2;
const SERVICE_CONFIG_PRESHUTDOWN_INFO: u32 = 7;
const SC_ACTION_RESTART: u32 = 1;
const SC_STATUS_PROCESS_INFO: u32 = 0;

const SERVICE_STOPPED: u32 = 1;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_ACCEPT_STOP: u32 = 1;
const SERVICE_ACCEPT_PRESHUTDOWN: u32 = 0x100;
const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_INTERROGATE: u32 = 4;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
const SERVICE_CONTROL_PRESHUTDOWN: u32 = 0xF;
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const LOGON32_LOGON_SERVICE: u32 = 5;
const LOGON32_PROVIDER_DEFAULT: u32 = 0;
const POLICY_CREATE_ACCOUNT: u32 = 0x10;
const POLICY_LOOKUP_NAMES: u32 = 0x800;
const NAME_SAM_COMPATIBLE: u32 = 2;
const TOKEN_QUERY: u32 = 8;
const TOKEN_ELEVATION_TYPE: u32 = 18;
const TOKEN_ELEVATION: u32 = 20;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: NUL-terminated string from the SCM.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

fn win_error(what: &str) -> anyhow::Error {
    // SAFETY: plain call.
    let code = unsafe { GetLastError() };
    explain(what, code)
}

fn explain(what: &str, code: u32) -> anyhow::Error {
    let hint = match code {
        ERROR_ACCESS_DENIED => " (run this from an elevated prompt: the service manager needs administrator rights to change services)",
        ERROR_SERVICE_EXISTS => " (the service is already installed; uninstall it first)",
        ERROR_SERVICE_DOES_NOT_EXIST => " (the service is not installed)",
        _ => "",
    };
    anyhow!("{what}: {}{hint}", std::io::Error::from_raw_os_error(code as i32))
}

/// Closes an SCM handle.
struct ScHandle(Handle);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: a handle from the SCM, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_scm(access: u32) -> Result<ScHandle> {
    // SAFETY: null machine and database: the local active database.
    let h = unsafe { OpenSCManagerW(null(), null(), access) };
    if h.is_null() {
        return Err(win_error("open the service manager"));
    }
    Ok(ScHandle(h))
}

fn open_service(scm: &ScHandle, name: &str, access: u32) -> Result<ScHandle> {
    let n = wide(name);
    // SAFETY: n is NUL-terminated.
    let h = unsafe { OpenServiceW(scm.0, n.as_ptr(), access) };
    if h.is_null() {
        return Err(win_error(&format!("open the service “{name}”")));
    }
    Ok(ScHandle(h))
}

/// `DOMAIN\user` of the current process.
fn current_account() -> Result<String> {
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: buf holds len characters.
    if unsafe { GetUserNameExW(NAME_SAM_COMPATIBLE, buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(win_error("find out the current account"));
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

/// 1 = standard user, 2 = administrator (elevated), 3 = administrator (filtered by UAC).
fn token_elevation_type() -> u32 {
    let mut token: Handle = null_mut();
    let mut t = 0u32;
    let mut len = 0u32;
    // SAFETY: plain calls; the token is closed again.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return 1;
        }
        let ok = GetTokenInformation(token, TOKEN_ELEVATION_TYPE, (&mut t as *mut u32).cast(), 4, &mut len);
        CloseHandle(token);
        if ok == 0 {
            1
        } else {
            t
        }
    }
}

/// What `install` would register (and does).
pub struct Plan {
    name: String,
    binary_path: String,
    account: String,
    /// The account was not given: it is the one running this command.
    account_is_current: bool,
}

impl Plan {
    pub fn new(exe: &Path, home: Option<&Path>, account: Option<&str>, name: &str) -> Result<Plan> {
        let binary_path = registration::windows_binary_path(exe, home, name)?;
        let (account, account_is_current) = match account {
            Some(a) => (a.to_string(), false),
            None => (current_account()?, true),
        };
        Ok(Plan { name: name.to_string(), binary_path, account, account_is_current })
    }

    pub fn describe(&self) -> String {
        let mut t = registration::windows_plan(&self.name, &self.binary_path, &self.account);
        t.push_str(
            "\nThe account must be a standard (non-administrator) user: the API refuses to serve with administrator rights, and a \
             service logon of an administrator is not filtered by UAC.\n",
        );
        t
    }

    pub fn install(&self) -> Result<()> {
        if self.account_is_current && token_elevation_type() != 1 {
            bail!(
                "{} is an administrator account. The service would run with full administrator rights, and the local API refuses \
                 to serve then (it would hand those rights to every program of this user). Install the service for a standard user: \
                 --account <DOMAIN\\user>.",
                self.account
            );
        }
        if self.account.eq_ignore_ascii_case("LocalSystem") || self.account.to_ascii_uppercase().starts_with("NT AUTHORITY\\SYSTEM") {
            bail!("the service must not run as LocalSystem");
        }
        println!("Installing the service “{}” for {}.", self.name, self.account);
        // The scm handle first: without administrator rights nothing is asked of the user.
        let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;
        let password = ask_password(&self.account)?;
        grant_logon_right(&self.account)?;
        check_logon(&self.account, &password)?;
        let (n, d, b, a) = (wide(&self.name), wide(DISPLAY_NAME), wide(&self.binary_path), wide(&self.account));
        let pw = WidePassword::new(&password);
        // SAFETY: all strings are NUL-terminated; the password buffer is wiped afterwards (WidePassword).
        let h = unsafe {
            CreateServiceW(scm.0, n.as_ptr(), d.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, b.as_ptr(), null(), null_mut(), null(), a.as_ptr(), pw.0.as_ptr())
        };
        drop(pw);
        drop(password);
        if h.is_null() {
            return Err(win_error(&format!("create the service “{}”", self.name)));
        }
        let svc = ScHandle(h);
        configure(&svc)?;
        println!("Service “{}” installed (automatic start, runs as {}).", self.name, self.account);
        println!("Start it with:  sc.exe start {}   (or restart the computer)", self.name);
        println!("It is not started now, and the autostart VMs of your library are not touched by installing.");
        Ok(())
    }
}

/// Description, pre-shutdown time and restart after a crash.
fn configure(svc: &ScHandle) -> Result<()> {
    let mut desc = wide(DESCRIPTION);
    let d = ServiceDescription { description: desc.as_mut_ptr() };
    let mut actions = [ScAction { kind: SC_ACTION_RESTART, delay: registration::RESTART_DELAY_MS }, ScAction { kind: SC_ACTION_RESTART, delay: registration::RESTART_DELAY_MS * 3 }, ScAction { kind: SC_ACTION_RESTART, delay: 60_000 }];
    let f = ServiceFailureActions { reset_period: registration::RESET_PERIOD_SECS, reboot_msg: null_mut(), command: null_mut(), actions: 3, sc_actions: actions.as_mut_ptr() };
    let timeout = registration::PRESHUTDOWN_TIMEOUT_MS;
    // SAFETY: the structures match the info levels and outlive the calls.
    unsafe {
        if ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, (&d as *const ServiceDescription).cast()) == 0 {
            return Err(win_error("set the description"));
        }
        if ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_PRESHUTDOWN_INFO, (&timeout as *const u32).cast()) == 0 {
            return Err(win_error("set the pre-shutdown timeout"));
        }
        if ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&f as *const ServiceFailureActions).cast()) == 0 {
            return Err(win_error("set the restart-on-failure actions"));
        }
    }
    Ok(())
}

/// The password as a wiped-on-drop UTF-16 buffer for the SCM.
struct WidePassword(Vec<u16>);

impl WidePassword {
    fn new(p: &str) -> Self {
        WidePassword(wide(p))
    }
}

impl Drop for WidePassword {
    fn drop(&mut self) {
        for c in self.0.iter_mut() {
            // SAFETY: volatile writes so that the wipe is not optimised away.
            unsafe { std::ptr::write_volatile(c, 0) };
        }
    }
}

/// Asks for the account's password on the terminal, without echo. It is
/// kept in memory only until the SCM has it; it is never written anywhere.
fn ask_password(account: &str) -> Result<Passphrase> {
    let p = crate::tpm::prompt_secret(&format!("Password of {account} (needed by Windows to run the service as this account)"))?;
    if p.is_empty() {
        bail!("an account without a password cannot run a service (Windows refuses the logon); set a password first");
    }
    Ok(p)
}

fn split_account(account: &str) -> (Option<String>, String) {
    match account.split_once('\\') {
        Some((d, u)) => (Some(d.to_string()), u.to_string()),
        None => (None, account.to_string()),
    }
}

/// Windows refuses to start a service whose account lacks the right to log on
/// as a service; the services console grants it implicitly, `CreateService`
/// does not.
fn grant_logon_right(account: &str) -> Result<()> {
    let name = wide(account.strip_prefix(".\\").unwrap_or(account));
    let (mut sid_len, mut dom_len, mut usage) = (0u32, 0u32, 0u32);
    // SAFETY: the first call asks for the buffer sizes.
    unsafe { LookupAccountNameW(null(), name.as_ptr(), null_mut(), &mut sid_len, null_mut(), &mut dom_len, &mut usage) };
    if sid_len == 0 {
        return Err(win_error(&format!("look up the account {account}")));
    }
    // u64 elements for alignment.
    let mut sid = vec![0u64; (sid_len as usize).div_ceil(8)];
    let mut dom = vec![0u16; dom_len as usize + 1];
    // SAFETY: buffers are as large as announced.
    if unsafe { LookupAccountNameW(null(), name.as_ptr(), sid.as_mut_ptr().cast(), &mut sid_len, dom.as_mut_ptr(), &mut dom_len, &mut usage) } == 0 {
        return Err(win_error(&format!("look up the account {account}")));
    }
    // SAFETY: zeroed attributes with the length set, as the API wants.
    unsafe {
        let mut attrs: LsaObjectAttributes = std::mem::zeroed();
        attrs.length = std::mem::size_of::<LsaObjectAttributes>() as u32;
        let mut policy: Handle = null_mut();
        let st = LsaOpenPolicy(null_mut(), &mut attrs, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, &mut policy);
        if st != 0 {
            return Err(explain("open the local security policy", LsaNtStatusToWinError(st)));
        }
        let mut right = wide("SeServiceLogonRight");
        let bytes = ((right.len() - 1) * 2) as u16;
        let mut s = LsaUnicodeString { length: bytes, max_length: bytes + 2, buffer: right.as_mut_ptr() };
        let st = LsaAddAccountRights(policy, sid.as_mut_ptr().cast(), &mut s, 1);
        LsaClose(policy);
        if st != 0 {
            return Err(explain("grant the right to log on as a service", LsaNtStatusToWinError(st)));
        }
    }
    Ok(())
}

/// Tries the logon the SCM will do at the start, so that a wrong password or a
/// missing right is found now and not at the next boot.
fn check_logon(account: &str, password: &Passphrase) -> Result<()> {
    let (domain, user) = split_account(account);
    let u = wide(&user);
    let d = domain.as_deref().map(wide);
    let pw = WidePassword::new(password);
    let mut token: Handle = null_mut();
    // SAFETY: NUL-terminated strings; the token is closed again.
    let ok = unsafe {
        LogonUserW(u.as_ptr(), d.as_ref().map_or(null(), |d| d.as_ptr()), pw.0.as_ptr(), LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &mut token)
    };
    drop(pw);
    if ok == 0 {
        return Err(win_error(&format!("log on as {account} (wrong password? Microsoft accounts need a local password too)")));
    }
    // The token the service will get: the API would refuse to serve with an elevated one, so say it now.
    let (mut elevated, mut len) = (0u32, 0u32);
    // SAFETY: the buffer is a TOKEN_ELEVATION (one u32); the token was opened above and is closed once.
    let queried = unsafe {
        let q = GetTokenInformation(token, TOKEN_ELEVATION, (&mut elevated as *mut u32).cast(), 4, &mut len);
        CloseHandle(token);
        q != 0
    };
    if !queried || elevated != 0 {
        bail!("{account} has administrator rights as a service, and the local API refuses to serve then; use a standard user account (nothing was installed)");
    }
    Ok(())
}

pub fn uninstall(name: &str) -> Result<()> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(&scm, name, DELETE | SERVICE_QUERY_STATUS)?;
    let running = query_state(&svc).is_ok_and(|s| s != SERVICE_STOPPED);
    // SAFETY: a handle with DELETE access.
    if unsafe { DeleteService(svc.0) } == 0 {
        return Err(win_error(&format!("delete the service “{name}”")));
    }
    println!("Service “{name}” deleted.");
    if running {
        println!("It is still running (nothing was stopped) and disappears when it stops: `sc.exe stop {name}` applies each VM's host-shutdown policy.");
    }
    println!("The \"Log on as a service\" right of the account was left as it is.");
    Ok(())
}

fn query_state(svc: &ScHandle) -> Result<u32> {
    Ok(query_status(svc)?.status.current_state)
}

fn query_status(svc: &ScHandle) -> Result<ServiceStatusProcess> {
    let mut s = ServiceStatusProcess { status: ServiceStatus::default(), process_id: 0, service_flags: 0 };
    let mut needed = 0u32;
    // SAFETY: the buffer is a ServiceStatusProcess.
    if unsafe { QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, (&mut s as *mut ServiceStatusProcess).cast(), std::mem::size_of::<ServiceStatusProcess>() as u32, &mut needed) } == 0 {
        return Err(win_error("query the service state"));
    }
    Ok(s)
}

pub fn status(name: &str) -> Result<()> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = match open_service(&scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) {
        Ok(s) => s,
        Err(e) if format!("{e:#}").contains("not installed") => {
            println!("Windows service “{name}”: not installed");
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let s = query_status(&svc)?;
    let state = match s.status.current_state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "starting",
        SERVICE_STOP_PENDING => "stopping",
        SERVICE_RUNNING => "running",
        _ => "other",
    };
    println!("Windows service “{name}”: {state}{}", if s.process_id != 0 { format!(" (pid {})", s.process_id) } else { String::new() });
    if s.status.win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR {
        println!("Last exit: service specific error {}", s.status.service_specific_exit_code);
    } else if s.status.win32_exit_code != 0 {
        println!("Last exit: {}", std::io::Error::from_raw_os_error(s.status.win32_exit_code as i32));
    }
    let mut needed = 0u32;
    // SAFETY: first call asks for the size.
    unsafe { QueryServiceConfigW(svc.0, null_mut(), 0, &mut needed) };
    // SAFETY: GetLastError after the call above.
    if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let cfg = buf.as_mut_ptr().cast::<QueryServiceConfig>();
        // SAFETY: buf is large enough; the strings live inside it.
        unsafe {
            if QueryServiceConfigW(svc.0, cfg, (buf.len() * 8) as u32, &mut needed) != 0 {
                println!("Account: {}", from_wide((*cfg).service_start_name));
                println!("Program: {}", from_wide((*cfg).binary_path));
                println!("Start:   {}", if (*cfg).start_type == SERVICE_AUTO_START { "automatic" } else { "other (not automatic)" });
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------ the service itself

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(1);
static STOP: OnceLock<StopSignal> = OnceLock::new();
static PARAMS: OnceLock<(String, Params)> = OnceLock::new();
static EXIT: Mutex<Option<std::result::Result<(), String>>> = Mutex::new(None);

fn set_status(state: u32, accepted: u32, wait_hint: u32, exit: u32, specific: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst);
    if h == 0 {
        return;
    }
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let st = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        win32_exit_code: exit,
        service_specific_exit_code: specific,
        check_point: if pending { CHECKPOINT.fetch_add(1, Ordering::SeqCst) } else { 0 },
        wait_hint,
    };
    // SAFETY: a status handle from RegisterServiceCtrlHandlerExW.
    unsafe { SetServiceStatus(h, &st) };
}

/// Reports progress to the SCM (checkpoints with a wait hint) so that it does not give up on us.
struct ScmHost;

impl Host for ScmHost {
    fn ready(&self, _text: &str) {
        set_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN, 0, 0, 0);
    }

    fn stopping(&self, _text: &str, within: Duration) {
        set_status(SERVICE_STOP_PENDING, 0, within.as_millis().min(u32::MAX as u128) as u32, 0, 0);
    }
}

unsafe extern "system" fn handler(control: u32, _event: u32, _data: *mut c_void, _ctx: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP => {
            if let Some(s) = STOP.get() {
                s.request(StopKind::Stop);
            }
            set_status(SERVICE_STOP_PENDING, 0, 30_000, 0, 0);
        }
        // Windows shuts down: the VMs get their policy before the rest of the system goes away.
        SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(s) = STOP.get() {
                s.request(StopKind::HostShutdown);
            }
            set_status(SERVICE_STOP_PENDING, 0, 30_000, 0, 0);
        }
        SERVICE_CONTROL_INTERROGATE => {}
        _ => {}
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some((name, params)) = PARAMS.get() else { return };
    let stop = STOP.get_or_init(StopSignal::new);
    let h = RegisterServiceCtrlHandlerExW(wide(name).as_ptr(), handler, null_mut());
    if h == 0 {
        return;
    }
    STATUS_HANDLE.store(h, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0, 30_000, 0, 0);
    // Only now: a console run (without --console) must still print its error.
    if let Ok(lib) = vc_core::Library::open_default() {
        redirect_output(lib.base_dir());
    }
    let r = std::panic::catch_unwind(|| super::serve(&ScmHost, stop, params));
    let r = match r {
        Ok(r) => r.map_err(|e| format!("{e:#}")),
        Err(_) => Err("the service panicked".to_string()),
    };
    match &r {
        Ok(()) => set_status(SERVICE_STOPPED, 0, 0, 0, 0),
        Err(e) => {
            super::log(&format!("service failed: {e}"));
            set_status(SERVICE_STOPPED, 0, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1);
        }
    }
    *EXIT.lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
}

/// Output of a service goes to a file: it has no console.
fn redirect_output(lib_dir: &Path) {
    use std::os::windows::io::IntoRawHandle;
    let path = lib_dir.join("service.log");
    // Keep one old log.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > (1 << 20)) {
        let _ = std::fs::rename(&path, lib_dir.join("service.log.old"));
    }
    if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let h = f.into_raw_handle();
        // SAFETY: the handle stays open for the life of the process.
        unsafe {
            SetStdHandle(STD_OUTPUT_HANDLE, h);
            SetStdHandle(STD_ERROR_HANDLE, h);
        }
    }
}

/// Connects to the SCM and runs [`super::serve`] as the service until it stops.
pub fn run_under_scm(name: &str, params: &Params) -> Result<()> {
    PARAMS.set((name.to_string(), Params { endpoint: params.endpoint.clone(), budget: params.budget })).map_err(|_| anyhow!("already running"))?;
    let n = wide(name);
    let table = [ServiceTableEntry { name: n.as_ptr(), proc: Some(service_main) }, ServiceTableEntry { name: null(), proc: None }];
    // SAFETY: the table is terminated by a null entry and outlives the call (which blocks until the service has stopped).
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: plain call.
        let code = unsafe { GetLastError() };
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            bail!("this is not a console program: Windows starts it as a service. To run it in the foreground use `service run --console`");
        }
        return Err(explain("connect to the service manager", code)).context("service run");
    }
    match EXIT.lock().unwrap_or_else(|p| p.into_inner()).take() {
        Some(Err(e)) => bail!("{e}"),
        _ => Ok(()),
    }
}
