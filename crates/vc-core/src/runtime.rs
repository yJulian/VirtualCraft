//! Launching and controlling VM processes (shared by all backends).
//!
//! A running VM is described by `<bundle>/.runtime/runtime.json`. Any
//! VirtualCraft process (GUI or CLI) can use it to query and control the VM.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::{DisplaySession, Frame, InputEvent, RuntimeSummary, VmState};
use crate::bundle::VmBundle;
use crate::config::BackendKind;
use crate::framebuffer::{FrameUpdate, FramebufferReader, Rect};
use crate::process;
use crate::monitor::Monitor;

pub const RUNTIME_FILE: &str = "runtime.json";
pub const SERIAL_LOG: &str = "serial.log";
pub const PROCESS_LOG: &str = "process.log";

const CONTROL_TIMEOUT: Duration = Duration::from_millis(400);
const START_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub backend: BackendKind,
    pub pid: u32,
    /// Control connections (JSON monitor); `qmp_port` in older runtime files.
    #[serde(alias = "qmp_port")]
    pub monitor_port: u16,
    pub session_port: u16,
    pub serial_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc_port: Option<u16>,
    pub accelerator: String,
    pub started: DateTime<Utc>,
}

/// TCP ports for a VM process (all bound to 127.0.0.1).
#[derive(Debug, Clone, Copy)]
pub struct Ports {
    pub monitor: u16,
    pub session: u16,
    pub serial: u16,
    pub vnc: Option<u16>,
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

impl Ports {
    pub fn allocate(with_vnc: bool) -> Result<Self> {
        let vnc = if with_vnc {
            Some(
                (5900..6100)
                    .find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok())
                    .context("no free VNC port")?,
            )
        } else {
            None
        };
        Ok(Ports {
            monitor: free_port()?,
            session: free_port()?,
            serial: free_port()?,
            vnc,
        })
    }
}

/// Picks the port of a VM's own VNC server: the configured one (must be
/// free) or the first free one from 5900 on, tested on the listen address.
pub fn pick_vnc_port(vnc: &crate::config::Vnc) -> Result<u16> {
    let addr = vnc.listen_addr().to_string();
    let free = |p: u16| TcpListener::bind((addr.as_str(), p)).is_ok();
    if vnc.port != 0 {
        if !free(vnc.port) {
            bail!("VNC port {} on {addr} is already in use", vnc.port);
        }
        return Ok(vnc.port);
    }
    (5900..6100).find(|p| free(*p)).context("no free VNC port")
}

pub fn serial_log_path(vm: &VmBundle) -> PathBuf {
    vm.runtime_dir().join(SERIAL_LOG)
}

/// Where programs of the user connect to the guest's vsock ports while the VM
/// runs: a named pipe on Windows, otherwise a Unix socket in the user's own
/// runtime directory (bundles may lie on file systems without sockets).
pub fn vsock_endpoint(vm: &VmBundle) -> PathBuf {
    if cfg!(windows) {
        return PathBuf::from(format!(r"\\.\pipe\virtualcraft-{}-vsock", vm.config.id));
    }
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir()) {
        Some(dir) => dir.join("virtualcraft").join(format!("{}.vsock", vm.config.id)),
        None => vm.runtime_dir().join("vsock.sock"),
    }
}

pub fn process_log_path(vm: &VmBundle) -> PathBuf {
    vm.runtime_dir().join(PROCESS_LOG)
}

fn runtime_file(vm: &VmBundle) -> PathBuf {
    vm.runtime_dir().join(RUNTIME_FILE)
}

pub fn load(vm: &VmBundle) -> Option<RuntimeInfo> {
    let text = fs::read_to_string(runtime_file(vm)).ok()?;
    serde_json::from_str(&text).ok()
}

fn cleanup(vm: &VmBundle) {
    let _ = fs::remove_file(runtime_file(vm));
}

/// Returns the last `max` bytes of a text file.
pub fn tail(path: &Path, max: u64) -> String {
    let Ok(mut f) = File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(max)));
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// What a backend wants to execute.
pub struct Launch {
    pub backend: BackendKind,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub ports: Ports,
    pub accelerator: String,
    /// Start with administrator rights (UAC prompt). The program gets
    /// `--log <process.log>` appended, since it cannot inherit our handles.
    pub elevated: bool,
    /// How long the process may take until its monitor answers.
    pub start_timeout: Option<Duration>,
    /// Secrets for the process, passed through a pipe to its standard input
    /// (never on the command line or in the environment).
    pub stdin: Option<zeroize::Zeroizing<String>>,
}

enum Spawned {
    Child(std::process::Child),
    Elevated(u32),
}

impl Spawned {
    fn id(&self) -> u32 {
        match self {
            Spawned::Child(c) => c.id(),
            Spawned::Elevated(pid) => *pid,
        }
    }

    /// A long-running launcher (the service, the API server) is the parent of the VM process: collect its
    /// exit status when it ends, or it stays a zombie that looks alive to `process_alive` (Linux).
    fn reap_when_done(self) {
        if let Spawned::Child(mut c) = self {
            let _ = std::thread::Builder::new().name("vm-reaper".into()).spawn(move || drop(c.wait()));
        }
    }

    /// Exit status text if the process has ended.
    fn exited(&mut self) -> Result<Option<String>> {
        Ok(match self {
            Spawned::Child(c) => c.try_wait()?.map(|s| s.to_string()),
            Spawned::Elevated(pid) => (!process::process_alive(*pid)).then(|| "exited".to_string()),
        })
    }

    fn kill(&mut self) {
        match self {
            Spawned::Child(c) => drop(c.kill()),
            Spawned::Elevated(pid) => drop(process::kill_process(*pid)),
        }
    }
}

/// Held while a VM is being started (see [`launch`]); the operating system
/// drops it with the process.
struct StartLock(#[allow(dead_code)] File);

impl StartLock {
    fn acquire(vm: &VmBundle) -> Result<StartLock> {
        let path = vm.runtime_dir().join("start.lock");
        // A start takes at most START_TIMEOUT (or the backend's own limit); wait longer than that.
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            match crate::lock::try_lock(&path) {
                Ok(Some(f)) => return Ok(StartLock(f)),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
                Ok(None) => bail!("“{}” is being started by another process", vm.config.name),
                Err(e) => return Err(e).with_context(|| format!("lock {}", path.display())),
            }
        }
    }
}

/// Spawns the VM process detached from the caller and waits for its monitor.
pub fn launch(vm: &VmBundle, launch: Launch) -> Result<()> {
    crate::template::check_startable(vm)?;
    fs::create_dir_all(vm.runtime_dir())?;
    // Two starters at once (service, sign-in entry, GUI, API) must not both
    // find the VM stopped and start it: one holds the lock from the check to
    // the moment the VM process answers, the other then sees it running.
    let _start = StartLock::acquire(vm)?;
    if state(vm).is_active() {
        bail!("“{}” is already running", vm.config.name);
    }
    crate::guestcrash::clear(vm);
    let log_path = process_log_path(vm);
    let log = File::create(&log_path)?;
    if launch.elevated && launch.stdin.is_some() {
        bail!("secrets cannot be passed to an elevated VM process");
    }
    let mut child = if launch.elevated {
        drop(log);
        let mut args = launch.args.clone();
        args.push("--log".into());
        args.push(log_path.clone().into_os_string());
        let pid = process::spawn_elevated(&launch.program, &args, &vm.root).map_err(|e| {
            if e.raw_os_error() == Some(1223) {
                anyhow::anyhow!("Start aborted: administrator rights were not granted")
            } else {
                anyhow::Error::new(e).context(format!("start {} with administrator rights", launch.program.display()))
            }
        })?;
        Spawned::Elevated(pid)
    } else {
        let mut cmd = Command::new(&launch.program);
        cmd.args(&launch.args)
            .current_dir(&vm.root)
            .stdin(if launch.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(log.try_clone()?)
            .stderr(log);
        process::detach(&mut cmd);
        process::keep_stdio_private();
        let mut child = cmd.spawn().with_context(|| format!("start {}", launch.program.display()))?;
        if let (Some(secret), Some(mut pipe)) = (&launch.stdin, child.stdin.take()) {
            use std::io::Write;
            // A process that ended already is reported below, with its log.
            let _ = pipe.write_all(secret.as_bytes());
        }
        Spawned::Child(child)
    };

    let info = RuntimeInfo {
        backend: launch.backend,
        pid: child.id(),
        monitor_port: launch.ports.monitor,
        session_port: launch.ports.session,
        serial_port: launch.ports.serial,
        vnc_port: launch.ports.vnc,
        accelerator: launch.accelerator,
        started: Utc::now(),
    };
    fs::write(runtime_file(vm), serde_json::to_string_pretty(&info)?)?;

    let deadline = Instant::now() + launch.start_timeout.unwrap_or(START_TIMEOUT);
    loop {
        if let Some(status) = child.exited()? {
            cleanup(vm);
            bail!(
                "VM process exited ({status}):\n{}",
                tail(&log_path, 4096).trim()
            );
        }
        if Monitor::connect(info.monitor_port, Duration::from_millis(200)).is_ok() {
            child.reap_when_done();
            return Ok(());
        }
        if Instant::now() > deadline {
            child.kill();
            cleanup(vm);
            bail!("VM process is not responding:\n{}", tail(&log_path, 4096).trim());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn state(vm: &VmBundle) -> VmState {
    let Some(info) = load(vm) else { return VmState::Stopped };
    match Monitor::connect(info.monitor_port, CONTROL_TIMEOUT)
        .and_then(|mut q| q.execute("query-status", None))
    {
        Ok(status) => match status.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "running" => VmState::Running,
            "paused" | "suspended" => VmState::Paused,
            "prelaunch" | "inmigrate" => VmState::Starting,
            "shutdown" => VmState::Stopped,
            other => VmState::Error(other.to_string()),
        },
        Err(_) if process::process_alive(info.pid) => {
            if Utc::now() - info.started < chrono::Duration::seconds(20) {
                VmState::Starting
            } else {
                VmState::Unknown("Monitor is not responding".into())
            }
        }
        Err(_) => {
            cleanup(vm);
            VmState::Stopped
        }
    }
}

pub fn summary(vm: &VmBundle) -> Option<RuntimeSummary> {
    let info = load(vm)?;
    Some(RuntimeSummary {
        backend: info.backend,
        pid: info.pid,
        accelerator: info.accelerator,
        started: info.started,
        serial: format!("127.0.0.1:{}", info.serial_port),
        vnc: info.vnc_port.map(|p| {
            // Only the native VMM's own server can listen elsewhere.
            let host = if info.backend == BackendKind::Native { vm.config.vnc.listen_addr() } else { "127.0.0.1" };
            format!("{host}:{p}")
        }),
    })
}

fn control(vm: &VmBundle) -> Result<Monitor> {
    let info = load(vm).with_context(|| format!("“{}” is not running", vm.config.name))?;
    Monitor::connect(info.monitor_port, CONTROL_TIMEOUT)
}

/// Asks the guest to shut down (ACPI power button / Ctrl+Alt+Del).
pub fn shutdown(vm: &VmBundle) -> Result<()> {
    control(vm)?.execute("system_powerdown", None).map(drop)
}

/// Hard power off.
pub fn power_off(vm: &VmBundle) -> Result<()> {
    let Some(info) = load(vm) else { return Ok(()) };
    if let Ok(mut q) = Monitor::connect(info.monitor_port, CONTROL_TIMEOUT) {
        let _ = q.execute("quit", None);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while process::process_alive(info.pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if process::process_alive(info.pid) {
        process::kill_process(info.pid);
    }
    cleanup(vm);
    Ok(())
}

pub fn pause(vm: &VmBundle) -> Result<()> {
    control(vm)?.execute("stop", None).map(drop)
}

pub fn resume(vm: &VmBundle) -> Result<()> {
    control(vm)?.execute("cont", None).map(drop)
}

/// Asks the guest of a running VM to shrink to `bytes` of memory (monitor command `balloon`).
pub fn set_balloon(vm: &VmBundle, bytes: u64) -> Result<()> {
    control(vm)?.execute("balloon", Some(json!({ "value": bytes }))).map(drop)
}

/// Balloon figures of a running native VM (the `balloon` part of `vc-stats`).
pub fn balloon_info(vm: &VmBundle) -> Result<crate::stats::BalloonInfo> {
    let reply = control(vm)?.execute("vc-stats", None)?;
    Ok(crate::stats::VmCounters::from_json(&reply)?.balloon.context("the VM has no balloon device")?)
}

/// Takes a live snapshot of a running VM through its VM process (native
/// backend: memory and device state included); returns the snapshot ID.
pub fn live_snapshot(vm: &VmBundle, name: &str) -> Result<String> {
    let info = load(vm).with_context(|| format!("“{}” is not running", vm.config.name))?;
    if info.backend != BackendKind::Native {
        bail!(
            "Snapshots of a running VM need the native backend – shut “{}” down first",
            vm.config.name
        );
    }
    let mut q = control(vm)?;
    // Writing the memory of a large VM takes a while.
    q.set_timeout(Duration::from_secs(900))?;
    let reply = q.execute("vc-snapshot", Some(json!({ "name": name })))?;
    reply.get("id").and_then(|v| v.as_str()).map(str::to_string).context("VM process sent no snapshot ID")
}

pub fn reset(vm: &VmBundle) -> Result<()> {
    control(vm)?.execute("system_reset", None).map(drop)
}

/// The layers of the VM process's sandbox, as it reports them itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub mode: String,
    #[serde(default)]
    pub layers: Vec<SandboxLayer>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLayer {
    pub name: String,
    pub active: bool,
    /// What it does, or why it is missing.
    pub detail: String,
}

impl SandboxLayer {
    /// `on` describes the active layer, `off` the missing one.
    pub fn new(name: &str, active: bool, on: impl Into<String>, off: impl Into<String>) -> Self {
        SandboxLayer { name: name.into(), active, detail: if active { on.into() } else { off.into() } }
    }

    pub fn off(name: &str, why: impl Into<String>) -> Self {
        SandboxLayer { name: name.into(), active: false, detail: why.into() }
    }
}

impl SandboxStatus {
    /// One line: the active layers, then the missing ones.
    pub fn describe(&self) -> String {
        let list = |active: bool| {
            let l: Vec<_> = self.layers.iter().filter(|l| l.active == active).map(|l| format!("{} ({})", l.name, l.detail)).collect();
            l.join(", ")
        };
        match (list(true), list(false)) {
            (on, off) if on.is_empty() && off.is_empty() => "off".into(),
            (on, off) if on.is_empty() => format!("none; missing: {off}"),
            (on, off) if off.is_empty() => on,
            (on, off) => format!("{on}; missing: {off}"),
        }
    }
}

/// Asks a running VM which layers of its sandbox are active (`None`: not
/// running, or a backend without one).
pub fn sandbox_status(vm: &VmBundle) -> Option<SandboxStatus> {
    let status = control(vm).ok()?.execute("query-status", None).ok()?;
    serde_json::from_value(status.get("sandbox")?.clone()).ok()
}

/// Saves a screenshot (`.png` or `.ppm`).
pub fn screenshot(vm: &VmBundle, path: &Path) -> Result<()> {
    screenshot_screen(vm, 0, path)
}

/// [`screenshot`] of monitor `screen`.
pub fn screenshot_screen(vm: &VmBundle, screen: usize, path: &Path) -> Result<()> {
    let abs = std::path::absolute(path)?;
    let png = abs
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("png"));
    // The VM process may only write into its own folders.
    let tmp = vm.runtime_dir().join(format!("screenshot-{}-{screen}.tmp", std::process::id()));
    let mut args = json!({ "filename": tmp.to_string_lossy() });
    if png {
        args["format"] = json!("png");
    }
    if screen > 0 {
        args["screen"] = json!(screen);
    }
    let mut q = control(vm)?;
    q.set_timeout(Duration::from_secs(10))?;
    let result = q
        .execute("screendump", Some(args))
        .and_then(|_| fs::copy(&tmp, &abs).map(drop).with_context(|| format!("write {}", abs.display())));
    let _ = fs::remove_file(&tmp);
    result
}

/// Lists the files being dropped into the guest: the supervisor of the VM
/// process lets it read these while the list exists. Lies where the VM
/// process cannot write; `.tmp` keeps it out of packages.
const DROP_LIST: &str = "dropped-files.tmp";

pub fn drop_list_path(root: &Path) -> PathBuf {
    root.join(DROP_LIST)
}

/// The files and folders of the current drop (see [`DropLink`]).
pub fn dropped_files(root: &Path) -> Vec<PathBuf> {
    let text = fs::read_to_string(drop_list_path(root)).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

/// Sets the list; empty removes it.
pub fn set_dropped_files(root: &Path, files: &[PathBuf]) -> std::io::Result<()> {
    let path = drop_list_path(root);
    if files.is_empty() {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    fs::write(path, serde_json::to_string(files)?)
}

/// Inserts an ISO into the VM's first CD/DVD drive (`None` ejects) and keeps
/// it as `boot.iso`, so the choice survives a restart. Returns a short
/// description of what happened. Without a running VM only the config changes;
/// a running VM without a CD/DVD drive gets the ISO at its next start.
pub fn change_media(vm: &VmBundle, iso: Option<&Path>) -> Result<String> {
    let mut vm = VmBundle::open(&vm.root)?;
    let live = match load(&vm) {
        Some(info) if info.backend != BackendKind::Native => {
            bail!("Changing the CD/DVD of a running VM needs the native backend – shut “{}” down first", vm.config.name)
        }
        Some(_) => true,
        None => false,
    };
    let abs = iso.map(std::path::absolute).transpose()?;
    let mut note = None;
    let mut monitor = live.then(|| control(&vm)).transpose()?;
    // The config first: it is what allows the VM process to open the image.
    let before = std::mem::replace(&mut vm.config.boot.iso, abs.clone());
    vm.save()?;
    if let Some(q) = &mut monitor {
        q.set_timeout(Duration::from_secs(5))?;
        let args = json!({ "drive": 0, "path": abs.as_ref().map(|p| p.to_string_lossy().into_owned()) });
        if let Err(e) = q.execute("vc-media", Some(args)) {
            if !format!("{e:#}").contains("no such CD/DVD drive") {
                vm.config.boot.iso = before;
                vm.save()?;
                return Err(e);
            }
            note = Some("The VM has no CD/DVD drive yet; the image is used at the next start");
        }
    }
    Ok(match (iso, note) {
        (_, Some(n)) => n.to_string(),
        (Some(p), _) => format!("Inserted {}", p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())),
        (None, _) => "Ejected the CD/DVD".to_string(),
    })
}

/// A USB device of the host as reported by the VMM (`vc-usb-list`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsbHostDevice {
    pub vendor: u16,
    pub product: u16,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub description: String,
    /// Attached to this VM right now.
    #[serde(default)]
    pub attached: bool,
}

impl UsbHostDevice {
    pub fn id_label(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor, self.product)
    }
}

/// Host USB devices and the attach state; `error` explains why the list is
/// empty (UsbDk missing, VM without a USB controller, ...).
#[derive(Debug, Clone, Default)]
pub struct UsbList {
    pub devices: Vec<UsbHostDevice>,
    pub error: Option<String>,
}

/// Where UsbDk (the host driver used for USB passthrough) comes from.
pub const USBDK_DOWNLOAD_URL: &str = "https://github.com/daynix/UsbDk/releases";

/// Lists the host's USB devices through the running VM's VMM.
pub fn usb_list(vm: &VmBundle) -> Result<UsbList> {
    let mut q = control(vm)?;
    q.set_timeout(Duration::from_secs(5))?;
    let r = q.execute("vc-usb-list", None)?;
    let devices = serde_json::from_value(r["devices"].clone()).unwrap_or_default();
    Ok(UsbList { devices, error: r["error"].as_str().map(str::to_string) })
}

fn usb_args(vendor: u16, product: u16, serial: Option<&str>) -> serde_json::Value {
    let mut args = json!({ "vendor": vendor, "product": product });
    if let Some(s) = serial {
        args["serial"] = json!(s);
    }
    args
}

/// Passes a host USB device to the running VM.
pub fn usb_attach(vm: &VmBundle, vendor: u16, product: u16, serial: Option<&str>) -> Result<()> {
    let mut q = control(vm)?;
    q.set_timeout(Duration::from_secs(10))?;
    q.execute("vc-usb-attach", Some(usb_args(vendor, product, serial))).map(drop)
}

/// Gives a device back to the host.
pub fn usb_detach(vm: &VmBundle, vendor: u16, product: u16, serial: Option<&str>) -> Result<()> {
    let mut q = control(vm)?;
    q.set_timeout(Duration::from_secs(10))?;
    q.execute("vc-usb-detach", Some(usb_args(vendor, product, serial))).map(drop)
}

/// Adds (`on`) or removes the auto-attach entry for a device in the VM's
/// configuration. The VMM picks changes up while running; a VM that was
/// started without a USB controller needs a restart for the first entry.
pub fn usb_set_auto_attach(vm: &VmBundle, vendor: u16, product: u16, serial: Option<&str>, on: bool) -> Result<()> {
    let mut vm = VmBundle::open(&vm.root)?;
    let same = |f: &crate::config::UsbFilter| f.vendor == vendor && f.product == product && f.serial.as_deref() == serial;
    vm.config.usb.retain(|f| !same(f));
    if on {
        vm.config.usb.push(crate::config::UsbFilter { vendor, product, serial: serial.map(str::to_string), auto_attach: true });
    }
    vm.save()
}
/// Connects to the guest's serial console.
pub fn open_console(vm: &VmBundle) -> Result<TcpStream> {
    let info = load(vm).with_context(|| format!("“{}” is not running", vm.config.name))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], info.serial_port));
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .context("serial console unreachable")?;
    s.set_nodelay(true)?;
    Ok(s)
}

/// Opens the long-lived display/input session of a running VM.
pub fn open_display(vm: &VmBundle) -> Result<Box<dyn DisplaySession>> {
    open_display_screen(vm, 0)
}

/// [`open_display`] for monitor `screen` of a VM with several (native
/// backend, VMware SVGA adapter): its picture, its size requests, and
/// pointer positions relative to it.
pub fn open_display_screen(vm: &VmBundle, screen: usize) -> Result<Box<dyn DisplaySession>> {
    let info = load(vm).with_context(|| format!("“{}” is not running", vm.config.name))?;
    let mut monitor = Monitor::connect(info.session_port, Duration::from_secs(2))
        .context("display session unavailable (already in use by another window?)")?;
    monitor.set_timeout(Duration::from_secs(5))?;
    let dump = vm
        .runtime_dir()
        .join(format!("screen-{}-{screen}.ppm", std::process::id()));
    // The native VMM shares its framebuffer; other backends only answer screendump.
    let args = (screen > 0).then(|| json!({ "screen": screen }));
    let reply = monitor.execute("vc-display", args);
    if screen > 0 {
        // Only the first monitor has a fallback.
        reply.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
    }
    let screens = reply.as_ref().ok().and_then(|r| r.get("screens")).and_then(|v| v.as_u64()).unwrap_or(1) as usize;
    let shared = reply
        .ok()
        .and_then(|r| r.get("section").and_then(|s| s.as_str()).map(str::to_string))
        .and_then(|name| FramebufferReader::open(&name).ok());
    let inner = MonitorDisplay { monitor, dump, last_poll: None, screen: (screen > 0).then_some(screen), screens };
    Ok(match shared {
        Some(reader) => Box::new(SharedDisplay { inner, reader, last_frame: Instant::now() }),
        None if screen == 0 => Box::new(inner),
        None => bail!("the display of monitor {} is not available", screen + 1),
    })
}

/// A VM's shared text clipboard (native backend: `vc-clipboard-get/-set` over the monitor).
pub struct ClipboardLink {
    monitor: Monitor,
}

/// The guest's clipboard text, a counter that grows when the guest changed
/// it, and whether a guest agent is there to take host text.
pub struct GuestClipboard {
    pub serial: u64,
    pub text: String,
    pub supported: bool,
    /// The guest's last change was an image (fetch it with `get_image`), not the text.
    pub image_latest: bool,
}

impl ClipboardLink {
    pub fn open(vm: &VmBundle) -> Result<Self> {
        let mut monitor = control(vm)?;
        monitor.set_timeout(Duration::from_secs(5))?;
        Ok(ClipboardLink { monitor })
    }

    pub fn get(&mut self) -> Result<GuestClipboard> {
        let r = self.monitor.execute("vc-clipboard-get", None)?;
        Ok(GuestClipboard {
            serial: r["serial"].as_u64().unwrap_or(0),
            text: r["text"].as_str().unwrap_or_default().to_string(),
            supported: r["supported"].as_bool().unwrap_or(false),
            image_latest: r["latest"].as_str() == Some("image"),
        })
    }

    /// The guest's clipboard image as a PNG file.
    pub fn get_image(&mut self) -> Result<Vec<u8>> {
        let r = self.monitor.execute("vc-clipboard-get", Some(json!({ "format": "image" })))?;
        crate::base64::decode(r["png"].as_str().unwrap_or_default()).context("clipboard image is not base64")
    }

    /// Puts an image (a PNG file) on the guest clipboard; false if the guest cannot take it yet.
    pub fn set_image(&mut self, png: &[u8]) -> Result<bool> {
        let args = json!({ "format": "image", "png": crate::base64::encode(png) });
        let r = self.monitor.execute("vc-clipboard-set", Some(args))?;
        Ok(r["supported"].as_bool().unwrap_or(false))
    }

    /// Puts text on the guest clipboard; false if the guest cannot take it yet.
    pub fn set(&mut self, text: &str) -> Result<bool> {
        let r = self.monitor.execute("vc-clipboard-set", Some(json!({ "text": text })))?;
        Ok(r["supported"].as_bool().unwrap_or(false))
    }
}

/// Dropping host files into a running guest (native backend: `vc-drop-files`
/// and `vc-drop-status` over the monitor).
pub struct DropLink {
    monitor: Monitor,
    root: PathBuf,
    /// The list for the supervisor exists.
    listed: bool,
}

impl Drop for DropLink {
    fn drop(&mut self) {
        self.unlist();
    }
}

/// How a file drop stands (`state`: idle, running, done or failed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropStatus {
    pub state: String,
    pub sent: u64,
    pub total: u64,
    pub files: u64,
    /// The reason of a failure, or a note on a finished drop.
    pub message: String,
}

impl DropStatus {
    fn parse(r: &serde_json::Value) -> Self {
        DropStatus {
            state: r["state"].as_str().unwrap_or("idle").to_string(),
            sent: r["sent"].as_u64().unwrap_or(0),
            total: r["total"].as_u64().unwrap_or(0),
            files: r["files"].as_u64().unwrap_or(0),
            message: r["message"].as_str().unwrap_or_default().to_string(),
        }
    }

    pub fn running(&self) -> bool {
        self.state == "running"
    }

    fn what(&self) -> String {
        format!("{} file{}", self.files, if self.files == 1 { "" } else { "s" })
    }

    /// Progress line of a running drop (GUI status bar and CLI).
    pub fn progress_text(&self) -> String {
        use crate::units::format_size;
        if self.total > 0 && self.sent < self.total {
            format!("Copying {} into the VM: {} of {}", self.what(), format_size(self.sent), format_size(self.total))
        } else {
            format!("Dropping {} into the VM …", self.what())
        }
    }

    /// Outcome of a finished drop: the success note or the error text.
    pub fn outcome(&self) -> std::result::Result<String, String> {
        use crate::units::format_size;
        match self.state.as_str() {
            "done" if self.message.is_empty() => Ok(format!("{} ({}) dropped into the VM", self.what(), format_size(self.total))),
            "done" => Ok(format!("{} dropped into the VM. {}", self.what(), self.message)),
            "failed" => Err(if self.message.is_empty() { "unknown error".into() } else { self.message.clone() }),
            _ => Err("the drop did not start".into()),
        }
    }
}

impl DropLink {
    pub fn open(vm: &VmBundle) -> Result<Self> {
        let mut monitor = control(vm)?;
        monitor.set_timeout(Duration::from_secs(60))?;
        Ok(DropLink { monitor, root: vm.root.clone(), listed: false })
    }

    fn unlist(&mut self) {
        if std::mem::take(&mut self.listed) {
            let _ = set_dropped_files(&self.root, &[]);
        }
    }

    /// Starts dropping `paths` (files and folders). Errors say why the guest
    /// cannot take them.
    pub fn drop_files(&mut self, paths: &[PathBuf]) -> Result<DropStatus> {
        // If this fails, the VM process says which file it cannot read.
        self.listed = set_dropped_files(&self.root, paths).is_ok();
        let args = json!({ "paths": paths.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>() });
        self.execute("vc-drop-files", Some(args))
    }

    pub fn status(&mut self) -> Result<DropStatus> {
        self.execute("vc-drop-status", None)
    }

    fn execute(&mut self, command: &str, args: Option<serde_json::Value>) -> Result<DropStatus> {
        let status = DropStatus::parse(&self.monitor.execute(command, args)?);
        if !status.running() {
            self.unlist();
        }
        Ok(status)
    }
}

/// State of the host microphone passed to the guest (`vc-audio-input`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MicState {
    /// The VM has microphone input at all (`hardware.audio_input`).
    pub available: bool,
    /// Runtime mute: the guest gets silence and the host device stays closed.
    pub muted: bool,
    /// The guest is recording right now.
    pub recording: bool,
}

impl MicState {
    pub fn parse(r: &serde_json::Value) -> Self {
        let b = |k: &str| r[k].as_bool().unwrap_or(false);
        MicState { available: b("available"), muted: b("muted"), recording: b("recording") }
    }

    /// The host capture device is open (the Windows microphone indicator is on).
    pub fn host_in_use(&self) -> bool {
        self.available && self.recording && !self.muted
    }
}

/// Reads the microphone state, or mutes/unmutes first (`muted`: `Some`).
pub fn mic_state(vm: &VmBundle, muted: Option<bool>) -> Result<MicState> {
    let mut q = control(vm)?;
    q.set_timeout(Duration::from_secs(5))?;
    let args = muted.map(|m| json!({ "muted": m }));
    Ok(MicState::parse(&q.execute("vc-audio-input", args)?))
}

/// Polls the picture with `screendump`.
struct MonitorDisplay {
    monitor: Monitor,
    dump: PathBuf,
    last_poll: Option<Instant>,
    /// The monitor shown (`None`: the first, without naming it, as backends
    /// with one monitor expect) and how many the VM has.
    screen: Option<usize>,
    screens: usize,
}

impl MonitorDisplay {
    /// `args` plus the monitor, if it is not the first.
    fn with_screen(&self, mut args: serde_json::Value) -> serde_json::Value {
        if let Some(s) = self.screen {
            args["screen"] = json!(s);
        }
        args
    }
}

const POLL_INTERVAL: Duration = Duration::from_millis(66);

impl DisplaySession for MonitorDisplay {
    fn update(&mut self, timeout: Duration) -> Result<Option<FrameUpdate>> {
        if let Some(remaining) = self.last_poll.and_then(|t| POLL_INTERVAL.checked_sub(t.elapsed())) {
            std::thread::sleep(remaining.min(timeout));
            return Ok(None);
        }
        self.last_poll = Some(Instant::now());
        let f = self.frame()?;
        Ok(Some(FrameUpdate { width: f.width, height: f.height, rect: Rect::full(f.width, f.height), rgba: f.rgba, gpu: None }))
    }

    fn frame(&mut self) -> Result<Frame> {
        let args = self.with_screen(json!({ "filename": self.dump.to_string_lossy() }));
        self.monitor.execute("screendump", Some(args))?;
        let data = fs::read(&self.dump)?;
        let _ = fs::remove_file(&self.dump);
        parse_ppm(&data)
    }

    fn send_input(&mut self, events: &[InputEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut list = Vec::new();
        for e in events {
            match e {
                InputEvent::Key { qcode, down } => list.push(json!({
                    "type": "key",
                    "data": { "down": down, "key": { "type": "qcode", "data": qcode } }
                })),
                InputEvent::MouseMove { x, y } => {
                    for (axis, v) in [("x", x), ("y", y)] {
                        let value = (v.clamp(0.0, 1.0) * 32767.0).round() as i64;
                        list.push(json!({ "type": "abs", "data": { "axis": axis, "value": value } }));
                    }
                }
                InputEvent::MouseButton { button, down } => list.push(json!({
                    "type": "btn",
                    "data": { "down": down, "button": button.wire_name() }
                })),
            }
        }
        let args = self.with_screen(json!({ "events": list }));
        self.monitor.execute("input-send-event", Some(args)).map(drop)
    }

    fn screens(&self) -> usize {
        self.screens
    }
}

impl Drop for MonitorDisplay {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.dump);
    }
}

/// Reads the native VMM's shared framebuffer; input still goes over the monitor.
struct SharedDisplay {
    inner: MonitorDisplay,
    reader: FramebufferReader,
    last_frame: Instant,
}

impl DisplaySession for SharedDisplay {
    fn update(&mut self, timeout: Duration) -> Result<Option<FrameUpdate>> {
        let update = self.reader.next(timeout);
        if update.is_some() {
            self.last_frame = Instant::now();
        } else if self.last_frame.elapsed() > Duration::from_secs(1) {
            // A still picture: make sure the VM process is still there.
            self.inner.monitor.execute("query-status", None)?;
            self.last_frame = Instant::now();
        }
        Ok(update)
    }

    fn frame(&mut self) -> Result<Frame> {
        self.inner.frame()
    }

    fn request_resolution(&mut self, width: u32, height: u32) -> Result<()> {
        let args = self.inner.with_screen(json!({ "width": width, "height": height }));
        self.inner.monitor.execute("vc-resize", Some(args)).map(drop)
    }

    fn send_input(&mut self, events: &[InputEvent]) -> Result<()> {
        self.inner.send_input(events)
    }

    fn screens(&self) -> usize {
        self.inner.screens
    }

    fn set_gpu_capable(&mut self, capable: bool) {
        self.reader.set_gpu_capable(capable);
    }

    fn set_draws_cursor(&mut self, draws: bool) {
        self.reader.set_draws_cursor(draws);
    }

    fn cursor(&mut self) -> Option<crate::framebuffer::CursorState> {
        self.reader.cursor()
    }
}

/// Parses a binary PPM (P6, maxval 255) into RGBA.
pub fn parse_ppm(data: &[u8]) -> Result<Frame> {
    let mut pos = 0;
    let mut token = || -> Result<String> {
        loop {
            while pos < data.len() && data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < data.len() && data[pos] == b'#' {
                while pos < data.len() && data[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            break;
        }
        let start = pos;
        while pos < data.len() && !data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start == pos {
            bail!("PPM incomplete");
        }
        Ok(String::from_utf8_lossy(&data[start..pos]).into_owned())
    };
    if token()? != "P6" {
        bail!("not a P6 PPM");
    }
    let width: u32 = token()?.parse()?;
    let height: u32 = token()?.parse()?;
    let maxval: u32 = token()?.parse()?;
    if maxval != 255 {
        bail!("PPM with maxval {maxval} is not supported");
    }
    let pixels = &data[pos + 1..];
    let n = (width * height) as usize;
    if pixels.len() < n * 3 {
        bail!("PPM data too short");
    }
    let mut rgba = Vec::with_capacity(n * 4);
    for px in pixels[..n * 3].chunks_exact(3) {
        rgba.extend_from_slice(&[px[0], px[1], px[2], 0xFF]);
    }
    Ok(Frame { width, height, rgba })
}

/// Writes RGBA pixels as binary PPM.
pub fn encode_ppm(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
    out.reserve((width * height * 3) as usize);
    for px in rgba.chunks_exact(4) {
        out.extend_from_slice(&px[..3]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_status_messages() {
        let mut s = DropStatus { state: "running".into(), sent: 1024, total: 4096, files: 2, message: String::new() };
        assert!(s.progress_text().starts_with("Copying 2 files into the VM: "));
        s.state = "done".into();
        assert!(s.outcome().unwrap().starts_with("2 files ("));
        s.state = "failed".into();
        assert_eq!(s.outcome(), Err("unknown error".into()));
        s.state = "idle".into();
        assert_eq!(s.outcome(), Err("the drop did not start".into()));
    }

    #[test]
    fn mic_state_parses() {
        let s = MicState::parse(&json!({ "available": true, "muted": false, "recording": true }));
        assert!(s.host_in_use());
        let s = MicState::parse(&json!({ "available": true, "muted": true, "recording": true }));
        assert!(!s.host_in_use());
        assert_eq!(MicState::parse(&json!({ "available": false })), MicState::default());
    }

    #[test]
    fn ppm_roundtrip() {
        let rgba = vec![1, 2, 3, 255, 4, 5, 6, 255];
        let f = parse_ppm(&encode_ppm(2, 1, &rgba)).unwrap();
        assert_eq!((f.width, f.height), (2, 1));
        assert_eq!(f.rgba, rgba);
    }
}
