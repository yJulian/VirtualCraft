//! Launching and controlling VM processes (shared by all backends).
//!
//! A running VM is described by `<bundle>/.control/runtime.json`. Any
//! VirtualCraft process (GUI or CLI) of the same user can use it to query and
//! control the VM: it holds the ports and the key for them ([`crate::control`]),
//! so only the user can read it. The folder is not `.runtime/`, because the
//! confined VM process may write there.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::backend::{DisplaySession, Frame, InputEvent, RuntimeSummary, VmState};
use crate::bundle::VmBundle;
use crate::config::{BackendKind, SandboxMode};
use crate::control::{self, AuthError, Channel, ControlKey};
use crate::framebuffer::{FrameUpdate, FramebufferReader, Rect};
use crate::process;
use crate::monitor::Monitor;
use crate::private;

pub const RUNTIME_FILE: &str = "runtime.json";
/// The key for a VM process that is started with administrator rights (see [`launch`]).
const START_KEY_FILE: &str = "start.key";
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
    /// The serial console takes everybody (`serial_open` in vm.toml at the start).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub serial_open: bool,
    /// Not part of what is written with this structure, see [`record`].
    #[serde(skip)]
    pub credential: Credential,
}

/// What a client has to show to a VM process.
#[derive(Debug, Clone, Default)]
pub enum Credential {
    Key(ControlKey),
    /// Started by a version of VirtualCraft without authentication.
    Legacy,
    /// It wants a key that is not there: the VM belongs to another account, or
    /// its control file is damaged or missing. Never treated as `Legacy`.
    #[default]
    Unavailable,
}

impl RuntimeInfo {
    /// Connects to a control channel of the VM process; both ends have
    /// proved who they are afterwards.
    pub fn connect(&self, channel: Channel, timeout: Duration) -> Result<TcpStream> {
        let port = match channel {
            Channel::Monitor => self.monitor_port,
            Channel::Session => self.session_port,
            Channel::Serial => self.serial_port,
        };
        let key = match &self.credential {
            _ if channel == Channel::Serial && self.serial_open => None,
            Credential::Key(key) => Some(key),
            Credential::Legacy => None,
            Credential::Unavailable => return Err(AuthError(UNAVAILABLE.into()).into()),
        };
        control::connect(port, channel, key, timeout).with_context(|| format!("{} on port {port} unreachable", channel.name()))
    }
}

const UNAVAILABLE: &str = "the key for this VM's control channels cannot be read (does it run under another user account?)";

/// `.control/runtime.json`.
#[derive(Serialize, Deserialize)]
struct Recorded {
    #[serde(flatten)]
    info: RuntimeInfo,
    key: String,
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

/// The file with the key.
fn control_file(vm: &VmBundle) -> PathBuf {
    vm.control_dir().join(RUNTIME_FILE)
}

/// Where versions without authentication keep (and look for) the ports.
fn legacy_file(vm: &VmBundle) -> PathBuf {
    vm.runtime_dir().join(RUNTIME_FILE)
}

/// Marks the copy for older versions in [`legacy_file`].
const AUTHENTICATED: &str = "authenticated";

pub fn load(vm: &VmBundle) -> Option<RuntimeInfo> {
    let text = fs::read_to_string(control_file(vm)).map(zeroize::Zeroizing::new);
    if let Some(r) = text.as_ref().ok().and_then(|t| serde_json::from_str::<Recorded>(t).ok()) {
        let credential = ControlKey::from_hex(&r.key).map_or(Credential::Unavailable, Credential::Key);
        return Some(RuntimeInfo { credential, ..r.info });
    }
    // Another account's VM, or a version without authentication.
    let value: serde_json::Value = serde_json::from_str(&fs::read_to_string(legacy_file(vm)).ok()?).ok()?;
    let legacy = matches!(&text, Err(e) if e.kind() == std::io::ErrorKind::NotFound) && value.get(AUTHENTICATED).is_none();
    let info: RuntimeInfo = serde_json::from_value(value).ok()?;
    Some(RuntimeInfo { credential: if legacy { Credential::Legacy } else { Credential::Unavailable }, ..info })
}

/// Creates the empty folder for the control file, with nobody else's rights
/// left from a copied bundle. Returns why others can read what will be in it,
/// if they can.
fn prepare_control_dir(vm: &VmBundle) -> Result<Option<String>> {
    let dir = vm.control_dir();
    let removed = match fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    removed.and_then(|()| private::create_dir(&dir)).with_context(|| {
        format!("create {} (if the VM last ran under another user account, that account or an administrator can delete it)", dir.display())
    })?;
    let probe = dir.join("probe");
    let exposed = private::create_file(&probe).and_then(|f| private::exposed(&f));
    let _ = fs::remove_file(&probe);
    exposed.with_context(|| format!("write to {}", dir.display()))
}

/// `sandbox = strict` promises that no other account can control the VM, which
/// a control folder on a file system without permissions breaks (`exposed` is
/// the reason [`prepare_control_dir`] found). Only the native backend has a
/// sandbox; Hyper-V ignores the setting, so it is not refused there (the
/// exposure is only logged, as with `auto`).
fn strict_refusal(mode: SandboxMode, backend: BackendKind, exposed: Option<&str>, dir: &Path) -> Option<String> {
    if mode != SandboxMode::Strict || backend != BackendKind::Native {
        return None;
    }
    let why = exposed?;
    Some(format!(
        "sandbox = strict: not started, because other accounts could read the control key of this VM in {}: {why}. \
         Move the VM to a drive with permissions (NTFS, ext4 ...), or set the sandbox to auto.",
        dir.display()
    ))
}

/// Writes down how to reach a VM process: with the key for this user, and
/// without it where older versions look, so that they see that the VM runs.
pub fn record(vm: &VmBundle, info: &RuntimeInfo) -> Result<()> {
    let Credential::Key(key) = &info.credential else { bail!("no control key") };
    let path = control_file(vm);
    match private::create_dir(&vm.control_dir()) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e).with_context(|| format!("create {}", vm.control_dir().display())),
        _ => {}
    }
    let recorded = Recorded { info: info.clone(), key: key.to_hex().to_string() };
    let text = zeroize::Zeroizing::new(serde_json::to_string_pretty(&recorded)?);
    private::write(&path, text.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    let mut public = serde_json::to_value(info)?;
    public[AUTHENTICATED] = json!(true);
    fs::write(legacy_file(vm), serde_json::to_string_pretty(&public)?)?;
    Ok(())
}

/// Also forgets what the VM process may have left in its own folder, first:
/// it only counts when the control file is missing.
fn cleanup(vm: &VmBundle) {
    let _ = fs::remove_file(legacy_file(vm));
    let _ = fs::remove_dir_all(vm.control_dir());
}

/// [`cleanup`] after the process of `info` has ended, unless the VM was
/// started again meanwhile.
fn cleanup_after(vm: &VmBundle, info: &RuntimeInfo) {
    if load(vm).is_some_and(|now| (now.pid, now.started) == (info.pid, info.started)) {
        cleanup(vm);
    }
}

/// The supervisor of a VM process, before it ends: nothing is left that
/// clients could take for a running VM.
pub fn forget_own(vm: &VmBundle) {
    if load(vm).is_some_and(|i| i.pid == std::process::id()) {
        cleanup(vm);
    }
}

/// What the launcher passes to the VM process through its standard input:
/// the control key, then other secrets.
fn secret_input(key: &ControlKey, more: Option<&str>) -> zeroize::Zeroizing<String> {
    let mut text = zeroize::Zeroizing::new(String::with_capacity(4096));
    text.push_str(CONTROL_KEY);
    text.push_str(&key.to_hex());
    text.push('\n');
    text.push_str(more.unwrap_or_default());
    text
}

const CONTROL_KEY: &str = "control-key:";

/// The VM process's side of it: the control key and what follows it. There is no
/// way to run without a key.
pub fn parse_secret_input(text: &str) -> Result<(ControlKey, &str)> {
    let (line, rest) = text.split_once('\n').unwrap_or((text, ""));
    let key = line.strip_prefix(CONTROL_KEY).and_then(|k| ControlKey::from_hex(k.trim_end()));
    // Without what was found there: it may be another secret.
    let key = key.context("no control key from the program that starts the VM (an older VirtualCraft still running? close and reopen it)")?;
    Ok((key, rest))
}

/// The same for a VM process with administrator rights, which gets no standard
/// input: reads the file [`launch`] left for it and deletes it.
pub fn take_start_key(vm: &VmBundle) -> Result<ControlKey> {
    let path = vm.control_dir().join(START_KEY_FILE);
    let mut text = zeroize::Zeroizing::new(String::with_capacity(4096));
    let read = File::open(&path).and_then(|f| f.take(4096).read_to_string(&mut text));
    let _ = fs::remove_file(&path);
    read.context("read the control key")?;
    parse_secret_input(&text).map(|(key, _)| key)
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
    /// Further secrets for the process, passed after the control key through a
    /// pipe to its standard input (never on the command line or in the environment).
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
    if launch.elevated && launch.stdin.is_some() {
        bail!("secrets cannot be passed to an elevated VM process");
    }
    // Before anything else is created: a refusal leaves no log and no .control behind.
    let exposed = prepare_control_dir(vm)?;
    if let Some(refusal) = strict_refusal(vm.config.sandbox, launch.backend, exposed.as_deref(), &vm.control_dir()) {
        cleanup(vm);
        bail!("{refusal}");
    }
    let log_path = process_log_path(vm);
    let mut log = File::create(&log_path)?;
    let key = ControlKey::generate().context("random key")?;
    if let Some(why) = exposed {
        writeln!(log, "Control: other accounts may be able to read {} and control this VM: {why}", control_file(vm).display())?;
    }
    let mut info = RuntimeInfo {
        backend: launch.backend,
        pid: 0,
        monitor_port: launch.ports.monitor,
        session_port: launch.ports.session,
        serial_port: launch.ports.serial,
        vnc_port: launch.ports.vnc,
        accelerator: launch.accelerator,
        started: Utc::now(),
        serial_open: vm.config.serial_open,
        credential: Credential::Key(key.clone()),
    };
    let mut args = launch.args;
    if info.serial_open {
        args.push("--serial-open".into());
    }
    let mut child = if launch.elevated {
        drop(log);
        // It has no standard input. Its folder is already closed to others,
        // and so is the file; the process deletes it as soon as it has it.
        let path = vm.control_dir().join(START_KEY_FILE);
        private::write(&path, secret_input(&key, None).as_bytes()).with_context(|| format!("write {}", path.display()))?;
        args.push("--control-key-file".into());
        args.push("--log".into());
        args.push(log_path.clone().into_os_string());
        let pid = process::spawn_elevated(&launch.program, &args, &vm.root).map_err(|e| {
            cleanup(vm);
            if e.raw_os_error() == Some(1223) {
                anyhow::anyhow!("Start aborted: administrator rights were not granted")
            } else {
                anyhow::Error::new(e).context(format!("start {} with administrator rights", launch.program.display()))
            }
        })?;
        Spawned::Elevated(pid)
    } else {
        let mut cmd = Command::new(&launch.program);
        cmd.args(&args)
            .current_dir(&vm.root)
            .stdin(Stdio::piped())
            .stdout(log.try_clone()?)
            .stderr(log);
        process::detach(&mut cmd);
        process::keep_stdio_private();
        let mut child = cmd.spawn().map_err(|e| {
            cleanup(vm);
            anyhow::Error::new(e).context(format!("start {}", launch.program.display()))
        })?;
        if let Some(mut pipe) = child.stdin.take() {
            // A process that ended already is reported below, with its log.
            let more = launch.stdin.as_ref().map(|s| s.as_str());
            let _ = pipe.write_all(secret_input(&key, more).as_bytes());
        }
        Spawned::Child(child)
    };

    (info.pid, info.started) = (child.id(), Utc::now());
    if let Err(e) = record(vm, &info) {
        child.kill();
        cleanup(vm);
        return Err(e);
    }

    let deadline = Instant::now() + launch.start_timeout.unwrap_or(START_TIMEOUT);
    loop {
        if let Some(status) = child.exited()? {
            cleanup(vm);
            bail!(
                "VM process exited ({status}):\n{}",
                tail(&log_path, 4096).trim()
            );
        }
        if Monitor::connect(&info, Channel::Monitor, Duration::from_millis(200)).is_ok() {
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
    match Monitor::connect(&info, Channel::Monitor, CONTROL_TIMEOUT)
        .and_then(|mut q| q.execute("query-status", None))
    {
        Ok(status) => match status.get("status").and_then(|s| s.as_str()).unwrap_or("") {
            "running" => VmState::Running,
            "paused" | "suspended" => VmState::Paused,
            "prelaunch" | "inmigrate" => VmState::Starting,
            "shutdown" => VmState::Stopped,
            other => VmState::Error(other.to_string()),
        },
        // Only the owner knows more, or may tidy up.
        Err(e) if matches!(info.credential, Credential::Unavailable) && process::process_exists(info.pid) => VmState::Unknown(format!("{e:#}")),
        Err(e) if process::process_alive(info.pid) => {
            if Utc::now() - info.started < chrono::Duration::seconds(20) {
                VmState::Starting
            } else if AuthError::caused(&e) {
                VmState::Unknown(format!("{e:#}"))
            } else {
                VmState::Unknown("Monitor is not responding".into())
            }
        }
        Err(_) => {
            cleanup_after(vm, &info);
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
        serial_open: info.serial_open || matches!(info.credential, Credential::Legacy),
        vnc: info.vnc_port.map(|p| {
            // Only the native VMM's own server can listen elsewhere.
            let host = if info.backend == BackendKind::Native { vm.config.vnc.listen_addr() } else { "127.0.0.1" };
            format!("{host}:{p}")
        }),
    })
}

fn control(vm: &VmBundle) -> Result<Monitor> {
    let info = load(vm).with_context(|| format!("“{}” is not running", vm.config.name))?;
    Monitor::connect(&info, Channel::Monitor, CONTROL_TIMEOUT)
}

/// Asks the guest to shut down (ACPI power button / Ctrl+Alt+Del).
pub fn shutdown(vm: &VmBundle) -> Result<()> {
    control(vm)?.execute("system_powerdown", None).map(drop)
}

/// Hard power off.
pub fn power_off(vm: &VmBundle) -> Result<()> {
    let Some(info) = load(vm) else { return Ok(()) };
    if matches!(info.credential, Credential::Unavailable) {
        // The process ID is from a file that others can write.
        bail!("{UNAVAILABLE}");
    }
    if let Ok(mut q) = Monitor::connect(&info, Channel::Monitor, CONTROL_TIMEOUT) {
        let _ = q.execute("quit", None);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while process::process_alive(info.pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if process::process_alive(info.pid) {
        process::kill_process(info.pid);
    }
    cleanup_after(vm, &info);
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

/// Changes the CPU limit of a running VM (monitor command `vc-cpu-limit`).
pub fn set_cpu_limit(vm: &VmBundle, percent: u32) -> Result<()> {
    control(vm)?.execute("vc-cpu-limit", Some(json!({ "percent": percent }))).map(drop)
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

/// What a running VM does with its large pages setting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargePageStatus {
    /// The setting (`off`, `auto`, `require`).
    pub mode: String,
    pub active: bool,
    /// What is used, or why there are none.
    pub detail: String,
}

/// Asks a running VM about its large pages (`None`: not running, or a
/// backend without them).
pub fn large_page_status(vm: &VmBundle) -> Option<LargePageStatus> {
    let status = control(vm).ok()?.execute("query-status", None).ok()?;
    serde_json::from_value(status.get("large-pages")?.clone()).ok()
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
    info.connect(Channel::Serial, Duration::from_secs(2))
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
    let mut monitor = Monitor::connect(&info, Channel::Session, Duration::from_secs(2))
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

    fn bundle(name: &str) -> (PathBuf, VmBundle) {
        let dir = std::env::temp_dir().join(format!("vc-runtime-{name}-{}", uuid::Uuid::new_v4()));
        let vm = VmBundle::create(&dir, crate::VmConfig::new(name, crate::OsType::Linux)).unwrap();
        fs::create_dir_all(vm.runtime_dir()).unwrap();
        (dir, vm)
    }

    /// Of this process, with ports nobody listens on.
    fn info(key: &ControlKey) -> RuntimeInfo {
        RuntimeInfo {
            backend: BackendKind::Native,
            pid: std::process::id(),
            monitor_port: 1,
            session_port: 1,
            serial_port: 1,
            vnc_port: None,
            accelerator: "test".into(),
            started: Utc::now(),
            serial_open: false,
            credential: Credential::Key(key.clone()),
        }
    }

    #[test]
    fn the_key_is_only_in_the_control_file() {
        let (dir, vm) = bundle("record");
        let key = ControlKey::generate().unwrap();
        let info = info(&key);
        assert_eq!(prepare_control_dir(&vm).unwrap(), None);
        record(&vm, &info).unwrap();
        assert!(matches!(load(&vm).unwrap().credential, Credential::Key(k) if k == key));
        assert!(fs::read_to_string(control_file(&vm)).unwrap().contains(key.to_hex().as_str()));
        for text in [fs::read_to_string(legacy_file(&vm)).unwrap(), serde_json::to_string(&info).unwrap(), format!("{info:?}")] {
            assert!(!text.contains(key.to_hex().as_str()), "{text}");
        }
        // An older version sees a running VM.
        let old: serde_json::Value = serde_json::from_str(&fs::read_to_string(legacy_file(&vm)).unwrap()).unwrap();
        assert_eq!((&old["pid"], &old["monitor_port"]), (&json!(std::process::id()), &json!(1)));

        // Neither a package nor a clone has it.
        let packed = dir.join("x.vcraft");
        crate::package::pack(&vm, &packed, &Default::default(), &mut |_, _| {}).unwrap();
        let data = fs::read(&packed).unwrap();
        assert!(!String::from_utf8_lossy(&data).contains(key.to_hex().as_str()));
        let files = crate::package::inspect(&packed).unwrap().files;
        assert!(files.iter().all(|f| !f.path.starts_with('.')), "{files:?}");
        // (A full clone needs a VM that is not running.)
        let kept = fs::read(control_file(&vm)).unwrap();
        cleanup(&vm);
        assert!(load(&vm).is_none() && !vm.control_dir().exists());
        private::create_dir(&vm.control_dir()).unwrap();
        private::write(&vm.control_dir().join("other"), &kept).unwrap();
        let clone = crate::clone::clone_vm(&vm, "copy", crate::clone::CloneMode::Full, &dir, &mut |_, _| {}).unwrap();
        assert!(!clone.control_dir().exists() && !clone.runtime_dir().exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_key_is_never_taken_for_an_old_version() {
        let (dir, vm) = bundle("downgrade");
        record(&vm, &info(&ControlKey::generate().unwrap())).unwrap();
        let unavailable = || matches!(load(&vm).unwrap().credential, Credential::Unavailable);
        // A key that is damaged, a file that is, one that is gone.
        let text = fs::read_to_string(control_file(&vm)).unwrap();
        private::write(&control_file(&vm), text.replace("\"key\": \"", "\"key\": \"x").as_bytes()).unwrap();
        assert!(unavailable());
        private::write(&control_file(&vm), b"{").unwrap();
        assert!(unavailable());
        fs::remove_file(control_file(&vm)).unwrap();
        assert!(unavailable());
        // It counts as running, but nobody connects to it or ends its process.
        assert!(matches!(state(&vm), VmState::Unknown(_)), "{:?}", state(&vm));
        assert!(power_off(&vm).is_err() && open_console(&vm).is_err() && pause(&vm).is_err());

        // What a hijacked VM process writes to its own folder is not looked at.
        let key = ControlKey::generate().unwrap();
        record(&vm, &info(&key)).unwrap();
        let mut forged = serde_json::to_value(info(&key)).unwrap();
        forged["pid"] = json!(4);
        fs::write(legacy_file(&vm), forged.to_string()).unwrap();
        assert_eq!(load(&vm).unwrap().pid, std::process::id());
        // The supervisor removes it with the rest.
        forget_own(&vm);
        assert!(load(&vm).is_none());

        // A VM of an older version.
        fs::write(legacy_file(&vm), forged.to_string()).unwrap();
        assert!(matches!(load(&vm).unwrap().credential, Credential::Legacy));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_foreign_program_on_the_port_is_reported() {
        let (dir, vm) = bundle("foreign");
        let l = control::listen(0).unwrap();
        let mut info = info(&ControlKey::generate().unwrap());
        info.monitor_port = l.local_addr().unwrap().port();
        info.started = Utc::now() - chrono::Duration::seconds(60);
        control::serve(l, Channel::Monitor, control::Access::Key(ControlKey::generate().unwrap()), |_| panic!("got in"));
        record(&vm, &info).unwrap();
        let VmState::Unknown(why) = state(&vm) else { panic!("{:?}", state(&vm)) };
        assert!(why.contains("not the process of this VM"), "{why}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_late_look_does_not_forget_a_new_start() {
        let (dir, vm) = bundle("late");
        let key = ControlKey::generate().unwrap();
        let old = RuntimeInfo { pid: 1, ..info(&key) };
        record(&vm, &info(&key)).unwrap();
        cleanup_after(&vm, &old);
        assert!(load(&vm).is_some());
        // Between two starts there is only the folder.
        cleanup(&vm);
        prepare_control_dir(&vm).unwrap();
        cleanup_after(&vm, &old);
        assert!(vm.control_dir().exists());
        // A folder that somebody else prepared is not used.
        fs::write(vm.control_dir().join("planted"), "x").unwrap();
        prepare_control_dir(&vm).unwrap();
        assert_eq!(fs::read_dir(vm.control_dir()).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn strict_sandbox_refuses_a_control_folder_others_can_read() {
        let dir = Path::new("/mnt/e/vm/.control");
        let why = Some("the file system (exFAT) has no permissions");
        let refusal = strict_refusal(SandboxMode::Strict, BackendKind::Native, why, dir).unwrap();
        for part in ["exFAT", "control", "drive with permissions", "auto"] {
            assert!(refusal.contains(part), "{refusal}");
        }
        assert_eq!(strict_refusal(SandboxMode::Strict, BackendKind::Native, None, dir), None, "permissions work");
        for mode in [SandboxMode::Auto, SandboxMode::Off] {
            assert_eq!(strict_refusal(mode, BackendKind::Native, why, dir), None, "{mode:?} keeps logging only");
        }
        assert_eq!(strict_refusal(SandboxMode::Strict, BackendKind::HyperV, why, dir), None, "no sandbox without the native backend");
    }

    #[test]
    fn the_vm_process_gets_the_key() {
        let key = ControlKey::generate().unwrap();
        let text = secret_input(&key, Some("tpm-line"));
        assert_eq!(parse_secret_input(&text).unwrap(), (key.clone(), "tpm-line"));
        for bad in ["", "\n", "secret-line", "control-key:\n", "control-key:abcd\nsecret-line"] {
            let e = format!("{:#}", parse_secret_input(bad).unwrap_err());
            assert!(!e.contains("abcd") && !e.contains("secret-line"), "{e}");
        }
        // With administrator rights: from a file, once.
        let (dir, vm) = bundle("start-key");
        prepare_control_dir(&vm).unwrap();
        private::write(&vm.control_dir().join(START_KEY_FILE), secret_input(&key, None).as_bytes()).unwrap();
        assert_eq!(take_start_key(&vm).unwrap(), key);
        assert!(take_start_key(&vm).is_err() && fs::read_dir(vm.control_dir()).unwrap().count() == 0);
        fs::remove_dir_all(dir).unwrap();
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
