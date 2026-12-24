//! `virtualcraft-cli service ...`: VMs without anybody signed in.
//!
//! One program, three roles (see "Headless service" in docs/technical.md):
//!
//! * `service run` is what the service manager starts (systemd user unit,
//!   Windows service) and what tests run in the foreground (`--console`). It
//!   serves the local API, starts the autostart VMs and, when it is stopped
//!   or the host shuts down, applies every VM's `on_host_shutdown` policy;
//! * `service install|uninstall|status` set the service up with the service
//!   manager of the platform; `--print` shows what would be registered
//!   and changes nothing;
//! * the start plan ([`startplan`]) is the same code that the sign-in entry
//!   (`virtualcraft-cli autostart`) runs.
//!
//! The service opens no network port: the API is a Unix socket or a named
//! pipe of the current user, and VMs run as separate processes as always.

mod binpath;
#[cfg(unix)]
mod notify;
mod startplan;
mod status;
mod stopseq;
#[cfg_attr(windows, allow(dead_code))]
mod systemd;
#[cfg(windows)]
mod winsvc;
#[cfg_attr(not(windows), allow(dead_code))]
mod registration;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use vc_api::{signals, Config, Server};
use vc_backends::Backends;
use vc_core::Library;

pub use startplan::run_console as autostart_command;
use status::{ServiceLock, StatusFile};
use stopseq::{RealControl, StopKind};

/// How long the service waits for the VMs when it stops, unless told otherwise.
/// Below the 300 s that systemd and the Windows pre-shutdown timeout are given.
pub const SHUTDOWN_BUDGET: Duration = Duration::from_secs(240);

#[derive(Subcommand)]
pub enum ServiceCommand {
    /// Runs the service: serves the local API, starts the autostart VMs, and on stop applies each VM's
    /// host-shutdown policy. Started by the service manager; with --console in the foreground (Ctrl+C stops)
    Run {
        /// Run in the foreground instead of under the Windows service manager (not needed on Linux)
        #[arg(long)]
        console: bool,
        /// API pipe name or socket path (default: per user)
        #[arg(long)]
        endpoint: Option<String>,
        /// Seconds to wait for the VMs when stopping
        #[arg(long, default_value_t = SHUTDOWN_BUDGET.as_secs(), value_name = "SECONDS")]
        shutdown_timeout: u64,
        /// Service name (Windows)
        #[arg(long, default_value = registration::DEFAULT_NAME, hide = true)]
        name: String,
    },
    /// Registers the service: a systemd user unit (Linux) or a Windows service that runs as your own
    /// (non-administrator) account
    Install {
        /// Only show what would be registered; change nothing
        #[arg(long)]
        print: bool,
        /// Start the service right away
        #[arg(long)]
        now: bool,
        /// Account the Windows service runs as (default: the current user), as DOMAIN\user or .\user
        #[arg(long)]
        account: Option<String>,
        /// Install although other users could replace the program (they would get this account's rights)
        #[arg(long)]
        allow_writable_binary: bool,
        /// Service name (Windows)
        #[arg(long, default_value = registration::DEFAULT_NAME)]
        name: String,
    },
    /// Removes the registration (a running service is not stopped)
    Uninstall {
        /// Only show what would be done
        #[arg(long)]
        print: bool,
        #[arg(long, default_value = registration::DEFAULT_NAME)]
        name: String,
    },
    /// Shows the registration, the state of the service and what it did with each VM
    Status {
        #[arg(long, default_value = registration::DEFAULT_NAME)]
        name: String,
    },
}

/// Why and how the service was asked to stop.
pub struct StopSignal {
    requested: Arc<AtomicBool>,
    host_shutdown: AtomicBool,
}

impl StopSignal {
    pub fn new() -> Self {
        StopSignal { requested: Arc::new(AtomicBool::new(false)), host_shutdown: AtomicBool::new(false) }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn request(&self, kind: StopKind) {
        if kind == StopKind::HostShutdown {
            self.host_shutdown.store(true, Ordering::SeqCst);
        }
        self.requested.store(true, Ordering::SeqCst);
    }

    /// The flag behind [`StopSignal::request`], for threads that must notice a stop.
    pub fn flag(&self) -> Arc<AtomicBool> {
        self.requested.clone()
    }

    /// Also true after Ctrl+C / SIGTERM.
    pub fn requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst) || signals::stop_requested()
    }

    pub fn kind(&self) -> StopKind {
        if self.host_shutdown.load(Ordering::SeqCst) || host_is_stopping() {
            StopKind::HostShutdown
        } else {
            StopKind::Stop
        }
    }
}

/// A SIGTERM carries no reason: ask systemd whether the whole system is going down.
#[cfg(target_os = "linux")]
fn host_is_stopping() -> bool {
    std::process::Command::new("systemctl")
        .arg("is-system-running")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping")
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn host_is_stopping() -> bool {
    false
}

/// What the platform wants to hear while the service starts and stops.
pub trait Host: Sync {
    fn ready(&self, text: &str);
    /// Called repeatedly while stopping: `within` is how long the manager may wait for the next call.
    fn stopping(&self, text: &str, within: Duration);
}

/// Foreground: the log is the only report.
#[cfg_attr(unix, allow(dead_code))]
pub struct ConsoleHost;

impl Host for ConsoleHost {
    fn ready(&self, _text: &str) {}
    fn stopping(&self, _text: &str, _within: Duration) {}
}

/// systemd `Type=notify`.
#[cfg(unix)]
pub struct SystemdHost {
    notifier: Option<notify::Notifier>,
    stopping: AtomicBool,
}

#[cfg(unix)]
impl SystemdHost {
    pub fn from_env() -> Self {
        SystemdHost { notifier: notify::Notifier::from_env(), stopping: AtomicBool::new(false) }
    }
}

#[cfg(unix)]
impl Host for SystemdHost {
    fn ready(&self, text: &str) {
        if let Some(n) = &self.notifier {
            n.send(&notify::ready(text));
        }
    }

    fn stopping(&self, text: &str, within: Duration) {
        let Some(n) = &self.notifier else { return };
        if !self.stopping.swap(true, Ordering::SeqCst) {
            n.send(&notify::stopping(text));
        }
        n.send(&notify::extend_timeout(within, text));
    }
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// One line of the service log (stdout: the console, the journal, or the log file of the Windows service).
pub fn log(msg: &str) {
    let _g = LOG_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    println!("{} {msg}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
}

pub struct Params {
    pub endpoint: Option<String>,
    pub budget: Duration,
}

/// The service proper: returns when it was told to stop and has done its work.
pub fn serve(host: &dyn Host, stop: &StopSignal, p: &Params) -> Result<()> {
    let lib = Library::open_default()?;
    let _lock = ServiceLock::acquire(&lib)?;
    let server = Server::start(Config { endpoint: p.endpoint.clone(), ..Config::default() }).context("start the local API")?;
    let status = Arc::new(StatusFile::create(&lib, server.endpoint())?);
    log(&format!("VirtualCraft {} service: library {}, API on {}", vc_core::VERSION, lib.base_dir().display(), server.endpoint()));

    let steps = startplan::build(lib.bundles());
    for s in &steps {
        let c = &s.bundle.config;
        match &s.skip {
            Some(why) => status.set_vm(&c.name, &c.id.to_string(), "skipped", Some(why)),
            None => status.set_vm(&c.name, &c.id.to_string(), "pending", None),
        }
    }
    status.set_state("running");
    host.ready(&format!("serving the API on {}; starting {} VM(s)", server.endpoint(), steps.iter().filter(|s| s.skip.is_none()).count()));

    // The VMs are started in the background: the API is usable at once and a stop
    // request is not held up by a long delay.
    let cancel = Arc::new(AtomicBool::new(false));
    let plan = {
        let (status, cancel) = (status.clone(), cancel.clone());
        let requested = stop.flag();
        std::thread::Builder::new().name("start-plan".into()).spawn(move || {
            let backends = Backends::new();
            startplan::run(
                &steps,
                &startplan::RealStarter(&backends),
                &mut |d| sleep_unless(d, &|| cancel.load(Ordering::SeqCst) || requested.load(Ordering::SeqCst) || signals::stop_requested()),
                &mut |step, outcome| {
                    let c = &step.bundle.config;
                    let detail = outcome.detail();
                    match outcome {
                        startplan::Outcome::Skipped(why) => log(&format!("“{}” is not started: {why}", c.name)),
                        startplan::Outcome::Failed(e) => log(&format!("“{}” could not be started: {e}", c.name)),
                        startplan::Outcome::Started { backend, .. } => log(&format!("“{}” started ({})", c.name, backend.label())),
                        startplan::Outcome::AlreadyRunning => log(&format!("“{}” is already running", c.name)),
                        startplan::Outcome::NotReached => {}
                    }
                    if *outcome != startplan::Outcome::NotReached {
                        status.set_vm(&c.name, &c.id.to_string(), outcome.word(), detail.as_deref());
                    }
                },
            );
        })?
    };

    while !stop.requested() {
        std::thread::sleep(Duration::from_millis(200));
    }
    let kind = stop.kind();
    log(&format!("stopping ({})", if kind == StopKind::HostShutdown { "host shutdown" } else { "stop request" }));
    status.set_state("stopping");
    host.stopping("stopping", Duration::from_secs(30));
    cancel.store(true, Ordering::SeqCst);
    while !plan.is_finished() {
        host.stopping("waiting for a VM that is being started", Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = plan.join();

    let targets = stopseq::targets(Library::open_default()?.bundles(), kind, &|b| stopseq::Control::is_active(&RealControl, b));
    log(&format!("applying the host-shutdown policy to {} running VM(s), waiting at most {} s", targets.len(), p.budget.as_secs()));
    let results = stopseq::run(targets, Arc::new(RealControl), p.budget, Duration::from_secs(1), &mut |left| {
        host.stopping(&format!("waiting for {left} VM(s) to stop"), Duration::from_secs(30));
    });
    for (t, outcome) in &results {
        let c = &t.bundle.config;
        let detail = match outcome {
            stopseq::Outcome::Failed(e) => Some(e.as_str()),
            _ => None,
        };
        log(&format!("“{}” ({}): {}{}", c.name, t.action.id(), outcome.word(), detail.map(|d| format!(": {d}")).unwrap_or_default()));
        status.set_vm(&c.name, &c.id.to_string(), outcome.word(), detail);
    }
    server.shutdown();
    status.set_state("stopped");
    log("stopped");
    Ok(())
}

fn sleep_unless(d: Duration, cancelled: &dyn Fn() -> bool) -> bool {
    let end = std::time::Instant::now() + d;
    while std::time::Instant::now() < end {
        if cancelled() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(std::time::Instant::now())));
    }
    !cancelled()
}

/// `$VIRTUALCRAFT_API_ENDPOINT`, like `api serve`.
fn endpoint_from_env() -> Option<String> {
    std::env::var("VIRTUALCRAFT_API_ENDPOINT").ok().filter(|e| !e.is_empty())
}

/// The program of this installation, as the service manager should run it.
fn service_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("locate the running program")?;
    #[cfg(unix)]
    let exe = exe.canonicalize().unwrap_or(exe);
    Ok(exe)
}

pub fn run(cmd: ServiceCommand, home: Option<PathBuf>) -> Result<()> {
    // Same as for every other command: --home is VIRTUALCRAFT_HOME (and the service
    // manager is told, since a service does not see this shell's environment).
    let home = match home {
        Some(h) => {
            let h = std::path::absolute(&h).with_context(|| format!("resolve {}", h.display()))?;
            std::env::set_var("VIRTUALCRAFT_HOME", &h);
            Some(h)
        }
        None => std::env::var_os("VIRTUALCRAFT_HOME").filter(|h| !h.is_empty()).map(PathBuf::from),
    };
    match cmd {
        ServiceCommand::Run { console, endpoint, shutdown_timeout, name } => {
            let params = Params { endpoint: endpoint.or_else(endpoint_from_env), budget: Duration::from_secs(shutdown_timeout) };
            run_service(console, &name, &params)
        }
        ServiceCommand::Install { print, now, account, allow_writable_binary, name } => {
            registration::check_name(&name)?;
            let exe = service_exe()?;
            install(&exe, home.as_deref(), print, now, account, allow_writable_binary, &name)
        }
        ServiceCommand::Uninstall { print, name } => {
            registration::check_name(&name)?;
            uninstall(print, &name)
        }
        ServiceCommand::Status { name } => {
            registration::check_name(&name)?;
            platform_status(&name)?;
            println!();
            status::print(&Library::open_default()?);
            Ok(())
        }
    }
}

fn run_service(console: bool, name: &str, params: &Params) -> Result<()> {
    signals::install();
    #[cfg(windows)]
    if !console {
        return winsvc::run_under_scm(name, params);
    }
    let _ = (console, name);
    #[cfg(unix)]
    let host = SystemdHost::from_env();
    #[cfg(not(unix))]
    let host = ConsoleHost;
    serve(&host, &StopSignal::new(), params)
}

/// Refuses (or, with the override, warns) if other users could replace the program.
fn check_binary(exe: &Path, allow: bool) -> Result<()> {
    let problems = binpath::problems(exe)?;
    if problems.is_empty() {
        return Ok(());
    }
    let list = problems.iter().map(|p| format!("  - {p}")).collect::<Vec<_>>().join("\n");
    if allow {
        eprintln!("Warning: the service program is not protected against changes by other users:\n{list}");
        Ok(())
    } else {
        bail!(
            "the service program is not protected against changes by other users:\n{list}\nWhoever can replace it runs code as the \
             service's account at the next start. Install VirtualCraft into a directory that only you and administrators can write \
             to (or, knowing the risk, pass --allow-writable-binary)."
        )
    }
}

fn install(exe: &Path, home: Option<&Path>, print: bool, now: bool, account: Option<String>, allow_writable: bool, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = (now,);
        let plan = winsvc::Plan::new(exe, home, account.as_deref(), name)?;
        if print {
            print!("{}", plan.describe());
            match binpath::problems(exe) {
                Ok(p) => p.iter().for_each(|l| println!("WARNING: {l}")),
                Err(e) => println!("(could not check the program's permissions: {e:#})"),
            }
            return Ok(());
        }
        check_binary(exe, allow_writable)?;
        plan.install()
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (account, name);
        if print {
            return systemd::print_install(exe, home);
        }
        check_binary(exe, allow_writable)?;
        systemd::install(exe, home, now)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (exe, home, print, now, account, allow_writable, name);
        bail!("the service is only available on Windows and Linux")
    }
}

fn uninstall(print: bool, name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        if print {
            println!("Would delete the Windows service “{name}” (a running service is not stopped; the \"Log on as a service\" right stays).");
            return Ok(());
        }
        winsvc::uninstall(name)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = name;
        if print {
            println!(
                "Would run: systemctl --user disable {unit}, delete {path}, systemctl --user daemon-reload (a running service is not stopped).",
                unit = systemd::UNIT_NAME,
                path = systemd::unit_dir()?.join(systemd::UNIT_NAME).display()
            );
            return Ok(());
        }
        systemd::uninstall()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (print, name);
        bail!("the service is only available on Windows and Linux")
    }
}

fn platform_status(name: &str) -> Result<()> {
    #[cfg(windows)]
    {
        winsvc::status(name)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = name;
        systemd::status()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = name;
        println!("The service is only available on Windows and Linux.");
        Ok(())
    }
}
