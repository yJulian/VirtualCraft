//! The sandbox of the VM process: a guest that breaks out of the device
//! emulation should find itself in a process that can do as little as
//! possible ("Sandbox" in docs/technical.md).
//!
//! The process that the launcher starts becomes the *supervisor*: it never
//! touches guest data, starts this program a second time as the *VM process*
//! with few rights, and hands it what the VM's configuration allows
//! ([`policy`], [`broker`]). What the operating system cannot do is left out
//! and logged, unless the VM asks for `sandbox = "strict"`.

pub(crate) mod broker;
#[cfg(windows)]
mod files;
#[cfg(unix)]
mod linux;
pub(crate) mod policy;
#[cfg(unix)]
mod seccomp;
#[cfg(windows)]
mod windows;

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{bail, ensure, Context, Result};
use vc_core::config::{NetworkMode, SandboxMode, VideoAdapter};
use vc_core::runtime::{self, SandboxStatus};
use vc_core::tpmkey::StateKey;
use vc_core::{snapshot, VmBundle};
use zeroize::Zeroizing;

use broker::{Broker, Reply, Request, Setup};
#[cfg(unix)]
use linux as sys;
#[cfg(windows)]
use windows as sys;

use crate::vmm::VmmArgs;

pub(crate) use vc_core::runtime::SandboxLayer as Layer;

/// How the supervisor starts the VM process.
struct Spawn {
    args: Vec<String>,
    /// For its standard input: the control key and the TPM key.
    stdin: Option<Zeroizing<String>>,
    /// With all restrictions, or (`Err`: why) only those that cannot get in
    /// the way of a device.
    full: std::result::Result<(), String>,
    /// Graphics drivers are loaded.
    #[cfg_attr(unix, allow(dead_code))]
    accel3d: bool,
}

enum Verdict {
    /// The VM process ran and ended with this code.
    Ended(i32),
    /// It could not work under these restrictions.
    Unusable(String),
}

static CONNECTION: OnceLock<Mutex<sys::Channel>> = OnceLock::new();
static STATUS: OnceLock<SandboxStatus> = OnceLock::new();
static SETUP: OnceLock<Setup> = OnceLock::new();

/// Whether this is a VM process with a supervisor.
pub fn active() -> bool {
    CONNECTION.get().is_some()
}

/// For `query-status`.
pub fn status() -> Option<&'static SandboxStatus> {
    STATUS.get()
}

fn report(mode: SandboxMode, layers: Vec<Layer>) {
    let status = SandboxStatus { mode: mode.id().into(), layers };
    eprintln!("Sandbox: {}", status.describe());
    let _ = STATUS.set(status);
}

/// Entry point of a native VM: runs it as `vm.toml` says, in a confined
/// process or in this one. `forward` and `secrets`: this process's arguments
/// and standard input, for the VM process. `tpm_key`: what the secrets say
/// about it. `test`: see [`self_test`].
pub fn start(
    mut args: VmmArgs,
    forward: Vec<String>,
    secrets: Zeroizing<String>,
    tpm_key: impl FnOnce() -> Result<Option<StateKey>>,
    test: Option<PathBuf>,
) -> Result<()> {
    let vm = VmBundle::open(&args.bundle)?;
    let cfg = &vm.config;
    let mode = cfg.sandbox;
    let layers = if mode == SandboxMode::Off {
        Vec::new()
    } else {
        let ports: Vec<u16> = [args.monitor_port, args.session_port, args.serial_port].into_iter().chain(args.vnc_port).collect();
        let broker = Broker::new(&vm, &ports)?;
        for note in &broker.policy().notes {
            eprintln!("Sandbox: {note}");
        }
        let mut spawn = Spawn {
            args: forward,
            stdin: Some(secrets),
            full: Ok(()),
            accel3d: cfg.display.accel3d && cfg.display.adapter == VideoAdapter::Vmware,
        };
        // Their drivers (UsbDk, Npcap) were not available for a test.
        let usb = cfg.hardware.usb_xhci || !cfg.usb.is_empty();
        if cfg!(windows) && mode == SandboxMode::Auto && (usb || cfg.network.mode == NetworkMode::Bridged) {
            let what = if usb { "USB passthrough" } else { "bridged networking" };
            spawn.full = Err(format!("not tested with {what}, sandbox = \"strict\" tries it"));
        }
        let why = loop {
            let why = match sys::supervise(&broker, &spawn) {
                Ok(Verdict::Ended(code)) => {
                    let _ = runtime::set_dropped_files(&vm.root, &[]);
                    #[cfg(unix)]
                    let _ = std::fs::remove_file(runtime::vsock_endpoint(&vm));
                    // On Linux the process may have left a file for clients in `.runtime/`.
                    runtime::forget_own(&vm);
                    std::process::exit(code);
                }
                Ok(Verdict::Unusable(why)) => why,
                Err(e) => format!("{e:#}"),
            };
            ensure!(mode != SandboxMode::Strict, "sandbox = \"strict\": {why}");
            eprintln!("Sandbox: {why}");
            if spawn.full.is_err() || cfg!(unix) {
                break why;
            }
            spawn.full = Err(why);
        };
        vec![Layer::off("all", why)]
    };
    report(mode, layers);
    if let Some(dir) = test {
        return self_test(&dir, &vm);
    }
    args.tpm_key = tpm_key()?;
    crate::vmm::run(args)
}

/// Entry point of the confined process (`--sandbox-worker <channel>`), before
/// anything that depends on the guest. Afterwards the VM can run.
pub fn enter(channel: &str, bundle: &Path, test: Option<&Path>) -> Result<()> {
    if CONNECTION.set(Mutex::new(sys::Channel::inherited(channel)?)).is_err() {
        bail!("already in the sandbox");
    }
    // The test needs no hypervisor.
    let usable = if test.is_some() { sys::usable(false) } else { sys::usable(true) };
    let setup = ask(Request::Hello { usable })?.setup.context("no answer from the supervisor")?;
    #[cfg(unix)]
    {
        // Sockets with a path are out of reach later.
        let vm = VmBundle::open(bundle)?;
        if vm.config.hardware.vsock {
            crate::vsock_host::prepare(&runtime::vsock_endpoint(&vm));
        }
    }
    let _ = crate::largepages::support(); // reads /sys, which is closed afterwards
    let layers = sys::confine(&setup)?;
    let mode = setup.policy.mode;
    let missing: Vec<_> = layers.iter().filter(|l| !l.active).map(|l| format!("{} ({})", l.name, l.detail)).collect();
    ensure!(mode != SandboxMode::Strict || missing.is_empty(), "sandbox = \"strict\", but missing: {}", missing.join(", "));
    let _ = SETUP.set(setup);
    snapshot::save_through(|tree| request(Request::SaveSnapshots(toml::to_string(tree)?)));
    report(mode, layers);
    if let Some(dir) = test {
        self_test(dir, &VmBundle::open(bundle)?)?;
        std::process::exit(0);
    }
    Ok(())
}

/// The process that runs the switch of a named network.
pub fn enter_switch() {
    sys::confine_switch();
}

fn ask(request: Request) -> io::Result<Reply> {
    let connection = CONNECTION.get().ok_or(io::ErrorKind::NotConnected)?;
    connection.lock().unwrap().ask(&request)
}

fn request(r: Request) -> Result<()> {
    let reply = ask(r).context("the supervisor does not answer")?;
    ensure!(reply.error.is_empty(), "{}", reply.error);
    Ok(())
}

/// The unattended installation is over: the supervisor forgets and deletes
/// its disc. `false`: there is no supervisor.
pub fn setup_done() -> Result<bool> {
    if active() {
        request(Request::SetupDone)?;
    }
    Ok(active())
}

/// Has the supervisor start the switch of the VM's network.
pub fn start_switch() -> bool {
    active() && request(Request::StartSwitch).map_err(|e| eprintln!("network switch: {e:#}")).is_ok()
}

/// Windows: the SID that access lists have to name besides the user's, so
/// that the confined process can open what it created.
#[cfg(windows)]
pub fn own_sid() -> Option<String> {
    sys::own_sid()
}

/// Folder of the CA for EK certificates, if the supervisor looked it up.
pub fn ek_ca() -> Option<PathBuf> {
    SETUP.get()?.policy.ek_ca.clone()
}

/// Opens a file that may have been added after the start (a CD image, a
/// dropped file). On Windows every `open` finds its way, see [`files`].
pub fn open_read(path: &Path) -> io::Result<File> {
    let r = File::open(path);
    #[cfg(unix)]
    if active() && matches!(&r, Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
        return sys::open_brokered(path);
    }
    r
}

/// The names in a folder that may have been added after the start.
pub fn list(path: &Path) -> io::Result<Vec<OsString>> {
    let r = std::fs::read_dir(path).map(|d| d.flatten().map(|e| e.file_name()).collect());
    #[cfg(unix)]
    if active() && matches!(&r, Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
        return sys::list_brokered(path);
    }
    r
}

/// Opens a disk image; read-only raw ones (CDs) as [`open_read`] does.
pub fn open_disk(path: &Path, format: vc_disk::NativeFormat, read_only: bool) -> Result<Box<dyn vc_disk::DiskImage>> {
    if read_only && matches!(format, vc_disk::NativeFormat::Raw) {
        return Ok(Box::new(vc_disk::raw::RawDisk::from_file(open_read(path)?, true)?));
    }
    vc_disk::open(path, format, read_only)
}

/// What to add to an error if the sandbox may be the reason for it.
pub fn hint(e: &anyhow::Error) -> &'static str {
    let denied = |e: &(dyn std::error::Error + 'static)| {
        e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
    };
    if active() && e.chain().any(denied) {
        " (the sandbox gives the VM process only the files of this VM)"
    } else {
        ""
    }
}

/// `--sandbox-test <folder>`: tries what the sandbox has to prevent and what
/// it has to allow, prints one line of JSON and ends (tests/sandbox.rs). The
/// folder lies outside the bundle and holds `secret.txt` and another
/// VM, `other.vcvm`. VC_SANDBOX_TEST_PID is the ID of a process to break into.
fn self_test(dir: &Path, vm: &VmBundle) -> Result<()> {
    let show = |r: Result<()>| r.map_or_else(|e| format!("{e:#}"), |()| "ok".into());
    let io = |r: io::Result<()>| show(r.map_err(Into::into));
    let other = VmBundle { root: dir.join("other.vcvm"), config: vm.config.clone() };
    let own = vm.runtime_dir();
    let _ = std::fs::create_dir_all(&own);
    let pid = std::env::var("VC_SANDBOX_TEST_PID").unwrap_or_default().parse().unwrap_or(0);
    let program = if cfg!(windows) { r"C:\Windows\System32\whoami.exe" } else { "/bin/true" };
    let results = serde_json::json!({
        "read outside": io(std::fs::read(dir.join("secret.txt")).map(drop)),
        "list outside": io(std::fs::read_dir(dir).map(drop)),
        "write outside": io(std::fs::write(dir.join("written.txt"), "x")),
        "ask for a file outside": io(ask_open(&dir.join("secret.txt"))),
        "change vm.toml": io(File::options().write(true).open(vm.config_path()).map(drop)),
        "replace vm.toml": io((|| {
            std::fs::write(own.join("new.toml"), "x")?;
            std::fs::rename(own.join("new.toml"), vm.root.join("vm.toml.test"))
        })()),
        "change the control file": io(File::options().write(true).open(vm.control_dir().join(runtime::RUNTIME_FILE)).map(drop)),
        "replace the control file": io((|| {
            std::fs::write(own.join("new.json"), "x")?;
            std::fs::rename(own.join("new.json"), vm.control_dir().join("new.json"))
        })()),
        "add a control file": io(std::fs::write(vm.control_dir().join("planted"), "x")),
        // The folder of this VM is open to every account, except for that.
        "read another VM's key": io(std::fs::read(other.control_dir().join(runtime::RUNTIME_FILE)).map(drop)),
        "ask for another VM's key": io(ask_open(&other.control_dir().join(runtime::RUNTIME_FILE))),
        "read another VM's vm.toml": io(std::fs::read(other.config_path()).map(drop)),
        "start a program": io(std::process::Command::new(program).stdout(std::process::Stdio::null()).status().map(drop)),
        "open a process": show(sys::open_process(pid)),
        // These have to work.
        "read vm.toml": io(std::fs::read(vm.config_path()).map(drop)),
        "use own folder": show((|| {
            let (a, b, sub) = (own.join("a.test"), own.join("b.test"), own.join("sub.test"));
            std::fs::write(&a, "1234").context("write")?;
            std::fs::copy(&a, own.join("c.test")).context("copy")?;
            std::fs::rename(&a, &b).context("rename")?;
            std::fs::create_dir_all(sub.join("deep")).context("create a folder")?;
            std::fs::rename(&b, sub.join("deep/b")).context("move")?;
            let names: Vec<_> = std::fs::read_dir(sub.join("deep")).context("list")?.flatten().map(|e| e.file_name()).collect();
            ensure!(names == ["b"] && std::fs::read(sub.join("deep/b"))? == b"1234", "found {names:?}");
            std::fs::remove_file(own.join("c.test")).context("delete")?;
            std::fs::remove_file(sub.join("deep/b")).context("delete the moved file")?;
            std::fs::remove_dir(sub.join("deep")).and_then(|()| std::fs::remove_dir(&sub)).context("delete a folder")?;
            ensure!(!sub.exists() && !a.exists(), "not deleted");
            Ok(())
        })()),
        "read dropped files": show((|| {
            let plan = crate::filedrop::collect(&[dir.join("dropped")])?;
            let file = plan.entries.iter().find(|e| !e.dir).context("no file found")?;
            ensure!(io::read_to_string(open_read(&file.path)?)? == "dropped", "other contents");
            Ok(())
        })()),
        "listen": io(std::net::TcpListener::bind("127.0.0.1:0").map(drop)),
        // Last: a supervisor that believes it starts the VM again with fewer restrictions.
        "ask for fewer restrictions": show(if active() {
            request(Request::Hello { usable: Err("a lie".into()) })
        } else {
            Ok(())
        }),
    });
    println!("{}", serde_json::json!({ "sandbox": status(), "results": results }));
    Ok(())
}

/// Straight to the supervisor, as a hijacked process would.
fn ask_open(path: &Path) -> io::Result<()> {
    if !active() {
        return File::open(path).map(drop);
    }
    let reply = ask(Request::Open(sys::OpenRequest::read(path)))?;
    if reply.error.is_empty() { Ok(()) } else { Err(io::Error::other(reply.error)) }
}
