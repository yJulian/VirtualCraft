//! `virtualcraft-vmm` – runs a single VM: natively on the host hypervisor
//! (WHPX), or with `--hyperv` as stand-in process for a Hyper-V VM; with
//! `--net-switch` it is the switch of an internal or host-only network.
//! Normally started by `virtualcraft` / `virtualcraft-cli`, not by hand.

use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(version, about = "VirtualCraft VM process (native VMM or Hyper-V)")]
struct Args {
    /// VM bundle directory (*.vcvm)
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    monitor_port: u16,
    #[arg(long)]
    session_port: u16,
    #[arg(long)]
    serial_port: u16,
    /// Serve the display over VNC on this port (settings from the bundle's [vnc]).
    #[arg(long)]
    vnc_port: Option<u16>,
    /// The key of the encrypted TPM state follows the control key on standard
    /// input (a pipe from the launcher).
    #[arg(long)]
    tpm_key_stdin: bool,
    /// Take the control key from a file next to runtime.json instead of standard
    /// input (when started elevated).
    #[arg(long, hide = true)]
    control_key_file: bool,
    /// Serve the serial console to every local program, without authentication
    #[arg(long)]
    serial_open: bool,
    /// Run the bundle as Hyper-V VM instead of on the native VMM.
    #[arg(long)]
    hyperv: bool,
    /// Write stdout/stderr to this file (used when started elevated).
    #[arg(long)]
    log: Option<PathBuf>,
    /// The confined VM process: its connection to the supervisor.
    #[arg(long, hide = true)]
    sandbox_worker: Option<String>,
    /// Self-test of the sandbox instead of running the VM.
    #[arg(long, hide = true)]
    sandbox_test: Option<PathBuf>,
}

/// Runs a VM on the native VMM: as supervisor or, started by it, as the
/// confined VM process (`vc_vmm::sandbox`).
fn run_native(a: Args) -> anyhow::Result<()> {
    if let Some(channel) = &a.sandbox_worker {
        vc_vmm::sandbox::enter(channel, &a.bundle, a.sandbox_test.as_deref())?;
    }
    let secrets = match &a.sandbox_test {
        None => read_secrets()?,
        // It serves nobody.
        Some(_) => Default::default(),
    };
    let (control, more) = match &a.sandbox_test {
        None => vc_core::runtime::parse_secret_input(&secrets)?,
        Some(_) => (vc_core::control::ControlKey::generate()?, ""),
    };
    let args = |tpm_key| vc_vmm::vmm::VmmArgs {
        control: control.clone(),
        serial_open: a.serial_open,
        bundle: a.bundle.clone(),
        monitor_port: a.monitor_port,
        session_port: a.session_port,
        serial_port: a.serial_port,
        vnc_port: a.vnc_port,
        tpm_key,
    };
    let tpm_key = || a.tpm_key_stdin.then(|| vc_core::tpmkey::StateKey::from_line(more)).transpose();
    if a.sandbox_worker.is_some() {
        let key = tpm_key()?;
        return vc_vmm::vmm::run(args(key));
    }
    // The log is this process's output already.
    let mut forward = Vec::new();
    let mut own = std::env::args().skip(1);
    while let Some(arg) = own.next() {
        if arg == "--log" {
            own.next();
        } else if !arg.starts_with("--log=") {
            forward.push(arg);
        }
    }
    vc_vmm::sandbox::start(args(None), forward, secrets.clone(), tpm_key, a.sandbox_test.clone())
}

/// The secrets from the launcher's pipe, read without std's buffer, which
/// would keep a copy.
fn read_secrets() -> anyhow::Result<vc_core::tpmkey::Passphrase> {
    use std::io::Read;
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&std::io::stdin()).try_clone_to_owned()?;
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned()?;
    let mut text = vc_core::tpmkey::Passphrase::new(String::with_capacity(4096));
    std::fs::File::from(handle).take(4096).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(windows)]
fn redirect_output(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetStdHandle(which: u32, handle: *mut std::ffi::c_void) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    let err = file.try_clone()?;
    // SAFETY: the handles stay open for the life of the process.
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, file.into_raw_handle());
        SetStdHandle(STD_ERROR_HANDLE, err.into_raw_handle());
    }
    Ok(())
}

/// `--net-switch <internal:name|host-only:name>`: runs the switch of a named
/// network (`vc_vmm::netswitch`), started by the first VM on that network.
fn net_switch() -> Option<anyhow::Result<()>> {
    let mut args = std::env::args().skip(1);
    (args.next().as_deref() == Some("--net-switch")).then(|| {
        vc_vmm::sandbox::enter_switch();
        vc_vmm::netswitch::run_switch(&args.next().unwrap_or_default())
    })
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    if let Some(r) = net_switch() {
        return r;
    }
    let a = Args::parse();
    if let Some(log) = &a.log {
        redirect_output(log)?;
    }
    if a.hyperv {
        let control = if a.control_key_file {
            vc_core::runtime::take_start_key(&vc_core::VmBundle::open(&a.bundle)?)?
        } else {
            vc_core::runtime::parse_secret_input(&read_secrets()?)?.0
        };
        vc_hyperv::proxy::run(vc_hyperv::proxy::ProxyArgs {
            control,
            serial_open: a.serial_open,
            bundle: a.bundle,
            monitor_port: a.monitor_port,
            session_port: a.session_port,
            serial_port: a.serial_port,
        })
    } else {
        run_native(a)
    }
}

#[cfg(unix)]
fn redirect_output(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    // SAFETY: duplicates our own descriptor onto stdout/stderr.
    unsafe {
        libc::dup2(file.as_raw_fd(), 1);
        libc::dup2(file.as_raw_fd(), 2);
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() -> anyhow::Result<()> {
    if let Some(r) = net_switch() {
        return r;
    }
    let a = Args::parse();
    #[cfg(unix)]
    if let Some(log) = &a.log {
        redirect_output(log)?;
    }
    if a.hyperv {
        anyhow::bail!("Hyper-V VMs only run on Windows hosts");
    }
    run_native(a)
}
