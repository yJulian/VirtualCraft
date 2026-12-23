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
    /// Run the bundle as Hyper-V VM instead of on the native VMM.
    #[arg(long)]
    hyperv: bool,
    /// Write stdout/stderr to this file (used when started elevated).
    #[arg(long)]
    log: Option<PathBuf>,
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
    (args.next().as_deref() == Some("--net-switch"))
        .then(|| vc_vmm::netswitch::run_switch(&args.next().unwrap_or_default()))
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
        vc_hyperv::proxy::run(vc_hyperv::proxy::ProxyArgs {
            bundle: a.bundle,
            monitor_port: a.monitor_port,
            session_port: a.session_port,
            serial_port: a.serial_port,
        })
    } else {
        vc_vmm::vmm::run(vc_vmm::vmm::VmmArgs {
            bundle: a.bundle,
            monitor_port: a.monitor_port,
            session_port: a.session_port,
            serial_port: a.serial_port,
            vnc_port: a.vnc_port,
        })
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
    vc_vmm::vmm::run(vc_vmm::vmm::VmmArgs {
        bundle: a.bundle,
        monitor_port: a.monitor_port,
        session_port: a.session_port,
        serial_port: a.serial_port,
        vnc_port: a.vnc_port,
    })
}
