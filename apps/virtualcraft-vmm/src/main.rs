//! `virtualcraft-vmm` – runs a single VM on the native WHPX backend.
//! Normally started by `virtualcraft` / `virtualcraft-cli`, not by hand.

use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(version, about = "VirtualCraft nativer VM-Prozess (WHPX)")]
struct Args {
    /// VM bundle directory (*.vcvm)
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    qmp_port: u16,
    #[arg(long)]
    session_port: u16,
    #[arg(long)]
    serial_port: u16,
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    vc_whpx::vmm::run(vc_whpx::vmm::VmmArgs {
        bundle: a.bundle,
        qmp_port: a.qmp_port,
        session_port: a.session_port,
        serial_port: a.serial_port,
    })
}

#[cfg(not(windows))]
fn main() -> anyhow::Result<()> {
    let _ = Args::parse();
    anyhow::bail!("Das native Backend benötigt Windows (WHPX)")
}
