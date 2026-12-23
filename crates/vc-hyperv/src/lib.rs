//! Hyper-V backend (deprecated): runs VirtualCraft bundles as Hyper-V VMs
//! (generation 2). Only kept for GPU partitioning (GPU-P), which WHPX cannot
//! offer; Secure Boot and TPM 2.0 run on the native VMM.
//!
//! The Hyper-V VM is created and updated from the bundle on every start
//! (PowerShell Hyper-V module, see `provision.ps1`); while it runs, a proxy
//! process translates VirtualCraft's monitor protocol to Hyper-V WMI.

pub mod backend;
#[cfg(windows)]
pub mod host;
#[cfg(windows)]
mod provision;
#[cfg(windows)]
pub mod proxy;

pub use backend::{hyperv_notes, HyperVBackend, DEPRECATED};

/// One-time setup: adds the current user to the local "Hyper-V
/// Administrators" group (well-known SID S-1-5-32-578), with a UAC prompt.
/// Takes effect after the next sign-in.
#[cfg(windows)]
pub fn grant_hyperv_access() -> anyhow::Result<()> {
    // The elevated PowerShell runs as the same user, so $env:USERNAME matches.
    let script = "Add-LocalGroupMember -SID 'S-1-5-32-578' -Member \"$env:USERDOMAIN\\$env:USERNAME\" -ErrorAction Stop";
    let args: Vec<std::ffi::OsString> = ["-NoProfile", "-NonInteractive", "-Command", script].iter().map(Into::into).collect();
    let pid = vc_core::process::spawn_elevated(std::path::Path::new("powershell.exe"), &args, &std::env::temp_dir())
        .map_err(|e| {
            if e.raw_os_error() == Some(1223) {
                anyhow::anyhow!("aborted: administrator rights were not granted")
            } else {
                anyhow::Error::new(e)
            }
        })?;
    while vc_core::process::process_alive(pid) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Ok(())
}
