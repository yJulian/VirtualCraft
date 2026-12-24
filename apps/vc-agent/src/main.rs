//! VirtualCraft guest agent for Windows.
//!
//! Runs in the user's session and speaks the VMware GuestRPC protocol over
//! the backdoor port, like open-vm-tools does on Linux: the host's
//! "DisplayTopology_Set"/"Resolution_Set" requests become a custom mode in
//! the vcdisp display driver (private escape) and a mode change.
//!
//! With `--clock-service` it is the Windows service that sets the guest's
//! clock after a snapshot was restored (see `clock.rs`).

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(all(windows, target_arch = "x86_64"))]
mod agent;

#[cfg(all(windows, target_arch = "x86_64"))]
fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--clock-service") => agent::clock::run_service(),
        _ => agent::run(),
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn main() {
    eprintln!("vc-agent runs inside Windows x64 guests only");
}
