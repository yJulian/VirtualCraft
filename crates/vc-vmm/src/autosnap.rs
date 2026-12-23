//! Periodic automatic snapshots of the running VM ("every N hours while
//! running", `[auto_snapshot]` in `vm.toml`).
//!
//! They are driven by the VM process rather than the GUI, so they also happen
//! with the GUI closed. The policy is re-read from `vm.toml` on every check,
//! so changes apply to a running VM. A snapshot is live (memory and devices
//! included, the guest keeps running afterwards) and marked `auto`; the
//! retention limit is enforced at the next start (deleting needs a stopped
//! VM, see `vc_core::autosnap`).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use vc_core::autosnap::{self, Reason};
use vc_core::{snapshot, VmBundle};

use crate::vm::RunState;
use crate::vmm::CurrentVm;

/// How often the policy is checked.
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Wait after a failed attempt before trying again.
const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

pub fn spawn(current: CurrentVm, bundle: PathBuf) {
    let started = Utc::now();
    let _ = std::thread::Builder::new().name("auto-snapshot".into()).spawn(move || {
        let mut not_before = Instant::now();
        loop {
            std::thread::sleep(CHECK_INTERVAL);
            if Instant::now() < not_before {
                continue;
            }
            let Ok(vm_bundle) = VmBundle::open(&bundle) else { continue };
            let hours = vm_bundle.config.auto_snapshot.interval_hours;
            if hours == 0 {
                continue;
            }
            let Some(vm) = current.lock().unwrap().clone() else { continue };
            if vm.state() != RunState::Running {
                continue;
            }
            // Counted from the newest automatic snapshot, but at least from
            // the start of this process (a VM that was off for days is not
            // "due" the moment it boots).
            let last = snapshot::load(&vm_bundle).ok().and_then(|t| autosnap::newest_auto(&t)).map_or(started, |t| t.max(started));
            let now = Utc::now();
            if !autosnap::periodic_due(last, hours, now) {
                continue;
            }
            if !snapshot::supported(&vm_bundle) {
                not_before = Instant::now() + RETRY_AFTER;
                continue;
            }
            let name = autosnap::snapshot_name(Reason::Periodic, now);
            if let Err(e) = crate::vmm::live_snapshot(&vm, &bundle, &name, true) {
                eprintln!("Automatic snapshot failed: {e:#}");
                not_before = Instant::now() + RETRY_AFTER;
            }
        }
    });
}
