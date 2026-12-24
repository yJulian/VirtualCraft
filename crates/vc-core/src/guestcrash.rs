//! The record of a guest's crash (kernel panic, blue screen), as its pvpanic
//! driver reported it: `<bundle>/.runtime/guest-crash.json`. The VM process
//! writes it; GUI and CLI show it until the next start, also when the guest
//! rebooted or the VM was powered off meanwhile.

use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

use crate::bundle::VmBundle;
use crate::config::GuestCrashAction;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCrash {
    pub time: DateTime<Utc>,
    /// The guest handles the crash itself: its crash kernel writes a dump.
    #[serde(default)]
    pub dumping: bool,
    /// What the VM process did about it.
    #[serde(default)]
    pub action: GuestCrashAction,
    /// The guest was restarted since.
    #[serde(default)]
    pub rebooted: bool,
}

impl GuestCrash {
    /// One sentence for GUI and CLI.
    pub fn describe(&self) -> String {
        let time = self.time.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S");
        let after = match self.action {
            _ if self.dumping => ", its crash kernel took over",
            GuestCrashAction::Pause => "; the VM was paused",
            GuestCrashAction::PowerOff => "; the VM was powered off",
            _ => "",
        };
        let rebooted = if self.rebooted { "; the guest has rebooted since" } else { "" };
        format!("The guest system crashed on {time}{after}{rebooted}")
    }
}

fn file(vm: &VmBundle) -> PathBuf {
    vm.runtime_dir().join("guest-crash.json")
}

/// The crash since the last start of the VM, if there was one.
pub fn load(vm: &VmBundle) -> Option<GuestCrash> {
    serde_json::from_str(&fs::read_to_string(file(vm)).ok()?).ok()
}

pub fn save(vm: &VmBundle, crash: &GuestCrash) -> Result<()> {
    fs::create_dir_all(vm.runtime_dir())?;
    Ok(fs::write(file(vm), serde_json::to_string_pretty(crash)?)?)
}

/// Forgets the crash (a new start).
pub fn clear(vm: &VmBundle) {
    let _ = fs::remove_file(file(vm));
}

/// Notes that the guest was restarted after its crash.
pub fn mark_rebooted(vm: &VmBundle) {
    if let Some(crash) = load(vm).filter(|c| !c.rebooted) {
        let _ = save(vm, &GuestCrash { rebooted: true, ..crash });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions() {
        let mut c = GuestCrash { time: Utc::now(), dumping: false, action: GuestCrashAction::Pause, rebooted: false };
        assert!(c.describe().ends_with("; the VM was paused"));
        c.action = GuestCrashAction::Report;
        c.rebooted = true;
        assert!(c.describe().ends_with("; the guest has rebooted since"));
        c.dumping = true;
        assert!(c.describe().contains("crash kernel"));
        let back: GuestCrash = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }
}
