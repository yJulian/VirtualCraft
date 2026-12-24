//! Large pages (2 MiB) for guest RAM.
//!
//! Linux: transparent huge pages. The memory is aligned so that 2 MiB blocks
//! of the guest are 2 MiB blocks of the host, and `madvise` asks for them.
//! That needs no setup and no rights, ordinary pages fill the gaps, and
//! pieces given back by the balloon split a block again. (Reserved hugetlbfs
//! pages would need an administrator and could not be given back in pieces.)
//!
//! Windows: only through `MEM_LARGE_PAGES`. That needs the privilege "Lock
//! pages in memory", which accounts do not have by default and which the VM
//! process gives up in its sandbox; the memory could be neither paged out nor
//! given back by the balloon. VirtualCraft does not use it.

use std::sync::OnceLock;

use anyhow::{bail, Result};
use serde::Serialize;
use vc_core::LargePages;

/// What became of the setting, for the log and `query-status`.
#[derive(Debug, Clone, Serialize)]
pub struct LargePageStatus {
    pub mode: String,
    pub active: bool,
    pub detail: String,
}

/// Whether this host offers large pages for guest memory, or why not.
/// The answer is found once, before the sandbox closes `/sys`.
pub fn support() -> Result<(), &'static str> {
    static SUPPORT: OnceLock<Result<(), &'static str>> = OnceLock::new();
    *SUPPORT.get_or_init(detect)
}

#[cfg(target_os = "linux")]
fn detect() -> Result<(), &'static str> {
    match std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled") {
        Ok(s) => thp_enabled(&s),
        Err(_) => Err("this kernel has no transparent huge pages"),
    }
}

/// `always [madvise] never`: the word in brackets is in effect.
#[cfg(any(target_os = "linux", test))]
fn thp_enabled(setting: &str) -> Result<(), &'static str> {
    match setting.split_whitespace().find_map(|w| w.strip_prefix('[')?.strip_suffix(']')) {
        Some("always" | "madvise") => Ok(()),
        _ => Err("transparent huge pages are turned off on this computer (/sys/kernel/mm/transparent_hugepage/enabled)"),
    }
}

#[cfg(not(target_os = "linux"))]
fn detect() -> Result<(), &'static str> {
    Err("Windows gives large pages only to accounts with the right \"Lock pages in memory\", which the VM process does not have in \
         its sandbox, and such memory could not be returned to Windows")
}

/// Decides whether to use large pages. An error refuses the start.
pub fn decide(mode: LargePages, support: Result<(), &str>) -> Result<bool> {
    match (mode, support) {
        (LargePages::Off, _) => Ok(false),
        (_, Ok(())) => Ok(true),
        (LargePages::Auto, Err(_)) => Ok(false),
        (LargePages::Require, Err(why)) => {
            bail!("the VM is set to require large pages, but {why}. Set large pages to \"auto\" or \"off\" to start it")
        }
    }
}

/// `outcome`: what [`crate::memory::GuestMemory`] got (`None`: not tried).
pub fn status(mode: LargePages, support: Result<(), &str>, outcome: Option<Result<(), String>>) -> LargePageStatus {
    let (active, detail) = match (mode, outcome, support) {
        (LargePages::Off, ..) => (false, "off".to_string()),
        (_, Some(Ok(())), _) => (true, "transparent huge pages (2 MiB) where the host has them free".to_string()),
        (_, Some(Err(e)), _) => (false, format!("not available, using 4 KiB pages: {e}")),
        (_, None, Err(why)) => (false, format!("not available, using 4 KiB pages: {why}")),
        (_, None, Ok(())) => (false, "not used".to_string()),
    };
    LargePageStatus { mode: mode.id().into(), active, detail }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_setting() {
        assert!(thp_enabled("always [madvise] never\n").is_ok());
        assert!(thp_enabled("[always] madvise never\n").is_ok());
        assert!(thp_enabled("always madvise [never]\n").is_err());
        assert!(thp_enabled("").is_err());
    }

    #[test]
    fn auto_falls_back_and_require_refuses() {
        assert!(!decide(LargePages::Off, Ok(())).unwrap());
        assert!(decide(LargePages::Auto, Ok(())).unwrap());
        assert!(decide(LargePages::Require, Ok(())).unwrap());
        assert!(!decide(LargePages::Auto, Err("no")).unwrap());
        let e = decide(LargePages::Require, Err("there are none")).unwrap_err().to_string();
        assert!(e.contains("there are none") && e.contains("auto"), "{e}");
        // The fallback is visible.
        let s = status(LargePages::Auto, Err("there are none"), None);
        assert!(!s.active && s.detail.contains("there are none") && s.detail.contains("4 KiB"));
        assert!(status(LargePages::Auto, Ok(()), Some(Ok(()))).active);
    }
}
