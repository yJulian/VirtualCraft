//! Automatic ballooning ("dynamic memory light"): every few seconds the VM
//! process compares the guest's free memory (stats queue of the balloon) with
//! the host's memory pressure and moves the balloon target between a minimum
//! and the full RAM.
//!
//! * The guest runs low: the memory comes back at once (fast, no rate limit).
//! * The host is under pressure and the guest has plenty free: the guest is
//!   shrunk in small steps (never below what it uses plus a headroom).
//! * The host has plenty of memory again: the guest is slowly given back its RAM.
//!
//! The decision is a pure function ([`decide`]) so that it can be tested; the
//! settings are re-read from `vm.toml` on every round, like the automatic
//! snapshots, so changes apply to a running VM.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use vc_core::VmBundle;

use crate::vm::RunState;
use crate::vmm::CurrentVm;

/// How often the policy runs.
const INTERVAL: Duration = Duration::from_secs(5);
/// Guest statistics older than this are not trusted.
const STATS_MAX_AGE: Duration = Duration::from_secs(20);
/// After the guest got memory back, it is not shrunk again for this long.
const SHRINK_COOLDOWN: Duration = Duration::from_secs(30);
const MIB: u64 = 1 << 20;

/// Host memory pressure with hysteresis: starts below 20 % free, ends at 35 %.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pressure {
    Relaxed,
    Normal,
    High,
    Severe,
}

/// Everything the decision needs (bytes).
#[derive(Debug, Clone, Copy)]
pub struct Input {
    pub ram: u64,
    pub min: u64,
    /// Size the guest is currently asked to have.
    pub target: u64,
    /// Size the guest reports to have after ballooning.
    pub actual: u64,
    /// `MemAvailable` of the guest.
    pub guest_available: u64,
    pub pressure: Pressure,
    pub since_grow: Duration,
}

/// Default lower limit: a quarter of the RAM, at least 1 GiB (but never more than the RAM).
pub fn default_min(ram: u64) -> u64 {
    (ram / 4).max(1024 * MIB).min(ram)
}

/// Lower limit as configured (`balloon_min_mib`, 0 = default), within `[256 MiB, ram]`.
pub fn effective_min(ram: u64, configured_mib: u32) -> u64 {
    if configured_mib == 0 {
        default_min(ram)
    } else {
        (configured_mib as u64 * MIB).clamp(256 * MIB.min(ram), ram)
    }
}

/// Classifies the host memory (`free` of `total` bytes), given the previous state.
pub fn pressure(prev: Pressure, free: u64, total: u64) -> Pressure {
    if total == 0 {
        return Pressure::Normal;
    }
    let pct = free as f64 * 100.0 / total as f64;
    // Absolute floor so that big hosts do not wait for 20 % (6 GiB of 32).
    let low = free < 2048 * MIB;
    match prev {
        _ if pct < 10.0 || free < 1024 * MIB => Pressure::Severe,
        _ if pct < 20.0 || low => Pressure::High,
        Pressure::High | Pressure::Severe if pct < 35.0 => Pressure::High,
        _ if pct >= 35.0 => Pressure::Relaxed,
        _ => Pressure::Normal,
    }
}

/// The new balloon target, or `None` to keep the current one.
pub fn decide(i: &Input) -> Option<u64> {
    let ram = i.ram;
    let min = i.min.min(ram);
    let used = i.actual.saturating_sub(i.guest_available);
    let headroom = (512 * MIB).max(used / 3);
    let desired = (used + headroom).clamp(min, ram);
    let step = (ram / 16).max(256 * MIB);
    let hysteresis = (ram / 16).max(256 * MIB);

    let low_limit = (256 * MIB).max(i.actual / 16);
    let new = if i.guest_available < low_limit {
        // Running low: give memory back now, generously.
        i.target.max(i.actual).saturating_add((ram / 4).max(512 * MIB)).max(desired).min(ram)
    } else if matches!(i.pressure, Pressure::High | Pressure::Severe) {
        let step = if i.pressure == Pressure::Severe { step * 2 } else { step };
        if i.since_grow < SHRINK_COOLDOWN || desired + hysteresis > i.target {
            // Nothing to reclaim, or too soon after the guest needed memory.
            return None;
        }
        i.target.saturating_sub(step).max(desired)
    } else if i.target < desired {
        // Not under pressure, but the guest needs more than it was given.
        (i.target + step).min(desired)
    } else if i.pressure == Pressure::Relaxed && i.target < ram {
        // Plenty of host memory: give the RAM back slowly.
        (i.target + step / 2).min(ram)
    } else {
        return None;
    };
    let new = new.clamp(min, ram) / 4096 * 4096;
    (new.abs_diff(i.target) >= 16 * MIB).then_some(new)
}

#[cfg(windows)]
fn host_memory() -> Option<(u64, u64)> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }
    let mut s = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: correctly sized struct with `length` set.
    (unsafe { GlobalMemoryStatusEx(&mut s) } != 0).then_some((s.avail_phys, s.total_phys))
}

/// `(available, total)` host RAM in bytes, from `/proc/meminfo`.
#[cfg(target_os = "linux")]
fn host_memory() -> Option<(u64, u64)> {
    parse_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

#[cfg(any(target_os = "linux", test))]
fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| -> Option<u64> {
        let line = text.lines().find(|l| l.starts_with(name))?;
        let kib: u64 = line[name.len()..].trim().trim_end_matches("kB").trim().parse().ok()?;
        Some(kib * 1024)
    };
    Some((field("MemAvailable:")?, field("MemTotal:")?))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn host_memory() -> Option<(u64, u64)> {
    None
}

pub fn spawn(current: CurrentVm, bundle: PathBuf) {
    let _ = std::thread::Builder::new().name("balloon-auto".into()).spawn(move || {
        let mut state = Pressure::Normal;
        let mut last_grow = Instant::now();
        let mut was_on = false;
        loop {
            std::thread::sleep(INTERVAL);
            let Ok(vm_bundle) = VmBundle::open(&bundle) else { continue };
            let hw = &vm_bundle.config.hardware;
            if !hw.balloon_auto {
                was_on = false;
                continue;
            }
            let Some(vm) = current.lock().unwrap().clone() else { continue };
            if vm.state() != RunState::Running {
                continue;
            }
            let Some(balloon) = vm.balloon() else { continue };
            if !was_on {
                eprintln!("Automatic ballooning on (minimum {} MiB)", effective_min(hw.memory_mib as u64 * MIB, hw.balloon_min_mib) / MIB);
                was_on = true;
            }
            balloon.refresh_stats();
            let shared = balloon.shared();
            let Some((available, age)) = shared.guest_available() else { continue };
            if age > STATS_MAX_AGE {
                continue;
            }
            let Some((free, total)) = host_memory() else { continue };
            state = pressure(state, free, total);
            let ram = hw.memory_mib as u64 * MIB;
            let input = Input {
                ram,
                min: effective_min(ram, hw.balloon_min_mib),
                target: shared.target_bytes(),
                actual: shared.actual_bytes(),
                guest_available: available,
                pressure: state,
                since_grow: last_grow.elapsed(),
            };
            if let Some(new) = decide(&input) {
                if new > input.target {
                    last_grow = Instant::now();
                }
                eprintln!(
                    "Automatic ballooning: {} -> {} MiB (guest available {} MiB, host free {} of {} MiB, {:?})",
                    input.target / MIB,
                    new / MIB,
                    available / MIB,
                    free / MIB,
                    total / MIB,
                    state
                );
                balloon.set_target(new);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * MIB;

    #[test]
    fn parses_proc_meminfo() {
        let text = "MemTotal:       16303424 kB\nMemFree:         1234567 kB\nMemAvailable:    8151712 kB\n";
        assert_eq!(parse_meminfo(text), Some((8151712 * 1024, 16303424 * 1024)));
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
    }

    fn input() -> Input {
        Input {
            ram: 8 * GIB,
            min: 2 * GIB,
            target: 8 * GIB,
            actual: 8 * GIB,
            guest_available: 6 * GIB,
            pressure: Pressure::High,
            since_grow: Duration::from_secs(600),
        }
    }

    #[test]
    fn default_minimum_is_a_quarter_of_the_ram_but_at_least_a_gib() {
        assert_eq!(default_min(16 * GIB), 4 * GIB);
        assert_eq!(default_min(2 * GIB), GIB);
        assert_eq!(default_min(512 * MIB), 512 * MIB);
        assert_eq!(effective_min(8 * GIB, 0), 2 * GIB);
        assert_eq!(effective_min(8 * GIB, 3072), 3 * GIB);
        assert_eq!(effective_min(8 * GIB, 100_000), 8 * GIB);
    }

    #[test]
    fn pressure_has_hysteresis() {
        let total = 32 * GIB;
        assert_eq!(pressure(Pressure::Normal, 5 * GIB, total), Pressure::High); // 15 %
        assert_eq!(pressure(Pressure::Normal, 2 * GIB, total), Pressure::Severe); // 6 %
        assert_eq!(pressure(Pressure::Normal, 3 * GIB, total), Pressure::Severe); // 9 %
        // between 20 and 35 %: stays High once High, stays Normal when Normal
        assert_eq!(pressure(Pressure::High, 8 * GIB, total), Pressure::High);
        assert_eq!(pressure(Pressure::Normal, 8 * GIB, total), Pressure::Normal);
        assert_eq!(pressure(Pressure::High, 12 * GIB, total), Pressure::Relaxed);
        assert_eq!(pressure(Pressure::Normal, 100, 0), Pressure::Normal);
    }

    #[test]
    fn shrinks_in_small_steps_under_host_pressure() {
        // guest uses 2 GiB, 6 GiB available: desired = 2 + 0.67 -> 2.67 GiB
        let new = decide(&input()).unwrap();
        assert_eq!(new, 8 * GIB - 512 * MIB);
        // severe: twice the step
        let new = decide(&Input { pressure: Pressure::Severe, ..input() }).unwrap();
        assert_eq!(new, 8 * GIB - GIB);
    }

    #[test]
    fn never_shrinks_below_use_plus_headroom_or_the_minimum() {
        let i = Input { target: 3 * GIB, actual: 3 * GIB, guest_available: 600 * MIB, ..input() };
        // uses 2.4 GiB, headroom 0.8 -> desired 3.2 GiB > target: no shrink
        assert_eq!(decide(&i), None);
        let i = Input { target: 2 * GIB + 300 * MIB, actual: 2 * GIB + 300 * MIB, guest_available: 2 * GIB, ..input() };
        let i = Input { target: 2 * GIB + 600 * MIB, actual: 2 * GIB + 600 * MIB, ..i };
        // desired falls below the minimum: clamped at 2 GiB, one 512 MiB step down
        assert_eq!(decide(&i), Some(2 * GIB + 88 * MIB));
        let i = Input { target: 2 * GIB + 300 * MIB, actual: 2 * GIB + 300 * MIB, ..i };
        assert_eq!(decide(&i), None, "within the hysteresis of the minimum");
    }

    #[test]
    fn small_changes_are_ignored() {
        let i = Input { target: 2 * GIB + 5 * MIB, actual: 2 * GIB + 5 * MIB, guest_available: 2 * GIB, ..input() };
        assert_eq!(decide(&i), None, "within hysteresis of the minimum");
    }

    #[test]
    fn a_guest_running_low_gets_memory_back_at_once() {
        let i = Input { target: 3 * GIB, actual: 3 * GIB, guest_available: 100 * MIB, since_grow: Duration::ZERO, ..input() };
        let new = decide(&i).unwrap();
        assert_eq!(new, 5 * GIB); // + a quarter of the RAM
        // also when the host is under severe pressure
        assert!(decide(&Input { pressure: Pressure::Severe, ..i }).unwrap() > i.target);
        // but not beyond the RAM
        let i = Input { target: 7 * GIB, actual: 7 * GIB, guest_available: 50 * MIB, ..i };
        assert_eq!(decide(&i), Some(8 * GIB));
    }

    #[test]
    fn no_shrinking_right_after_growing() {
        let i = Input { since_grow: Duration::from_secs(5), ..input() };
        assert_eq!(decide(&i), None);
    }

    #[test]
    fn memory_returns_slowly_when_the_host_relaxes() {
        let i = Input { target: 3 * GIB, actual: 3 * GIB, guest_available: GIB, pressure: Pressure::Relaxed, ..input() };
        assert_eq!(decide(&i), Some(3 * GIB + 256 * MIB));
        // normal pressure: hold
        assert_eq!(decide(&Input { pressure: Pressure::Normal, ..i }), None);
        // already everything: hold
        let full = Input { target: 8 * GIB, actual: 8 * GIB, guest_available: 4 * GIB, pressure: Pressure::Relaxed, ..i };
        assert_eq!(decide(&full), None);
    }

    #[test]
    fn a_guest_needing_more_than_it_has_grows_without_pressure() {
        // uses 2.5 GiB of 3 GiB (500 MiB available): desired 3.33 GiB
        let i = Input { target: 3 * GIB, actual: 3 * GIB, guest_available: 512 * MIB, pressure: Pressure::Normal, ..input() };
        let new = decide(&i).unwrap();
        assert!(new > 3 * GIB && new <= 3 * GIB + 512 * MIB);
    }
}
