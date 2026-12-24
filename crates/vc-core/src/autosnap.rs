//! Automatic snapshots: policy (`[auto_snapshot]` in `vm.toml`), naming and
//! retention.
//!
//! * "Before each start" runs in the start path shared by GUI and CLI
//!   (`vc_backends::Backends::start`), while the VM is still stopped.
//! * "Every N hours while running" is driven by the VM process (native
//!   backend, `vc-vmm/src/autosnap.rs`), so it keeps working with the GUI
//!   closed. It takes live snapshots; the policy is re-read from `vm.toml`,
//!   so changes apply to a running VM.
//! * Retention: only snapshots marked `auto` are pruned, the oldest beyond
//!   `keep` first, never one a linked clone builds on and never the one the
//!   next start resumes from. Deleting a snapshot needs a stopped VM, so
//!   pruning happens in the start path (after the new snapshot); a VM that
//!   runs for weeks may temporarily hold more than `keep`.

use anyhow::Result;
use chrono::{DateTime, Duration, Local, Utc};
use uuid::Uuid;

use crate::bundle::VmBundle;
use crate::runtime;
use crate::snapshot::{self, Snapshot, SnapshotTree};

/// Why an automatic snapshot is taken (part of its name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    BeforeStart,
    Periodic,
    /// The state saved when the host shuts down.
    HostShutdown,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Reason::BeforeStart => "before start",
            Reason::Periodic => "periodic",
            Reason::HostShutdown => "saved at Windows shutdown",
        }
    }
}

/// Name of an automatic snapshot, e.g. `Auto: before start (2026-12-07 14:03)`.
pub fn snapshot_name(reason: Reason, at: DateTime<Utc>) -> String {
    format!("Auto: {} ({})", reason.label(), at.with_timezone(&Local).format("%Y-%m-%d %H:%M"))
}

/// Snapshots that should go to respect `keep`, oldest first: automatic ones
/// beyond the newest `keep`, except those a linked clone builds on or the
/// next start resumes from. Manual snapshots are never listed.
pub fn select_prunable(tree: &SnapshotTree, keep: u32) -> Vec<Uuid> {
    let mut auto: Vec<&Snapshot> = tree.snapshots.iter().filter(|s| s.auto).collect();
    auto.sort_by_key(|s| s.created);
    let excess = auto.len().saturating_sub(keep as usize);
    auto.into_iter()
        .take(excess)
        .filter(|s| tree.resume != Some(s.id) && s.live_dependents().is_empty())
        .map(|s| s.id)
        .collect()
}

/// Number of automatic snapshots beyond `keep` that wait for the next start
/// to be pruned. A running VM cannot prune: [`snapshot::delete`] merges the
/// snapshot's disk layer into the layers built on it, and every snapshot of
/// a running VM is an ancestor of the differencing chain the VM process has
/// open, so that merge would rewrite files in use.
pub fn pending_prune(vm: &VmBundle) -> usize {
    snapshot::load(vm).map(|t| select_prunable(&t, vm.config.auto_snapshot.keep).len()).unwrap_or(0)
}

/// Whether the periodic snapshot is due: `last` is the newest automatic
/// snapshot (or when the VM started, if there is none yet).
pub fn periodic_due(last: DateTime<Utc>, interval_hours: u32, now: DateTime<Utc>) -> bool {
    interval_hours > 0 && now - last >= Duration::hours(i64::from(interval_hours))
}

/// Newest automatic snapshot of a tree.
pub fn newest_auto(tree: &SnapshotTree) -> Option<DateTime<Utc>> {
    tree.snapshots.iter().filter(|s| s.auto).map(|s| s.created).max()
}

/// Deletes the snapshots [`select_prunable`] picks; the VM must be stopped.
/// Returns the names of the deleted ones; a snapshot that cannot be deleted
/// is skipped (the error of the first one is returned if nothing worked).
pub fn prune(vm: &VmBundle) -> Result<Vec<String>> {
    let tree = snapshot::load(vm)?;
    let mut deleted = Vec::new();
    let mut first_err = None;
    for id in select_prunable(&tree, vm.config.auto_snapshot.keep) {
        let name = tree.get(id).map(|s| s.name.clone()).unwrap_or_default();
        match snapshot::delete(vm, id) {
            Ok(()) => deleted.push(name),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) if deleted.is_empty() => Err(e),
        _ => Ok(deleted),
    }
}

/// The start path's hook: takes the "before start" snapshot of a stopped VM
/// (if the policy asks for one and the disks allow it) and prunes. Never
/// blocks the start: problems come back as a warning text.
pub fn before_start(vm: &VmBundle) -> Option<String> {
    let policy = &vm.config.auto_snapshot;
    if !policy.is_enabled() || runtime::state(vm).is_active() || !snapshot::supported(vm) {
        return None;
    }
    // A pending resume state belongs to the disks as they are.
    let resuming = snapshot::load(vm).map(|t| t.resume.is_some()).unwrap_or(false);
    let take = policy.before_start && !resuming;
    // Also with only the periodic policy: a VM that runs for a long time
    // cannot prune (see `pending_prune`), so this is where it catches up.
    let result = (|| {
        if take {
            let s = snapshot::create(vm, &snapshot_name(Reason::BeforeStart, Utc::now()))?;
            snapshot::mark_auto(vm, s.id)?;
        }
        prune(vm).map(drop)
    })();
    result.err().map(|e| format!("Automatic snapshot of “{}” failed: {e:#}", vm.config.name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::Dependent;

    fn snap(name: &str, age_h: i64, auto: bool) -> Snapshot {
        Snapshot {
            id: Uuid::new_v4(),
            name: name.into(),
            created: Utc::now() - Duration::hours(age_h),
            parent: None,
            disks: Vec::new(),
            nvram: None,
            tpm: None,
            state: None,
            dependents: Vec::new(),
            auto,
        }
    }

    fn names(tree: &SnapshotTree, ids: &[Uuid]) -> Vec<String> {
        ids.iter().map(|i| tree.get(*i).unwrap().name.clone()).collect()
    }

    #[test]
    fn prunes_oldest_automatic_only() {
        let tree = SnapshotTree {
            snapshots: vec![
                snap("manual-old", 100, false),
                snap("a1", 50, true),
                snap("a3", 10, true),
                snap("a2", 30, true),
                snap("manual-new", 1, false),
                snap("a4", 5, true),
            ],
            ..Default::default()
        };
        assert_eq!(names(&tree, &select_prunable(&tree, 2)), ["a1", "a2"]);
        assert!(select_prunable(&tree, 4).is_empty());
        assert!(select_prunable(&tree, 9).is_empty());
        // keep = 0 prunes every automatic snapshot, but not the manual ones.
        assert_eq!(select_prunable(&tree, 0).len(), 4);
    }

    #[test]
    fn keeps_snapshots_that_clones_or_resume_depend_on() {
        let dir = std::env::temp_dir().join(format!("vc-autosnap-clone-{}", Uuid::new_v4()));
        let clone = crate::bundle::VmBundle::create(&dir, crate::config::VmConfig::new("Clone", crate::config::OsType::Linux)).unwrap();
        let mut old = snap("old", 50, true);
        old.dependents.push(Dependent { vm: clone.config.id, name: "Clone".into(), root: clone.root.clone() });
        let gone = snap("gone-clone", 40, true);
        let mut gone = gone;
        gone.dependents.push(Dependent { vm: Uuid::new_v4(), name: "Deleted".into(), root: dir.join("nowhere") });
        let resume = snap("resume", 30, true);
        let tree = SnapshotTree {
            resume: Some(resume.id),
            snapshots: vec![old, gone, resume, snap("new", 1, true)],
            ..Default::default()
        };
        // Three beyond keep=1: the one with a live clone and the resume
        // target stay, the one whose clone no longer exists goes.
        assert_eq!(names(&tree, &select_prunable(&tree, 1)), ["gone-clone"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn periodic_timing() {
        let now = Utc::now();
        assert!(!periodic_due(now - Duration::minutes(59), 1, now));
        assert!(periodic_due(now - Duration::minutes(61), 1, now));
        assert!(!periodic_due(now - Duration::days(30), 0, now), "0 = off");
        let tree = SnapshotTree { snapshots: vec![snap("m", 1, false), snap("a", 7, true), snap("b", 3, true)], ..Default::default() };
        let newest = newest_auto(&tree).unwrap();
        assert!(now - newest < Duration::hours(4) && now - newest > Duration::hours(2));
    }

    #[test]
    fn names_say_what_happened() {
        let n = snapshot_name(Reason::BeforeStart, Utc::now());
        assert!(n.starts_with("Auto: before start ("), "{n}");
    }

    #[test]
    fn before_start_snapshots_prunes_and_keeps_manual() {
        use crate::config::{Disk, DiskFormat, DiskInterface, OsType, VmConfig};
        let tmp = std::env::temp_dir().join(format!("vc-autosnap-{}", Uuid::new_v4()));
        let mut cfg = VmConfig::new("Auto", OsType::Linux);
        cfg.disks.push(Disk {
            file: "disks/disk0.vhdx".into(),
            format: DiskFormat::Vhdx,
            interface: DiskInterface::Sata,
            readonly: false,
            cdrom: false,
            limit: Default::default(),
        });
        cfg.auto_snapshot = crate::config::AutoSnapshot { before_start: true, interval_hours: 0, keep: 2 };
        let vm = VmBundle::create(&tmp, cfg).unwrap();
        vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();

        snapshot::create(&vm, "Manual").unwrap();
        for _ in 0..4 {
            assert_eq!(before_start(&vm), None);
        }
        let tree = snapshot::load(&vm).unwrap();
        assert_eq!(tree.snapshots.iter().filter(|s| s.auto).count(), 2, "pruned down to keep");
        assert!(tree.snapshots.iter().any(|s| s.name == "Manual" && !s.auto), "manual snapshot survives");

        // A pending resume state, or a disabled policy, means no snapshot.
        let mut off = vm.clone();
        off.config.auto_snapshot.before_start = false;
        assert_eq!(before_start(&off), None);
        assert_eq!(snapshot::load(&vm).unwrap().snapshots.len(), 3);

        // Periodic only (long-running VM piled up snapshots): the next start
        // takes no snapshot but prunes down to keep.
        assert_eq!(pending_prune(&vm), 0);
        for _ in 0..3 {
            let s = snapshot::create(&vm, "Auto: periodic").unwrap();
            snapshot::mark_auto(&vm, s.id).unwrap();
        }
        let mut periodic = vm.clone();
        periodic.config.auto_snapshot = crate::config::AutoSnapshot { before_start: false, interval_hours: 6, keep: 2 };
        assert_eq!(pending_prune(&periodic), 3);
        assert_eq!(before_start(&periodic), None);
        let tree = snapshot::load(&vm).unwrap();
        assert_eq!(tree.snapshots.iter().filter(|s| s.auto).count(), 2);
        assert_eq!(tree.snapshots.len(), 3, "manual one kept, nothing new taken");
        assert_eq!(pending_prune(&periodic), 0);
        std::fs::remove_dir_all(tmp).unwrap();
    }
}
