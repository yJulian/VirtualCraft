//! Snapshots: saved states of a VM's disks, UEFI variables and TPM. Running
//! VMs on the native backend are snapshotted live by their VM process,
//! which also saves memory and device state; restoring such a snapshot
//! resumes the VM where it was at its next start.
//!
//! Each snapshot freezes the current file of every writable disk (renamed to
//! `<stem>.<id>.vhdx`) and the VM continues on a new differencing VHDX under
//! the original name, so `vm.toml` never changes. Snapshots form a tree; the
//! VM's current state builds on [`SnapshotTree::current`]. Hyper-V and the
//! native backend read the differencing chains directly.
//!
//! ```text
//! disks/disk0.1a2b3c4d.vhdx   snapshot "Installed" (the former base disk)
//! disks/disk0.5e6f7a8b.vhdx   snapshot "Updated" (changes since "Installed")
//! disks/disk0.vhdx            current state (changes since "Updated")
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bundle::VmBundle;
use crate::config::DiskFormat;
use crate::runtime;

pub const SNAPSHOTS_FILE: &str = "snapshots.toml";
const NVRAM_FILE: &str = "efivars.fd";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotTree {
    /// Snapshot the current state builds on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Uuid>,
    /// Live snapshot whose machine state the next start resumes from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<Uuid>,
    #[serde(default, rename = "snapshot")]
    pub snapshots: Vec<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: Uuid,
    pub name: String,
    pub created: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Uuid>,
    /// Frozen layer of each disk (bundle-relative paths).
    #[serde(default)]
    pub disks: Vec<SnapshotDisk>,
    /// Copy of the UEFI variable store, if the VM had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvram: Option<PathBuf>,
    /// Copy of the TPM state, if the VM had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm: Option<PathBuf>,
    /// Machine state (memory, processors, devices) of a live snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<PathBuf>,
    /// Linked clones whose disks are differencing files on this snapshot's
    /// frozen layers (see [`crate::clone`]); it cannot be deleted meanwhile.
    #[serde(default, rename = "dependent", skip_serializing_if = "Vec::is_empty")]
    pub dependents: Vec<Dependent>,
    /// Taken by an automatic policy ([`crate::autosnap`]); only these are
    /// ever pruned.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
}

/// A linked clone that builds on a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Dependent {
    /// ID of the cloned VM.
    pub vm: Uuid,
    pub name: String,
    /// Bundle directory of the clone (absolute).
    pub root: PathBuf,
}

impl Dependent {
    /// Whether the clone still exists (a deleted or replaced bundle no
    /// longer holds on to the snapshot).
    fn is_alive(&self) -> bool {
        VmBundle::open(&self.root).is_ok_and(|b| b.config.id == self.vm)
    }
}

impl Snapshot {
    /// Taken while the VM was running (restoring it resumes the VM).
    pub fn is_live(&self) -> bool {
        self.state.is_some()
    }

    /// The linked clones that still exist.
    pub fn live_dependents(&self) -> Vec<&Dependent> {
        self.dependents.iter().filter(|d| d.is_alive()).collect()
    }
}

/// Records that `clone` builds on snapshot `id` of `vm`.
pub fn add_dependent(vm: &VmBundle, id: Uuid, clone: Dependent) -> Result<()> {
    let mut tree = load(vm)?;
    let s = tree.snapshots.iter_mut().find(|s| s.id == id).context("snapshot not found")?;
    s.dependents.retain(|d| d.vm != clone.vm);
    s.dependents.push(clone);
    save(vm, &tree)
}

/// Marks a snapshot as automatic (prunable by the retention policy).
pub fn mark_auto(vm: &VmBundle, id: Uuid) -> Result<()> {
    let mut tree = load(vm)?;
    tree.snapshots.iter_mut().find(|s| s.id == id).context("snapshot not found")?.auto = true;
    save(vm, &tree)
}

/// Makes the next start resume from the machine state of live snapshot `id`
/// (like restoring it, but the disks stay as they are: only valid when the
/// VM was paused for the snapshot and has not run since).
pub fn set_resume(vm: &VmBundle, id: Uuid) -> Result<()> {
    let mut tree = load(vm)?;
    if !tree.get(id).context("snapshot not found")?.is_live() {
        bail!("snapshot has no machine state");
    }
    tree.resume = Some(id);
    save(vm, &tree)
}

/// Whether the VM's disks can be snapshotted at all (writable VHDX disks
/// inside the bundle).
pub fn supported(vm: &VmBundle) -> bool {
    snapshot_disks(vm).is_ok()
}

/// The running VM's side of a live snapshot (implemented by the native VMM;
/// the VM is paused meanwhile).
pub trait LiveVm {
    /// Writes the complete machine state of the new snapshot `id`:
    /// processors, memory, devices.
    fn save_state(&mut self, path: &Path, id: Uuid) -> Result<()>;
    /// Flushes and closes the writable disk images.
    fn release_disks(&mut self) -> Result<()>;
    /// Opens the disk images again (by then the new differencing files).
    fn reopen_disks(&mut self) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDisk {
    /// The disk's path in `vm.toml`.
    pub disk: PathBuf,
    /// File holding the disk's state at the snapshot.
    pub layer: PathBuf,
}

impl SnapshotTree {
    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    pub fn get(&self, id: Uuid) -> Option<&Snapshot> {
        self.snapshots.iter().find(|s| s.id == id)
    }

    pub fn children(&self, id: Uuid) -> impl Iterator<Item = &Snapshot> {
        self.snapshots.iter().filter(move |s| s.parent == Some(id))
    }

    /// Snapshots in tree order with their depth (for display).
    pub fn ordered(&self) -> Vec<(usize, &Snapshot)> {
        fn visit<'a>(t: &'a SnapshotTree, parent: Option<Uuid>, depth: usize, out: &mut Vec<(usize, &'a Snapshot)>) {
            let mut level: Vec<&Snapshot> = t.snapshots.iter().filter(|s| s.parent == parent).collect();
            level.sort_by_key(|s| s.created);
            for s in level {
                out.push((depth, s));
                visit(t, Some(s.id), depth + 1, out);
            }
        }
        let mut out = Vec::new();
        visit(self, None, 0, &mut out);
        out
    }

    /// Finds a snapshot by exact name or by (a prefix of) its ID.
    pub fn find(&self, query: &str) -> Result<&Snapshot> {
        if let Some(s) = self.snapshots.iter().find(|s| s.name == query) {
            return Ok(s);
        }
        let q = query.to_ascii_lowercase();
        let matches: Vec<&Snapshot> =
            self.snapshots.iter().filter(|s| !q.is_empty() && s.id.to_string().starts_with(&q)).collect();
        match matches.as_slice() {
            [s] => Ok(s),
            [] => bail!("No snapshot “{query}” found"),
            _ => bail!("“{query}” is ambiguous – use more of the snapshot ID"),
        }
    }
}

fn tree_path(vm: &VmBundle) -> PathBuf {
    vm.root.join(SNAPSHOTS_FILE)
}

pub fn load(vm: &VmBundle) -> Result<SnapshotTree> {
    let path = tree_path(vm);
    match fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).with_context(|| format!("{} is invalid", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SnapshotTree::default()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Writes `snapshots.toml` in place of [`save`] (see [`save_through`]).
pub type Saver = fn(&SnapshotTree) -> Result<()>;

static SAVER: std::sync::OnceLock<Saver> = std::sync::OnceLock::new();

/// Makes this process hand the snapshot tree to `saver` instead of writing
/// it: the sandboxed VM process may not write the bundle's top folder.
pub fn save_through(saver: Saver) {
    let _ = SAVER.set(saver);
}

pub fn save(vm: &VmBundle, tree: &SnapshotTree) -> Result<()> {
    if let Some(saver) = SAVER.get() {
        return saver(tree);
    }
    let path = tree_path(vm);
    if tree.is_empty() {
        if path.exists() {
            fs::remove_file(&path)?;
        }
        return Ok(());
    }
    let tmp = vm.root.join(format!("{SNAPSHOTS_FILE}.tmp"));
    fs::write(&tmp, toml::to_string_pretty(tree)?).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn ensure_stopped(vm: &VmBundle) -> Result<()> {
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – shut it down first", vm.config.name);
    }
    Ok(())
}

/// Disks covered by snapshots: all writable, non-CD disks. They must be
/// VHDX files inside the bundle (so packages carry the whole chain).
fn snapshot_disks(vm: &VmBundle) -> Result<Vec<PathBuf>> {
    let disks: Vec<_> = vm.config.disks.iter().filter(|d| !d.cdrom && !d.readonly).collect();
    if disks.is_empty() {
        bail!("“{}” has no writable disk to snapshot", vm.config.name);
    }
    for d in &disks {
        if d.format != DiskFormat::Vhdx {
            bail!("Snapshots need VHDX disks – {} is {}", d.file.display(), d.format.label());
        }
        if !vm.contains(&d.file) {
            bail!("Snapshots need disks inside the VM bundle – {} is outside", d.file.display());
        }
    }
    Ok(disks.iter().map(|d| d.file.clone()).collect())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Takes a snapshot. A running VM (native backend) is snapshotted live by
/// its VM process, including memory and device state.
pub fn create(vm: &VmBundle, name: &str) -> Result<Snapshot> {
    if runtime::state(vm).is_active() {
        let id: Uuid = runtime::live_snapshot(vm, name)?.parse().context("invalid snapshot ID")?;
        return load(vm)?.get(id).cloned().context("the VM process did not record the snapshot");
    }
    take(vm, name, None)
}

/// Takes a live snapshot from inside the VM process (see [`LiveVm`]).
pub fn create_live(vm: &VmBundle, name: &str, live: &mut dyn LiveVm) -> Result<Snapshot> {
    take(vm, name, Some(live))
}

/// A machine state to resume from.
#[derive(Debug, Clone, PartialEq)]
pub struct ResumeState {
    /// Its snapshot.
    pub id: Uuid,
    pub path: PathBuf,
}

impl ResumeState {
    fn of(vm: &VmBundle, s: &Snapshot) -> Option<ResumeState> {
        Some(ResumeState { id: s.id, path: vm.resolve(s.state.as_ref()?) })
    }
}

/// The machine state the next start will resume from, without clearing it
/// (checks before a start).
pub fn pending_resume_state(vm: &VmBundle) -> Result<Option<ResumeState>> {
    let tree = load(vm)?;
    Ok(tree.resume.and_then(|id| tree.get(id)).and_then(|s| ResumeState::of(vm, s)))
}

/// The machine state the next start should resume from (set by restoring a
/// live snapshot). Reading it clears it: it applies once.
pub fn take_resume_state(vm: &VmBundle) -> Result<Option<ResumeState>> {
    let mut tree = load(vm)?;
    let Some(id) = tree.resume.take() else { return Ok(None) };
    save(vm, &tree)?;
    Ok(tree.get(id).and_then(|s| ResumeState::of(vm, s)))
}

/// Name of a machine state that is not complete yet.
pub(crate) fn state_tmp(state: &Path) -> PathBuf {
    let mut name = state.as_os_str().to_owned();
    name.push(".tmp");
    name.into()
}

/// Deletes machine states that were never completed. Only for whoever writes
/// them: the VM's own process, or conversions of a stopped VM.
pub(crate) fn remove_state_leftovers(vm: &VmBundle) -> Result<()> {
    let dir = match fs::read_dir(vm.snapshots_dir()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        dir => dir?,
    };
    for entry in dir {
        let path = entry?.path();
        if path.to_string_lossy().ends_with(".vmstate.tmp") {
            fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
    }
    Ok(())
}

fn take(vm: &VmBundle, name: &str, mut live: Option<&mut dyn LiveVm>) -> Result<Snapshot> {
    crate::template::refuse_if_template(vm, "take a snapshot of")?;
    if live.is_none() {
        ensure_stopped(vm)?;
    }
    let mut tree = load(vm)?;
    let disks = snapshot_disks(vm)?;
    let id = Uuid::new_v4();
    let tag = &id.simple().to_string()[..8];

    // Live: machine state first, then the disk files are released so that
    // they can be renamed; they are reopened whatever happens.
    let mut state = None;
    if let Some(l) = live.as_deref_mut() {
        fs::create_dir_all(vm.snapshots_dir())?;
        let _ = remove_state_leftovers(vm);
        let path = vm.snapshots_dir().join(format!("{tag}.vmstate"));
        let tmp = state_tmp(&path);
        let saved = l.save_state(&tmp, id).and_then(|()| Ok(vc_tpm::seal::rename(&tmp, &path)?));
        if let Err(e) = saved {
            let _ = fs::remove_file(&tmp);
            return Err(e.context("save the machine state"));
        }
        if let Err(e) = l.release_disks() {
            let _ = l.reopen_disks();
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        state = Some(path);
    }
    let result = freeze(vm, &mut tree, &disks, id, tag, name, state.as_deref());
    if let Some(l) = live {
        let reopened = l.reopen_disks();
        if result.is_err() {
            if let Some(p) = &state {
                let _ = fs::remove_file(p);
            }
        }
        reopened.context("reopen the disks after the snapshot")?;
    }
    result
}

/// Freezes the disks and copies firmware and TPM state for snapshot `id`.
fn freeze(
    vm: &VmBundle,
    tree: &mut SnapshotTree,
    disks: &[PathBuf],
    id: Uuid,
    tag: &str,
    name: &str,
    state: Option<&Path>,
) -> Result<Snapshot> {

    // Freeze every disk; undo the ones already done if one fails.
    let mut frozen: Vec<SnapshotDisk> = Vec::new();
    let undo = |frozen: &[SnapshotDisk]| {
        for f in frozen {
            let (disk, layer) = (vm.resolve(&f.disk), vm.resolve(&f.layer));
            let _ = fs::remove_file(&disk);
            let _ = fs::rename(&layer, &disk);
        }
    };
    for disk in disks {
        let path = vm.resolve(disk);
        let stem = path.file_stem().context("disk without file name")?.to_string_lossy().into_owned();
        let layer = path.with_file_name(format!("{stem}.{tag}.vhdx"));
        let step = (|| -> Result<()> {
            fs::rename(&path, &layer).with_context(|| format!("rename {}", path.display()))?;
            if let Err(e) = vc_disk::vhdx::create_differencing(&path, &layer) {
                let _ = fs::remove_file(&path);
                let _ = fs::rename(&layer, &path);
                return Err(e);
            }
            Ok(())
        })();
        if let Err(e) = step {
            undo(&frozen);
            return Err(e);
        }
        frozen.push(SnapshotDisk { disk: disk.clone(), layer: vm.relativize(&layer) });
    }

    // Firmware variables and TPM state belong to the disks' state.
    let mut copies = Vec::new();
    let mut copy_state = |src: PathBuf, name: String, what: &str| -> Result<Option<PathBuf>> {
        if !src.is_file() {
            return Ok(None);
        }
        let copy = vm.nvram_dir().join(name);
        fs::copy(&src, &copy).with_context(|| format!("copy {what}"))?;
        copies.push(copy.clone());
        Ok(Some(vm.relativize(&copy)))
    };
    let states = copy_state(vm.nvram_dir().join(NVRAM_FILE), format!("efivars.{tag}.fd"), "UEFI variable store")
        .and_then(|n| Ok((n, copy_state(vm.tpm_state_path(), format!("tpm2.{tag}.json"), "TPM state")?)));
    let (nvram, tpm) = match states {
        Ok(s) => s,
        Err(e) => {
            undo(&frozen);
            for c in &copies {
                let _ = fs::remove_file(c);
            }
            return Err(e);
        }
    };

    let snapshot = Snapshot {
        id,
        name: name.trim().to_string(),
        created: Utc::now(),
        parent: tree.current,
        disks: frozen,
        nvram,
        tpm,
        state: state.map(|p| vm.relativize(p)),
        dependents: Vec::new(),
        auto: false,
    };
    tree.snapshots.push(snapshot.clone());
    tree.current = Some(id);
    save(vm, tree)?;
    Ok(snapshot)
}

/// Copies a file over another one, which is either the old or the complete
/// new one if this is interrupted.
fn replace_with_copy(from: &Path, to: &Path) -> Result<()> {
    let data = zeroize::Zeroizing::new(fs::read(from).with_context(|| format!("read {}", from.display()))?);
    vc_tpm::seal::write_atomic(to, &data)
}

/// Returns the VM to the state of snapshot `id`; the current state is lost.
pub fn restore(vm: &VmBundle, id: Uuid) -> Result<()> {
    crate::template::refuse_if_template(vm, "restore a snapshot of")?;
    ensure_stopped(vm)?;
    let mut tree = load(vm)?;
    let snapshot = tree.get(id).context("snapshot not found")?.clone();
    if let Some(state) = ResumeState::of(vm, &snapshot) {
        // The current state is still there and stays if this one is no use.
        crate::tpmkey::check_machine_state(vm, &state)
            .with_context(|| format!("Snapshot “{}” was not restored, nothing was changed", snapshot.name))?;
    }
    for d in &snapshot.disks {
        let (disk, layer) = (vm.resolve(&d.disk), vm.resolve(&d.layer));
        if !layer.is_file() {
            bail!("snapshot file {} is missing", layer.display());
        }
        if disk.exists() {
            fs::remove_file(&disk).with_context(|| format!("remove {}", disk.display()))?;
        }
        vc_disk::vhdx::create_differencing(&disk, &layer)?;
    }
    if let Some(nvram) = &snapshot.nvram {
        replace_with_copy(&vm.resolve(nvram), &vm.nvram_dir().join(NVRAM_FILE)).context("restore UEFI variable store")?;
    }
    if let Some(tpm) = &snapshot.tpm {
        replace_with_copy(&vm.resolve(tpm), &vm.tpm_state_path()).context("restore TPM state")?;
    }
    tree.current = Some(id);
    tree.resume = snapshot.is_live().then_some(id);
    save(vm, &tree)
}

/// Deletes snapshot `id`. Its data is merged into whatever builds on it
/// (later snapshots and/or the current state), so no other state changes.
pub fn delete(vm: &VmBundle, id: Uuid) -> Result<()> {
    crate::template::refuse_if_template(vm, "delete a snapshot of")?;
    ensure_stopped(vm)?;
    let mut tree = load(vm)?;
    let snapshot = tree.get(id).context("snapshot not found")?.clone();
    let clones = snapshot.live_dependents();
    if !clones.is_empty() {
        let names: Vec<String> = clones.iter().map(|d| format!("“{}”", d.name)).collect();
        bail!(
            "Snapshot “{}” cannot be deleted: the linked clone{} {} build{} on it. Delete the clone{} first.",
            snapshot.name,
            if names.len() == 1 { "" } else { "s" },
            names.join(", "),
            if names.len() == 1 { "s" } else { "" },
            if names.len() == 1 { "" } else { "s" },
        );
    }
    let children: Vec<Snapshot> = tree.children(id).cloned().collect();
    let current_depends = tree.current == Some(id);

    for d in &snapshot.disks {
        let layer = vm.resolve(&d.layer);
        let mut dependents: Vec<PathBuf> = children
            .iter()
            .filter_map(|c| c.disks.iter().find(|x| x.disk == d.disk))
            .map(|x| vm.resolve(&x.layer))
            .collect();
        if current_depends {
            dependents.push(vm.resolve(&d.disk));
        }
        for dep in dependents {
            let parent = vc_disk::vhdx::parent_of(&dep)?;
            if !parent.as_deref().is_some_and(|p| same_file(p, &layer)) {
                // Never delete a layer something might still depend on.
                bail!("{} is not based on {} – disk chain is inconsistent", dep.display(), layer.display());
            }
            vc_disk::vhdx::merge_parent_into(&dep)
                .with_context(|| format!("merge {} into {}", layer.display(), dep.display()))?;
        }
        if layer.exists() {
            fs::remove_file(&layer).with_context(|| format!("remove {}", layer.display()))?;
        }
    }
    for copy in snapshot.nvram.iter().chain(&snapshot.tpm).chain(&snapshot.state) {
        let _ = fs::remove_file(vm.resolve(copy));
    }
    if tree.resume == Some(id) {
        tree.resume = None;
    }

    for s in &mut tree.snapshots {
        if s.parent == Some(id) {
            s.parent = snapshot.parent;
        }
    }
    if tree.current == Some(id) {
        tree.current = snapshot.parent;
    }
    tree.snapshots.retain(|s| s.id != id);
    save(vm, &tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Disk, DiskInterface, OsType, VmConfig};

    fn bundle_with_disk() -> (PathBuf, VmBundle) {
        let tmp = std::env::temp_dir().join(format!("vc-snap-test-{}", Uuid::new_v4()));
        let mut cfg = VmConfig::new("Snap", OsType::Linux);
        cfg.disks.push(Disk {
            file: "disks/disk0.vhdx".into(),
            format: DiskFormat::Vhdx,
            interface: DiskInterface::Sata,
            readonly: false,
            cdrom: false,
            limit: Default::default(),
        });
        let vm = VmBundle::create(&tmp, cfg).unwrap();
        vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE)
            .unwrap();
        (tmp, vm)
    }

    fn write(vm: &VmBundle, text: &[u8]) {
        let mut d = vc_disk::open(&vm.root.join("disks/disk0.vhdx"), vc_disk::NativeFormat::Vhdx, false).unwrap();
        d.write_at(0, text).unwrap();
        d.flush().unwrap();
    }

    fn read(vm: &VmBundle) -> Vec<u8> {
        let mut d = vc_disk::open(&vm.root.join("disks/disk0.vhdx"), vc_disk::NativeFormat::Vhdx, true).unwrap();
        let mut buf = vec![0u8; 5];
        d.read_at(0, &mut buf).unwrap();
        buf
    }

    #[test]
    fn create_restore_delete() {
        let (tmp, vm) = bundle_with_disk();
        write(&vm, b"one..");
        let a = create(&vm, "A").unwrap();
        write(&vm, b"two..");
        let b = create(&vm, "B").unwrap();
        write(&vm, b"three");
        assert_eq!(load(&vm).unwrap().current, Some(b.id));

        restore(&vm, a.id).unwrap();
        assert_eq!(read(&vm), b"one..");
        write(&vm, b"four.");
        let c = create(&vm, "C").unwrap();
        let tree = load(&vm).unwrap();
        assert_eq!(tree.children(a.id).count(), 2, "B and C both build on A");
        assert_eq!(tree.ordered().iter().map(|(d, s)| (*d, s.name.as_str())).collect::<Vec<_>>(), [(0, "A"), (1, "B"), (1, "C")]);

        // Deleting A merges it into B, C and nothing else changes.
        delete(&vm, a.id).unwrap();
        assert_eq!(read(&vm), b"four.");
        restore(&vm, b.id).unwrap();
        assert_eq!(read(&vm), b"two..");
        restore(&vm, c.id).unwrap();
        assert_eq!(read(&vm), b"four.");
        assert!(load(&vm).unwrap().snapshots.iter().all(|s| s.parent.is_none()));

        // Deleting the current snapshot folds it into the current state.
        write(&vm, b"five.");
        delete(&vm, c.id).unwrap();
        assert_eq!(read(&vm), b"five.");
        delete(&vm, b.id).unwrap();
        let tree = load(&vm).unwrap();
        assert!(tree.is_empty() && tree.current.is_none());
        assert_eq!(read(&vm), b"five.");
        assert_eq!(vc_disk::vhdx::parent_of(&vm.root.join("disks/disk0.vhdx")).unwrap(), None);
        let files: Vec<_> = fs::read_dir(vm.root.join("disks")).unwrap().collect();
        assert_eq!(files.len(), 1, "all snapshot layers are gone");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn firmware_and_tpm_state_follow_the_snapshot() {
        let (tmp, vm) = bundle_with_disk();
        fs::create_dir_all(vm.nvram_dir()).unwrap();
        fs::write(vm.tpm_state_path(), "tpm-a").unwrap();
        fs::write(vm.nvram_dir().join(NVRAM_FILE), "vars-a").unwrap();
        let a = create(&vm, "A").unwrap();
        fs::write(vm.tpm_state_path(), "tpm-b").unwrap();
        fs::write(vm.nvram_dir().join(NVRAM_FILE), "vars-b").unwrap();
        restore(&vm, a.id).unwrap();
        assert_eq!(fs::read_to_string(vm.tpm_state_path()).unwrap(), "tpm-a");
        assert_eq!(fs::read_to_string(vm.nvram_dir().join(NVRAM_FILE)).unwrap(), "vars-a");
        delete(&vm, a.id).unwrap();
        assert_eq!(fs::read_dir(vm.nvram_dir()).unwrap().count(), 2, "copies removed");
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Stands in for the VM process: records the calls and checks that the
    /// disk is closed while it gets frozen.
    struct FakeVm<'a> {
        vm: &'a VmBundle,
        calls: Vec<&'static str>,
    }

    impl LiveVm for FakeVm<'_> {
        fn save_state(&mut self, path: &Path, _id: Uuid) -> Result<()> {
            self.calls.push("save");
            fs::write(path, "machine state")?;
            Ok(())
        }
        fn release_disks(&mut self) -> Result<()> {
            self.calls.push("release");
            Ok(())
        }
        fn reopen_disks(&mut self) -> Result<()> {
            self.calls.push("reopen");
            // The current disk is now a differencing file on the frozen layer.
            assert!(vc_disk::vhdx::parent_of(&self.vm.root.join("disks/disk0.vhdx"))?.is_some());
            Ok(())
        }
    }

    #[test]
    fn live_snapshot_resumes_once() {
        let (tmp, vm) = bundle_with_disk();
        write(&vm, b"live.");
        let mut fake = FakeVm { vm: &vm, calls: Vec::new() };
        let s = create_live(&vm, "Running", &mut fake).unwrap();
        assert_eq!(fake.calls, ["save", "release", "reopen"]);
        assert!(s.is_live());
        let state = vm.resolve(s.state.as_ref().unwrap());
        assert_eq!(fs::read_to_string(&state).unwrap(), "machine state");
        assert!(!state_tmp(&state).exists());
        let resume = ResumeState { id: s.id, path: state.clone() };

        write(&vm, b"later");
        assert_eq!(take_resume_state(&vm).unwrap(), None, "nothing to resume before a restore");
        restore(&vm, s.id).unwrap();
        assert_eq!(read(&vm), b"live.");
        assert_eq!(pending_resume_state(&vm).unwrap(), Some(resume.clone()));
        assert_eq!(pending_resume_state(&vm).unwrap(), Some(resume.clone()), "peeking keeps it");
        assert_eq!(take_resume_state(&vm).unwrap(), Some(resume));
        assert_eq!(pending_resume_state(&vm).unwrap(), None);
        assert_eq!(take_resume_state(&vm).unwrap(), None, "resumes only once");

        restore(&vm, s.id).unwrap();
        delete(&vm, s.id).unwrap();
        assert!(!state.exists(), "machine state removed with the snapshot");
        assert_eq!(load(&vm).unwrap().resume, None);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_failed_live_snapshot_leaves_nothing() {
        struct Failing;
        impl LiveVm for Failing {
            fn save_state(&mut self, path: &Path, _id: Uuid) -> Result<()> {
                fs::write(path, "half a machine st")?;
                bail!("disk full")
            }
            fn release_disks(&mut self) -> Result<()> {
                unreachable!()
            }
            fn reopen_disks(&mut self) -> Result<()> {
                unreachable!()
            }
        }
        let (tmp, vm) = bundle_with_disk();
        fs::create_dir_all(vm.snapshots_dir()).unwrap();
        // Of a VM process that was killed while it saved.
        fs::write(vm.snapshots_dir().join("0.vmstate.tmp"), "old").unwrap();
        assert!(format!("{:#}", create_live(&vm, "Fails", &mut Failing).unwrap_err()).contains("disk full"));
        assert!(load(&vm).unwrap().is_empty());
        assert_eq!(fs::read_dir(vm.snapshots_dir()).unwrap().count(), 0);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn find_by_name_or_id() {
        let (tmp, vm) = bundle_with_disk();
        let a = create(&vm, "Clean install").unwrap();
        let tree = load(&vm).unwrap();
        assert_eq!(tree.find("Clean install").unwrap().id, a.id);
        assert_eq!(tree.find(&a.id.to_string()[..6]).unwrap().id, a.id);
        assert!(tree.find("nope").is_err());
        fs::remove_dir_all(tmp).unwrap();
    }
}
