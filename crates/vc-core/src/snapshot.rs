//! Snapshots: saved states of a powered-off VM's disks, UEFI variables and
//! TPM.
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

fn save(vm: &VmBundle, tree: &SnapshotTree) -> Result<()> {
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

/// Takes a snapshot of the (powered-off) VM.
pub fn create(vm: &VmBundle, name: &str) -> Result<Snapshot> {
    ensure_stopped(vm)?;
    let mut tree = load(vm)?;
    let disks = snapshot_disks(vm)?;
    let id = Uuid::new_v4();
    let tag = &id.simple().to_string()[..8];

    // Freeze every disk; undo the ones already done if one fails.
    let mut frozen: Vec<SnapshotDisk> = Vec::new();
    let undo = |frozen: &[SnapshotDisk]| {
        for f in frozen {
            let (disk, layer) = (vm.resolve(&f.disk), vm.resolve(&f.layer));
            let _ = fs::remove_file(&disk);
            let _ = fs::rename(&layer, &disk);
        }
    };
    for disk in &disks {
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
    };
    tree.snapshots.push(snapshot.clone());
    tree.current = Some(id);
    save(vm, &tree)?;
    Ok(snapshot)
}

/// Returns the VM to the state of snapshot `id`; the current state is lost.
pub fn restore(vm: &VmBundle, id: Uuid) -> Result<()> {
    ensure_stopped(vm)?;
    let mut tree = load(vm)?;
    let snapshot = tree.get(id).context("snapshot not found")?.clone();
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
        fs::copy(vm.resolve(nvram), vm.nvram_dir().join(NVRAM_FILE)).context("restore UEFI variable store")?;
    }
    if let Some(tpm) = &snapshot.tpm {
        fs::copy(vm.resolve(tpm), vm.tpm_state_path()).context("restore TPM state")?;
    }
    tree.current = Some(id);
    save(vm, &tree)
}

/// Deletes snapshot `id`. Its data is merged into whatever builds on it
/// (later snapshots and/or the current state), so no other state changes.
pub fn delete(vm: &VmBundle, id: Uuid) -> Result<()> {
    ensure_stopped(vm)?;
    let mut tree = load(vm)?;
    let snapshot = tree.get(id).context("snapshot not found")?.clone();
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
    for copy in snapshot.nvram.iter().chain(&snapshot.tpm) {
        let _ = fs::remove_file(vm.resolve(copy));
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
