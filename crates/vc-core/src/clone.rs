//! Cloning VMs into new bundles.
//!
//! * **Full**: an independent copy of the VM's current state. Disk chains
//!   (snapshots) are flattened into standalone dynamic VHDX files.
//! * **Linked**: the clone's disks are differencing VHDX files on the frozen
//!   layers of one of the source's snapshots (absolute parent paths), so it
//!   is created instantly and shares the unchanged data. The snapshot records
//!   the clone as a dependent and cannot be deleted while it exists.
//!
//! The clone gets a new VM ID (the native backend derives the NIC's MAC
//! address from it) and a new creation time. Not carried over: snapshots,
//! the runtime and control directories, logs, and the **TPM state** – a clone must not
//! share the TPM identity (keys, BitLocker/Hello bindings) of the original,
//! so it starts with a fresh TPM (not encrypted, also when the original's
//! is: see [`crate::tpmkey`]). It also starts with fresh UEFI variables:
//! copied ones made OVMF drop clones into the UEFI shell, and installed
//! systems boot through the removable-media path (`\EFI\BOOT\BOOTX64.EFI`)
//! that Windows and Linux installers always set up. Linked clones always
//! boot cold, even from a live snapshot.
//!
//! Disks outside the bundle: a full clone copies writable ones in; read-only
//! disks, CD/DVD images and a boot ISO outside the bundle are only
//! referenced. A linked clone references everything it does not need to
//! write (including the files of the source bundle).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use uuid::Uuid;

use crate::bundle::{VmBundle, CONTROL_DIR, DISKS_DIR, NVRAM_DIR, RUNTIME_DIR, SNAPSHOTS_DIR};
use crate::config::{Disk, DiskFormat};
use crate::package::Progress;
use crate::runtime;
use crate::snapshot::{self, Dependent, Snapshot, SNAPSHOTS_FILE};

#[cfg(test)]
const NVRAM_FILE: &str = "efivars.fd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneMode {
    /// Independent copy of the current state.
    Full,
    /// Differencing disks on a snapshot of the source; `None` takes a new
    /// snapshot of the current state first.
    Linked { snapshot: Option<Uuid> },
}

/// Clones `src` into a new bundle below `dest_dir`; `progress` gets
/// `(bytes_done, bytes_total)`.
pub fn clone_vm(src: &VmBundle, name: &str, mode: CloneMode, dest_dir: &Path, progress: Progress) -> Result<VmBundle> {
    let name = name.trim();
    if name.is_empty() {
        bail!("The clone needs a name");
    }
    if src.config.template && matches!(mode, CloneMode::Linked { .. }) {
        // A template is never snapshotted; its clones are differencing disks on its own files.
        return crate::template::create_linked(src, name, dest_dir, progress);
    }
    let linked = match mode {
        CloneMode::Full => {
            if runtime::state(src).is_active() {
                bail!("“{}” is running – shut it down first to make a full clone", src.config.name);
            }
            None
        }
        CloneMode::Linked { snapshot: Some(id) } => {
            Some(snapshot::load(src)?.get(id).context("The snapshot to clone from does not exist")?.clone())
        }
        CloneMode::Linked { snapshot: None } => {
            check_linkable(src)?;
            Some(snapshot::create(src, &format!("Base of clone “{name}”"))?)
        }
    };
    let plan = plan_disks(src, linked.as_ref())?;

    let mut config = src.config.clone();
    config.id = Uuid::new_v4();
    config.hardware.tpm_key_vm = None;
    config.name = name.to_string();
    config.template = false;
    config.linked_base = None;
    config.created = Utc::now();
    config.disks = plan.iter().map(|p| p.disk.clone()).collect();
    if let (Some(iso), true) = (&mut config.boot.iso, linked.is_some()) {
        // A big installation image is shared, not copied.
        *iso = src.resolve(iso);
    }
    let dst = VmBundle::create(dest_dir, config)?;

    let result = fill(src, &dst, &plan, linked.as_ref(), progress).and_then(|()| {
        // Its own cloud-init identity (new instance ID and host name).
        if let Some(c) = crate::cloudimg::params(src) {
            crate::cloudimg::reseed(&dst, &c)?;
            let src_seed = src.root.join(crate::cloudimg::SEED_FILE);
            let mut own = dst.clone();
            for d in own.config.disks.iter_mut().filter(|d| d.cdrom && dst.resolve(&d.file) == src_seed) {
                d.file = crate::cloudimg::SEED_FILE.into();
            }
            own.save()?;
        }
        if let Some(s) = &linked {
            let dep = Dependent { vm: dst.config.id, name: dst.config.name.clone(), root: dst.root.clone() };
            snapshot::add_dependent(src, s.id, dep).context("record the clone in the source's snapshot")?;
        }
        Ok(())
    });
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&dst.root);
        return Err(e);
    }
    Ok(dst)
}

/// What happens to one disk of the source.
struct DiskPlan {
    /// The disk as it appears in the clone's `vm.toml`.
    disk: Disk,
    action: Action,
}

enum Action {
    /// Used where it is (CD/DVD images, read-only disks, outside the bundle).
    Reference,
    /// Plain file copy from this source file.
    Copy(PathBuf),
    /// Standalone VHDX with the contents of this (possibly differencing) file.
    Flatten(PathBuf),
    /// Differencing VHDX on this frozen layer.
    Link(PathBuf),
}

fn check_linkable(src: &VmBundle) -> Result<()> {
    for d in src.config.disks.iter().filter(|d| !d.cdrom && !d.readonly) {
        if d.format != DiskFormat::Vhdx {
            bail!("Linked clones need VHDX disks – {} is {}. Make a full clone instead.", d.file.display(), d.format.label());
        }
    }
    Ok(())
}

fn plan_disks(src: &VmBundle, linked: Option<&Snapshot>) -> Result<Vec<DiskPlan>> {
    let mut used: Vec<PathBuf> = src.config.disks.iter().filter(|d| src.contains(&d.file)).map(|d| d.file.clone()).collect();
    let mut plan = Vec::new();
    for d in &src.config.disks {
        let abs = src.resolve(&d.file);
        let inside = src.contains(&d.file);
        let writable = !d.cdrom && !d.readonly;
        let mut disk = d.clone();
        let action = match linked {
            Some(s) if writable => {
                if d.format != DiskFormat::Vhdx {
                    bail!("Linked clones need VHDX disks – {} is {}. Make a full clone instead.", d.file.display(), d.format.label());
                }
                let layer = s
                    .disks
                    .iter()
                    .find(|x| x.disk == d.file)
                    .with_context(|| format!("Snapshot “{}” does not cover the disk {}", s.name, d.file.display()))?;
                Action::Link(src.resolve(&layer.layer))
            }
            Some(_) => {
                disk.file = abs;
                Action::Reference
            }
            // Read-only media outside the bundle are shared; the rest is copied.
            None if !inside && !writable => Action::Reference,
            None if d.format == DiskFormat::Vhdx => Action::Flatten(abs),
            None => Action::Copy(abs),
        };
        if !matches!(action, Action::Reference) && !inside {
            disk.file = new_disk_path(&d.file, &used);
            used.push(disk.file.clone());
        }
        plan.push(DiskPlan { disk, action });
    }
    Ok(plan)
}

/// Bundle-relative path for a disk that lives outside the source bundle.
fn new_disk_path(original: &Path, used: &[PathBuf]) -> PathBuf {
    let stem = original.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "disk".into());
    let ext = original.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
    (1..)
        .map(|i| {
            let n = if i == 1 { stem.clone() } else { format!("{stem} ({i})") };
            PathBuf::from(format!("{DISKS_DIR}/{n}")).with_extension(&ext)
        })
        .find(|p| !used.contains(p))
        .expect("infinite iterator")
}

/// Files of the source bundle that a clone starts without.
fn skipped(src: &VmBundle, path: &Path, linked: bool) -> bool {
    let Ok(rel) = path.strip_prefix(&src.root) else { return true };
    let top = rel.components().next().map(|c| c.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
    let is_log = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("log"));
    let boot_iso = linked && src.config.boot.iso.as_ref().is_some_and(|i| src.resolve(i) == path);
    matches!(top.as_str(), RUNTIME_DIR | CONTROL_DIR | SNAPSHOTS_DIR | SNAPSHOTS_FILE | DISKS_DIR | NVRAM_DIR | "vm.toml" | crate::template::TEMPLATE_FILE)
        || top.ends_with(".tmp")
        || is_log
        || boot_iso
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

fn fill(src: &VmBundle, dst: &VmBundle, plan: &[DiskPlan], linked: Option<&Snapshot>, progress: Progress) -> Result<()> {
    let mut files = Vec::new();
    collect(&src.root, &mut files)?;
    files.retain(|f| !skipped(src, f, linked.is_some()));

    let size = |p: &Path| fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let total: u64 = files.iter().map(|f| size(f)).sum::<u64>()
        + plan
            .iter()
            .map(|p| match &p.action {
                Action::Copy(f) => size(f),
                Action::Flatten(f) => flatten_work(f),
                _ => 0,
            })
            .sum::<u64>();
    let mut done = 0u64;
    progress(0, total);

    for f in &files {
        let target = dst.root.join(f.strip_prefix(&src.root)?);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let base = done;
        vc_disk::copy::copy_file(f, &target, &mut |n| progress(base + n, total))?;
        done += size(f);
    }

    for p in plan {
        let target = dst.resolve(&p.disk.file);
        if matches!(p.action, Action::Reference) {
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let base = done;
        match &p.action {
            Action::Reference => {}
            Action::Link(layer) => vc_disk::vhdx::create_differencing(&target, layer)
                .with_context(|| format!("link {} to {}", target.display(), layer.display()))?,
            Action::Copy(from) => {
                vc_disk::copy::copy_file(from, &target, &mut |n| progress(base + n, total))?;
                done += size(from);
            }
            Action::Flatten(from) => {
                // A standalone VHDX is a plain copy; only chains need merging.
                if vc_disk::vhdx::parent_of(from)?.is_some() {
                    vc_disk::copy::flatten(from, &target, &mut |n| progress(base + n, total))?;
                } else {
                    vc_disk::copy::copy_file(from, &target, &mut |n| progress(base + n, total))?;
                }
                done += flatten_work(from);
            }
        }
    }
    progress(total, total);
    Ok(())
}

/// Bytes of work for a VHDX: the virtual size for a chain (it is read through
/// and rewritten), else the file size.
fn flatten_work(path: &Path) -> u64 {
    let file_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    match vc_disk::vhdx::parent_of(path) {
        Ok(Some(_)) => vc_disk::open(path, vc_disk::NativeFormat::Vhdx, true).map_or(file_len, |d| d.size()),
        _ => file_len,
    }
}

/// Default name for a clone of `name` that is not in `taken` yet.
pub fn default_clone_name(name: &str, taken: &[String]) -> String {
    let first = format!("{name} (clone)");
    if !taken.contains(&first) {
        return first;
    }
    (2..).map(|i| format!("{name} (clone {i})")).find(|n| !taken.contains(n)).expect("infinite iterator")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DiskInterface, OsType, VmConfig};
    use vc_disk::NativeFormat;

    fn disk(file: &str, format: DiskFormat, readonly: bool, cdrom: bool) -> Disk {
        Disk { file: file.into(), format, interface: DiskInterface::Sata, readonly, cdrom, limit: Default::default() }
    }

    /// Source VM with a VHDX disk, plus an ISO outside the bundle.
    fn source() -> (PathBuf, VmBundle) {
        let tmp = std::env::temp_dir().join(format!("vc-clone-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let iso = tmp.join("install.iso");
        fs::write(&iso, b"iso").unwrap();
        let mut cfg = VmConfig::new("Src", OsType::Windows);
        cfg.disks.push(disk("disks/disk0.vhdx", DiskFormat::Vhdx, false, false));
        cfg.disks.push(disk(iso.to_str().unwrap(), DiskFormat::Raw, true, true));
        let vm = VmBundle::create(&tmp.join("lib"), cfg).unwrap();
        vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        fs::create_dir_all(vm.nvram_dir()).unwrap();
        fs::write(vm.nvram_dir().join(NVRAM_FILE), "vars").unwrap();
        fs::write(vm.tpm_state_path(), "tpm").unwrap();
        fs::create_dir_all(vm.runtime_dir()).unwrap();
        fs::write(vm.runtime_dir().join("monitor"), "x").unwrap();
        fs::write(vm.root.join("process.log"), "log").unwrap();
        (tmp, vm)
    }

    fn write(path: &Path, text: &[u8]) {
        let mut d = vc_disk::open(path, NativeFormat::Vhdx, false).unwrap();
        d.write_at(0, text).unwrap();
        d.flush().unwrap();
    }

    fn read(path: &Path) -> Vec<u8> {
        let mut d = vc_disk::open(path, NativeFormat::Vhdx, true).unwrap();
        let mut buf = vec![0u8; 5];
        d.read_at(0, &mut buf).unwrap();
        buf
    }

    fn disk0(vm: &VmBundle) -> PathBuf {
        vm.root.join("disks/disk0.vhdx")
    }

    fn files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        collect(root, &mut out).unwrap();
        out.into_iter().map(|p| p.strip_prefix(root).unwrap().to_path_buf()).collect()
    }

    #[test]
    fn full_clone_flattens_and_starts_fresh() {
        let (tmp, mut vm) = source();
        write(&disk0(&vm), b"one..");
        snapshot::create(&vm, "A").unwrap();
        write(&disk0(&vm), b"two..");
        // A raw disk outside the bundle is copied in.
        let extra = tmp.join("extra.img");
        fs::write(&extra, b"raw data").unwrap();
        vm.config.disks.push(disk(extra.to_str().unwrap(), DiskFormat::Raw, false, false));
        vm.save().unwrap();

        let mut last = (0, 0);
        let c = clone_vm(&vm, " Copy ", CloneMode::Full, &tmp.join("lib"), &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(last.0, last.1);
        assert!(last.1 >= 8 << 20);

        assert_ne!(c.config.id, vm.config.id);
        assert_eq!(c.config.name, "Copy");
        assert!(c.config.created >= vm.config.created);
        assert_eq!(read(&disk0(&c)), b"two..", "current state, not the snapshot");
        assert_eq!(vc_disk::vhdx::parent_of(&disk0(&c)).unwrap(), None, "standalone");
        assert_eq!(c.config.disks[1].file, vm.config.disks[1].file, "the ISO is only referenced");
        assert_eq!(c.config.disks[2].file, PathBuf::from("disks/extra.img"));
        assert_eq!(fs::read(c.resolve(&c.config.disks[2].file)).unwrap(), b"raw data");
        assert!(!c.nvram_dir().join(NVRAM_FILE).exists(), "fresh UEFI variables");

        let mut names: Vec<_> = files(&c.root).iter().map(|p| p.to_string_lossy().replace('\\', "/")).collect();
        names.sort();
        assert_eq!(names, ["disks/disk0.vhdx", "disks/extra.img", "vm.toml"]);
        // Reopens as a regular bundle and the source is untouched.
        assert_eq!(VmBundle::open(&c.root).unwrap().config, c.config);
        assert_eq!(read(&disk0(&vm)), b"two..");
        assert_eq!(snapshot::load(&vm).unwrap().snapshots.len(), 1);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn linked_clone_builds_on_a_snapshot() {
        let (tmp, vm) = source();
        write(&disk0(&vm), b"one..");
        let a = snapshot::create(&vm, "A").unwrap();
        write(&disk0(&vm), b"two..");

        let c = clone_vm(&vm, "Linked", CloneMode::Linked { snapshot: Some(a.id) }, &tmp.join("lib"), &mut |_, _| {}).unwrap();
        assert_eq!(read(&disk0(&c)), b"one..");
        let layer = vm.resolve(&a.disks[0].layer);
        assert_eq!(vc_disk::vhdx::parent_of(&disk0(&c)).unwrap().unwrap(), layer);
        assert!(fs::metadata(disk0(&c)).unwrap().len() < 8 << 20, "no data copied");
        assert_eq!(fs::read_to_string(c.tpm_state_path()).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        assert_eq!(c.config.disks[1].file, vm.config.disks[1].file);

        // Writes on either side stay separate.
        write(&disk0(&c), b"clone");
        assert_eq!(read(&disk0(&vm)), b"two..");
        assert_eq!(read(&vm.resolve(&a.disks[0].layer)), b"one..");

        // The snapshot cannot go while the clone exists.
        let tree = snapshot::load(&vm).unwrap();
        assert_eq!(tree.get(a.id).unwrap().dependents.len(), 1);
        let err = format!("{:#}", snapshot::delete(&vm, a.id).unwrap_err());
        assert!(err.contains("Linked") || err.contains("linked clone"), "{err}");
        assert!(err.contains("“Linked”"), "{err}");
        assert!(layer.exists());
        // Restoring is fine (it leaves the frozen files alone) and the clone still works.
        snapshot::restore(&vm, a.id).unwrap();
        assert_eq!(read(&disk0(&c)), b"clone");

        // Without the clone the snapshot can be deleted.
        fs::remove_dir_all(&c.root).unwrap();
        snapshot::delete(&vm, a.id).unwrap();
        assert!(snapshot::load(&vm).unwrap().is_empty());
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn linked_clone_of_the_current_state_takes_a_snapshot() {
        let (tmp, vm) = source();
        write(&disk0(&vm), b"now..");
        let c = clone_vm(&vm, "Now", CloneMode::Linked { snapshot: None }, &tmp.join("lib"), &mut |_, _| {}).unwrap();
        assert_eq!(read(&disk0(&c)), b"now..");
        let tree = snapshot::load(&vm).unwrap();
        assert_eq!(tree.snapshots.len(), 1);
        assert_eq!(tree.snapshots[0].dependents[0].vm, c.config.id);
        assert!(!c.nvram_dir().join(NVRAM_FILE).exists(), "fresh UEFI variables");
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn linked_clone_needs_vhdx_and_leaves_nothing_behind() {
        let (tmp, mut vm) = source();
        let raw = tmp.join("raw.img");
        fs::write(&raw, b"x").unwrap();
        vm.config.disks.push(disk(raw.to_str().unwrap(), DiskFormat::Raw, false, false));
        vm.save().unwrap();
        let lib = tmp.join("lib");
        let before = fs::read_dir(&lib).unwrap().count();
        let err = clone_vm(&vm, "X", CloneMode::Linked { snapshot: None }, &lib, &mut |_, _| {}).unwrap_err();
        assert!(format!("{err:#}").contains("VHDX"));
        assert!(snapshot::load(&vm).unwrap().is_empty(), "no snapshot taken for a clone that cannot work");
        assert_eq!(fs::read_dir(&lib).unwrap().count(), before);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn clone_names() {
        assert_eq!(default_clone_name("VM", &[]), "VM (clone)");
        assert_eq!(default_clone_name("VM", &["VM (clone)".into()]), "VM (clone 2)");
    }
}
