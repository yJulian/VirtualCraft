//! Templates and linked clones.
//!
//! A **template** is a stopped VM that was marked as such: it cannot be
//! started or changed (see [`check_save_allowed`]; only name, description,
//! group and tags may still change) and its disk files are read-only. A
//! **linked clone** is a new VM whose disks are differencing VHDX files on top
//! of the template's disks (absolute parent paths), so it is created instantly
//! and shares everything it does not write.
//!
//! The clone gets its own VM ID (the native backend derives the NIC's MAC
//! address from it), starts with fresh UEFI variables and a fresh TPM – the
//! `nvram` directory of the template is never copied – and, when the template
//! was made from a cloud image, with its own cloud-init seed (new instance ID
//! and host name). The guest's own `/etc/machine-id` lives in the disk;
//! run `cloud-init clean --machine-id` in the guest before marking a template.
//!
//! Protection of the base: `template.json` in the template records the
//! identity (VHDX data-write GUID) of every base disk and the clones built on
//! it. While live clones exist the template cannot be unmarked, removed or
//! deleted ([`guard_removal`]), its files are read-only, and a clone whose base
//! is missing or no longer matches reports exactly that when it is started
//! ([`verify_base`]). [`make_full`] turns a linked clone into an independent VM.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::bundle::{VmBundle, DISKS_DIR};
use crate::config::{Disk, DiskFormat, LinkedBase};
use crate::package::Progress;
use crate::{cloudimg, runtime, snapshot};

pub const TEMPLATE_FILE: &str = "template.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    disks: Vec<BaseDisk>,
    #[serde(default)]
    clones: Vec<CloneRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaseDisk {
    /// Bundle-relative path.
    file: PathBuf,
    /// VHDX data-write GUID when the VM was marked as a template.
    id: String,
}

/// A linked clone of a template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloneRef {
    pub vm: Uuid,
    pub name: String,
    /// Bundle directory of the clone (absolute).
    pub root: PathBuf,
}

impl CloneRef {
    /// Whether the clone still exists and still builds on `template_id`.
    fn is_alive(&self, template_id: Uuid) -> bool {
        VmBundle::open(&self.root)
            .is_ok_and(|b| b.config.id == self.vm && b.config.linked_base.as_ref().is_some_and(|l| l.template_id == template_id))
    }
}

fn state_path(vm: &VmBundle) -> PathBuf {
    vm.root.join(TEMPLATE_FILE)
}

fn load(vm: &VmBundle) -> Result<State> {
    let p = state_path(vm);
    let text = fs::read_to_string(&p).with_context(|| format!("read {} (is “{}” really a template?)", p.display(), vm.config.name))?;
    serde_json::from_str(&text).with_context(|| format!("{} is invalid", p.display()))
}

fn store(vm: &VmBundle, s: &State) -> Result<()> {
    let p = state_path(vm);
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(s)?).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

fn set_readonly(path: &Path, on: bool) -> Result<()> {
    let mut perm = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(on);
    fs::set_permissions(path, perm).with_context(|| format!("change the write protection of {}", path.display()))
}

/// The disks a clone writes to (everything but CD/DVD images and read-only disks).
fn writable(vm: &VmBundle) -> impl Iterator<Item = &Disk> {
    vm.config.disks.iter().filter(|d| !d.cdrom && !d.readonly)
}

// ------------------------------------------------------------ enforcement

/// Called by [`VmBundle::save`]: a template accepts only label changes.
pub fn check_save_allowed(new: &VmBundle) -> Result<()> {
    let Ok(text) = fs::read_to_string(new.config_path()) else { return Ok(()) };
    let Ok(old) = toml::from_str::<crate::VmConfig>(&text) else { return Ok(()) };
    if !(old.template && new.config.template) {
        return Ok(());
    }
    let mut same = new.config.clone();
    same.name = old.name.clone();
    same.description = old.description.clone();
    same.group = old.group.clone();
    same.tags = old.tags.clone();
    if same != old {
        bail!("“{}” is a template and cannot be changed. Turn template mode off first (it needs no linked clones), or change a linked clone instead.", old.name);
    }
    Ok(())
}

/// Called before a VM starts: templates never run; a linked clone needs its
/// base disks in the state it was made from.
pub fn check_startable(vm: &VmBundle) -> Result<()> {
    if vm.config.template {
        bail!("“{}” is a template and cannot be started. Create a linked clone from it and start that.", vm.config.name);
    }
    if vm.config.linked_base.is_some() {
        verify_base(vm)?;
    }
    Ok(())
}

/// Checks that the disks of a linked clone can be opened with their base and
/// explains clearly if not (base missing or modified).
pub fn verify_base(vm: &VmBundle) -> Result<()> {
    let Some(base) = &vm.config.linked_base else { return Ok(()) };
    for d in writable(vm).filter(|d| d.format == DiskFormat::Vhdx) {
        let path = vm.resolve(&d.file);
        if !path.is_file() {
            bail!("The disk {} of “{}” is missing", path.display(), vm.config.name);
        }
        if let Err(e) = vc_disk::vhdx::VhdxDisk::open(&path, true) {
            let text = format!("{e:#}");
            if text.contains("not found") {
                bail!(
                    "The base of “{}” is missing: it is a linked clone of the template “{}” ({}), whose disk cannot be found. \
                     Was the template moved or deleted? Put it back, or restore it from a backup.\n({text})",
                    vm.config.name,
                    base.template_name,
                    base.template_root.display()
                );
            }
            if text.contains("no longer matches") {
                bail!(
                    "The base of “{}” has changed: the template “{}” ({}) was modified after this clone was made, so the clone's \
                     disk no longer fits it. Restore the template's original disk file.\n({text})",
                    vm.config.name,
                    base.template_name,
                    base.template_root.display()
                );
            }
            return Err(e.context(format!("open the disk {} of the linked clone “{}”", path.display(), vm.config.name)));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- queries

/// The live linked clones of a template.
pub fn clones(vm: &VmBundle) -> Vec<CloneRef> {
    load(vm).map(|s| s.clones.into_iter().filter(|c| c.is_alive(vm.config.id)).collect()).unwrap_or_default()
}

/// Refuses to remove or delete a template while linked clones exist (and
/// names them). Also lifts the write protection of a template without clones
/// so its files can be deleted.
pub fn guard_removal(vm: &VmBundle) -> Result<()> {
    if !vm.config.template {
        return Ok(());
    }
    let live = clones(vm);
    if !live.is_empty() {
        let list: Vec<String> = live.iter().map(|c| format!("“{}” ({})", c.name, c.root.display())).collect();
        bail!(
            "“{}” is the template of {} linked clone(s): {}. Delete them or turn them into full VMs first.",
            vm.config.name,
            live.len(),
            list.join(", ")
        );
    }
    Ok(())
}

/// [`guard_removal`], then removes the write protection from the files.
pub fn release_for_removal(vm: &VmBundle) -> Result<()> {
    guard_removal(vm)?;
    if vm.config.template {
        for d in writable(vm) {
            let p = vm.resolve(&d.file);
            if p.is_file() {
                set_readonly(&p, false)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- marking

/// Makes the stopped VM a template.
pub fn mark(vm: &mut VmBundle) -> Result<()> {
    if vm.config.template {
        bail!("“{}” is already a template", vm.config.name);
    }
    if vm.config.linked_base.is_some() {
        bail!("“{}” is a linked clone; make it a full VM first (it would otherwise depend on two bases)", vm.config.name);
    }
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – shut it down first", vm.config.name);
    }
    if !snapshot::load(vm)?.is_empty() {
        bail!("“{}” has snapshots. Delete them first (their data is merged into the disk) so the template is one fixed state.", vm.config.name);
    }
    let disks: Vec<&Disk> = writable(vm).collect();
    if disks.is_empty() {
        bail!("A template needs at least one disk");
    }
    let mut base = Vec::new();
    for d in disks {
        if d.format != DiskFormat::Vhdx {
            bail!("Linked clones need VHDX disks – {} is {}. Convert it first (disk convert).", d.file.display(), d.format.label());
        }
        if !vm.contains(&d.file) {
            bail!("The disk {} lies outside the VM's folder, so it cannot be protected. Copy it into the bundle first.", d.file.display());
        }
        let path = vm.resolve(&d.file);
        if vc_disk::vhdx::parent_of(&path)?.is_some() {
            bail!("The disk {} is a differencing disk. Flatten it first (disk flatten).", d.file.display());
        }
        base.push(BaseDisk { file: d.file.clone(), id: vc_disk::vhdx::data_write_id(&path)? });
    }
    store(vm, &State { disks: base.clone(), clones: Vec::new() })?;
    for b in &base {
        set_readonly(&vm.resolve(&b.file), true)?;
    }
    vm.config.template = true;
    if let Err(e) = vm.save() {
        vm.config.template = false;
        for b in &base {
            let _ = set_readonly(&vm.resolve(&b.file), false);
        }
        let _ = fs::remove_file(state_path(vm));
        return Err(e);
    }
    Ok(())
}

/// Turns a template without clones back into a normal VM.
pub fn unmark(vm: &mut VmBundle) -> Result<()> {
    if !vm.config.template {
        bail!("“{}” is not a template", vm.config.name);
    }
    guard_removal(vm)?;
    for d in writable(vm) {
        let p = vm.resolve(&d.file);
        if p.is_file() {
            set_readonly(&p, false)?;
        }
    }
    vm.config.template = false;
    vm.save()?;
    let _ = fs::remove_file(state_path(vm));
    Ok(())
}

/// Checks that the template's disks are still the ones that were marked.
fn check_base_unchanged(vm: &VmBundle) -> Result<()> {
    let s = load(vm)?;
    for b in &s.disks {
        let p = vm.resolve(&b.file);
        if !p.is_file() {
            bail!("The base disk {} of the template “{}” is missing", p.display(), vm.config.name);
        }
        let now = vc_disk::vhdx::data_write_id(&p)?;
        if now != b.id {
            bail!(
                "The base disk {} of the template “{}” was modified after it was marked as a template ({} instead of {})",
                p.display(),
                vm.config.name,
                now,
                b.id
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------- linked clones

/// Creates a linked clone of the template `tpl` in a new bundle below `dest_dir`.
pub fn create_linked(tpl: &VmBundle, name: &str, dest_dir: &Path, progress: Progress) -> Result<VmBundle> {
    let name = name.trim();
    if name.is_empty() {
        bail!("The clone needs a name");
    }
    if !tpl.config.template {
        bail!("“{}” is not a template", tpl.config.name);
    }
    check_base_unchanged(tpl)?;
    let seed = cloudimg::params(tpl);

    let mut config = tpl.config.clone();
    config.id = Uuid::new_v4();
    config.name = name.to_string();
    config.created = Utc::now();
    config.template = false;
    config.startup = Default::default();
    config.linked_base = Some(LinkedBase {
        template_id: tpl.config.id,
        template_name: tpl.config.name.clone(),
        template_root: tpl.root.clone(),
    });
    // Everything outside the clone's own disks stays where it is.
    for p in [&mut config.boot.kernel, &mut config.boot.initrd, &mut config.boot.iso].into_iter().flatten() {
        *p = tpl.resolve(p);
    }
    let mut links: Vec<(usize, PathBuf)> = Vec::new();
    for (i, d) in config.disks.iter_mut().enumerate() {
        if d.cdrom && seed.is_some() && d.file == Path::new(cloudimg::SEED_FILE) {
            continue; // replaced by the clone's own seed
        }
        if d.cdrom || d.readonly {
            d.file = tpl.resolve(&d.file);
        } else {
            links.push((i, tpl.resolve(&d.file)));
            d.file = PathBuf::from(format!("{DISKS_DIR}/disk{i}.vhdx"));
        }
    }
    progress(0, links.len() as u64);
    let dst = VmBundle::create(dest_dir, config)?;
    let result = (|| -> Result<()> {
        for (n, (i, parent)) in links.iter().enumerate() {
            let target = dst.resolve(&dst.config.disks[*i].file);
            vc_disk::vhdx::create_differencing(&target, parent)
                .with_context(|| format!("link {} to {}", target.display(), parent.display()))?;
            progress(n as u64 + 1, links.len() as u64);
        }
        if let Some(c) = &seed {
            cloudimg::reseed(&dst, c)?;
        }
        let mut s = load(tpl)?;
        s.clones.retain(|c| c.vm != dst.config.id && c.is_alive(tpl.config.id));
        s.clones.push(CloneRef { vm: dst.config.id, name: dst.config.name.clone(), root: dst.root.clone() });
        store(tpl, &s).context("record the clone in the template")
    })();
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&dst.root);
        return Err(e);
    }
    Ok(dst)
}

/// Canonical form for comparing paths that may contain `..` or a `\\?\` prefix.
fn canon(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Bottom layer of the chain of `disk` that lies inside the bundle, if the
/// chain continues outside of it (`None`: the disk is self-contained).
fn external_bottom(vm: &VmBundle, disk: &Path) -> Result<Option<PathBuf>> {
    let root = canon(&vm.root);
    let mut cur = disk.to_path_buf();
    for _ in 0..64 {
        let Some(parent) = vc_disk::vhdx::parent_of(&cur)? else { return Ok(None) };
        if !canon(&parent).starts_with(&root) {
            return Ok(Some(cur));
        }
        cur = parent;
    }
    bail!("The disk chain of {} is too long", disk.display())
}

/// Turns a linked clone into an independent VM: the data of the template it
/// shares is copied into the clone's own disk files. Snapshots of the clone
/// stay valid. The clone must be stopped.
pub fn make_full(vm: &mut VmBundle, progress: Progress) -> Result<()> {
    let Some(base) = vm.config.linked_base.clone() else { bail!("“{}” is not a linked clone", vm.config.name) };
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – shut it down first", vm.config.name);
    }
    verify_base(vm)?;
    let disks: Vec<PathBuf> = writable(vm).filter(|d| d.format == DiskFormat::Vhdx).map(|d| vm.resolve(&d.file)).collect();
    progress(0, disks.len() as u64);
    for (n, d) in disks.iter().enumerate() {
        if let Some(bottom) = external_bottom(vm, d)? {
            vc_disk::vhdx::merge_parent_into(&bottom).with_context(|| format!("copy the template's data into {}", bottom.display()))?;
        }
        progress(n as u64 + 1, disks.len() as u64);
    }
    vm.config.linked_base = None;
    vm.save()?;
    // The template no longer counts this VM among its clones.
    if let Ok(tpl) = VmBundle::open(&base.template_root) {
        if tpl.config.id == base.template_id {
            if let Ok(mut s) = load(&tpl) {
                s.clones.retain(|c| c.vm != vm.config.id);
                let _ = store(&tpl, &s);
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------- pack

/// Temporary files that are deleted when dropped.
#[derive(Default)]
pub struct TempFiles(pub Vec<PathBuf>);

impl Drop for TempFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// Disks of `vm` whose chain leaves the bundle (linked clones): for each the
/// bundle-relative path (`/` separators) and a standalone flattened copy in a
/// temporary file next to `near`, which a package contains instead. A chain
/// with snapshot layers in the bundle cannot be flattened without breaking
/// them; that is refused with a hint.
pub fn flatten_for_pack(vm: &VmBundle, near: &Path, tmp: &mut TempFiles, progress: Progress) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    for (i, d) in vm.config.disks.iter().enumerate() {
        if d.cdrom || d.format != DiskFormat::Vhdx || !vm.contains(&d.file) {
            continue;
        }
        let abs = vm.resolve(&d.file);
        if !abs.is_file() {
            continue;
        }
        let Some(bottom) = external_bottom(vm, &abs)? else { continue };
        if canon(&bottom) != canon(&abs) {
            bail!(
                "“{}” is a linked clone with snapshots, so its disks cannot be flattened into a package. \
                 Make it a full VM first (`template full`) or delete its snapshots.",
                vm.config.name
            );
        }
        let flat = near.with_extension(format!("flat{i}.tmp"));
        tmp.0.push(flat.clone());
        vc_disk::tools::flatten(&abs, &flat, &mut |a, b| progress(a, b))
            .with_context(|| format!("flatten the linked disk {} into the package", d.file.display()))?;
        out.push((crate::util::to_portable_string(&d.file), flat));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DiskInterface, OsType, VmConfig};
    use vc_disk::NativeFormat;

    fn make_vm(dir: &Path, name: &str) -> VmBundle {
        let mut cfg = VmConfig::new(name, OsType::Linux);
        cfg.disks.push(Disk {
            file: "disks/disk0.vhdx".into(),
            format: DiskFormat::Vhdx,
            interface: DiskInterface::Virtio,
            readonly: false,
            cdrom: false,
        });
        let vm = VmBundle::create(dir, cfg).unwrap();
        vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        let mut d = vc_disk::open(&vm.root.join("disks/disk0.vhdx"), NativeFormat::Vhdx, false).unwrap();
        d.write_at(0, b"template data").unwrap();
        d.flush().unwrap();
        // Identity that must not travel to clones.
        fs::create_dir_all(vm.nvram_dir()).unwrap();
        fs::write(vm.nvram_dir().join("efivars.fd"), "vars").unwrap();
        fs::write(vm.tpm_state_path(), "tpm").unwrap();
        vm
    }

    fn read(path: &Path, n: usize) -> Vec<u8> {
        let mut d = vc_disk::open(path, NativeFormat::Vhdx, true).unwrap();
        let mut b = vec![0u8; n];
        d.read_at(0, &mut b).unwrap();
        b
    }

    fn hash(path: &Path) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        Sha256::digest(fs::read(path).unwrap()).to_vec()
    }

    #[test]
    fn template_lifecycle_and_linked_clones() {
        let tmp = std::env::temp_dir().join(format!("vc-tpl-{}", Uuid::new_v4()));
        let lib = tmp.join("lib");
        let mut vm = make_vm(&lib, "Base");
        let base_disk = vm.root.join("disks/disk0.vhdx");

        assert!(create_linked(&vm, "x", &lib, &mut |_, _| {}).is_err(), "not a template yet");
        mark(&mut vm).unwrap();
        assert!(mark(&mut vm).is_err());
        let before = hash(&base_disk);

        // Cannot be started or changed; labels can.
        assert!(check_startable(&vm).unwrap_err().to_string().contains("template"));
        let mut changed = vm.clone();
        changed.config.hardware.cpus += 1;
        assert!(changed.save().unwrap_err().to_string().contains("cannot be changed"));
        let mut labels = vm.clone();
        labels.config.name = "Base renamed".into();
        labels.config.tags.push("golden".into());
        labels.save().unwrap();
        vm = VmBundle::open(&vm.root).unwrap();
        assert!(fs::metadata(&base_disk).unwrap().permissions().readonly());

        let a = create_linked(&vm, "Clone A", &lib, &mut |_, _| {}).unwrap();
        let b = create_linked(&vm, "Clone B", &lib, &mut |_, _| {}).unwrap();
        assert_ne!(a.config.id, vm.config.id);
        assert_ne!(a.config.id, b.config.id);
        assert!(!a.config.template && a.config.linked_base.as_ref().unwrap().template_id == vm.config.id);
        assert!(!a.nvram_dir().exists() && !a.tpm_state_path().exists(), "no TPM or EFI variables copied");
        assert_eq!(read(&a.resolve(&a.config.disks[0].file), 13), b"template data");
        check_startable(&a).unwrap();

        // The two clones write independently; the base stays byte-identical.
        for (c, text) in [(&a, b"AAAA"), (&b, b"BBBB")] {
            let mut d = vc_disk::open(&c.resolve(&c.config.disks[0].file), NativeFormat::Vhdx, false).unwrap();
            d.write_at(0, text).unwrap();
            d.flush().unwrap();
        }
        assert_eq!(&read(&a.resolve(&a.config.disks[0].file), 4), b"AAAA");
        assert_eq!(&read(&b.resolve(&b.config.disks[0].file), 4), b"BBBB");
        assert_eq!(hash(&base_disk), before, "base must not change");

        // Protection: unmarking and removal list the clones and refuse.
        assert_eq!(clones(&vm).len(), 2);
        let err = unmark(&mut vm).unwrap_err().to_string();
        assert!(err.contains("Clone A") && err.contains("Clone B"), "{err}");
        assert!(guard_removal(&vm).unwrap_err().to_string().contains("Clone A"));
        assert!(release_for_removal(&vm).is_err());

        // A full clone of a template is a normal VM.
        // Turning a linked clone into a full one frees the template of it.
        let mut a = a;
        make_full(&mut a, &mut |_, _| {}).unwrap();
        assert!(a.config.linked_base.is_none());
        assert_eq!(vc_disk::vhdx::parent_of(&a.resolve(&a.config.disks[0].file)).unwrap(), None);
        assert_eq!(&read(&a.resolve(&a.config.disks[0].file), 17), b"AAAAlate data\0\0\0\0");
        assert_eq!(clones(&vm).len(), 1);
        assert!(make_full(&mut a, &mut |_, _| {}).is_err());

        // Pack flattening of the remaining linked clone.
        let mut keep = TempFiles::default();
        let flat = flatten_for_pack(&b, &tmp.join("x.vcraft"), &mut keep, &mut |_, _| {}).unwrap();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].0, "disks/disk0.vhdx");
        assert_eq!(vc_disk::vhdx::parent_of(&flat[0].1).unwrap(), None);
        assert_eq!(&read(&flat[0].1, 4), b"BBBB");
        drop(keep);
        assert!(!flat[0].1.exists());

        // Packing a linked clone yields a standalone VM.
        let pkg = tmp.join("b.vcraft");
        crate::package::pack(&b, &pkg, &crate::package::PackOptions::default(), &mut |_, _| {}).unwrap();
        let un = crate::package::unpack(&pkg, &tmp.join("unpacked"), true, &mut |_, _| {}).unwrap();
        assert!(un.bundle.config.linked_base.is_none());
        let unpacked_disk = un.bundle.resolve(&un.bundle.config.disks[0].file);
        assert_eq!(vc_disk::vhdx::parent_of(&unpacked_disk).unwrap(), None);
        assert_eq!(&read(&unpacked_disk, 4), b"BBBB");
        // A full clone of the template is an ordinary VM.
        let full = crate::clone::clone_vm(&vm, "Full", crate::clone::CloneMode::Full, &lib, &mut |_, _| {}).unwrap();
        assert!(!full.config.template && full.config.linked_base.is_none() && !full.root.join(TEMPLATE_FILE).exists());
        assert!(!fs::metadata(full.resolve(&full.config.disks[0].file)).unwrap().permissions().readonly());
        // clone --linked of a template goes through the template path.
        let viaclone = crate::clone::clone_vm(&vm, "Via", crate::clone::CloneMode::Linked { snapshot: None }, &lib, &mut |_, _| {}).unwrap();
        assert!(viaclone.config.linked_base.is_some());
        fs::remove_dir_all(&viaclone.root).unwrap();
        fs::remove_dir_all(&full.root).unwrap();

        // Last clone gone: the template can be released.
        fs::remove_dir_all(&b.root).unwrap();
        assert!(clones(&vm).is_empty());
        let a_root = a.root.clone();
        unmark(&mut vm).unwrap();
        assert!(!vm.config.template && !state_path(&vm).exists());
        assert!(!fs::metadata(&base_disk).unwrap().permissions().readonly());
        vm.config.hardware.cpus = 3;
        vm.save().unwrap();
        let _ = a_root;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn missing_or_changed_base_is_reported_clearly() {
        let tmp = std::env::temp_dir().join(format!("vc-tpl-{}", Uuid::new_v4()));
        let lib = tmp.join("lib");
        let mut vm = make_vm(&lib, "Base");
        mark(&mut vm).unwrap();
        let c = create_linked(&vm, "C", &lib, &mut |_, _| {}).unwrap();
        let disk = vm.root.join("disks/disk0.vhdx");

        // Changed base: somebody replaces the file by another disk.
        let backup = tmp.join("orig.vhdx");
        fs::rename(&disk, &backup).unwrap();
        vc_disk::vhdx::create_dynamic(&disk, 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        let err = check_startable(&c).unwrap_err().to_string();
        assert!(err.contains("has changed") && err.contains("“Base”"), "{err}");
        assert!(create_linked(&vm, "D", &lib, &mut |_, _| {}).unwrap_err().to_string().contains("modified"));

        // Missing base.
        fs::remove_file(&disk).unwrap();
        let err = check_startable(&c).unwrap_err().to_string();
        assert!(err.contains("is missing") && err.contains("moved or deleted"), "{err}");

        // Restored: works again.
        fs::rename(&backup, &disk).unwrap();
        check_startable(&c).unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn marking_refuses_unsuitable_vms() {
        let tmp = std::env::temp_dir().join(format!("vc-tpl-{}", Uuid::new_v4()));
        let lib = tmp.join("lib");
        let mut vm = make_vm(&lib, "V");
        snapshot::create(&vm, "s").unwrap();
        assert!(mark(&mut vm).unwrap_err().to_string().contains("snapshots"));
        let mut raw = VmBundle::create(&lib, VmConfig::new("R", OsType::Linux)).unwrap();
        raw.config.disks.push(Disk {
            file: "disks/d.img".into(),
            format: DiskFormat::Raw,
            interface: DiskInterface::Virtio,
            readonly: false,
            cdrom: false,
        });
        assert!(mark(&mut raw).unwrap_err().to_string().contains("VHDX"));
        let mut none = VmBundle::create(&lib, VmConfig::new("N", OsType::Linux)).unwrap();
        assert!(mark(&mut none).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }
}
