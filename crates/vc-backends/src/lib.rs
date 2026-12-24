//! Backend registry used by the GUI and the CLI.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Result};
use vc_core::{Backend, BackendKind, DiskFormat, GpuMode, VmBundle};
use vc_hyperv::HyperVBackend;
use vc_vmm::NativeBackend;


pub mod ops;
pub use vc_hyperv::{hyperv_notes, DEPRECATED as HYPERV_DEPRECATED};
#[cfg(windows)]
pub use vc_hyperv::grant_hyperv_access;
pub use vc_vmm::backend::{cpu_models, large_page_support, native_notes, nested_support};
pub use vc_vmm::pinning::host_cpu_count;
pub use vc_vmm::bridge::{list_adapters as bridge_adapters, npcap_installed, BridgeAdapter, NPCAP_URL};

pub struct Backends {
    pub native: Arc<NativeBackend>,
    pub hyperv: Arc<HyperVBackend>,
}

impl Default for Backends {
    fn default() -> Self {
        Self::new()
    }
}

impl Backends {
    pub fn new() -> Self {
        Backends { native: Arc::new(NativeBackend::new()), hyperv: Arc::new(HyperVBackend::new()) }
    }

    pub fn all(&self) -> Vec<Arc<dyn Backend>> {
        vec![self.native.clone(), self.hyperv.clone()]
    }

    pub fn get(&self, kind: BackendKind) -> Arc<dyn Backend> {
        match kind {
            BackendKind::Auto | BackendKind::Native => self.native.clone(),
            BackendKind::HyperV => self.hyperv.clone(),
        }
    }

    /// Picks the backend for a VM: the configured one; `Auto` is the native
    /// VMM, except that GPU partitioning always means Hyper-V.
    pub fn select(&self, vm: &VmBundle) -> Result<Arc<dyn Backend>> {
        let gpu_partition = vm.config.hardware.gpu == GpuMode::Partition;
        let kind = match vm.config.backend.kind {
            BackendKind::Auto if gpu_partition => BackendKind::HyperV,
            k => k,
        };
        let backend = self.get(kind);
        let mut problems = backend.check(vm);
        if gpu_partition && kind != BackendKind::HyperV {
            problems.push("GPU partitioning is only available with the Hyper-V backend".into());
        }
        if !problems.is_empty() {
            bail!("{}", problems.join("\n"));
        }
        Ok(backend)
    }

    /// Starts the VM on the backend [`Self::select`] picks; also returns a
    /// warning if the automatic "before start" snapshot (see
    /// `vc_core::autosnap`) could not be taken (the VM is started anyway).
    ///
    /// `tpm_passphrase` opens an encrypted TPM state where the user account
    /// does not; a [`vc_core::tpmkey::UnlockError`] asks for it.
    pub fn start_noted(&self, vm: &VmBundle, tpm_passphrase: Option<&str>) -> Result<(BackendKind, Option<String>)> {
        // Before anything is touched (the automatic snapshot would freeze a template's disks).
        vc_core::template::check_startable(vm)?;
        let problems = vm.validate();
        if !problems.is_empty() {
            bail!("{}", problems.join("\n"));
        }
        let backend = self.select(vm)?;
        let tpm_key = match backend.kind() {
            BackendKind::Native => vc_core::tpmkey::key_for_start(vm, tpm_passphrase)?,
            _ => None,
        };
        let warning = vc_core::autosnap::before_start(vm);
        backend.start(vm, tpm_key.as_ref())?;
        Ok((backend.kind(), warning))
    }

    /// Notes for the overview, depending on the backend that would run the VM.
    pub fn notes(&self, vm: &VmBundle) -> Vec<String> {
        match self.select(vm).map(|b| b.kind()) {
            Ok(BackendKind::Native) => native_notes(vm),
            Ok(BackendKind::HyperV) => hyperv_notes(vm),
            _ => Vec::new(),
        }
    }

    /// Creates an empty disk image (VHDX or RAW).
    pub fn create_disk(&self, path: &Path, format: DiskFormat, size: u64) -> Result<()> {
        let Some(native) = vc_vmm::native_disk_format(format) else {
            bail!("disk images in {} format cannot be created – use VHDX or RAW", format.label());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        vc_disk::create(path, native, size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_core::{Disk, DiskFormat, DiskInterface, OsType, VmConfig};

    #[test]
    fn resource_limits_are_checked_when_set() {
        use ops::{apply_patch, DiskLimitPatch, VmPatch};
        let dir = std::env::temp_dir().join(format!("vc-backends-{}", uuid::Uuid::new_v4()));
        let mut lib = vc_core::Library::open_home(dir.join("home")).unwrap();
        let mut cfg = VmConfig::new("Limits", OsType::Linux);
        for cdrom in [false, true] {
            cfg.disks.push(Disk { file: "disks/d.img".into(), format: DiskFormat::Raw, interface: DiskInterface::Virtio, readonly: cdrom, cdrom, limit: Default::default() });
        }
        let mut vm = VmBundle::create(&dir, cfg).unwrap();
        let disk = |disk, bytes_per_sec, iops| VmPatch { disk_limits: Some(vec![DiskLimitPatch { disk, bytes_per_sec, iops }]), ..Default::default() };

        apply_patch(&mut lib, &mut vm, &VmPatch { cpu_limit: Some(50), ..disk(0, 50 << 20, 500) }).unwrap();
        let saved = VmBundle::open(&vm.root).unwrap().config;
        assert_eq!(saved.hardware.effective_cpu_limit(), Some(50));
        assert_eq!((saved.disks[0].limit.bytes_per_sec, saved.disks[0].limit.iops), (50 << 20, 500));

        let cpu = |p| VmPatch { cpu_limit: Some(p), ..Default::default() };
        for bad in [cpu(0), cpu(9), cpu(101), disk(0, 1000, 0), disk(0, 0, 1), disk(1, 50 << 20, 0), disk(2, 0, 500)] {
            assert!(apply_patch(&mut lib, &mut vm, &bad).is_err(), "{bad:?}");
        }
        assert_eq!(VmBundle::open(&vm.root).unwrap().config, saved);
        // Zero takes the limits away, also "from" a CD/DVD drive.
        apply_patch(&mut lib, &mut vm, &VmPatch { cpu_limit: Some(100), ..disk(0, 0, 0) }).unwrap();
        apply_patch(&mut lib, &mut vm, &disk(1, 0, 0)).unwrap();
        assert!(vm.config.disks[0].limit.is_none() && vm.config.hardware.effective_cpu_limit().is_none());

        // Only the CPU limit can change while the VM runs.
        assert!(cpu(50).only_management());
        assert!(!disk(0, 0, 0).only_management());
        assert!(!VmPatch { large_pages: Some(vc_core::LargePages::Auto), ..Default::default() }.only_management());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A template must be refused before anything is touched: the automatic
    /// "before start" snapshot would freeze (rename) the base disk of its clones.
    #[test]
    fn starting_a_template_touches_nothing() {
        let dir = std::env::temp_dir().join(format!("vc-backends-{}", uuid::Uuid::new_v4()));
        let mut cfg = VmConfig::new("Tpl", OsType::Linux);
        cfg.auto_snapshot.before_start = true;
        cfg.disks.push(Disk { file: "disks/disk0.vhdx".into(), format: DiskFormat::Vhdx, interface: DiskInterface::Virtio, readonly: false, cdrom: false, limit: Default::default() });
        let mut vm = VmBundle::create(&dir, cfg).unwrap();
        vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        vc_core::template::mark(&mut vm).unwrap();
        let before: Vec<_> = std::fs::read_dir(vm.disks_dir()).unwrap().map(|e| e.unwrap().file_name()).collect();
        let err = Backends::new().start_noted(&vm, None).unwrap_err().to_string();
        assert!(err.contains("template"), "{err}");
        let after: Vec<_> = std::fs::read_dir(vm.disks_dir()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(before, after);
        assert!(!vm.root.join("snapshots.toml").exists());
        let mut vm = vm;
        vc_core::template::unmark(&mut vm).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
