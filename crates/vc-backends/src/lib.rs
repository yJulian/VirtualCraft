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
pub use vc_vmm::backend::{cpu_models, native_notes, nested_support};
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
