//! Backend registry used by the GUI and the CLI.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Result};
use vc_core::{Backend, BackendKind, DiskFormat, GpuMode, Library, StartOptions, VmBundle};
use vc_hyperv::HyperVBackend;
use vc_qemu::QemuBackend;
use vc_whpx::NativeBackend;

pub use vc_hyperv::hyperv_notes;
#[cfg(windows)]
pub use vc_hyperv::grant_hyperv_access;
pub use vc_whpx::backend::native_notes;
#[cfg(windows)]
pub use vc_whpx::bridge::{list_adapters as bridge_adapters, npcap_installed, BridgeAdapter, NPCAP_URL};

pub struct Backends {
    pub native: Arc<NativeBackend>,
    pub qemu: Arc<QemuBackend>,
    pub hyperv: Arc<HyperVBackend>,
}

impl Backends {
    pub fn new(library: &Library) -> Self {
        Backends {
            native: Arc::new(NativeBackend::new()),
            qemu: Arc::new(QemuBackend::new(library.config.qemu_dir.as_deref())),
            hyperv: Arc::new(HyperVBackend::new()),
        }
    }

    pub fn all(&self) -> Vec<Arc<dyn Backend>> {
        vec![self.native.clone(), self.qemu.clone(), self.hyperv.clone()]
    }

    pub fn get(&self, kind: BackendKind) -> Option<Arc<dyn Backend>> {
        match kind {
            BackendKind::Native => Some(self.native.clone()),
            BackendKind::Qemu => Some(self.qemu.clone()),
            BackendKind::HyperV => Some(self.hyperv.clone()),
            BackendKind::Auto => None,
        }
    }

    /// Picks the backend for a VM: the configured one, or for `Auto` the
    /// native backend if it can run the VM, otherwise QEMU. GPU partitioning
    /// always means Hyper-V.
    pub fn select(&self, vm: &VmBundle) -> Result<Arc<dyn Backend>> {
        let kind = match vm.config.backend.kind {
            BackendKind::Auto if vm.config.hardware.gpu == GpuMode::Partition => BackendKind::HyperV,
            k => k,
        };
        if let Some(b) = self.get(kind) {
            let mut problems = b.check(vm);
            if vm.config.hardware.gpu == GpuMode::Partition && kind != BackendKind::HyperV {
                problems.push("GPU partitioning is only available with the Hyper-V backend".into());
            }
            if !problems.is_empty() {
                bail!("{}", problems.join("\n"));
            }
            return Ok(b);
        }
        let mut reasons = Vec::new();
        let candidates: [Arc<dyn Backend>; 2] = [self.native.clone(), self.qemu.clone()];
        for b in candidates {
            let problems = b.check(vm);
            if problems.is_empty() {
                return Ok(b);
            }
            reasons.push(format!("{}: {}", b.info().name, problems.join("; ")));
        }
        bail!("No backend can start this VM:\n{}", reasons.join("\n"))
    }

    pub fn start(&self, vm: &VmBundle, opts: &StartOptions) -> Result<BackendKind> {
        self.start_noted(vm, opts).map(|(kind, _)| kind)
    }

    /// Like [`Self::start`]; also returns a warning if the automatic
    /// "before start" snapshot (see `vc_core::autosnap`) could not be taken
    /// (the VM is started anyway).
    pub fn start_noted(&self, vm: &VmBundle, opts: &StartOptions) -> Result<(BackendKind, Option<String>)> {
        let problems = vm.validate();
        if !problems.is_empty() {
            bail!("{}", problems.join("\n"));
        }
        let backend = self.select(vm)?;
        let warning = vc_core::autosnap::before_start(vm);
        backend.start(vm, opts)?;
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

    /// Creates a disk image: VHDX/RAW natively, other formats via qemu-img.
    pub fn create_disk(&self, path: &Path, format: DiskFormat, size: u64) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match vc_whpx::native_disk_format(format) {
            Some(native) => vc_disk::create(path, native, size),
            None => self.qemu.create_disk(path, format, size),
        }
    }
}
