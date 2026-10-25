//! Backend registry used by the GUI and the CLI.

use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Result};
use vc_core::{Backend, BackendKind, DiskFormat, Library, StartOptions, VmBundle};
use vc_qemu::QemuBackend;
use vc_whpx::NativeBackend;

pub use vc_whpx::backend::native_notes;

pub struct Backends {
    pub native: Arc<NativeBackend>,
    pub qemu: Arc<QemuBackend>,
}

impl Backends {
    pub fn new(library: &Library) -> Self {
        Backends {
            native: Arc::new(NativeBackend::new()),
            qemu: Arc::new(QemuBackend::new(library.config.qemu_dir.as_deref())),
        }
    }

    pub fn all(&self) -> Vec<Arc<dyn Backend>> {
        vec![self.native.clone(), self.qemu.clone()]
    }

    pub fn get(&self, kind: BackendKind) -> Option<Arc<dyn Backend>> {
        match kind {
            BackendKind::Native => Some(self.native.clone()),
            BackendKind::Qemu => Some(self.qemu.clone()),
            BackendKind::Auto => None,
        }
    }

    /// Picks the backend for a VM: the configured one, or for `Auto` the
    /// native backend if it can run the VM, otherwise QEMU.
    pub fn select(&self, vm: &VmBundle) -> Result<Arc<dyn Backend>> {
        if let Some(b) = self.get(vm.config.backend.kind) {
            let problems = b.check(vm);
            if !problems.is_empty() {
                bail!("{}", problems.join("\n"));
            }
            return Ok(b);
        }
        let mut reasons = Vec::new();
        for b in self.all() {
            let problems = b.check(vm);
            if problems.is_empty() {
                return Ok(b);
            }
            reasons.push(format!("{}: {}", b.info().name, problems.join("; ")));
        }
        bail!("Kein Backend kann diese VM starten:\n{}", reasons.join("\n"))
    }

    pub fn start(&self, vm: &VmBundle, opts: &StartOptions) -> Result<BackendKind> {
        let problems = vm.validate();
        if !problems.is_empty() {
            bail!("{}", problems.join("\n"));
        }
        let backend = self.select(vm)?;
        backend.start(vm, opts)?;
        Ok(backend.kind())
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
