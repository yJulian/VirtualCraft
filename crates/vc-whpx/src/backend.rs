//! [`vc_core::Backend`] implementation that launches `virtualcraft-vmm`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use vc_core::runtime::{self, Launch, Ports};
use vc_core::{
    AcceleratorStatus, Backend, BackendInfo, BackendKind, NetworkMode, StartOptions, VmBundle,
};

pub const VMM_BINARY: &str = "virtualcraft-vmm";

pub struct NativeBackend {
    vmm: Option<PathBuf>,
}

impl NativeBackend {
    pub fn new() -> Self {
        NativeBackend { vmm: locate_vmm() }
    }

    pub fn vmm_path(&self) -> Option<&PathBuf> {
        self.vmm.as_ref()
    }
}

impl Default for NativeBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn locate_vmm() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("VIRTUALCRAFT_VMM").map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let name = format!("{VMM_BINARY}{}", std::env::consts::EXE_SUFFIX);
    let candidate = exe.parent()?.join(name);
    candidate.is_file().then_some(candidate)
}

impl Backend for NativeBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Native
    }

    fn info(&self) -> BackendInfo {
        let probe = crate::probe();
        let mut detail = probe.detail.clone();
        if self.vmm.is_none() {
            detail = format!("{VMM_BINARY} nicht gefunden (neben der Anwendung erwartet)");
        }
        BackendInfo {
            kind: BackendKind::Native,
            name: "VirtualCraft nativ (WHPX)".into(),
            version: Some(vc_core::VERSION.into()),
            ready: probe.available && self.vmm.is_some(),
            detail,
            accelerators: vec![AcceleratorStatus {
                name: "Windows Hypervisor Platform".into(),
                available: probe.available,
                detail: match (probe.tsc_frequency_hz, probe.processor_vendor) {
                    (Some(tsc), Some(v)) => format!("{v}, TSC {:.2} GHz", tsc as f64 / 1e9),
                    _ => probe.detail,
                },
            }],
        }
    }

    fn check(&self, vm: &VmBundle) -> Vec<String> {
        let mut problems = Vec::new();
        let info = self.info();
        if !info.ready {
            problems.push(info.detail);
        }
        let cfg = &vm.config;
        if cfg.boot.kernel.is_none() {
            problems.push(
                "Das native Backend startet Linux direkt über einen Kernel (bzImage). \
                 Bitte unter „Boot“ einen Kernel angeben – für ISO-Installationen und \
                 Windows-Gäste das QEMU-Backend verwenden."
                    .into(),
            );
        }
        for d in &cfg.disks {
            if crate::native_disk_format(d.format).is_none() {
                problems.push(format!(
                    "Disk-Format {} wird nativ nicht unterstützt (VHDX oder RAW verwenden)",
                    d.format.id()
                ));
            }
        }
        if cfg.disks.len() > 9 {
            problems.push("Nativ werden höchstens 9 Disks unterstützt".into());
        }
        problems
    }

    fn start(&self, vm: &VmBundle, _opts: &StartOptions) -> Result<()> {
        let problems = self.check(vm);
        if !problems.is_empty() {
            anyhow::bail!("{}", problems.join("\n"));
        }
        let program = self.vmm.clone().context("virtualcraft-vmm nicht gefunden")?;
        let ports = Ports::allocate(false)?;
        let args = vec![
            "--bundle".into(),
            vm.root.clone().into_os_string(),
            "--qmp-port".into(),
            ports.qmp.to_string().into(),
            "--session-port".into(),
            ports.session.to_string().into(),
            "--serial-port".into(),
            ports.serial.to_string().into(),
        ];
        runtime::launch(
            vm,
            Launch {
                backend: BackendKind::Native,
                program,
                args,
                ports,
                accelerator: "WHPX (nativ)".into(),
            },
        )
    }
}

/// Notes about features the native backend ignores for this VM.
pub fn native_notes(vm: &VmBundle) -> Vec<String> {
    let mut notes = Vec::new();
    if vm.config.network.mode != NetworkMode::None {
        notes.push("Netzwerk wird vom nativen Backend noch nicht emuliert".into());
    }
    if vm.config.boot.iso.is_some() {
        notes.push("ISO-Image wird beim nativen Kernel-Start ignoriert".into());
    }
    notes
}
