//! [`vc_core::Backend`] implementation that launches `virtualcraft-vmm`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use vc_core::runtime::{self, Launch, Ports};
use vc_core::{
    AcceleratorStatus, Backend, BackendInfo, BackendKind, Firmware, NetworkMode,
    VmBundle,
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
            detail = format!("{VMM_BINARY} not found (expected next to the application)");
        }
        BackendInfo {
            kind: BackendKind::Native,
            name: format!("VirtualCraft native ({})", probe.name),
            version: Some(vc_core::VERSION.into()),
            ready: probe.available && self.vmm.is_some(),
            detail,
            accelerators: vec![
                AcceleratorStatus {
                    name: probe.long_name.into(),
                    available: probe.available,
                    detail: match (probe.tsc_frequency_hz, probe.processor_vendor) {
                        (Some(tsc), Some(v)) => format!(
                            "{v}, TSC {:.2} GHz; Hyper-V enlightenments: {}",
                            tsc as f64 / 1e9,
                            probe.enlightenments.summary()
                        ),
                        _ => probe.detail,
                    },
                },
                match crate::firmware::locate() {
                    Some(fw) => AcceleratorStatus {
                        name: "UEFI-Firmware".into(),
                        available: true,
                        detail: fw.describe(),
                    },
                    None => AcceleratorStatus {
                        name: "UEFI-Firmware".into(),
                        available: false,
                        detail: crate::firmware::missing_hint(),
                    },
                },
            ],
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
            // Firmware boot: UEFI (OVMF) or BIOS (SeaBIOS).
            match cfg.hardware.firmware {
                Firmware::Uefi if crate::firmware::locate().is_none() => problems.push(crate::firmware::missing_hint()),
                Firmware::Bios if crate::firmware::locate_bios().is_none() => {
                    problems.push(crate::firmware::missing_bios_hint())
                }
                _ => {}
            }
        }
        let ide = cfg.disks.iter().filter(|d| d.interface == vc_core::DiskInterface::Ide && !d.cdrom).count()
            + cfg.disks.iter().filter(|d| d.cdrom).count() * (cfg.hardware.firmware == Firmware::Bios) as usize
            + (cfg.boot.iso.is_some() && cfg.hardware.firmware == Firmware::Bios) as usize;
        if ide > 4 {
            problems.push("At most 4 IDE drives (incl. CD/DVD) are supported natively".into());
        }
        for d in &cfg.disks {
            if crate::native_disk_format(d.format).is_none() {
                problems.push(format!(
                    "Disk format {} is not supported natively (use VHDX or RAW)",
                    d.format.id()
                ));
            }
        }
        if cfg.disks.len() + cfg.boot.iso.is_some() as usize > 16 {
            problems.push("At most 16 disks are supported natively".into());
        }
        problems
    }

    fn start(&self, vm: &VmBundle) -> Result<()> {
        let problems = self.check(vm);
        if !problems.is_empty() {
            anyhow::bail!("{}", problems.join("\n"));
        }
        let program = self.vmm.clone().context("virtualcraft-vmm not found")?;
        let mut ports = Ports::allocate(false)?;
        if let Some(problem) = vm.config.vnc.problem() {
            anyhow::bail!("{problem}");
        }
        if vm.config.vnc.enabled {
            ports.vnc = Some(runtime::pick_vnc_port(&vm.config.vnc)?);
        }
        let mut args: Vec<std::ffi::OsString> = vec![
            "--bundle".into(),
            vm.root.clone().into_os_string(),
            "--monitor-port".into(),
            ports.monitor.to_string().into(),
            "--session-port".into(),
            ports.session.to_string().into(),
            "--serial-port".into(),
            ports.serial.to_string().into(),
        ];
        if let Some(vnc) = ports.vnc {
            args.extend(["--vnc-port".into(), vnc.to_string().into()]);
        }
        runtime::launch(
            vm,
            Launch {
                backend: BackendKind::Native,
                program,
                args,
                ports,
                accelerator: format!("{} (native)", crate::probe().name),
                elevated: false,
                start_timeout: None,
            },
        )
    }
}

/// Notes about features the native backend ignores for this VM.
pub fn native_notes(vm: &VmBundle) -> Vec<String> {
    let mut notes = Vec::new();
    let cfg = &vm.config;
    if cfg.network.mode == NetworkMode::Bridged {
        #[cfg(windows)]
        if !crate::bridge::npcap_installed() {
            notes.push("Bridged networking needs Npcap (https://npcap.com)".into());
        }
    }
    if !cfg.network.mode.has_forwards() && cfg.network.mode != NetworkMode::None && !cfg.network.forwards.is_empty() {
        notes.push("Port forwards only apply to NAT and host-only networking".into());
    }
    if let Some(problem) = cfg.network.name_problem() {
        notes.push(problem);
    }
    if cfg.boot.iso.is_some() && cfg.boot.kernel.is_some() {
        notes.push("The ISO image is ignored for native kernel boot".into());
    }
    if cfg.boot.kernel.is_none()
        && cfg.os == vc_core::OsType::Windows
        && cfg.disks.iter().any(|d| d.interface == vc_core::DiskInterface::Virtio)
    {
        notes.push("VirtIO disks need extra drivers on Windows – use SATA for Windows".into());
    }
    if cfg.hardware.tpm {
        notes.push(
            "TPM 2.0 is emulated; its EK certificates come from this installation's own CA \
             (tpm-ca.crt in the library directory), so Microsoft's attestation service does not accept them"
                .into(),
        );
    }
    notes
}
