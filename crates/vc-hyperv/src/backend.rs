//! [`vc_core::Backend`] for Hyper-V: launches `virtualcraft-vmm --hyperv`,
//! with a UAC prompt if this account may not use Hyper-V directly.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use vc_core::runtime::{self, Launch, Ports};
use vc_core::{
    AcceleratorStatus, Backend, BackendInfo, BackendKind, DiskFormat, Firmware, GpuMode, NetworkMode, OsType,
    StartOptions, VmBundle,
};

pub const VMM_BINARY: &str = "virtualcraft-vmm";

pub struct HyperVBackend {
    vmm: Option<PathBuf>,
}

impl HyperVBackend {
    pub fn new() -> Self {
        HyperVBackend { vmm: locate_vmm() }
    }
}

impl Default for HyperVBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn locate_vmm() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("VIRTUALCRAFT_VMM").map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join(format!("{VMM_BINARY}{}", std::env::consts::EXE_SUFFIX));
    candidate.is_file().then_some(candidate)
}

/// Host capabilities, probed once per process.
struct Probe {
    installed: bool,
    /// `Ok` if this process may use Hyper-V without elevation.
    access: Result<(), String>,
    /// Partitionable GPUs (only known with access).
    gpus: Option<Vec<String>>,
}

fn probe() -> &'static Probe {
    static PROBE: OnceLock<Probe> = OnceLock::new();
    PROBE.get_or_init(|| {
        let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
        let installed = system.join("System32").join("vmms.exe").is_file();
        #[cfg(windows)]
        let access = if installed { crate::host::check_access().map_err(|e| format!("{e:#}")) } else { Err("Hyper-V fehlt".into()) };
        #[cfg(not(windows))]
        let access: Result<(), String> = Err("nur unter Windows".into());
        #[cfg(windows)]
        let gpus = access.is_ok().then(crate::host::partitionable_gpus).and_then(Result::ok);
        #[cfg(not(windows))]
        let gpus = None;
        Probe { installed, access, gpus }
    })
}

const NO_ACCESS_HINT: &str = "VMs starten mit Administrator-Abfrage. Ohne Abfrage: Konto in die Gruppe \
     „Hyper-V-Administratoren“ aufnehmen (Datei → Hyper-V einrichten) und neu anmelden.";

impl Backend for HyperVBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::HyperV
    }

    fn info(&self) -> BackendInfo {
        let p = probe();
        let (ready, detail) = if !p.installed {
            (false, "Hyper-V ist nicht installiert (Windows-Feature „Hyper-V“, ab Windows Pro)".to_string())
        } else if self.vmm.is_none() {
            (false, format!("{VMM_BINARY} nicht gefunden (neben der Anwendung erwartet)"))
        } else if p.access.is_ok() {
            (true, "Hyper-V bereit".to_string())
        } else {
            (true, NO_ACCESS_HINT.to_string())
        };
        let gpu = match &p.gpus {
            Some(list) if !list.is_empty() => AcceleratorStatus {
                name: "GPU-Partitionierung (GPU-P)".into(),
                available: true,
                detail: list.join(", "),
            },
            Some(_) => AcceleratorStatus {
                name: "GPU-Partitionierung (GPU-P)".into(),
                available: false,
                detail: "keine partitionierbare GPU (Treiber unterstützt GPU-P nicht)".into(),
            },
            None => AcceleratorStatus {
                name: "GPU-Partitionierung (GPU-P)".into(),
                available: p.installed,
                detail: "wird beim Start geprüft (braucht Hyper-V-Rechte)".into(),
            },
        };
        BackendInfo {
            kind: BackendKind::HyperV,
            name: "Hyper-V".into(),
            version: None,
            ready,
            detail,
            accelerators: vec![gpu],
        }
    }

    fn check(&self, vm: &VmBundle) -> Vec<String> {
        let mut problems = Vec::new();
        let info = self.info();
        if !info.ready {
            problems.push(info.detail);
        }
        let cfg = &vm.config;
        if cfg.boot.kernel.is_some() {
            problems.push("Hyper-V kann keinen Linux-Kernel direkt starten – UEFI-Boot verwenden".into());
        }
        if cfg.hardware.firmware != Firmware::Uefi {
            problems.push("Hyper-V-VMs sind Generation 2 und brauchen UEFI".into());
        }
        for d in cfg.disks.iter().filter(|d| !d.cdrom) {
            if !matches!(d.format, DiskFormat::Vhdx | DiskFormat::Vhd) {
                problems.push(format!("Hyper-V braucht VHDX/VHD-Disks ({} nicht möglich)", d.format.id()));
            }
        }
        if cfg.hardware.gpu == GpuMode::Partition && probe().gpus.as_ref().is_some_and(Vec::is_empty) {
            problems.push("Keine partitionierbare GPU auf diesem Rechner".into());
        }
        problems
    }

    fn start(&self, vm: &VmBundle, _opts: &StartOptions) -> Result<()> {
        let problems = self.check(vm);
        if !problems.is_empty() {
            anyhow::bail!("{}", problems.join("\n"));
        }
        let program = self.vmm.clone().context("virtualcraft-vmm nicht gefunden")?;
        // Re-check (group membership may have changed since the probe).
        #[cfg(windows)]
        let elevated = crate::host::check_access().is_err();
        #[cfg(not(windows))]
        let elevated = false;
        let ports = Ports::allocate(false)?;
        let args = vec![
            "--hyperv".into(),
            "--bundle".into(),
            std::path::absolute(&vm.root)?.into_os_string(),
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
                backend: BackendKind::HyperV,
                program,
                args,
                ports,
                accelerator: if vm.config.hardware.gpu == GpuMode::Partition {
                    "Hyper-V + GPU-Partition".into()
                } else {
                    "Hyper-V".into()
                },
                elevated,
                // Creating the VM and copying GPU drivers into the guest take a while.
                start_timeout: Some(Duration::from_secs(600)),
            },
        )
    }
}

/// Notes about this VM on Hyper-V (shown in the overview).
pub fn hyperv_notes(vm: &VmBundle) -> Vec<String> {
    let cfg = &vm.config;
    let mut notes = vec!["Hyper-V-Geräte: SCSI-Disks, synthetisches Netzwerk („Default Switch“), VMBus-Grafik".to_string()];
    if cfg.network.mode == NetworkMode::User && !cfg.network.forwards.is_empty() {
        notes.push("Portweiterleitungen gibt es mit Hyper-V nicht – der Gast ist über seine IP im Default Switch erreichbar".into());
    }
    if cfg.os == OsType::Windows {
        notes.push("Windows-Gäste bekommen Secure Boot und ein virtuelles TPM (Windows 11 geeignet)".into());
    }
    if cfg.hardware.gpu == GpuMode::Partition {
        if cfg.os == OsType::Windows {
            notes.push("GPU-Treiber des Hosts werden vor dem Start in den Gast kopiert (bei Treiber-Updates erneut)".into());
        } else {
            notes.push("GPU-P unter Linux nur für Compute/D3D12 mit WSL-Kernel (dxgkrnl), keine beschleunigte Anzeige".into());
        }
    }
    notes
}
