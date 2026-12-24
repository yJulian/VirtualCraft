//! [`vc_core::Backend`] for Hyper-V: launches `virtualcraft-vmm --hyperv`,
//! with a UAC prompt if this account may not use Hyper-V directly.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use vc_core::runtime::{self, Launch, Ports};
use vc_core::{
    AcceleratorStatus, Backend, BackendInfo, BackendKind, DiskFormat, Firmware, GpuMode, NetworkMode, OsType,
    VmBundle,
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
        let access = if installed { crate::host::check_access().map_err(|e| format!("{e:#}")) } else { Err("Hyper-V missing".into()) };
        #[cfg(not(windows))]
        let access: Result<(), String> = Err("Windows only".into());
        #[cfg(windows)]
        let gpus = access.is_ok().then(crate::host::partitionable_gpus).and_then(Result::ok);
        #[cfg(not(windows))]
        let gpus = None;
        Probe { installed, access, gpus }
    })
}

/// The Hyper-V backend is deprecated: everything but GPU partitioning
/// (Secure Boot, TPM 2.0, …) runs on the native VMM.
pub const DEPRECATED: &str = "The Hyper-V backend is deprecated and only runs VMs with GPU partitioning. \
     Set the backend to Automatic or Native (the guest then sees new hardware and Hyper-V's TPM state is not \
     carried over – keep the BitLocker recovery key at hand) or enable GPU partitioning.";

const NO_ACCESS_HINT: &str = "VMs start with an elevation prompt. To avoid the prompt: add your account to the \
     “Hyper-V Administrators” group (File > Set up Hyper-V) and sign in again.";

impl Backend for HyperVBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::HyperV
    }

    fn info(&self) -> BackendInfo {
        let p = probe();
        let (ready, detail) = if !p.installed {
            (false, "Hyper-V is not installed (Windows feature “Hyper-V”, Windows Pro or later)".to_string())
        } else if self.vmm.is_none() {
            (false, format!("{VMM_BINARY} not found (expected next to the application)"))
        } else if p.access.is_ok() {
            (true, "Hyper-V ready (deprecated, GPU partitioning only)".to_string())
        } else {
            (true, NO_ACCESS_HINT.to_string())
        };
        let gpu = match &p.gpus {
            Some(list) if !list.is_empty() => AcceleratorStatus {
                name: "GPU partitioning (GPU-P)".into(),
                available: true,
                detail: list.join(", "),
            },
            Some(_) => AcceleratorStatus {
                name: "GPU partitioning (GPU-P)".into(),
                available: false,
                detail: "no partitionable GPU (driver does not support GPU-P)".into(),
            },
            None => AcceleratorStatus {
                name: "GPU partitioning (GPU-P)".into(),
                available: p.installed,
                detail: "checked at start (needs Hyper-V rights)".into(),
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
        if cfg.hardware.gpu != GpuMode::Partition {
            problems.push(DEPRECATED.into());
        }
        if cfg.boot.kernel.is_some() {
            problems.push("Hyper-V cannot boot a Linux kernel directly – use UEFI boot".into());
        }
        if cfg.hardware.firmware != Firmware::Uefi {
            problems.push("Hyper-V VMs are generation 2 and need UEFI".into());
        }
        for d in cfg.disks.iter().filter(|d| !d.cdrom) {
            if !matches!(d.format, DiskFormat::Vhdx | DiskFormat::Vhd) {
                problems.push(format!("Hyper-V needs VHDX/VHD disks ({} is not possible)", d.format.id()));
            }
        }
        if cfg.hardware.gpu == GpuMode::Partition && probe().gpus.as_ref().is_some_and(Vec::is_empty) {
            problems.push("No partitionable GPU on this machine".into());
        }
        problems
    }

    fn start(&self, vm: &VmBundle, _tpm_key: Option<&vc_core::tpmkey::StateKey>) -> Result<()> {
        let problems = self.check(vm);
        if !problems.is_empty() {
            anyhow::bail!("{}", problems.join("\n"));
        }
        let program = self.vmm.clone().context("virtualcraft-vmm not found")?;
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
            "--monitor-port".into(),
            ports.monitor.to_string().into(),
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
                stdin: None,
            },
        )
    }
}

/// Notes about this VM on Hyper-V (shown in the overview).
pub fn hyperv_notes(vm: &VmBundle) -> Vec<String> {
    let cfg = &vm.config;
    let mut notes = vec![
        "The Hyper-V backend is deprecated and only kept for GPU partitioning".to_string(),
        "Hyper-V devices: SCSI disks, synthetic network (“Default Switch”), VMBus graphics".to_string(),
    ];
    if cfg.network.mode == NetworkMode::User && !cfg.network.forwards.is_empty() {
        notes.push("Hyper-V has no port forwarding – the guest is reachable via its IP on the Default Switch".into());
    }
    if cfg.network.mode == NetworkMode::Bridged {
        notes.push("Bridged networking is not supported on Hyper-V (the Default Switch is used)".into());
    }
    if cfg.network.mode.is_named() {
        notes.push("Internal and host-only networks run on the native backend only (Hyper-V uses the Default Switch)".into());
    }
    if cfg.hardware.effective_cpu_limit().is_some() || cfg.disks.iter().any(|d| !d.limit.is_none()) {
        notes.push("CPU and disk limits apply on the native backend only".into());
    }
    if cfg.os == OsType::Windows {
        notes.push("Windows guests get Secure Boot and a virtual TPM (Windows 11 compatible)".into());
    }
    if cfg.hardware.gpu == GpuMode::Partition {
        if cfg.os == OsType::Windows {
            notes.push("The host GPU driver is copied into the guest before start (again after driver updates)".into());
        } else {
            notes.push("GPU-P on Linux only for compute/D3D12 with the WSL kernel (dxgkrnl), no accelerated display".into());
        }
    }
    notes
}
