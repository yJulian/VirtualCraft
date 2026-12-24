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
                AcceleratorStatus {
                    name: "Nested virtualization".into(),
                    available: probe.nested.is_ok(),
                    detail: probe.nested.unwrap_or_else(|e| e),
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
        if let Err(e) = cfg.hardware.cpu_pinning.validate(cfg.hardware.cpus, crate::pinning::host_cpu_count()) {
            problems.push(format!("CPU pinning: {e}"));
        }
        if info.ready {
            problems.extend(cpu_problems(vm));
        }
        problems
    }

    fn start(&self, vm: &VmBundle, tpm_key: Option<&vc_core::tpmkey::StateKey>) -> Result<()> {
        let problems = self.check(vm);
        if !problems.is_empty() {
            anyhow::bail!("{}", problems.join("\n"));
        }
        // The VM process would only report this after the start.
        if let Some(state) = vc_core::snapshot::pending_resume_state(vm).ok().flatten() {
            let access = vc_core::tpmkey::state_access(vm, state.id, tpm_key)?;
            if let Err(e) = crate::vmstate::verify(&state.path, &access) {
                if vc_tpm::statefile::Unusable::caused(&e) {
                    anyhow::bail!("{}", crate::vmm::refused(&e));
                }
            }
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
        if tpm_key.is_some() {
            args.push("--tpm-key-stdin".into());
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
                stdin: tpm_key.map(|k| k.to_line()),
            },
        )
    }
}

/// The CPU model against this host, and whether a pending live snapshot can
/// continue here (its own CPU model and feature set).
fn cpu_problems(vm: &VmBundle) -> Vec<String> {
    let cfg = &vm.config;
    let mut problems = Vec::new();
    if let Some(state) = vc_core::snapshot::pending_resume_state(vm).ok().flatten() {
        if let Err(e) = resume_check(&state.path, cfg.hardware.cpus.max(1), cfg.hardware.enlightenments) {
            problems.push(format!(
                "The restored live snapshot cannot continue on this host: {e}. \
                 Restore it on a host with these features or restore another snapshot."
            ));
        }
        return problems;
    }
    if cfg.hardware.nested {
        if let Err(e) = nested_support() {
            problems.push(format!("Nested virtualization is not possible on this host: {e}"));
        }
    }
    if cfg.hardware.large_pages == vc_core::LargePages::Require {
        if let Err(e) = large_page_support() {
            problems.push(format!("Large pages are required, but {e}"));
        }
    }
    let model = cfg.hardware.cpu_model;
    if !model.is_host() {
        match host_cpuid() {
            Ok(table) => {
                if let Err(e) = crate::hv::cpumodel::check(model, |l, s| table.get(l, s)) {
                    problems.push(format!("CPU model: {e}"));
                }
            }
            Err(e) => problems.push(format!("CPU model {}: {e}", model.id())),
        }
    }
    problems
}

/// The hypervisor's CPUID for guests, asked once per process (the GUI
/// checks the selected VM on every frame).
fn host_cpuid() -> Result<&'static crate::hv::cpumodel::CpuidTable, String> {
    static TABLE: std::sync::OnceLock<Result<crate::hv::cpumodel::CpuidTable, String>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| crate::hv::host().host_cpuid().map_err(|e| format!("{e:#}"))).as_ref().map_err(Clone::clone)
}

/// [`crate::vmstate::check_resume_cpu`], remembered per state file and
/// settings (it builds a scratch hypervisor VM).
fn resume_check(path: &std::path::Path, cpus: u32, enlightenments: bool) -> Result<(), String> {
    type Key = (PathBuf, Option<std::time::SystemTime>, u32, bool);
    static CACHE: std::sync::Mutex<Option<(Key, Result<(), String>)>> = std::sync::Mutex::new(None);
    let key: Key =
        (path.to_path_buf(), std::fs::metadata(path).and_then(|m| m.modified()).ok(), cpus, enlightenments);
    let mut cache = CACHE.lock().unwrap();
    if let Some((k, result)) = cache.as_ref() {
        if *k == key {
            return result.clone();
        }
    }
    let result = crate::vmstate::check_resume_cpu(path, cpus, enlightenments).map_err(|e| format!("{e:#}"));
    *cache = Some((key, result.clone()));
    result
}

/// What a nested hypervisor gets on this host, or why it cannot nest (asked
/// once per process, like [`host_cpuid`]).
pub fn nested_support() -> Result<&'static str, &'static str> {
    static SUPPORT: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
    SUPPORT.get_or_init(|| crate::probe().nested).as_ref().map(String::as_str).map_err(String::as_str)
}

/// Whether this host has large pages for guest memory, or why not.
pub fn large_page_support() -> Result<(), &'static str> {
    crate::largepages::support()
}

/// The CPU models this host can run, with the features each one lacks
/// (empty: supported).
pub fn cpu_models() -> Result<Vec<(vc_core::CpuModel, Vec<&'static str>)>, String> {
    Ok(host_cpuid()?.supported_models())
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
    notes.extend(cfg.vnc.no_password_warning());
    if cfg.boot.iso.is_some() && cfg.boot.kernel.is_some() {
        notes.push("The ISO image is ignored for native kernel boot".into());
    }
    if cfg.boot.kernel.is_none()
        && cfg.os == vc_core::OsType::Windows
        && cfg.disks.iter().any(|d| d.interface == vc_core::DiskInterface::Virtio)
    {
        notes.push("VirtIO disks need extra drivers on Windows – use SATA for Windows".into());
    }
    if cfg.hardware.large_pages == vc_core::LargePages::Auto {
        if let Err(e) = large_page_support() {
            notes.push(format!("The VM runs without large pages: {e}"));
        }
    }
    if cfg.hardware.tpm && cfg.startup.autostart {
        if let Ok(vc_core::tpmkey::Status::Encrypted { os_store: false, .. }) = vc_core::tpmkey::status(vm) {
            notes.push(
                "Autostart does not work: the encrypted TPM state needs its passphrase, which nobody can enter at \
                 sign-in (let your user account open it: Settings > TPM > Remember, or virtualcraft-cli tpm remember)"
                    .into(),
            );
        }
    }
    let plain = vc_core::tpmkey::plain_machine_states(vm).unwrap_or_default();
    if !plain.is_empty() {
        notes.push(format!(
            "The TPM state is encrypted, but guest memory is not in: {}. Encrypt it with virtualcraft-cli tpm encrypt",
            plain.join(", ")
        ));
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
