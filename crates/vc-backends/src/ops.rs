//! VM operations shared by the CLI and the local API: creating a VM,
//! changing its settings and deleting it. Both frontends call these, so the
//! checks (powered-off requirement, CPU pinning, VNC rules …) are the same.
//!
//! Warnings that the CLI prints to stderr are returned as `notes` instead.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use vc_core::{
    runtime, BackendKind, CpuModel, CpuPinning, Disk, DiskFormat, DiskLimit, DisplayMode, Firmware, GpuMode, GuestCrashAction,
    HostShutdown, LargePages, Library, NetworkMode, OsType, PortForward, VideoAdapter, VmBundle, VmConfig,
};

use crate::Backends;

/// Fails if the VM has a running process.
pub fn ensure_stopped(vm: &VmBundle) -> Result<()> {
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – stop it first", vm.config.name);
    }
    Ok(())
}

fn absolute(p: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(p)?)
}

/// The Hyper-V backend is deprecated and only runs VMs with GPU partitioning.
pub fn hyperv_deprecation_note(c: &VmConfig) -> Option<String> {
    (c.backend.kind == BackendKind::HyperV).then(|| {
        if c.hardware.gpu == GpuMode::Partition {
            "Note: the Hyper-V backend is deprecated; --gpu partition alone selects it (--backend auto)".to_string()
        } else {
            format!("Warning: {}", crate::HYPERV_DEPRECATED)
        }
    })
}

/// CPU pinning must fit the vCPUs and this host; a CPU model this host
/// lacks is only a note (the VM may move to another host).
pub fn check_cpu_settings(cfg: &VmConfig, notes: &mut Vec<String>) -> Result<()> {
    if let Err(e) = cfg.hardware.cpu_pinning.validate(cfg.hardware.cpus, crate::host_cpu_count()) {
        bail!("CPU pinning: {e}");
    }
    if let Ok(models) = crate::cpu_models() {
        if let Some((_, missing)) = models.iter().find(|(m, missing)| *m == cfg.hardware.cpu_model && !missing.is_empty()) {
            notes.push(format!(
                "warning: this host cannot run CPU model {} (lacks {})",
                cfg.hardware.cpu_model.id(),
                missing.join(", ")
            ));
        }
    }
    if cfg.hardware.nested {
        if let Err(e) = crate::nested_support() {
            notes.push(format!("warning: nested virtualization is not possible on this host: {e}"));
        }
    }
    Ok(())
}

/// Large pages this host does not have are only a note (the VM may move to
/// another host).
fn large_page_note(mode: LargePages) -> Option<String> {
    let why = crate::large_page_support().err()?;
    match mode {
        LargePages::Off => None,
        LargePages::Auto => Some(format!("note: the VM runs without large pages on this computer: {why}")),
        LargePages::Require => Some(format!("warning: the VM will not start on this computer: {why}")),
    }
}

/// Copies `src` into the bundle's `dir` folder and returns the relative path.
pub fn copy_into_bundle(bundle: &VmBundle, src: &Path, dir: &str) -> Result<PathBuf> {
    let name = src.file_name().context("invalid file name")?;
    let target_dir = bundle.root.join(dir);
    std::fs::create_dir_all(&target_dir)?;
    let target = target_dir.join(name);
    if target.exists() {
        bail!("{} already exists", target.display());
    }
    std::fs::copy(src, &target).with_context(|| format!("copy {}", src.display()))?;
    Ok(bundle.relativize(&target))
}

/// Limits of a new VM's disk (0 or left out: no limit).
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewDiskLimit {
    pub bytes_per_sec: u64,
    pub iops: u32,
}

/// What a new VM is made of. Unset fields keep the defaults of
/// [`VmConfig::new`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CreateSpec {
    pub name: String,
    pub os: OsType,
    pub cpus: Option<u32>,
    pub cpu_model: Option<CpuModel>,
    pub cpu_pinning: Option<CpuPinning>,
    pub nested: bool,
    pub cpu_limit: Option<u32>,
    pub large_pages: Option<LargePages>,
    pub memory_mib: Option<u64>,
    /// Limits of the new or attached disk.
    pub disk_limit: Option<NewDiskLimit>,
    /// Size of the new disk in bytes (`None`: 16 GiB, 0: no disk).
    pub disk_size: Option<u64>,
    pub disk_format: Option<DiskFormat>,
    pub iso: Option<PathBuf>,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub cmdline: Option<String>,
    pub firmware: Option<Firmware>,
    pub headless: bool,
    pub backend: BackendKind,
    pub gpu: Option<GpuMode>,
    pub video: Option<VideoAdapter>,
    pub accel3d: bool,
    pub monitors: Option<u32>,
    pub tpm: Option<bool>,
    pub network: Option<NetworkMode>,
    pub network_name: Option<String>,
    pub forwards: Vec<PortForward>,
    // CLI-only (not part of the API):
    /// Attach an existing disk image instead of creating a disk.
    #[serde(skip)]
    pub attach: Option<PathBuf>,
    /// Copy the attached image into the bundle.
    #[serde(skip)]
    pub copy: bool,
    /// Copy kernel and initrd into the bundle.
    #[serde(skip)]
    pub copy_boot: bool,
    /// Target directory (default: the library's VM directory).
    #[serde(skip)]
    pub dir: Option<PathBuf>,
}

/// Encryption of a new VM's TPM state, in place before the guest first
/// starts. Never part of [`CreateSpec`] (which the API deserializes): the
/// API takes no passphrases.
#[derive(Clone)]
pub struct TpmEncryption {
    pub passphrase: vc_core::tpmkey::Passphrase,
    /// Also let this user account start the VM without the passphrase.
    pub account_store: bool,
}

impl std::fmt::Debug for TpmEncryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmEncryption").field("passphrase", &"…").field("account_store", &self.account_store).finish()
    }
}

/// Whether "encrypt the TPM" is offered for a new VM, and on by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmEncryptionDefault {
    /// No TPM, or a backend that does not keep the TPM state itself.
    Unavailable,
    /// Possible, but off.
    Offered,
    /// Possible and on: a Windows 11 VM, whose guest puts BitLocker keys there.
    Preselected,
}

/// Only the native VMM keeps (and encrypts) the TPM state; the deprecated
/// Hyper-V backend has its own virtual TPM.
pub fn native_tpm(backend: BackendKind, gpu: GpuMode) -> bool {
    backend != BackendKind::HyperV && gpu != GpuMode::Partition
}

/// `windows11`: the guest is known as Windows 11 (the wizard's template) or,
/// where only "Windows" is known (CLI, API: [`OsType::Windows`] has no
/// versions), is a Windows guest.
pub fn tpm_encryption_default(tpm: bool, backend: BackendKind, gpu: GpuMode, windows11: bool) -> TpmEncryptionDefault {
    match (tpm && native_tpm(backend, gpu), windows11) {
        (false, _) => TpmEncryptionDefault::Unavailable,
        (true, false) => TpmEncryptionDefault::Offered,
        (true, true) => TpmEncryptionDefault::Preselected,
    }
}

/// The note for a new Windows VM whose TPM state stays plain (no passphrase
/// was given: the API takes none, the CLI was not asked or declined).
pub fn tpm_plain_note(cfg: &VmConfig) -> Option<String> {
    let h = &cfg.hardware;
    (cfg.os == OsType::Windows && tpm_encryption_default(h.tpm, cfg.backend.kind, h.gpu, true) != TpmEncryptionDefault::Unavailable)
        .then(|| {
            format!(
                "Note: the TPM state of “{0}” is not encrypted. It will hold the guest's keys (BitLocker, ...): encrypt it \
                 before the first start with virtualcraft-cli tpm encrypt “{0}” (or Settings > TPM in the app)",
                cfg.name
            )
        })
}

/// Encrypts the TPM state of a VM that was just made and never started
/// (a state is created for it), so that no plain state is ever written. Where
/// this fails, what it stored in the user account is removed again; the
/// caller deletes the VM. Returns why the account's store was not used, if
/// it was asked for.
pub fn encrypt_new_vm(bundle: &VmBundle, enc: &TpmEncryption) -> Result<Option<String>> {
    match vc_core::tpmkey::encrypt(bundle, &enc.passphrase, enc.account_store) {
        Ok(why) => Ok(why.map(|why| format!("Note: every start asks for the TPM passphrase, because {} cannot hold the key: {why}", vc_core::tpmkey::OS_STORE))),
        Err(e) => {
            vc_core::tpmkey::discard_os_entries(bundle);
            Err(e.context("encrypt the TPM state"))
        }
    }
}

/// Creates a VM in the library. Returns the bundle and notes to show.
pub fn create_vm(lib: &mut Library, backends: &Backends, a: &CreateSpec) -> Result<(VmBundle, Vec<String>)> {
    create_vm_encrypted(lib, backends, a, None)
}

/// [`create_vm`], with the TPM state encrypted from the start when `tpm` is
/// given. Everything is checked before anything is made; a failure removes
/// the VM again (and what it put into the user account's store).
pub fn create_vm_encrypted(
    lib: &mut Library,
    backends: &Backends,
    a: &CreateSpec,
    tpm: Option<&TpmEncryption>,
) -> Result<(VmBundle, Vec<String>)> {
    let mut notes = Vec::new();
    let mut cfg = VmConfig::new(&a.name, a.os);
    if let Some(c) = a.cpus {
        if !(1..=vc_core::config::MAX_CPUS).contains(&c) {
            bail!("cpus must be between 1 and {}", vc_core::config::MAX_CPUS);
        }
        cfg.hardware.cpus = c;
    }
    if let Some(m) = a.memory_mib {
        cfg.hardware.memory_mib = m;
    }
    if let Some(f) = a.firmware {
        cfg.hardware.firmware = f;
    }
    if a.headless {
        cfg.display.mode = DisplayMode::Headless;
    }
    cfg.backend.kind = a.backend;
    if let Some(g) = a.gpu {
        cfg.hardware.gpu = g;
    }
    notes.extend(hyperv_deprecation_note(&cfg));
    if let Some(m) = a.cpu_model {
        cfg.hardware.cpu_model = m;
    }
    if let Some(p) = &a.cpu_pinning {
        cfg.hardware.cpu_pinning = p.clone();
    }
    cfg.hardware.nested = a.nested;
    check_cpu_settings(&cfg, &mut notes)?;
    if let Some(p) = a.cpu_limit {
        vc_core::check_cpu_limit(p).map_err(anyhow::Error::msg)?;
        cfg.hardware.cpu_limit = p;
    }
    if let Some(l) = a.large_pages {
        cfg.hardware.large_pages = l;
        notes.extend(large_page_note(l));
    }
    let limit = a.disk_limit.unwrap_or_default();
    let limit = DiskLimit { bytes_per_sec: limit.bytes_per_sec, iops: limit.iops };
    if let Some(problem) = limit.problem() {
        bail!("{problem}");
    }
    if let Some(v) = a.video {
        cfg.display.adapter = v;
    }
    cfg.display.accel3d = a.accel3d;
    if let Some(n) = a.monitors {
        if !(1..=4).contains(&n) {
            bail!("monitors must be between 1 and 4");
        }
        cfg.display.monitors = n;
    }
    if let Some(t) = a.tpm {
        cfg.hardware.tpm = t;
    }
    if let Some(enc) = tpm {
        if tpm_encryption_default(cfg.hardware.tpm, cfg.backend.kind, cfg.hardware.gpu, false) == TpmEncryptionDefault::Unavailable {
            bail!("The TPM state can only be encrypted for a VM with a TPM on the native backend");
        }
        vc_core::tpmkey::check_new_passphrase(&enc.passphrase)?;
    }
    if let Some(n) = a.network {
        cfg.network.mode = n;
    }
    if let Some(name) = &a.network_name {
        cfg.network.name = Some(name.trim().to_string());
    }
    if let Some(problem) = cfg.network.name_problem() {
        bail!("{problem} (network name)");
    }
    cfg.network.forwards.extend(a.forwards.iter().copied());
    cfg.boot.iso = a.iso.as_deref().map(absolute).transpose()?;
    if cfg.boot.iso.is_some() {
        cfg.boot.order = vc_core::BootOrder::CdromFirst;
    }
    cfg.boot.cmdline = a.cmdline.clone().unwrap_or_default();
    let dir = a.dir.clone().unwrap_or_else(|| lib.vm_dir());
    let mut bundle = VmBundle::create(&dir, cfg)?;

    let setup = (|| -> Result<()> {
        for (src, slot) in [(&a.kernel, 0), (&a.initrd, 1)] {
            if let Some(src) = src {
                let p = if a.copy_boot { copy_into_bundle(&bundle, src, "boot")? } else { absolute(src)? };
                if slot == 0 {
                    bundle.config.boot.kernel = Some(p);
                } else {
                    bundle.config.boot.initrd = Some(p);
                }
            }
        }
        let interface = bundle.config.default_disk_interface();
        if let Some(image) = &a.attach {
            let format = DiskFormat::from_path(image).unwrap_or(DiskFormat::Raw);
            let file = if a.copy { copy_into_bundle(&bundle, image, "disks")? } else { absolute(image)? };
            bundle.config.disks.push(Disk { file, format, interface, readonly: false, cdrom: false, limit });
        } else {
            let format = a.disk_format.unwrap_or(DiskFormat::Vhdx);
            let size = a.disk_size.unwrap_or(16 << 30);
            if size > 0 {
                let rel = bundle.next_disk_path(format);
                backends.create_disk(&bundle.resolve(&rel), format, size)?;
                bundle.config.disks.push(Disk { file: rel, format, interface, readonly: false, cdrom: false, limit });
            }
        }
        bundle.save()?;
        // Before the library knows the VM and long before it can start: the
        // TPM state is never written in plain.
        if let Some(enc) = tpm {
            notes.extend(encrypt_new_vm(&bundle, enc)?);
        }
        lib.add(&bundle.root)
    })();
    if let Err(e) = setup {
        if tpm.is_some() {
            vc_core::tpmkey::discard_os_entries(&bundle);
        }
        let _ = std::fs::remove_dir_all(&bundle.root);
        return Err(e);
    }
    Ok((bundle, notes))
}

/// Settings to change; unset fields stay as they are.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VmPatch {
    pub name: Option<String>,
    pub cpus: Option<u32>,
    pub cpu_model: Option<CpuModel>,
    pub cpu_pinning: Option<CpuPinning>,
    pub nested: Option<bool>,
    /// Also possible while the VM runs.
    pub cpu_limit: Option<u32>,
    pub large_pages: Option<LargePages>,
    pub disk_limits: Option<Vec<DiskLimitPatch>>,
    pub memory_mib: Option<u64>,
    pub iso: Option<PathBuf>,
    pub no_iso: bool,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub cmdline: Option<String>,
    pub backend: Option<BackendKind>,
    pub gpu: Option<GpuMode>,
    pub video: Option<VideoAdapter>,
    pub accel3d: Option<bool>,
    pub monitors: Option<u32>,
    pub tpm: Option<bool>,
    pub audio_input: Option<bool>,
    pub enlightenments: Option<bool>,
    pub rng: Option<bool>,
    pub vsock: Option<bool>,
    pub guest_crash: Option<GuestCrashAction>,
    pub secure_boot: Option<bool>,
    pub balloon: Option<bool>,
    pub balloon_auto: Option<bool>,
    pub balloon_min_mib: Option<u32>,
    pub headless: bool,
    pub graphical: bool,
    pub network: Option<NetworkMode>,
    pub network_name: Option<String>,
    pub vnc: Option<bool>,
    pub vnc_listen: Option<String>,
    pub vnc_port: Option<u16>,
    /// Write-only: never part of any output.
    pub vnc_password: Option<String>,
    pub group: Option<String>,
    /// Comma separated, replacing the current tags.
    pub tag: Option<String>,
    pub autostart: Option<bool>,
    pub autostart_delay: Option<u32>,
    pub autostart_order: Option<i32>,
    pub on_host_shutdown: Option<HostShutdown>,
    pub sandbox: Option<vc_core::SandboxMode>,
    pub serial_open: Option<bool>,
    pub auto_snapshot: Option<bool>,
    pub auto_snapshot_hours: Option<u32>,
    pub auto_snapshot_keep: Option<u32>,
}

/// New limits of one disk (0 or left out: no limit).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskLimitPatch {
    /// Index of the disk, from 0.
    pub disk: usize,
    #[serde(default)]
    pub bytes_per_sec: u64,
    #[serde(default)]
    pub iops: u32,
}

impl VmPatch {
    /// Only labels, policies and the CPU limit, nothing that needs a powered-off VM.
    pub fn only_management(&self) -> bool {
        self.name.is_none()
            && self.cpus.is_none()
            && self.cpu_model.is_none()
            && self.nested.is_none()
            && self.cpu_pinning.is_none()
            && self.large_pages.is_none()
            && self.disk_limits.is_none()
            && self.memory_mib.is_none()
            && self.iso.is_none()
            && !self.no_iso
            && self.kernel.is_none()
            && self.initrd.is_none()
            && self.cmdline.is_none()
            && self.backend.is_none()
            && self.gpu.is_none()
            && self.video.is_none()
            && self.accel3d.is_none()
            && self.monitors.is_none()
            && self.tpm.is_none()
            && self.audio_input.is_none()
            && self.secure_boot.is_none()
            && self.enlightenments.is_none()
            && self.rng.is_none()
            && self.vsock.is_none()
            && self.guest_crash.is_none()
            && self.balloon.is_none()
            && self.balloon_auto.is_none()
            && self.balloon_min_mib.is_none()
            && self.vnc.is_none()
            && self.vnc_listen.is_none()
            && self.vnc_port.is_none()
            && self.vnc_password.is_none()
            && self.sandbox.is_none()
            && self.serial_open.is_none()
            && !self.headless
            && !self.graphical
            && self.network.is_none()
            && self.network_name.is_none()
    }
}

/// What [`apply_patch`] has to tell the caller.
#[derive(Debug, Default)]
pub struct PatchOutcome {
    pub notes: Vec<String>,
    /// Set when VNC was enabled without a password and one was generated.
    /// A secret: the CLI shows it, the API never does.
    pub generated_vnc_password: Option<String>,
    /// The sign-in entry could not be updated after an autostart change.
    pub autostart_warning: Option<String>,
}

/// Applies `a` to the VM, saves it and updates the library's groups.
pub fn apply_patch(lib: &mut Library, b: &mut VmBundle, a: &VmPatch) -> Result<PatchOutcome> {
    if !a.only_management() {
        ensure_stopped(b)?;
    }
    let mut out = PatchOutcome::default();
    // Work on a copy so that a rejected change leaves the VM untouched.
    let mut bundle = b.clone();
    let c = &mut bundle.config;
    if let Some(g) = &a.group {
        let g = g.trim();
        let known = lib.groups();
        // Keeps the spelling of an existing group; a new one is added to the list.
        c.group = (!g.is_empty()).then(|| known.iter().find(|k| k.eq_ignore_ascii_case(g)).cloned().unwrap_or_else(|| g.to_string()));
    }
    if let Some(t) = &a.tag {
        c.tags = vc_core::parse_tags(t);
    }
    if let Some(v) = a.autostart {
        c.startup.autostart = v;
    }
    if let Some(v) = a.autostart_delay {
        c.startup.delay_secs = v;
    }
    if let Some(v) = a.autostart_order {
        c.startup.order = v;
    }
    if let Some(v) = a.on_host_shutdown {
        c.startup.on_host_shutdown = v;
    }
    if let Some(v) = a.sandbox {
        c.sandbox = v;
    }
    if let Some(v) = a.serial_open {
        c.serial_open = v;
        if v {
            out.notes.push(
                "The serial console takes every program on this computer without authentication: also those of other \
                 users and, through the NAT, the guests of other VMs"
                    .into(),
            );
        }
    }
    if let Some(v) = a.auto_snapshot {
        c.auto_snapshot.before_start = v;
    }
    if let Some(v) = a.auto_snapshot_hours {
        c.auto_snapshot.interval_hours = v;
    }
    if let Some(v) = a.auto_snapshot_keep {
        c.auto_snapshot.keep = v;
    }
    if let Some(n) = &a.name {
        c.name = n.clone();
    }
    if let Some(v) = a.cpus {
        if !(1..=vc_core::config::MAX_CPUS).contains(&v) {
            bail!("cpus must be between 1 and {}", vc_core::config::MAX_CPUS);
        }
        c.hardware.cpus = v;
    }
    if let Some(m) = a.memory_mib {
        c.hardware.memory_mib = m;
    }
    if let Some(iso) = &a.iso {
        c.boot.iso = Some(absolute(iso)?);
    }
    if a.no_iso {
        c.boot.iso = None;
    }
    if let Some(k) = &a.kernel {
        c.boot.kernel = Some(absolute(k)?);
    }
    if let Some(i) = &a.initrd {
        c.boot.initrd = Some(absolute(i)?);
    }
    if let Some(cl) = &a.cmdline {
        c.boot.cmdline = cl.clone();
    }
    if let Some(k) = a.backend {
        c.backend.kind = k;
    }
    if let Some(g) = a.gpu {
        c.hardware.gpu = g;
    }
    if a.backend.is_some() || a.gpu.is_some() {
        out.notes.extend(hyperv_deprecation_note(c));
    }
    if let Some(v) = a.video {
        c.display.adapter = v;
    }
    if let Some(on) = a.accel3d {
        c.display.accel3d = on;
    }
    if let Some(n) = a.monitors {
        if !(1..=4).contains(&n) {
            bail!("monitors must be between 1 and 4");
        }
        c.display.monitors = n;
    }
    if let Some(t) = a.tpm {
        c.hardware.tpm = t;
    }
    if let Some(on) = a.audio_input {
        c.hardware.audio_input = on;
    }
    if let Some(on) = a.enlightenments {
        c.hardware.enlightenments = on;
    }
    if let Some(on) = a.rng {
        c.hardware.rng = on;
    }
    if let Some(on) = a.vsock {
        c.hardware.vsock = on;
    }
    if let Some(action) = a.guest_crash {
        c.hardware.guest_crash = action;
    }
    if let Some(m) = a.cpu_model {
        c.hardware.cpu_model = m;
    }
    if let Some(p) = &a.cpu_pinning {
        c.hardware.cpu_pinning = p.clone();
    }
    if let Some(on) = a.nested {
        c.hardware.nested = on;
    }
    if a.cpu_model.is_some() || a.cpu_pinning.is_some() || a.cpus.is_some() || a.nested.is_some() {
        check_cpu_settings(c, &mut out.notes)?;
    }
    if let Some(p) = a.cpu_limit {
        vc_core::check_cpu_limit(p).map_err(anyhow::Error::msg)?;
        c.hardware.cpu_limit = p;
    }
    if let Some(l) = a.large_pages {
        c.hardware.large_pages = l;
        out.notes.extend(large_page_note(l));
    }
    for l in a.disk_limits.iter().flatten() {
        let count = c.disks.len();
        let disk = c.disks.get_mut(l.disk).with_context(|| format!("disk {} does not exist (the VM has {count})", l.disk))?;
        let limit = DiskLimit { bytes_per_sec: l.bytes_per_sec, iops: l.iops };
        if disk.cdrom && !limit.is_none() {
            bail!("disk {} is a CD/DVD drive: limits are for hard disks", l.disk);
        }
        if let Some(problem) = limit.problem() {
            bail!("disk {}: {problem}", l.disk);
        }
        disk.limit = limit;
    }
    if let Some(on) = a.secure_boot {
        c.hardware.secure_boot = on;
        if on && c.hardware.firmware != Firmware::Uefi {
            bail!("Secure Boot needs UEFI firmware");
        }
        if on && c.hardware.firmware == Firmware::Uefi {
            out.notes.push("note: the UEFI variables are recreated at the next start (boot entries reset)".into());
        }
    }
    if let Some(on) = a.balloon {
        c.hardware.balloon = on;
    }
    if let Some(on) = a.balloon_auto {
        c.hardware.balloon_auto = on;
    }
    if let Some(m) = a.balloon_min_mib {
        c.hardware.balloon_min_mib = m;
    }
    if a.headless {
        c.display.mode = DisplayMode::Headless;
    }
    if a.graphical {
        c.display.mode = DisplayMode::Graphical;
    }
    if let Some(n) = a.network {
        c.network.mode = n;
    }
    if let Some(name) = &a.network_name {
        c.network.name = Some(name.trim().to_string()).filter(|n| !n.is_empty());
    }
    if let Some(problem) = c.network.name_problem() {
        bail!("{problem} (network name)");
    }
    if let Some(on) = a.vnc {
        c.vnc.enabled = on;
    }
    if let Some(l) = &a.vnc_listen {
        c.vnc.listen = if l == "127.0.0.1" { String::new() } else { l.clone() };
    }
    if let Some(p) = a.vnc_port {
        c.vnc.port = p;
    }
    if let Some(p) = &a.vnc_password {
        c.vnc.password = p.clone();
    }
    if c.vnc.enabled && c.vnc.password.is_empty() && a.vnc_password.is_none() {
        c.vnc.password = vc_core::Vnc::generate_password();
        out.generated_vnc_password = Some(c.vnc.password.clone());
    }
    if let Some(problem) = c.vnc.problem() {
        bail!("{problem}");
    }
    if let Some(w) = c.vnc.no_password_warning() {
        out.notes.push(w);
    }
    bundle.save()?;
    *b = bundle;
    if a.cpu_limit.is_some() && runtime::state(b).is_active() {
        // A backend without a CPU limit, or a VM that is just starting.
        if let Err(e) = runtime::set_cpu_limit(b, b.config.hardware.effective_cpu_limit().unwrap_or(100)) {
            out.notes.push(format!("the running VM keeps its CPU limit until its next start: {e:#}"));
        }
    }
    if let Some(g) = &b.config.group {
        lib.add_group(g)?;
    }
    if a.autostart.is_some() {
        if let Err(e) = vc_core::autostart::sync(lib) {
            out.autostart_warning = Some(format!("the sign-in entry could not be updated: {e:#}"));
        }
    }
    Ok(out)
}

/// Removes a stopped VM from the library, optionally with its files.
pub fn remove_vm(lib: &mut Library, b: &VmBundle, delete_files: bool) -> Result<()> {
    ensure_stopped(b)?;
    // The guard for templates with linked clones lives in vc-core.
    lib.remove_vm(&b.root, delete_files)
}
