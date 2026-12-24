//! "New VM" wizard: pick a system from tiles, then step through the
//! installation medium, hardware and storage to a summary.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use eframe::egui::{
    self, Align, Align2, Color32, CursorIcon, FontId, Key, Layout, Modifiers, Painter, Pos2, Rect, RichText, Sense,
    Shape, Stroke, StrokeKind, UiBuilder, Vec2,
};
use vc_backends::ops::{tpm_encryption_default, TpmEncryption, TpmEncryptionDefault};
use vc_backends::Backends;
use vc_core::catalog::{self, Entry, Kind, Resolved};
use vc_core::imagelist::ImageLists;
use vc_core::tpmkey::{self, Passphrase, MIN_PASSPHRASE, OS_STORE};
use vc_core::unattend::{self, HostDefaults, UbuntuSetup, WindowsSetup};
use vc_core::units::format_size;
use vc_core::{
    BackendKind, Disk, DiskFormat, DisplayMode, Firmware, GpuMode, NetworkMode, OsType, VideoAdapter, VmBundle, VmConfig,
};

use crate::chrome::{self, Palette};
use crate::jobs::{CancelFlag, Progress};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Linux kernel + initrd, booted directly by the native VMM.
    Kernel,
    /// UEFI/BIOS boot from ISO or an existing disk.
    Firmware,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DiskChoice {
    New,
    Existing,
    None,
}

#[derive(Clone)]
pub struct CreateRequest {
    pub name: String,
    pub os: OsType,
    pub mode: BootMode,
    pub backend: BackendKind,
    pub cpus: u32,
    pub memory_mib: u64,
    pub headless: bool,
    pub adapter: VideoAdapter,
    pub accel3d: bool,
    pub tpm: bool,
    pub secure_boot: bool,
    pub audio: bool,
    pub disk: DiskChoice,
    pub disk_size_gib: u64,
    pub disk_format: DiskFormat,
    pub existing: String,
    pub copy_existing: bool,
    pub kernel: String,
    pub initrd: String,
    pub cmdline: String,
    pub copy_boot: bool,
    pub iso: String,
    pub firmware: Firmware,
    pub gpu: GpuMode,
    pub network: NetworkMode,
    pub bridge_adapter: Option<String>,
    /// Name of the internal or host-only network.
    pub network_name: String,
    pub location: String,
    /// Unattended installation ("Easy install"); needs an ISO.
    pub unattend: Option<UnattendRequest>,
    /// Encrypt the TPM state before the guest first starts.
    pub tpm_encryption: Option<TpmEncryption>,
}

/// What the generated setup disc should install.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnattendTarget {
    Windows { windows11: bool },
    Ubuntu { desktop: bool },
}

#[derive(Clone)]
pub struct UnattendRequest {
    pub target: UnattendTarget,
    pub user: String,
    pub password: String,
    pub computer_name: String,
}

/// The starting points offered as tiles on the first page.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Template {
    Windows11,
    Windows10,
    WindowsLegacy,
    Linux,
    LinuxKernel,
    Other,
    ExistingDisk,
}

impl Template {
    fn title(self) -> &'static str {
        match self {
            Template::Windows11 => "Windows 11",
            Template::Windows10 => "Windows 10",
            Template::WindowsLegacy => "Windows XP / 7",
            Template::Linux => "Linux",
            Template::LinuxKernel => "Linux kernel",
            Template::Other => "BSD & others",
            Template::ExistingDisk => "Existing disk",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Template::Windows11 => "UEFI, Secure Boot, TPM 2.0",
            Template::Windows10 => "UEFI, 4 GiB, 64 GiB disk",
            Template::WindowsLegacy => "BIOS, IDE disk, legacy VGA",
            Template::Linux => "Install from an ISO image",
            Template::LinuxKernel => "Direct boot, native, console",
            Template::Other => "Any system from an ISO",
            Template::ExistingDisk => "VHDX, RAW or VHD",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Template::Windows11 => Icon::Windows(Color32::from_rgb(0x4C, 0xB4, 0xF6)),
            Template::Windows10 => Icon::Windows(Color32::from_rgb(0x1E, 0x7F, 0xD8)),
            Template::WindowsLegacy => Icon::WindowsClassic,
            Template::Linux => Icon::Penguin,
            Template::LinuxKernel => Icon::Terminal,
            Template::Other => Icon::Disc,
            Template::ExistingDisk => Icon::Drive,
        }
    }

    fn default_name(self) -> &'static str {
        match self {
            Template::Windows11 => "Windows 11",
            Template::Windows10 => "Windows 10",
            Template::WindowsLegacy => "Windows XP",
            Template::Linux | Template::LinuxKernel => "Linux",
            Template::Other | Template::ExistingDisk => "New VM",
        }
    }

    fn uses_iso(self) -> bool {
        !matches!(self, Template::LinuxKernel | Template::ExistingDisk)
    }

    /// Sets the defaults of this template; the chosen files stay.
    fn apply(self, r: &mut CreateRequest, host_cpus: u32) {
        r.backend = BackendKind::Auto;
        r.gpu = GpuMode::None;
        r.network = NetworkMode::User;
        r.disk_format = DiskFormat::Vhdx;
        r.adapter = VideoAdapter::Std;
        r.accel3d = false;
        r.mode = BootMode::Firmware;
        r.firmware = Firmware::Uefi;
        r.headless = false;
        r.tpm = false;
        r.secure_boot = false;
        r.audio = true;
        r.disk = DiskChoice::New;
        let (os, cpus, mem, disk) = match self {
            Template::Windows11 => {
                r.tpm = true;
                r.secure_boot = true;
                (OsType::Windows, 4, 8192, 64)
            }
            Template::Windows10 => {
                r.tpm = true;
                (OsType::Windows, 2, 4096, 64)
            }
            Template::WindowsLegacy => {
                r.firmware = Firmware::Bios;
                (OsType::Windows, 1, 1024, 20)
            }
            Template::Linux => (OsType::Linux, 2, 4096, 32),
            Template::LinuxKernel => {
                r.mode = BootMode::Kernel;
                r.headless = true;
                (OsType::Linux, 2, 2048, 16)
            }
            Template::Other => (OsType::Other, 2, 2048, 32),
            Template::ExistingDisk => {
                r.disk = DiskChoice::Existing;
                (OsType::Linux, 2, 4096, 32)
            }
        };
        r.os = os;
        r.cpus = cpus.min(host_cpus);
        r.memory_mib = mem;
        r.disk_size_gib = disk;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    System,
    Media,
    Hardware,
    Storage,
    Summary,
}

impl Step {
    fn title(self) -> &'static str {
        match self {
            Step::System => "System",
            Step::Media => "Installation",
            Step::Hardware => "Hardware",
            Step::Storage => "Storage",
            Step::Summary => "Summary",
        }
    }
}

/// What the dialog wants from the app.
pub enum Outcome {
    Cancel,
    Create(Box<CreateRequest>),
    /// Start downloading a catalog image (the app runs it as a job).
    Download(Box<DownloadRequest>),
}

pub struct DownloadRequest {
    pub entry: Arc<Entry>,
    pub resolved: Resolved,
    pub dir: PathBuf,
    /// Shared with the wizard, which shows them and offers "Cancel".
    pub progress: Progress,
    pub cancel: CancelFlag,
}

/// A catalog image being downloaded by an app job.
struct ActiveDownload {
    id: String,
    name: String,
    path: PathBuf,
    progress: Progress,
    cancel: CancelFlag,
}

/// Where the installation image comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IsoSource {
    Download,
    File,
}

pub struct CreateDialog {
    req: CreateRequest,
    template: Option<Template>,
    step: Step,
    /// Index of the furthest step visited (all up to it are clickable).
    reached: usize,
    /// The user typed a name: keep it.
    name_edited: bool,
    existing_names: Vec<String>,
    host_cpus: u32,
    error: Option<String>,
    iso_dir: PathBuf,
    iso_source: IsoSource,
    lists: Arc<ImageLists>,
    catalog: Vec<(Arc<Entry>, Option<PathBuf>)>,
    catalog_checked: Instant,
    resolving: Option<(Arc<Entry>, Receiver<Result<Resolved, String>>)>,
    /// Images whose download was started from this dialog (id, final path).
    downloading: Vec<ActiveDownload>,
    /// Side padding of the page (the footer line spans it).
    pad_x: f32,
    easy: Easy,
    tpm: TpmEncrypt,
}

/// State of the "Encrypt the TPM" option.
struct TpmEncrypt {
    /// `None`: the default of the system (on for Windows 11).
    choice: Option<bool>,
    passphrase: Passphrase,
    repeat: Passphrase,
    /// Also let this user account start the VM without the passphrase.
    account: bool,
}

/// Whether the TPM state is encrypted: what the user chose, else the default.
fn encrypt_wanted(offer: TpmEncryptionDefault, choice: Option<bool>) -> bool {
    match offer {
        TpmEncryptionDefault::Unavailable => false,
        TpmEncryptionDefault::Offered => choice.unwrap_or(false),
        TpmEncryptionDefault::Preselected => choice.unwrap_or(true),
    }
}

/// Why the passphrase fields cannot be used yet.
fn passphrase_problem(passphrase: &str, repeat: &str) -> Option<String> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        Some(format!("At least {MIN_PASSPHRASE} characters."))
    } else if passphrase != repeat {
        Some("The passphrases do not match.".into())
    } else {
        None
    }
}

/// State of the "Easy install" card.
struct Easy {
    /// `None`: the default (on for Windows).
    choice: Option<bool>,
    user: String,
    password: String,
    repeat: String,
    computer: String,
    computer_edited: bool,
    host: HostDefaults,
}

/// Largest size of the wizard; it shrinks with the window.
const WIDTH: f32 = 900.0;
const HEIGHT: f32 = 600.0;
const NAV_WIDTH: f32 = 220.0;
/// Below this width the navigation shows only the step numbers.
const COMPACT_WIDTH: f32 = 760.0;
const NAV_WIDTH_COMPACT: f32 = 64.0;
const ERROR: Color32 = Color32::from_rgb(235, 110, 100);
const GOOD: Color32 = Color32::from_rgb(110, 190, 120);
const WEAK: Color32 = Color32::from_gray(140);
const DISK_IMAGES: &[&str] = &["vhdx", "vhd", "img", "raw"];

impl CreateDialog {
    /// `portable`: a portable installation does not tie VMs to this computer.
    pub fn new(vm_dir: &Path, existing_names: Vec<String>, iso_dir: PathBuf, lists: Arc<ImageLists>, portable: bool) -> Self {
        let host_cpus = std::thread::available_parallelism().map_or(4, |n| n.get() as u32);
        CreateDialog {
            req: CreateRequest {
                name: "New VM".into(),
                os: OsType::Linux,
                mode: BootMode::Firmware,
                backend: BackendKind::Auto,
                cpus: 2,
                memory_mib: 2048,
                headless: false,
                adapter: VideoAdapter::Std,
                accel3d: false,
                tpm: false,
                secure_boot: false,
                audio: true,
                disk: DiskChoice::New,
                disk_size_gib: 32,
                disk_format: DiskFormat::Vhdx,
                existing: String::new(),
                copy_existing: false,
                kernel: String::new(),
                initrd: String::new(),
                cmdline: "root=/dev/vda rw".into(),
                copy_boot: true,
                iso: String::new(),
                firmware: Firmware::Uefi,
                gpu: GpuMode::None,
                network: NetworkMode::User,
                bridge_adapter: None,
                network_name: String::new(),
                location: vm_dir.display().to_string(),
                unattend: None,
                tpm_encryption: None,
            },
            template: None,
            step: Step::System,
            reached: 0,
            name_edited: false,
            existing_names,
            host_cpus,
            error: None,
            catalog: catalog::list(lists.iso(), &iso_dir),
            lists,
            iso_dir,
            iso_source: IsoSource::Download,
            catalog_checked: Instant::now(),
            resolving: None,
            downloading: Vec::new(),
            pad_x: 28.0,
            easy: Easy {
                choice: None,
                user: String::new(),
                password: String::new(),
                repeat: String::new(),
                computer: String::new(),
                computer_edited: false,
                host: HostDefaults::detect(),
            },
            tpm: TpmEncrypt {
                choice: None,
                passphrase: Passphrase::default(),
                repeat: Passphrase::default(),
                account: !portable,
            },
        }
    }

    /// Whether encryption of the TPM state is offered for the current choices.
    /// The wizard knows Windows 11 (a template); the VM itself only "Windows".
    fn tpm_offer(&self) -> TpmEncryptionDefault {
        let r = &self.req;
        tpm_encryption_default(r.tpm, r.backend, r.gpu, self.template == Some(Template::Windows11))
    }

    fn tpm_encrypted(&self) -> bool {
        encrypt_wanted(self.tpm_offer(), self.tpm.choice)
    }

    /// The passphrase fields of an encrypting VM are filled in properly.
    fn validate_tpm(&self) -> Result<(), String> {
        if self.tpm_encrypted() {
            if let Some(p) = passphrase_problem(&self.tpm.passphrase, &self.tpm.repeat) {
                return Err(format!("Encrypt the TPM: {}", p.to_lowercase()));
            }
        }
        Ok(())
    }

    /// What "Easy install" would set up for the current template and ISO.
    fn easy_target(&self) -> Option<UnattendTarget> {
        match self.template? {
            Template::Windows11 => Some(UnattendTarget::Windows { windows11: true }),
            Template::Windows10 => Some(UnattendTarget::Windows { windows11: false }),
            Template::Linux => {
                let name = file_name(&self.req.iso)?.to_ascii_lowercase();
                (name.contains("ubuntu") && self.req.firmware == Firmware::Uefi)
                    .then_some(UnattendTarget::Ubuntu { desktop: !name.contains("server") })
            }
            _ => None,
        }
    }

    /// Easy install is switched on and possible (it needs an ISO to boot).
    fn easy_active(&self) -> Option<UnattendTarget> {
        let target = self.easy_target()?;
        opt_path(&self.req.iso)?;
        let default = matches!(target, UnattendTarget::Windows { .. });
        self.easy.choice.unwrap_or(default).then_some(target)
    }

    fn easy_computer_name(&self, target: UnattendTarget) -> String {
        if self.easy.computer_edited {
            return self.easy.computer.trim().to_string();
        }
        let max = if matches!(target, UnattendTarget::Windows { .. }) { 15 } else { 63 };
        unattend::sanitize_computer_name(self.req.name.trim(), max)
    }

    fn unattend_request(&self) -> Option<UnattendRequest> {
        let target = self.easy_active()?;
        Some(UnattendRequest {
            target,
            user: self.easy.user.trim().to_string(),
            password: self.easy.password.clone(),
            computer_name: self.easy_computer_name(target),
        })
    }

    fn validate_easy(&self) -> Result<(), String> {
        let Some(target) = self.easy_active() else { return Ok(()) };
        let user = self.easy.user.trim();
        let windows = matches!(target, UnattendTarget::Windows { .. });
        if windows {
            unattend::validate_windows_user(user)?;
        } else {
            unattend::validate_linux_user(user)?;
        }
        if self.easy.password.is_empty() {
            return Err("Easy install: enter a password".into());
        }
        if self.easy.password != self.easy.repeat {
            return Err("Easy install: the passwords do not match".into());
        }
        unattend::validate_computer_name(&self.easy_computer_name(target), if windows { 15 } else { 63 })
    }

    /// The "Easy install" card on the installation page.
    fn easy_card(&mut self, ui: &mut egui::Ui) {
        let Some(target) = self.easy_target() else { return };
        let windows = matches!(target, UnattendTarget::Windows { .. });
        if self.easy.user.is_empty() {
            let u = self.easy.host.user.clone();
            self.easy.user = if windows {
                u
            } else {
                u.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect()
            };
        }
        if !self.easy.computer_edited {
            self.easy.computer = self.easy_computer_name(target);
        }
        let mut on = self.easy.choice.unwrap_or(windows);
        let have_iso = opt_path(&self.req.iso).is_some();
        let e = &mut self.easy;
        section(ui, "Easy install");
        card(ui, if windows { Icon::Windows(Palette::ACCENT) } else { Icon::Penguin }, |ui| {
            let label = if windows { "Install Windows without questions" } else { "Install Ubuntu without questions (autoinstall)" };
            ui.add_enabled(have_iso, egui::Checkbox::new(&mut on, label)).on_disabled_hover_text("Choose an ISO image first");
            if on && have_iso {
                ui.add_space(6.0);
                egui::Grid::new("easy-grid").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label("User name");
                    ui.add(egui::TextEdit::singleline(&mut e.user).desired_width(240.0));
                    ui.end_row();
                    ui.label("Password");
                    ui.add(egui::TextEdit::singleline(&mut e.password).password(true).desired_width(240.0));
                    ui.end_row();
                    ui.label("Repeat password");
                    ui.add(egui::TextEdit::singleline(&mut e.repeat).password(true).desired_width(240.0));
                    ui.end_row();
                    ui.label("Computer name");
                    if ui.add(egui::TextEdit::singleline(&mut e.computer).desired_width(240.0)).changed() {
                        e.computer_edited = true;
                    }
                    ui.end_row();
                });
            }
        });
        self.easy.choice = Some(on);
        if on && have_iso {
            if windows {
                note(
                    ui,
                    "Disk 0 is erased and partitioned automatically, a local administrator account is created and logon is automatic once. Windows Pro is installed with the generic installation key (not activated). The guest agent is installed if the guest additions disc is attached. The setup disc (it holds the password) is a second DVD drive; it is ejected and deleted automatically when the guest agent reports that the installation is done. Without the agent, detach it under Settings > Disks yourself.",
                );
            } else {
                note(
                    ui,
                    "Uses cloud-init autoinstall from a second DVD drive labelled CIDATA (whole disk, direct layout). The Ubuntu installer asks once 'Continue with autoinstall?' - answer yes. The setup disc (it holds the password) is ejected and deleted automatically when the installed system first starts and reports that it is done.",
                );
            }
        }
    }

    /// Newer image lists have arrived.
    pub fn set_lists(&mut self, lists: Arc<ImageLists>) {
        self.lists = lists;
        self.refresh_catalog();
    }

    fn refresh_catalog(&mut self) {
        self.catalog = catalog::list(self.lists.iso(), &self.iso_dir);
        self.catalog_checked = Instant::now();
    }

    /// Fills ISO, system type and (unless typed by the user) the name from a catalog entry.
    fn use_image(&mut self, entry: &Entry, path: &Path) {
        self.req.iso = path.display().to_string();
        if self.template == Some(Template::Other) {
            self.req.os = if entry.kind == Kind::Bsd { OsType::Bsd } else { OsType::Linux };
        }
        if !self.name_edited {
            self.req.name = self.unique_name(&entry.name);
        }
        self.error = None;
    }

    /// Looks up file name and checksum in the background (one small request).
    fn start_resolve(&mut self, ctx: &egui::Context, entry: Arc<Entry>) {
        let (tx, rx) = mpsc::channel();
        let (ctx, wanted) = (ctx.clone(), entry.clone());
        std::thread::spawn(move || {
            let _ = tx.send(catalog::resolve(&wanted).map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
        self.resolving = Some((entry, rx));
    }

    /// Picks up the answer of the background lookup; a missing image becomes a download.
    fn poll_resolve(&mut self) -> Option<Outcome> {
        let (entry, rx) = self.resolving.as_ref()?;
        let entry = entry.clone();
        let res = match rx.try_recv() {
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err("The lookup failed".to_string()),
            Ok(r) => r,
        };
        self.resolving = None;
        match res {
            Err(e) => {
                self.error = Some(e);
                None
            }
            Ok(resolved) => {
                let dir = entry.dir(&self.iso_dir);
                let path = dir.join(&resolved.file);
                self.use_image(&entry, &path);
                if path.is_file() {
                    self.refresh_catalog();
                    return None;
                }
                let (progress, cancel) = (Progress::default(), CancelFlag::default());
                self.downloading.push(ActiveDownload {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    path,
                    progress: progress.clone(),
                    cancel: cancel.clone(),
                });
                Some(Outcome::Download(Box::new(DownloadRequest { entry, resolved, dir, progress, cancel })))
            }
        }
    }

    /// A row per running download: name, progress and "Cancel".
    fn download_rows(&mut self, ui: &mut egui::Ui) {
        if self.downloading.is_empty() {
            return;
        }
        ui.add_space(6.0);
        for d in &self.downloading {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&d.name).strong());
                let cancelling = d.cancel.is_cancelled();
                let button = ui.add_enabled(!cancelling, egui::Button::new(if cancelling { "Cancelling …" } else { "Cancel" }));
                if button.on_hover_text("Stop the download (it can be resumed later)").clicked() {
                    d.cancel.cancel();
                }
                let bar = match d.progress.fraction() {
                    Some(f) => egui::ProgressBar::new(f).show_percentage(),
                    None => egui::ProgressBar::new(0.0).animate(true),
                };
                ui.add(bar.desired_width(ui.available_width()));
            });
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));
    }

    /// The app reports that the download of `path` ended (done, failed or
    /// cancelled). A missing image is no longer the VM's ISO.
    pub fn download_ended(&mut self, path: &Path) {
        self.downloading.retain(|d| d.path != path);
        if !path.is_file() && opt_path(&self.req.iso).is_some_and(|p| p == path) {
            self.req.iso.clear();
        }
        self.refresh_catalog();
    }

    /// The chosen ISO is a download that has not finished yet.
    fn iso_pending(&self) -> bool {
        opt_path(&self.req.iso).is_some_and(|p| self.downloading.iter().any(|d| d.path == p))
    }

    fn steps(&self) -> Vec<Step> {
        let mut s = vec![Step::System, Step::Media, Step::Hardware];
        if self.template != Some(Template::ExistingDisk) {
            s.push(Step::Storage);
        }
        s.push(Step::Summary);
        s
    }

    fn index(&self) -> usize {
        self.steps().iter().position(|s| *s == self.step).unwrap_or(0)
    }

    fn unique_name(&self, base: &str) -> String {
        let taken = |n: &str| self.existing_names.iter().any(|e| e.eq_ignore_ascii_case(n));
        if !taken(base) {
            return base.to_string();
        }
        (2..).map(|i| format!("{base} ({i})")).find(|n| !taken(n)).unwrap()
    }

    fn select_template(&mut self, t: Template) {
        if self.template == Some(t) {
            return;
        }
        t.apply(&mut self.req, self.host_cpus);
        self.tpm.choice = None;
        self.template = Some(t);
        self.reached = 0;
        self.error = None;
        if !self.name_edited {
            self.req.name = self.unique_name(t.default_name());
            self.name_from_iso();
        }
    }

    /// "Fedora-Workstation-Live-x86_64-45.iso" names a Linux/BSD VM "Fedora".
    fn name_from_iso(&mut self) {
        if self.name_edited || !matches!(self.template, Some(Template::Linux | Template::Other)) {
            return;
        }
        let Some(stem) = opt_path(&self.req.iso).and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned())) else {
            return;
        };
        let first = stem.split(['-', '_', ' ', '.']).next().unwrap_or_default();
        if first.len() >= 3 && first.chars().all(|c| c.is_ascii_alphabetic()) {
            let mut c = first.chars();
            let name: String = c.next().unwrap().to_uppercase().chain(c).collect();
            self.req.name = self.unique_name(&name);
        }
    }

    /// A file dropped onto the window while the dialog is open: ISO images,
    /// disk images and (for direct boot) kernels land in the right field.
    pub fn drop_file(&mut self, path: &Path) -> bool {
        let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let text = path.display().to_string();
        if ext == "iso" {
            self.iso_source = IsoSource::File;
            if self.template.is_none_or(|t| !t.uses_iso()) {
                self.select_template(Template::Linux);
            }
            self.req.iso = text;
            self.name_from_iso();
        } else if DISK_IMAGES.contains(&ext.as_str()) {
            if self.template.is_none() {
                self.select_template(Template::ExistingDisk);
            }
            self.req.existing = text;
            self.req.disk = DiskChoice::Existing;
        } else if self.template == Some(Template::LinuxKernel) {
            let initrd = path.file_name().is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().contains("initr"));
            if self.req.kernel.is_empty() && !initrd {
                self.req.kernel = text;
            } else {
                self.req.initrd = text;
            }
        } else {
            return false;
        }
        self.error = None;
        true
    }

    fn validate(&self, step: Step) -> Result<(), String> {
        let r = &self.req;
        match step {
            Step::System => {
                if self.template.is_none() {
                    return Err("Choose a system to continue".into());
                }
            }
            Step::Media => match self.template {
                Some(Template::LinuxKernel) => {
                    check_file(&r.kernel, "the Linux kernel", true)?;
                    check_file(&r.initrd, "the initrd", false)?;
                }
                Some(Template::ExistingDisk) => check_file(&r.existing, "the disk image", true)?,
                _ if self.iso_pending() => self.validate_easy()?,
                _ => {
                    check_file(&r.iso, "the ISO image", false)?;
                    self.validate_easy()?;
                }
            },
            Step::Hardware => {
                let net = vc_core::Network { mode: r.network, name: Some(r.network_name.clone()), ..Default::default() };
                if let Some(problem) = net.name_problem() {
                    return Err(problem);
                }
                self.validate_tpm()?;
            }
            Step::Storage => {
                if r.disk == DiskChoice::Existing {
                    check_file(&r.existing, "the disk image", true)?;
                }
            }
            Step::Summary => {
                if r.name.trim().is_empty() {
                    return Err("Enter a name for the VM".into());
                }
                if r.location.trim().is_empty() {
                    return Err("Choose where the VM is stored".into());
                }
            }
        }
        Ok(())
    }

    fn go_to(&mut self, step: Step) {
        self.step = step;
        self.error = None;
    }

    fn advance(&mut self, outcome: &mut Option<Outcome>) {
        if let Err(e) = self.validate(self.step) {
            self.error = Some(e);
            return;
        }
        self.error = None;
        let steps = self.steps();
        let i = self.index();
        if i + 1 < steps.len() {
            self.step = steps[i + 1];
            self.reached = self.reached.max(i + 1);
            return;
        }
        for s in steps {
            if let Err(e) = self.validate(s) {
                self.step = s;
                self.error = Some(e);
                return;
            }
        }
        let mut req = self.req.clone();
        req.unattend = self.unattend_request();
        req.tpm_encryption = self.tpm_encrypted().then(|| TpmEncryption {
            passphrase: self.tpm.passphrase.clone(),
            account_store: self.tpm.account,
        });
        *outcome = Some(Outcome::Create(Box::new(req)));
    }

    fn back(&mut self) {
        let i = self.index();
        if i > 0 {
            let s = self.steps()[i - 1];
            self.go_to(s);
        }
    }

    /// Shows the wizard; returns what the user decided, if anything.
    pub fn show(&mut self, ctx: &egui::Context) -> Option<Outcome> {
        let mut outcome = self.poll_resolve();
        if self.resolving.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if self.step == Step::Media && self.catalog_checked.elapsed() > Duration::from_secs(2) {
            self.refresh_catalog();
        }
        let frame = egui::Frame::new()
            .fill(Palette::PANEL)
            .stroke(Stroke::new(1.0_f32, Palette::BORDER))
            .corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("create-vm"))
            .frame(frame)
            .backdrop_color(Color32::from_black_alpha(150))
            .show(ctx, |ui| {
                let screen = ui.ctx().screen_rect();
                let width = (screen.width() - 32.0).clamp(480.0, WIDTH);
                let height = (screen.height() - 32.0).clamp(380.0, HEIGHT);
                let compact = width < COMPACT_WIDTH;
                let nav_width = if compact { NAV_WIDTH_COMPACT } else { NAV_WIDTH };
                let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
                let nav = Rect::from_min_size(rect.min, Vec2::new(nav_width, height));
                let body = Rect::from_min_max(Pos2::new(nav.max.x, rect.min.y), rect.max);
                let corners = egui::CornerRadius { nw: 12, sw: 12, ne: 0, se: 0 };
                ui.painter().rect_filled(nav, corners, Palette::TITLE);
                ui.painter().vline(nav.max.x, nav.y_range(), Stroke::new(1.0_f32, Palette::BORDER));

                let mut nav_ui =
                    ui.new_child(UiBuilder::new().max_rect(nav.shrink2(Vec2::new(12.0, 18.0))).layout(Layout::top_down(Align::Min)));
                self.nav(&mut nav_ui, compact);
                let pad = if compact { Vec2::new(18.0, 18.0) } else { Vec2::new(28.0, 22.0) };
                self.pad_x = pad.x;
                let mut body_ui =
                    ui.new_child(UiBuilder::new().max_rect(body.shrink2(pad)).layout(Layout::top_down(Align::Min)));
                self.body(&mut body_ui, &mut outcome);
            });
        if resp.is_top_modal && !resp.any_popup_open {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
                outcome = Some(Outcome::Cancel);
            } else if outcome.is_none()
                && self.template.is_some()
                && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter))
            {
                self.advance(&mut outcome);
            }
        }
        outcome
    }

    // ------------------------------------------------------------- frame

    /// The step list; `compact` shows only the numbers (title on hover).
    fn nav(&mut self, ui: &mut egui::Ui, compact: bool) {
        if compact {
            ui.vertical_centered(|ui| chrome::logo(ui, 22.0));
        } else {
            ui.horizontal(|ui| {
                chrome::logo(ui, 22.0);
                ui.label(RichText::new("New virtual machine").strong().size(14.5));
            });
        }
        ui.add_space(22.0);
        let steps = self.steps();
        let cur = self.index();
        let mut go = None;
        for (i, s) in steps.iter().enumerate() {
            let reachable = i <= self.reached && self.template.is_some();
            let sense = if reachable { Sense::click() } else { Sense::hover() };
            let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 50.0), sense);
            if reachable && i != cur {
                resp = resp.on_hover_cursor(CursorIcon::PointingHand);
            }
            if compact {
                let summary = self.step_summary(*s);
                resp = resp.on_hover_text(if summary.is_empty() { s.title().to_string() } else { format!("{} – {summary}", s.title()) });
            }
            let p = ui.painter().with_clip_rect(rect);
            if i == cur {
                p.rect_filled(rect, 8.0, Palette::ACCENT.gamma_multiply(0.16));
            } else if resp.hovered() && reachable {
                p.rect_filled(rect, 8.0, Color32::from_white_alpha(8));
            }
            let c = if compact { rect.center() } else { Pos2::new(rect.min.x + 20.0, rect.center().y) };
            let done = i != cur && i <= self.reached && self.template.is_some() && self.validate(*s).is_ok();
            let (mark, mark_color) = if i == cur {
                p.circle_filled(c, 12.0, Palette::ACCENT);
                ((i + 1).to_string(), Color32::WHITE)
            } else if done {
                p.circle_filled(c, 12.0, Palette::ACCENT.gamma_multiply(0.25));
                ("✔".to_string(), Palette::ACCENT)
            } else {
                p.circle_stroke(c, 11.5, Stroke::new(1.0_f32, Color32::from_gray(90)));
                ((i + 1).to_string(), Color32::from_gray(140))
            };
            p.text(c, Align2::CENTER_CENTER, mark, FontId::proportional(12.0), mark_color);
            if resp.clicked() && reachable {
                go = Some(*s);
            }
            if compact {
                ui.add_space(2.0);
                continue;
            }
            let tx = rect.min.x + 42.0;
            let title_color = if i == cur || reachable { Palette::TEXT } else { Color32::from_gray(130) };
            let summary = self.step_summary(*s);
            let ty = if summary.is_empty() { c.y } else { c.y - 8.0 };
            p.text(Pos2::new(tx, ty), Align2::LEFT_CENTER, s.title(), FontId::proportional(14.0), title_color);
            p.text(Pos2::new(tx, c.y + 9.0), Align2::LEFT_CENTER, summary, FontId::proportional(11.5), WEAK);
            ui.add_space(2.0);
        }
        if let Some(s) = go {
            self.go_to(s);
        }
        if compact {
            return;
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.label(RichText::new("Enter: next · Esc: cancel\nDrop an ISO or disk image\nonto the window to use it.").small().color(WEAK));
        });
    }

    /// One line under each step in the navigation.
    fn step_summary(&self, step: Step) -> String {
        let r = &self.req;
        let Some(t) = self.template else {
            return if step == Step::System { "Choose a system".into() } else { String::new() };
        };
        match step {
            Step::System => t.title().into(),
            Step::Media => match t {
                Template::LinuxKernel => file_name(&r.kernel).unwrap_or_else(|| "Kernel and initrd".into()),
                Template::ExistingDisk => file_name(&r.existing).unwrap_or_else(|| "Disk image".into()),
                _ => file_name(&r.iso).unwrap_or_else(|| "No ISO (attach later)".into()),
            },
            Step::Hardware => format!("{} vCPU · {}", r.cpus, format_size(r.memory_mib << 20)),
            Step::Storage => match r.disk {
                DiskChoice::New => format!("New {} GiB {}", r.disk_size_gib, r.disk_format.id().to_uppercase()),
                DiskChoice::Existing => file_name(&r.existing).unwrap_or_else(|| "Existing image".into()),
                DiskChoice::None => "No disk".into(),
            },
            Step::Summary => r.name.clone(),
        }
    }

    fn heading(&self) -> (&'static str, &'static str) {
        match self.step {
            Step::System => ("What do you want to run?", "Pick a starting point – everything can still be changed in the next steps."),
            Step::Media => match self.template {
                Some(Template::LinuxKernel) => {
                    ("Kernel and initrd", "The kernel boots directly on the native VMM – no firmware needed.")
                }
                Some(Template::ExistingDisk) => ("Disk image", "Boot a system that is already installed on a disk image."),
                _ => ("Installation medium", "The ISO image is attached as a DVD drive and booted first."),
            },
            Step::Hardware => ("Hardware", "Processors, memory, display and network of the VM."),
            Step::Storage => ("Storage", "The hard disk the system is installed to."),
            Step::Summary => ("Ready to create", "Give the VM a name and check the configuration."),
        }
    }

    fn body(&mut self, ui: &mut egui::Ui, outcome: &mut Option<Outcome>) {
        let full = ui.max_rect();
        let header = Rect::from_min_size(full.min, Vec2::new(full.width(), 62.0));
        let footer = Rect::from_min_max(Pos2::new(full.min.x, full.max.y - 36.0), full.max);
        let content = Rect::from_min_max(Pos2::new(full.min.x, header.max.y), Pos2::new(full.max.x, footer.min.y - 14.0));

        let (title, sub) = self.heading();
        let mut h = ui.new_child(UiBuilder::new().max_rect(header).layout(Layout::top_down(Align::Min)));
        h.label(RichText::new(title).size(21.0).strong());
        h.label(RichText::new(sub).color(WEAK));

        let mut c = ui.new_child(UiBuilder::new().max_rect(content).layout(Layout::top_down(Align::Min)));
        let mut next = false;
        egui::ScrollArea::vertical().id_salt(self.step.title()).auto_shrink([false, false]).show(&mut c, |ui| {
            ui.set_width(ui.available_width() - 8.0);
            match self.step {
                Step::System => next = self.page_system(ui),
                Step::Media => self.page_media(ui),
                Step::Hardware => self.page_hardware(ui),
                Step::Storage => self.page_storage(ui),
                Step::Summary => self.page_summary(ui),
            }
        });
        if next {
            self.advance(outcome);
        }

        ui.painter().hline(
            (full.min.x - self.pad_x)..=(full.max.x + self.pad_x),
            footer.min.y - 8.0,
            Stroke::new(1.0_f32, Palette::BORDER),
        );
        let mut f = ui.new_child(UiBuilder::new().max_rect(footer).layout(Layout::left_to_right(Align::Center)));
        if f.add(egui::Button::new("Cancel").min_size(Vec2::new(90.0, 32.0))).clicked() {
            *outcome = Some(Outcome::Cancel);
        }
        f.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let last = self.index() + 1 == self.steps().len();
            let label = if last { "Create VM" } else { "Next" };
            if ui.add_enabled(self.template.is_some(), primary_button(label)).clicked() {
                self.advance(outcome);
            }
            if self.index() > 0 && ui.add(egui::Button::new("Back").min_size(Vec2::new(90.0, 32.0))).clicked() {
                self.back();
            }
            if let Some(e) = &self.error {
                ui.add(egui::Label::new(RichText::new(format!("⚠ {e}")).color(ERROR)).truncate());
            }
        });
    }

    // ------------------------------------------------------------- pages

    /// Returns true on a double-click (choose and continue).
    fn page_system(&mut self, ui: &mut egui::Ui) -> bool {
        let groups: [(&str, &[Template]); 3] = [
            ("Windows", &[Template::Windows11, Template::Windows10, Template::WindowsLegacy]),
            ("Linux, BSD and others", &[Template::Linux, Template::LinuxKernel, Template::Other]),
            ("Already installed", &[Template::ExistingDisk]),
        ];
        let mut next = false;
        for (title, list) in groups {
            section(ui, title);
            let w = tile_width(ui, 3, 200.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::splat(10.0);
                for t in list {
                    let r = tile(ui, Vec2::new(w, 76.0), self.template == Some(*t), t.icon(), t.title(), t.subtitle());
                    if r.clicked() {
                        self.select_template(*t);
                    }
                    if r.double_clicked() {
                        next = true;
                    }
                }
            });
        }
        next
    }

    fn page_media(&mut self, ui: &mut egui::Ui) {
        let Some(t) = self.template else { return };
        let catalog_page = matches!(t, Template::Linux | Template::Other);
        if catalog_page {
            self.iso_source_picker(ui, t);
        }
        let show_file = !catalog_page || self.iso_source == IsoSource::File;
        let r = &mut self.req;
        match t {
            Template::LinuxKernel => {
                card(ui, Icon::Terminal, |ui| {
                    field_label(ui, "Kernel (bzImage)");
                    file_field(ui, &mut r.kernel, None, "Path to the kernel");
                    ui.add_space(6.0);
                    field_label(ui, "Initrd (optional)");
                    file_field(ui, &mut r.initrd, None, "Path to the initial ramdisk");
                    ui.add_space(6.0);
                    field_label(ui, "Kernel parameters");
                    ui.add(egui::TextEdit::singleline(&mut r.cmdline).desired_width(f32::INFINITY));
                    ui.add_space(6.0);
                    ui.checkbox(&mut r.copy_boot, "Copy kernel and initrd into the VM (portable)");
                });
                note(ui, "Disks appear as /dev/vda …, the console is on ttyS0 and the network is NAT with DHCP (guest 10.0.2.15).");
            }
            Template::ExistingDisk => {
                card(ui, Icon::Drive, |ui| {
                    field_label(ui, "Disk image");
                    file_field(ui, &mut r.existing, Some(("Disk images", DISK_IMAGES)), "VHDX, RAW or VHD (Hyper-V)");
                    ui.add_space(4.0);
                    ui.checkbox(&mut r.copy_existing, "Copy the image into the VM (portable; the original stays untouched)");
                });
                section(ui, "Installed system");
                let before = r.os;
                segmented(
                    ui,
                    &mut r.os,
                    &[(OsType::Linux, "Linux"), (OsType::Windows, "Windows"), (OsType::Bsd, "BSD"), (OsType::Other, "Other")],
                );
                if r.os != before && r.os == OsType::Windows {
                    r.memory_mib = r.memory_mib.max(4096);
                }
                section(ui, "Firmware");
                segmented(ui, &mut r.firmware, &[(Firmware::Uefi, "UEFI"), (Firmware::Bios, "BIOS (legacy)")]);
                note(ui, "Choose BIOS for systems installed before UEFI, e.g. Windows XP or old Linux images.");
            }
            _ => {
                let changed = show_file
                    && card(ui, Icon::Disc, |ui| {
                        field_label(ui, "ISO image");
                        let c = file_field(ui, &mut r.iso, Some(("ISO image", &["iso", "img"])), "Path to the .iso file");
                        ui.add_space(2.0);
                        ui.label(RichText::new("Leave it empty to attach an image later (Settings > Boot).").small().color(WEAK));
                        c
                    });
                if t == Template::Other {
                    section(ui, "System");
                    segmented(ui, &mut r.os, &[(OsType::Bsd, "BSD"), (OsType::Linux, "Linux"), (OsType::Other, "Other")]);
                }
                if matches!(t, Template::Linux | Template::Other) {
                    section(ui, "Firmware");
                    segmented(ui, &mut r.firmware, &[(Firmware::Uefi, "UEFI"), (Firmware::Bios, "BIOS (legacy)")]);
                }
                match t {
                    Template::Windows11 => note(ui, "UEFI and a TPM 2.0 are enabled, as Windows 11 setup requires them."),
                    Template::WindowsLegacy => note(
                        ui,
                        "BIOS firmware with an IDE disk and standard VGA – for Windows XP, Vista and 7 installation media.",
                    ),
                    _ => {}
                }
                if changed {
                    self.name_from_iso();
                }
                self.easy_card(ui);
            }
        }
    }

    /// "Download" (catalog tiles) or "ISO file" for the Linux and BSD templates.
    fn iso_source_picker(&mut self, ui: &mut egui::Ui, t: Template) {
        segmented(ui, &mut self.iso_source, &[(IsoSource::Download, "Download"), (IsoSource::File, "ISO file")]);
        if self.iso_source != IsoSource::Download {
            return;
        }
        let mut entries: Vec<(Arc<Entry>, Option<PathBuf>)> =
            self.catalog.iter().filter(|(e, _)| t == Template::Other || e.kind == Kind::Linux).cloned().collect();
        entries.sort_by_key(|(e, _)| (t == Template::Other && e.kind == Kind::Linux) as u8);
        let current = opt_path(&self.req.iso);
        let busy = self.resolving.as_ref().map(|(e, _)| e.id.clone());
        ui.add_space(8.0);
        let w = tile_width(ui, 2, 240.0);
        let mut picked = None;
        {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::splat(10.0);
                for (e, have) in &entries {
                    let active = self.downloading.iter().find(|d| d.id == e.id);
                    let downloading = active.map(|d| &d.path);
                    let status = if busy.as_ref() == Some(&e.id) {
                        "Looking up …".to_string()
                    } else if have.is_some() {
                        format!("✔ Downloaded · {}", format_size(e.size))
                    } else if let Some(d) = active {
                        match d.progress.fraction() {
                            _ if d.cancel.is_cancelled() => "Cancelling …".to_string(),
                            Some(f) => format!("Downloading … {:.0} %", f * 100.0),
                            None => "Downloading …".to_string(),
                        }
                    } else {
                        format!("{} · {}", e.version, format_size(e.size))
                    };
                    let mut subtitle = if have.is_some() { format!("{} · {status}", e.version) } else { status };
                    if let Some(list) = &e.list {
                        subtitle += &format!(" · {list}");
                    }
                    let selected = current.is_some() && (current.as_ref() == have.as_ref() || current.as_ref() == downloading);
                    let icon = if e.kind == Kind::Bsd { Icon::Disc } else { Icon::Penguin };
                    if tile(ui, Vec2::new(w, 62.0), selected, icon, &e.name, &subtitle).clicked() {
                        picked = Some((e.clone(), have.clone(), downloading.cloned()));
                    }
                }
            });
        }
        if let Some((e, have, downloading)) = picked {
            if let Some(p) = have.or(downloading) {
                self.use_image(&e, &p);
            } else if self.resolving.is_none() {
                let ctx = ui.ctx().clone();
                self.start_resolve(&ctx, e);
            }
        }
        if entries.is_empty() {
            note(ui, "The image lists have nothing for this system. See File > Image lists, or use an ISO file.");
        }
        self.download_rows(ui);
        note(
            ui,
            "A missing image is downloaded in the background (resumable, checksum-verified) into the ISOs folder of the library. You can create the VM meanwhile, but only start it once the download has finished.",
        );
    }

    fn page_hardware(&mut self, ui: &mut egui::Ui) {
        let host = self.host_cpus;
        let windows11 = self.template == Some(Template::Windows11);
        let tpm = &mut self.tpm;
        let r = &mut self.req;

        section(ui, "Processors");
        ui.horizontal(|ui| {
            ui.spacing_mut().slider_width = 260.0;
            let max = host.max(r.cpus);
            ui.add(egui::Slider::new(&mut r.cpus, 1..=max).suffix(" vCPU"));
            ui.label(RichText::new(format!("of {host} host threads")).color(WEAK));
        });

        section(ui, "Memory");
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            for mib in [512, 1024, 2048, 4096, 8192, 16384] {
                let label = if mib < 1024 { format!("{mib} MiB") } else { format!("{} GiB", mib / 1024) };
                if ui.add(chrome::toggle_button(label, r.memory_mib == mib).min_size(Vec2::new(64.0, 28.0))).clicked() {
                    r.memory_mib = mib;
                }
            }
            ui.add_space(12.0);
            ui.label(RichText::new("or").color(WEAK));
            ui.add(egui::DragValue::new(&mut r.memory_mib).range(64..=262_144).speed(64).suffix(" MiB"));
        });

        section(ui, "Display");
        let w = tile_width(ui, 2, 220.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(10.0);
            if tile(ui, Vec2::new(w, 62.0), !r.headless, Icon::Monitor, "Graphical", "Screen, keyboard and mouse").clicked() {
                r.headless = false;
            }
            if tile(ui, Vec2::new(w, 62.0), r.headless, Icon::Terminal, "Console only", "Serial console (CLI)").clicked() {
                r.headless = true;
            }
        });
        if !r.headless {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Graphics adapter");
                segmented(ui, &mut r.adapter, &[(VideoAdapter::Std, "Standard VGA"), (VideoAdapter::Vmware, "VMware SVGA")]);
            });
            ui.add_enabled_ui(r.adapter == VideoAdapter::Vmware, |ui| {
                ui.checkbox(&mut r.accel3d, "3D acceleration on the host GPU (experimental)")
                    .on_disabled_hover_text("Needs the VMware SVGA adapter");
            });
            if r.adapter != VideoAdapter::Vmware {
                r.accel3d = false;
            }
        }

        section(ui, "Security");
        ui.checkbox(&mut r.tpm, "TPM 2.0 (state kept in the VM)");
        let offer = tpm_encryption_default(r.tpm, r.backend, r.gpu, windows11);
        if offer != TpmEncryptionDefault::Unavailable {
            ui.indent("create-tpm-encrypt", |ui| {
                let mut on = encrypt_wanted(offer, tpm.choice);
                if ui.checkbox(&mut on, "Encrypt the TPM").changed() {
                    tpm.choice = Some(on);
                }
                if !on {
                    return;
                }
                ui.label(
                    RichText::new(
                        "The TPM keeps the guest's keys (BitLocker, for example), and the passphrase protects them: it opens \
                         the TPM on another computer or after reinstalling this system. Nobody can recover it, and without it \
                         those keys are lost. Keep it safe.",
                    )
                    .small()
                    .color(WEAK),
                );
                for (label, value) in [("Passphrase", &mut tpm.passphrase), ("Repeat the passphrase", &mut tpm.repeat)] {
                    ui.label(label);
                    ui.add(egui::TextEdit::singleline(&mut **value).password(true).desired_width(f32::INFINITY));
                }
                if let Some(p) = passphrase_problem(&tpm.passphrase, &tpm.repeat).filter(|_| !tpm.passphrase.is_empty()) {
                    ui.label(RichText::new(p).small().color(WEAK));
                }
                ui.checkbox(&mut tpm.account, format!("Start without asking: {OS_STORE} also opens it"));
            });
        }
        if r.mode == BootMode::Firmware && r.firmware == Firmware::Uefi {
            ui.checkbox(&mut r.secure_boot, "Secure Boot (native backend, Microsoft keys)");
        }
        ui.checkbox(&mut r.audio, "Sound (Intel HD Audio, output)");

        section(ui, "Network");
        ui.horizontal(|ui| {
            segmented(
                ui,
                &mut r.network,
                &[
                    (NetworkMode::User, "NAT"),
                    (NetworkMode::Bridged, "Bridged"),
                    (NetworkMode::Internal, "Internal"),
                    (NetworkMode::HostOnly, "Host-only"),
                    (NetworkMode::None, "No network"),
                ],
            );
            if r.network == NetworkMode::User {
                ui.label(RichText::new("Internet through the host, DHCP").color(WEAK));
            }
        });
        if r.network.is_named() {
            ui.horizontal(|ui| {
                ui.label("Network name");
                ui.add(egui::TextEdit::singleline(&mut r.network_name).hint_text("e.g. lab").desired_width(160.0));
            });
            ui.label(RichText::new(named_network_hint(r.network, &r.network_name)).small().color(WEAK));
            if r.backend == BackendKind::HyperV {
                ui.label(RichText::new("Internal and host-only networks need the native backend.").small().color(WEAK));
            }
        }
        if r.network == NetworkMode::Bridged {
            crate::bridge_ui::adapter_picker(ui, "create-bridge", &mut r.bridge_adapter);
            if r.gpu == GpuMode::Partition {
                ui.label(RichText::new("Bridged networking needs the native backend (not with GPU partitioning).").small().color(WEAK));
            }
        }

        ui.add_space(10.0);
        egui::CollapsingHeader::new("Advanced").id_salt("create-advanced").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Backend");
                egui::ComboBox::from_id_salt("create-backend").selected_text(r.backend.label()).show_ui(ui, |ui| {
                    for b in BackendKind::SELECTABLE {
                        ui.selectable_value(&mut r.backend, *b, b.label());
                    }
                });
            });
            ui.label(RichText::new("Automatic runs the VM on the native VMM (on the deprecated Hyper-V backend with GPU partitioning).").small().color(WEAK));
            if r.mode == BootMode::Firmware {
                ui.add_space(4.0);
                let mut gpu = r.gpu == GpuMode::Partition;
                if ui.checkbox(&mut gpu, "Share the host GPU (GPU partitioning, deprecated Hyper-V backend)").changed() {
                    r.gpu = if gpu { GpuMode::Partition } else { GpuMode::None };
                    if gpu {
                        r.backend = BackendKind::Auto;
                        r.firmware = Firmware::Uefi;
                        r.disk_format = DiskFormat::Vhdx;
                    }
                }
            }
        });
    }

    fn page_storage(&mut self, ui: &mut egui::Ui) {
        let r = &mut self.req;
        let w = tile_width(ui, 3, 190.0);
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(10.0);
            for (choice, icon, title, sub) in [
                (DiskChoice::New, Icon::Drive, "New disk", "Empty disk to install to"),
                (DiskChoice::Existing, Icon::Drive, "Existing image", "Use a disk image file"),
                (DiskChoice::None, Icon::NoDisk, "No disk", "e.g. a live system"),
            ] {
                if tile(ui, Vec2::new(w, 66.0), r.disk == choice, icon, title, sub).clicked() {
                    r.disk = choice;
                }
            }
        });
        match r.disk {
            DiskChoice::New => {
                section(ui, "Size");
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for gib in [16, 32, 64, 128, 256] {
                        if ui
                            .add(chrome::toggle_button(format!("{gib} GiB"), r.disk_size_gib == gib).min_size(Vec2::new(64.0, 28.0)))
                            .clicked()
                        {
                            r.disk_size_gib = gib;
                        }
                    }
                    ui.add_space(12.0);
                    ui.label(RichText::new("or").color(WEAK));
                    ui.add(egui::DragValue::new(&mut r.disk_size_gib).range(1..=65_536).suffix(" GiB"));
                });
                section(ui, "Format");
                ui.add_enabled_ui(r.gpu != GpuMode::Partition, |ui| {
                    egui::ComboBox::from_id_salt("create-fmt").selected_text(r.disk_format.label()).show_ui(ui, |ui| {
                        for f in &[DiskFormat::Vhdx, DiskFormat::Raw] {
                            ui.selectable_value(&mut r.disk_format, *f, f.label());
                        }
                    });
                });
                note(ui, "VHDX is the native format: it supports snapshots and runs on every backend.");
            }
            DiskChoice::Existing => {
                section(ui, "Disk image");
                file_field(ui, &mut r.existing, Some(("Disk images", DISK_IMAGES)), "VHDX, RAW or VHD (Hyper-V)");
                ui.checkbox(&mut r.copy_existing, "Copy the image into the VM (portable; the original stays untouched)");
            }
            DiskChoice::None => {
                note(ui, "The VM starts without a hard disk. Disks can be added later under Settings > Disks.");
            }
        }
    }

    fn page_summary(&mut self, ui: &mut egui::Ui) {
        section(ui, "Name");
        let resp = ui.add(
            egui::TextEdit::singleline(&mut self.req.name)
                .font(FontId::proportional(17.0))
                .desired_width(f32::INFINITY)
                .margin(Vec2::new(8.0, 6.0)),
        );
        if resp.changed() {
            self.name_edited = true;
        }
        section(ui, "Location");
        ui.horizontal(|ui| {
            let w = (ui.available_width() - 90.0).max(120.0);
            ui.add(egui::TextEdit::singleline(&mut self.req.location).desired_width(w));
            if ui.button("Browse …").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_directory(&self.req.location).pick_folder() {
                    self.req.location = p.display().to_string();
                }
            }
        });

        section(ui, "Configuration");
        let r = &self.req;
        let t = self.template.unwrap_or(Template::Other);
        let media = match t {
            Template::LinuxKernel => {
                let mut s = file_name(&r.kernel).unwrap_or_default();
                if let Some(i) = file_name(&r.initrd) {
                    s += &format!(" + {i}");
                }
                s
            }
            Template::ExistingDisk => file_name(&r.existing).unwrap_or_default(),
            _ => file_name(&r.iso).unwrap_or_else(|| "none – attach later".into()),
        };
        let firmware = if r.mode == BootMode::Kernel { "direct kernel boot".to_string() } else { r.firmware.label().to_string() };
        let mut hw = format!("{} vCPU · {}", r.cpus, format_size(r.memory_mib << 20));
        if r.tpm {
            hw += " · TPM 2.0";
            if self.tpm_encrypted() {
                hw += ", encrypted";
            }
        }
        let display = if r.headless {
            "Console only".to_string()
        } else {
            format!("{}{}", r.adapter.label(), if r.accel3d { " with 3D" } else { "" })
        };
        let storage = match r.disk {
            DiskChoice::New => format!("New {} GiB disk ({})", r.disk_size_gib, r.disk_format.label()),
            DiskChoice::Existing => format!(
                "{}{}",
                file_name(&r.existing).unwrap_or_default(),
                if r.copy_existing { " (copied)" } else { "" }
            ),
            DiskChoice::None => "No disk".into(),
        };
        let storage_step = if t == Template::ExistingDisk { Step::Media } else { Step::Storage };
        let mut rows: Vec<(&str, String, Step)> = vec![
            ("System", format!("{} ({})", t.title(), r.os.label()), Step::System),
            ("Boot", firmware, Step::Media),
            (if t == Template::LinuxKernel { "Kernel" } else if t == Template::ExistingDisk { "Disk image" } else { "ISO image" }, media, Step::Media),
            ("Hardware", hw, Step::Hardware),
            ("Display", display, Step::Hardware),
            (
                "Network",
                if r.network.is_named() {
                    format!("{} \"{}\"", r.network.label(), r.network_name.trim())
                } else {
                    r.network.label().into()
                },
                Step::Hardware,
            ),
            ("Backend", r.backend.label().into(), Step::Hardware),
            ("Storage", storage, storage_step),
        ];
        if self.easy_active().is_some() {
            rows.insert(3, ("Easy install", format!("user {}", self.easy.user.trim()), Step::Media));
        }
        let mut go = None;
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .stroke(Stroke::new(1.0_f32, Palette::BORDER))
            .corner_radius(10.0)
            .inner_margin(egui::Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (k, v, step) in rows {
                    ui.horizontal(|ui| {
                        let h = ui.spacing().interact_size.y;
                        ui.allocate_ui_with_layout(Vec2::new(100.0, h), Layout::left_to_right(Align::Center), |ui| {
                            ui.set_min_width(100.0);
                            ui.label(RichText::new(k).color(WEAK));
                        });
                        let w = (ui.available_width() - 70.0).max(50.0);
                        ui.allocate_ui_with_layout(Vec2::new(w, h), Layout::left_to_right(Align::Center), |ui| {
                            ui.set_width(w);
                            ui.add(egui::Label::new(v).truncate());
                        });
                        if ui.link(RichText::new("Change").color(Palette::ACCENT)).clicked() {
                            go = Some(step);
                        }
                    });
                }
            });
        if let Some(s) = go {
            self.go_to(s);
        }
    }
}

// ----------------------------------------------------------------- widgets

fn primary_button(label: &str) -> egui::Button<'_> {
    chrome::primary_button(label).min_size(Vec2::new(120.0, 32.0))
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(12.0);
    ui.label(RichText::new(title).strong().size(13.5));
    ui.add_space(2.0);
}

fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(WEAK).small());
}

fn note(ui: &mut egui::Ui, text: &str) {
    ui.add_space(10.0);
    ui.horizontal_top(|ui| {
        ui.label(RichText::new("ℹ").color(Palette::ACCENT));
        ui.add(egui::Label::new(RichText::new(text).color(WEAK)).wrap());
    });
}

/// A row of toggle buttons for one value.
fn segmented<T: PartialEq + Copy>(ui: &mut egui::Ui, value: &mut T, options: &[(T, &str)]) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (v, label) in options {
            if ui.add(chrome::toggle_button(*label, *value == *v).min_size(Vec2::new(72.0, 28.0))).clicked() {
                *value = *v;
            }
        }
    });
}

/// A framed block with an icon on the left.
fn card<R>(ui: &mut egui::Ui, icon: Icon, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(1.0_f32, Palette::BORDER))
        .corner_radius(10.0)
        .inner_margin(16)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
                paint_icon(ui.painter(), rect, icon);
                ui.add_space(8.0);
                ui.vertical(add).inner
            })
            .inner
        })
        .inner
}

/// Path text field with a browse button and a line saying whether the file exists.
fn file_field(ui: &mut egui::Ui, value: &mut String, filter: Option<(&str, &[&str])>, hint: &str) -> bool {
    let mut changed = false;
    let h = ui.spacing().interact_size.y;
    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), h), Layout::right_to_left(Align::Center), |ui| {
        let browse = ui.button("Browse …");
        let hint = RichText::new(hint).color(Color32::from_gray(110));
        changed |= ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(ui.available_width())).changed();
        if browse.clicked() {
            let mut d = rfd::FileDialog::new();
            if let Some((name, ext)) = filter {
                d = d.add_filter(name, ext).add_filter("All files", &["*"]);
            }
            if let Some(dir) = opt_path(value).and_then(|p| p.parent().map(Path::to_path_buf)) {
                d = d.set_directory(dir);
            }
            if let Some(p) = d.pick_file() {
                *value = p.display().to_string();
                changed = true;
            }
        }
    });
    if let Some(p) = opt_path(value) {
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() => ui.label(RichText::new(format!("✔ {}", format_size(m.len()))).small().color(GOOD)),
            _ => ui.label(RichText::new("File not found").small().color(ERROR)),
        };
    }
    changed
}

/// Width of tiles in a wrapping row: as many columns (up to `max_cols`) as
/// fit with at least `min` each, sharing the width evenly.
fn tile_width(ui: &egui::Ui, max_cols: usize, min: f32) -> f32 {
    let gap = 10.0;
    let avail = ui.available_width();
    let cols = (((avail + gap) / (min + gap)).floor() as usize).clamp(1, max_cols);
    ((avail - gap * (cols as f32 - 1.0)) / cols as f32 - 0.5).max(60.0)
}

/// A selectable tile with icon, title and a line of text.
fn tile(ui: &mut egui::Ui, size: Vec2, selected: bool, icon: Icon, title: &str, subtitle: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let p = ui.painter().clone();
    let (fill, stroke) = if selected {
        (Palette::ACCENT.gamma_multiply(0.16), Stroke::new(1.5_f32, Palette::ACCENT))
    } else if resp.hovered() {
        (Color32::from_rgb(0x2E, 0x32, 0x3A), Stroke::new(1.0_f32, Palette::ACCENT.gamma_multiply(0.5)))
    } else {
        (ui.visuals().faint_bg_color, Stroke::new(1.0_f32, Palette::BORDER))
    };
    p.rect(rect, 10.0, fill, stroke, StrokeKind::Inside);
    let icon_size = (size.y - 30.0).clamp(26.0, 38.0);
    let icon_rect = Rect::from_min_size(Pos2::new(rect.min.x + 14.0, rect.center().y - icon_size / 2.0), Vec2::splat(icon_size));
    paint_icon(&p, icon_rect, icon);
    let text = Rect::from_min_max(Pos2::new(icon_rect.max.x + 12.0, rect.min.y + 6.0), Pos2::new(rect.max.x - 22.0, rect.max.y - 6.0));
    let mut child = ui.new_child(UiBuilder::new().max_rect(text).layout(Layout::top_down(Align::Min)));
    child.style_mut().interaction.selectable_labels = false;
    child.spacing_mut().item_spacing.y = 1.0;
    child.add_space((text.height() - 36.0).max(0.0) / 2.0);
    child.add(egui::Label::new(RichText::new(title).strong().size(14.5)).truncate());
    child.add(egui::Label::new(RichText::new(subtitle).small().color(WEAK)).truncate());
    if selected {
        let c = Pos2::new(rect.max.x - 14.0, rect.min.y + 14.0);
        p.circle_filled(c, 8.0, Palette::ACCENT);
        p.text(c, Align2::CENTER_CENTER, "✔", FontId::proportional(10.0), Color32::WHITE);
    }
    resp
}

// ----------------------------------------------------------------- icons

#[derive(Clone, Copy)]
enum Icon {
    Windows(Color32),
    WindowsClassic,
    Penguin,
    Terminal,
    Monitor,
    Disc,
    Drive,
    NoDisk,
}

fn paint_icon(p: &Painter, rect: Rect, icon: Icon) {
    let s = rect.width();
    let c = rect.center();
    let line = Stroke::new((s / 20.0).max(1.5), Palette::TEXT);
    match icon {
        Icon::Windows(color) => {
            let gap = s * 0.07;
            let h = (s * 0.84 - gap) / 2.0;
            let o = c - Vec2::splat(h + gap / 2.0);
            for (i, j) in [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0), (1.0, 1.0)] {
                let min = o + Vec2::new(i * (h + gap), j * (h + gap));
                p.rect_filled(Rect::from_min_size(min, Vec2::splat(h)), 2.0, color);
            }
        }
        Icon::WindowsClassic => {
            let colors = [
                Color32::from_rgb(0xF2, 0x50, 0x22),
                Color32::from_rgb(0x7F, 0xBA, 0x00),
                Color32::from_rgb(0x00, 0xA4, 0xEF),
                Color32::from_rgb(0xFF, 0xB9, 0x00),
            ];
            let gap = s * 0.07;
            let h = (s * 0.84 - gap) / 2.0;
            let o = c - Vec2::splat(h + gap / 2.0);
            for (k, (i, j)) in [(0.0, 0.0), (1.0, 0.0), (0.0, 1.0), (1.0, 1.0)].into_iter().enumerate() {
                let min = o + Vec2::new(i * (h + gap), j * (h + gap));
                p.rect_filled(Rect::from_min_size(min, Vec2::splat(h)), 4.0, colors[k]);
            }
        }
        Icon::Penguin => {
            let dark = Color32::from_gray(28);
            let belly = Color32::from_rgb(0xF2, 0xEE, 0xE4);
            let orange = Color32::from_rgb(0xF5, 0xB0, 0x1A);
            // feet behind the body
            p.add(Shape::ellipse_filled(c + Vec2::new(-s * 0.17, s * 0.42), Vec2::new(s * 0.15, s * 0.07), orange));
            p.add(Shape::ellipse_filled(c + Vec2::new(s * 0.17, s * 0.42), Vec2::new(s * 0.15, s * 0.07), orange));
            p.add(Shape::ellipse_filled(c + Vec2::new(0.0, s * 0.06), Vec2::new(s * 0.32, s * 0.38), Color32::from_gray(160)));
            p.add(Shape::ellipse_filled(c + Vec2::new(0.0, s * 0.06), Vec2::new(s * 0.30, s * 0.36), dark));
            p.add(Shape::ellipse_filled(c + Vec2::new(0.0, s * 0.16), Vec2::new(s * 0.20, s * 0.24), belly));
            for dx in [-0.08, 0.08] {
                let e = c + Vec2::new(s * dx, -s * 0.13);
                p.circle_filled(e, s * 0.055, Color32::WHITE);
                p.circle_filled(e + Vec2::new(0.0, s * 0.01), s * 0.025, dark);
            }
            let b = c + Vec2::new(0.0, -s * 0.03);
            p.add(Shape::convex_polygon(
                vec![b + Vec2::new(-s * 0.08, -s * 0.03), b + Vec2::new(s * 0.08, -s * 0.03), b + Vec2::new(0.0, s * 0.06)],
                orange,
                Stroke::NONE,
            ));
        }
        Icon::Terminal => {
            let r = Rect::from_center_size(c, Vec2::new(s * 0.92, s * 0.72));
            p.rect(r, 4.0, Color32::from_gray(22), Stroke::new(1.5_f32, Color32::from_gray(150)), StrokeKind::Inside);
            let g = Stroke::new((s / 14.0).max(1.5), GOOD);
            let a = r.min + Vec2::new(r.width() * 0.18, r.height() * 0.3);
            p.line_segment([a, a + Vec2::new(s * 0.14, s * 0.11)], g);
            p.line_segment([a + Vec2::new(s * 0.14, s * 0.11), a + Vec2::new(0.0, s * 0.22)], g);
            let u = a + Vec2::new(s * 0.24, s * 0.24);
            p.line_segment([u, u + Vec2::new(s * 0.22, 0.0)], g);
        }
        Icon::Monitor => {
            let screen = Rect::from_center_size(c - Vec2::new(0.0, s * 0.08), Vec2::new(s * 0.92, s * 0.6));
            p.rect(screen, 4.0, Palette::ACCENT.gamma_multiply(0.35), line, StrokeKind::Inside);
            let foot = screen.center_bottom();
            p.line_segment([foot, foot + Vec2::new(0.0, s * 0.14)], line);
            p.line_segment([foot + Vec2::new(-s * 0.18, s * 0.16), foot + Vec2::new(s * 0.18, s * 0.16)], line);
        }
        Icon::Disc => {
            p.circle_filled(c, s * 0.46, Color32::from_rgb(0x9A, 0xA6, 0xB8));
            p.circle_filled(c + Vec2::new(-s * 0.1, -s * 0.1), s * 0.26, Color32::from_rgb(0xC8, 0xD2, 0xE0));
            p.circle_filled(c, s * 0.16, Color32::from_gray(70));
            p.circle_filled(c, s * 0.07, Palette::PANEL);
        }
        Icon::Drive | Icon::NoDisk => {
            let body = Rect::from_center_size(c, Vec2::new(s * 0.92, s * 0.6));
            let color = if matches!(icon, Icon::NoDisk) { Color32::from_gray(110) } else { Palette::TEXT };
            p.rect(body, 5.0, Color32::from_gray(45), Stroke::new(1.5_f32, color), StrokeKind::Inside);
            let y = body.min.y + body.height() * 0.6;
            p.line_segment([Pos2::new(body.min.x, y), Pos2::new(body.max.x, y)], Stroke::new(1.0_f32, color));
            let led = if matches!(icon, Icon::NoDisk) { Color32::from_gray(90) } else { GOOD };
            p.circle_filled(Pos2::new(body.max.x - s * 0.14, body.max.y - body.height() * 0.2), s * 0.045, led);
            if matches!(icon, Icon::NoDisk) {
                let r = rect.shrink(s * 0.08);
                p.line_segment([r.left_bottom(), r.right_top()], Stroke::new(2.0_f32, ERROR));
            }
        }
    }
}

// ----------------------------------------------------------------- creation

fn opt_path(s: &str) -> Option<PathBuf> {
    let t = s.trim().trim_matches('"');
    (!t.is_empty()).then(|| PathBuf::from(t))
}

/// What an internal or host-only network gives the guest (wizard and settings).
pub(crate) fn named_network_hint(mode: NetworkMode, name: &str) -> String {
    match mode {
        NetworkMode::HostOnly => {
            let s = vc_core::Network::host_only_subnet(name);
            format!(
                "VMs with the same network name see each other. DHCP gives {0}.{1}.{2}.10-250; \
                 the host is {0}.{1}.{2}.1 (reaches the host's localhost). No internet. \
                 The host reaches guests through port forwards on 127.0.0.1.",
                s[0], s[1], s[2]
            )
        }
        _ => "VMs with the same network name see each other (Ethernet). No host, no internet, \
              no DHCP: give the guests static addresses or run a DHCP server in one of them."
            .into(),
    }
}

fn file_name(s: &str) -> Option<String> {
    opt_path(s).and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
}

fn check_file(s: &str, what: &str, required: bool) -> Result<(), String> {
    match opt_path(s) {
        None if required => Err(format!("Choose {what}")),
        None => Ok(()),
        Some(p) if p.is_file() => Ok(()),
        Some(p) => Err(format!("{} not found", p.display())),
    }
}

fn copy_into(bundle: &VmBundle, src: &Path, dir: &str) -> Result<PathBuf> {
    let name = src.file_name().context("invalid file name")?;
    let target = bundle.root.join(dir).join(name);
    std::fs::create_dir_all(target.parent().unwrap())?;
    std::fs::copy(src, &target).with_context(|| format!("copy {}", src.display()))?;
    Ok(bundle.relativize(&target))
}

/// Generates the setup disc (`autounattend.xml` or cloud-init data) at `path`.
///
/// The disc holds the password (Windows needs it in the XML), so it lives only
/// in the VM bundle; the guest reports the end of the installation and the VMM then ejects and
/// deletes it (see `unattend::take_setup_disc`).
fn write_setup_disc(u: &UnattendRequest, req: &CreateRequest, path: &Path) -> Result<()> {
    let host = HostDefaults::detect();
    let (label, files) = match u.target {
        UnattendTarget::Windows { windows11 } => {
            let setup = WindowsSetup {
                user: u.user.clone(),
                password: u.password.clone(),
                full_name: None,
                computer_name: u.computer_name.clone(),
                locale: host.locale.clone(),
                keyboard: host.keyboard.clone(),
                time_zone: host.time_zone.clone(),
                product_key: None,
                uefi: req.firmware == Firmware::Uefi,
                windows11,
                // Our TPM and UEFI satisfy Windows 11; only without a TPM the checks are lifted.
                bypass_hardware_checks: windows11 && !req.tpm,
            };
            // A vc-agent.exe next to the application is put on the disc as a fallback.
            let agent = std::env::current_exe().ok().and_then(|e| std::fs::read(e.with_file_name("vc-agent.exe")).ok());
            ("VCSETUP", unattend::windows_files(&setup, agent))
        }
        UnattendTarget::Ubuntu { desktop } => {
            let (locale, keyboard_layout, time_zone) = UbuntuSetup::from_host(&host);
            let setup = UbuntuSetup {
                user: u.user.clone(),
                password: u.password.clone(),
                full_name: None,
                hostname: u.computer_name.clone(),
                locale,
                keyboard_layout,
                time_zone,
                desktop,
                ssh: !desktop,
            };
            ("CIDATA", unattend::ubuntu_files(&setup))
        }
    };
    let iso = unattend::build_iso(label, files)?;
    std::fs::create_dir_all(path.parent().context("invalid path")?)?;
    std::fs::write(path, iso).with_context(|| format!("write {}", path.display()))
}

/// Creates the VM described by `req` (runs in a background job).
pub fn execute(req: &CreateRequest, backends: &Backends) -> Result<(PathBuf, Option<String>)> {
    if req.name.trim().is_empty() {
        bail!("Please enter a name");
    }
    if let Some(enc) = &req.tpm_encryption {
        if tpm_encryption_default(req.tpm, req.backend, req.gpu, false) == TpmEncryptionDefault::Unavailable {
            bail!("The TPM state can only be encrypted for a VM with a TPM on the native backend");
        }
        tpmkey::check_new_passphrase(&enc.passphrase)?;
    }
    let kernel = opt_path(&req.kernel);
    if req.mode == BootMode::Kernel && kernel.is_none() {
        bail!("Please select a Linux kernel (bzImage)");
    }
    let mut cfg = VmConfig::new(req.name.trim(), req.os);
    cfg.hardware.cpus = req.cpus;
    cfg.hardware.memory_mib = req.memory_mib;
    cfg.hardware.tpm = req.tpm;
    cfg.hardware.secure_boot = req.secure_boot && req.mode == BootMode::Firmware && req.firmware == Firmware::Uefi;
    cfg.hardware.audio = req.audio && !req.headless;
    cfg.display.mode = if req.headless { DisplayMode::Headless } else { DisplayMode::Graphical };
    cfg.display.adapter = req.adapter;
    cfg.display.accel3d = req.accel3d && req.adapter == VideoAdapter::Vmware;
    // "Auto" picks the native backend whenever it can run the VM.
    cfg.backend.kind = req.backend;
    cfg.network.mode = req.network;
    cfg.network.bridge_adapter = if req.network == NetworkMode::Bridged { req.bridge_adapter.clone() } else { None };
    cfg.network.name = req.network.is_named().then(|| req.network_name.trim().to_string());
    match req.mode {
        BootMode::Kernel => {
            cfg.boot.cmdline = req.cmdline.trim().to_string();
        }
        BootMode::Firmware => {
            cfg.hardware.firmware = req.firmware;
            cfg.hardware.gpu = req.gpu;
            cfg.boot.iso = opt_path(&req.iso).map(std::path::absolute).transpose()?;
            if cfg.boot.iso.is_some() {
                cfg.boot.order = vc_core::BootOrder::CdromFirst;
            }
        }
    }
    let cfg_has_iso = cfg.boot.iso.is_some();
    let mut bundle = VmBundle::create(Path::new(req.location.trim()), cfg)?;
    let mut note = None;
    let result = (|| -> Result<()> {
        if req.mode == BootMode::Kernel {
            let k = kernel.as_ref().unwrap();
            bundle.config.boot.kernel = Some(if req.copy_boot { copy_into(&bundle, k, "boot")? } else { std::path::absolute(k)? });
            if let Some(i) = opt_path(&req.initrd) {
                bundle.config.boot.initrd =
                    Some(if req.copy_boot { copy_into(&bundle, &i, "boot")? } else { std::path::absolute(i)? });
            }
        }
        let interface = if req.mode == BootMode::Kernel {
            vc_core::DiskInterface::Virtio
        } else {
            bundle.config.default_disk_interface()
        };
        match req.disk {
            DiskChoice::New => {
                let rel = bundle.next_disk_path(req.disk_format);
                backends.create_disk(&bundle.resolve(&rel), req.disk_format, req.disk_size_gib << 30)?;
                bundle.config.disks.push(Disk { file: rel, format: req.disk_format, interface, readonly: false, cdrom: false, limit: Default::default() });
            }
            DiskChoice::Existing => {
                let src = opt_path(&req.existing).context("Please select a disk image")?;
                let format = DiskFormat::from_path(&src).unwrap_or(DiskFormat::Raw);
                let file = if req.copy_existing { copy_into(&bundle, &src, "disks")? } else { std::path::absolute(&src)? };
                bundle.config.disks.push(Disk { file, format, interface, readonly: false, cdrom: false, limit: Default::default() });
            }
            DiskChoice::None => {}
        }
        if let (Some(u), BootMode::Firmware, true) = (&req.unattend, req.mode, cfg_has_iso) {
            let path = bundle.root.join("unattend").join("unattend.iso");
            write_setup_disc(u, req, &path)?;
            bundle.config.disks.push(Disk {
                file: bundle.relativize(&path),
                format: DiskFormat::Raw,
                interface: bundle.config.default_disk_interface(),
                readonly: true,
                cdrom: true,
                limit: Default::default(),
            });
        }
        bundle.save()?;
        // Before the VM is registered and long before it can start: no plain TPM state is ever written.
        if let Some(enc) = &req.tpm_encryption {
            note = vc_backends::ops::encrypt_new_vm(&bundle, enc)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        if req.tpm_encryption.is_some() {
            tpmkey::discard_os_entries(&bundle);
        }
        let _ = std::fs::remove_dir_all(&bundle.root);
        return Err(e);
    }
    Ok((bundle.root, note))
}

#[cfg(test)]
mod tests {
    use super::*;
    use TpmEncryptionDefault::{Offered, Preselected, Unavailable};

    const PASS: &str = "fake-wizard-passphrase";

    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str) -> Temp {
            let dir = std::env::temp_dir().join(format!("vc-wizard-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Temp(dir)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dialog(tmp: &Temp, t: Template) -> CreateDialog {
        let mut d = CreateDialog::new(&tmp.0, Vec::new(), tmp.0.join("iso"), Arc::default(), false);
        d.select_template(t);
        d
    }

    fn typed(d: &mut CreateDialog, passphrase: &str, repeat: &str) {
        d.tpm.passphrase = passphrase.to_string().into();
        d.tpm.repeat = repeat.to_string().into();
    }

    #[test]
    fn the_choice_follows_the_system_unless_the_user_decides() {
        assert!(encrypt_wanted(Preselected, None) && !encrypt_wanted(Preselected, Some(false)));
        assert!(!encrypt_wanted(Offered, None) && encrypt_wanted(Offered, Some(true)));
        assert!(!encrypt_wanted(Unavailable, None) && !encrypt_wanted(Unavailable, Some(true)));
    }

    #[test]
    fn preselected_for_windows_11_only() {
        let tmp = Temp::new("preselect");
        let mut d = dialog(&tmp, Template::Windows11);
        assert_eq!((d.tpm_offer(), d.tpm_encrypted()), (Preselected, true));
        // The user turns it off; it stays off while other things change.
        d.tpm.choice = Some(false);
        assert!(!d.tpm_encrypted());
        d.req.cpus = 2;
        assert!(!d.tpm_encrypted());
        // Another system starts from its own default again.
        d.select_template(Template::Windows10);
        assert_eq!((d.tpm_offer(), d.tpm_encrypted()), (Offered, false));
        d.tpm.choice = Some(true);
        assert!(d.tpm_encrypted());
        d.select_template(Template::Linux);
        assert_eq!((d.tpm_offer(), d.tpm_encrypted()), (Unavailable, false), "no TPM there");
        d.req.tpm = true;
        assert_eq!((d.tpm_offer(), d.tpm_encrypted()), (Offered, false));
        d.select_template(Template::Windows11);
        // Not without a TPM or on the Hyper-V backend.
        d.req.tpm = false;
        assert!(!d.tpm_encrypted());
        d.req.tpm = true;
        d.req.gpu = GpuMode::Partition;
        assert!(!d.tpm_encrypted());
        d.req.gpu = GpuMode::None;
        d.req.backend = BackendKind::HyperV;
        assert!(!d.tpm_encrypted());
    }

    #[test]
    fn the_passphrase_is_checked_before_the_request_is_made() {
        let tmp = Temp::new("check");
        let mut d = dialog(&tmp, Template::Windows11);
        assert!(d.validate(Step::Hardware).unwrap_err().contains("at least"));
        typed(&mut d, "short", "short");
        assert!(d.validate(Step::Hardware).is_err());
        typed(&mut d, PASS, "another-fake-passphrase");
        assert!(d.validate(Step::Hardware).unwrap_err().contains("do not match"));
        typed(&mut d, PASS, PASS);
        assert!(d.validate(Step::Hardware).is_ok());
        // Off: whatever is typed is not needed.
        typed(&mut d, "", "");
        d.tpm.choice = Some(false);
        assert!(d.validate(Step::Hardware).is_ok());
        let mut outcome = None;
        d.reached = 4;
        d.step = Step::Summary;
        d.advance(&mut outcome);
        let Some(Outcome::Create(req)) = outcome else { panic!("no request") };
        assert!(req.tpm_encryption.is_none() && req.tpm);
        // On: the request holds the passphrase and the account's store choice.
        d.tpm.choice = None;
        typed(&mut d, PASS, PASS);
        d.tpm.account = false;
        let mut outcome = None;
        d.advance(&mut outcome);
        let Some(Outcome::Create(req)) = outcome else { panic!("no request") };
        let enc = req.tpm_encryption.unwrap();
        assert_eq!((enc.passphrase.as_str(), enc.account_store), (PASS, false));
        assert!(!format!("{enc:?}").contains(PASS));
    }

    fn request(tmp: &Temp, t: Template, encrypted: bool) -> CreateRequest {
        let mut d = dialog(tmp, t);
        d.req.disk = DiskChoice::None;
        d.req.location = tmp.0.join("vms").display().to_string();
        d.req.tpm_encryption =
            encrypted.then(|| TpmEncryption { passphrase: PASS.to_string().into(), account_store: false });
        d.req
    }

    #[test]
    fn created_encrypted_and_never_plain() {
        let tmp = Temp::new("create");
        let (root, note) = execute(&request(&tmp, Template::Windows11, true), &Backends::new()).unwrap();
        assert_eq!(note, None);
        let vm = VmBundle::open(&root).unwrap();
        assert_eq!(tpmkey::status(&vm).unwrap(), tpmkey::Status::Encrypted { passphrase: true, os_store: false });
        let state = std::fs::read(vm.tpm_state_path()).unwrap();
        assert!(!state.windows(5).any(|w| w == b"\"sps\""), "the state is plain");
        tpmkey::unlock(&vm, Some(PASS)).unwrap();
        // Not asked for: as before, no state until the first start.
        let (root, _) = execute(&request(&tmp, Template::Windows11, false), &Backends::new()).unwrap();
        let vm = VmBundle::open(&root).unwrap();
        assert_eq!(tpmkey::status(&vm).unwrap(), tpmkey::Status::Plain);
        assert!(!vm.tpm_state_path().exists());
    }

    #[test]
    fn a_failure_leaves_nothing_behind() {
        let tmp = Temp::new("fail");
        let vms = tmp.0.join("vms");
        // Too short: refused before anything is made.
        let mut req = request(&tmp, Template::Windows11, true);
        req.tpm_encryption = Some(TpmEncryption { passphrase: "short".to_string().into(), account_store: false });
        assert!(execute(&req, &Backends::new()).is_err());
        // No TPM: nothing to encrypt.
        let mut req = request(&tmp, Template::Windows11, true);
        req.tpm = false;
        assert!(execute(&req, &Backends::new()).is_err());
        // Failing half way: the disk image to copy is missing.
        let mut req = request(&tmp, Template::Windows11, true);
        req.disk = DiskChoice::Existing;
        req.copy_existing = true;
        req.existing = tmp.0.join("missing.vhdx").display().to_string();
        assert!(execute(&req, &Backends::new()).is_err());
        assert!(std::fs::read_dir(&vms).map_or(true, |mut d| d.next().is_none()), "a VM was left behind");
    }
}
