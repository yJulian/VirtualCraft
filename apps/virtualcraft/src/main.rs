//! VirtualCraft – VM management GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridge_ui;
mod chrome;
mod clipboard;
mod clone_dialog;
mod cloud_dialog;
mod console;
mod create;
mod display;
mod filedrop;
#[cfg(windows)]
mod gpu_view;
#[cfg(not(windows))]
#[path = "gpu_view_stub.rs"]
mod gpu_view;
mod host_info;
mod image_lists;
mod jobs;
mod keymap;
mod mic;
mod settings;
mod tpm_dialog;
mod usage;
mod usb_menu;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use vc_backends::Backends;
use vc_core::package::{self, PackOptions, PACKAGE_EXTENSION};
use vc_core::snapshot;
use vc_core::units::format_size;
use vc_core::guestcrash::{self, GuestCrash};
use vc_core::{runtime, Library, VmBundle, VmState};

use clone_dialog::CloneDialog;
use cloud_dialog::CloudDialog;
use console::ConsoleView;
use create::CreateDialog;
use display::DisplayView;
use jobs::{Job, JobDone};
use settings::{SettingsAction, SettingsEditor};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VirtualCraft")
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([640.0, 460.0])
            // The app draws its own title bar (see chrome.rs).
            .with_decorations(false)
            .with_drag_and_drop(true)
            // Taskbar and Alt+Tab: the cube from the title bar (assets\make-images.ps1).
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/virtualcraft.png"))
                    .expect("embedded icon"),
            ),
        centered: true,
        ..Default::default()
    };
    // A package or bundle to open (double-click on a .vcraft file).
    let open = std::env::args_os().nth(1).map(PathBuf::from);
    eframe::run_native("VirtualCraft", options, Box::new(|cc| Ok(Box::new(App::new(cc, open)))))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Display,
    Console,
    Settings,
    Snapshots,
    Logs,
}

struct VmEntry {
    path: PathBuf,
    bundle: Result<VmBundle, String>,
}

struct Toast {
    text: String,
    error: bool,
    until: Instant,
}

enum Confirm {
    Remove { root: PathBuf, name: String, delete_files: bool },
    PowerOff { root: PathBuf, name: String },
    RestoreSnapshot { root: PathBuf, id: uuid::Uuid, name: String },
    DeleteSnapshot { root: PathBuf, id: uuid::Uuid, name: String },
}

/// Polls the state of all VMs in the background.
struct StatusPoller {
    bundles: Arc<Mutex<Vec<VmBundle>>>,
    states: Arc<Mutex<HashMap<PathBuf, VmState>>>,
    crashes: Arc<Mutex<HashMap<PathBuf, GuestCrash>>>,
}

impl StatusPoller {
    fn new(ctx: &egui::Context) -> Self {
        let bundles: Arc<Mutex<Vec<VmBundle>>> = Arc::default();
        let states: Arc<Mutex<HashMap<PathBuf, VmState>>> = Arc::default();
        let crashes: Arc<Mutex<HashMap<PathBuf, GuestCrash>>> = Arc::default();
        let (b, s, c, ctx) = (bundles.clone(), states.clone(), crashes.clone(), ctx.clone());
        std::thread::spawn(move || loop {
            let list = b.lock().unwrap().clone();
            let mut changed = false;
            for vm in list {
                let st = runtime::state(&vm);
                let mut map = s.lock().unwrap();
                if map.get(&vm.root) != Some(&st) {
                    map.insert(vm.root.clone(), st);
                    changed = true;
                }
                drop(map);
                let crash = guestcrash::load(&vm);
                let mut map = c.lock().unwrap();
                if map.get(&vm.root) != crash.as_ref() {
                    match crash {
                        Some(crash) => drop(map.insert(vm.root.clone(), crash)),
                        None => drop(map.remove(&vm.root)),
                    }
                    changed = true;
                }
            }
            if changed {
                ctx.request_repaint();
            }
            std::thread::sleep(Duration::from_millis(1000));
        });
        StatusPoller { bundles, states, crashes }
    }

    fn set_bundles(&self, list: Vec<VmBundle>) {
        *self.bundles.lock().unwrap() = list;
    }

    fn state(&self, root: &Path) -> VmState {
        self.states.lock().unwrap().get(root).cloned().unwrap_or(VmState::Stopped)
    }

    /// The guest crash since the VM's last start.
    fn crash(&self, root: &Path) -> Option<GuestCrash> {
        self.crashes.lock().unwrap().get(root).cloned()
    }

    fn refresh_now(&self, vm: &VmBundle) {
        let st = runtime::state(vm);
        self.states.lock().unwrap().insert(vm.root.clone(), st);
    }
}

struct App {
    lib: Library,
    backends: Arc<Backends>,
    vms: Vec<VmEntry>,
    selected: Option<PathBuf>,
    tab: Tab,
    poller: StatusPoller,
    create: Option<CreateDialog>,
    clone: Option<CloneDialog>,
    cloud: Option<CloudDialog>,
    images: image_lists::Lists,
    images_dialog: Option<image_lists::ListsDialog>,

    tpm: Option<Box<tpm_dialog::TpmDialog>>,
    /// Settings editors by bundle; an unsaved one survives switching VMs.
    settings: HashMap<PathBuf, SettingsEditor>,
    display: Option<DisplayView>,
    consoles: HashMap<PathBuf, ConsoleView>,
    jobs: Vec<Job>,
    toasts: Vec<Toast>,
    /// Only the VM display, on the whole screen.
    fullscreen: bool,
    confirm: Option<Confirm>,
    group_dialog: Option<GroupDialog>,
    show_host: bool,
    filter: String,
    snapshot_name: String,
    /// Host figures for the title bar's status card.
    host: Option<host_info::HostCache>,
    /// Live usage samplers of the overview.
    usage: usage::Usage,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, open: Option<PathBuf>) -> Self {
        chrome::apply_theme(&cc.egui_ctx);
        chrome::native_window_style(cc);

        let lib = Library::open_default().unwrap_or_else(|e| {
            eprintln!("Could not open library: {e:#}");
            let dir = std::env::temp_dir().join("VirtualCraft");
            Library::open_at(dir, false).expect("fallback library")
        });
        let backends = Arc::new(Backends::new());
        let mut app = App {
            lib,
            backends,
            vms: Vec::new(),
            selected: None,
            tab: Tab::Overview,
            poller: StatusPoller::new(&cc.egui_ctx),
            create: None,
            clone: None,
            cloud: None,
            images: Default::default(),
            images_dialog: None,

            tpm: None,
            settings: HashMap::new(),
            display: None,
            consoles: HashMap::new(),
            jobs: Vec::new(),
            toasts: Vec::new(),
            fullscreen: false,
            confirm: None,
            group_dialog: None,
            show_host: false,
            filter: String::new(),
            snapshot_name: String::new(),
            usage: usage::Usage::default(),
            host: None,
        };
        app.reload();
        app.selected = app.vms.first().map(|v| v.path.clone());
        // VIRTUALCRAFT_SHOW=<VM name>: start on that VM's display (tests, scripts).
        if let Ok(name) = std::env::var("VIRTUALCRAFT_SHOW") {
            if let Some(v) = app.vms.iter().find(|v| v.bundle.as_ref().is_ok_and(|b| b.config.name == name)) {
                app.selected = Some(v.path.clone());
                app.tab = Tab::Display;
            }
        }
        // Release builds open .vcraft packages on double-click (unless another
        // program handles them); development builds leave the setting alone.
        if cfg!(not(debug_assertions)) {
            if let Err(e) = std::env::current_exe().map_err(anyhow::Error::from).and_then(|exe| vc_core::assoc::ensure(&exe)) {
                eprintln!("File association for .vcraft: {e:#}");
            }
        }
        if let Some(path) = open {
            app.open_path(&cc.egui_ctx, path);
        }
        app
    }

    /// Opens a package or bundle given on the command line: a package of a VM
    /// that is already in the library just selects that VM.
    fn open_path(&mut self, ctx: &egui::Context, path: PathBuf) {
        if path.extension().is_some_and(|e| e.eq_ignore_ascii_case(PACKAGE_EXTENSION)) {
            if let Ok(m) = package::inspect(&path) {
                if let Some(e) = self.vms.iter().find(|v| v.bundle.as_ref().is_ok_and(|b| b.config.id == m.vm_id)) {
                    self.selected = Some(e.path.clone());
                    return self.toast(format!("“{}” is already in the library", m.vm_name), false);
                }
            }
            self.import_package(ctx, path);
        } else {
            self.open_bundle(&path);
        }
    }

    /// Brings the Windows sign-in entry in line with the VMs' autostart
    /// settings (on a thread: it runs reg.exe).
    fn sync_autostart(&self) {
        let wanted = self.vms.iter().any(|v| v.bundle.as_ref().is_ok_and(|b| b.config.startup.autostart));
        std::thread::spawn(move || {
            if let Err(e) = vc_core::autostart::apply(wanted) {
                eprintln!("Sign-in entry: {e:#}");
            }
        });
    }

    fn reload(&mut self) {
        self.vms = self
            .lib
            .entries()
            .into_iter()
            .map(|e| VmEntry { path: e.path, bundle: e.bundle })
            .collect();
        self.poller
            .set_bundles(self.vms.iter().filter_map(|v| v.bundle.as_ref().ok().cloned()).collect());
    }

    fn open_create(&mut self, ctx: &egui::Context) {
        self.images.update(ctx, &self.lib, false);
        let names = self.vms.iter().filter_map(|v| v.bundle.as_ref().ok().map(|b| b.config.name.clone())).collect();
        self.create = Some(CreateDialog::new(&self.lib.vm_dir(), names, vc_core::catalog::iso_dir(self.lib.base_dir()), self.images.current.clone(), self.lib.is_portable()));
    }

    fn open_cloud(&mut self, ctx: &egui::Context) {
        self.images.update(ctx, &self.lib, false);
        let names = self.vms.iter().filter_map(|v| v.bundle.as_ref().ok().map(|b| b.config.name.clone())).collect();
        let ports: Vec<u16> = self
            .vms
            .iter()
            .filter_map(|v| v.bundle.as_ref().ok())
            .flat_map(|b| b.config.network.forwards.iter().map(|f| f.host_port))
            .collect();
        self.cloud = Some(CloudDialog::new(self.lib.vm_dir(), vc_core::cloudimg::cache_dir(self.lib.base_dir()), names, &ports, &self.images.current));
    }

    fn open_clone(&mut self, vm: VmBundle) {
        let names = self.vms.iter().filter_map(|v| v.bundle.as_ref().ok().map(|b| b.config.name.clone())).collect();
        let running = self.poller.state(&vm.root).is_active();
        self.clone = Some(CloneDialog::new(vm, running, names));
    }

    fn pick_package(&mut self, ctx: &egui::Context) {
        if let Some(p) = rfd::FileDialog::new().add_filter("VirtualCraft package", &[PACKAGE_EXTENSION]).pick_file() {
            self.import_package(ctx, p);
        }
    }

    fn select(&mut self, path: PathBuf) {
        if self.selected.as_ref() != Some(&path) {
            self.selected = Some(path);
            self.display = None;
            // Unsaved settings of other VMs stay as drafts; clean ones are re-read.
            self.settings.retain(|_, s| s.is_dirty());
        }
    }

    fn selected_bundle(&self) -> Option<VmBundle> {
        let sel = self.selected.as_ref()?;
        self.vms.iter().find(|v| &v.path == sel)?.bundle.as_ref().ok().cloned()
    }

    fn toast(&mut self, text: impl Into<String>, error: bool) {
        self.toasts.push(Toast {
            text: text.into(),
            error,
            until: Instant::now() + Duration::from_secs(if error { 12 } else { 5 }),
        });
    }

    fn spawn(&mut self, ctx: &egui::Context, title: impl Into<String>, f: impl FnOnce(jobs::Progress) -> anyhow::Result<JobDone> + Send + 'static) {
        self.jobs.push(Job::spawn(ctx, title, f));
    }

    fn poll_jobs(&mut self) {
        let mut finished = Vec::new();
        self.jobs.retain_mut(|j| match j.poll() {
            Some(r) => {
                finished.push((j.title.clone(), j.is_cancelled(), j.target.clone(), r));
                false
            }
            None => true,
        });
        for (title, cancelled, target, result) in finished {
            if let (Some(t), Some(d)) = (&target, &mut self.create) {
                d.download_ended(t);
            }
            match result {
                Err(_) if cancelled => self.toast(format!("{title}: cancelled (it resumes where it stopped when started again)"), false),
                Ok(JobDone::Message(m)) => self.toast(m, false),
                Ok(JobDone::AskTpm(dialog)) => self.tpm = Some(dialog),
                Ok(JobDone::Register { root, message }) => {
                    match self.lib.add(&root) {
                        Ok(()) => self.toast(message, false),
                        Err(e) => self.toast(format!("{e:#}"), true),
                    }
                    self.reload();
                    self.selected = self.vms.iter().find(|v| v.path == root || v.bundle.as_ref().is_ok_and(|b| b.root == root)).map(|v| v.path.clone());
                }
                Err(e) => self.toast(format!("{title}: {e:#}"), true),
            }
            self.reload();
            if let Some(vm) = self.selected_bundle() {
                self.poller.refresh_now(&vm);
            }
        }
    }

    // ---------------------------------------------------------------- actions

    fn start_vm(&mut self, ctx: &egui::Context, vm: VmBundle) {
        self.start_vm_with(ctx, vm, None);
    }

    /// Starts a VM, with the passphrase of its encrypted TPM state if the
    /// first attempt asked for it.
    fn start_vm_with(&mut self, ctx: &egui::Context, vm: VmBundle, passphrase: Option<vc_core::tpmkey::Passphrase>) {
        let backends = self.backends.clone();
        let name = vm.config.name.clone();
        self.spawn(ctx, format!("Start “{name}”"), move |_| {
            let started = backends.start_noted(&vm, passphrase.as_ref().map(|p| p.as_str()));
            let (kind, warning) = match started {
                Ok(s) => s,
                Err(e) => match tpm_dialog::TpmDialog::for_start(vm, &e) {
                    Some(dialog) => return Ok(JobDone::AskTpm(dialog)),
                    None => return Err(e),
                },
            };
            Ok(JobDone::Message(match warning {
                Some(w) => format!("“{name}” started ({}). {w}", kind.label()),
                None => format!("“{name}” started ({})", kind.label()),
            }))
        });
        self.tab = if self.selected_bundle().is_some_and(|b| b.config.is_headless()) { Tab::Console } else { Tab::Display };
    }

    fn simple_action(&mut self, ctx: &egui::Context, vm: VmBundle, title: &str, f: fn(&VmBundle) -> anyhow::Result<()>, done: &str) {
        let done = format!("“{}”: {done}", vm.config.name);
        self.spawn(ctx, title.to_string(), move |_| {
            f(&vm)?;
            Ok(JobDone::Message(done))
        });
    }

    fn export_vm(&mut self, ctx: &egui::Context, vm: VmBundle) {
        let default = format!("{}.{PACKAGE_EXTENSION}", vc_core::sanitize_file_name(&vm.config.name));
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export VM as VirtualCraft package")
            .add_filter("VirtualCraft package", &[PACKAGE_EXTENSION])
            .set_file_name(&default)
            .save_file()
        else {
            return;
        };
        let compress = false;
        self.spawn(ctx, format!("Export “{}”", vm.config.name), move |p| {
            let m = package::pack(&vm, &path, &PackOptions { compress }, &mut |d, t| p.set(d, t))?;
            Ok(JobDone::Message(format!("Exported: {} ({})", path.display(), format_size(m.total_size))))
        });
    }

    fn import_package(&mut self, ctx: &egui::Context, path: PathBuf) {
        let dest = self.lib.vm_dir();
        let manifest = match package::inspect(&path) {
            Ok(m) => m,
            Err(e) => return self.toast(format!("{e:#}"), true),
        };
        let new_identity = self.lib.contains_id(manifest.vm_id);
        self.spawn(ctx, format!("Import “{}”", manifest.vm_name), move |p| {
            let r = package::unpack(&path, &dest, new_identity, &mut |d, t| p.set(d, t))?;
            Ok(JobDone::Register {
                root: r.bundle.root.clone(),
                message: match r.notes.as_slice() {
                    [] => format!("“{}” imported", r.bundle.config.name),
                    notes => format!("“{}” imported. Not taken over: {}", r.bundle.config.name, notes.join(", ")),
                },
            })
        });
    }

    fn open_bundle(&mut self, path: &Path) {
        match VmBundle::open(path).and_then(|b| self.lib.add(&b.root).map(|_| b)) {
            Ok(b) => {
                self.reload();
                self.selected = self.vms.iter().find(|v| v.bundle.as_ref().is_ok_and(|x| x.root == b.root)).map(|v| v.path.clone());
                self.toast(format!("“{}” added", b.config.name), false);
            }
            Err(e) => self.toast(format!("{e:#}"), true),
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        // Files dropped on the display of a running VM go into the guest.
        if !dropped.is_empty() {
            if let Some(d) = self.display.as_mut().filter(|d| d.takes_drop(ctx)) {
                d.drop_files(ctx, dropped);
                return;
            }
        }
        for p in dropped {
            if self.create.as_mut().is_some_and(|d| d.drop_file(&p)) {
                continue;
            }
            if p.extension().is_some_and(|e| e == PACKAGE_EXTENSION) {
                self.import_package(ctx, p);
            } else if p.is_dir() || p.file_name().is_some_and(|n| n == "vm.toml") {
                self.open_bundle(&p);
            } else {
                self.toast(format!("{}: unknown file type", p.display()), true);
            }
        }
    }

    // ---------------------------------------------------------------- UI

    fn title_bar(&mut self, ctx: &egui::Context) {
        let native = self.backends.native.clone();
        let mut show_host = false;
        // Taken out for the bar's closure (the other one borrows `self`).
        let mut host = self.host.take().unwrap_or_else(|| host_info::HostCache::new(self.lib.vm_dir()));
        let mut load = host_info::VmLoad::default();
        for b in self.vms.iter().filter_map(|v| v.bundle.as_ref().ok()) {
            if self.poller.state(&b.root).is_active() {
                load.running += 1;
                load.vcpus += b.config.hardware.cpus;
                load.memory += b.config.hardware.memory_mib << 20;
            }
        }
        chrome::title_bar(
            ctx,
            "VirtualCraft",
            |ui| self.menus(ui, ctx),
            |ui| {
                let ready = vc_core::Backend::info(native.as_ref()).ready;
                // Just the bolt; the text comes on hover, details on click.
                let (txt, col) = if ready {
                    ("WHPX native ready", Color32::from_rgb(80, 180, 100))
                } else {
                    ("WHPX unavailable", Color32::from_rgb(220, 120, 60))
                };
                let bolt = ui
                    .add(egui::Label::new(RichText::new("⚡").color(col).size(16.0)).sense(egui::Sense::click()))
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                // The status line at once (egui's tooltips wait for the pointer
                // to rest); after a short hover the host figures unfold.
                let ctx = ui.ctx().clone();
                let since_id = bolt.id.with("hover-since");
                let now = ctx.input(|i| i.time);
                let since = ctx.data_mut(|d| {
                    if bolt.hovered() {
                        Some(*d.get_temp_mut_or_insert_with(since_id, || now))
                    } else {
                        d.remove::<f64>(since_id);
                        None
                    }
                });
                let unfold = since.is_some_and(|s| now - s > 0.35);
                let t = ctx.animate_bool_with_time(bolt.id.with("unfold"), unfold, 0.22);
                if let Some(s) = since {
                    if !unfold {
                        ctx.request_repaint_after(std::time::Duration::from_secs_f64((0.36 - (now - s)).max(0.01)));
                    }
                    egui::show_tooltip_at_pointer(&ctx, ui.layer_id(), bolt.id, |ui| {
                        ui.label(RichText::new(txt).color(col).strong());
                        if t > 0.0 {
                            let height_id = bolt.id.with("card-height");
                            let full = ctx.data(|d| d.get_temp::<f32>(height_id)).unwrap_or(140.0);
                            let width = ui.available_width().max(330.0);
                            let (rect, _) = ui.allocate_exact_size(egui::vec2(width, full * t), egui::Sense::hover());
                            let mut child = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(egui::Rect::from_min_size(rect.min, egui::vec2(width, 1000.0)))
                                    .layout(egui::Layout::top_down(egui::Align::Min)),
                            );
                            child.set_clip_rect(rect.intersect(ui.clip_rect()));
                            child.multiply_opacity(t);
                            host_info::contents(&mut child, &host.get(), load);
                            let used = child.min_rect().height();
                            ctx.data_mut(|d| d.insert_temp(height_id, used));
                        }
                    });
                }
                if bolt.clicked() {
                    show_host = true;
                }
            },
        );
        self.host = Some(host);
        self.show_host |= show_host;
    }

    fn menus(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        {
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.add(egui::Button::new("New VM …").shortcut_text("Ctrl+N")).clicked() {
                        self.open_create(ctx);
                        ui.close_menu();
                    }
                    if ui.button("New VM from cloud image …").on_hover_text("Official Ubuntu, Debian or Fedora image, set up by cloud-init").clicked() {
                        self.open_cloud(ctx);
                        ui.close_menu();
                    }
                    if ui.button("Image lists …").on_hover_text("Which systems are offered for download").clicked() {
                        self.images.update(ctx, &self.lib, false);
                        self.images_dialog = Some(Default::default());
                        ui.close_menu();
                    }
                    if ui.button("Open VM bundle (.vcvm) …").clicked() {
                        ui.close_menu();
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            self.open_bundle(&p);
                        }
                    }
                    if ui.add(egui::Button::new("Import package (.vcraft) …").shortcut_text("Ctrl+O")).clicked() {
                        ui.close_menu();
                        self.pick_package(ctx);
                    }
                    ui.separator();
                    if ui.button("Open VM folder").clicked() {
                        ui.close_menu();
                        let dir = self.lib.vm_dir();
                        let _ = std::fs::create_dir_all(&dir);
                        open_in_file_manager(&dir);
                    }
                    #[cfg(windows)]
                    if ui
                        .button("Set up Hyper-V …")
                        .on_hover_text("Add your account to the “Hyper-V Administrators” group so Hyper-V VMs start without an elevation prompt")
                        .clicked()
                    {
                        ui.close_menu();
                        self.spawn(ctx, "Set up Hyper-V", |_| {
                            vc_backends::grant_hyperv_access()?;
                            Ok(JobDone::Message(
                                "Account is now a Hyper-V administrator – after the next sign-out/sign-in, Hyper-V VMs \
                                 start without an elevation prompt"
                                    .into(),
                            ))
                        });
                    }
                    ui.separator();
                    if ui.button("Exit").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("Host & hypervisor …").clicked() {
                        self.show_host = true;
                        ui.close_menu();
                    }
                });
            });
        }
    }

    fn vm_list(&mut self, ctx: &egui::Context) {
        let mut action = None;
        egui::SidePanel::left("vm-list")
            .resizable(true)
            .default_width(280.0)
            .min_width(190.0)
            // A narrow window keeps most of its width for the VM.
            .max_width((ctx.screen_rect().width() * 0.4).max(190.0))
            .frame(egui::Frame::new().fill(chrome::Palette::BG).inner_margin(egui::Margin { left: 10, right: 10, top: 10, bottom: 6 }))
            .show(ctx, |ui| {
                // Search and "+ New" at the bottom; the VMs start right at the top.
                // (Importing a package lives in the File menu, Ctrl+O.)
                egui::TopBottomPanel::bottom("vm-list-actions")
                    // A little side margin, so the hover outline of the search field is not cut off.
                    .frame(egui::Frame::new().inner_margin(egui::Margin { left: 2, right: 2, top: 8, bottom: 2 }))
                    .show_separator_line(false)
                    .show_inside(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let new = chrome::glow_button(ui, "+ New", egui::vec2(0.0, 32.0));
                                if new.on_hover_text("Create a virtual machine (Ctrl+N)").clicked() {
                                    action = Some(ListAction::New);
                                }
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.filter)
                                        .hint_text(RichText::new("🔍 Search").color(Color32::from_gray(110)))
                                        .desired_width(ui.available_width())
                                        .background_color(chrome::Palette::PANEL)
                                        .min_size(egui::vec2(0.0, 32.0))
                                        .vertical_align(egui::Align::Center)
                                        .margin(egui::vec2(8.0, 6.0)),
                                );
                            });
                        });
                    });
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if self.vms.is_empty() {
                        ui.add_space(30.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("No virtual machines yet").strong());
                            ui.label(RichText::new("Create one, or drop a .vcraft\npackage onto the window.").color(chrome::Palette::WEAK));
                            ui.add_space(8.0);
                            if ui.add(chrome::primary_button("Create a VM")).clicked() {
                                action = Some(ListAction::New);
                            }
                        });
                    }
                    let matching: Vec<&VmEntry> = self.vms.iter().filter(|e| list_matches(e, &self.filter)).collect();
                    let searching = !self.filter.trim().is_empty();
                    let groups = self.group_names();
                    if groups.is_empty() {
                        for e in &matching {
                            self.list_entry(ui, e, &groups, &mut action);
                        }
                    } else {
                        // Groups in the library's order, VMs without a group at the end.
                        let dragging = egui::DragAndDrop::has_payload_of_type::<DraggedVm>(ctx);
                        for g in &groups {
                            let members: Vec<&&VmEntry> = matching.iter().filter(|e| entry_group(e).is_some_and(|x| x.eq_ignore_ascii_case(g))).collect();
                            if searching && members.is_empty() {
                                continue;
                            }
                            // A search opens the groups that hold hits.
                            let collapsed = self.lib.is_group_collapsed(g) && !searching;
                            let head = group_header(ui, g, members.len(), collapsed, true);
                            if head.clicked() {
                                action = Some(ListAction::ToggleGroup(g.clone()));
                            }
                            if let Some(d) = head.dnd_release_payload::<DraggedVm>() {
                                action = Some(ListAction::MoveToGroup(d.path.clone(), Some(g.clone())));
                            }
                            head.context_menu(|ui| {
                                if ui.button("Rename group …").clicked() {
                                    action = Some(ListAction::RenameGroup(g.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Delete group").on_hover_text("The VMs in it are kept").clicked() {
                                    action = Some(ListAction::DeleteGroup(g.clone()));
                                    ui.close_menu();
                                }
                            });
                            if !collapsed {
                                for e in members {
                                    egui::Frame::new().inner_margin(egui::Margin { left: 10, right: 0, top: 0, bottom: 0 }).show(ui, |ui| {
                                        self.list_entry(ui, e, &groups, &mut action);
                                    });
                                }
                            }
                        }
                        let loose: Vec<&&VmEntry> = matching.iter().filter(|e| entry_group(e).is_none()).collect();
                        if !loose.is_empty() || (dragging && !searching) {
                            let head = group_header(ui, "Ungrouped", loose.len(), false, false);
                            if let Some(d) = head.dnd_release_payload::<DraggedVm>() {
                                action = Some(ListAction::MoveToGroup(d.path.clone(), None));
                            }
                            for e in loose {
                                self.list_entry(ui, e, &groups, &mut action);
                            }
                        }
                    }
                    if matching.is_empty() && !self.vms.is_empty() {
                        ui.add_space(16.0);
                        ui.vertical_centered(|ui| ui.label(RichText::new("No VM matches the search").color(chrome::Palette::WEAK)));
                    }
                    // The dragged VM follows the pointer.
                    if let (Some(d), Some(pos)) = (egui::DragAndDrop::payload::<DraggedVm>(ctx), ctx.pointer_latest_pos()) {
                        egui::Area::new(egui::Id::new("vm-drag-ghost"))
                            .order(egui::Order::Tooltip)
                            .fixed_pos(pos + egui::vec2(14.0, 10.0))
                            .interactable(false)
                            .show(ctx, |ui| {
                                egui::Frame::popup(ui.style()).show(ui, |ui| ui.label(RichText::new(&d.name).strong()));
                            });
                    }
                });
            });
        if let Some(a) = action {
            self.list_action(ctx, a);
        }
    }

    /// Groups in display order, from the library's order and what the VMs use.
    fn group_names(&self) -> Vec<String> {
        vc_core::library::ordered_groups(&self.lib.config.groups, self.vms.iter().filter_map(|e| e.bundle.as_ref().ok()?.config.group.as_deref()))
    }

    /// One VM of the list: row, drag source and context menu.
    fn list_entry(&self, ui: &mut egui::Ui, e: &VmEntry, groups: &[String], action: &mut Option<ListAction>) {
        let (name, state) = match &e.bundle {
            Ok(b) => (b.config.name.clone(), Some(self.poller.state(&b.root))),
            Err(_) => (e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), None),
        };
        let selected = self.selected.as_ref() == Some(&e.path);
        let crashed = self.poller.crash(&e.path).is_some_and(|c| !c.rebooted);
        let resp = vm_row(ui, e, &name, state.as_ref(), crashed, selected, self.settings.get(&e.path).is_some_and(|s| s.is_dirty()));
        if resp.clicked() {
            *action = Some(ListAction::Select(e.path.clone()));
        }
        resp.dnd_set_drag_payload(DraggedVm { path: e.path.clone(), name: name.clone() });
        let Ok(b) = &e.bundle else {
            resp.context_menu(|ui| {
                if ui.button("Remove from list").clicked() {
                    *action = Some(ListAction::Forget(e.path.clone()));
                    ui.close_menu();
                }
            });
            return;
        };
        let active = state.as_ref().is_some_and(|s| s.is_active());
        if resp.double_clicked() {
            *action = Some(if active { ListAction::Show(e.path.clone()) } else { ListAction::Start(b.clone()) });
        }
        resp.context_menu(|ui| {
            let mut pick = |a: ListAction, ui: &mut egui::Ui| {
                *action = Some(a);
                ui.close_menu();
            };
            if active {
                if ui.button("Show display").clicked() {
                    pick(ListAction::Show(e.path.clone()), ui);
                }
                if ui.button("Shut down").clicked() {
                    pick(ListAction::Shutdown(b.clone()), ui);
                }
                if ui.button("Power off …").clicked() {
                    pick(ListAction::PowerOff(b.clone()), ui);
                }
            } else if ui.add_enabled(!b.config.template, egui::Button::new("▶ Start")).on_disabled_hover_text("A template cannot be started; make a linked clone").clicked() {
                pick(ListAction::Start(b.clone()), ui);
            }
            ui.separator();
            if ui.button("Settings").clicked() {
                pick(ListAction::Tab(e.path.clone(), Tab::Settings), ui);
            }
            if ui.button("Snapshots").clicked() {
                pick(ListAction::Tab(e.path.clone(), Tab::Snapshots), ui);
            }
            ui.menu_button("Move to group", |ui| {
                let current = b.config.group.as_deref();
                for g in groups {
                    let here = current.is_some_and(|c| c.eq_ignore_ascii_case(g));
                    if ui.add_enabled(!here, egui::Button::new(g)).clicked() {
                        pick(ListAction::MoveToGroup(e.path.clone(), Some(g.clone())), ui);
                    }
                }
                if !groups.is_empty() {
                    ui.separator();
                }
                if ui.add_enabled(current.is_some(), egui::Button::new("No group")).clicked() {
                    pick(ListAction::MoveToGroup(e.path.clone(), None), ui);
                }
                if ui.button("New group …").clicked() {
                    pick(ListAction::NewGroup(Some(e.path.clone())), ui);
                }
            });
            if ui.add_enabled(!active, egui::Button::new("Export …")).clicked() {
                pick(ListAction::Export(b.clone()), ui);
            }
            if ui.button("Clone …").clicked() {
                pick(ListAction::Clone(b.clone()), ui);
            }
            if b.config.template {
                if ui.add_enabled(!active, egui::Button::new("Template mode off")).clicked() {
                    pick(ListAction::EndTemplate(b.clone()), ui);
                }
            } else if ui
                .add_enabled(!active && b.config.linked_base.is_none(), egui::Button::new("Make template"))
                .on_hover_text("Freeze this VM as a template that linked clones build on")
                .clicked()
            {
                pick(ListAction::MakeTemplate(b.clone()), ui);
            }
            if b.config.linked_base.is_some() && ui.add_enabled(!active, egui::Button::new("Make independent …")).clicked() {
                pick(ListAction::MakeFull(b.clone()), ui);
            }
            if ui.button("Show in folder").clicked() {
                open_in_file_manager(&b.root);
                ui.close_menu();
            }
            ui.separator();
            if ui.add_enabled(!active, egui::Button::new("Remove …")).clicked() {
                pick(ListAction::Remove(b.clone()), ui);
            }
        });
    }

    fn list_action(&mut self, ctx: &egui::Context, action: ListAction) {
        match action {
            ListAction::New => self.open_create(ctx),
            ListAction::Select(p) => self.select(p),
            ListAction::Tab(p, tab) => {
                self.select(p);
                self.tab = tab;
            }
            ListAction::Show(p) => {
                self.select(p);
                self.tab = if self.selected_bundle().is_some_and(|b| b.config.is_headless()) { Tab::Console } else { Tab::Display };
            }
            ListAction::Start(vm) => {
                self.select(vm.root.clone());
                self.start_vm(ctx, vm);
            }
            ListAction::Shutdown(vm) => self.simple_action(ctx, vm, "Shut down", runtime::shutdown, "shutdown requested"),
            ListAction::PowerOff(vm) => self.confirm = Some(Confirm::PowerOff { root: vm.root.clone(), name: vm.config.name.clone() }),
            ListAction::Export(vm) => self.export_vm(ctx, vm),
            ListAction::Clone(vm) => self.open_clone(vm),
            ListAction::MakeTemplate(mut vm) => match vc_core::template::mark(&mut vm) {
                Ok(()) => self.toast(format!("“{}” is a template now. Create linked clones with “Clone …”.", vm.config.name), false),
                Err(e) => self.toast(format!("{e:#}"), true),
            },
            ListAction::EndTemplate(mut vm) => match vc_core::template::unmark_in(&mut vm, &self.lib.bundles()) {
                Ok(()) => self.toast(format!("“{}” is a normal VM again", vm.config.name), false),
                Err(e) => self.toast(format!("{e:#}"), true),
            },
            ListAction::MakeFull(mut vm) => {
                let name = vm.config.name.clone();
                self.spawn(ctx, format!("Make “{name}” independent"), move |p| {
                    vc_core::template::make_full(&mut vm, &mut |d, t| p.set(d, t))?;
                    Ok(JobDone::Message(format!("“{name}” no longer depends on its template")))
                });
            }
            ListAction::Remove(vm) => {
                self.confirm = Some(Confirm::Remove { root: vm.root.clone(), name: vm.config.name.clone(), delete_files: false })
            }
            ListAction::Forget(path) => {
                match self.lib.remove(&path) {
                    Ok(()) => self.toast("Removed from the list", false),
                    Err(e) => self.toast(format!("{e:#}"), true),
                }
                self.reload();
            }
            ListAction::MoveToGroup(path, group) => {
                let result = match self.vms.iter().find(|v| v.path == path).and_then(|v| v.bundle.as_ref().ok()).cloned() {
                    Some(b) => self.lib.set_vm_group(&b, group.as_deref()),
                    None => Ok(()),
                };
                match result {
                    Ok(()) => {
                        // A VM dropped into a folded group would vanish: open it.
                        if let Some(g) = &group {
                            let _ = self.lib.set_group_collapsed(g, false);
                        }
                    }
                    Err(e) => self.toast(format!("{e:#}"), true),
                }
                self.reload();
            }
            ListAction::NewGroup(vm) => self.group_dialog = Some(GroupDialog { rename: None, vm, name: String::new() }),
            ListAction::RenameGroup(old) => self.group_dialog = Some(GroupDialog { rename: Some(old.clone()), vm: None, name: old }),
            ListAction::DeleteGroup(name) => {
                let count = self.vms.iter().filter(|e| entry_group(e).is_some_and(|g| g.eq_ignore_ascii_case(&name))).count();
                match self.lib.delete_group(&name) {
                    Ok(()) => self.toast(format!("Group “{name}” deleted – its {count} VM{} stay in the list", if count == 1 { "" } else { "s" }), false),
                    Err(e) => self.toast(format!("{e:#}"), true),
                }
                self.reload();
            }
            ListAction::ToggleGroup(name) => {
                let collapsed = self.lib.is_group_collapsed(&name);
                if let Err(e) = self.lib.set_group_collapsed(&name, !collapsed) {
                    self.toast(format!("{e:#}"), true);
                }
            }
        }
    }

    /// Name prompt for a new or renamed group.
    fn group_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.group_dialog else { return };
        let (mut ok, mut close) = (false, false);
        let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("group-dialog")).frame(frame).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.label(RichText::new(if d.rename.is_some() { "Rename group" } else { "New group" }).size(17.0).strong());
            ui.add_space(8.0);
            let edit = ui.add(egui::TextEdit::singleline(&mut d.name).hint_text("Group name").desired_width(f32::INFINITY));
            edit.request_focus();
            let valid = !d.name.trim().is_empty();
            if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && valid {
                ok = true;
            }
            ui.add_space(14.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = if d.rename.is_some() { "Rename" } else { "Create" };
                if ui.add_enabled(valid, chrome::primary_button(label).min_size(egui::vec2(100.0, 30.0))).clicked() {
                    ok = true;
                }
                if ui.add(egui::Button::new("Cancel").min_size(egui::vec2(90.0, 30.0))).clicked() {
                    close = true;
                }
            });
        });
        close |= resp.should_close();
        if ok {
            let d = self.group_dialog.take().unwrap();
            let result = match (&d.rename, &d.vm) {
                (Some(old), _) => self.lib.rename_group(old, &d.name),
                (None, vm) => self.lib.add_group(&d.name).and_then(|()| match vm.as_ref().and_then(|p| self.vms.iter().find(|v| &v.path == p)).and_then(|v| v.bundle.as_ref().ok()).cloned() {
                    Some(b) => self.lib.set_vm_group(&b, Some(&d.name)),
                    None => Ok(()),
                }),
            };
            if let Err(e) = result {
                self.toast(format!("{e:#}"), true);
            }
            self.reload();
        } else if close {
            self.group_dialog = None;
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, vm: &VmBundle, state: &VmState) {
        let active = state.is_active();
        let running = matches!(state, VmState::Running);
        let paused = matches!(state, VmState::Paused);
        let busy = self.jobs.iter().any(|j| j.title.contains(&format!("“{}”", vm.config.name)));
        ui.horizontal_wrapped(|ui| {
            // Power: the one main action first, accent-colored.
            if !active {
                if ui
                    .add_enabled_ui(!busy && !vm.config.template, |ui| chrome::glow_button(ui, "▶  Start", egui::vec2(96.0, 30.0)))
                    .inner
                    .on_hover_text("Start the VM (double-click in the list does the same)")
                    .clicked()
                {
                    self.start_vm(ctx, vm.clone());
                }
            } else {
                if ui.add_enabled(running, egui::Button::new("🔌  Shut down")).on_hover_text("Ask the guest to shut down cleanly").clicked() {
                    self.simple_action(ctx, vm.clone(), "Shut down", runtime::shutdown, "shutdown requested");
                }
                if paused {
                    if chrome::glow_button(ui, "▶  Resume", egui::vec2(0.0, 30.0)).clicked() {
                        self.simple_action(ctx, vm.clone(), "Resume", runtime::resume, "resumed");
                    }
                } else if ui.add_enabled(running, egui::Button::new("⏸  Pause")).clicked() {
                    self.simple_action(ctx, vm.clone(), "Pause", runtime::pause, "paused");
                }
                if ui.add_enabled(running, egui::Button::new("⟳  Restart")).on_hover_text("Hard reset").clicked() {
                    self.simple_action(ctx, vm.clone(), "Restart", runtime::reset, "restarted");
                }
                if ui.button("■  Power off").on_hover_text("Power off immediately (like pulling the plug)").clicked() {
                    self.confirm = Some(Confirm::PowerOff { root: vm.root.clone(), name: vm.config.name.clone() });
                }
            }
            let mut more = |ui: &mut egui::Ui| {
                ui.menu_button("More …", |ui| {
                    if ui.add_enabled(!active, egui::Button::new("Export as package …")).on_hover_text("Save as a portable .vcraft package").clicked() {
                        ui.close_menu();
                        self.export_vm(ctx, vm.clone());
                    }
                    if ui.button("Clone …").on_hover_text("Full or linked copy of this VM").clicked() {
                        ui.close_menu();
                        self.open_clone(vm.clone());
                    }
                    if vm.config.template {
                        if ui.add_enabled(!active, egui::Button::new("Template mode off")).clicked() {
                            ui.close_menu();
                            self.list_action(ctx, ListAction::EndTemplate(vm.clone()));
                        }
                    } else if ui
                        .add_enabled(!active && vm.config.linked_base.is_none(), egui::Button::new("Make template"))
                        .on_hover_text("Freeze this VM as a template that linked clones build on")
                        .clicked()
                    {
                        ui.close_menu();
                        self.list_action(ctx, ListAction::MakeTemplate(vm.clone()));
                    }
                    if vm.config.linked_base.is_some()
                        && ui.add_enabled(!active, egui::Button::new("Make independent …")).on_hover_text("Copy the data shared with the template into this VM").clicked()
                    {
                        ui.close_menu();
                        self.list_action(ctx, ListAction::MakeFull(vm.clone()));
                    }
                    if ui.button("Show in folder").clicked() {
                        ui.close_menu();
                        open_in_file_manager(&vm.root);
                    }
                    ui.separator();
                    if ui
                        .add_enabled(!active, egui::Button::new(RichText::new("Remove …").color(Color32::from_rgb(235, 110, 100))))
                        .on_disabled_hover_text("Shut the VM down first")
                        .clicked()
                    {
                        ui.close_menu();
                        self.confirm = Some(Confirm::Remove { root: vm.root.clone(), name: vm.config.name.clone(), delete_files: false });
                    }
                })
                .response
                .on_hover_text("More actions");
            };
            // Pushed to the right end of the row when it fits there; otherwise
            // the wrapping row takes it to the next line.
            // `available_width` is the whole row in a wrapping layout: take what is left of it.
            let room = ui.max_rect().right() - ui.cursor().left();
            if room > 150.0 {
                let height = ui.spacing().interact_size.y;
                ui.allocate_ui_with_layout(egui::vec2(room - 8.0, height), egui::Layout::right_to_left(egui::Align::Center), |ui| more(ui));
            } else {
                more(ui);
            }
        });
    }

    fn overview(&mut self, ui: &mut egui::Ui, vm: &VmBundle, state: &VmState) {
        let c = &vm.config;
        let weak = chrome::Palette::WEAK;
        let mut goto = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(4.0);
            if let Some(crash) = self.poller.crash(&vm.root) {
                banner(ui, CRASH_COLOR, "⚠", &crash.describe());
            }
            // Problems first: they keep the VM from starting.
            for p in vm.validate() {
                banner(ui, Color32::from_rgb(220, 120, 60), "⚠", &p);
            }
            for n in self.backends.notes(vm) {
                banner(ui, chrome::Palette::ACCENT, "ℹ", &n);
            }
            if c.template {
                banner(ui, chrome::Palette::ACCENT, "ℹ", "This VM is a template: it cannot be started or changed, and its disks are write-protected. Linked clones build on it. Use “Clone …” for a new linked clone.");
            }
            if let Some(l) = &c.linked_base {
                banner(ui, chrome::Palette::ACCENT, "ℹ", &format!("Linked clone of the template “{}”: it shares the template's unchanged disk data. “Make independent …” copies that data into this VM.", l.template_name));
            }
            if !c.description.is_empty() {
                ui.label(RichText::new(&c.description).italics());
                ui.add_space(6.0);
            }

            // Key figures.
            let disk_total: u64 = c.disks.iter().filter(|d| !d.cdrom).filter_map(|d| std::fs::metadata(vm.resolve(&d.file)).ok()).map(|m| m.len()).sum();
            let stats = [
                ("Guest OS", c.os.label().to_string()),
                ("Processors", format!("{} vCPU", c.hardware.cpus)),
                ("Memory", format_size(c.hardware.memory_mib << 20)),
                ("Disk usage", format_size(disk_total)),
            ];
            // Four in a row, two by two when the window is narrow.
            let per_row = if ui.available_width() >= 620.0 { 4 } else { 2 };
            for (i, row) in stats.chunks(per_row).enumerate() {
                if i > 0 {
                    ui.add_space(8.0);
                }
                ui.columns(per_row, |cols| {
                    for (ui, (k, v)) in cols.iter_mut().zip(row) {
                        chrome::card_frame(ui).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(*k).small().color(weak));
                            ui.label(RichText::new(v).size(18.0).strong());
                        });
                    }
                });
            }
            ui.add_space(10.0);
            self.usage.card(ui, vm, state);

            if let Some(s) = runtime::summary(vm) {
                let (_, col) = state_color(Some(state));
                card(ui, "Running", Some(col), |ui| {
                    kv_grid(ui, "ov-run", vec![
                        ("Backend", format!("{} – {}", s.backend.label(), s.accelerator)),
                        ("Process", format!("PID {} since {}", s.pid, s.started.with_timezone(&chrono_local()).format("%H:%M:%S"))),
                        ("Serial console", if s.serial_open { format!("{} (open)", s.serial) } else { s.serial.clone() }),
                        ("VNC", s.vnc.clone().unwrap_or_else(|| "–".into())),
                    ]);
                });
                ui.add_space(10.0);
            }

            let will_start = match self.backends.select(vm) {
                Ok(b) => b.info().name,
                Err(e) => format!("– ({e:#})"),
            };
            let mut boot = vec![("Firmware", if c.boot.kernel.is_some() { "Direct kernel boot".to_string() } else { c.hardware.firmware.label().to_string() })];
            if let Some(k) = &c.boot.kernel {
                boot.push(("Kernel", k.display().to_string()));
            }
            if let Some(i) = &c.boot.initrd {
                boot.push(("Initrd", i.display().to_string()));
            }
            if !c.boot.cmdline.is_empty() && c.boot.kernel.is_some() {
                boot.push(("Parameters", c.boot.cmdline.clone()));
            }
            if let Some(iso) = &c.boot.iso {
                boot.push(("ISO image", iso.display().to_string()));
            }
            boot.push(("Boot order", c.boot.order.label().to_string()));
            let disks: Vec<(String, String)> = c
                .disks
                .iter()
                .map(|d| {
                    let size = std::fs::metadata(vm.resolve(&d.file)).map(|m| format_size(m.len())).unwrap_or_else(|_| "missing!".into());
                    let kind = if d.cdrom { "CD/DVD".to_string() } else { d.interface.label().to_string() };
                    let name = d.file.file_name().map_or_else(|| d.file.display().to_string(), |n| n.to_string_lossy().into_owned());
                    (name, format!("{} · {kind} · {size}{}{}", d.format.id().to_uppercase(), if d.readonly { " · read-only" } else { "" }, if d.cdrom || d.limit.is_none() { String::new() } else { format!(" · at most {}", d.limit.effective()) }))
                })
                .collect();
            let snapshots = snapshot::load(vm).ok().filter(|t| !t.is_empty()).map(|tree| {
                let current = tree.current.and_then(|id| tree.get(id)).map_or("–".into(), |s| s.name.clone());
                format!("{} · current state builds on “{current}”", tree.snapshots.len())
            });

            let mut hardware = |ui: &mut egui::Ui| {
                card(ui, "Hardware", None, |ui| {
                    let mut display = c.display.mode.label().to_string();
                    if !c.is_headless() {
                        display = format!("{} · {}{}", display, c.display.adapter.label(), if c.display.accel3d { " · 3D" } else { "" });
                        if c.display.effective_monitors() > 1 {
                            display += &format!(" · {} monitors", c.display.effective_monitors());
                        }
                    }
                    let mut rows = vec![
                        ("Display", display),
                        ("TPM", match tpm_dialog::status(ui.ctx(), vm) {
                            _ if !c.hardware.tpm => "off".into(),
                            Ok(vc_core::tpmkey::Status::Plain) => "TPM 2.0".into(),
                            Ok(vc_core::tpmkey::Status::Encrypted { .. }) => "TPM 2.0, encrypted".into(),
                            Ok(s) => s.label(),
                            Err(e) => e,
                        }),
                        ("GPU", c.hardware.gpu.label().into()),
                        ("Network", c.network.mode.label().into()),
                        ("Backend", c.backend.kind.label().into()),
                        ("Will start with", will_start.clone()),
                    ];
                    if let Some(p) = c.hardware.effective_cpu_limit() {
                        rows.push(("CPU limit", format!("{p} % of {} vCPU", c.hardware.cpus)));
                    }
                    if c.hardware.large_pages != vc_core::LargePages::Off {
                        rows.push(("Large pages", match vc_backends::large_page_support() {
                            Ok(()) => "on".into(),
                            Err(_) => "not available on this computer".into(),
                        }));
                    }
                    kv_grid(ui, "ov-hw", rows);
                    if ui.link(RichText::new("Edit settings").color(chrome::Palette::ACCENT)).clicked() {
                        goto = Some(Tab::Settings);
                    }
                })
            };
            let bundle = |ui: &mut egui::Ui| {
                card(ui, "Bundle", None, |ui| {
                    let mut rows = vec![
                        ("Created", c.created.with_timezone(&chrono_local()).format("%Y-%m-%d %H:%M").to_string()),
                        ("Location", vm.root.display().to_string()),
                        ("ID", c.id.to_string()),
                    ];
                    if let Some(s) = &snapshots {
                        rows.push(("Snapshots", s.clone()));
                    }
                    kv_grid(ui, "ov-bundle", rows);
                    if ui.link(RichText::new("Show in folder").color(chrome::Palette::ACCENT)).clicked() {
                        open_in_file_manager(&vm.root);
                    }
                })
            };
            let boot_card = |ui: &mut egui::Ui| card(ui, "Boot", None, |ui| kv_grid(ui, "ov-boot", boot.clone()));
            let storage = |ui: &mut egui::Ui| {
                card(ui, "Storage", None, |ui| {
                    if disks.is_empty() {
                        ui.label(RichText::new("No disks attached").color(weak));
                    }
                    for (name, detail) in &disks {
                        ui.add(egui::Label::new(RichText::new(name).strong()).truncate());
                        ui.label(RichText::new(detail).small().color(weak));
                        ui.add_space(4.0);
                    }
                })
            };
            // Two columns when there is room, one below the other otherwise.
            if ui.available_width() >= 760.0 {
                ui.columns(2, |cols| {
                    hardware(&mut cols[0]);
                    cols[0].add_space(10.0);
                    bundle(&mut cols[0]);
                    boot_card(&mut cols[1]);
                    cols[1].add_space(10.0);
                    storage(&mut cols[1]);
                });
            } else {
                for (i, part) in [0, 1, 2, 3].into_iter().enumerate() {
                    if i > 0 {
                        ui.add_space(10.0);
                    }
                    match part {
                        0 => hardware(ui),
                        1 => boot_card(ui),
                        2 => storage(ui),
                        _ => bundle(ui),
                    }
                }
            }
        });
        if let Some(t) = goto {
            self.tab = t;
        }
    }

    fn snapshots(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, vm: &VmBundle, state: &VmState) {
        let editable = !state.is_active() && self.jobs.is_empty();
        // The native VMM snapshots a running VM live (memory included).
        let live = state.is_active() && runtime::load(vm).is_some_and(|i| i.backend == vc_core::BackendKind::Native);
        let can_take = (editable || live) && self.jobs.is_empty();
        if live {
            ui.label(RichText::new("Snapshots of the running VM include its memory: restoring one resumes the VM where it was. Shut the VM down to restore or delete snapshots.").weak());
        } else if state.is_active() {
            ui.label(RichText::new("Shut the VM down to take, restore or delete snapshots.").weak());
        }
        ui.horizontal(|ui| {
            ui.add_enabled(
                can_take,
                egui::TextEdit::singleline(&mut self.snapshot_name).hint_text(egui::RichText::new("Name of the new snapshot").color(egui::Color32::from_gray(110))).desired_width(260.0),
            );
            if ui.add_enabled(can_take, egui::Button::new("📷 Take snapshot")).clicked() {
                let name = match self.snapshot_name.trim() {
                    "" => chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
                    n => n.to_string(),
                };
                self.snapshot_name.clear();
                let vm = vm.clone();
                self.spawn(ctx, format!("Snapshot “{name}”"), move |_| {
                    let s = snapshot::create(&vm, &name)?;
                    Ok(JobDone::Message(format!("Snapshot “{}” taken", s.name)))
                });
            }
        });
        ui.label(
            RichText::new(
                "A snapshot saves all writable VHDX disks and the UEFI variables. Restoring one discards the \
                 current state; deleting one keeps every other state.",
            )
            .weak()
            .small(),
        );
        ui.separator();
        let tree = match snapshot::load(vm) {
            Ok(t) => t,
            Err(e) => {
                ui.colored_label(Color32::from_rgb(220, 80, 80), format!("{e:#}"));
                return;
            }
        };
        if tree.is_empty() {
            ui.label(RichText::new("No snapshots yet.").weak());
            return;
        }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (depth, s) in tree.ordered() {
                ui.horizontal(|ui| {
                    ui.add_space(depth as f32 * 18.0);
                    ui.label(RichText::new(&s.name).strong());
                    ui.label(RichText::new(s.created.with_timezone(&chrono_local()).format("%Y-%m-%d %H:%M").to_string()).weak());
                    if s.auto {
                        ui.label(RichText::new("automatic").weak()).on_hover_text("Taken by the automatic snapshot policy; pruned when it is over the limit");
                    }
                    if s.is_live() {
                        ui.label(RichText::new("▶ with memory").weak()).on_hover_text("Taken while the VM was running: restoring it resumes the VM at that point");
                    }
                    if tree.current == Some(s.id) {
                        ui.label(RichText::new("◀ current state builds on this").color(Color32::from_rgb(90, 160, 230)));
                    }
                    if ui.add_enabled(editable, egui::Button::new("⟲ Restore")).clicked() {
                        self.confirm = Some(Confirm::RestoreSnapshot { root: vm.root.clone(), id: s.id, name: s.name.clone() });
                    }
                    if ui.add_enabled(editable, egui::Button::new("🗑 Delete")).clicked() {
                        self.confirm = Some(Confirm::DeleteSnapshot { root: vm.root.clone(), id: s.id, name: s.name.clone() });
                    }
                });
            }
        });
    }

    fn logs(&self, ui: &mut egui::Ui, vm: &VmBundle) {
        let text = runtime::tail(&runtime::process_log_path(vm), 32 * 1024);
        ui.label(RichText::new("Process log (backend)").strong());
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
            ui.label(RichText::new(if text.is_empty() { "(empty)" } else { &text }).monospace());
        });
    }

    fn central(&mut self, ctx: &egui::Context) {
        let frame = egui::Frame::central_panel(&ctx.style()).inner_margin(egui::Margin { left: 18, right: 18, top: 12, bottom: 10 });
        egui::CentralPanel::default().frame(frame).show(ctx, |ui| {
            let Some(vm) = self.selected_bundle() else {
                self.welcome(ui, ctx);
                return;
            };
            let state = self.poller.state(&vm.root);

            ui.horizontal(|ui| {
                let (_, col) = state_color(Some(&state));
                ui.label(RichText::new(&vm.config.name).size(22.0).strong());
                ui.add_space(4.0);
                state_chip(ui, &state.label(), col);
            });
            ui.add_space(4.0);
            self.toolbar(ui, ctx, &vm, &state);
            ui.add_space(6.0);
            let dirty = self.settings.get(&vm.root).is_some_and(|s| s.is_dirty());
            let tabs = [
                (Tab::Overview, "Overview".to_string()),
                (Tab::Display, "Display".to_string()),
                (Tab::Console, "Console".to_string()),
                (Tab::Settings, if dirty { "Settings •".to_string() } else { "Settings".to_string() }),
                (Tab::Snapshots, "Snapshots".to_string()),
                (Tab::Logs, "Logs".to_string()),
            ];
            // A narrow window scrolls the tabs sideways instead of cutting them off.
            egui::ScrollArea::horizontal()
                .id_salt("tabs")
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                .show(ui, |ui| tab_bar(ui, &mut self.tab, &tabs));
            ui.add_space(8.0);

            // Display session only while the tab is visible and the VM runs.
            let want_display = self.tab == Tab::Display && state.is_active();
            if !want_display || self.display.as_ref().is_some_and(|d| d.root != vm.root) {
                self.display = None;
            }

            match self.tab {
                Tab::Overview => self.overview(ui, &vm, &state),
                Tab::Display => {
                    if !state.is_active() {
                        ui.add_space(ui.available_height() * 0.3);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("The VM is powered off").size(18.0).strong());
                            ui.label(RichText::new("Its screen appears here once it runs.").color(chrome::Palette::WEAK));
                            ui.add_space(10.0);
                            if chrome::glow_button(ui, "▶  Start", egui::vec2(120.0, 34.0)).clicked() {
                                self.start_vm(ctx, vm.clone());
                            }
                        });
                    } else {
                        let d = self.display.get_or_insert_with(|| DisplayView::new(ctx, &vm));
                        d.ui(ui);
                    }
                }
                Tab::Console => {
                    let c = self.consoles.entry(vm.root.clone()).or_insert_with(|| ConsoleView::new(ctx, &vm));
                    c.ui(ui);
                }
                Tab::Settings => {
                    let groups = self.group_names();
                    let editor = self.settings.entry(vm.root.clone()).or_insert_with(|| SettingsEditor::new(&vm));
                    editor.sync(&vm);
                    editor.groups = groups;
                    if let Some(action) = editor.ui(ui, state.is_active()) {
                        self.settings_action(ctx, &vm, action);
                    }
                }
                Tab::Snapshots => self.snapshots(ui, ctx, &vm, &state),
                Tab::Logs => self.logs(ui, &vm),
            }
        });
    }

    /// Shown when no VM is selected (an empty library on first start).
    fn welcome(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space((ui.available_height() * 0.22).max(20.0));
        ui.vertical_centered(|ui| {
            chrome::logo(ui, 56.0);
            ui.add_space(8.0);
            ui.label(RichText::new("Welcome to VirtualCraft").size(24.0).strong());
            ui.label(RichText::new("Create a virtual machine, or bring one along as a .vcraft package.").color(chrome::Palette::WEAK));
            ui.add_space(18.0);
        });
        let w = 220.0;
        let total = 2.0 * w + 14.0;
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - total) / 2.0).max(0.0));
            ui.spacing_mut().item_spacing.x = 14.0;
            for (title, sub, primary) in [
                ("New virtual machine", "Windows, Linux, BSD … (Ctrl+N)", true),
                ("Import package", "Open a .vcraft file (Ctrl+O)", false),
            ] {
                let resp = egui::Frame::new()
                    .fill(if primary { chrome::Palette::ACCENT.gamma_multiply(0.2) } else { ui.visuals().faint_bg_color })
                    .stroke(egui::Stroke::new(1.0_f32, if primary { chrome::Palette::ACCENT } else { chrome::Palette::BORDER }))
                    .corner_radius(10.0)
                    .inner_margin(16)
                    .show(ui, |ui| {
                        ui.set_width(w - 32.0);
                        ui.style_mut().interaction.selectable_labels = false;
                        ui.label(RichText::new(title).strong().size(15.0));
                        ui.label(RichText::new(sub).small().color(chrome::Palette::WEAK));
                    })
                    .response
                    .interact(egui::Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if resp.clicked() {
                    if primary {
                        self.open_create(ctx);
                    } else {
                        self.pick_package(ctx);
                    }
                }
            }
        });
        ui.add_space(14.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("Tip: drop a .vcraft package or a VM folder onto the window to add it.").small().color(chrome::Palette::WEAK));
        });
    }

    fn settings_action(&mut self, ctx: &egui::Context, vm: &VmBundle, action: SettingsAction) {
        match action {
            SettingsAction::Save(cfg) => {
                // Only what the dialog changed goes onto the config as it is on
                // disk now (group dragged in the list, `set` from the CLI, ...).
                let cfg = match (self.settings.get(&vm.root), VmBundle::open(&vm.root)) {
                    (Some(s), Ok(disk)) => vc_core::config::merge_edits(s.original(), &cfg, &disk.config).unwrap_or(cfg),
                    _ => cfg,
                };
                if let Some(problem) = cfg.vnc.problem() {
                    return self.toast(problem, true);
                }
                let mut b = vm.clone();
                b.config = cfg.clone();
                match b.save() {
                    Ok(()) => {
                        if let Some(s) = self.settings.get_mut(&vm.root) {
                            s.saved(cfg);
                        }
                        if let Some(g) = &b.config.group {
                            let _ = self.lib.add_group(g);
                        }
                        self.reload();
                        self.toast("Settings saved", false);
                        self.sync_autostart();
                    }
                    Err(e) => self.toast(format!("{e:#}"), true),
                }
            }
            SettingsAction::AddDisk { size_gib, format } => {
                if self.settings.get(&vm.root).is_some_and(|s| s.is_dirty()) {
                    return self.toast("Please save or discard your changes first", true);
                }
                let mut b = vm.clone();
                let backends = self.backends.clone();
                self.spawn(ctx, "Create disk", move |_| {
                    let rel = b.next_disk_path(format);
                    backends.create_disk(&b.resolve(&rel), format, size_gib << 30)?;
                    let interface = b.config.default_disk_interface();
                    b.config.disks.push(vc_core::Disk { file: rel.clone(), format, interface, readonly: false, cdrom: false, limit: Default::default() });
                    b.save()?;
                    Ok(JobDone::Message(format!("Disk {} ({size_gib} GiB) added", rel.display())))
                });
                self.settings.remove(&vm.root);
            }
            SettingsAction::Tpm(action) => {
                self.tpm = Some(Box::new(tpm_dialog::TpmDialog::new(vm.clone(), action, self.lib.is_portable())));
            }
            SettingsAction::DiskTool { index, op } => {
                let mut b = vm.clone();
                self.spawn(ctx, op.title(), move |p| {
                    let message = vc_core::disktools::run(&mut b, index, &op, &mut |done, total| p.set(done, total))?;
                    Ok(JobDone::Message(message))
                });
                self.settings.remove(&vm.root);
            }
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        if self.images.poll(&self.lib) {
            if let Some(d) = &mut self.create {
                d.set_lists(self.images.current.clone());
            }
            if let Some(d) = &mut self.cloud {
                d.set_lists(&self.images.current);
            }
            // Lists that were added meanwhile.
            self.images.update(ctx, &self.lib, false);
        }
        if let Some(dialog) = &mut self.images_dialog {
            if !dialog.show(ctx, &mut self.lib, &mut self.images) {
                self.images_dialog = None;
            }
        }
        if let Some(dialog) = &mut self.create {
            match dialog.show(ctx) {
                Some(create::Outcome::Create(req)) => {
                    self.create = None;
                    let backends = self.backends.clone();
                    let name = req.name.clone();
                    self.spawn(ctx, format!("Create “{name}”"), move |_| {
                        let (root, note) = create::execute(&req, &backends)?;
                        let message = match note {
                            Some(note) => format!("VM “{name}” created. {note}"),
                            None => format!("VM “{name}” created"),
                        };
                        Ok(JobDone::Register { root, message })
                    });
                }
                Some(create::Outcome::Download(d)) => {
                    let name = d.entry.name.clone();
                    let target = d.dir.join(&d.resolved.file);
                    let (progress, cancel) = (d.progress.clone(), d.cancel.clone());
                    let flag = cancel.clone();
                    self.jobs.push(Job::spawn_with(ctx, format!("Download {name}"), progress, Some(cancel), Some(target), move |p| {
                        let path = vc_core::catalog::download_resolved(&d.resolved, &d.dir, flag.as_atomic(), &mut |done, total| p.set(done, total))?;
                        Ok(JobDone::Message(format!("{name} downloaded: {}", path.display())))
                    }));
                }
                Some(create::Outcome::Cancel) => self.create = None,
                None => {}
            }
        }

        if let Some(dialog) = &mut self.cloud {
            match dialog.show(ctx) {
                Some(cloud_dialog::Outcome::Create(req)) => {
                    self.cloud = None;
                    let req = *req;
                    let name = req.vm.name.clone();
                    let cancel = jobs::CancelFlag::default();
                    let flag = cancel.clone();
                    let progress = jobs::Progress::default();
                    self.jobs.push(Job::spawn_with(ctx, format!("Create “{name}” from a cloud image"), progress, Some(cancel), None, move |p| {
                        let image = vc_core::cloudimg::fetch(&req.entry, &req.cache, flag.as_atomic(), &mut |d, t| p.set(d, t))?;
                        p.set(0, 0);
                        let bundle = vc_core::cloudimg::create_vm(&req.vm, &image, &mut |d, t| p.set(d, t))?;
                        Ok(JobDone::Register { root: bundle.root.clone(), message: format!("VM “{name}” created; the first boot configures it") })
                    }));
                }
                Some(cloud_dialog::Outcome::Cancel) => self.cloud = None,
                None => {}
            }
        }

        if let Some(dialog) = &mut self.clone {
            match dialog.show(ctx) {
                Some(clone_dialog::Outcome::Clone(req)) => {
                    self.clone = None;
                    let dest = self.lib.vm_dir();
                    self.spawn(ctx, format!("Clone “{}”", req.source.config.name), move |p| {
                        let c = vc_core::clone::clone_vm(&req.source, &req.name, req.mode, &dest, &mut |d, t| p.set(d, t))?;
                        Ok(JobDone::Register { root: c.root.clone(), message: format!("“{}” cloned", c.config.name) })
                    });
                }
                Some(clone_dialog::Outcome::Cancel) => self.clone = None,
                None => {}
            }
        }

        if let Some(dialog) = &mut self.tpm {
            match dialog.show(ctx) {
                Some(tpm_dialog::Outcome::Go(req)) => {
                    self.tpm = None;
                    if req.action == tpm_dialog::Action::Start {
                        self.start_vm_with(ctx, req.vm, req.current);
                    } else {
                        self.spawn(ctx, format!("TPM of “{}”", req.vm.config.name), move |_| match req.run() {
                            Ok(message) => Ok(JobDone::Message(message)),
                            Err(e) => req.retry(&e).map(JobDone::AskTpm).ok_or(e),
                        });
                    }
                }
                Some(tpm_dialog::Outcome::Cancel) => self.tpm = None,
                None => {}
            }
        }

        self.group_dialog_ui(ctx);

        if let Some(confirm) = &mut self.confirm {
            let mut close = false;
            let mut act = false;
            let (title, action, danger) = match confirm {
                Confirm::Remove { delete_files: true, .. } => ("Delete virtual machine", "Delete permanently", true),
                Confirm::Remove { .. } => ("Remove from library", "Remove", false),
                Confirm::PowerOff { .. } => ("Power off", "Power off", true),
                Confirm::RestoreSnapshot { .. } => ("Restore snapshot", "Restore", true),
                Confirm::DeleteSnapshot { .. } => ("Delete snapshot", "Delete", true),
            };
            let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
            let resp = egui::Modal::new(egui::Id::new("confirm")).frame(frame).show(ctx, |ui| {
                ui.set_width(420.0);
                ui.label(RichText::new(title).size(17.0).strong());
                ui.add_space(6.0);
                match confirm {
                    Confirm::Remove { name, delete_files, .. } => {
                        ui.label(format!("Remove “{name}” from the library? The files stay on disk unless you choose otherwise."));
                        ui.add_space(4.0);
                        ui.checkbox(delete_files, "Also permanently delete all its files, disks included");
                    }
                    Confirm::PowerOff { name, .. } => {
                        ui.label(format!("Power off “{name}” immediately? Unsaved data in the guest will be lost."));
                    }
                    Confirm::RestoreSnapshot { name, .. } => {
                        ui.label(format!(
                            "Return to snapshot “{name}”? Changes since the last snapshot of the current state are lost."
                        ));
                    }
                    Confirm::DeleteSnapshot { name, .. } => {
                        ui.label(format!("Delete snapshot “{name}”? All other states stay as they are."));
                    }
                }
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let button = if danger { chrome::danger_button(action) } else { chrome::primary_button(action) };
                    if ui.add(button.min_size(egui::vec2(100.0, 30.0))).clicked() {
                        act = true;
                        close = true;
                    }
                    if ui.add(egui::Button::new("Cancel").min_size(egui::vec2(90.0, 30.0))).clicked() {
                        close = true;
                    }
                });
            });
            if resp.should_close() {
                close = true;
            }
            if act {
                match self.confirm.take().unwrap() {
                    Confirm::Remove { root, name, delete_files } => {
                        let result = self.lib.remove_vm(&root, delete_files);
                        match result {
                            Ok(()) => self.toast(format!("“{name}” removed"), false),
                            Err(e) => self.toast(format!("{e:#}"), true),
                        }
                        self.consoles.remove(&root);
                        self.settings.remove(&root);
                        self.reload();
                        self.selected = self.vms.first().map(|v| v.path.clone());
                    }
                    Confirm::PowerOff { root, .. } => {
                        if let Ok(vm) = VmBundle::open(&root) {
                            self.simple_action(ctx, vm, "Power off", runtime::power_off, "powered off");
                        }
                    }
                    Confirm::RestoreSnapshot { root, id, name } => {
                        self.spawn(ctx, format!("Restore “{name}”"), move |_| {
                            snapshot::restore(&VmBundle::open(&root)?, id)?;
                            Ok(JobDone::Message(format!("Back at snapshot “{name}”")))
                        });
                    }
                    Confirm::DeleteSnapshot { root, id, name } => {
                        self.spawn(ctx, format!("Delete snapshot “{name}”"), move |_| {
                            snapshot::delete(&VmBundle::open(&root)?, id)?;
                            Ok(JobDone::Message(format!("Snapshot “{name}” deleted")))
                        });
                    }
                }
            } else if close {
                self.confirm = None;
            }
        }

        if self.show_host {
            let mut open = true;
            egui::Window::new("Host & hypervisor").open(&mut open).default_width(520.0).show(ctx, |ui| {
                ui.label(format!("VirtualCraft {}", vc_core::VERSION));
                ui.label(format!(
                    "Library: {}{}",
                    self.lib.base_dir().display(),
                    if self.lib.is_portable() { " (portable)" } else { "" }
                ));
                ui.label(format!("VM directory: {}", self.lib.vm_dir().display()));
                ui.separator();
                for b in self.backends.all() {
                    let info = b.info();
                    ui.horizontal(|ui| {
                        let (t, c) = if info.ready { ("ready", Color32::from_rgb(80, 180, 100)) } else { ("unavailable", Color32::from_rgb(220, 120, 60)) };
                        ui.label(RichText::new(&info.name).strong());
                        ui.label(RichText::new(t).color(c));
                    });
                    if let Some(v) = &info.version {
                        ui.label(RichText::new(v).weak());
                    }
                    ui.label(RichText::new(&info.detail).weak());
                    for a in &info.accelerators {
                        ui.label(format!("  {} {} – {}", if a.available { "✔" } else { "✖" }, a.name, a.detail));
                    }
                    ui.add_space(6.0);
                }
            });
            self.show_host = open;
        }
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if self.jobs.is_empty() {
                    let running = self.vms.iter().filter(|v| v.bundle.as_ref().is_ok_and(|b| self.poller.state(&b.root).is_active())).count();
                    ui.label(RichText::new(format!("{} VMs · {} active", self.vms.len(), running)).weak());
                }
                for j in &self.jobs {
                    ui.spinner();
                    ui.label(&j.title);
                    if let Some(f) = j.progress.fraction() {
                        ui.add(egui::ProgressBar::new(f).desired_width(160.0).show_percentage());
                    }
                    if let Some(c) = &j.cancel {
                        let cancelling = c.is_cancelled();
                        let label = if cancelling { "Cancelling …" } else { "Cancel" };
                        if ui.add_enabled(!cancelling, egui::Button::new(label).small()).clicked() {
                            c.cancel();
                        }
                    }
                    ui.separator();
                }
                if let Some(text) = self.display.as_ref().and_then(|d| d.drop_progress()) {
                    ui.spinner();
                    ui.label(text);
                }
            });
        });
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.toasts.retain(|t| t.until > now);
        if self.toasts.is_empty() {
            return;
        }
        let mut dismiss = None;
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -40.0])
            .show(ctx, |ui| {
                for (i, t) in self.toasts.iter().enumerate() {
                    let fill = if t.error { Color32::from_rgb(120, 40, 40) } else { Color32::from_rgb(40, 80, 60) };
                    let r = egui::Frame::new()
                        .fill(fill)
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_max_width(420.0);
                            ui.label(RichText::new(&t.text).color(Color32::WHITE));
                        })
                        .response
                        .interact(egui::Sense::click());
                    if r.clicked() {
                        dismiss = Some(i);
                    }
                    ui.add_space(4.0);
                }
            });
        if let Some(i) = dismiss {
            self.toasts.remove(i);
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl App {
    /// Switches full screen (only the VM display) on or off.
    fn set_fullscreen(&mut self, ctx: &egui::Context, on: bool) {
        if self.fullscreen == on {
            return;
        }
        self.fullscreen = on;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(on));
        if on {
            self.toast(format!("Full screen – press {} to exit", display::FULLSCREEN_HOTKEY), false);
        }
    }

    /// Full screen: the display alone, on black.
    fn fullscreen_ui(&mut self, ctx: &egui::Context) {
        let vm = self.selected_bundle();
        let active = vm.as_ref().is_some_and(|vm| self.poller.state(&vm.root).is_active());
        let (Some(vm), true) = (vm, active) else {
            // The VM stopped: back to the normal window.
            self.set_fullscreen(ctx, false);
            return;
        };
        let frame = egui::Frame::new().fill(Color32::BLACK);
        egui::CentralPanel::default().frame(frame).show(ctx, |ui| {
            if self.display.as_ref().is_some_and(|d| d.root != vm.root) {
                self.display = None;
            }
            let d = self.display.get_or_insert_with(|| DisplayView::new(ctx, &vm));
            d.fullscreen = true;
            d.ui(ui);
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_jobs();
        if let Some((text, error)) = self.display.as_mut().and_then(|d| d.take_notice()) {
            self.toast(text, error);
        }
        self.handle_dropped_files(ctx);
        if self.fullscreen && ctx.input(display::fullscreen_hotkey) {
            self.set_fullscreen(ctx, false);
        }
        if self.fullscreen {
            self.fullscreen_ui(ctx);
            self.toasts_ui(ctx);
            return;
        }
        // Shortcuts, unless a dialog is open or the VM display has the keyboard.
        if self.create.is_none() && self.confirm.is_none() && !matches!(self.tab, Tab::Display | Tab::Console) {
            if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::N)) {
                self.open_create(ctx);
            } else if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::O)) {
                self.pick_package(ctx);
            }
        }
        self.title_bar(ctx);
        self.status_bar(ctx);
        self.vm_list(ctx);
        self.central(ctx);
        if let Some(d) = self.display.as_mut() {
            d.fullscreen = false;
            if d.take_fullscreen_request() {
                self.set_fullscreen(ctx, true);
            }
        }
        self.dialogs(ctx);
        self.toasts_ui(ctx);
        chrome::frame_and_resize(ctx);
        if !self.jobs.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

/// Tabs as text with an accent underline under the current one.
fn tab_bar(ui: &mut egui::Ui, current: &mut Tab, tabs: &[(Tab, String)]) {
    let line_y = ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (tab, label) in tabs {
            let selected = *current == *tab;
            let text = RichText::new(label).size(14.0).color(if selected { chrome::Palette::TEXT } else { chrome::Palette::WEAK });
            let resp = ui.add(egui::Button::new(text).frame(false).min_size(egui::vec2(0.0, 30.0)));
            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let r = resp.rect.expand2(egui::vec2(6.0, 0.0));
            if selected {
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(egui::pos2(r.min.x, r.max.y - 1.0), egui::pos2(r.max.x, r.max.y + 2.0)),
                    1.5,
                    chrome::Palette::ACCENT,
                );
            } else if resp.hovered() {
                ui.painter().hline(r.x_range(), r.max.y + 1.0, egui::Stroke::new(2.0_f32, chrome::Palette::BORDER));
            }
            if resp.clicked() {
                *current = *tab;
            }
            ui.add_space(12.0);
        }
    })
    .response
    .rect
    .max
    .y;
    let x = ui.max_rect().x_range();
    ui.painter().hline(x, line_y + 3.0,egui::Stroke::new(1.0_f32, chrome::Palette::BORDER));
}

/// The state as a small colored pill.
fn state_chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.15))
        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.6)))
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(9, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).small().strong());
        });
}

/// A titled card; `accent` colors a dot in front of the title.
fn card(ui: &mut egui::Ui, title: &str, accent: Option<Color32>, add: impl FnOnce(&mut egui::Ui)) {
    chrome::card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            if let Some(c) = accent {
                let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 4.5, c);
            }
            ui.label(RichText::new(title).strong().size(14.0));
        });
        ui.add_space(4.0);
        add(ui);
    });
}

/// Two columns of label and value; long values are cut (full text on hover).
fn kv_grid(ui: &mut egui::Ui, id: &str, rows: Vec<(&str, String)>) {
    egui::Grid::new(id).num_columns(2).spacing([16.0, 5.0]).show(ui, |ui| {
        for (k, v) in rows {
            ui.label(RichText::new(k).color(chrome::Palette::WEAK));
            ui.add(egui::Label::new(v).truncate());
            ui.end_row();
        }
    });
}

/// A colored line of information above the content.
fn banner(ui: &mut egui::Ui, color: Color32, icon: &str, text: &str) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.5)))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.label(RichText::new(icon).color(color));
                ui.add(egui::Label::new(text).wrap());
            });
        });
    ui.add_space(6.0);
}

/// What a click in the VM list asks for (applied after the list is drawn).
enum ListAction {
    New,
    Select(PathBuf),
    Tab(PathBuf, Tab),
    Show(PathBuf),
    Start(VmBundle),
    Shutdown(VmBundle),
    PowerOff(VmBundle),
    Export(VmBundle),
    Clone(VmBundle),
    /// Template mode on (the VM must be stopped).
    MakeTemplate(VmBundle),
    EndTemplate(VmBundle),
    /// Copy a linked clone's shared data into its own disks.
    MakeFull(VmBundle),
    Remove(VmBundle),
    /// Drop a library entry whose bundle is gone.
    Forget(PathBuf),
    /// Put the VM at this path into a group (`None`: out of any group).
    MoveToGroup(PathBuf, Option<String>),
    /// Ask for a group name; with a VM path, the VM moves into the new group.
    NewGroup(Option<PathBuf>),
    RenameGroup(String),
    DeleteGroup(String),
    ToggleGroup(String),
}

/// Drag-and-drop payload: a VM of the list on its way to a group header.
struct DraggedVm {
    path: PathBuf,
    name: String,
}

/// A name prompt for groups (new group, optionally for a VM, or rename).
struct GroupDialog {
    /// `Some(old name)`: renaming; otherwise a new group.
    rename: Option<String>,
    /// VM that moves into the new group.
    vm: Option<PathBuf>,
    name: String,
}

fn entry_group(e: &VmEntry) -> Option<&str> {
    e.bundle.as_ref().ok()?.config.group.as_deref()
}

/// Search of the VM list: name, tags and group (see `VmConfig::matches_query`).
fn list_matches(e: &VmEntry, query: &str) -> bool {
    match &e.bundle {
        Ok(b) => b.config.matches_query(query),
        Err(_) => {
            let name = e.path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            query.to_lowercase().split_whitespace().all(|w| name.contains(w))
        }
    }
}

/// Header of a group in the VM list: fold arrow, name and number of VMs.
/// Also the drop target for dragged VMs.
fn group_header(ui: &mut egui::Ui, name: &str, count: usize, collapsed: bool, foldable: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 28.0), if foldable { egui::Sense::click() } else { egui::Sense::hover() });
    let dropping = resp.dnd_hover_payload::<DraggedVm>().is_some();
    let p = ui.painter();
    if dropping {
        p.rect_filled(rect, 6.0, chrome::Palette::ACCENT.gamma_multiply(0.25));
        p.rect_stroke(rect, 6.0, egui::Stroke::new(1.0_f32, chrome::Palette::ACCENT), egui::StrokeKind::Inside);
    } else if resp.hovered() && foldable {
        p.rect_filled(rect, 6.0, Color32::from_white_alpha(8));
    }
    let c = egui::pos2(rect.min.x + 14.0, rect.center().y);
    let color = chrome::Palette::WEAK;
    let tri = if !foldable {
        Vec::new()
    } else if collapsed {
        vec![c + egui::vec2(-2.5, -4.5), c + egui::vec2(-2.5, 4.5), c + egui::vec2(3.5, 0.0)]
    } else {
        vec![c + egui::vec2(-4.5, -2.5), c + egui::vec2(4.5, -2.5), c + egui::vec2(0.0, 3.5)]
    };
    if !tri.is_empty() {
        p.add(egui::Shape::convex_polygon(tri, color, egui::Stroke::NONE));
    }
    let clip = p.with_clip_rect(rect.shrink2(egui::vec2(4.0, 0.0)));
    clip.text(egui::pos2(rect.min.x + 28.0, rect.center().y), egui::Align2::LEFT_CENTER, name, egui::FontId::proportional(13.0), color.gamma_multiply(1.3));
    clip.text(egui::pos2(rect.max.x - 8.0, rect.center().y), egui::Align2::RIGHT_CENTER, count.to_string(), egui::FontId::proportional(12.0), color);
    resp
}

/// One entry of the VM list: status, name and a line of details.
fn vm_row(ui: &mut egui::Ui, e: &VmEntry, name: &str, state: Option<&VmState>, crashed: bool, selected: bool, unsaved: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 50.0), egui::Sense::click_and_drag());
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, 8.0, chrome::Palette::ACCENT.gamma_multiply(0.22));
        let bar = egui::Rect::from_min_size(rect.min + egui::vec2(0.0, 12.0), egui::vec2(3.0, rect.height() - 24.0));
        p.rect_filled(bar, 2.0, chrome::Palette::ACCENT);
    } else if resp.hovered() {
        p.rect_filled(rect, 8.0, Color32::from_white_alpha(8));
    }
    let (filled, mut color) = state_color(state);
    let crashed = crashed && state.is_some_and(|s| s.is_active());
    if crashed {
        color = CRASH_COLOR;
    }
    let dot = egui::pos2(rect.min.x + 20.0, rect.center().y);
    if filled {
        p.circle_filled(dot, 5.5, color);
        if matches!(state, Some(VmState::Running)) {
            p.circle_stroke(dot, 8.5, egui::Stroke::new(1.0_f32, color.gamma_multiply(0.4)));
        }
    } else {
        p.circle_stroke(dot, 5.0, egui::Stroke::new(1.5_f32, color));
    }
    let x = rect.min.x + 38.0;
    let clip = p.with_clip_rect(rect.shrink2(egui::vec2(4.0, 0.0)));
    let mut title = name.to_string();
    if unsaved {
        title.push_str("  •");
    }
    clip.text(egui::pos2(x, rect.center().y - 9.0), egui::Align2::LEFT_CENTER, title, egui::FontId::proportional(14.5), chrome::Palette::TEXT);
    let (sub, sub_color) = match (&e.bundle, state) {
        (Err(_), _) => ("Bundle not found".to_string(), Color32::from_rgb(220, 120, 60)),
        (Ok(_), Some(s)) if crashed => (format!("Guest crashed · {}", s.label()), color),
        (Ok(_), Some(s)) if s.is_active() => (s.label(), color),
        (Ok(b), _) => {
            let tags: String = b.config.tags.iter().map(|t| format!(" #{t}")).collect();
            (
                format!("{} · {} vCPU · {}{tags}", b.config.os.label(), b.config.hardware.cpus, format_size(b.config.hardware.memory_mib << 20)),
                chrome::Palette::WEAK,
            )
        }
    };
    clip.text(egui::pos2(x, rect.center().y + 10.0), egui::Align2::LEFT_CENTER, sub, egui::FontId::proportional(12.0), sub_color);
    resp
}

const CRASH_COLOR: Color32 = Color32::from_rgb(220, 80, 80);

/// Color and fill of the status dot.
fn state_color(state: Option<&VmState>) -> (bool, Color32) {
    match state {
        Some(VmState::Running) => (true, Color32::from_rgb(80, 190, 100)),
        Some(VmState::Starting) => (true, Color32::from_rgb(90, 160, 230)),
        Some(VmState::Paused) => (true, Color32::from_rgb(230, 180, 60)),
        Some(VmState::Error(_)) | Some(VmState::Unknown(_)) => (true, Color32::from_rgb(220, 80, 80)),
        Some(VmState::Stopped) => (false, Color32::from_gray(140)),
        None => (true, Color32::from_gray(90)),
    }
}

fn chrono_local() -> chrono::Local {
    chrono::Local
}

fn open_in_file_manager(path: &Path) {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(program).arg(path).spawn();
}
