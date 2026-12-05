//! VirtualCraft – VM management GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chrome;
mod console;
mod create;
mod display;
#[cfg(windows)]
mod gpu_view;
#[cfg(not(windows))]
#[path = "gpu_view_stub.rs"]
mod gpu_view;
mod jobs;
mod keymap;
mod settings;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use vc_backends::Backends;
use vc_core::package::{self, PackOptions, PACKAGE_EXTENSION};
use vc_core::snapshot;
use vc_core::units::format_size;
use vc_core::{runtime, BackendKind, Library, StartOptions, VmBundle, VmState};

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
            .with_min_inner_size([900.0, 560.0])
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
}

impl StatusPoller {
    fn new(ctx: &egui::Context) -> Self {
        let bundles: Arc<Mutex<Vec<VmBundle>>> = Arc::default();
        let states: Arc<Mutex<HashMap<PathBuf, VmState>>> = Arc::default();
        let (b, s, ctx) = (bundles.clone(), states.clone(), ctx.clone());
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
            }
            if changed {
                ctx.request_repaint();
            }
            std::thread::sleep(Duration::from_millis(1000));
        });
        StatusPoller { bundles, states }
    }

    fn set_bundles(&self, list: Vec<VmBundle>) {
        *self.bundles.lock().unwrap() = list;
    }

    fn state(&self, root: &Path) -> VmState {
        self.states.lock().unwrap().get(root).cloned().unwrap_or(VmState::Stopped)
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
    settings: Option<SettingsEditor>,
    display: Option<DisplayView>,
    consoles: HashMap<PathBuf, ConsoleView>,
    jobs: Vec<Job>,
    toasts: Vec<Toast>,
    /// Only the VM display, on the whole screen.
    fullscreen: bool,
    confirm: Option<Confirm>,
    show_host: bool,
    filter: String,
    snapshot_name: String,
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
        let backends = Arc::new(Backends::new(&lib));
        let mut app = App {
            lib,
            backends,
            vms: Vec::new(),
            selected: None,
            tab: Tab::Overview,
            poller: StatusPoller::new(&cc.egui_ctx),
            create: None,
            settings: None,
            display: None,
            consoles: HashMap::new(),
            jobs: Vec::new(),
            toasts: Vec::new(),
            fullscreen: false,
            confirm: None,
            show_host: false,
            filter: String::new(),
            snapshot_name: String::new(),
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
                finished.push((j.title.clone(), r));
                false
            }
            None => true,
        });
        for (title, result) in finished {
            match result {
                Ok(JobDone::Message(m)) => self.toast(m, false),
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

    fn start_vm(&mut self, ctx: &egui::Context, vm: VmBundle, window: bool) {
        let backends = self.backends.clone();
        let name = vm.config.name.clone();
        self.spawn(ctx, format!("Start “{name}”"), move |_| {
            let kind = backends.start(&vm, &StartOptions { window })?;
            Ok(JobDone::Message(format!("“{name}” started ({})", kind.label())))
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
                message: format!("“{}” imported", r.bundle.config.name),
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
        for p in dropped {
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
        chrome::title_bar(
            ctx,
            "VirtualCraft",
            |ui| self.menus(ui, ctx),
            |ui| {
                let ready = vc_core::Backend::info(native.as_ref()).ready;
                let (txt, col) = if ready {
                    ("⚡ WHPX native ready", Color32::from_rgb(80, 180, 100))
                } else {
                    ("⚡ WHPX unavailable", Color32::from_rgb(220, 120, 60))
                };
                if ui.add(egui::Label::new(RichText::new(txt).color(col).small()).sense(egui::Sense::click())).clicked() {
                    show_host = true;
                }
            },
        );
        self.show_host |= show_host;
    }

    fn menus(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        {
            egui::menu::bar(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("New VM …").clicked() {
                        self.create = Some(CreateDialog::new(&self.lib.vm_dir()));
                        ui.close_menu();
                    }
                    if ui.button("Open VM bundle (.vcvm) …").clicked() {
                        ui.close_menu();
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            self.open_bundle(&p);
                        }
                    }
                    if ui.button("Import package (.vcraft) …").clicked() {
                        ui.close_menu();
                        if let Some(p) = rfd::FileDialog::new().add_filter("VirtualCraft package", &[PACKAGE_EXTENSION]).pick_file() {
                            self.import_package(ctx, p);
                        }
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
        egui::SidePanel::left("vm-list").resizable(true).default_width(270.0).min_width(220.0).show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("Virtual machines");
            });
            ui.horizontal(|ui| {
                if ui.button("+ New").clicked() {
                    self.create = Some(CreateDialog::new(&self.lib.vm_dir()));
                }
                if ui.button("Import").on_hover_text("Import a .vcraft package (or drag a file into the window)").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("VirtualCraft package", &[PACKAGE_EXTENSION]).pick_file() {
                        self.import_package(ctx, p);
                    }
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("Search …").desired_width(f32::INFINITY));
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if self.vms.is_empty() {
                    ui.add_space(20.0);
                    ui.label(RichText::new("No VMs yet.\nCreate one with “+ New”\nor drag a .vcraft package in.").weak());
                }
                let filter = self.filter.to_lowercase();
                let mut clicked = None;
                for e in &self.vms {
                    let (name, sub, state) = match &e.bundle {
                        Ok(b) => {
                            let st = self.poller.state(&b.root);
                            (
                                b.config.name.clone(),
                                format!("{} · {} vCPU · {}", b.config.os.label(), b.config.hardware.cpus, format_size(b.config.hardware.memory_mib << 20)),
                                Some(st),
                            )
                        }
                        Err(_) => (e.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), "Bundle not found".into(), None),
                    };
                    if !filter.is_empty() && !name.to_lowercase().contains(&filter) {
                        continue;
                    }
                    let selected = self.selected.as_ref() == Some(&e.path);
                    let resp = egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(8, 6))
                        .corner_radius(6.0)
                        .fill(if selected { ui.visuals().selection.bg_fill.gamma_multiply(0.6) } else { Color32::TRANSPARENT })
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                status_dot(ui, state.as_ref(), 16.0);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&name).strong());
                                    ui.label(RichText::new(sub).small().weak());
                                });
                            });
                        })
                        .response
                        .interact(egui::Sense::click());
                    if resp.clicked() {
                        clicked = Some(e.path.clone());
                    }
                }
                if let Some(c) = clicked {
                    if self.selected.as_ref() != Some(&c) {
                        self.selected = Some(c);
                        self.display = None;
                        self.settings = None;
                    }
                }
            });
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, vm: &VmBundle, state: &VmState) {
        let active = state.is_active();
        let running = matches!(state, VmState::Running);
        let paused = matches!(state, VmState::Paused);
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!active, egui::Button::new(RichText::new("▶ Start").strong())).clicked() {
                self.start_vm(ctx, vm.clone(), false);
            }
            if self.backends.select(vm).is_ok_and(|b| b.kind() == BackendKind::Qemu)
                && ui.add_enabled(!active, egui::Button::new("Start with window")).on_hover_text("Also open the QEMU display window").clicked()
            {
                self.start_vm(ctx, vm.clone(), true);
            }
            if ui.add_enabled(running, egui::Button::new("🔌 Shut down")).on_hover_text("Shut the guest down cleanly").clicked() {
                self.simple_action(ctx, vm.clone(), "Shut down", runtime::shutdown, "shutdown requested");
            }
            if ui.add_enabled(active, egui::Button::new("■ Power off")).on_hover_text("Power off immediately (like pulling the plug)").clicked() {
                self.confirm = Some(Confirm::PowerOff { root: vm.root.clone(), name: vm.config.name.clone() });
            }
            if paused {
                if ui.button("▶ Resume").clicked() {
                    self.simple_action(ctx, vm.clone(), "Resume", runtime::resume, "resumed");
                }
            } else if ui.add_enabled(running, egui::Button::new("⏸ Pause")).clicked() {
                self.simple_action(ctx, vm.clone(), "Pause", runtime::pause, "paused");
            }
            if ui.add_enabled(running, egui::Button::new("⟳ Restart")).clicked() {
                self.simple_action(ctx, vm.clone(), "Restart", runtime::reset, "restarted");
            }
            ui.separator();
            if ui.add_enabled(!active, egui::Button::new("📦 Export")).on_hover_text("Save as a portable .vcraft package").clicked() {
                self.export_vm(ctx, vm.clone());
            }
            if ui.button("🗁 Folder").clicked() {
                open_in_file_manager(&vm.root);
            }
            if ui.add_enabled(!active, egui::Button::new("🗑 Remove")).clicked() {
                self.confirm = Some(Confirm::Remove { root: vm.root.clone(), name: vm.config.name.clone(), delete_files: false });
            }
        });
    }

    fn overview(&self, ui: &mut egui::Ui, vm: &VmBundle, state: &VmState) {
        let c = &vm.config;
        egui::Grid::new("overview").num_columns(2).spacing([24.0, 6.0]).striped(true).show(ui, |ui| {
            let mut row = |k: &str, v: String| {
                ui.label(RichText::new(k).weak());
                ui.label(v);
                ui.end_row();
            };
            row("Status", state.label());
            if let Some(s) = runtime::summary(vm) {
                row("Backend (running)", format!("{} – {}", s.backend.label(), s.accelerator));
                row("Process", format!("PID {} since {}", s.pid, s.started.with_timezone(&chrono_local()).format("%H:%M:%S")));
                row("Serial console", s.serial);
                if let Some(v) = s.vnc {
                    row("VNC", v);
                }
            }
            row("Guest OS", c.os.label().into());
            row("CPUs", c.hardware.cpus.to_string());
            row("Memory", format_size(c.hardware.memory_mib << 20));
            row("TPM", if c.hardware.tpm { "TPM 2.0".into() } else { "off".into() });
            row("Display", c.display.mode.label().into());
            row("Backend (setting)", c.backend.kind.label().into());
            match self.backends.select(vm) {
                Ok(b) => row("Will start with", b.info().name),
                Err(e) => row("Will start with", format!("– ({e:#})")),
            }
            if let Some(k) = &c.boot.kernel {
                row("Kernel", k.display().to_string());
            }
            if let Some(i) = &c.boot.initrd {
                row("Initrd", i.display().to_string());
            }
            if !c.boot.cmdline.is_empty() {
                row("Kernel parameters", c.boot.cmdline.clone());
            }
            if let Some(iso) = &c.boot.iso {
                row("ISO image", iso.display().to_string());
            }
            for (i, d) in c.disks.iter().enumerate() {
                let size = std::fs::metadata(vm.resolve(&d.file)).map(|m| format_size(m.len())).unwrap_or_else(|_| "missing!".into());
                let kind = if d.cdrom { "CD/DVD" } else { d.interface.id() };
                row(&format!("Disk {i}"), format!("{} ({}, {kind}, used {size})", d.file.display(), d.format.id()));
            }
            row("Network", c.network.mode.label().into());
            if let Some(tree) = snapshot::load(vm).ok().filter(|t| !t.is_empty()) {
                let current = tree.current.and_then(|id| tree.get(id)).map_or("–".into(), |s| s.name.clone());
                row("Snapshots", format!("{} (current state builds on “{current}”)", tree.snapshots.len()));
            }
            row("Bundle", vm.root.display().to_string());
            row("ID", c.id.to_string());
            row("Created", c.created.with_timezone(&chrono_local()).format("%Y-%m-%d %H:%M").to_string());
        });
        let problems = vm.validate();
        if !problems.is_empty() {
            ui.add_space(8.0);
            for p in problems {
                ui.colored_label(Color32::from_rgb(220, 120, 60), format!("⚠ {p}"));
            }
        }
        for n in self.backends.notes(vm) {
            ui.label(RichText::new(format!("ℹ {n}")).weak());
        }
        if !c.description.is_empty() {
            ui.add_space(8.0);
            ui.label(&c.description);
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
                egui::TextEdit::singleline(&mut self.snapshot_name).hint_text("Name of the new snapshot").desired_width(260.0),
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
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(vm) = self.selected_bundle() else {
                ui.centered_and_justified(|ui| {
                    ui.label(RichText::new("No VM selected").size(18.0).weak());
                });
                return;
            };
            let state = self.poller.state(&vm.root);

            ui.horizontal(|ui| {
                let col = status_dot(ui, Some(&state), 22.0);
                ui.label(RichText::new(&vm.config.name).size(22.0).strong());
                ui.label(RichText::new(state.label()).color(col));
            });
            self.toolbar(ui, ctx, &vm, &state);
            ui.separator();
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (Tab::Overview, "Overview"),
                    (Tab::Display, "Display"),
                    (Tab::Console, "Console"),
                    (Tab::Settings, "Settings"),
                    (Tab::Snapshots, "Snapshots"),
                    (Tab::Logs, "Logs"),
                ] {
                    ui.selectable_value(&mut self.tab, tab, label);
                }
            });
            ui.separator();

            // Display session only while the tab is visible and the VM runs.
            let want_display = self.tab == Tab::Display && state.is_active();
            if !want_display || self.display.as_ref().is_some_and(|d| d.root != vm.root) {
                self.display = None;
            }

            match self.tab {
                Tab::Overview => self.overview(ui, &vm, &state),
                Tab::Display => {
                    if !state.is_active() {
                        ui.add_space(30.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("The VM is powered off.").size(16.0));
                            if ui.button("▶ Start").clicked() {
                                self.start_vm(ctx, vm.clone(), false);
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
                    if self.settings.as_ref().is_none_or(|s| s.root != vm.root) {
                        self.settings = Some(SettingsEditor::new(&vm));
                    }
                    let editor = self.settings.as_mut().unwrap();
                    editor.sync(&vm);
                    if let Some(action) = editor.ui(ui, state.is_active()) {
                        self.settings_action(ctx, &vm, action);
                    }
                }
                Tab::Snapshots => self.snapshots(ui, ctx, &vm, &state),
                Tab::Logs => self.logs(ui, &vm),
            }
        });
    }

    fn settings_action(&mut self, ctx: &egui::Context, vm: &VmBundle, action: SettingsAction) {
        match action {
            SettingsAction::Save(cfg) => {
                let mut b = vm.clone();
                b.config = cfg.clone();
                match b.save() {
                    Ok(()) => {
                        if let Some(s) = &mut self.settings {
                            s.saved(cfg);
                        }
                        self.reload();
                        self.toast("Settings saved", false);
                    }
                    Err(e) => self.toast(format!("{e:#}"), true),
                }
            }
            SettingsAction::AddDisk { size_gib, format } => {
                if self.settings.as_ref().is_some_and(|s| s.is_dirty()) {
                    return self.toast("Please save or discard your changes first", true);
                }
                let mut b = vm.clone();
                let backends = self.backends.clone();
                self.spawn(ctx, "Create disk", move |_| {
                    let rel = b.next_disk_path(format);
                    backends.create_disk(&b.resolve(&rel), format, size_gib << 30)?;
                    let interface = b.config.default_disk_interface();
                    b.config.disks.push(vc_core::Disk { file: rel.clone(), format, interface, readonly: false, cdrom: false });
                    b.save()?;
                    Ok(JobDone::Message(format!("Disk {} ({size_gib} GiB) added", rel.display())))
                });
                self.settings = None;
            }
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        if let Some(dialog) = &mut self.create {
            let mut open = true;
            if let Some(req) = dialog.show(ctx, &mut open) {
                let backends = self.backends.clone();
                let name = req.name.clone();
                self.spawn(ctx, format!("Create “{name}”"), move |_| {
                    let root = create::execute(&req, &backends)?;
                    Ok(JobDone::Register { root, message: format!("VM “{name}” created") })
                });
                open = false;
            }
            if !open {
                self.create = None;
            }
        }

        if let Some(confirm) = &mut self.confirm {
            let mut close = false;
            let mut act = false;
            egui::Window::new("Confirm").collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                match confirm {
                    Confirm::Remove { name, delete_files, .. } => {
                        ui.label(format!("Remove “{name}” from the library?"));
                        ui.checkbox(delete_files, "Also permanently delete all files (disks!)");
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
                ui.horizontal(|ui| {
                    if ui.button("Yes").clicked() {
                        act = true;
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
            if act {
                match self.confirm.take().unwrap() {
                    Confirm::Remove { root, name, delete_files } => {
                        let result = self.lib.remove(&root).and_then(|_| {
                            if delete_files {
                                std::fs::remove_dir_all(&root)?;
                            }
                            Ok(())
                        });
                        match result {
                            Ok(()) => self.toast(format!("“{name}” removed"), false),
                            Err(e) => self.toast(format!("{e:#}"), true),
                        }
                        self.consoles.remove(&root);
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
                    ui.separator();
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
        self.handle_dropped_files(ctx);
        if self.fullscreen && ctx.input(display::fullscreen_hotkey) {
            self.set_fullscreen(ctx, false);
        }
        if self.fullscreen {
            self.fullscreen_ui(ctx);
            self.toasts_ui(ctx);
            return;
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

/// Draws a status dot (the default font has no "●" glyph).
fn status_dot(ui: &mut egui::Ui, state: Option<&VmState>, diameter: f32) -> Color32 {
    let (filled, color) = state_color(state);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(diameter, diameter), egui::Sense::hover());
    let r = diameter * 0.38;
    if filled {
        ui.painter().circle_filled(rect.center(), r, color);
    } else {
        ui.painter().circle_stroke(rect.center(), r, egui::Stroke::new(1.5_f32, color));
    }
    color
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
