//! Live display preview with keyboard/mouse input forwarding.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};

use anyhow::Context as _;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Event, Modifiers, PointerButton, Rect, RichText, Sense, Vec2};
use vc_core::{runtime, CursorState, FrameUpdate, GpuFrame, InputEvent, MouseButton, Rect as Area, VmBundle};

use crate::chrome;
use crate::gpu_view::GpuView;
use crate::keymap;

/// The guest picture as the worker keeps it, plus what the view has not
/// uploaded yet.
#[derive(Default)]
struct Shared {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    /// Changed since the last upload.
    dirty: Option<Area>,
    resized: bool,
    error: Option<String>,
    /// The picture is in this shared GPU texture (instead of `rgba`).
    gpu: Option<GpuFrame>,
    /// The cursor (drawn by the view with GPU frames); a new image waits in `cursor_image`.
    cursor: Option<CursorState>,
    cursor_image: Option<CursorState>,
    /// The guest does not use this monitor (an empty picture).
    inactive: bool,
}

impl Shared {
    fn apply(&mut self, u: FrameUpdate) {
        self.inactive = u.width == 0 || u.height == 0;
        if self.inactive {
            (self.width, self.height, self.rgba, self.gpu, self.dirty, self.error) = (0, 0, Vec::new(), None, None, None);
            return;
        }
        if let Some(gpu) = u.gpu {
            (self.width, self.height) = (u.width, u.height);
            self.gpu = Some(gpu);
            self.rgba = Vec::new();
            self.dirty = None;
            self.error = None;
            return;
        }
        self.gpu = None;
        if (u.width, u.height) != (self.width, self.height) || self.rgba.is_empty() {
            self.width = u.width;
            self.height = u.height;
            self.rgba = vec![0; u.width as usize * u.height as usize * 4];
            self.resized = true;
        }
        let stride = self.width as usize * 4;
        let row = u.rect.w as usize * 4;
        for (i, src) in u.rgba.chunks_exact(row.max(1)).take(u.rect.h as usize).enumerate() {
            let off = (u.rect.y as usize + i) * stride + u.rect.x as usize * 4;
            self.rgba[off..off + row].copy_from_slice(src);
        }
        self.dirty = Some(self.dirty.map_or(u.rect, |d| d.union(&u.rect)));
        self.error = None;
    }

    fn has_picture(&self) -> bool {
        !self.rgba.is_empty() || self.gpu.is_some()
    }

    fn apply_cursor(&mut self, c: CursorState) {
        if !c.rgba.is_empty() {
            self.cursor_image = Some(c.clone());
        }
        self.cursor = Some(CursorState { rgba: Vec::new(), ..c });
    }

    /// Takes the pending change as (whole picture?, position, image).
    fn take_upload(&mut self) -> Option<(bool, [usize; 2], egui::ColorImage)> {
        if self.rgba.is_empty() {
            return None;
        }
        let full = Area::full(self.width, self.height);
        let rect = if std::mem::take(&mut self.resized) {
            self.dirty = None;
            full
        } else {
            self.dirty.take()?
        };
        let stride = self.width as usize * 4;
        let mut px = Vec::with_capacity(rect.w as usize * rect.h as usize * 4);
        for y in rect.y..rect.y + rect.h {
            let off = y as usize * stride + rect.x as usize * 4;
            px.extend_from_slice(&self.rgba[off..off + rect.w as usize * 4]);
        }
        let img = egui::ColorImage::from_rgba_unmultiplied([rect.w as usize, rect.h as usize], &px);
        Some((rect == full, [rect.x as usize, rect.y as usize], img))
    }
}

/// Requests from the view to the worker.
enum Msg {
    Input(Vec<InputEvent>),
    Resize(u32, u32),
    /// Whether the view can show shared GPU textures.
    GpuCapable(bool),
}

/// Leaves full screen (shown when entering it). Ctrl+Alt+Enter as in VMware;
/// it is not passed to the guest.
pub const FULLSCREEN_HOTKEY: &str = "Ctrl+Alt+Enter";

/// Whether the input of this frame holds the full-screen hotkey.
pub fn fullscreen_hotkey(i: &egui::InputState) -> bool {
    i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::Enter)
}

/// What one frame draws.
struct Picture {
    gpu_frame: Option<GpuFrame>,
    cursor: Option<CursorState>,
    tex_id: Option<egui::TextureId>,
    scale: f32,
}

/// How long the window size must stay unchanged before the guest is asked to follow.
const RESIZE_DELAY: Duration = Duration::from_millis(300);

/// How the picture is scaled in the window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Zoom {
    Fit,
    /// One guest pixel per screen pixel.
    X1,
    X2,
}

/// View settings per VM (by bundle path), kept while the app runs.
static PREFS: LazyLock<Mutex<HashMap<PathBuf, (Zoom, bool)>>> = LazyLock::new(Default::default);

/// What a toolbar job reports back.
enum Done {
    Notice(String, bool),
    Clipboard(egui::ColorImage),
    /// The ISO now in the drive.
    Iso(Option<PathBuf>),
    /// Progress or result of files dropped into the VM.
    Drop(crate::filedrop::Report),
}

/// Pictures\VirtualCraft (home directory as the fallback).
fn screenshot_dir() -> PathBuf {
    let dirs = directories::UserDirs::new();
    let base = dirs.as_ref().and_then(|d| d.picture_dir().map(PathBuf::from)).or_else(|| dirs.as_ref().map(|d| d.home_dir().to_path_buf()));
    base.unwrap_or_else(|| PathBuf::from(".")).join("VirtualCraft")
}

/// One monitor of the VM: its session worker, picture and size requests.
struct ScreenView {
    shared: Arc<Mutex<Shared>>,
    input: Sender<Msg>,
    texture: Option<egui::TextureHandle>,
    cursor_texture: Option<egui::TextureHandle>,
    /// Display area size (pixels) and since when it is unchanged; the size last requested.
    area: Option<((u32, u32), Instant)>,
    requested: Option<(u32, u32)>,
}

impl ScreenView {
    fn new(ctx: &egui::Context, vm: &VmBundle, screen: usize, stop: &Arc<AtomicBool>) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = mpsc::channel();
        let worker = Worker {
            vm: vm.clone(),
            screen,
            shared: shared.clone(),
            stop: stop.clone(),
            input: rx,
            ctx: ctx.clone(),
            // Only the first monitor can come as a shared GPU texture.
            gpu_capable: (screen > 0).then_some(false),
        };
        std::thread::spawn(move || worker.run());
        ScreenView { shared, input: tx, texture: None, cursor_texture: None, area: None, requested: None }
    }

    /// Uploads what the worker received; returns the picture size, error,
    /// GPU frame, cursor and whether the guest leaves this monitor unused.
    fn refresh(&mut self, ctx: &egui::Context, index: usize) -> (Option<(u32, u32)>, Option<String>, Option<GpuFrame>, Option<CursorState>, bool) {
        let (upload, size, error, gpu_frame, cursor, cursor_image, inactive) = {
            let mut s = self.shared.lock().unwrap();
            if self.texture.is_none() && !s.rgba.is_empty() {
                s.resized = true;
            }
            let size = s.has_picture().then_some((s.width, s.height));
            (s.take_upload(), size, s.error.clone(), s.gpu.clone(), s.cursor.clone(), s.cursor_image.take(), s.inactive)
        };
        if size.is_none() && (error.is_some() || inactive) {
            self.texture = None;
        }
        if let Some(c) = cursor_image {
            let img = egui::ColorImage::from_rgba_premultiplied([c.width as usize, c.height as usize], &c.rgba);
            self.cursor_texture = Some(ctx.load_texture(format!("vm-cursor-{index}"), img, egui::TextureOptions::NEAREST));
        }
        if let Some((full, pos, img)) = upload {
            match &mut self.texture {
                Some(t) if !full => t.set_partial(pos, img, egui::TextureOptions::LINEAR),
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => self.texture = Some(ctx.load_texture(format!("vm-display-{index}"), img, egui::TextureOptions::LINEAR)),
            }
        }
        (size, error, gpu_frame, cursor, inactive)
    }
}

pub struct DisplayView {
    pub root: PathBuf,
    vm: VmBundle,
    /// Toolbar jobs report here.
    jobs: (Sender<Done>, Receiver<Done>),
    notices: VecDeque<(String, bool)>,
    /// The ISO in the CD/DVD drive.
    iso: Option<PathBuf>,
    usb: crate::usb_menu::UsbMenu,
    /// Only for VMs with microphone input.
    mic: Option<crate::mic::MicButton>,
    /// One per monitor (`display.monitors`); `current` is shown and gets the input.
    screens: Vec<ScreenView>,
    current: usize,
    stop: Arc<AtomicBool>,
    capture: bool,
    mods: Modifiers,
    zoom: Zoom,
    /// Ask the guest to adopt the size of the display area.
    auto_resize: bool,
    /// Shows shared GPU textures (monitor 0); what was last reported to the worker about it.
    gpu: GpuView,
    gpu_reported: Option<bool>,
    /// Set by the app while the window is full screen (no toolbar).
    pub fullscreen: bool,
    fullscreen_request: bool,
    /// Where the picture was last drawn (screen) and in which pass: files
    /// dropped there go into the VM.
    picture: Option<(Rect, u64)>,
    /// Status bar text while files are being dropped into the VM.
    drop_progress: Option<String>,
}

impl DisplayView {
    pub fn new(ctx: &egui::Context, vm: &VmBundle) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let monitors = vm.config.display.effective_monitors() as usize;
        let screens = (0..monitors).map(|i| ScreenView::new(ctx, vm, i, &stop)).collect();
        crate::clipboard::spawn(vm, stop.clone());
        let (zoom, auto_resize) = PREFS.lock().unwrap().get(&vm.root).copied().unwrap_or((Zoom::Fit, true));
        DisplayView {
            root: vm.root.clone(),
            vm: vm.clone(),
            jobs: mpsc::channel(),
            notices: VecDeque::new(),
            iso: vm.config.boot.iso.clone(),
            usb: crate::usb_menu::UsbMenu::new(vm),
            mic: crate::mic::MicButton::new(ctx, vm),
            screens,
            current: 0,
            stop,
            capture: false,
            mods: Modifiers::default(),
            zoom,
            auto_resize,
            gpu: GpuView::new(),
            gpu_reported: None,
            fullscreen: false,
            fullscreen_request: false,
            picture: None,
            drop_progress: None,
        }
    }

    /// Whether files dropped now land on the picture (the pointer position of
    /// a drag from outside is not always known: then the display wins).
    pub fn takes_drop(&self, ctx: &egui::Context) -> bool {
        let Some((rect, pass)) = self.picture else { return false };
        ctx.cumulative_pass_nr() <= pass + 2 && ctx.input(|i| i.pointer.latest_pos()).is_none_or(|p| rect.contains(p))
    }

    /// Status bar text while files are being dropped into the VM.
    pub fn drop_progress(&self) -> Option<&str> {
        self.drop_progress.as_deref()
    }

    /// Sends dropped files into the guest.
    pub fn drop_files(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        let (tx, ctx) = (self.jobs.0.clone(), ctx.clone());
        crate::filedrop::spawn(&self.vm, paths, move |r| {
            let _ = tx.send(Done::Drop(r));
            ctx.request_repaint();
        });
    }

    /// Input goes to the monitor on screen (pointer positions are relative to it).
    fn send(&self, events: Vec<InputEvent>) {
        if !events.is_empty() {
            let _ = self.screens[self.current].input.send(Msg::Input(events));
        }
    }

    /// Asks the guest to give the monitor on screen the size of the display
    /// area once it settles (each monitor follows the area while it is shown).
    fn follow_area(&mut self, ctx: &egui::Context, avail: Vec2, guest: Option<(u32, u32)>) {
        let px = avail * ctx.pixels_per_point();
        let size = ((px.x as u32) & !1, (px.y as u32) & !1);
        if size.0 < 640 || size.1 < 480 {
            return;
        }
        let s = &mut self.screens[self.current];
        match s.area {
            Some((a, _)) if a == size => {}
            _ => s.area = Some((size, Instant::now())),
        }
        let Some((size, since)) = s.area else { return };
        let settled = since.elapsed() >= RESIZE_DELAY;
        if !settled {
            ctx.request_repaint_after(RESIZE_DELAY);
        } else if s.requested != Some(size) && guest != Some(size) {
            let _ = s.input.send(Msg::Resize(size.0, size.1));
            s.requested = Some(size);
        }
    }

    fn key(qcode: &str, down: bool) -> InputEvent {
        InputEvent::Key {
            qcode: qcode.into(),
            down,
        }
    }

    pub fn send_ctrl_alt_del(&self) {
        let mut ev = Vec::new();
        for q in ["ctrl", "alt", "delete"] {
            ev.push(Self::key(q, true));
        }
        for q in ["delete", "alt", "ctrl"] {
            ev.push(Self::key(q, false));
        }
        self.send(ev);
    }

    fn release_capture(&mut self) {
        // Release modifiers the guest still considers pressed.
        let mut ev = Vec::new();
        for (on, q) in [(self.mods.shift, "shift"), (self.mods.ctrl, "ctrl"), (self.mods.alt, "alt")] {
            if on {
                ev.push(Self::key(q, false));
            }
        }
        self.send(ev);
        self.mods = Modifiers::default();
        self.capture = false;
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        // Tell the VM whether this view can show shared GPU textures (once
        // known, and again if drawing them fails later).
        let capable = self.gpu.capable();
        if capable.is_some() && capable != self.gpu_reported {
            if let Some(e) = self.gpu.failure() {
                eprintln!("display: shared GPU textures unavailable: {e}");
            }
            let _ = self.screens[0].input.send(Msg::GpuCapable(capable == Some(true)));
            self.gpu_reported = capable;
        }
        // Every monitor's picture stays current, so switching between them is instant.
        let mut shown = None;
        for (i, screen) in self.screens.iter_mut().enumerate() {
            let state = screen.refresh(ui.ctx(), i);
            if i == self.current {
                shown = Some(state);
            }
        }
        let (size, error, gpu_frame, cursor, inactive) = shown.expect("the current monitor exists");

        self.poll_jobs(ui.ctx());
        // Full screen shows nothing but the picture (fitted to the screen).
        if !self.fullscreen {
            self.toolbar(ui, size);
        }

        // Picture size: the GPU frame's, else the CPU texture's.
        let texture = &self.screens[self.current].texture;
        let picture = match (&gpu_frame, texture, size) {
            (Some(_), _, Some((w, h))) => Some(Vec2::new(w as f32, h as f32)),
            (None, Some(t), _) => Some(t.size_vec2()),
            _ => None,
        };
        let Some(tex_size) = picture else {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| match &error {
                Some(e) => {
                    ui.label(RichText::new("No display available").size(16.0));
                    ui.label(RichText::new(e).weak());
                    ui.label("For VMs without graphics, use the “Console” tab.");
                }
                None if inactive => {
                    ui.label(RichText::new(format!("Monitor {} is not in use", self.current + 1)).size(16.0));
                    ui.label(
                        RichText::new("Linux guests with open-vm-tools switch it on by themselves; otherwise enable it in the guest's display settings.")
                            .weak(),
                    );
                }
                None => {
                    ui.spinner();
                    ui.label("Connecting to the display …");
                }
            });
            return;
        };

        let avail = ui.available_size();
        if self.auto_resize {
            let ctx = ui.ctx().clone();
            self.follow_area(&ctx, avail, size);
        }
        let ppp = ui.ctx().pixels_per_point();
        let scale = match self.zoom {
            _ if self.fullscreen => (avail.x / tex_size.x).min(avail.y / tex_size.y).max(0.1),
            Zoom::Fit => (avail.x / tex_size.x).min(avail.y / tex_size.y).max(0.1),
            Zoom::X1 => 1.0 / ppp,
            Zoom::X2 => 2.0 / ppp,
        };
        let size = tex_size * scale;
        let tex_id = self.screens[self.current].texture.as_ref().map(|t| t.id());
        let picture = Picture { gpu_frame, cursor, tex_id, scale };
        let (rect, response) = if self.fullscreen {
            let rect = Rect::from_center_size(ui.max_rect().center(), size);
            let response = ui.allocate_rect(rect, Sense::click_and_drag());
            self.paint(ui, rect, &picture);
            (rect, response)
        } else {
            let inner = egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());
                self.paint(ui, rect, &picture);
                (rect, response)
            });
            inner.inner
        };

        self.picture = Some((rect, ui.ctx().cumulative_pass_nr()));
        if ui.input(|i| !i.raw.hovered_files.is_empty()) && self.takes_drop(ui.ctx()) {
            ui.painter().rect_filled(rect, 0.0, Color32::from_black_alpha(140));
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, "Drop files to copy them into the VM", egui::FontId::proportional(20.0), Color32::WHITE);
        }
        if response.clicked() && !self.capture {
            self.capture = true;
            return;
        }
        if !self.capture {
            return;
        }
        // Click outside the display releases the capture.
        if ui.input(|i| i.pointer.any_pressed()) && !response.hovered() {
            self.release_capture();
            return;
        }
        self.forward_input(ui, rect);
        if error.is_some() {
            self.release_capture();
        }
    }

    /// Shows monitor `i`: keys held for the old one are released first, and
    /// the new one follows the window size again.
    fn switch_screen(&mut self, i: usize) {
        if self.capture {
            self.release_capture();
        }
        self.current = i.min(self.screens.len() - 1);
        let s = &mut self.screens[self.current];
        (s.area, s.requested) = (None, None);
    }

    /// Whether the user asked for full screen (cleared by reading it).
    pub fn take_fullscreen_request(&mut self) -> bool {
        std::mem::take(&mut self.fullscreen_request)
    }

    /// A message for the app's toast area (cleared by reading it).
    pub fn take_notice(&mut self) -> Option<(String, bool)> {
        if let Some(n) = self.usb.take_notice() {
            self.notices.push_back(n);
        }
        if let Some(n) = self.mic.as_mut().and_then(|m| m.take_notice()) {
            self.notices.push_back(n);
        }
        self.notices.pop_front()
    }

    /// Presses the keys in order and releases them in reverse (a chord).
    fn send_chord(&self, keys: &[&str]) {
        let down = keys.iter().map(|q| Self::key(q, true));
        let up = keys.iter().rev().map(|q| Self::key(q, false));
        self.send(down.chain(up).collect());
    }

    /// Results of the jobs the toolbar started (screenshot, ISO change).
    fn poll_jobs(&mut self, ctx: &egui::Context) {
        while let Ok(done) = self.jobs.1.try_recv() {
            match done {
                Done::Notice(text, error) => self.notices.push_back((text, error)),
                Done::Clipboard(img) => ctx.copy_image(img),
                Done::Iso(iso) => self.iso = iso,
                Done::Drop(crate::filedrop::Report::Progress(text)) => self.drop_progress = text,
                Done::Drop(crate::filedrop::Report::Notice(text, error)) => self.notices.push_back((text, error)),
            }
        }
    }

    fn screenshot(&self, ctx: &egui::Context) {
        let vm = self.vm.clone();
        let screen = self.current;
        let (tx, ctx) = (self.jobs.0.clone(), ctx.clone());
        std::thread::spawn(move || {
            let done = (|| -> anyhow::Result<(PathBuf, Option<egui::ColorImage>)> {
                let dir = screenshot_dir();
                std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
                let stamp = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S");
                let name: String = vm.config.name.chars().map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' }).collect();
                let monitor = if screen > 0 { format!("_monitor{}", screen + 1) } else { String::new() };
                let path = dir.join(format!("{name}_{stamp}{monitor}.png"));
                runtime::screenshot_screen(&vm, screen, &path)?;
                // The clipboard wants pixels: a second dump, decoded here.
                let ppm = vm.runtime_dir().join(format!("shot-{}.ppm", std::process::id()));
                let image = runtime::screenshot_screen(&vm, screen, &ppm)
                    .and_then(|_| Ok(runtime::parse_ppm(&std::fs::read(&ppm)?)?))
                    .ok()
                    .map(|f| egui::ColorImage::from_rgba_unmultiplied([f.width as usize, f.height as usize], &f.rgba));
                let _ = std::fs::remove_file(&ppm);
                Ok((path, image))
            })();
            match done {
                Ok((path, image)) => {
                    let copied = image.is_some();
                    if let Some(img) = image {
                        let _ = tx.send(Done::Clipboard(img));
                    }
                    let note = if copied { ", copied to the clipboard" } else { "" };
                    let _ = tx.send(Done::Notice(format!("Screenshot saved to {}{note}", path.display()), false));
                }
                Err(e) => {
                    let _ = tx.send(Done::Notice(format!("Screenshot failed: {e:#}"), true));
                }
            }
            ctx.request_repaint();
        });
    }

    /// Inserts `iso` into the VM's drive (`None` ejects) in the background.
    fn change_iso(&self, ctx: &egui::Context, iso: Option<PathBuf>) {
        let vm = self.vm.clone();
        let (tx, ctx) = (self.jobs.0.clone(), ctx.clone());
        std::thread::spawn(move || {
            match runtime::change_media(&vm, iso.as_deref()) {
                Ok(text) => {
                    let _ = tx.send(Done::Iso(iso));
                    let _ = tx.send(Done::Notice(text, false));
                }
                Err(e) => {
                    let _ = tx.send(Done::Notice(format!("CD/DVD: {e:#}"), true));
                }
            }
            ctx.request_repaint();
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, size: Option<(u32, u32)>) {
        let ctx = ui.ctx().clone();
        let before = (self.zoom, self.auto_resize);
        // Wraps into a second row in a narrow window.
        ui.horizontal_wrapped(|ui| {
            // Several monitors: one tab each; the one shown gets the input
            // and, with "Resize guest with window", the size of the window.
            if self.screens.len() > 1 {
                for i in 0..self.screens.len() {
                    let selected = i == self.current;
                    let label = RichText::new(format!("Monitor {}", i + 1));
                    let label = if selected { label.strong().color(chrome::Palette::TEXT) } else { label.color(chrome::Palette::WEAK) };
                    let tip = if selected { "Shown now" } else { "Show this monitor of the VM" };
                    if ui.selectable_label(selected, label).on_hover_text(tip).clicked() && !selected {
                        self.switch_screen(i);
                    }
                }
                ui.separator();
            }
            if ui.button("Ctrl+Alt+Del").on_hover_text("Send Ctrl+Alt+Del to the VM").clicked() {
                self.send_ctrl_alt_del();
            }
            ui.menu_button("Keys", |ui| {
                let chord =|ui: &mut egui::Ui, label: &str, keys: &[&str]| {
                    if ui.button(label).clicked() {
                        self.send_chord(keys);
                        ui.close_menu();
                    }
                };
                for (n, f) in ["f1", "f2", "f3", "f4", "f5", "f6", "f7"].into_iter().enumerate() {
                    chord(ui, &format!("Ctrl+Alt+F{}", n + 1), &["ctrl", "alt", f]);
                }
                ui.separator();
                chord(ui, "Alt+Tab", &["alt", "tab"]);
                chord(ui, "Win", &["meta_l"]);
                chord(ui, "Alt+F4", &["alt", "f4"]);
                chord(ui, "PrintScreen", &["print"]);
            })
            .response
            .on_hover_text("Key combinations the host would otherwise keep for itself");
            if ui.button("Screenshot").on_hover_text("Save a PNG to Pictures\\VirtualCraft and copy it to the clipboard").clicked() {
                self.screenshot(&ctx);
            }
            ui.menu_button("View", |ui| {
                for (zoom, label) in [(Zoom::Fit, "Fit to window"), (Zoom::X1, "100 %"), (Zoom::X2, "200 %")] {
                    if ui.radio_value(&mut self.zoom, zoom, label).clicked() {
                        ui.close_menu();
                    }
                }
                ui.separator();
                ui.checkbox(&mut self.auto_resize, "Resize guest with window").on_hover_text(
                    "Asks the guest to use the window size as its resolution (Linux with open-vm-tools on the VMware SVGA adapter)",
                );
            });
            ui.menu_button("CD/DVD", |ui| {
                match &self.iso {
                    Some(p) => ui.label(RichText::new(p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())).strong()),
                    None => ui.label(RichText::new("No disc").weak()),
                };
                if ui.button("Choose ISO …").clicked() {
                    ui.close_menu();
                    let mut dialog = rfd::FileDialog::new().add_filter("Disc image", &["iso", "img"]);
                    if let Some(dir) = self.iso.as_deref().and_then(|p| p.parent()) {
                        dialog = dialog.set_directory(dir);
                    }
                    if let Some(p) = dialog.pick_file() {
                        self.change_iso(&ctx, Some(p));
                    }
                }
                if ui.add_enabled(self.iso.is_some(), egui::Button::new("Eject")).clicked() {
                    ui.close_menu();
                    self.change_iso(&ctx, None);
                }
            });
            self.usb.menu(ui, &self.vm);
            if let Some(mic) = &mut self.mic {
                mic.button(ui);
            }
            if ui.button("Full screen").on_hover_text(&format!("Show only the VM, on the whole screen ({FULLSCREEN_HOTKEY} to leave)")).clicked() {
                self.fullscreen_request = true;
            }
            if let Some((w, h)) = size {
                ui.label(RichText::new(format!("{w}×{h}")).weak());
            }
            ui.separator();
            if self.capture {
                ui.add(egui::Label::new(RichText::new("Input goes to the VM – press Ctrl+Alt to release").color(Color32::from_rgb(230, 160, 40))).truncate());
            } else {
                ui.add(egui::Label::new(RichText::new("Click the display to send keyboard and mouse to the VM").weak()).truncate());
            }
        });
        if (self.zoom, self.auto_resize) != before {
            PREFS.lock().unwrap().insert(self.root.clone(), (self.zoom, self.auto_resize));
        }
    }

    /// One pointer, as with mouse integration in VirtualBox/VMware: while
    /// input goes to the VM, the host pointer is hidden over the picture and
    /// the guest's cursor image is drawn at the host pointer's position (no
    /// lag, but the guest's shape). The VM leaves the cursor out of the
    /// picture for this view. Otherwise the host pointer shows as usual.
    fn paint_cursor(&self, ui: &egui::Ui, rect: Rect, p: &Picture) {
        if !self.capture {
            return;
        }
        let Some(pos) = ui.input(|i| i.pointer.hover_pos()).filter(|pos| rect.contains(*pos)) else { return };
        // Without a hardware cursor (e.g. standard VGA) the guest draws its own.
        let Some(c) = &p.cursor else { return };
        ui.ctx().set_cursor_icon(egui::CursorIcon::None);
        let Some(t) = self.screens[self.current].cursor_texture.as_ref().filter(|_| c.visible) else { return };
        let min = pos - Vec2::new(c.hot_x as f32, c.hot_y as f32) * p.scale;
        let r = Rect::from_min_size(min, t.size_vec2() * p.scale);
        let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        ui.painter().with_clip_rect(rect).image(t.id(), r, uv, Color32::WHITE);
    }

    /// Draws the picture (GPU texture or CPU texture) and the cursor into `rect`.
    fn paint(&self, ui: &egui::Ui, rect: Rect, p: &Picture) {
        ui.painter().rect_filled(rect, 0.0, Color32::BLACK);
        let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        match (&p.gpu_frame, p.tex_id) {
            (Some(frame), _) => {
                ui.painter().add(self.gpu.paint(rect, frame.clone()));
            }
            (None, Some(id)) => {
                ui.painter().image(id, rect, uv, Color32::WHITE);
                if self.gpu.capable().is_none() {
                    ui.painter().add(self.gpu.probe(rect));
                    ui.ctx().request_repaint();
                }
            }
            _ => {}
        }
        self.paint_cursor(ui, rect, p);
        // In full screen the capture frame would only cover the picture's edge.
        if self.capture && !self.fullscreen {
            ui.painter().rect_stroke(rect, 0.0, egui::Stroke::new(2.0_f32, Color32::from_rgb(230, 160, 40)), egui::StrokeKind::Outside);
        }
    }

    fn forward_input(&mut self, ui: &egui::Ui, rect: Rect) {
        let (events, mods) = ui.input(|i| (i.events.clone(), i.modifiers));
        let mut out = Vec::new();

        if mods.ctrl && mods.alt && !(self.mods.ctrl && self.mods.alt) && !events.iter().any(|e| matches!(e, Event::Key { .. })) {
            self.release_capture();
            return;
        }
        for (now, before, q) in [(mods.shift, self.mods.shift, "shift"), (mods.ctrl, self.mods.ctrl, "ctrl"), (mods.alt, self.mods.alt, "alt")] {
            if now != before {
                out.push(Self::key(q, now));
            }
        }
        self.mods = mods;

        let to_guest = |pos: egui::Pos2| -> Option<(f32, f32)> {
            rect.contains(pos).then(|| {
                let rel = (pos - rect.min) / Vec2::new(rect.width(), rect.height());
                (rel.x, rel.y)
            })
        };
        for e in events {
            match e {
                Event::Key { key, physical_key, pressed, modifiers, .. } => {
                    // The full-screen hotkey belongs to the app.
                    if key == egui::Key::Enter && modifiers.ctrl && modifiers.alt {
                        continue;
                    }
                    if let Some(q) = keymap::qcode(physical_key.unwrap_or(key)) {
                        out.push(Self::key(q, pressed));
                    }
                }
                Event::PointerMoved(pos) => {
                    if let Some((x, y)) = to_guest(pos) {
                        out.push(InputEvent::MouseMove { x, y });
                    }
                }
                Event::PointerButton { pos, button, pressed, .. } => {
                    if let Some((x, y)) = to_guest(pos) {
                        let button = match button {
                            PointerButton::Primary => MouseButton::Left,
                            PointerButton::Secondary => MouseButton::Right,
                            PointerButton::Middle => MouseButton::Middle,
                            _ => continue,
                        };
                        out.push(InputEvent::MouseMove { x, y });
                        out.push(InputEvent::MouseButton { button, down: pressed });
                    }
                }
                Event::MouseWheel { delta, .. } if delta.y != 0.0 => {
                    let button = if delta.y > 0.0 { MouseButton::WheelUp } else { MouseButton::WheelDown };
                    out.push(InputEvent::MouseButton { button, down: true });
                    out.push(InputEvent::MouseButton { button, down: false });
                }
                _ => {}
            }
        }
        self.send(out);
    }
}

impl Drop for DisplayView {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct Worker {
    vm: VmBundle,
    /// The monitor this worker shows.
    screen: usize,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    input: Receiver<Msg>,
    ctx: egui::Context,
    /// What the view said about GPU textures (repeated to new sessions).
    gpu_capable: Option<bool>,
}

impl Worker {
    fn run(mut self) {
        while !self.stop.load(Ordering::SeqCst) {
            let mut session = match runtime::open_display_screen(&self.vm, self.screen) {
                Ok(s) => s,
                Err(e) => {
                    self.shared.lock().unwrap().error = Some(format!("{e:#}"));
                    self.ctx.request_repaint();
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            if let Some(capable) = self.gpu_capable {
                session.set_gpu_capable(capable);
            }
            // The view draws the hardware cursor at the host pointer (see paint_cursor).
            session.set_draws_cursor(true);
            while !self.stop.load(Ordering::SeqCst) {
                let mut batch = Vec::new();
                let mut resize = None;
                while let Ok(msg) = self.input.try_recv() {
                    match msg {
                        Msg::Input(mut ev) => batch.append(&mut ev),
                        Msg::Resize(w, h) => resize = Some((w, h)),
                        Msg::GpuCapable(capable) => {
                            self.gpu_capable = Some(capable);
                            session.set_gpu_capable(capable);
                        }
                    }
                }
                if let Some(c) = session.cursor() {
                    self.shared.lock().unwrap().apply_cursor(c);
                    self.ctx.request_repaint();
                }
                if let Some((w, h)) = resize {
                    // Best effort: backends without guest support just ignore it.
                    let _ = session.request_resolution(w, h);
                }
                if !batch.is_empty() && session.send_input(&batch).is_err() {
                    break;
                }
                match session.update(Duration::from_millis(16)) {
                    Ok(Some(update)) => {
                        self.shared.lock().unwrap().apply(update);
                        self.ctx.request_repaint();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        *self.shared.lock().unwrap() = Shared { error: Some(format!("{e:#}")), ..Shared::default() };
                        self.ctx.request_repaint();
                        std::thread::sleep(Duration::from_secs(2));
                        break;
                    }
                }
            }
        }
    }
}
