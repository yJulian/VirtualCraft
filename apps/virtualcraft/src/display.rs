//! Live display preview with keyboard/mouse input forwarding.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Event, Modifiers, PointerButton, Rect, RichText, Sense, Vec2};
use vc_core::{runtime, FrameUpdate, InputEvent, MouseButton, Rect as Area, VmBundle};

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
}

impl Shared {
    fn apply(&mut self, u: FrameUpdate) {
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
        !self.rgba.is_empty()
    }

    /// Takes the pending change as (whole picture?, position, image).
    fn take_upload(&mut self) -> Option<(bool, [usize; 2], egui::ColorImage)> {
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
}

/// How long the window size must stay unchanged before the guest is asked to follow.
const RESIZE_DELAY: Duration = Duration::from_millis(300);

pub struct DisplayView {
    pub root: PathBuf,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    input: Sender<Msg>,
    texture: Option<egui::TextureHandle>,
    capture: bool,
    mods: Modifiers,
    scale_to_fit: bool,
    /// Ask the guest to adopt the size of the display area.
    auto_resize: bool,
    /// Display area size (pixels) and since when it is unchanged; the size last requested.
    area: Option<((u32, u32), Instant)>,
    requested: Option<(u32, u32)>,
}

impl DisplayView {
    pub fn new(ctx: &egui::Context, vm: &VmBundle) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let worker = Worker {
            vm: vm.clone(),
            shared: shared.clone(),
            stop: stop.clone(),
            input: rx,
            ctx: ctx.clone(),
        };
        std::thread::spawn(move || worker.run());
        DisplayView {
            root: vm.root.clone(),
            shared,
            stop,
            input: tx,
            texture: None,
            capture: false,
            mods: Modifiers::default(),
            scale_to_fit: true,
            auto_resize: true,
            area: None,
            requested: None,
        }
    }

    fn send(&self, events: Vec<InputEvent>) {
        if !events.is_empty() {
            let _ = self.input.send(Msg::Input(events));
        }
    }

    /// Asks the guest to follow the display area once its size settles.
    fn follow_area(&mut self, ctx: &egui::Context, avail: Vec2, guest: Option<(u32, u32)>) {
        let px = avail * ctx.pixels_per_point();
        let size = ((px.x as u32) & !1, (px.y as u32) & !1);
        if size.0 < 640 || size.1 < 480 {
            return;
        }
        match self.area {
            Some((s, _)) if s == size => {}
            _ => self.area = Some((size, Instant::now())),
        }
        let Some((size, since)) = self.area else { return };
        let settled = since.elapsed() >= RESIZE_DELAY;
        if !settled {
            ctx.request_repaint_after(RESIZE_DELAY);
        } else if self.requested != Some(size) && guest != Some(size) {
            let _ = self.input.send(Msg::Resize(size.0, size.1));
            self.requested = Some(size);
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
        let (upload, size, error) = {
            let mut s = self.shared.lock().unwrap();
            if self.texture.is_none() && s.has_picture() {
                s.resized = true;
            }
            let size = s.has_picture().then_some((s.width, s.height));
            (s.take_upload(), size, s.error.clone())
        };
        if size.is_none() && error.is_some() {
            self.texture = None;
        }
        if let Some((full, pos, img)) = upload {
            match &mut self.texture {
                Some(t) if !full => t.set_partial(pos, img, egui::TextureOptions::LINEAR),
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => {
                    self.texture = Some(ui.ctx().load_texture("vm-display", img, egui::TextureOptions::LINEAR))
                }
            }
        }

        ui.horizontal(|ui| {
            if ui.button("Send Ctrl+Alt+Del").clicked() {
                self.send_ctrl_alt_del();
            }
            ui.checkbox(&mut self.scale_to_fit, "Fit to window");
            ui.checkbox(&mut self.auto_resize, "Resize guest with window").on_hover_text(
                "Asks the guest to use the window size as its resolution (Linux with open-vm-tools on the VMware SVGA adapter)",
            );
            if let Some((w, h)) = size {
                ui.label(RichText::new(format!("{w}×{h}")).weak());
            }
            ui.separator();
            if self.capture {
                ui.label(RichText::new("⌨ Input is sent to the VM – press Ctrl+Alt to release").color(Color32::from_rgb(230, 160, 40)));
            } else {
                ui.label(RichText::new("Click the display to send keyboard and mouse to the VM").weak());
            }
        });

        let Some(tex) = &self.texture else {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| match &error {
                Some(e) => {
                    ui.label(RichText::new("No display available").size(16.0));
                    ui.label(RichText::new(e).weak());
                    ui.label("For VMs without graphics, use the “Console” tab.");
                }
                None => {
                    ui.spinner();
                    ui.label("Connecting to the display …");
                }
            });
            return;
        };

        let tex_size = tex.size_vec2();
        let avail = ui.available_size();
        if self.auto_resize {
            let ctx = ui.ctx().clone();
            self.follow_area(&ctx, avail, size);
        }
        let Some(tex) = &self.texture else { return };
        let size = if self.scale_to_fit {
            let s = (avail.x / tex_size.x).min(avail.y / tex_size.y).max(0.1);
            tex_size * s
        } else {
            tex_size
        };
        let tex_id = tex.id();
        let inner = egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            let (rect, response) = ui.allocate_exact_size(size, Sense::click_and_drag());
            ui.painter().rect_filled(rect, 0.0, Color32::BLACK);
            ui.painter().image(
                tex_id,
                rect,
                Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
            if self.capture {
                ui.painter().rect_stroke(
                    rect,
                    0.0,
                    egui::Stroke::new(2.0_f32, Color32::from_rgb(230, 160, 40)),
                    egui::StrokeKind::Outside,
                );
            }
            (rect, response)
        });
        let (rect, response) = inner.inner;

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
                Event::Key { key, physical_key, pressed, .. } => {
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
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    input: Receiver<Msg>,
    ctx: egui::Context,
}

impl Worker {
    fn run(self) {
        while !self.stop.load(Ordering::SeqCst) {
            let mut session = match runtime::open_display(&self.vm) {
                Ok(s) => s,
                Err(e) => {
                    self.shared.lock().unwrap().error = Some(format!("{e:#}"));
                    self.ctx.request_repaint();
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            while !self.stop.load(Ordering::SeqCst) {
                let mut batch = Vec::new();
                let mut resize = None;
                while let Ok(msg) = self.input.try_recv() {
                    match msg {
                        Msg::Input(mut ev) => batch.append(&mut ev),
                        Msg::Resize(w, h) => resize = Some((w, h)),
                    }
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
