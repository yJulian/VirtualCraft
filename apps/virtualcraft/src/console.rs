//! Serial console view: a small terminal (ANSI sequences are interpreted
//! just enough for shells and boot logs).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Color32, Event, RichText};
use vc_core::{runtime, VmBundle};

use crate::keymap;

const MAX_LINES: usize = 5000;

/// Minimal line-oriented terminal model.
pub struct Terminal {
    lines: Vec<Vec<char>>,
    col: usize,
    esc: EscState,
    utf8: Vec<u8>,
}

#[derive(PartialEq)]
enum EscState {
    None,
    Esc,
    Csi(String),
    Osc,
}

impl Default for Terminal {
    fn default() -> Self {
        Terminal {
            lines: vec![Vec::new()],
            col: 0,
            esc: EscState::None,
            utf8: Vec::new(),
        }
    }
}

impl Terminal {
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if !self.utf8.is_empty() || b >= 0x80 {
                self.utf8.push(b);
                match std::str::from_utf8(&self.utf8) {
                    Ok(s) => {
                        let c = s.chars().next().unwrap_or('?');
                        self.utf8.clear();
                        self.put(c);
                    }
                    Err(e) if e.error_len().is_some() => {
                        self.utf8.clear();
                        self.put('\u{FFFD}');
                    }
                    Err(_) => {}
                }
                continue;
            }
            self.byte(b);
        }
    }

    fn byte(&mut self, b: u8) {
        match &mut self.esc {
            EscState::Esc => {
                self.esc = match b {
                    b'[' => EscState::Csi(String::new()),
                    b']' => EscState::Osc,
                    _ => EscState::None,
                };
                return;
            }
            EscState::Csi(params) => {
                if (0x40..=0x7E).contains(&b) {
                    let params = std::mem::take(params);
                    self.esc = EscState::None;
                    self.csi(b, &params);
                } else {
                    params.push(b as char);
                }
                return;
            }
            EscState::Osc => {
                if b == 0x07 || b == 0x1B {
                    self.esc = EscState::None;
                }
                return;
            }
            EscState::None => {}
        }
        match b {
            0x1B => self.esc = EscState::Esc,
            b'\n' => {
                self.lines.push(Vec::new());
                self.col = 0;
                if self.lines.len() > MAX_LINES {
                    self.lines.drain(..self.lines.len() - MAX_LINES);
                }
            }
            b'\r' => self.col = 0,
            0x08 => self.col = self.col.saturating_sub(1),
            b'\t' => {
                let next = (self.col / 8 + 1) * 8;
                while self.col < next {
                    self.put(' ');
                }
            }
            0x07 | 0x00 => {}
            c if c < 0x20 => {}
            c => self.put(c as char),
        }
    }

    fn put(&mut self, c: char) {
        let line = self.lines.last_mut().unwrap();
        if self.col < line.len() {
            line[self.col] = c;
        } else {
            while line.len() < self.col {
                line.push(' ');
            }
            line.push(c);
        }
        self.col += 1;
    }

    fn csi(&mut self, cmd: u8, params: &str) {
        let line = self.lines.last_mut().unwrap();
        match cmd {
            b'K' => match params {
                "" | "0" => line.truncate(self.col),
                "2" => line.clear(),
                _ => {}
            },
            b'J' if params == "2" || params == "3" => {
                self.lines = vec![Vec::new()];
                self.col = 0;
            }
            b'D' => self.col = self.col.saturating_sub(params.parse().unwrap_or(1)),
            b'C' => self.col += params.parse::<usize>().unwrap_or(1),
            b'G' => self.col = params.parse::<usize>().unwrap_or(1).saturating_sub(1),
            _ => {} // colors, cursor queries, ... are ignored
        }
    }

    pub fn text(&self) -> String {
        let mut s = String::new();
        for (i, l) in self.lines.iter().enumerate() {
            if i > 0 {
                s.push('\n');
            }
            s.extend(l.iter());
        }
        s
    }

    pub fn clear(&mut self) {
        *self = Terminal::default();
    }
}

#[derive(Default)]
struct Shared {
    term: Terminal,
    writer: Option<TcpStream>,
    status: String,
    dirty: bool,
}

pub struct ConsoleView {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    capture: bool,
    line: String,
    cached: String,
}

impl ConsoleView {
    pub fn new(ctx: &egui::Context, vm: &VmBundle) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let shared = shared.clone();
            let stop = stop.clone();
            let vm = vm.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || console_worker(vm, shared, stop, ctx));
        }
        ConsoleView {
            shared,
            stop,
            capture: false,
            line: String::new(),
            cached: String::new(),
        }
    }

    fn send(&self, bytes: &[u8]) {
        if let Some(w) = self.shared.lock().unwrap().writer.as_mut() {
            let _ = w.write_all(bytes);
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let (status, connected) = {
            let mut s = self.shared.lock().unwrap();
            if s.dirty {
                self.cached = s.term.text();
                s.dirty = false;
            }
            (s.status.clone(), s.writer.is_some())
        };

        ui.horizontal(|ui| {
            ui.label(RichText::new(status).weak());
            ui.separator();
            if ui.button("Ctrl+C").clicked() {
                self.send(&[0x03]);
            }
            if ui.button("Clear").clicked() {
                self.shared.lock().unwrap().term.clear();
                self.cached.clear();
            }
            if self.capture {
                ui.label(RichText::new("⌨ Direct input active – press Esc twice or click outside to exit").color(Color32::from_rgb(230, 160, 40)));
            } else {
                ui.label(RichText::new("Click the terminal for direct input").weak());
            }
        });

        let input_height = 34.0;
        let term_height = (ui.available_height() - input_height).max(80.0);
        let frame = egui::Frame::new()
            .fill(Color32::from_rgb(16, 18, 22))
            .inner_margin(6.0)
            .stroke(if self.capture {
                egui::Stroke::new(1.5_f32, Color32::from_rgb(230, 160, 40))
            } else {
                egui::Stroke::new(1.0_f32, Color32::from_gray(60))
            });
        let resp = frame
            .show(ui, |ui| {
                ui.set_min_height(term_height - 12.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .max_height(term_height - 12.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.cached)
                                    .monospace()
                                    .color(Color32::from_rgb(210, 215, 220)),
                            )
                            .wrap(),
                        );
                    });
            })
            .response
            .interact(egui::Sense::click());

        if resp.clicked() {
            self.capture = true;
        } else if ui.input(|i| i.pointer.any_pressed()) && !resp.hovered() {
            self.capture = false;
        }

        if self.capture && connected {
            self.forward_keys(ui);
        }

        ui.horizontal(|ui| {
            let edit = ui.add_enabled(
                connected,
                egui::TextEdit::singleline(&mut self.line)
                    .hint_text(egui::RichText::new("Type a command and press Enter …").color(egui::Color32::from_gray(110)))
                    .font(egui::TextStyle::Monospace)
                    .desired_width(ui.available_width() - 80.0),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.add_enabled(connected, egui::Button::new("Send")).clicked() || enter) && connected {
                let mut bytes = std::mem::take(&mut self.line).into_bytes();
                bytes.push(b'\r');
                self.send(&bytes);
                edit.request_focus();
            }
        });
    }

    fn forward_keys(&mut self, ui: &egui::Ui) {
        let events = ui.input(|i| i.events.clone());
        let mut out = Vec::new();
        let mut escapes = 0;
        for e in events {
            match e {
                Event::Text(t) => out.extend_from_slice(t.as_bytes()),
                Event::Paste(t) => out.extend_from_slice(t.as_bytes()),
                Event::Key { key, pressed: true, modifiers, .. } => {
                    if key == egui::Key::Escape {
                        escapes += 1;
                    }
                    if let Some(b) = keymap::terminal_bytes(key, modifiers) {
                        out.extend(b);
                    }
                }
                _ => {}
            }
        }
        if escapes >= 2 {
            self.capture = false;
            return;
        }
        if !out.is_empty() {
            self.send(&out);
        }
    }
}

impl Drop for ConsoleView {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(w) = self.shared.lock().unwrap().writer.take() {
            let _ = w.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn console_worker(vm: VmBundle, shared: Arc<Mutex<Shared>>, stop: Arc<AtomicBool>, ctx: egui::Context) {
    let mut first = true;
    while !stop.load(Ordering::SeqCst) {
        match runtime::open_console(&vm) {
            Ok(stream) => {
                let Ok(mut reader) = stream.try_clone() else { return };
                {
                    let mut s = shared.lock().unwrap();
                    if first {
                        // History from before we connected.
                        let history = runtime::tail(&runtime::serial_log_path(&vm), 64 * 1024);
                        s.term.feed(history.as_bytes());
                        first = false;
                    }
                    s.writer = Some(stream);
                    s.status = "Connected (serial console ttyS0 / COM1)".into();
                    s.dirty = true;
                }
                ctx.request_repaint();
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut s = shared.lock().unwrap();
                            s.term.feed(&buf[..n]);
                            s.dirty = true;
                            drop(s);
                            ctx.request_repaint();
                        }
                    }
                }
                let mut s = shared.lock().unwrap();
                s.writer = None;
                s.status = "Disconnected – VM stopped?".into();
                ctx.request_repaint();
            }
            Err(e) => {
                let mut s = shared.lock().unwrap();
                s.status = format!("Not connected: {e:#}");
                if first {
                    let history = runtime::tail(&runtime::serial_log_path(&vm), 64 * 1024);
                    if !history.is_empty() {
                        s.term.feed(history.as_bytes());
                        s.dirty = true;
                    }
                    first = false;
                }
                ctx.request_repaint();
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}
