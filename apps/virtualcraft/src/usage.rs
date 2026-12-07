//! "Usage" card of the overview: CPU, memory, disk and network of a running
//! VM as sparklines, fed by one sampler thread per active VM.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Pos2, RichText, Sense, Shape, Stroke, Vec2};
use vc_core::stats::{Sample, Sampler, HISTORY};
use vc_core::units::format_size;
use vc_core::{runtime, VmBundle, VmState};

use crate::chrome::Palette;

/// A sampler stops by itself when the card has not been drawn for this long.
const IDLE_STOP: Duration = Duration::from_secs(30);
const GRAPH_HEIGHT: f32 = 52.0;
const WRITE_COLOR: Color32 = Color32::from_rgb(0xE5, 0x9A, 0x4B);

/// What the sampler thread publishes (it keeps the Sampler itself, so a slow\n/// monitor never blocks the UI).
#[derive(Default)]
struct Published {
    history: Vec<Sample>,
    from_vmm: bool,
    net_available: bool,
    balloon: Option<vc_core::stats::BalloonInfo>,
}

struct Entry {
    sampler: Arc<Mutex<Published>>,
    seen: Arc<Mutex<Instant>>,
    stop: Arc<AtomicBool>,
}

/// Background samplers, one per VM whose overview is (or was just) shown.
#[derive(Default)]
pub struct Usage {
    entries: Mutex<HashMap<PathBuf, Entry>>,
}

impl Usage {
    /// Draws the card for an active VM and keeps its sampler alive; for a
    /// stopped VM the sampler is stopped and nothing is drawn.
    pub fn card(&self, ui: &mut egui::Ui, vm: &VmBundle, state: &VmState) {
        let mut entries = self.entries.lock().unwrap();
        if !state.is_active() {
            if let Some(e) = entries.remove(&vm.root) {
                e.stop.store(true, Ordering::SeqCst);
            }
            return;
        }
        let ctx = ui.ctx().clone();
        if entries.get(&vm.root).is_some_and(|e| e.stop.load(Ordering::SeqCst)) {
            entries.remove(&vm.root);
        }
        let entry = entries.entry(vm.root.clone()).or_insert_with(|| spawn_sampler(&ctx, vm));
        *entry.seen.lock().unwrap() = Instant::now();
        let sampler = entry.sampler.clone();
        drop(entries);

        let Published { history, from_vmm, net_available, balloon } = {
            let p = sampler.lock().unwrap();
            Published { history: p.history.clone(), from_vmm: p.from_vmm, net_available: p.net_available, balloon: p.balloon.clone() }
        };

        let memory_total = vm.config.hardware.memory_mib << 20;
        crate::chrome::card_frame(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Usage").strong().size(14.0));
                let note = if history.is_empty() {
                    "collecting …"
                } else if from_vmm {
                    "last 5 minutes"
                } else {
                    "last 5 minutes, host process figures (no network)"
                };
                ui.label(RichText::new(note).weak());
            });
            ui.add_space(4.0);
            let last = history.last().copied().unwrap_or_default();
            let cpu: Vec<f32> = history.iter().map(|s| s.cpu_percent).collect();
            let mem: Vec<f32> = history.iter().map(|s| s.memory_bytes as f32).collect();
            let rd: Vec<f32> = history.iter().map(|s| s.disk_read_bps as f32).collect();
            let wr: Vec<f32> = history.iter().map(|s| s.disk_write_bps as f32).collect();
            let rx: Vec<f32> = history.iter().map(|s| s.net_rx_bps as f32).collect();
            let tx: Vec<f32> = history.iter().map(|s| s.net_tx_bps as f32).collect();
            let peak = |series: &[&[f32]], floor: f32| series.iter().flat_map(|s| s.iter().copied()).fold(floor, f32::max) * 1.15;
            let mem_max = peak(&[&mem], memory_total as f32);

            // The VM process holds the guest RAM plus the VMM itself, so it
            // can be more than the VM was given.
            // With a balloon driver in the guest, its own view of the memory in use.
            let guest_used = balloon.as_ref().and_then(|b| b.guest_used());
            let mut memory = match guest_used {
                Some(used) => format!("{} in use (guest) · {} process · {} assigned", format_size(used), format_size(last.memory_bytes), format_size(memory_total)),
                None => format!("{} process · {} assigned", format_size(last.memory_bytes), format_size(memory_total)),
            };
            // Ballooned: what the guest was asked to shrink to, and what it has now.
            if let Some(b) = balloon.as_ref().filter(|b| b.target_bytes < memory_total || b.actual_bytes < memory_total) {
                memory += &format!(" · balloon target {}, actual {}", format_size(b.target_bytes), format_size(b.actual_bytes));
            }
            let disk = format!("R {}  W {}", rate(last.disk_read_bps), rate(last.disk_write_bps));
            let net = if net_available { format!("in {}  out {}", rate(last.net_rx_bps), rate(last.net_tx_bps)) } else { "not available".into() };
            let cpu_text = format!("{:.0} %", last.cpu_percent);
            let graphs: [(&str, &str, Vec<(&[f32], Color32)>, f32); 4] = [
                ("CPU", &cpu_text, vec![(&cpu[..], Palette::ACCENT)], 100.0),
                ("Memory", &memory, vec![(&mem[..], Palette::ACCENT)], mem_max),
                ("Disk", &disk, vec![(&rd[..], Palette::ACCENT), (&wr[..], WRITE_COLOR)], peak(&[&rd, &wr], 1.0e6)),
                ("Network", &net, vec![(&rx[..], Palette::ACCENT), (&tx[..], WRITE_COLOR)], peak(&[&rx, &tx], 1.0e5)),
            ];
            // Four in a row, two by two in a narrow window.
            let per_row = if ui.available_width() >= 620.0 { 4 } else { 2 };
            for (i, row) in graphs.chunks(per_row).enumerate() {
                if i > 0 {
                    ui.add_space(6.0);
                }
                ui.columns(per_row, |cols| {
                    for (ui, (name, value, series, max)) in cols.iter_mut().zip(row) {
                        graph(ui, name, value, series, *max);
                    }
                });
            }
        });
        ui.add_space(8.0);
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

fn spawn_sampler(ctx: &egui::Context, vm: &VmBundle) -> Entry {
    let entry = Entry {
        sampler: Arc::default(),
        seen: Arc::new(Mutex::new(Instant::now())),
        stop: Arc::default(),
    };
    let (sampler, seen, stop) = (entry.sampler.clone(), entry.seen.clone(), entry.stop.clone());
    let (vm, ctx) = (vm.clone(), ctx.clone());
    let spawned = std::thread::Builder::new().name("usage".into()).spawn(move || {
        let cpus = vm.config.hardware.cpus;
        let mut local = Sampler::default();
        while !stop.load(Ordering::SeqCst) && seen.lock().unwrap().elapsed() < IDLE_STOP {
            // Right after the start there is no runtime file yet.
            if let Some(info) = runtime::load(&vm) {
                local.sample(&info, cpus);
                *sampler.lock().unwrap() = Published {
                    history: local.history.iter().copied().collect(),
                    from_vmm: local.from_vmm,
                    net_available: local.net_available,
                    balloon: local.balloon.clone(),
                };
                ctx.request_repaint();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        stop.store(true, Ordering::SeqCst);
    });
    if spawned.is_err() {
        entry.stop.store(true, Ordering::SeqCst);
    }
    entry
}

fn rate(bytes_per_s: f64) -> String {
    if bytes_per_s >= 1.0e6 {
        format!("{:.1} MB/s", bytes_per_s / 1.0e6)
    } else if bytes_per_s >= 1.0e3 {
        format!("{:.0} KB/s", bytes_per_s / 1.0e3)
    } else {
        format!("{bytes_per_s:.0} B/s")
    }
}

/// Title, current value and a sparkline of one or two series (newest right).
fn graph(ui: &mut egui::Ui, title: &str, value: &str, series: &[(&[f32], Color32)], max: f32) {
    ui.label(RichText::new(title).weak());
    ui.label(RichText::new(value).strong());
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), GRAPH_HEIGHT), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 3.0, Palette::BG);
    p.rect_stroke(rect, 3.0, Stroke::new(1.0_f32, Palette::BORDER), egui::StrokeKind::Inside);
    let inner = rect.shrink(2.0);
    let step = inner.width() / (HISTORY - 1) as f32;
    let max = max.max(f32::MIN_POSITIVE);
    for (values, color) in series {
        let n = values.len();
        let points: Vec<Pos2> = values
            .iter()
            .enumerate()
            .map(|(i, v)| Pos2::new(inner.right() - (n - 1 - i) as f32 * step, inner.bottom() - (v / max).clamp(0.0, 1.0) * inner.height()))
            .collect();
        // Light area under the line: one convex trapezoid per segment.
        let fill = color.gamma_multiply(0.15);
        for w in points.windows(2) {
            let (a, b) = (w[0], w[1]);
            p.add(Shape::convex_polygon(vec![a, b, Pos2::new(b.x, inner.bottom()), Pos2::new(a.x, inner.bottom())], fill, Stroke::NONE));
        }
        if points.len() >= 2 {
            p.add(Shape::line(points, Stroke::new(1.4_f32, *color)));
        }
    }
}
