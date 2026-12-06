//! Host figures for the status card behind the title bar's bolt: processor,
//! memory and the free space where the VMs live. Read on demand and cached
//! for a moment, so hovering does not hammer the system.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Sense, Stroke};
use vc_core::units::format_size;

use crate::chrome::Palette;

const REFRESH: Duration = Duration::from_secs(2);

#[derive(Clone, Default)]
pub struct HostInfo {
    pub cpu: String,
    pub threads: u32,
    pub mem_total: u64,
    pub mem_free: u64,
    /// Drive of the VM directory.
    pub disk_root: String,
    pub disk_total: u64,
    pub disk_free: u64,
}

/// What the running VMs take from the host.
#[derive(Clone, Copy, Default)]
pub struct VmLoad {
    pub running: usize,
    pub vcpus: u32,
    pub memory: u64,
}

/// Cached host figures.
pub struct HostCache {
    vm_dir: PathBuf,
    info: Option<(Instant, HostInfo)>,
}

impl HostCache {
    pub fn new(vm_dir: PathBuf) -> Self {
        HostCache { vm_dir, info: None }
    }

    /// Current figures (re-read when older than a couple of seconds).
    pub fn get(&mut self) -> HostInfo {
        if self.info.as_ref().is_none_or(|(t, _)| t.elapsed() > REFRESH) {
            self.info = Some((Instant::now(), read(&self.vm_dir)));
        }
        self.info.as_ref().unwrap().1.clone()
    }
}

fn read(vm_dir: &Path) -> HostInfo {
    let threads = std::thread::available_parallelism().map_or(0, |n| n.get() as u32);
    let mut info = HostInfo { threads, ..Default::default() };
    // The drive letter (or share) of the VM directory.
    let root = vm_dir.ancestors().last().unwrap_or(vm_dir);
    info.disk_root = root.display().to_string().trim_end_matches('\\').to_string();
    platform::fill(&mut info, vm_dir);
    info
}

#[cfg(windows)]
mod platform {
    use std::path::Path;

    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    use super::HostInfo;

    pub fn fill(info: &mut HostInfo, vm_dir: &Path) {
        let mut mem = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: valid, initialized buffer with its size set.
        if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
            info.mem_total = mem.ullTotalPhys;
            info.mem_free = mem.ullAvailPhys;
        }
        // The VM directory may not exist yet: ask for the nearest existing parent.
        if let Some(dir) = vm_dir.ancestors().find(|p| p.exists()) {
            let (mut free, mut total) = (0u64, 0u64);
            // SAFETY: out pointers to locals.
            if unsafe { GetDiskFreeSpaceExW(&HSTRING::from(dir.as_os_str()), Some(&mut free), Some(&mut total), None) }.is_ok() {
                info.disk_free = free;
                info.disk_total = total;
            }
        }
        info.cpu = cpu_name().unwrap_or_default();
    }

    fn cpu_name() -> Option<String> {
        let key = HSTRING::from(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
        let value = HSTRING::from("ProcessorNameString");
        let mut buf = [0u16; 256];
        let mut size = std::mem::size_of_val(&buf) as u32;
        // SAFETY: buffer and its size in bytes.
        let err = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if err.is_err() {
            return None;
        }
        let len = (size as usize / 2).saturating_sub(1).min(buf.len());
        let name = String::from_utf16_lossy(&buf[..len]);
        // "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz" reads better without the marks.
        Some(name.replace("(R)", "").replace("(TM)", "").split_whitespace().collect::<Vec<_>>().join(" "))
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn fill(_info: &mut super::HostInfo, _vm_dir: &std::path::Path) {}
}

/// The figures below the status line of the card.
pub fn contents(ui: &mut egui::Ui, info: &HostInfo, load: VmLoad) {
    let weak = Palette::WEAK;
    ui.add_space(6.0);
    ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top() - 3.0, Stroke::new(1.0_f32, Palette::BORDER));
    egui::Grid::new("host-card").num_columns(2).spacing([14.0, 5.0]).show(ui, |ui| {
        if !info.cpu.is_empty() {
            ui.label(RichText::new("Processor").color(weak));
            ui.label(&info.cpu);
            ui.end_row();
        }
        ui.label(RichText::new("Threads").color(weak));
        ui.label(info.threads.to_string());
        ui.end_row();
        if info.mem_total > 0 {
            let used = info.mem_total - info.mem_free;
            ui.label(RichText::new("Memory").color(weak));
            meter(ui, used, info.mem_total, format!("{} of {} in use", format_size(used), format_size(info.mem_total)));
            ui.end_row();
        }
        if info.disk_total > 0 {
            let used = info.disk_total - info.disk_free;
            ui.label(RichText::new(format!("Storage {}", info.disk_root)).color(weak));
            meter(ui, used, info.disk_total, format!("{} free of {}", format_size(info.disk_free), format_size(info.disk_total)));
            ui.end_row();
        }
        ui.label(RichText::new("VMs").color(weak));
        if load.running == 0 {
            ui.label("none running");
        } else {
            ui.label(format!("{} running · {} vCPU · {} assigned", load.running, load.vcpus, format_size(load.memory)));
        }
        ui.end_row();
    });
}

/// A text with a thin usage bar under it (amber from 85 %).
fn meter(ui: &mut egui::Ui, used: u64, total: u64, text: String) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.label(text);
        let f = (used as f32 / total.max(1) as f32).clamp(0.0, 1.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(200.0, 5.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, 2.5, Color32::from_white_alpha(18));
        let color = if f > 0.85 { Color32::from_rgb(230, 170, 60) } else { Palette::ACCENT };
        p.rect_filled(egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * f, rect.height())), 2.5, color);
    });
}
