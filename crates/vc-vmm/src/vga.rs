//! Bochs/QEMU "stdvga" display adapter (PCI 1234:1111) with the VBE DISPI
//! interface in BAR2. OVMF's QemuVideoDxe drives it for the UEFI GOP, which
//! Linux (efifb/simpledrm, bochs-drm) and Windows (basic display) use.
//!
//! For BIOS boots the adapter is also a VGA: the legacy registers at
//! 0x3B0-0x3DF, the memory window at 0xA0000-0xBFFFF (planes, latches,
//! write modes – following QEMU's `vga.c`), the DISPI ports 0x1CE/0x1CF that
//! SeaVGABIOS uses, and rendering of text and planar/256-colour modes.

use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vc_core::Rect;

use crate::bus::{MmioDevice, PioDevice};
use crate::memory::HostBuffer;
use crate::hv::HvVm;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::screen::{Damage, Screen};
use crate::state::{load_fields, save_fields};
use crate::hv::MapFlags;

pub const VRAM_SIZE: usize = 16 << 20;
const DISPI_ID: u16 = 0xB0C5;
const DISPI_ENABLED: u16 = 0x01;
const DISPI_GETCAPS: u16 = 0x02;
const DISPI_8BIT_DAC: u16 = 0x20;
const MAX_XRES: u16 = 2560;
const MAX_YRES: u16 = 1600;

/// Legacy VGA window and register ports.
pub const VGA_WINDOW: u64 = 0xA_0000;
pub const VGA_WINDOW_SIZE: u64 = 0x2_0000;
pub const VGA_PORTS: u16 = 0x3B0;
pub const VGA_PORT_COUNT: u16 = 0x30;
pub const DISPI_PORTS: u16 = 0x1CE;
pub const DISPI_PORT_COUNT: u16 = 3;

const SR_MASK: [u8; 8] = [0x03, 0x3D, 0x0F, 0x3F, 0x0E, 0x00, 0x00, 0xFF];
const GR_MASK: [u8; 16] = [0x0F, 0x0F, 0x0F, 0x1F, 0x03, 0x7B, 0x0F, 0x0F, 0xFF, 0, 0, 0, 0, 0, 0, 0];

/// Expands the low four bits to a byte mask per plane.
fn mask16(v: u8) -> u32 {
    (0..4).filter(|i| v & (1 << i) != 0).fold(0, |m, i| m | 0xFF << (i * 8))
}

/// Registers of the legacy VGA.
#[derive(Clone, Serialize, Deserialize)]
struct VgaRegs {
    misc: u8,
    fcr: u8,
    st01: u8,
    sr_index: u8,
    sr: Vec<u8>,
    gr_index: u8,
    gr: Vec<u8>,
    cr_index: u8,
    cr: Vec<u8>,
    ar_index: u8,
    ar: Vec<u8>,
    ar_flip_flop: bool,
    dac_read_index: u8,
    dac_write_index: u8,
    dac_sub_index: u8,
    dac_state: u8,
    dac_cache: Vec<u8>,
    palette: Vec<u8>,
    latch: u32,
    dispi_index: u16,
}

impl Default for VgaRegs {
    fn default() -> Self {
        VgaRegs {
            misc: 0,
            fcr: 0,
            st01: 0,
            sr_index: 0,
            sr: vec![0; 8],
            gr_index: 0,
            gr: vec![0; 16],
            cr_index: 0,
            cr: vec![0; 256],
            ar_index: 0,
            ar: vec![0; 0x15],
            ar_flip_flop: false,
            dac_read_index: 0,
            dac_write_index: 0,
            dac_sub_index: 0,
            dac_state: 0,
            dac_cache: vec![0; 3],
            palette: vec![0; 768],
            latch: 0,
            dispi_index: 0,
        }
    }
}

pub struct StdVga {
    cfg: PciConfig,
    hv: Arc<dyn HvVm>,
    vram: HostBuffer,
    /// The BAR the video memory is decoded through (0 for stdvga).
    vram_bar: usize,
    mapped_at: Option<u64>,
    dispi: [u16; 16],
    vga_regs: [u8; 0x20],
    /// The legacy VGA is wired up (BIOS boot).
    legacy: bool,
    regs: VgaRegs,
    /// The hypervisor records guest writes to the mapped VRAM.
    tracking: bool,
    /// Something other than a guest write to the mapped VRAM changed the
    /// picture (mode, palette, host-side VRAM access): redraw everything.
    redraw: bool,
}

impl StdVga {
    pub fn new(hv: Arc<dyn HvVm>, legacy: bool) -> Result<Self> {
        let mut cfg = PciConfig::new(0x1234, 0x1111, 0x03_00_00, 0x02);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: VRAM_SIZE as u64, prefetchable: true });
        cfg.add_bar(2, BarSpec { kind: BarKind::Mem32, size: 0x1000, prefetchable: false });
        Self::with_config(hv, legacy, cfg, 0, VRAM_SIZE)
    }

    /// The VGA/VBE core of another adapter (VMware SVGA), whose video memory
    /// of `vram_size` bytes is BAR `vram_bar` of `cfg`.
    pub(crate) fn with_config(
        hv: Arc<dyn HvVm>,
        legacy: bool,
        cfg: PciConfig,
        vram_bar: usize,
        vram_size: usize,
    ) -> Result<Self> {
        let mut dispi = [0u16; 16];
        dispi[0] = DISPI_ID;
        dispi[3] = 32;
        dispi[0xA] = (vram_size >> 16).min(0xFFFF) as u16;
        Ok(StdVga {
            cfg,
            hv,
            vram: HostBuffer::new(vram_size)?,
            vram_bar,
            mapped_at: None,
            dispi,
            vga_regs: [0; 0x20],
            legacy,
            regs: VgaRegs::default(),
            tracking: false,
            redraw: true,
        })
    }

    fn dispi_read(&self, index: usize) -> u16 {
        let getcaps = self.dispi[4] & DISPI_GETCAPS != 0;
        match index {
            1 if getcaps => MAX_XRES,
            2 if getcaps => MAX_YRES,
            3 if getcaps => 32,
            i if i < 16 => self.dispi[i],
            _ => 0,
        }
    }

    fn dispi_write(&mut self, index: usize, value: u16) {
        self.redraw = true;
        match index {
            // The interface version can be selected (SeaVGABIOS probes with it).
            0 if (0xB0C0..=DISPI_ID).contains(&value) => self.dispi[0] = value,
            0 | 0xA => {} // memory size: read-only
            1 => self.dispi[1] = value.min(MAX_XRES),
            2 => self.dispi[2] = value.min(MAX_YRES),
            4 => {
                self.dispi[4] = value;
                if value & DISPI_ENABLED != 0 {
                    // Enabling resets the virtual size to the visible size.
                    self.dispi[6] = self.dispi[1];
                    self.dispi[7] = self.dispi[2];
                    self.dispi[8] = 0;
                    self.dispi[9] = 0;
                }
            }
            i if i < 16 => self.dispi[i] = value,
            _ => {}
        }
    }

    fn dispi_enabled(&self) -> bool {
        self.dispi[4] & DISPI_ENABLED != 0
    }

    /// Visible resolution of the current mode.
    pub fn resolution(&self) -> Option<(u32, u32)> {
        if self.dispi_enabled() {
            return Some((self.dispi[1] as u32, self.dispi[2] as u32));
        }
        if !self.legacy {
            return None;
        }
        let r = &self.regs;
        if r.gr[6] & 1 == 0 {
            let t = self.text_geometry();
            Some((t.cols * t.cwidth, t.rows * t.cheight))
        } else {
            let g = self.graphics_geometry();
            Some((g.width, g.rows))
        }
    }

    /// Current picture as RGBA.
    pub fn snapshot(&self) -> Option<(u32, u32, Vec<u8>)> {
        if self.dispi_enabled() {
            return self.snapshot_dispi();
        }
        if !self.legacy {
            return None;
        }
        let r = &self.regs;
        let (w, h) = self.resolution()?;
        if w == 0 || h == 0 || w > 2048 || h > 2048 {
            return None;
        }
        // Palette access by the CPU (AR index bit 5 clear) or screen off blank the display.
        if r.ar_index & 0x20 == 0 || r.sr[1] & 0x20 != 0 {
            return Some((w, h, [0, 0, 0, 0xFF].repeat((w * h) as usize)));
        }
        Some(if r.gr[6] & 1 == 0 { self.render_text() } else { self.render_graphics() })
    }

    fn dispi_geometry(&self) -> Option<DispiGeometry> {
        let (width, height) = (self.dispi[1] as usize, self.dispi[2] as usize);
        let bpp = self.dispi[3] as usize;
        if width == 0 || height == 0 || !matches!(bpp, 8 | 15 | 16 | 24 | 32) {
            return None;
        }
        let bytes = bpp.div_ceil(8);
        let stride = self.dispi[6].max(self.dispi[1]) as usize * bytes;
        let base = self.dispi[9] as usize * stride + self.dispi[8] as usize * bytes;
        // The visible picture must lie inside the video memory.
        if base + (height - 1) * stride + width * bytes > self.vram.len() {
            return None;
        }
        Some(DispiGeometry { width, height, bpp, bytes, stride, base })
    }

    /// A 32-bit BGRX picture at offset `base` of the video memory (SVGA
    /// mode, screen objects).
    pub(crate) fn linear_geometry(&self, base: usize, width: usize, height: usize, stride: usize) -> Option<DispiGeometry> {
        let end = (height.checked_sub(1)?).checked_mul(stride)?.checked_add(width * 4)?.checked_add(base)?;
        if width == 0 || stride < width * 4 || end > self.vram.len() {
            return None;
        }
        Some(DispiGeometry { width, height, bpp: 32, bytes: 4, stride, base })
    }

    /// The video memory (host-side copies between screens).
    pub(crate) fn vram(&self) -> &HostBuffer {
        &self.vram
    }

    pub(crate) fn cfg_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    pub(crate) fn request_redraw(&mut self) {
        self.redraw = true;
    }

    /// Converts one DISPI row to RGBA.
    fn dispi_row(&self, g: &DispiGeometry, y: usize, raw: &mut [u8], rgba: &mut [u8]) {
        let bytes = g.bytes;
        self.vram.read(g.base + y * g.stride, raw);
        for (dst, p) in rgba.chunks_exact_mut(4).zip(raw.chunks_exact(bytes)) {
            let (r, g, b) = match g.bpp {
                32 | 24 => (p[2], p[1], p[0]),
                16 => {
                    let v = u16::from_le_bytes([p[0], p[1]]);
                    (c5((v >> 11) as u8), c6((v >> 5) as u8), c5(v as u8))
                }
                15 => {
                    let v = u16::from_le_bytes([p[0], p[1]]);
                    (c5((v >> 10) as u8), c5((v >> 5) as u8), c5(v as u8))
                }
                _ => self.dac(p[0]),
            };
            dst.copy_from_slice(&[r, g, b, 0xFF]);
        }
    }

    fn snapshot_dispi(&self) -> Option<(u32, u32, Vec<u8>)> {
        Some(self.snapshot_linear(&self.dispi_geometry()?))
    }

    pub(crate) fn snapshot_linear(&self, g: &DispiGeometry) -> (u32, u32, Vec<u8>) {
        let mut rgba = vec![0u8; g.width * g.height * 4];
        let mut raw = vec![0u8; g.width * g.bytes];
        for (y, row) in rgba.chunks_exact_mut(g.width * 4).enumerate() {
            self.dispi_row(g, y, &mut raw, row);
        }
        (g.width as u32, g.height as u32, rgba)
    }

    /// Brings `screen` up to date; returns the changed rectangle. In DISPI
    /// modes only rows on pages the guest wrote to are converted.
    pub fn update_screen(&mut self, screen: &mut Screen) -> Option<Rect> {
        if !self.dispi_enabled() {
            let (w, h, rgba) = self.snapshot()?;
            return screen.replace(w, h, &rgba);
        }
        let g = self.dispi_geometry()?;
        self.update_linear(screen, &g)
    }

    /// Updates `screen` from a linear picture in video memory.
    pub(crate) fn update_linear(&mut self, screen: &mut Screen, g: &DispiGeometry) -> Option<Rect> {
        let pages = self.take_dirty_pages();
        self.update_linear_pages(screen, g, pages.as_deref(), None)
    }

    /// The video memory pages the guest wrote to since the last call (one
    /// bit per page), or `None` if everything must be redrawn. One query
    /// serves all screens that live in the video memory.
    pub(crate) fn take_dirty_pages(&mut self) -> Option<Vec<u64>> {
        let redraw = std::mem::take(&mut self.redraw);
        let mut bitmap = vec![0u64; self.vram.len().div_ceil(4096 * 64)];
        match self.mapped_at {
            Some(gpa) if self.tracking => {
                let ok = self.hv.query_dirty(gpa, self.vram.len() as u64, &mut bitmap).is_ok();
                (ok && !redraw).then_some(bitmap)
            }
            _ => None,
        }
    }

    /// Updates `screen` from a linear picture in video memory: rows on
    /// `pages` (all if `None`) and the rows of `forced` (host-side changes).
    pub(crate) fn update_linear_pages(&self, screen: &mut Screen, g: &DispiGeometry, pages: Option<&[u64]>, forced: Option<Rect>) -> Option<Rect> {
        let resized = screen.resize(g.width as u32, g.height as u32);
        let full = resized || pages.is_none();
        let page_dirty = |page: usize| pages.is_some_and(|b| b.get(page / 64).is_some_and(|w| w & (1 << (page % 64)) != 0));
        let forced_row = |y: usize| forced.is_some_and(|r| (r.y as usize..(r.y + r.h) as usize).contains(&y));
        let mut damage = Damage::default();
        let mut raw = vec![0u8; g.width * g.bytes];
        let mut row = vec![0u8; g.width * 4];
        for y in 0..g.height {
            let start = g.base + y * g.stride;
            let end = start + g.width * g.bytes;
            if !full && !forced_row(y) && !(start / 4096..end.div_ceil(4096)).any(page_dirty) {
                continue;
            }
            self.dispi_row(g, y, &mut raw, &mut row);
            screen.write_row(y as u32, &row, &mut damage);
        }
        if resized {
            return Some(Rect::full(g.width as u32, g.height as u32));
        }
        damage.into_rect()
    }

    // -----------------------------------------------------------------
    // Legacy VGA rendering
    // -----------------------------------------------------------------

    fn dac(&self, index: u8) -> (u8, u8, u8) {
        let p = &self.regs.palette[index as usize * 3..index as usize * 3 + 3];
        if self.dispi[4] & DISPI_8BIT_DAC != 0 {
            (p[0], p[1], p[2])
        } else {
            (c6(p[0]), c6(p[1]), c6(p[2]))
        }
    }

    /// The 16 colours of the attribute controller palette.
    fn palette16(&self) -> [(u8, u8, u8); 16] {
        let ar = &self.regs.ar;
        std::array::from_fn(|i| {
            let v = ar[i];
            let index = if ar[0x10] & 0x80 != 0 {
                ((ar[0x14] & 0x0F) << 4) | (v & 0x0F)
            } else {
                ((ar[0x14] & 0x0C) << 4) | (v & 0x3F)
            };
            self.dac(index)
        })
    }

    fn vertical_display_end(&self) -> u32 {
        let cr = &self.regs.cr;
        (cr[0x12] as u32 | ((cr[7] as u32 & 0x02) << 7) | ((cr[7] as u32 & 0x40) << 3)) + 1
    }

    fn start_address(&self) -> usize {
        let cr = &self.regs.cr;
        (cr[0x0C] as usize) << 8 | cr[0x0D] as usize
    }

    fn line_offset(&self) -> usize {
        (self.regs.cr[0x13] as usize) << 3
    }

    fn text_geometry(&self) -> TextGeometry {
        let r = &self.regs;
        let cwidth = if r.sr[1] & 1 != 0 { 8 } else { 9 };
        let cheight = (r.cr[9] as u32 & 0x1F) + 1;
        let cols = r.cr[1] as u32 + 1;
        let rows = self.vertical_display_end() / cheight;
        TextGeometry { cols, rows, cwidth, cheight }
    }

    fn render_text(&self) -> (u32, u32, Vec<u8>) {
        let r = &self.regs;
        let t = self.text_geometry();
        let (w, h) = (t.cols * t.cwidth, t.rows * t.cheight);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        let palette = self.palette16();
        // Character map select (SR3): map B (bits 4,1,0) for attribute bit
        // 3 clear, map A (bits 5,3,2) for it set. Maps lie in plane 2 at
        // 16 KiB steps, the high bit selecting the 8 KiB halves.
        let v = r.sr[3] as usize;
        let font_offset = |high: usize, low: usize| ((high & 1) | (low & 3) << 1) * 8192 * 4 + 2;
        let font_offsets = [font_offset(v >> 4, v), font_offset(v >> 5, v >> 2)];
        let start = self.start_address() * 4;
        let line_offset = self.line_offset();
        let cursor = ((r.cr[0x0E] as usize) << 8 | r.cr[0x0F] as usize).wrapping_sub(self.start_address());
        let cursor_on = r.cr[0x0A] & 0x20 == 0;
        let (cursor_start, cursor_end) = ((r.cr[0x0A] & 0x1F) as u32, (r.cr[0x0B] & 0x1F) as u32);
        let blink = r.ar[0x10] & 0x08 != 0;
        let line_graphics = r.ar[0x10] & 0x04 != 0;
        let mut cell = [0u8; 4];
        let mut glyph = [0u8; 4];
        for row in 0..t.rows {
            for col in 0..t.cols {
                let addr = start + row as usize * line_offset + col as usize * 4;
                self.vram.read(addr % (256 << 10), &mut cell);
                let (ch, attr) = (cell[0], cell[1]);
                let fg = palette[(attr & 0x0F) as usize];
                let bg = palette[if blink { (attr >> 4) & 7 } else { attr >> 4 } as usize];
                let font = font_offsets[((attr >> 3) & 1) as usize] + ch as usize * 32 * 4;
                let is_cursor = cursor_on && cursor == (row * t.cols + col) as usize;
                for line in 0..t.cheight {
                    self.vram.read(font + line as usize * 4, &mut glyph[..1]);
                    let mut bits = glyph[0] as u16;
                    if is_cursor && line >= cursor_start && line <= cursor_end {
                        bits = 0xFFFF;
                    }
                    let ninth = t.cwidth == 9 && line_graphics && (0xC0..=0xDF).contains(&ch) && bits & 1 != 0;
                    let y = row * t.cheight + line;
                    for x in 0..t.cwidth {
                        let on = if x < 8 { bits & (0x80 >> x) != 0 } else { ninth || bits == 0xFFFF };
                        let (cr, cg, cb) = if on { fg } else { bg };
                        let o = ((y * w + col * t.cwidth + x) * 4) as usize;
                        rgba[o..o + 4].copy_from_slice(&[cr, cg, cb, 0xFF]);
                    }
                }
            }
        }
        (w, h, rgba)
    }

    fn graphics_geometry(&self) -> GraphicsGeometry {
        let r = &self.regs;
        let shift = (r.gr[5] >> 5) & 3;
        let double_scan = (r.cr[9] >> 7) as u32;
        let scan = if shift != 1 { (((r.cr[9] as u32 & 0x1F) + 1) << double_scan) - 1 } else { double_scan };
        let mut width = (r.cr[1] as u32 + 1) * 8;
        if shift == 2 {
            width /= 2; // 256 colours: two dot clocks per pixel
        }
        GraphicsGeometry { width, rows: self.vertical_display_end() / (scan + 1), shift }
    }

    fn render_graphics(&self) -> (u32, u32, Vec<u8>) {
        let g = self.graphics_geometry();
        let (w, h) = (g.width, g.rows);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        let start = self.start_address() * 4;
        let line_offset = self.line_offset();
        let palette = self.palette16();
        let plane_mask = self.regs.ar[0x12] & 0x0F;
        let mut row = vec![0u8; (w as usize).div_ceil(8) * 4 + 4];
        for y in 0..h as usize {
            let addr = start + y * line_offset;
            if g.shift == 2 {
                self.vram.read(addr, &mut row[..w as usize]);
                for x in 0..w as usize {
                    let (r, gg, b) = self.dac(row[x]);
                    rgba[(y * w as usize + x) * 4..][..4].copy_from_slice(&[r, gg, b, 0xFF]);
                }
            } else {
                let n = (w as usize).div_ceil(8) * 4;
                self.vram.read(addr, &mut row[..n]);
                for x in 0..w as usize {
                    let p = &row[(x / 8) * 4..(x / 8) * 4 + 4];
                    let bit = 7 - (x % 8);
                    let c = (0..4).fold(0u8, |c, plane| c | ((p[plane] >> bit) & 1) << plane) & plane_mask;
                    let (r, gg, b) = palette[c as usize];
                    rgba[(y * w as usize + x) * 4..][..4].copy_from_slice(&[r, gg, b, 0xFF]);
                }
            }
        }
        (w, h, rgba)
    }

    // -----------------------------------------------------------------
    // Legacy VGA registers and memory
    // -----------------------------------------------------------------

    /// Ports of the inactive (mono/colour) address range float.
    fn port_invalid(&self, port: u16) -> bool {
        if self.regs.misc & 1 != 0 {
            (0x3B0..0x3C0).contains(&port)
        } else {
            (0x3D0..0x3E0).contains(&port)
        }
    }

    fn port_read(&mut self, port: u16) -> u8 {
        if self.port_invalid(port) {
            return 0xFF;
        }
        let r = &mut self.regs;
        match port {
            0x3C0 => if r.ar_flip_flop { 0 } else { r.ar_index },
            0x3C1 => r.ar.get((r.ar_index & 0x1F) as usize).copied().unwrap_or(0),
            0x3C2 => 0, // input status 0
            0x3C3 => 1,
            0x3C4 => r.sr_index,
            0x3C5 => r.sr[r.sr_index as usize],
            0x3C6 => 0xFF,
            0x3C7 => r.dac_state,
            0x3C8 => r.dac_write_index,
            0x3C9 => {
                let v = r.palette[r.dac_read_index as usize * 3 + r.dac_sub_index as usize];
                r.dac_sub_index += 1;
                if r.dac_sub_index == 3 {
                    r.dac_sub_index = 0;
                    r.dac_read_index = r.dac_read_index.wrapping_add(1);
                }
                v
            }
            0x3CA => r.fcr,
            0x3CC => r.misc,
            0x3CE => r.gr_index,
            0x3CF => r.gr[r.gr_index as usize],
            0x3B4 | 0x3D4 => r.cr_index,
            0x3B5 | 0x3D5 => r.cr[r.cr_index as usize],
            0x3BA | 0x3DA => {
                // Toggle retrace and display enable so polling loops finish.
                r.st01 ^= 0x09;
                r.ar_flip_flop = false;
                r.st01
            }
            _ => 0,
        }
    }

    fn port_write(&mut self, port: u16, v: u8) {
        if self.port_invalid(port) {
            return;
        }
        self.redraw = true;
        let r = &mut self.regs;
        match port {
            0x3C0 => {
                if !r.ar_flip_flop {
                    r.ar_index = v & 0x3F;
                } else {
                    let index = (r.ar_index & 0x1F) as usize;
                    let masked = match index {
                        0x00..=0x0F => Some(v & 0x3F),
                        0x10 => Some(v & !0x10),
                        0x11 => Some(v),
                        0x12 => Some(v & !0xC0),
                        0x13 | 0x14 => Some(v & !0xF0),
                        _ => None,
                    };
                    if let Some(m) = masked {
                        r.ar[index] = m;
                    }
                }
                r.ar_flip_flop = !r.ar_flip_flop;
            }
            0x3C2 => r.misc = v & !0x10,
            0x3C4 => r.sr_index = v & 7,
            0x3C5 => r.sr[r.sr_index as usize] = v & SR_MASK[r.sr_index as usize],
            0x3C7 => {
                r.dac_read_index = v;
                r.dac_sub_index = 0;
                r.dac_state = 3;
            }
            0x3C8 => {
                r.dac_write_index = v;
                r.dac_sub_index = 0;
                r.dac_state = 0;
            }
            0x3C9 => {
                r.dac_cache[r.dac_sub_index as usize] = v;
                r.dac_sub_index += 1;
                if r.dac_sub_index == 3 {
                    let i = r.dac_write_index as usize * 3;
                    let cache = r.dac_cache.clone();
                    r.palette[i..i + 3].copy_from_slice(&cache);
                    r.dac_sub_index = 0;
                    r.dac_write_index = r.dac_write_index.wrapping_add(1);
                }
            }
            0x3CE => r.gr_index = v & 0x0F,
            0x3CF => r.gr[r.gr_index as usize] = v & GR_MASK[r.gr_index as usize],
            0x3B4 | 0x3D4 => r.cr_index = v,
            0x3B5 | 0x3D5 => {
                // CR0-CR7 are write protected by CR11 bit 7 (except CR7 bit 4).
                if r.cr[0x11] & 0x80 != 0 && r.cr_index <= 7 {
                    if r.cr_index == 7 {
                        r.cr[7] = (r.cr[7] & !0x10) | (v & 0x10);
                    }
                    return;
                }
                r.cr[r.cr_index as usize] = v;
            }
            0x3BA | 0x3DA => r.fcr = v & 0x10,
            _ => {}
        }
    }

    /// Maps a window address to a VGA memory offset (or `None` outside the
    /// window selected by GR6).
    fn window_offset(&self, addr: u64) -> Option<usize> {
        let addr = addr as usize & 0x1FFFF;
        match (self.regs.gr[6] >> 2) & 3 {
            0 => Some(addr),
            1 => (addr < 0x10000).then_some(addr),
            2 => (0x10000..0x18000).contains(&addr).then(|| addr - 0x10000),
            _ => (addr >= 0x18000).then(|| addr - 0x18000),
        }
    }

    fn plane_word(&self, index: usize) -> u32 {
        let mut b = [0u8; 4];
        self.vram.read(index * 4, &mut b);
        u32::from_le_bytes(b)
    }

    fn mem_read(&mut self, addr: u64) -> u8 {
        if self.dispi_enabled() {
            // Banked access to the linear frame buffer (64 KiB window).
            let off = (self.dispi[5] as usize) << 16 | (addr as usize & 0xFFFF);
            let mut b = [0u8];
            self.vram.read(off, &mut b);
            return b[0];
        }
        let Some(addr) = self.window_offset(addr) else { return 0xFF };
        let r = &self.regs;
        let mut b = [0u8];
        if r.sr[4] & 0x08 != 0 {
            // chain 4
            self.vram.read(addr, &mut b);
            return b[0];
        }
        if r.gr[5] & 0x10 != 0 {
            // odd/even (text mode)
            let plane = (r.gr[4] & 2) as usize | (addr & 1);
            self.vram.read(((addr & !1) << 1) | plane, &mut b);
            return b[0];
        }
        let latch = self.plane_word(addr);
        self.regs.latch = latch;
        let r = &self.regs;
        if r.gr[5] & 0x08 == 0 {
            (latch >> ((r.gr[4] & 3) * 8)) as u8
        } else {
            // read mode 1: colour compare
            let mut v = (latch ^ mask16(r.gr[2])) & mask16(r.gr[7]);
            v |= v >> 16;
            v |= v >> 8;
            !(v as u8)
        }
    }

    fn mem_write(&mut self, addr: u64, val: u8) {
        if self.dispi_enabled() {
            let off = (self.dispi[5] as usize) << 16 | (addr as usize & 0xFFFF);
            self.redraw = true;
            return self.vram.write(off, &[val]);
        }
        let Some(addr) = self.window_offset(addr) else { return };
        let r = &self.regs;
        if r.sr[4] & 0x08 != 0 {
            if r.sr[2] & (1 << (addr & 3)) != 0 {
                self.vram.write(addr, &[val]);
            }
            return;
        }
        if r.gr[5] & 0x10 != 0 {
            let plane = (r.gr[4] & 2) as usize | (addr & 1);
            if r.sr[2] & (1 << plane) != 0 {
                self.vram.write(((addr & !1) << 1) | plane, &[val]);
            }
            return;
        }
        let latch = r.latch;
        let rotate = |v: u8| v.rotate_right((r.gr[3] & 7) as u32);
        let (mut v, bit_mask): (u32, u8) = match r.gr[5] & 3 {
            0 => {
                let v = rotate(val) as u32 * 0x0101_0101;
                let set_mask = mask16(r.gr[1]);
                ((v & !set_mask) | (mask16(r.gr[0]) & set_mask), r.gr[8])
            }
            1 => {
                let write_mask = mask16(r.sr[2]);
                let old = self.plane_word(addr);
                let new = (old & !write_mask) | (latch & write_mask);
                return self.vram.write(addr * 4, &new.to_le_bytes());
            }
            2 => (mask16(val & 0x0F), r.gr[8]),
            _ => (mask16(r.gr[0]), r.gr[8] & rotate(val)),
        };
        v = match r.gr[3] >> 3 {
            1 => v & latch,
            2 => v | latch,
            3 => v ^ latch,
            _ => v,
        };
        let bit_mask = bit_mask as u32 * 0x0101_0101;
        v = (v & bit_mask) | (latch & !bit_mask);
        let write_mask = mask16(r.sr[2]);
        let old = self.plane_word(addr);
        let new = (old & !write_mask) | (v & write_mask);
        self.vram.write(addr * 4, &new.to_le_bytes());
    }
}

/// Layout of the visible DISPI picture in video memory.
pub(crate) struct DispiGeometry {
    width: usize,
    height: usize,
    bpp: usize,
    bytes: usize,
    stride: usize,
    base: usize,
}

struct TextGeometry {
    cols: u32,
    rows: u32,
    cwidth: u32,
    cheight: u32,
}

struct GraphicsGeometry {
    width: u32,
    rows: u32,
    shift: u8,
}

fn c6(v: u8) -> u8 {
    let v = v & 0x3F;
    (v << 2) | (v >> 4)
}

fn c5(v: u8) -> u8 {
    let v = v & 0x1F;
    (v << 3) | (v >> 2)
}

impl PciDevice for StdVga {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn save_state(&self) -> Value {
        pci::with_config(save_fields!(self; dispi, vga_regs, regs), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; dispi, vga_regs, regs);
        self.redraw = true;
        self.cfg.restore(&state["config"])?;
        self.config_changed();
        Ok(())
    }

    fn save_blob(&self) -> Option<Vec<u8>> {
        Some(self.vram.to_vec())
    }

    fn restore_blob(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != self.vram.len() {
            bail!("invalid video memory in VM state");
        }
        self.vram.write(0, data);
        self.redraw = true;
        Ok(())
    }

    fn config_changed(&mut self) {
        let want = self.cfg.bar_address(self.vram_bar);
        if want == self.mapped_at {
            return;
        }
        let size = self.vram.len() as u64;
        if let Some(old) = self.mapped_at.take() {
            let _ = self.hv.unmap(old, size);
        }
        self.redraw = true;
        if let Some(addr) = want {
            // Prefer a mapping whose guest writes the hypervisor records.
            let map = |flags| {
                // SAFETY: vram lives as long as this device; unmapped in Drop.
                unsafe { self.hv.map(self.vram.as_ptr(), addr, size, flags).is_ok() }
            };
            let can_track = self.hv.dirty_tracking();
            self.tracking = can_track && map(MapFlags::RAM_DIRTY_TRACKED);
            if self.tracking || map(MapFlags::RAM) {
                self.mapped_at = Some(addr);
            }
        }
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        match bar {
            b if b == self.vram_bar => self.vram.read(offset as usize, data),
            2 => {
                let off = offset as usize;
                let v: u64 = match off {
                    0x400..=0x41F if self.legacy => {
                        let mut v = 0u64;
                        for i in 0..data.len() {
                            v |= (self.port_read(0x3C0 + (off - 0x400 + i) as u16) as u64) << (i * 8);
                        }
                        v
                    }
                    0x400..=0x41F => self.vga_regs[off - 0x400] as u64,
                    0x500..=0x517 => self.dispi_read((off - 0x500) / 2) as u64,
                    _ => 0,
                };
                crate::bus::write_le(data, v);
            }
            _ => data.fill(0xFF),
        }
    }

    fn bar_write(&mut self, bar: usize, offset: u64, data: &[u8]) {
        match bar {
            b if b == self.vram_bar => {
                self.vram.write(offset as usize, data);
                self.redraw = true;
            }
            2 => {
                let off = offset as usize;
                let v = crate::bus::read_le(data);
                match off {
                    0x400..=0x41F if self.legacy => {
                        for i in 0..data.len() {
                            self.port_write(0x3C0 + (off - 0x400 + i) as u16, (v >> (i * 8)) as u8);
                        }
                    }
                    0x400..=0x41F => self.vga_regs[off - 0x400] = v as u8,
                    0x500..=0x517 => self.dispi_write((off - 0x500) / 2, v as u16),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

impl Drop for StdVga {
    fn drop(&mut self) {
        if let Some(addr) = self.mapped_at.take() {
            let _ = self.hv.unmap(addr, self.vram.len() as u64);
        }
    }
}

/// An adapter with the VGA/VBE core (stdvga, VMware SVGA).
pub trait LegacyVga: Send {
    fn vga(&mut self) -> &mut StdVga;
}

impl LegacyVga for StdVga {
    fn vga(&mut self) -> &mut StdVga {
        self
    }
}

/// Legacy VGA I/O ports (0x3B0-0x3DF).
pub struct VgaPorts(pub Arc<Mutex<dyn LegacyVga>>);

impl PioDevice for VgaPorts {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        for (i, b) in data.iter_mut().enumerate() {
            *b = vga.port_read(VGA_PORTS + offset + i as u16);
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        // 16-bit writes set index and data register in one go.
        for (i, &b) in data.iter().enumerate() {
            vga.port_write(VGA_PORTS + offset + i as u16, b);
        }
    }
}

/// Bochs VBE DISPI ports: index at 0x1CE, data at 0x1CF (and 0x1D0).
pub struct DispiPorts(pub Arc<Mutex<dyn LegacyVga>>);

impl PioDevice for DispiPorts {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        let v = if offset == 0 { vga.regs.dispi_index } else { vga.dispi_read(vga.regs.dispi_index as usize) };
        crate::bus::write_le(data, v as u64);
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        let v = crate::bus::read_le(data) as u16;
        if offset == 0 {
            vga.regs.dispi_index = v;
        } else {
            let index = vga.regs.dispi_index as usize;
            vga.dispi_write(index, v);
        }
    }
}

/// The legacy video memory window at 0xA0000-0xBFFFF.
pub struct VgaWindow(pub Arc<Mutex<dyn LegacyVga>>);

impl MmioDevice for VgaWindow {
    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        for (i, b) in data.iter_mut().enumerate() {
            *b = vga.mem_read(offset + i as u64);
        }
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        let mut guard = self.0.lock().unwrap();
        let vga = guard.vga();
        for (i, &b) in data.iter().enumerate() {
            vga.mem_write(offset + i as u64, b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mask16;

    #[test]
    fn plane_masks() {
        assert_eq!(mask16(0b0101), 0x00FF_00FF);
        assert_eq!(mask16(0x0F), 0xFFFF_FFFF);
    }
}
