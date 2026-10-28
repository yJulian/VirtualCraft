//! Bochs/QEMU "stdvga" display adapter (PCI 1234:1111) with the VBE DISPI
//! interface in BAR2. OVMF's QemuVideoDxe drives it for the UEFI GOP, which
//! Linux (efifb/simpledrm, bochs-drm) and Windows (basic display) use.

use std::sync::Arc;

use anyhow::{bail, Result};
use serde_json::Value;

use crate::memory::HostBuffer;
use crate::partition::Partition;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};
use crate::sys::map_flags;

pub const VRAM_SIZE: usize = 16 << 20;
const DISPI_ID: u16 = 0xB0C5;
const DISPI_ENABLED: u16 = 0x01;
const DISPI_GETCAPS: u16 = 0x02;
const MAX_XRES: u16 = 2560;
const MAX_YRES: u16 = 1600;

pub struct StdVga {
    cfg: PciConfig,
    partition: Arc<Partition>,
    vram: HostBuffer,
    mapped_at: Option<u64>,
    dispi: [u16; 16],
    vga_regs: [u8; 0x20],
}

impl StdVga {
    pub fn new(partition: Arc<Partition>) -> Result<Self> {
        let mut cfg = PciConfig::new(0x1234, 0x1111, 0x03_00_00, 0x02);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: VRAM_SIZE as u64, prefetchable: true });
        cfg.add_bar(2, BarSpec { kind: BarKind::Mem32, size: 0x1000, prefetchable: false });
        let mut dispi = [0u16; 16];
        dispi[0] = DISPI_ID;
        dispi[3] = 32;
        dispi[0xA] = (VRAM_SIZE >> 16) as u16;
        Ok(StdVga {
            cfg,
            partition,
            vram: HostBuffer::new(VRAM_SIZE)?,
            mapped_at: None,
            dispi,
            vga_regs: [0; 0x20],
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
        match index {
            0 | 0xA => {} // id, memory size: read-only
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

    /// Visible resolution while a graphics mode is active.
    pub fn resolution(&self) -> Option<(u32, u32)> {
        (self.dispi[4] & DISPI_ENABLED != 0).then(|| (self.dispi[1] as u32, self.dispi[2] as u32))
    }

    /// Current picture as RGBA, if a linear graphics mode is active.
    pub fn snapshot(&self) -> Option<(u32, u32, Vec<u8>)> {
        if self.dispi[4] & DISPI_ENABLED == 0 || self.dispi[3] != 32 {
            return None;
        }
        let (w, h) = (self.dispi[1] as usize, self.dispi[2] as usize);
        if w == 0 || h == 0 {
            return None;
        }
        let stride = self.dispi[6].max(self.dispi[1]) as usize * 4;
        let base = self.dispi[9] as usize * stride + self.dispi[8] as usize * 4;
        let mut rgba = vec![0u8; w * h * 4];
        let mut row = vec![0u8; w * 4];
        for y in 0..h {
            self.vram.read(base + y * stride, &mut row);
            for (dst, src) in rgba[y * w * 4..(y + 1) * w * 4].chunks_exact_mut(4).zip(row.chunks_exact(4)) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 0xFF;
            }
        }
        Some((w as u32, h as u32, rgba))
    }
}

impl PciDevice for StdVga {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn save_state(&self) -> Value {
        pci::with_config(save_fields!(self; dispi, vga_regs), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; dispi, vga_regs);
        self.cfg.restore(&state["config"])?;
        self.config_changed();
        Ok(())
    }

    fn save_blob(&self) -> Option<Vec<u8>> {
        Some(self.vram.to_vec())
    }

    fn restore_blob(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != VRAM_SIZE {
            bail!("invalid video memory in VM state");
        }
        self.vram.write(0, data);
        Ok(())
    }

    fn config_changed(&mut self) {
        let want = self.cfg.bar_address(0);
        if want == self.mapped_at {
            return;
        }
        if let Some(old) = self.mapped_at.take() {
            let _ = self.partition.unmap_range(old, VRAM_SIZE as u64);
        }
        if let Some(addr) = want {
            // SAFETY: vram lives as long as this device; unmapped in Drop.
            let ok = unsafe {
                self.partition
                    .map_range(self.vram.as_ptr(), addr, VRAM_SIZE as u64, map_flags::RWX)
                    .is_ok()
            };
            if ok {
                self.mapped_at = Some(addr);
            }
        }
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        match bar {
            0 => self.vram.read(offset as usize, data),
            2 => {
                let off = offset as usize;
                let v: u64 = match off {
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
            0 => self.vram.write(offset as usize, data),
            2 => {
                let off = offset as usize;
                let v = crate::bus::read_le(data);
                match off {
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
            let _ = self.partition.unmap_range(addr, VRAM_SIZE as u64);
        }
    }
}
