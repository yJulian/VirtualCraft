//! PCI: configuration space, BAR handling, the i440FX/PIIX chipset devices
//! that firmware and guests expect, and BAR-based access dispatch.

use std::sync::{Arc, Mutex, RwLock};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::bus::{read_le, write_le, PioDevice};
use crate::state::{load_fields, save_fields};

pub const CONFIG_ADDRESS_PORT: u16 = 0xCF8;
/// PIIX reset control register (byte access at 0xCF9).
pub const RESET_CONTROL_PORT: u16 = 0xCF9;
/// Fixed ACPI PM I/O base (PIIX4 PMBA as OVMF programs it on i440FX).
pub const PM_IO_BASE: u16 = 0xB000;

/// GSI of a slot's INTx pin (0 = INTA), as described by the DSDT's _PRT.
pub fn intx_gsi(slot: u8, pin: u8) -> u8 {
    16 + (slot + pin) % 8
}

const COMMAND_IO: u16 = 1 << 0;
const COMMAND_MEM: u16 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    Io,
    Mem32,
    /// 64-bit memory BAR (uses this and the next BAR slot).
    Mem64,
}

#[derive(Debug, Clone, Copy)]
pub struct BarSpec {
    pub kind: BarKind,
    pub size: u64,
    pub prefetchable: bool,
}

/// 256-byte type-0 configuration space with write masks.
pub struct PciConfig {
    data: [u8; 256],
    wmask: [u8; 256],
    bars: [Option<BarSpec>; 6],
    last_cap: u8,
    next_cap: usize,
}

impl PciConfig {
    pub fn new(vendor: u16, device: u16, class: u32, revision: u8) -> Self {
        let mut data = [0u8; 256];
        data[0..2].copy_from_slice(&vendor.to_le_bytes());
        data[2..4].copy_from_slice(&device.to_le_bytes());
        data[8] = revision;
        data[9] = class as u8; // prog-if
        data[10] = (class >> 8) as u8; // subclass
        data[11] = (class >> 16) as u8; // class
        let mut wmask = [0u8; 256];
        wmask[0x04] = 0x07; // IO, MEM, bus master
        wmask[0x05] = 0x04; // INTx disable
        wmask[0x0C] = 0xFF; // cache line size
        wmask[0x0D] = 0xFF; // latency timer
        wmask[0x3C] = 0xFF; // interrupt line
        PciConfig {
            data,
            wmask,
            bars: [None; 6],
            last_cap: 0,
            next_cap: 0x40,
        }
    }

    pub fn set_header_type(&mut self, header: u8) {
        self.data[0x0E] = header;
    }

    pub fn set_subsystem(&mut self, vendor: u16, id: u16) {
        self.data[0x2C..0x2E].copy_from_slice(&vendor.to_le_bytes());
        self.data[0x2E..0x30].copy_from_slice(&id.to_le_bytes());
    }

    pub fn set_interrupt_pin(&mut self, pin: u8) {
        self.data[0x3D] = pin;
    }

    pub fn interrupt_line(&self) -> u8 {
        self.data[0x3C]
    }

    /// Makes `range` freely writable (chipset scratch registers).
    pub fn set_writable(&mut self, range: std::ops::Range<usize>) {
        self.wmask[range].fill(0xFF);
    }

    /// Sets a register value directly (no write mask).
    pub fn set_u8(&mut self, off: usize, v: u8) {
        self.data[off] = v;
    }

    pub fn set_u16(&mut self, off: usize, v: u16) {
        self.data[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub fn set_u32(&mut self, off: usize, v: u32) {
        self.data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn u16_at(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.data[off], self.data[off + 1]])
    }

    pub fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.data[off..off + 4].try_into().unwrap())
    }

    pub fn command(&self) -> u16 {
        self.u16_at(0x04)
    }

    pub fn add_bar(&mut self, index: usize, spec: BarSpec) {
        assert!(spec.size.is_power_of_two());
        let off = 0x10 + index * 4;
        let (type_bits, ro_bits): (u32, u32) = match spec.kind {
            BarKind::Io => (0x1, 0x3),
            BarKind::Mem32 => ((spec.prefetchable as u32) << 3, 0xF),
            BarKind::Mem64 => (0x4 | (spec.prefetchable as u32) << 3, 0xF),
        };
        let size = spec.size.max(if spec.kind == BarKind::Io { 4 } else { 16 });
        let mask = (!(size - 1)) as u32 & !ro_bits;
        self.set_u32(off, type_bits);
        self.wmask[off..off + 4].copy_from_slice(&mask.to_le_bytes());
        if spec.kind == BarKind::Mem64 {
            let hi = (!(size - 1) >> 32) as u32;
            self.wmask[off + 4..off + 8].copy_from_slice(&hi.to_le_bytes());
        }
        self.bars[index] = Some(spec);
    }

    pub fn bar(&self, index: usize) -> Option<BarSpec> {
        self.bars[index]
    }

    /// Current address of a BAR if its decoding is enabled and it is placed.
    pub fn bar_address(&self, index: usize) -> Option<u64> {
        let spec = self.bars[index]?;
        let raw = self.u32_at(0x10 + index * 4) as u64;
        let (addr, enabled) = match spec.kind {
            BarKind::Io => (raw & !0x3, self.command() & COMMAND_IO != 0),
            BarKind::Mem32 => (raw & !0xF, self.command() & COMMAND_MEM != 0),
            BarKind::Mem64 => {
                let hi = self.u32_at(0x14 + index * 4) as u64;
                ((raw & !0xF) | hi << 32, self.command() & COMMAND_MEM != 0)
            }
        };
        (enabled && addr != 0 && !(spec.kind == BarKind::Io && addr >= 0x1_0000)).then_some(addr)
    }

    /// Appends a capability; `bytes[0]` is the cap ID, `bytes[1]` (next) is
    /// filled in. `writable` lists byte offsets within the capability.
    pub fn add_capability(&mut self, bytes: &[u8], writable: &[usize]) -> usize {
        let off = self.next_cap;
        assert!(off + bytes.len() <= 256, "PCI capabilities do not fit into the configuration space");
        self.data[off..off + bytes.len()].copy_from_slice(bytes);
        self.data[off + 1] = 0;
        for &w in writable {
            self.wmask[off + w] = 0xFF;
        }
        if self.last_cap == 0 {
            self.data[0x34] = off as u8;
            self.data[0x06] |= 0x10; // status: capability list
        } else {
            self.data[self.last_cap as usize + 1] = off as u8;
        }
        self.last_cap = off as u8;
        self.next_cap = (off + bytes.len() + 3) & !3;
        off
    }

    pub fn interrupt_pin(&self) -> u8 {
        self.data[0x3D]
    }

    /// Adds a 64-bit capable MSI capability with one vector; returns its offset.
    pub fn add_msi_capability(&mut self) -> usize {
        let mut cap = vec![0x05, 0, 0x80, 0x00];
        cap.resize(14, 0);
        // control (enable), address low/high, data
        self.add_capability(&cap, &[2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13])
    }

    /// The MSI message `(address, data)` if the capability at `cap` is enabled.
    pub fn msi_message(&self, cap: usize) -> Option<(u64, u32)> {
        if self.data[cap + 2] & 1 == 0 {
            return None;
        }
        let addr = self.u32_at(cap + 4) as u64 | (self.u32_at(cap + 8) as u64) << 32;
        Some((addr, self.u16_at(cap + 12) as u32))
    }

    pub fn read(&self, offset: usize, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            *b = self.data.get(offset + i).copied().unwrap_or(0);
        }
    }

    pub fn write(&mut self, offset: usize, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let o = offset + i;
            if o < 256 {
                let m = self.wmask[o];
                self.data[o] = (self.data[o] & !m) | (b & m);
            }
        }
    }

    pub fn raw_mut(&mut self) -> &mut [u8; 256] {
        &mut self.data
    }

    /// Register contents for snapshots (layout and write masks are fixed).
    pub fn save(&self) -> Value {
        json!(self.data.to_vec())
    }

    pub fn restore(&mut self, state: &Value) -> Result<()> {
        let data: Vec<u8> = serde_json::from_value(state.clone())?;
        if data.len() != 256 {
            bail!("invalid PCI configuration space in VM state");
        }
        self.data.copy_from_slice(&data);
        Ok(())
    }
}

pub trait PciDevice: Send {
    fn config(&self) -> &PciConfig;
    fn config_mut(&mut self) -> &mut PciConfig;

    fn config_read(&mut self, offset: usize, data: &mut [u8]) {
        self.config().read(offset, data);
    }

    fn config_write(&mut self, offset: usize, data: &[u8]) {
        self.config_mut().write(offset, data);
        self.config_changed();
    }

    /// Called after configuration writes (e.g. to (re)map RAM-backed BARs).
    fn config_changed(&mut self) {}

    fn bar_read(&mut self, _bar: usize, _offset: u64, data: &mut [u8]) {
        data.fill(0xFF);
    }

    fn bar_write(&mut self, _bar: usize, _offset: u64, _data: &[u8]) {}

    /// State for live snapshots: the configuration space; devices with
    /// registers of their own add them (see [`with_config`]).
    fn save_state(&self) -> Value {
        json!({ "config": self.config().save() })
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        self.config_mut().restore(&state["config"])?;
        self.config_changed();
        Ok(())
    }

    /// Bulk contents (video memory) saved next to the register state.
    fn save_blob(&self) -> Option<Vec<u8>> {
        None
    }

    fn restore_blob(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
}

/// Adds the configuration space to a device's register state.
pub fn with_config(mut state: Value, cfg: &PciConfig) -> Value {
    state["config"] = cfg.save();
    state
}

/// A device with only configuration space (chipset functions).
pub struct ConfigOnly {
    pub cfg: PciConfig,
    /// Registers that read back fixed values regardless of writes.
    fixed: Vec<(usize, Vec<u8>)>,
}

impl PciDevice for ConfigOnly {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }
    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }
    fn config_read(&mut self, offset: usize, data: &mut [u8]) {
        self.cfg.read(offset, data);
        for (off, bytes) in &self.fixed {
            for (i, b) in data.iter_mut().enumerate() {
                let o = offset + i;
                if o >= *off && o < off + bytes.len() {
                    *b = bytes[o - off];
                }
            }
        }
    }
}

/// i440FX host bridge (00:00.0).
pub fn host_bridge() -> ConfigOnly {
    let mut cfg = PciConfig::new(0x8086, 0x1237, 0x06_00_00, 0x02);
    cfg.set_writable(0x40..0x100); // PAM, SMRAM, ... (all RAM for us)
    ConfigOnly { cfg, fixed: Vec::new() }
}

/// PIIX3 PCI-to-ISA bridge (00:01.0).
pub fn isa_bridge() -> ConfigOnly {
    let mut cfg = PciConfig::new(0x8086, 0x7000, 0x06_01_00, 0x00);
    cfg.set_header_type(0x80); // multi-function
    cfg.set_writable(0x40..0x100); // PIRQ routing etc.
    ConfigOnly { cfg, fixed: Vec::new() }
}

/// PIIX4 power management function (00:01.3): PM I/O space fixed at
/// `pm_base` (see [`crate::acpi::pm_io_base`]) and already enabled, so
/// firmware keeps it there.
pub fn pm_function(pm_base: u16) -> ConfigOnly {
    let mut cfg = PciConfig::new(0x8086, 0x7113, 0x06_80_00, 0x03);
    cfg.set_writable(0x40..0x100);
    let pmba = (pm_base as u32 | 1).to_le_bytes().to_vec();
    ConfigOnly {
        cfg,
        fixed: vec![(0x40, pmba), (0x80, vec![0x01])],
    }
}

/// A BAR currently decoded by a device.
#[derive(Clone, Copy)]
struct BarWindow {
    start: u64,
    len: u64,
    io: bool,
    slot: usize,
    bar: usize,
}

pub struct PciSlot {
    pub devfn: u8,
    pub dev: Arc<Mutex<dyn PciDevice>>,
}

/// All PCI functions on bus 0 plus the decoded BAR windows.
pub struct PciBus {
    slots: Vec<PciSlot>,
    windows: RwLock<Vec<BarWindow>>,
}

impl PciBus {
    pub fn new(slots: Vec<PciSlot>) -> Arc<Self> {
        let bus = Arc::new(PciBus {
            slots,
            windows: RwLock::new(Vec::new()),
        });
        bus.refresh_windows();
        bus
    }

    /// Recomputes the decoded BARs (after configuration changes or a restore).
    pub fn refresh_windows(&self) {
        let mut windows = Vec::new();
        for (slot, s) in self.slots.iter().enumerate() {
            let dev = s.dev.lock().unwrap();
            let cfg = dev.config();
            for bar in 0..6 {
                if let (Some(spec), Some(start)) = (cfg.bar(bar), cfg.bar_address(bar)) {
                    windows.push(BarWindow {
                        start,
                        len: spec.size,
                        io: spec.kind == BarKind::Io,
                        slot,
                        bar,
                    });
                }
            }
        }
        *self.windows.write().unwrap() = windows;
    }

    fn find(&self, addr: u64, io: bool) -> Option<BarWindow> {
        self.windows
            .read()
            .unwrap()
            .iter()
            .find(|w| w.io == io && addr >= w.start && addr < w.start + w.len)
            .copied()
    }

    /// Dispatches a memory access to a PCI BAR; false if nothing decodes it.
    pub fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> bool {
        let Some(w) = self.find(gpa, false) else { return false };
        self.slots[w.slot].dev.lock().unwrap().bar_read(w.bar, gpa - w.start, data);
        true
    }

    pub fn mmio_write(&self, gpa: u64, data: &[u8]) -> bool {
        let Some(w) = self.find(gpa, false) else { return false };
        self.slots[w.slot].dev.lock().unwrap().bar_write(w.bar, gpa - w.start, data);
        true
    }

    pub fn io_read(&self, port: u16, data: &mut [u8]) -> bool {
        let Some(w) = self.find(port as u64, true) else { return false };
        self.slots[w.slot].dev.lock().unwrap().bar_read(w.bar, port as u64 - w.start, data);
        true
    }

    pub fn io_write(&self, port: u16, data: &[u8]) -> bool {
        let Some(w) = self.find(port as u64, true) else { return false };
        self.slots[w.slot].dev.lock().unwrap().bar_write(w.bar, port as u64 - w.start, data);
        true
    }

    pub fn slots(&self) -> &[PciSlot] {
        &self.slots
    }

    fn slot(&self, devfn: u8) -> Option<&PciSlot> {
        self.slots.iter().find(|s| s.devfn == devfn)
    }

    pub fn config_read(&self, devfn: u8, offset: usize, data: &mut [u8]) {
        match self.slot(devfn) {
            Some(s) => s.dev.lock().unwrap().config_read(offset, data),
            None => data.fill(0xFF),
        }
    }

    pub fn config_write(&self, devfn: u8, offset: usize, data: &[u8]) {
        if let Some(s) = self.slot(devfn) {
            s.dev.lock().unwrap().config_write(offset, data);
            if offset < 0x40 {
                self.refresh_windows();
            }
        }
    }

    /// Firmware role for direct kernel boot: assigns BARs, enables decoding
    /// and sets interrupt lines.
    pub fn assign_resources(&self, mut mmio: u64, mut io: u64) {
        for s in &self.slots {
            let specs: Vec<(usize, BarSpec)> = {
                let dev = s.dev.lock().unwrap();
                (0..6).filter_map(|i| dev.config().bar(i).map(|b| (i, b))).collect()
            };
            if specs.is_empty() {
                continue;
            }
            for (i, spec) in specs {
                let off = 0x10 + i * 4;
                if spec.kind == BarKind::Io {
                    io = (io + spec.size - 1) & !(spec.size - 1);
                    self.config_write(s.devfn, off, &(io as u32).to_le_bytes());
                    io += spec.size;
                } else {
                    mmio = (mmio + spec.size - 1) & !(spec.size - 1);
                    self.config_write(s.devfn, off, &(mmio as u32).to_le_bytes());
                    if spec.kind == BarKind::Mem64 {
                        self.config_write(s.devfn, off + 4, &((mmio >> 32) as u32).to_le_bytes());
                    }
                    mmio += spec.size;
                }
            }
            let pin = s.dev.lock().unwrap().config().interrupt_pin();
            if pin != 0 {
                self.config_write(s.devfn, 0x3C, &[intx_gsi(s.devfn >> 3, pin - 1)]);
            }
            self.config_write(s.devfn, 0x04, &0x0007u16.to_le_bytes());
        }
    }
}

/// Configuration mechanism #1 at 0xCF8/0xCFC plus the reset control
/// register at 0xCF9. Unclaimed I/O ports are forwarded to PCI I/O BARs by
/// the main bus.
pub struct PciConfigPorts {
    bus: Arc<PciBus>,
    address: u32,
    on_reset: Box<dyn Fn() + Send>,
}

impl PciConfigPorts {
    pub fn new(bus: Arc<PciBus>, on_reset: Box<dyn Fn() + Send>) -> Self {
        PciConfigPorts {
            bus,
            address: 0,
            on_reset,
        }
    }

    fn target(&self, port_offset: u16) -> Option<(u8, usize)> {
        if self.address & 0x8000_0000 == 0 {
            return None;
        }
        let bus = (self.address >> 16) & 0xFF;
        if bus != 0 {
            return None;
        }
        let devfn = ((self.address >> 8) & 0xFF) as u8;
        let reg = (self.address & 0xFC) as usize + (port_offset as usize - 4);
        Some((devfn, reg))
    }
}

impl PioDevice for PciConfigPorts {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; address))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; address);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        match offset {
            0 if data.len() == 4 => write_le(data, self.address as u64),
            4..=7 => match self.target(offset) {
                Some((devfn, reg)) => self.bus.config_read(devfn, reg, data),
                None => data.fill(0xFF),
            },
            _ => data.fill(0),
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        match offset {
            0 if data.len() == 4 => self.address = read_le(data) as u32,
            1 if data.len() == 1 => {
                // 0xCF9: bit 2 starts a (hard/soft) reset.
                if data[0] & 0x04 != 0 {
                    (self.on_reset)();
                }
            }
            4..=7 => {
                if let Some((devfn, reg)) = self.target(offset) {
                    self.bus.config_write(devfn, reg, data);
                }
            }
            _ => {}
        }
    }
}
