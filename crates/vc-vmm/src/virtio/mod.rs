//! virtio 1.x devices on the PCI transport ("modern" interface, MSI-X).

pub mod balloon;
pub mod blk;
pub mod fs;
pub mod net;
pub mod rng;
pub mod vsock;
#[cfg(test)]
mod test_queue;

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::{read_le, write_le};
use crate::devices::ioapic::IoApic;
use crate::memory::GuestMemory;
use crate::hv::HvVm;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VENDOR_VIRTIO: u16 = 0x1AF4;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

/// Most bytes of one request a device holds in host memory (data to write,
/// data to read, a command). The guest picks the lengths of its buffers, so
/// a device checks them against this before it allocates; real drivers stay
/// far below (Linux: about 1 MiB per request, 4 MiB at most).
pub const MAX_REQUEST: usize = 64 << 20;

const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

// BAR0 layout
const BAR0_SIZE: u64 = 0x8000;
const COMMON_CFG: u64 = 0x0000;
const ISR_CFG: u64 = 0x1000;
const DEVICE_CFG: u64 = 0x2000;
const NOTIFY_CFG: u64 = 0x3000;
const NOTIFY_MULTIPLIER: u32 = 4;
const MSIX_TABLE: u64 = 0x4000;
const MSIX_PBA: u64 = 0x5000;
const NO_VECTOR: u16 = 0xFFFF;

/// A split virtqueue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Virtqueue {
    pub max_size: u16,
    pub size: u16,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub last_avail: u16,
    pub msix_vector: u16,
}

impl Virtqueue {
    pub fn new(max_size: u16) -> Self {
        Virtqueue {
            max_size,
            size: max_size,
            ready: false,
            desc: 0,
            avail: 0,
            used: 0,
            last_avail: 0,
            msix_vector: NO_VECTOR,
        }
    }

    fn reset(&mut self) {
        *self = Virtqueue::new(self.max_size);
    }

    /// Takes the next available descriptor chain.
    pub fn pop(&mut self, mem: &GuestMemory) -> Option<Chain> {
        if !self.ready || self.size == 0 {
            return None;
        }
        // The ring addresses are the guest's: sums that leave the address
        // space name no memory.
        let avail_idx = mem.read_u16(self.avail.checked_add(2)?).ok()?;
        if avail_idx == self.last_avail {
            return None;
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
        let slot = self.last_avail % self.size;
        let head = mem.read_u16(self.avail.checked_add(4 + slot as u64 * 2)?).ok()?;
        self.last_avail = self.last_avail.wrapping_add(1);

        let mut descs = Vec::new();
        let mut idx = head;
        for _ in 0..self.size {
            if idx >= self.size {
                break;
            }
            let mut raw = [0u8; 16];
            let Some(at) = self.desc.checked_add(idx as u64 * 16) else { break };
            if mem.read(at, &mut raw).is_err() {
                break;
            }
            let flags = u16::from_le_bytes([raw[12], raw[13]]);
            descs.push(Desc {
                addr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
                len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
                write: flags & DESC_F_WRITE != 0,
            });
            if flags & DESC_F_NEXT == 0 {
                break;
            }
            idx = u16::from_le_bytes([raw[14], raw[15]]);
        }
        Some(Chain { head, descs })
    }

    /// Returns a chain to the driver.
    pub fn push_used(&mut self, mem: &GuestMemory, head: u16, len: u32) {
        // A device finishes requests on its own schedule: the driver may have
        // disabled the queue or set its size to 0 in the meantime.
        if !self.ready || self.size == 0 {
            return;
        }
        let Some(idx_at) = self.used.checked_add(2) else { return };
        let Ok(used_idx) = mem.read_u16(idx_at) else { return };
        let Some(elem) = self.used.checked_add(4 + (used_idx % self.size) as u64 * 8).filter(|e| e.checked_add(4).is_some()) else { return };
        let _ = mem.write_u32(elem, head as u32);
        let _ = mem.write_u32(elem + 4, len);
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        let _ = mem.write_u16(idx_at, used_idx.wrapping_add(1));
    }
}

#[derive(Debug, Clone)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub write: bool,
}

/// A descriptor chain: device-readable buffers followed by writable ones.
pub struct Chain {
    pub head: u16,
    pub descs: Vec<Desc>,
}

impl Chain {
    /// Size of all device-readable buffers (what [`Chain::read_all`] reads,
    /// unless a buffer lies outside guest memory).
    pub fn readable_len(&self) -> usize {
        self.descs.iter().filter(|d| !d.write).map(|d| d.len as usize).sum()
    }

    /// All device-readable bytes, concatenated. Buffers outside guest memory
    /// are skipped; reading stops before [`MAX_REQUEST`] bytes are exceeded,
    /// because the guest chooses the lengths.
    pub fn read_all(&self, mem: &GuestMemory) -> Vec<u8> {
        let mut out = Vec::new();
        for d in self.descs.iter().filter(|d| !d.write) {
            if d.len as usize > MAX_REQUEST - out.len() {
                break;
            }
            // Checked first: a length is only trusted once it names real memory.
            if !mem.is_ram(d.addr, d.len as usize) {
                continue;
            }
            let start = out.len();
            out.resize(start + d.len as usize, 0);
            if mem.read(d.addr, &mut out[start..]).is_err() {
                out.truncate(start);
            }
        }
        out
    }

    pub fn writable_len(&self) -> usize {
        self.descs.iter().filter(|d| d.write).map(|d| d.len as usize).sum()
    }

    /// Writes `data` into the device-writable buffers; returns bytes written.
    pub fn write_all(&self, mem: &GuestMemory, mut data: &[u8]) -> usize {
        let mut written = 0;
        for d in self.descs.iter().filter(|d| d.write) {
            if data.is_empty() {
                break;
            }
            let n = (d.len as usize).min(data.len());
            if mem.write(d.addr, &data[..n]).is_err() {
                break;
            }
            data = &data[n..];
            written += n;
        }
        written
    }
}

/// Device-specific half of a virtio device.
pub trait VirtioDevice: Send {
    /// virtio device type (1 = net, 2 = block).
    fn device_type(&self) -> u16;
    fn pci_class(&self) -> u32;
    /// Device-specific feature bits (VERSION_1 is added by the transport).
    fn features(&self) -> u64;
    fn num_queues(&self) -> usize;
    fn queue_max_size(&self) -> u16 {
        256
    }
    fn read_config(&self, offset: u64, data: &mut [u8]);
    fn write_config(&mut self, _offset: u64, _data: &[u8]) {}
    /// Handles available buffers of `queue`; returns true if any were used.
    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool;
    /// Another queue to run after this one (replies to what `process` took).
    fn follow_up(&self, _queue: usize) -> Option<usize> {
        None
    }
    fn reset(&mut self) {}
    /// The driver accepted these features (FEATURES_OK); queue roles may depend on them.
    fn set_driver_features(&mut self, _features: u64) {}
    /// Device state for live snapshots (`None`: nothing beyond the transport's).
    fn save_state(&self) -> Option<Value> {
        None
    }
    fn restore_state(&mut self, _state: &Value) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct MsixEntry {
    addr: u64,
    data: u32,
    masked: bool,
}

/// virtio-pci transport (implements the PCI function).
pub struct VirtioPci {
    cfg: PciConfig,
    msix_cap: usize,
    dev: Box<dyn VirtioDevice>,
    mem: Arc<GuestMemory>,
    hv: Arc<dyn HvVm>,
    /// Legacy INTx: IOAPIC and GSI (as routed by the DSDT's _PRT).
    intx: Option<(Arc<Mutex<IoApic>>, u8)>,
    device_feature_sel: u32,
    driver_feature_sel: u32,
    driver_features: u64,
    status: u8,
    config_generation: u8,
    queue_sel: u16,
    queues: Vec<Virtqueue>,
    config_vector: u16,
    isr: u8,
    msix: Vec<MsixEntry>,
    msix_pending: u64,
}

impl VirtioPci {
    pub fn new(
        dev: Box<dyn VirtioDevice>,
        mem: Arc<GuestMemory>,
        hv: Arc<dyn HvVm>,
        intx: Option<(Arc<Mutex<IoApic>>, u8)>,
    ) -> Self {
        let n = dev.num_queues();
        let device_id = 0x1040 + dev.device_type();
        let mut cfg = PciConfig::new(VENDOR_VIRTIO, device_id, dev.pci_class(), 0x01);
        cfg.set_subsystem(VENDOR_VIRTIO, 0x40);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: BAR0_SIZE, prefetchable: false });

        let vcap = |cfg_type: u8, offset: u64, length: u32, extra: Option<u32>| -> Vec<u8> {
            let mut c = vec![0x09, 0, if extra.is_some() { 20 } else { 16 }, cfg_type, 0, 0, 0, 0];
            c.extend_from_slice(&(offset as u32).to_le_bytes());
            c.extend_from_slice(&length.to_le_bytes());
            if let Some(e) = extra {
                c.extend_from_slice(&e.to_le_bytes());
            }
            c
        };
        cfg.add_capability(&vcap(1, COMMON_CFG, 0x38, None), &[]);
        cfg.add_capability(&vcap(2, NOTIFY_CFG, NOTIFY_MULTIPLIER * n as u32, Some(NOTIFY_MULTIPLIER)), &[]);
        cfg.add_capability(&vcap(3, ISR_CFG, 1, None), &[]);
        cfg.add_capability(&vcap(4, DEVICE_CFG, 0x100, None), &[]);
        let vectors = n + 1;
        let mut msix = vec![0x11, 0];
        msix.extend_from_slice(&((vectors - 1) as u16).to_le_bytes());
        msix.extend_from_slice(&(MSIX_TABLE as u32).to_le_bytes()); // BIR 0
        msix.extend_from_slice(&(MSIX_PBA as u32).to_le_bytes());
        let msix_cap = cfg.add_capability(&msix, &[3]); // enable / function mask

        let queues = (0..n).map(|_| Virtqueue::new(dev.queue_max_size())).collect();
        VirtioPci {
            cfg,
            msix_cap,
            dev,
            mem,
            hv,
            intx,
            device_feature_sel: 0,
            driver_feature_sel: 0,
            driver_features: 0,
            status: 0,
            config_generation: 0,
            queue_sel: 0,
            queues,
            config_vector: NO_VECTOR,
            isr: 0,
            msix: vec![MsixEntry { masked: true, ..Default::default() }; vectors],
            msix_pending: 0,
        }
    }

    /// Number of queues (fuzz harness).
    #[cfg(feature = "fuzzing")]
    pub fn queue_count(&self) -> usize {
        self.queues.len()
    }

    fn device_features(&self) -> u64 {
        self.dev.features() | VIRTIO_F_VERSION_1
    }

    fn msix_enabled(&self) -> bool {
        self.cfg.u16_at(self.msix_cap + 2) & 0x8000 != 0
    }

    fn msix_function_masked(&self) -> bool {
        self.cfg.u16_at(self.msix_cap + 2) & 0x4000 != 0
    }

    fn deliver_msix(&mut self, vector: u16) {
        let Some(entry) = self.msix.get(vector as usize).copied() else { return };
        if entry.masked || self.msix_function_masked() {
            self.msix_pending |= 1 << vector;
            return;
        }
        deliver_msi(&*self.hv, entry.addr, entry.data);
    }

    fn signal(&mut self, vector: u16, isr_bit: u8) {
        if self.msix_enabled() {
            if vector != NO_VECTOR {
                self.deliver_msix(vector);
            }
        } else {
            self.isr |= isr_bit;
            if let Some((ioapic, gsi)) = &self.intx {
                ioapic.lock().unwrap().trigger(*gsi);
            }
        }
    }

    /// Runs the device for `queue` and interrupts the guest if needed.
    pub fn kick(&mut self, queue: usize) {
        if self.status & STATUS_DRIVER_OK == 0 || queue >= self.queues.len() {
            return;
        }
        if self.dev.process(queue, &mut self.queues, &self.mem) {
            let v = self.queues[queue].msix_vector;
            self.signal(v, 1);
        }
        if let Some(next) = self.dev.follow_up(queue) {
            self.kick(next);
        }
    }

    /// Tells the driver that the device configuration changed (config-change
    /// interrupt), e.g. a new balloon target.
    pub fn notify_config_change(&mut self) {
        if self.status & STATUS_DRIVER_OK == 0 {
            return;
        }
        self.config_generation = self.config_generation.wrapping_add(1);
        self.signal(self.config_vector, 2);
    }

    /// Access to the queues for device-side actions outside `kick` (returning
    /// a held-back balloon stats buffer).
    pub fn with_queues<R>(&mut self, f: impl FnOnce(&mut [Virtqueue], &GuestMemory) -> R) -> R {
        f(&mut self.queues, &self.mem)
    }

    /// Interrupts the driver for `queue` (after the device used buffers outside `kick`).
    pub fn notify_queue(&mut self, queue: usize) {
        if let Some(q) = self.queues.get(queue) {
            let v = q.msix_vector;
            self.signal(v, 1);
        }
    }

    fn reset(&mut self) {
        self.status = 0;
        self.driver_features = 0;
        self.isr = 0;
        self.config_vector = NO_VECTOR;
        self.queue_sel = 0;
        for q in &mut self.queues {
            q.reset();
        }
        self.dev.reset();
    }

    fn common_read(&self, off: u64) -> u64 {
        let q = self.queues.get(self.queue_sel as usize);
        match off {
            0x00 => self.device_feature_sel as u64,
            0x04 => match self.device_feature_sel {
                0 => self.device_features() & 0xFFFF_FFFF,
                1 => self.device_features() >> 32,
                _ => 0,
            },
            0x08 => self.driver_feature_sel as u64,
            0x0C => match self.driver_feature_sel {
                0 => self.driver_features & 0xFFFF_FFFF,
                1 => self.driver_features >> 32,
                _ => 0,
            },
            0x10 => self.config_vector as u64,
            0x12 => self.queues.len() as u64,
            0x14 => self.status as u64,
            0x15 => self.config_generation as u64,
            0x16 => self.queue_sel as u64,
            0x18 => q.map_or(0, |q| q.size as u64),
            0x1A => q.map_or(NO_VECTOR as u64, |q| q.msix_vector as u64),
            0x1C => q.map_or(0, |q| q.ready as u64),
            0x1E => self.queue_sel as u64, // queue_notify_off
            0x20 => q.map_or(0, |q| q.desc),
            0x24 => q.map_or(0, |q| q.desc >> 32),
            0x28 => q.map_or(0, |q| q.avail),
            0x2C => q.map_or(0, |q| q.avail >> 32),
            0x30 => q.map_or(0, |q| q.used),
            0x34 => q.map_or(0, |q| q.used >> 32),
            _ => 0,
        }
    }

    fn common_write(&mut self, off: u64, v: u64, len: usize) {
        let set_lo = |r: &mut u64, v: u64| *r = (*r & !0xFFFF_FFFF) | (v & 0xFFFF_FFFF);
        let set_hi = |r: &mut u64, v: u64| *r = (*r & 0xFFFF_FFFF) | (v << 32);
        let sel = self.queue_sel as usize;
        match off {
            0x00 => self.device_feature_sel = v as u32,
            0x08 => self.driver_feature_sel = v as u32,
            0x0C => match self.driver_feature_sel {
                0 => set_lo(&mut self.driver_features, v),
                1 => set_hi(&mut self.driver_features, v),
                _ => {}
            },
            0x10 => self.config_vector = v as u16,
            0x14 => {
                let v = v as u8;
                if v == 0 {
                    self.reset();
                } else if v & STATUS_FEATURES_OK != 0 && self.driver_features & VIRTIO_F_VERSION_1 == 0 {
                    self.status = v & !STATUS_FEATURES_OK; // refuse legacy drivers
                } else {
                    let newly_ok = v & STATUS_DRIVER_OK != 0 && self.status & STATUS_DRIVER_OK == 0;
                    if v & STATUS_FEATURES_OK != 0 && self.status & STATUS_FEATURES_OK == 0 {
                        self.dev.set_driver_features(self.driver_features);
                    }
                    self.status = v;
                    if newly_ok {
                        for q in 0..self.queues.len() {
                            self.kick(q);
                        }
                    }
                }
            }
            0x16 => self.queue_sel = v as u16,
            _ => {
                let Some(q) = self.queues.get_mut(sel) else { return };
                match (off, len) {
                    (0x18, _) => q.size = (v as u16).min(q.max_size),
                    (0x1A, _) => q.msix_vector = v as u16,
                    (0x1C, _) => q.ready = v & 1 == 1,
                    (0x20, 8) => q.desc = v,
                    (0x20, _) => set_lo(&mut q.desc, v),
                    (0x24, _) => set_hi(&mut q.desc, v),
                    (0x28, 8) => q.avail = v,
                    (0x28, _) => set_lo(&mut q.avail, v),
                    (0x2C, _) => set_hi(&mut q.avail, v),
                    (0x30, 8) => q.used = v,
                    (0x30, _) => set_lo(&mut q.used, v),
                    (0x34, _) => set_hi(&mut q.used, v),
                    _ => {}
                }
            }
        }
    }

    fn msix_read(&self, off: u64) -> u32 {
        let entry = (off / 16) as usize;
        let Some(e) = self.msix.get(entry) else { return 0 };
        match off % 16 {
            0 => e.addr as u32,
            4 => (e.addr >> 32) as u32,
            8 => e.data,
            12 => e.masked as u32,
            _ => 0,
        }
    }

    fn msix_write(&mut self, off: u64, v: u32) {
        let entry = (off / 16) as usize;
        let Some(e) = self.msix.get_mut(entry) else { return };
        match off % 16 {
            0 => e.addr = (e.addr & !0xFFFF_FFFF) | v as u64,
            4 => e.addr = (e.addr & 0xFFFF_FFFF) | (v as u64) << 32,
            8 => e.data = v,
            12 => {
                let was_masked = e.masked;
                e.masked = v & 1 != 0;
                if was_masked && !e.masked && self.msix_pending & (1 << entry) != 0 {
                    self.msix_pending &= !(1 << entry);
                    self.deliver_msix(entry as u16);
                }
            }
            _ => {}
        }
    }
}

/// Delivers a PCI MSI message through the emulated local APIC.
pub fn deliver_msi(hv: &dyn HvVm, addr: u64, data: u32) {
    if let Some(irq) = crate::hv::Interrupt::from_msi(addr, data) {
        let _ = hv.interrupt(&irq);
    }
}

impl PciDevice for VirtioPci {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar != 0 {
            return data.fill(0xFF);
        }
        let v = match off {
            o if o < ISR_CFG => self.common_read(o - COMMON_CFG),
            ISR_CFG => std::mem::take(&mut self.isr) as u64,
            o if (DEVICE_CFG..DEVICE_CFG + 0x100).contains(&o) => {
                return self.dev.read_config(o - DEVICE_CFG, data);
            }
            o if (MSIX_TABLE..MSIX_PBA).contains(&o) => self.msix_read(o - MSIX_TABLE) as u64,
            o if o >= MSIX_PBA => self.msix_pending >> ((o - MSIX_PBA) * 8).min(63),
            _ => 0,
        };
        write_le(data, v);
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar != 0 {
            return;
        }
        let v = read_le(data);
        match off {
            o if o < ISR_CFG => self.common_write(o - COMMON_CFG, v, data.len()),
            o if (DEVICE_CFG..DEVICE_CFG + 0x100).contains(&o) => self.dev.write_config(o - DEVICE_CFG, data),
            o if (NOTIFY_CFG..MSIX_TABLE).contains(&o) => {
                let queue = ((o - NOTIFY_CFG) / NOTIFY_MULTIPLIER as u64) as usize;
                self.kick(queue);
            }
            o if (MSIX_TABLE..MSIX_PBA).contains(&o) => {
                if data.len() == 8 {
                    self.msix_write(o - MSIX_TABLE, v as u32);
                    self.msix_write(o - MSIX_TABLE + 4, (v >> 32) as u32);
                } else {
                    self.msix_write(o - MSIX_TABLE, v as u32);
                }
            }
            _ => {}
        }
    }

    fn save_state(&self) -> Value {
        let mut state = pci::with_config(
            save_fields!(self; device_feature_sel, driver_feature_sel, driver_features, status, config_generation,
                queue_sel, queues, config_vector, isr, msix, msix_pending),
            &self.cfg,
        );
        if let Some(dev) = self.dev.save_state() {
            state["device"] = dev;
        }
        state
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; device_feature_sel, driver_feature_sel, driver_features, status, config_generation,
            queue_sel, queues, config_vector, isr, msix, msix_pending);
        // States of older versions may hold fewer queues (single-queue
        // virtio-net); the driver never set the others up.
        let n = self.dev.num_queues();
        while self.queues.len() < n {
            self.queues.push(Virtqueue::new(self.dev.queue_max_size()));
        }
        if self.msix.len() < n + 1 {
            self.msix.resize(n + 1, MsixEntry { masked: true, ..Default::default() });
        }
        self.cfg.restore(&state["config"])?;
        if self.status & STATUS_FEATURES_OK != 0 {
            self.dev.set_driver_features(self.driver_features);
        }
        if !state["device"].is_null() {
            self.dev.restore_state(&state["device"])?;
        }
        Ok(())
    }

    fn config_changed(&mut self) {
        // Unmasking the function delivers pending vectors.
        if self.msix_enabled() && !self.msix_function_masked() && self.msix_pending != 0 {
            let pending = std::mem::take(&mut self.msix_pending);
            for v in 0..64 {
                if pending & (1 << v) != 0 {
                    self.deliver_msix(v);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_queue::TestQueue;
    use super::*;

    #[test]
    fn rings_at_the_end_of_the_address_space_name_no_memory() {
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        let mut t = TestQueue::new(&mem, 0x1000);
        t.add(&mem, &[(0x8000, 16, false)]);
        for (avail, desc, used) in [(u64::MAX - 1, 0x1000, 0x1800), (0x1400, u64::MAX - 8, 0x1800), (0x1400, 0x1000, u64::MAX - 3)] {
            let mut q = t.queue.clone();
            (q.avail, q.desc, q.used) = (avail, desc, used);
            // Nothing overflows; a ring in the wrong place yields nothing.
            if let Some(c) = q.pop(&mem) {
                assert!(!c.descs.is_empty() || desc != 0x1000);
            }
            q.push_used(&mem, 0, 16);
            let mut low = [0u8; 16];
            mem.read(0, &mut low).unwrap();
            assert_eq!(low, [0; 16], "sums must not wrap around to low memory");
        }
    }

    #[test]
    fn a_disabled_queue_takes_no_completions() {
        // A request finishes after the driver set the queue size to 0 or
        // disabled the queue: nothing is written, nothing divides by zero.
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        let mut t = TestQueue::new(&mem, 0x1000);
        t.queue.size = 0;
        t.queue.push_used(&mem, 0, 16);
        t.queue.size = 64;
        t.queue.ready = false;
        t.queue.push_used(&mem, 0, 16);
        assert_eq!(mem.read_u16(t.queue.used + 2).unwrap(), 0);
        t.queue.ready = true;
        t.queue.push_used(&mem, 0, 16);
        assert_eq!(mem.read_u16(t.queue.used + 2).unwrap(), 1);
    }

    #[test]
    fn chains_longer_than_the_limit_are_not_read() {
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        let chain = Chain {
            head: 0,
            descs: vec![
                Desc { addr: 0x1000, len: 16, write: false },
                Desc { addr: 0x1000, len: u32::MAX, write: false },
                Desc { addr: 0x1000, len: u32::MAX, write: false },
            ],
        };
        assert_eq!(chain.readable_len(), 16 + 2 * u32::MAX as usize);
        assert_eq!(chain.read_all(&mem).len(), 16);
        // Buffers outside memory are skipped without being allocated.
        let outside = Chain { head: 0, descs: vec![Desc { addr: 2 << 20, len: 60 << 20, write: false }] };
        assert!(outside.read_all(&mem).is_empty());
    }
}
