//! Fuzz targets: every device model driven by a sequence of guest actions
//! decoded from the input bytes (feature `fuzzing`, driver in `fuzz/`).
//!
//! A target is a plain `fn(&[u8])` that must neither panic, hang nor
//! allocate without bound, whatever the bytes say. Inputs are read through
//! [`Cur`], which never runs dry: after the last byte it yields zeros, and
//! [`Cur::done`] tells the target to stop. That keeps every byte string a
//! valid input and lets mutations stay local.
//!
//! The list [`targets`] is the registry; `cargo-fuzz` could call the same
//! functions from `fuzz_target!`.

mod broker;
mod display;
mod files;
mod fs;
mod pci;
mod platform;
mod vnc;
mod virtio;

use std::sync::Arc;

use crate::disklimit::{DiskLimits, Limiter};
use crate::memory::GuestMemory;

pub type Target = (&'static str, fn(&[u8]));

/// Valid inputs of formats a mutator cannot invent.
pub fn seeds(target: &str) -> Vec<Vec<u8>> {
    match target {
        "state-file" => vec![files::state_seed(false), files::state_seed(true)],
        "vnc" => vec![vnc::seed()],
        "broker" => vec![broker::seed()],
        _ => Vec::new(),
    }
}

/// All device targets (the driver adds the ones of `vc-disk` and `vc-tpm`).
pub fn targets() -> &'static [Target] {
    &[
        ("virtio-queue", virtio::queue),
        ("virtio-blk", virtio::blk),
        ("virtio-net", virtio::net),
        ("virtio-fs", virtio::fs),
        ("virtio-balloon", virtio::balloon),
        ("virtio-rng", virtio::rng),
        ("virtio-vsock", virtio::vsock),
        ("nvme", pci::nvme),
        ("ahci", pci::ahci),
        ("ide", pci::ide),
        ("e1000", pci::e1000),
        ("xhci", display::xhci),
        ("uhci", display::uhci),
        ("hda", display::hda),
        ("vga", display::vga),
        ("svga", display::svga),
        ("nat", files::nat),
        ("netswitch", files::netswitch),
        ("guest-rpc", files::guest_rpc),
        ("state-file", files::state_file),
        ("vnc", vnc::vnc),
        ("broker", broker::broker),
        ("platform", platform::platform),
        ("device-state", platform::device_state),
    ]
}

/// Reads the fuzz input as a stream of choices.
pub struct Cur<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cur { data, pos: 0 }
    }

    /// All input is used up.
    pub fn done(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn u8(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    pub fn u64(&mut self) -> u64 {
        (self.u32() as u64) | (self.u32() as u64) << 32
    }

    /// A value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        self.u8() as usize % n
    }

    /// Up to `max` bytes, as many as the input has left.
    pub fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max + 1).min(self.data.len().saturating_sub(self.pos));
        let v = self.data[self.pos.min(self.data.len())..][..n].to_vec();
        self.pos += n;
        v
    }

    /// One of `items`.
    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    /// A length that is mostly small but sometimes huge, to find size
    /// computations and allocations that trust the guest.
    pub fn len32(&mut self) -> u32 {
        match self.u8() % 8 {
            0 => self.u32(),
            1 => u32::MAX - self.below(4) as u32,
            2 => 0x8000_0000 + self.below(4) as u32,
            3 => self.u16() as u32,
            _ => self.u8() as u32,
        }
    }

    /// A guest address: usually inside the first `ram` bytes, sometimes
    /// at their edges or beyond (up to the end of the address space).
    pub fn addr(&mut self, ram: u64) -> u64 {
        match self.u8() % 10 {
            0 => self.u64(),
            1 => u64::MAX - self.below(0x2000) as u64,
            2 => ram.saturating_sub(self.below(64) as u64),
            3 => ram + self.below(64) as u64,
            4 => self.u32() as u64,
            _ => self.u32() as u64 % ram.max(1),
        }
    }
}

/// Guest RAM for device targets: small, so that executions are fast and
/// guests cannot make the host allocate much.
pub const RAM: u64 = 1 << 20;

pub fn guest_ram() -> Arc<GuestMemory> {
    Arc::new(GuestMemory::new(&[(0, RAM)]).unwrap())
}

/// Limits for the disk in every second run: every request but the first is
/// held back until somebody drains the controller.
pub fn limiter(data: &[u8]) -> Option<Arc<Limiter>> {
    let limited = data.last().is_some_and(|b| b % 2 == 1);
    Limiter::new(if limited { DiskLimits { bytes_per_sec: 1, iops: 1 } } else { DiskLimits::default() })
}

/// A disk in memory that fails instead of panicking out of range.
pub struct MemDisk {
    pub data: Vec<u8>,
    pub read_only: bool,
}

impl MemDisk {
    pub fn new(sectors: usize, sector: usize, read_only: bool) -> Self {
        MemDisk { data: vec![0x5A; sectors * sector], read_only }
    }
}

impl vc_disk::DiskImage for MemDisk {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        let end = offset.checked_add(buf.len() as u64).filter(|&e| e <= self.size());
        anyhow::ensure!(end.is_some(), "read beyond the end");
        buf.copy_from_slice(&self.data[offset as usize..][..buf.len()]);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(!self.read_only, "read only");
        let end = offset.checked_add(data.len() as u64).filter(|&e| e <= self.size());
        anyhow::ensure!(end.is_some(), "write beyond the end");
        self.data[offset as usize..][..data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// The platform pieces devices are wired to: a VM without a hypervisor and an IOAPIC.
pub struct Env {
    pub mem: Arc<GuestMemory>,
    pub hv: Arc<dyn crate::hv::HvVm>,
    pub ioapic: Arc<std::sync::Mutex<crate::devices::ioapic::IoApic>>,
}

impl Env {
    pub fn new() -> Env {
        let hv: Arc<dyn crate::hv::HvVm> = Arc::new(crate::hv::NullVm);
        let ioapic = Arc::new(std::sync::Mutex::new(crate::devices::ioapic::IoApic::new(hv.clone(), 0)));
        Env { mem: guest_ram(), hv, ioapic }
    }

    pub fn irq(&self, pin: u8) -> crate::bus::IrqLine {
        crate::bus::IrqLine::new(self.ioapic.clone(), pin)
    }
}

/// Start of the area where targets put the structures a device reads by DMA.
pub const HEAP: u64 = 0x20000;

/// A structure address: mostly aligned inside the heap, sometimes anywhere.
pub fn ptr(cur: &mut Cur) -> u64 {
    match cur.u8() % 16 {
        0 => cur.addr(RAM),
        1 => 0,
        _ => HEAP + (cur.u8() as u64 % 0x80) * 0x400 + (cur.u8() as u64 % 4) * 0x100,
    }
}
