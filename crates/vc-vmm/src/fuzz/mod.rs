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

mod fs;
mod virtio;

use std::sync::Arc;

use crate::memory::GuestMemory;

pub type Target = (&'static str, fn(&[u8]));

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
