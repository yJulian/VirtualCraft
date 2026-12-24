//! The driver's side of a virtqueue for device tests.

use super::Virtqueue;
use crate::memory::GuestMemory;

/// A split virtqueue of 64 entries whose rings lie at `base` (one page).
pub struct TestQueue {
    pub queue: Virtqueue,
    next_desc: u16,
    avail: u16,
    seen: u16,
}

const SIZE: u16 = 64;

impl TestQueue {
    pub fn new(mem: &GuestMemory, base: u64) -> Self {
        let mut queue = Virtqueue::new(SIZE);
        (queue.desc, queue.avail, queue.used, queue.ready) = (base, base + 0x400, base + 0x800, true);
        mem.write(base, &[0u8; 0x1000]).unwrap();
        TestQueue { queue, next_desc: 0, avail: 0, seen: 0 }
    }

    /// Makes a chain of `(address, length, device-writable)` buffers
    /// available; returns its head. Descriptors are handed out in order.
    pub fn add(&mut self, mem: &GuestMemory, bufs: &[(u64, u32, bool)]) -> u16 {
        let head = self.next_desc % SIZE;
        for (i, &(addr, len, write)) in bufs.iter().enumerate() {
            let at = self.queue.desc + (self.next_desc % SIZE) as u64 * 16;
            self.next_desc += 1;
            let more = i + 1 < bufs.len();
            mem.write_u64(at, addr).unwrap();
            mem.write_u32(at + 8, len).unwrap();
            mem.write_u16(at + 12, more as u16 | (write as u16) << 1).unwrap();
            mem.write_u16(at + 14, self.next_desc % SIZE).unwrap();
        }
        mem.write_u16(self.queue.avail + 4 + (self.avail % SIZE) as u64 * 2, head).unwrap();
        self.avail += 1;
        mem.write_u16(self.queue.avail + 2, self.avail).unwrap();
        head
    }

    /// The buffers returned since the last call: `(head, written length)`.
    pub fn used(&mut self, mem: &GuestMemory) -> Vec<(u32, u32)> {
        let end = mem.read_u16(self.queue.used + 2).unwrap();
        let mut out = Vec::new();
        while self.seen != end {
            let at = self.queue.used + 4 + (self.seen % SIZE) as u64 * 8;
            out.push((mem.read_u32(at).unwrap(), mem.read_u32(at + 4).unwrap()));
            self.seen += 1;
        }
        out
    }
}
