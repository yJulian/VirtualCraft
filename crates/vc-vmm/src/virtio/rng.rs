//! virtio-rng: random bytes from the host's operating system for the
//! guest's entropy pool (Linux: `/dev/hwrng`, credited to the kernel's
//! pool; Windows needs the `viorng` driver of virtio-win).

use super::{Virtqueue, VirtioDevice};
use crate::memory::GuestMemory;

/// Bytes written per request at most; a driver takes what the used length
/// says (Linux asks for 64 bytes to a page). Longer buffers of a guest must
/// not keep the device, and with it the vCPU, busy for gigabytes.
const MAX_REQUEST: usize = 64 * 1024;
const QUEUE_SIZE: u16 = 64;

#[derive(Default)]
pub struct Rng {
    /// The host's random source failed (logged once).
    failed: bool,
}

impl VirtioDevice for Rng {
    fn device_type(&self) -> u16 {
        4
    }

    fn pci_class(&self) -> u32 {
        0xFF_00_00 // other
    }

    fn features(&self) -> u64 {
        0
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn queue_max_size(&self) -> u16 {
        QUEUE_SIZE
    }

    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0); // no configuration fields
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let Some(q) = queues.get_mut(queue) else { return false };
        let mut used = false;
        // Every new buffer comes with a notification of its own, so one
        // round of the ring is enough.
        for _ in 0..q.size {
            let Some(chain) = q.pop(mem) else { break };
            let mut bytes = vec![0u8; chain.writable_len().min(MAX_REQUEST)];
            let mut written = 0;
            match getrandom::getrandom(&mut bytes) {
                Ok(()) => written = chain.write_all(mem, &bytes),
                // Never hand out predictable bytes: an empty answer.
                Err(e) if !self.failed => {
                    self.failed = true;
                    eprintln!("virtio-rng: no random bytes from the host: {e}");
                }
                Err(_) => {}
            }
            q.push_used(mem, chain.head, written as u32);
            used = true;
        }
        used
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_queue::TestQueue;

    #[test]
    fn fills_requests_up_to_the_limit() {
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        let mut q = TestQueue::new(&mem, 0x1000);
        q.add(&mem, &[(0x8000, 100, true)]);
        q.add(&mem, &[(0x9000, 16, false), (0x9100, 8, true), (0x9200, 8, true)]);
        // Lengths beyond guest memory and beyond the limit.
        q.add(&mem, &[(0x1_0000, u32::MAX, true), (0x1_0000, u32::MAX, true)]);
        q.add(&mem, &[(1 << 40, 64, true)]);
        // Nothing to write to.
        q.add(&mem, &[(0x8000, 100, false)]);
        let mut rng = Rng::default();
        assert!(rng.process(0, std::slice::from_mut(&mut q.queue), &mem));
        assert_eq!(q.used(&mem), [(0, 100), (1, 16), (4, MAX_REQUEST as u32), (6, 0), (7, 0)]);
        let mut a = [0u8; 101];
        mem.read(0x8000, &mut a).unwrap();
        assert!(a[..100].iter().any(|&b| b != 0));
        assert_eq!(a[100], 0, "not written past the buffer");
        let mut ro = [0u8; 16];
        mem.read(0x9000, &mut ro).unwrap();
        assert_eq!(ro, [0; 16], "device-readable buffers stay untouched");
        assert!(!rng.process(0, std::slice::from_mut(&mut q.queue), &mem), "nothing left");
    }
}
