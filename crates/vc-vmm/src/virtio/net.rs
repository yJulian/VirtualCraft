//! virtio-net. Frames from the guest go to the NAT backend through a
//! channel; frames for the guest are queued and delivered on RX kicks.

use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use super::{Virtqueue, VirtioDevice};
use crate::memory::GuestMemory;

const F_MAC: u64 = 1 << 5;
/// `virtio_net_hdr_v1` (with num_buffers).
const HDR_LEN: usize = 12;
const RX_QUEUE: usize = 0;
const TX_QUEUE: usize = 1;
const MAX_PENDING: usize = 512;

pub type RxQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;

pub struct Net {
    mac: [u8; 6],
    to_backend: Sender<Vec<u8>>,
    rx: RxQueue,
}

impl Net {
    pub fn new(mac: [u8; 6], to_backend: Sender<Vec<u8>>) -> (Self, RxQueue) {
        let rx: RxQueue = Arc::default();
        (Net { mac, to_backend, rx: rx.clone() }, rx)
    }

    /// Queues a frame for the guest (call `kick(0)` on the transport after).
    pub fn queue_frame(rx: &RxQueue, frame: Vec<u8>) {
        let mut q = rx.lock().unwrap();
        if q.len() >= MAX_PENDING {
            q.pop_front();
        }
        q.push_back(frame);
    }
}

impl VirtioDevice for Net {
    fn device_type(&self) -> u16 {
        1
    }

    fn pci_class(&self) -> u32 {
        0x02_00_00 // ethernet controller
    }

    fn features(&self) -> u64 {
        F_MAC
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 8];
        cfg[0..6].copy_from_slice(&self.mac);
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let mut used = false;
        match queue {
            TX_QUEUE => {
                let q = &mut queues[TX_QUEUE];
                while let Some(chain) = q.pop(mem) {
                    let data = chain.read_all(mem);
                    if data.len() > HDR_LEN {
                        let _ = self.to_backend.send(data[HDR_LEN..].to_vec());
                    }
                    q.push_used(mem, chain.head, 0);
                    used = true;
                }
            }
            RX_QUEUE => {
                let q = &mut queues[RX_QUEUE];
                let mut pending = self.rx.lock().unwrap();
                while !pending.is_empty() {
                    let Some(chain) = q.pop(mem) else { break };
                    let frame = pending.pop_front().unwrap_or_default();
                    let mut buf = vec![0u8; HDR_LEN];
                    buf[10..12].copy_from_slice(&1u16.to_le_bytes()); // num_buffers
                    buf.extend_from_slice(&frame);
                    // Frames larger than the posted buffer are dropped.
                    let n = if buf.len() <= chain.writable_len() { chain.write_all(mem, &buf) } else { 0 };
                    q.push_used(mem, chain.head, n as u32);
                    used = true;
                }
            }
            _ => {}
        }
        used
    }

    fn reset(&mut self) {
        self.rx.lock().unwrap().clear();
    }
}
