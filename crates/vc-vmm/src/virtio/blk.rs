//! virtio-blk.

use vc_disk::DiskImage;

use super::{Virtqueue, VirtioDevice};
use crate::memory::GuestMemory;

const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

pub struct Block {
    disk: Box<dyn DiskImage>,
    serial: String,
}

impl Block {
    pub fn new(disk: Box<dyn DiskImage>, serial: String) -> Self {
        Block { disk, serial }
    }

    fn handle(&mut self, request: &[u8], writable: usize) -> (Vec<u8>, u8) {
        if request.len() < 16 {
            return (Vec::new(), S_IOERR);
        }
        let kind = u32::from_le_bytes(request[0..4].try_into().unwrap());
        let offset = u64::from_le_bytes(request[8..16].try_into().unwrap()) * 512;
        let payload = &request[16..];
        let data_len = writable.saturating_sub(1);
        match kind {
            T_IN => {
                let mut buf = vec![0u8; data_len];
                match self.disk.read_at(offset, &mut buf) {
                    Ok(()) => (buf, S_OK),
                    Err(_) => (Vec::new(), S_IOERR),
                }
            }
            T_OUT => {
                if self.disk.is_read_only() {
                    return (Vec::new(), S_IOERR);
                }
                match self.disk.write_at(offset, payload) {
                    Ok(()) => (Vec::new(), S_OK),
                    Err(_) => (Vec::new(), S_IOERR),
                }
            }
            // Nothing to flush on read-only media (and Windows refuses to
            // sync read-only handles).
            T_FLUSH if self.disk.is_read_only() => (Vec::new(), S_OK),
            T_FLUSH => match self.disk.flush() {
                Ok(()) => (Vec::new(), S_OK),
                Err(_) => (Vec::new(), S_IOERR),
            },
            T_GET_ID => {
                let mut id = vec![0u8; 20.min(data_len)];
                let s = self.serial.as_bytes();
                let n = s.len().min(id.len());
                id[..n].copy_from_slice(&s[..n]);
                (id, S_OK)
            }
            _ => (Vec::new(), S_UNSUPP),
        }
    }
}

impl VirtioDevice for Block {
    fn device_type(&self) -> u16 {
        2
    }

    fn pci_class(&self) -> u32 {
        0x01_80_00 // mass storage, other
    }

    fn features(&self) -> u64 {
        let mut f = F_BLK_SIZE | F_FLUSH;
        if self.disk.is_read_only() {
            f |= F_RO;
        }
        f
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 0x40];
        cfg[0..8].copy_from_slice(&(self.disk.size() / 512).to_le_bytes()); // capacity
        cfg[20..24].copy_from_slice(&512u32.to_le_bytes()); // blk_size
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let q = &mut queues[queue];
        let mut used = false;
        while let Some(chain) = q.pop(mem) {
            let request = chain.read_all(mem);
            let writable = chain.writable_len();
            let (mut out, status) = self.handle(&request, writable);
            if std::env::var_os("VC_TRACE").is_some() && request.len() >= 16 {
                let sum = out.iter().fold(0u32, |a, &b| a.wrapping_mul(31).wrapping_add(b as u32));
                eprintln!(
                    "[blk] type {} sector {} out {} in {} status {status} descs {:?} sum {sum:08x}",
                    u32::from_le_bytes(request[0..4].try_into().unwrap()),
                    u64::from_le_bytes(request[8..16].try_into().unwrap()),
                    request.len() - 16,
                    writable,
                    chain.descs.iter().map(|d| (d.addr, d.len, d.write)).collect::<Vec<_>>()
                );
            }
            out.resize(writable.saturating_sub(1).min(out.len()), 0);
            out.push(status);
            // Status is the last writable byte; data (if any) comes first.
            let mut buf = out;
            if buf.len() < writable {
                let status = buf.pop().unwrap();
                buf.resize(writable - 1, 0);
                buf.push(status);
            }
            let n = chain.write_all(mem, &buf);
            q.push_used(mem, chain.head, n as u32);
            used = true;
        }
        used
    }
}
