//! virtio-blk on the virtio-mmio transport (virtio 1.x, "modern" only).
//!
//! Requests are processed synchronously on the vCPU that kicks the queue.

use std::sync::Arc;

use vc_disk::DiskImage;

use crate::bus::{read_le, write_le, IrqLine, MmioDevice};
use crate::memory::GuestMemory;

pub const MMIO_SIZE: u64 = 0x1000;

const MAGIC: u32 = 0x7472_6976; // "virt"
const DEVICE_ID_BLOCK: u32 = 2;
const VENDOR_ID: u32 = 0x4652_4356; // "VCRF"
const QUEUE_SIZE: u16 = 256;

const F_BLK_RO: u64 = 1 << 5;
const F_BLK_BLK_SIZE: u64 = 1 << 6;
const F_BLK_FLUSH: u64 = 1 << 9;
const F_VERSION_1: u64 = 1 << 32;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FAILED: u32 = 128;

#[derive(Default)]
struct Queue {
    num: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
}

pub struct VirtioBlk {
    mem: Arc<GuestMemory>,
    disk: Box<dyn DiskImage>,
    serial: String,
    irq: IrqLine,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    status: u32,
    interrupt_status: u32,
    queue: Queue,
    config_generation: u32,
}

struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

impl VirtioBlk {
    pub fn new(mem: Arc<GuestMemory>, disk: Box<dyn DiskImage>, serial: String, irq: IrqLine) -> Self {
        VirtioBlk {
            mem,
            disk,
            serial,
            irq,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            status: 0,
            interrupt_status: 0,
            queue: Queue::default(),
            config_generation: 0,
        }
    }

    fn device_features(&self) -> u64 {
        let mut f = F_VERSION_1 | F_BLK_FLUSH | F_BLK_BLK_SIZE;
        if self.disk.is_read_only() {
            f |= F_BLK_RO;
        }
        f
    }

    fn reset(&mut self) {
        self.driver_features = 0;
        self.status = 0;
        self.interrupt_status = 0;
        self.queue = Queue::default();
    }

    fn config_read(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 0x40];
        let sectors = self.disk.size() / 512;
        cfg[0..8].copy_from_slice(&sectors.to_le_bytes()); // capacity
        cfg[20..24].copy_from_slice(&512u32.to_le_bytes()); // blk_size
        let off = offset as usize;
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(off + i).copied().unwrap_or(0);
        }
    }

    fn read_desc(&self, index: u16) -> Option<Desc> {
        if index >= self.queue.num {
            return None;
        }
        let base = self.queue.desc + index as u64 * 16;
        let mut raw = [0u8; 16];
        self.mem.read(base, &mut raw).ok()?;
        Some(Desc {
            addr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(raw[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(raw[14..16].try_into().unwrap()),
        })
    }

    /// Processes all available requests; returns true if any completed.
    fn process_queue(&mut self) -> bool {
        let q = &self.queue;
        if !q.ready || q.num == 0 {
            return false;
        }
        let Ok(avail_idx) = self.mem.read_u16(q.avail + 2) else { return false };
        let mut completed = false;
        while self.queue.last_avail != avail_idx {
            let slot = self.queue.last_avail % self.queue.num;
            let Ok(head) = self.mem.read_u16(self.queue.avail + 4 + slot as u64 * 2) else { break };
            let written = self.handle_request(head);
            let used_idx = self.mem.read_u16(self.queue.used + 2).unwrap_or(0);
            let used_slot = used_idx % self.queue.num;
            let elem = self.queue.used + 4 + used_slot as u64 * 8;
            let _ = self.mem.write_u32(elem, head as u32);
            let _ = self.mem.write_u32(elem + 4, written);
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            let _ = self.mem.write_u16(self.queue.used + 2, used_idx.wrapping_add(1));
            self.queue.last_avail = self.queue.last_avail.wrapping_add(1);
            completed = true;
        }
        completed
    }

    /// Executes one request chain; returns the number of bytes written to
    /// guest memory (data + status byte).
    fn handle_request(&mut self, head: u16) -> u32 {
        let mut chain = Vec::new();
        let mut idx = head;
        for _ in 0..self.queue.num {
            let Some(d) = self.read_desc(idx) else { return 0 };
            let next = d.next;
            let has_next = d.flags & DESC_F_NEXT != 0;
            chain.push(d);
            if !has_next {
                break;
            }
            idx = next;
        }
        if chain.len() < 2 {
            return 0;
        }
        let header = &chain[0];
        let mut h = [0u8; 16];
        if header.len < 16 || self.mem.read(header.addr, &mut h).is_err() {
            return 0;
        }
        let kind = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let sector = u64::from_le_bytes(h[8..16].try_into().unwrap());
        let status_desc = chain.last().unwrap();
        let data = &chain[1..chain.len() - 1];

        let mut written = 0u32;
        let status = match kind {
            T_IN => {
                let mut offset = sector * 512;
                let mut ok = true;
                for d in data {
                    let mut buf = vec![0u8; d.len as usize];
                    if d.flags & DESC_F_WRITE == 0
                        || self.disk.read_at(offset, &mut buf).is_err()
                        || self.mem.write(d.addr, &buf).is_err()
                    {
                        ok = false;
                        break;
                    }
                    offset += d.len as u64;
                    written += d.len;
                }
                if ok { S_OK } else { S_IOERR }
            }
            T_OUT => {
                let mut offset = sector * 512;
                let mut ok = !self.disk.is_read_only();
                for d in data {
                    if !ok {
                        break;
                    }
                    let mut buf = vec![0u8; d.len as usize];
                    ok = self.mem.read(d.addr, &mut buf).is_ok()
                        && self.disk.write_at(offset, &buf).is_ok();
                    offset += d.len as u64;
                }
                if ok { S_OK } else { S_IOERR }
            }
            T_FLUSH => {
                if self.disk.flush().is_ok() { S_OK } else { S_IOERR }
            }
            T_GET_ID => {
                let mut id = [0u8; 20];
                let s = self.serial.as_bytes();
                id[..s.len().min(20)].copy_from_slice(&s[..s.len().min(20)]);
                match data.first() {
                    Some(d) if self.mem.write(d.addr, &id[..(d.len as usize).min(20)]).is_ok() => {
                        written += d.len.min(20);
                        S_OK
                    }
                    _ => S_IOERR,
                }
            }
            _ => S_UNSUPP,
        };
        if self.mem.write(status_desc.addr, &[status]).is_ok() {
            written += 1;
        }
        written
    }
}

impl MmioDevice for VirtioBlk {
    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        if offset >= 0x100 {
            return self.config_read(offset - 0x100, data);
        }
        let v: u32 = match offset {
            0x000 => MAGIC,
            0x004 => 2,
            0x008 => DEVICE_ID_BLOCK,
            0x00C => VENDOR_ID,
            0x010 => {
                let f = self.device_features();
                if self.device_features_sel == 0 { f as u32 } else if self.device_features_sel == 1 { (f >> 32) as u32 } else { 0 }
            }
            0x034 => QUEUE_SIZE as u32,
            0x044 => self.queue.ready as u32,
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0FC => self.config_generation,
            _ => 0,
        };
        write_le(data, v as u64);
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        if offset >= 0x100 {
            return; // config space is read-only
        }
        let v = read_le(data) as u32;
        let q = &mut self.queue;
        let set_low = |r: &mut u64, v: u32| *r = (*r & !0xFFFF_FFFF) | v as u64;
        let set_high = |r: &mut u64, v: u32| *r = (*r & 0xFFFF_FFFF) | (v as u64) << 32;
        match offset {
            0x014 => self.device_features_sel = v,
            0x020 => match self.driver_features_sel {
                0 => set_low(&mut self.driver_features, v),
                1 => set_high(&mut self.driver_features, v),
                _ => {}
            },
            0x024 => self.driver_features_sel = v,
            0x030 => {} // only queue 0 exists
            0x038 => q.num = (v as u16).min(QUEUE_SIZE),
            0x044 => q.ready = v == 1,
            0x050 => {
                if self.status & STATUS_DRIVER_OK != 0 && self.process_queue() {
                    self.interrupt_status |= 1;
                    self.irq.trigger();
                }
            }
            0x064 => self.interrupt_status &= !v,
            0x070 => {
                if v == 0 {
                    self.reset();
                } else {
                    // Refuse drivers without VIRTIO_F_VERSION_1.
                    if v & 0x8 != 0 && self.driver_features & F_VERSION_1 == 0 {
                        self.status = v | STATUS_FAILED;
                    } else {
                        self.status = v;
                    }
                }
            }
            0x080 => set_low(&mut q.desc, v),
            0x084 => set_high(&mut q.desc, v),
            0x090 => set_low(&mut q.avail, v),
            0x094 => set_high(&mut q.avail, v),
            0x0A0 => set_low(&mut q.used, v),
            0x0A4 => set_high(&mut q.used, v),
            _ => {}
        }
    }
}
