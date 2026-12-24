//! virtio-blk.
//!
//! Requests run on the disk's I/O thread ([`crate::blkio`]): the vCPU that
//! kicks the queue only takes the descriptor chains, so the driver can keep
//! the whole ring in flight. The thread executes them in ring order and
//! returns them to the used ring under the transport's lock.

use std::sync::{Arc, Mutex};

use vc_disk::DiskImage;

use super::{Chain, VirtioDevice, VirtioPci, Virtqueue, MAX_REQUEST};
use crate::blkio::{self, Binder, IoQueue, Quiesce};
use crate::disklimit::{LimitedDisk, Limiter};
use crate::memory::GuestMemory;

const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
const F_DISCARD: u64 = 1 << 13;
const F_WRITE_ZEROES: u64 = 1 << 14;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
const T_DISCARD: u32 = 11;
const T_WRITE_ZEROES: u32 = 13;
const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;

const SECTOR: u64 = 512;
/// Limits of one discard / write-zeroes request (sectors, segments).
const MAX_DISCARD_SECTORS: u32 = 1 << 22;
const MAX_DISCARD_SEG: u32 = 32;
const WZ_UNMAP: u32 = 1;

/// A finished request: descriptor head and bytes written into the chain.
struct Used {
    head: u16,
    len: u32,
}

pub struct Block {
    io: IoQueue<Chain, Used>,
    size: u64,
    read_only: bool,
    granularity: u64,
    /// Largest write-zeroes request the driver may send (sectors).
    max_zeroes: u32,
}

/// Connects a [`Block`]'s I/O thread to its transport.
pub struct BlockBinder(Binder<Chain, Used>);

impl BlockBinder {
    /// Completions go into queue 0 of `transport`, followed by its interrupt.
    pub fn bind(self, transport: &Arc<Mutex<VirtioPci>>) {
        let weak = Arc::downgrade(transport);
        let done = self.0.completions();
        self.0.set_hook(move |block| {
            blkio::deliver(&weak, block, |t| {
                // Taken under the lock: a reset in between discards them.
                let used = done.take();
                if used.is_empty() {
                    return;
                }
                t.with_queues(|queues, mem| {
                    for u in &used {
                        queues[0].push_used(mem, u.head, u.len);
                    }
                });
                t.notify_queue(0);
            })
        });
    }
}

impl Block {
    pub fn new(mut disk: Box<dyn DiskImage>, limiter: Option<Arc<Limiter>>, serial: String, mem: Arc<GuestMemory>) -> Self {
        if let Some(l) = &limiter {
            disk = LimitedDisk::wrap(disk, l.clone());
        }
        let (size, read_only, granularity) = (disk.size(), disk.is_read_only(), disk.discard_granularity());
        let io = IoQueue::spawn(&format!("blk-{serial}"), move |chain: Chain| {
            let writable = chain.writable_len();
            // The guest sets the lengths: nothing beyond MAX_REQUEST is
            // buffered. Such a request gets an error in its status byte alone.
            if chain.readable_len() > MAX_REQUEST || writable > MAX_REQUEST {
                let last = chain.descs.iter().rev().find(|d| d.write && d.len > 0);
                if let Some(at) = last.and_then(|d| d.addr.checked_add(d.len as u64 - 1)) {
                    let _ = mem.write(at, &[S_IOERR]);
                }
                return Used { head: chain.head, len: 1 };
            }
            let request = chain.read_all(&mem);
            let (mut out, status) = handle(disk.as_mut(), &serial, &request, writable);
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
            // Status is the last writable byte; data (if any) comes first.
            out.resize(writable.saturating_sub(1), 0);
            out.push(status);
            let n = chain.write_all(&mem, &out);
            Used { head: chain.head, len: n as u32 }
        });
        // Zeros count as written bytes: about a second's worth at most, or one
        // request would keep a slow disk busy for minutes.
        let max_zeroes = match limiter.as_ref().map_or(0, |l| l.limits().bytes_per_sec) {
            0 => MAX_DISCARD_SECTORS,
            rate => (rate / SECTOR).clamp(8, MAX_DISCARD_SECTORS as u64) as u32 & !7,
        };
        if let Some(l) = limiter {
            io.set_limiter(l);
        }
        Block { io, size, read_only, granularity, max_zeroes }
    }

    /// See [`BlockBinder::bind`]; call before the transport is used.
    pub fn binder(&self) -> BlockBinder {
        BlockBinder(self.io.binder())
    }

    /// Drains this disk's requests when the VM pauses.
    pub fn quiesce(&self) -> Arc<dyn Quiesce> {
        self.io.quiesce()
    }
}

/// Executes one request; returns the data for the driver and the status.
fn handle(disk: &mut dyn DiskImage, serial: &str, request: &[u8], writable: usize) -> (Vec<u8>, u8) {
    if request.len() < 16 {
        return (Vec::new(), S_IOERR);
    }
    let kind = u32::from_le_bytes(request[0..4].try_into().unwrap());
    let Some(offset) = u64::from_le_bytes(request[8..16].try_into().unwrap()).checked_mul(SECTOR) else {
        return (Vec::new(), S_IOERR); // beyond any disk
    };
    let payload = &request[16..];
    let data_len = writable.saturating_sub(1);
    let status = |r: anyhow::Result<()>| if r.is_ok() { S_OK } else { S_IOERR };
    match kind {
        T_IN => {
            let mut buf = vec![0u8; data_len];
            match disk.read_at(offset, &mut buf) {
                Ok(()) => (buf, S_OK),
                Err(_) => (Vec::new(), S_IOERR),
            }
        }
        T_OUT if disk.is_read_only() => (Vec::new(), S_IOERR),
        T_OUT => (Vec::new(), status(disk.write_at(offset, payload))),
        // Nothing to flush on read-only media (and Windows refuses to
        // sync read-only handles).
        T_FLUSH if disk.is_read_only() => (Vec::new(), S_OK),
        T_FLUSH => (Vec::new(), status(disk.flush())),
        T_GET_ID => {
            let mut id = vec![0u8; 20.min(data_len)];
            let s = serial.as_bytes();
            let n = s.len().min(id.len());
            id[..n].copy_from_slice(&s[..n]);
            (id, S_OK)
        }
        T_DISCARD | T_WRITE_ZEROES => (Vec::new(), discard(disk, kind, payload)),
        _ => (Vec::new(), S_UNSUPP),
    }
}

/// DISCARD / WRITE_ZEROES: a list of 16-byte segments (sector, sectors,
/// flags). Discarded ranges read as zeros afterwards, so WRITE_ZEROES may
/// unmap when the driver allows it.
fn discard(disk: &mut dyn DiskImage, kind: u32, payload: &[u8]) -> u8 {
    if disk.is_read_only() {
        return S_IOERR;
    }
    if payload.is_empty() || payload.len() % 16 != 0 || payload.len() / 16 > MAX_DISCARD_SEG as usize {
        return S_UNSUPP;
    }
    let sectors = disk.size() / SECTOR;
    for seg in payload.chunks_exact(16) {
        let sector = u64::from_le_bytes(seg[0..8].try_into().unwrap());
        let count = u32::from_le_bytes(seg[8..12].try_into().unwrap());
        let flags = u32::from_le_bytes(seg[12..16].try_into().unwrap());
        if flags & !WZ_UNMAP != 0 || (kind == T_DISCARD && flags != 0) || count > MAX_DISCARD_SECTORS {
            return S_UNSUPP;
        }
        if sector.checked_add(count as u64).is_none_or(|end| end > sectors) {
            return S_IOERR;
        }
        let (offset, len) = (sector * SECTOR, count as u64 * SECTOR);
        let r = if kind == T_DISCARD || flags & WZ_UNMAP != 0 {
            disk.discard(offset, len)
        } else {
            disk.write_zeroes(offset, len)
        };
        if r.is_err() {
            return S_IOERR;
        }
    }
    S_OK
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
        if self.read_only {
            f |= F_RO;
        } else {
            f |= F_DISCARD | F_WRITE_ZEROES;
        }
        f
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 0x40];
        let put = |cfg: &mut [u8; 0x40], at: usize, v: u32| cfg[at..at + 4].copy_from_slice(&v.to_le_bytes());
        cfg[0..8].copy_from_slice(&(self.size / SECTOR).to_le_bytes()); // capacity
        put(&mut cfg, 20, SECTOR as u32); // blk_size
        put(&mut cfg, 36, MAX_DISCARD_SECTORS);
        put(&mut cfg, 40, MAX_DISCARD_SEG);
        put(&mut cfg, 44, (self.granularity / SECTOR).max(1) as u32); // discard_sector_alignment
        put(&mut cfg, 48, self.max_zeroes); // max_write_zeroes_sectors
        put(&mut cfg, 52, if self.max_zeroes < MAX_DISCARD_SECTORS { 1 } else { MAX_DISCARD_SEG });
        cfg[56] = 1; // write_zeroes_may_unmap
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let q = &mut queues[queue];
        while let Some(chain) = q.pop(mem) {
            self.io.submit(chain);
        }
        // Buffers are used (and the driver interrupted) by the I/O thread.
        false
    }

    fn reset(&mut self) {
        // Requests of the old ring must not complete into the new one.
        self.io.wait_idle();
        self.io.take_done();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);

    impl DiskImage for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
            buf.copy_from_slice(&self.0[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()> {
            self.0[offset as usize..offset as usize + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
        fn is_read_only(&self) -> bool {
            false
        }
    }

    fn req(kind: u32, sector: u64, payload: &[u8]) -> Vec<u8> {
        let mut r = kind.to_le_bytes().to_vec();
        r.extend_from_slice(&[0; 4]);
        r.extend_from_slice(&sector.to_le_bytes());
        r.extend_from_slice(payload);
        r
    }

    fn seg(sector: u64, count: u32, flags: u32) -> Vec<u8> {
        [sector.to_le_bytes().as_slice(), &count.to_le_bytes(), &flags.to_le_bytes()].concat()
    }

    #[test]
    fn huge_sector_numbers_and_buffers_are_refused() {
        let mut d = Mem(vec![0; 64 * 512]);
        // sector * 512 overflows a u64
        assert_eq!(handle(&mut d, "s", &req(T_IN, u64::MAX / 2, &[]), 513).1, S_IOERR);
        assert_eq!(handle(&mut d, "s", &req(T_OUT, 1 << 55, &[0; 512]), 1).1, S_IOERR);

        // A request whose buffers add up to gigabytes is answered with an
        // error in its status byte, without allocating them.
        let mem = Arc::new(GuestMemory::new(&[(0, 1 << 20)]).unwrap());
        let blk = Block::new(Box::new(Mem(vec![0; 64 * 512])), None, "s".into(), mem.clone());
        let result = Arc::new(Mutex::new(Vec::new()));
        let (r, done) = (result.clone(), blk.io.completions());
        blk.io.set_hook(move |_| {
            r.lock().unwrap().extend(done.take().into_iter().map(|u| u.head));
            true
        });
        mem.write(0x1000, &req(T_IN, 0, &[])).unwrap();
        let descs = vec![
            super::super::Desc { addr: 0x1000, len: 16, write: false },
            super::super::Desc { addr: 0x4000, len: u32::MAX, write: true },
            super::super::Desc { addr: 0x4000, len: u32::MAX, write: true },
            super::super::Desc { addr: 0x8000, len: 1, write: true },
        ];
        blk.io.submit(Chain { head: 0, descs });
        blk.quiesce().drain();
        assert_eq!(*result.lock().unwrap(), vec![0]);
        assert_eq!(mem.read_u16(0x8000).unwrap() & 0xFF, S_IOERR as u16);
    }

    #[test]
    fn discard_and_write_zeroes() {
        let mut d = Mem(vec![0xAA; 64 * 512]);
        let segs = [seg(2, 3, 0), seg(10, 1, 0)].concat();
        assert_eq!(handle(&mut d, "s", &req(T_DISCARD, 0, &segs), 1).1, S_OK);
        assert_eq!(handle(&mut d, "s", &req(T_WRITE_ZEROES, 0, &seg(20, 2, WZ_UNMAP)), 1).1, S_OK);
        assert_eq!(handle(&mut d, "s", &req(T_WRITE_ZEROES, 0, &seg(30, 1, 0)), 1).1, S_OK);
        for s in 0..64 {
            let zero = matches!(s, 2..=4 | 10 | 20 | 21 | 30);
            assert!(d.0[s * 512..(s + 1) * 512].iter().all(|&b| b == if zero { 0 } else { 0xAA }), "sector {s}");
        }
        // Beyond the end, unmap flag on a discard, unknown flags.
        assert_eq!(handle(&mut d, "s", &req(T_DISCARD, 0, &seg(63, 2, 0)), 1).1, S_IOERR);
        assert_eq!(handle(&mut d, "s", &req(T_DISCARD, 0, &seg(0, 1, WZ_UNMAP)), 1).1, S_UNSUPP);
        assert_eq!(handle(&mut d, "s", &req(T_WRITE_ZEROES, 0, &seg(0, 1, 4)), 1).1, S_UNSUPP);
    }

    #[test]
    fn write_then_read_in_order() {
        // Requests on one disk run in submission order: a read queued after
        // two writes to the same sector sees the second one.
        let mem = Arc::new(GuestMemory::new(&[(0, 1 << 20)]).unwrap());
        let blk = Block::new(Box::new(Mem(vec![0; 64 * 512])), None, "s".into(), mem.clone());
        let result = Arc::new(Mutex::new(Vec::new()));
        let (r, done) = (result.clone(), blk.io.completions());
        blk.io.set_hook(move |_| {
            r.lock().unwrap().extend(done.take().into_iter().map(|u| u.head));
            true
        });
        let chain = |head: u16, req_at: u64, req: &[u8], data_at: Option<(u64, u32)>| {
            mem.write(req_at, req).unwrap();
            let mut descs = vec![super::super::Desc { addr: req_at, len: req.len() as u32, write: false }];
            if let Some((addr, len)) = data_at {
                descs.push(super::super::Desc { addr, len, write: true });
            }
            descs.push(super::super::Desc { addr: 0x8000 + head as u64, len: 1, write: true });
            Chain { head, descs }
        };
        blk.io.submit(chain(0, 0x1000, &req(T_OUT, 5, &[1u8; 512]), None));
        blk.io.submit(chain(1, 0x2000, &req(T_OUT, 5, &[2u8; 512]), None));
        blk.io.submit(chain(2, 0x3000, &req(T_IN, 5, &[]), Some((0x4000, 512))));
        blk.quiesce().drain();
        assert_eq!(*result.lock().unwrap(), vec![0, 1, 2]);
        let mut buf = [0u8; 512];
        mem.read(0x4000, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 2));
        assert_eq!(mem.read_u16(0x8002).unwrap() & 0xFF, S_OK as u16);
    }
}
