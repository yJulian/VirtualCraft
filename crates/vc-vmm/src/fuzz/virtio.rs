//! Targets: the virtio transport (virtqueues, common configuration, MSI-X)
//! and every virtio device behind it.

use std::io;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use vc_disk::DiskImage;

use super::{guest_ram, Cur, RAM};
use crate::hv::NullVm;
use crate::memory::GuestMemory;
use crate::pci::PciDevice;
use crate::virtio::vsock::{HostStream, Hub};
use crate::virtio::{self, VirtioDevice, VirtioPci};

/// BAR0 offsets of the transport (see `virtio/mod.rs`).
const COMMON: u64 = 0x0000;
const DEVICE_CFG: u64 = 0x2000;
const NOTIFY: u64 = 0x3000;
const MSIX_TABLE: u64 = 0x4000;
const BAR0: u64 = 0x8000;

/// A disk of 32 KiB in memory that fails instead of panicking out of range.
struct MemDisk {
    data: Vec<u8>,
    read_only: bool,
}

impl DiskImage for MemDisk {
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

/// What a device needs from the harness besides the generic actions.
struct Rig {
    /// Waits for work on other threads (disk I/O) so runs are deterministic.
    sync: Box<dyn Fn()>,
    /// A request the driver composes for the device, or an event from the
    /// host side.
    host: Box<dyn FnMut(&mut Cur, &mut Poster)>,
}

impl Rig {
    fn none() -> Rig {
        Rig { sync: Box::new(|| {}), host: Box::new(|_, _| {}) }
    }
}

/// Makes buffers available the way a driver does.
struct Poster {
    mem: Arc<GuestMemory>,
    pci: Arc<Mutex<VirtioPci>>,
    /// Next descriptor and ring slot per queue.
    next: Vec<(u16, u16)>,
    /// Next free buffer space.
    heap: u64,
}

/// Where the driver puts the rings of queue `q`: one page each.
fn ring_base(q: usize) -> u64 {
    0x1000 + q as u64 * 0x1000
}

/// Start of the space for request buffers.
const HEAP: u64 = 0x20000;

impl Poster {
    /// Copies `data` into buffer space; returns its address.
    fn put(&mut self, data: &[u8]) -> u64 {
        let len = (data.len() as u64 + 15) & !15;
        if self.heap + len > RAM - 0x1000 {
            self.heap = HEAP;
        }
        let at = self.heap;
        let _ = self.mem.write(at, data);
        self.heap += len.max(16);
        at
    }

    /// A buffer of `len` bytes for the device to write into.
    fn room(&mut self, len: u32) -> (u64, u32, bool) {
        let at = self.heap;
        self.heap += (len as u64 + 15) & !15;
        if self.heap > RAM - 0x1000 {
            self.heap = HEAP;
            return (HEAP, len, true);
        }
        (at, len, true)
    }

    fn queue_size(&self, q: usize) -> u16 {
        let mut p = self.pci.lock().unwrap();
        p.bar_write(0, COMMON + 0x16, &(q as u16).to_le_bytes());
        let mut b = [0u8; 2];
        p.bar_read(0, COMMON + 0x18, &mut b);
        u16::from_le_bytes(b).max(1)
    }

    /// Makes a chain of `(address, length, device-writable)` buffers available.
    fn post(&mut self, q: usize, bufs: &[(u64, u32, bool)]) {
        if q >= self.next.len() {
            return;
        }
        let size = self.queue_size(q);
        let (desc, avail) = { let n = &mut self.next[q]; (&mut n.0, &mut n.1) };
        let base = ring_base(q);
        let head = *desc % size;
        for (i, &(addr, len, write)) in bufs.iter().enumerate() {
            let at = base + (*desc % size) as u64 * 16;
            *desc = desc.wrapping_add(1);
            let _ = self.mem.write_u64(at, addr);
            let _ = self.mem.write_u32(at + 8, len);
            let _ = self.mem.write_u16(at + 12, (i + 1 < bufs.len()) as u16 | (write as u16) << 1);
            let _ = self.mem.write_u16(at + 14, *desc % size);
        }
        let _ = self.mem.write_u16(base + 0x400 + 4 + (*avail % size) as u64 * 2, head);
        *avail = avail.wrapping_add(1);
        let _ = self.mem.write_u16(base + 0x400 + 2, *avail);
    }

    fn write(&self, off: u64, bytes: &[u8]) {
        self.pci.lock().unwrap().bar_write(0, off, bytes);
    }

    fn kick(&self, q: usize) {
        self.write(NOTIFY + q as u64 * 4, &[0, 0]);
    }

    /// The driver's initialisation: features, queues, DRIVER_OK.
    fn init(&mut self, cur: &mut Cur) {
        let queues = self.next.len();
        self.write(COMMON + 0x14, &[0]);
        self.next.iter_mut().for_each(|n| *n = (0, 0));
        self.write(COMMON + 0x14, &[3]);
        let mut features = 0u64;
        for sel in 0..2u32 {
            self.write(COMMON, &sel.to_le_bytes());
            let mut b = [0u8; 4];
            self.pci.lock().unwrap().bar_read(0, COMMON + 4, &mut b);
            // Mostly everything the device offers, sometimes less.
            let take = if cur.u8() % 4 == 0 { cur.u32() } else { u32::MAX };
            features |= ((u32::from_le_bytes(b) & take) as u64) << (32 * sel);
        }
        for sel in 0..2u32 {
            self.write(COMMON + 0x08, &sel.to_le_bytes());
            self.write(COMMON + 0x0C, &((features >> (32 * sel)) as u32).to_le_bytes());
        }
        self.write(COMMON + 0x14, &[11]);
        for q in 0..queues {
            let base = ring_base(q);
            self.write(COMMON + 0x16, &(q as u16).to_le_bytes());
            if cur.u8() % 8 == 0 {
                self.write(COMMON + 0x18, &(1u16 << cur.below(9)).to_le_bytes());
            }
            self.write(COMMON + 0x20, &base.to_le_bytes());
            self.write(COMMON + 0x28, &(base + 0x400).to_le_bytes());
            self.write(COMMON + 0x30, &(base + 0x800).to_le_bytes());
            self.write(COMMON + 0x1A, &(q as u16).to_le_bytes());
            self.write(COMMON + 0x1C, &[1, 0]);
            let _ = self.mem.write(base, &[0u8; 0x1000]);
        }
        self.write(COMMON + 0x14, &[15]);
    }
}

/// Drives a virtio device through its PCI transport.
fn drive(data: &[u8], dev: Box<dyn VirtioDevice>, mem: Arc<GuestMemory>, rig: Rig) {
    let pci = Arc::new(Mutex::new(VirtioPci::new(dev, mem.clone(), Arc::new(NullVm), None)));
    drive_on(data, pci, mem, rig)
}

/// Same, for a transport the caller built (devices that need it for completions).
fn drive_on(data: &[u8], pci: Arc<Mutex<VirtioPci>>, mem: Arc<GuestMemory>, mut rig: Rig) {
    let queues = pci.lock().unwrap().queue_count();
    let mut cur = Cur::new(data);
    let mut p = Poster { mem: mem.clone(), pci: pci.clone(), next: vec![(0, 0); queues], heap: HEAP };
    // Most runs start with a proper initialisation, so that the device is working.
    if cur.u8() % 4 != 0 {
        p.init(&mut cur);
    }
    let mut steps = 0;
    while !cur.done() && steps < 400 {
        steps += 1;
        match cur.u8() % 15 {
            // The initialisation sequence of a driver, with a chosen status.
            0 => {
                let status = cur.pick(&[1u8, 3, 7, 11, 15, 0x4F, 0x8F, 0xFF, 0]);
                p.write(COMMON + 0x08, &1u32.to_le_bytes()); // driver_feature_select
                p.write(COMMON + 0x0C, &(cur.u32() | 1).to_le_bytes()); // VERSION_1 plus whatever
                p.write(COMMON + 0x08, &0u32.to_le_bytes());
                p.write(COMMON + 0x0C, &cur.u32().to_le_bytes());
                p.write(COMMON + 0x14, &[status]);
            }
            // A queue set up by hand (with occasional wrong values).
            1 => {
                let q = cur.below(queues + 1);
                p.write(COMMON + 0x16, &(q as u16).to_le_bytes());
                if cur.u8() % 4 == 0 {
                    p.write(COMMON + 0x18, &cur.u16().to_le_bytes());
                }
                let base = if cur.u8() % 8 == 0 { cur.addr(RAM) } else { ring_base(q) };
                p.write(COMMON + 0x20, &base.to_le_bytes());
                p.write(COMMON + 0x28, &base.wrapping_add(0x400).to_le_bytes());
                p.write(COMMON + 0x30, &base.wrapping_add(0x800).to_le_bytes());
                p.write(COMMON + 0x1A, &(q as u16).to_le_bytes());
                p.write(COMMON + 0x1C, &[cur.u8() & 1, 0]);
            }
            // A descriptor chain made available, buffers and flags by the book or not.
            2 => {
                let q = cur.below(queues);
                let n = 1 + cur.below(6);
                let size = p.queue_size(q);
                let (desc, avail) = { let n = &mut p.next[q]; (&mut n.0, &mut n.1) };
                let base = ring_base(q);
                let head = *desc % size;
                for i in 0..n {
                    let at = base + (*desc % size) as u64 * 16;
                    *desc = desc.wrapping_add(1);
                    let addr = if cur.u8() % 6 == 0 { cur.addr(RAM) } else { HEAP + (cur.u16() as u64 % 0x8000) * 8 };
                    let len = if cur.u8() % 4 == 0 { cur.len32() } else { cur.u8() as u32 * 4 };
                    let mut flags = (cur.u8() & 2) as u16; // WRITE
                    if i + 1 < n || cur.u8() % 16 == 0 {
                        flags |= 1;
                    }
                    if cur.u8() % 32 == 0 {
                        flags |= cur.u16(); // indirect and friends
                    }
                    let next_idx = if cur.u8() % 12 == 0 { cur.u16() } else { *desc % size };
                    let _ = mem.write_u64(at, addr);
                    let _ = mem.write_u32(at + 8, len);
                    let _ = mem.write_u16(at + 12, flags);
                    let _ = mem.write_u16(at + 14, next_idx);
                }
                let slot = base + 0x400 + 4 + (*avail % size) as u64 * 2;
                let _ = mem.write_u16(slot, if cur.u8() % 16 == 0 { cur.u16() } else { head });
                *avail = avail.wrapping_add(1);
                let _ = mem.write_u16(base + 0x400 + 2, if cur.u8() % 16 == 0 { cur.u16() } else { *avail });
            }
            // Payload in a buffer.
            3 => {
                let at = HEAP + (cur.u16() as u64 % 0x8000) * 8;
                let bytes = cur.bytes(96);
                let _ = mem.write(at, &bytes);
            }
            // Doorbell.
            4 | 5 => {
                let q = cur.below(queues + 1);
                p.kick(q);
                (rig.sync)();
            }
            // Anything into guest memory, rings included.
            6 => {
                let at = if cur.u8() % 2 == 0 { ring_base(cur.below(queues)) + cur.u16() as u64 % 0x1000 } else { cur.addr(RAM) };
                let bytes = cur.bytes(32);
                let _ = mem.write(at, &bytes);
            }
            // Common configuration with arbitrary offset, width and value.
            7 => {
                let off = COMMON + cur.below(0x40) as u64;
                let len = cur.pick(&[1usize, 2, 4, 8]);
                let v = cur.u64().to_le_bytes();
                p.write(off, &v[..len]);
            }
            // Device configuration, or any other BAR access.
            8 | 9 => {
                let off = if cur.u8() % 2 == 0 { DEVICE_CFG + cur.below(0x108) as u64 } else { cur.below(BAR0 as usize + 16) as u64 };
                let len = cur.pick(&[1usize, 2, 4, 8]);
                let v = cur.u64().to_le_bytes();
                if cur.u8() % 2 == 0 {
                    p.write(off, &v[..len]);
                } else {
                    pci.lock().unwrap().bar_read(0, off, &mut [0u8; 8][..len]);
                }
            }
            // MSI-X: enable it in the PCI configuration and write the table.
            10 => {
                let mut dev = pci.lock().unwrap();
                let cap = (0x40..0xF0).step_by(4).find(|&o| dev.config().u16_at(o) & 0xFF == 0x11).unwrap_or(0x40);
                dev.config_write(cap + 2, &cur.u16().to_le_bytes());
                drop(dev);
                let entry = cur.below(8) as u64 * 16;
                p.write(MSIX_TABLE + entry, &cur.u64().to_le_bytes());
                p.write(MSIX_TABLE + entry + 8, &cur.u32().to_le_bytes());
                p.write(MSIX_TABLE + entry + 12, &(cur.u8() as u32 & 1).to_le_bytes());
            }
            // The driver or the host composes a request for the device.
            11 | 12 => {
                (rig.host)(&mut cur, &mut p);
                (rig.sync)();
            }
            // The driver resets the device and starts over.
            13 => {
                if cur.u8() % 2 == 0 {
                    p.init(&mut cur);
                } else {
                    p.write(COMMON + 0x14, &[0]);
                    p.next.iter_mut().for_each(|n| *n = (0, 0));
                }
            }
            // Snapshot round trip.
            _ => {
                (rig.sync)();
                let state = pci.lock().unwrap().save_state();
                let _ = pci.lock().unwrap().restore_state(&state);
            }
        }
    }
    (rig.sync)();
}

/// A device that echoes what it reads, to fuzz the queue code alone.
struct Echo(usize);

impl VirtioDevice for Echo {
    fn device_type(&self) -> u16 {
        4
    }
    fn pci_class(&self) -> u32 {
        0
    }
    fn features(&self) -> u64 {
        0
    }
    fn num_queues(&self) -> usize {
        self.0
    }
    fn read_config(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }
    fn process(&mut self, queue: usize, queues: &mut [virtio::Virtqueue], mem: &GuestMemory) -> bool {
        let mut used = false;
        while let Some(chain) = queues[queue].pop(mem) {
            let n = chain.write_all(mem, &chain.read_all(mem));
            queues[queue].push_used(mem, chain.head, n as u32);
            used = true;
        }
        used
    }
}

pub fn queue(data: &[u8]) {
    let mem = guest_ram();
    drive(data, Box::new(Echo(2)), mem, Rig::none());
}

pub fn blk(data: &[u8]) {
    let mem = guest_ram();
    let mut cur = Cur::new(data);
    let disk = MemDisk { data: vec![0x5A; 64 * 512], read_only: cur.u8() % 4 == 0 };
    let blk = virtio::blk::Block::new(Box::new(disk), "fuzz".into(), mem.clone());
    let (binder, quiesce) = (blk.binder(), blk.quiesce());
    let pci = Arc::new(Mutex::new(VirtioPci::new(Box::new(blk), mem.clone(), Arc::new(NullVm), None)));
    binder.bind(&pci);
    let rig = Rig {
        sync: Box::new(move || quiesce.drain()),
        // A request: header, payload, data buffer and status byte.
        host: Box::new(|cur, p| {
            let kind = cur.pick(&[0u32, 0, 1, 1, 4, 8, 11, 13, 13, 11, 2, 0xFFFF_FFFF]);
            let sector = if cur.u8() % 4 == 0 { cur.u64() } else { cur.below(70) as u64 };
            let mut req = kind.to_le_bytes().to_vec();
            req.extend_from_slice(&[0; 4]);
            req.extend_from_slice(&sector.to_le_bytes());
            if kind == 11 || kind == 13 {
                for _ in 0..cur.below(3) {
                    req.extend_from_slice(&cur.u64().to_le_bytes());
                    req.extend_from_slice(&cur.len32().to_le_bytes());
                    req.extend_from_slice(&(cur.u8() as u32 % 3).to_le_bytes());
                }
            } else {
                req.extend(cur.bytes(600));
            }
            let head = p.put(&req);
            let mut bufs = vec![(head, req.len() as u32 - cur.below(3) as u32 % req.len() as u32, false)];
            if cur.u8() % 2 == 0 {
                let len = if cur.u8() % 8 == 0 { cur.len32() } else { cur.below(2048) as u32 };
                bufs.push(p.room(len));
            }
            bufs.push(p.room(1));
            p.post(0, &bufs);
            p.kick(0);
        }),
    };
    drive_on(&data[1.min(data.len())..], pci, mem, rig)
}

pub fn net(data: &[u8]) {
    let mem = guest_ram();
    let mut cur = Cur::new(data);
    let pairs = 1 + cur.below(3);
    let (tx, rx) = mpsc::channel();
    let (net, shared) = virtio::net::Net::new([2, 0, 0, 0, 0, 1], pairs, tx);
    let pci = Arc::new(Mutex::new(VirtioPci::new(Box::new(net), mem.clone(), Arc::new(NullVm), None)));
    let p2 = pci.clone();
    let rig = Rig {
        sync: Box::new(move || while rx.try_recv().is_ok() {}),
        host: Box::new(move |cur, p| match cur.u8() % 5 {
            // A frame arrives from the network.
            0 | 1 => {
                let frame = cur.bytes(120);
                if let Some(q) = virtio::net::Net::queue_frame(&shared, frame) {
                    p2.lock().unwrap().kick(q);
                }
            }
            // The guest offers a receive buffer.
            2 => {
                let q = cur.below(pairs) * 2;
                let len = cur.below(2000) as u32;
                let b = p.room(len);
                p.post(q, &[b]);
                p.kick(q);
            }
            // The guest sends a frame.
            3 => {
                let q = cur.below(pairs) * 2 + 1;
                let mut f = vec![0u8; 12];
                f.extend(cur.bytes(100));
                let a = p.put(&f);
                p.post(q, &[(a, f.len() as u32, false)]);
                p.kick(q);
            }
            // A control command.
            _ => {
                let q = if cur.u8() % 8 == 0 { cur.below(pairs * 2 + 1) } else { pairs * 2 };
                let mut c = vec![cur.pick(&[0u8, 1, 2, 3, 4]), cur.pick(&[0u8, 1, 2, 3, 4])];
                c.extend(cur.bytes(40));
                let a = p.put(&c);
                let ack = p.room(1);
                p.post(q, &[(a, c.len() as u32, false), ack]);
                p.kick(q);
            }
        }),
    };
    drive_on(&data[1.min(data.len())..], pci, mem, rig)
}

pub fn balloon(data: &[u8]) {
    let mem = guest_ram();
    let (bal, shared) = virtio::balloon::Balloon::new(RAM, true, mem.clone());
    let pci = Arc::new(Mutex::new(VirtioPci::new(Box::new(bal), mem.clone(), Arc::new(NullVm), None)));
    let handle = virtio::balloon::BalloonHandle::new(shared, pci.clone());
    let rig = Rig {
        sync: Box::new(|| {}),
        host: Box::new(move |cur, p| match cur.u8() % 4 {
            // The host moves the target.
            0 => handle.set_target(cur.u64() % (2 * RAM)),
            // Inflate or deflate with a list of page frame numbers.
            1 | 2 => {
                let q = cur.below(2);
                let mut list = Vec::new();
                for _ in 0..cur.below(20) {
                    list.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u32() } else { cur.below(300) as u32 }).to_le_bytes());
                }
                let a = p.put(&list);
                p.post(q, &[(a, list.len() as u32, false)]);
                p.kick(q);
            }
            // Statistics, or a report of free pages in writable buffers.
            _ => {
                let q = cur.below(2) + 2;
                if cur.u8() % 2 == 0 {
                    let mut s = Vec::new();
                    for _ in 0..cur.below(10) {
                        s.extend_from_slice(&cur.u16().to_le_bytes());
                        s.extend_from_slice(&cur.u64().to_le_bytes());
                    }
                    let a = p.put(&s);
                    p.post(q, &[(a, s.len() as u32, false)]);
                } else {
                    let bufs: Vec<_> = (0..1 + cur.below(3)).map(|_| (cur.addr(RAM), cur.len32(), true)).collect();
                    p.post(q, &bufs);
                }
                p.kick(q);
            }
        }),
    };
    drive_on(data, pci, mem, rig)
}

pub fn rng(data: &[u8]) {
    let mem = guest_ram();
    let rig = Rig {
        sync: Box::new(|| {}),
        host: Box::new(|cur, p| {
            let len = if cur.u8() % 4 == 0 { cur.len32() } else { cur.below(300) as u32 };
            let b = p.room(len);
            p.post(0, &[b]);
            p.kick(0);
        }),
    };
    drive(data, Box::<virtio::rng::Rng>::default(), mem, rig);
}

/// A vsock client that sends one fixed block and then ends.
struct Scripted(Mutex<Option<Vec<u8>>>);

impl HostStream for Scripted {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(mut v) = self.0.lock().unwrap().take() else { return Ok(0) };
        let n = v.len().min(buf.len());
        buf[..n].copy_from_slice(&v[..n]);
        v.drain(..n);
        if !v.is_empty() {
            *self.0.lock().unwrap() = Some(v);
        }
        Ok(n)
    }
    fn write(&self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len())
    }
    fn finish_writing(&self) {}
    fn close(&self) {}
}

pub fn vsock(data: &[u8]) {
    let mem = guest_ram();
    let hub = Arc::new(Hub::default());
    let pci = Arc::new(Mutex::new(VirtioPci::new(Box::new(virtio::vsock::Vsock::new(hub.clone())), mem.clone(), Arc::new(NullVm), None)));
    let h2 = hub.clone();
    let mut clients = 0;
    let rig = Rig {
        sync: Box::new(|| {}),
        host: Box::new(move |cur, p| match cur.u8() % 4 {
            // A host program connects or listens.
            0 if clients < 4 => {
                clients += 1;
                let port = cur.pick(&[1u32, 5, 1000, 4242, 0, u32::MAX]);
                let cmd = if cur.u8() % 2 == 0 { "ACCEPT" } else { "CONNECT" };
                let mut script = format!("{cmd} {port}\n").into_bytes();
                script.extend(cur.bytes(40));
                h2.client(Arc::new(Scripted(Mutex::new(Some(script)))));
            }
            // A buffer for packets to the guest.
            1 => {
                let len = if cur.u8() % 8 == 0 { cur.len32() } else { cur.below(4096) as u32 };
                let b = p.room(len);
                p.post(0, &[b]);
                p.kick(0);
            }
            // A packet of the guest.
            _ => {
                let mut h = Vec::new();
                h.extend_from_slice(&cur.pick(&[3u64, 3, 3, 2, 0, u64::MAX]).to_le_bytes()); // src_cid
                h.extend_from_slice(&cur.pick(&[2u64, 2, 2, 3, 0, u64::MAX]).to_le_bytes()); // dst_cid
                h.extend_from_slice(&cur.pick(&[1u32, 5, 1000, 4242, 0x4000_0000, u32::MAX]).to_le_bytes()); // src_port
                h.extend_from_slice(&cur.pick(&[1u32, 5, 1000, 4242, 0x4000_0000, u32::MAX]).to_le_bytes()); // dst_port
                let payload = cur.bytes(100);
                let len = if cur.u8() % 4 == 0 { cur.len32() } else { payload.len() as u32 };
                h.extend_from_slice(&len.to_le_bytes());
                h.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u16() } else { 1 }).to_le_bytes()); // type
                h.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u16() } else { 1 + cur.u16() % 7 }).to_le_bytes()); // op
                h.extend_from_slice(&cur.u32().to_le_bytes()); // flags
                h.extend_from_slice(&cur.u32().to_le_bytes()); // buf_alloc
                h.extend_from_slice(&cur.u32().to_le_bytes()); // fwd_cnt
                h.extend_from_slice(&payload);
                let a = p.put(&h);
                p.post(1, &[(a, h.len() as u32, false)]);
                p.kick(1);
            }
        }),
    };
    drive_on(data, pci, mem, rig);
    hub.detach();
}

pub fn fs(data: &[u8]) {
    super::fs::run(data)
}
