//! Targets: PCI devices with DMA (NVMe, AHCI, IDE, e1000) and the generic
//! register-level driver they share.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use super::{limiter, ptr, Cur, Env, MemDisk, HEAP, RAM};
use crate::ata::{AtaDrive, DriveKind};
use crate::bus::PioDevice;
use crate::memory::GuestMemory;
use crate::pci::PciDevice;

/// What a device target adds to the generic actions.
pub struct Rig {
    /// BARs to poke at: `(index, size)`.
    pub bars: Vec<(usize, u64)>,
    /// Waits for work on other threads so that runs are deterministic.
    pub sync: Box<dyn Fn()>,
    /// A structured request or host event.
    pub host: Box<dyn FnMut(&mut Cur)>,
    /// Time passes (timers, polling).
    pub tick: Box<dyn FnMut()>,
}

impl Rig {
    pub fn new(bars: Vec<(usize, u64)>) -> Rig {
        Rig { bars, sync: Box::new(|| {}), host: Box::new(|_| {}), tick: Box::new(|| {}) }
    }
}

/// Little-endian bytes of `v` cut to `len` bytes.
pub fn le(v: u64, len: usize) -> Vec<u8> {
    v.to_le_bytes()[..len].to_vec()
}

/// A register offset: mostly the low registers, sometimes anywhere in the BAR.
fn reg(cur: &mut Cur, size: u64) -> u64 {
    let off = match cur.u8() % 4 {
        0 => cur.u32() as u64 % size,
        1 => cur.u16() as u64 % size.min(0x400),
        _ => cur.u16() as u64 % size.min(0x1000),
    };
    off & !(cur.pick(&[0u64, 1, 3, 3, 3]))
}

/// A register value: small numbers, flags, pointers into the heap, anything.
pub fn value(cur: &mut Cur) -> u64 {
    match cur.u8() % 8 {
        0 => cur.u64(),
        1 => cur.u32() as u64,
        2 => ptr(cur),
        3 => 1 << cur.below(32),
        4 => u32::MAX as u64,
        _ => cur.u8() as u64,
    }
}

/// Drives a PCI device through its configuration space and BARs.
pub fn drive_pci(data: &[u8], dev: Arc<Mutex<dyn PciDevice>>, mem: Arc<GuestMemory>, mut rig: Rig) {
    let mut cur = Cur::new(data);
    dev.lock().unwrap().config_write(0x04, &[7, 0]); // IO, memory, bus master
    let mut steps = 0;
    while !cur.done() && steps < 500 {
        steps += 1;
        match cur.u8() % 12 {
            0..=2 => {
                let (bar, size) = cur.pick(&rig.bars);
                let off = reg(&mut cur, size);
                let len = cur.pick(&[1usize, 2, 4, 4, 4, 8]);
                let v = value(&mut cur);
                dev.lock().unwrap().bar_write(bar, off, &le(v, len));
            }
            3 | 4 => {
                let (bar, size) = cur.pick(&rig.bars);
                let off = reg(&mut cur, size);
                let len = cur.pick(&[1usize, 2, 4, 4, 8]);
                dev.lock().unwrap().bar_read(bar, off, &mut vec![0u8; len]);
            }
            // PCI configuration space, BAR sizing and relocation included.
            5 => {
                let off = cur.below(256);
                let len = cur.pick(&[1usize, 2, 4]);
                if cur.u8() % 2 == 0 {
                    let v = cur.u32();
                    dev.lock().unwrap().config_write(off, &le(v as u64, len));
                } else {
                    dev.lock().unwrap().config_read(off, &mut vec![0u8; len]);
                }
            }
            // Structures in guest memory.
            6 => {
                let at = if cur.u8() % 8 == 0 { cur.addr(RAM) } else { ptr(&mut cur).wrapping_add(cur.u8() as u64 % 64) };
                let bytes = cur.bytes(80);
                let _ = mem.write(at, &bytes);
            }
            7 => {
                let at = ptr(&mut cur);
                let fill = cur.u8();
                let n = 1 + cur.below(255);
                let _ = mem.write(at, &vec![fill; n]);
            }
            8 => (rig.tick)(),
            9 => {
                (rig.sync)();
                let state = dev.lock().unwrap().save_state();
                let _ = dev.lock().unwrap().restore_state(&state);
            }
            _ => (rig.host)(&mut cur),
        }
        (rig.sync)();
    }
    (rig.sync)();
}

// ---- NVMe ----

const NVME_ASQ: u64 = HEAP;
const NVME_ACQ: u64 = HEAP + 0x1000;
/// Submission and completion queue `q` (1..=3) as the driver creates them.
fn nvme_sq(q: u16) -> u64 {
    HEAP + 0x2000 + q as u64 * 0x1000
}
fn nvme_cq(q: u16) -> u64 {
    HEAP + 0x8000 + q as u64 * 0x1000
}

pub fn nvme(data: &[u8]) {
    let env = Env::new();
    let dev = Arc::new(Mutex::new(crate::nvme::Nvme::new(
        Box::new(MemDisk::new(256, 512, false)),
        limiter(data),
        "fuzz".into(),
        env.mem.clone(),
        env.hv.clone(),
        env.ioapic.clone(),
        11,
    )));
    crate::nvme::Nvme::bind(&dev);
    let quiesce = dev.lock().unwrap().quiesce();
    let mut cur = Cur::new(data);
    let mem = env.mem.clone();
    let w = {
        let dev = dev.clone();
        move |off: u64, bytes: &[u8]| dev.lock().unwrap().bar_write(0, off, bytes)
    };
    if cur.u8() % 4 != 0 {
        dev.lock().unwrap().config_write(0x04, &[7, 0]);
        w(0x24, &0x003F_003Fu32.to_le_bytes());
        w(0x28, &NVME_ASQ.to_le_bytes());
        w(0x30, &NVME_ACQ.to_le_bytes());
        w(0x14, &0x0046_0001u32.to_le_bytes());
    }
    // Tails of the submission queues 0..=3 as the driver has them.
    let mut tails = [0u32; 4];
    let q2 = quiesce.clone();
    let d2 = dev.clone();
    let mut rig = Rig::new(vec![(0, 0x4000)]);
    rig.sync = Box::new(move || q2.drain());
    rig.host = Box::new(move |cur| {
        let admin = cur.u8() % 3 == 0;
        let qid = if admin { 0 } else { 1 + cur.below(3) as u16 };
        let ops: &[u8] = if admin { &[0, 1, 2, 4, 5, 6, 9, 0xA, 0xC, 0x10, 0x80] } else { &[0, 1, 2, 4, 8, 9, 0x80] };
        let mut c = [0u8; 64];
        c[0] = if cur.u8() % 16 == 0 { cur.u8() } else { cur.pick(ops) };
        c[2..4].copy_from_slice(&cur.u16().to_le_bytes());
        c[4..8].copy_from_slice(&(if cur.u8() % 8 == 0 { cur.u32() } else { 1 }).to_le_bytes());
        c[24..32].copy_from_slice(&ptr(cur).to_le_bytes());
        c[32..40].copy_from_slice(&ptr(cur).to_le_bytes());
        for dw in 10..16 {
            let v = match cur.u8() % 4 {
                0 => cur.u32(),
                1 => 0,
                _ => cur.below(70) as u32,
            };
            c[dw * 4..dw * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Make the queue creation commands sensible most of the time.
        if admin && (c[0] == 1 || c[0] == 5) && cur.u8() % 4 != 0 {
            let q = 1 + cur.below(3) as u16;
            let sq = c[0] == 1;
            let size = if cur.u8() % 8 == 0 { cur.u16() as u32 } else { 1 + cur.below(63) as u32 };
            c[24..32].copy_from_slice(&(if sq { nvme_sq(q) } else { nvme_cq(q) }).to_le_bytes());
            c[40..44].copy_from_slice(&((size.wrapping_sub(1)) << 16 | q as u32).to_le_bytes());
            let cdw11: u32 = if sq { (cur.below(4) as u32) << 16 | 1 } else { 1 | (cur.below(2) as u32) << 1 | (cur.below(4) as u32) << 16 };
            c[44..48].copy_from_slice(&cdw11.to_le_bytes());
        }
        let base = if admin { NVME_ASQ } else { nvme_sq(qid) };
        let t = &mut tails[qid as usize];
        let _ = mem.write(base + (*t % 64) as u64 * 64, &c);
        *t = (*t + 1) % 64;
        let tail = *t;
        d2.lock().unwrap().bar_write(0, 0x1000 + qid as u64 * 8, &tail.to_le_bytes());
        // The driver reads completions: moves the head of the completion queue.
        let head = cur.u32() % 64;
        d2.lock().unwrap().bar_write(0, 0x1000 + qid as u64 * 8 + 4, &head.to_le_bytes());
    });
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}

// ---- AHCI and IDE ----

const ATA_COMMANDS: &[u8] = &[
    0xEC, 0x25, 0x35, 0xC8, 0xCA, 0xE7, 0xEA, 0xEF, 0x60, 0x61, 0x06, 0xB0, 0xA0, 0xA1, 0x42, 0xC6, 0x20, 0x30, 0x24, 0x34, 0x40, 0x91, 0x08,
    0xE0, 0xE1, 0xE5, 0x90, 0x00, 0xC4, 0xC5, 0xEE,
];
const SCSI_COMMANDS: &[u8] = &[
    0x00, 0x03, 0x12, 0x1A, 0x1B, 0x1E, 0x25, 0x28, 0x43, 0x46, 0x4A, 0x51, 0x5A, 0xA8, 0xBE, 0x42, 0x44, 0x55, 0x2A, 0x35, 0xBD, 0x4B, 0x23, 0xAD,
];

fn drives(data: &[u8]) -> Vec<AtaDrive> {
    vec![
        AtaDrive::new(DriveKind::Disk, Box::new(MemDisk::new(128, 512, false)), "FUZZDISK".into()).with_limiter(limiter(data)),
        AtaDrive::new(DriveKind::Cdrom, Box::new(MemDisk::new(64, 2048, true)), "FUZZCD".into()),
    ]
}

pub fn ahci(data: &[u8]) {
    let env = Env::new();
    let dev = Arc::new(Mutex::new(crate::ahci::Ahci::new(drives(data), env.mem.clone(), env.hv.clone(), env.ioapic.clone(), 10)));
    crate::ahci::Ahci::bind(&dev);
    let quiesce = dev.lock().unwrap().quiesce();
    let mut cur = Cur::new(data);
    let mem = env.mem.clone();
    let port = |p: u64, reg: u64| 0x100 + p * 0x80 + reg;
    let w = {
        let dev = dev.clone();
        move |off: u64, v: u64| dev.lock().unwrap().bar_write(5, off, &(v as u32).to_le_bytes())
    };
    if cur.u8() % 4 != 0 {
        dev.lock().unwrap().config_write(0x04, &[7, 0]);
        w(0x04, 0x8000_0002); // AE | IE
        for p in 0..2u64 {
            w(port(p, 0x00), HEAP + p * 0x2000); // command list
            w(port(p, 0x08), HEAP + p * 0x2000 + 0x1000); // received FIS
            w(port(p, 0x14), 0xFFFF_FFFF);
            w(port(p, 0x18), 0x11); // ST | FRE
        }
    }
    let mut rig = Rig::new(vec![(5, 0x1000)]);
    rig.sync = Box::new(move || quiesce.iter().for_each(|q| q.drain()));
    let d2 = dev.clone();
    rig.host = Box::new(move |cur| {
        let p = cur.below(2) as u64;
        let slot = cur.below(8) as u64;
        let clb = HEAP + p * 0x2000;
        let table = HEAP + 0x10000 + (p * 8 + slot) * 0x400;
        let prdt = 1 + cur.below(3);
        let atapi = p == 1 && cur.u8() % 4 != 0;
        // Command header.
        let flags = 5u32 | (cur.u8() as u32 & 0x40) | (atapi as u32) << 5 | (prdt as u32) << 16 | if cur.u8() % 16 == 0 { cur.u32() } else { 0 };
        let mut h = Vec::new();
        h.extend_from_slice(&flags.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&(if cur.u8() % 16 == 0 { ptr(cur) } else { table }).to_le_bytes());
        h.extend_from_slice(&[0; 16]);
        let _ = mem.write(clb + slot * 32, &h);
        // Command FIS.
        let mut t = vec![0u8; 0x80];
        t[0] = 0x27;
        t[1] = 0x80;
        t[2] = if atapi { 0xA0 } else if cur.u8() % 8 == 0 { cur.u8() } else { cur.pick(ATA_COMMANDS) };
        t[3] = cur.u8() % 4;
        let lba = if cur.u8() % 4 == 0 { cur.u64() } else { cur.below(160) as u64 };
        t[4..7].copy_from_slice(&lba.to_le_bytes()[..3]);
        t[7] = 0x40;
        t[8..11].copy_from_slice(&lba.to_le_bytes()[3..6]);
        t[12] = if cur.u8() % 4 == 0 { cur.u8() } else { cur.below(9) as u8 };
        t[13] = if cur.u8() % 8 == 0 { cur.u8() } else { 0 };
        if atapi {
            t[0x40] = cur.pick(SCSI_COMMANDS);
            for b in &mut t[0x41..0x4C] {
                *b = if cur.u8() % 3 == 0 { cur.u8() } else { 0 };
            }
            t[0x44..0x48].copy_from_slice(&(cur.below(70) as u32).to_be_bytes());
        }
        let mut prd = Vec::new();
        for _ in 0..prdt {
            prd.extend_from_slice(&ptr(cur).to_le_bytes());
            prd.extend_from_slice(&0u32.to_le_bytes());
            let count = if cur.u8() % 8 == 0 { cur.u32() } else { cur.below(4096) as u32 | 1 };
            prd.extend_from_slice(&(count & 0x803F_FFFF).to_le_bytes());
        }
        t.extend(prd);
        let _ = mem.write(table, &t);
        let ncq = !atapi && matches!(t[2], 0x60 | 0x61);
        let mut dev = d2.lock().unwrap();
        if ncq {
            dev.bar_write(5, 0x100 + p * 0x80 + 0x34, &(1u32 << slot).to_le_bytes());
        }
        dev.bar_write(5, 0x100 + p * 0x80 + 0x38, &(1u32 << slot).to_le_bytes());
    });
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}

pub fn ide(data: &[u8]) {
    let env = Env::new();
    let ide = Arc::new(Mutex::new(crate::ide::Ide::new(
        [
            Some(AtaDrive::new(DriveKind::Disk, Box::new(MemDisk::new(128, 512, false)), "FUZZDISK".into()).with_limiter(limiter(data))),
            None,
            Some(AtaDrive::new(DriveKind::Cdrom, Box::new(MemDisk::new(64, 2048, true)), "FUZZCD".into())),
            None,
        ],
        env.mem.clone(),
        [env.irq(14), env.irq(15)],
    )));
    let quiesce = crate::ide::Ide::bind(&ide);
    let mut ports = [
        crate::ide::IdePort::new(ide.clone(), 0, false),
        crate::ide::IdePort::new(ide.clone(), 0, true),
        crate::ide::IdePort::new(ide.clone(), 1, false),
        crate::ide::IdePort::new(ide.clone(), 1, true),
    ];
    let mem = env.mem.clone();
    let mut rig = Rig::new(vec![(4, 16)]);
    let d2 = ide.clone();
    rig.host = Box::new(move |cur| {
        let ch = cur.below(2);
        let (cmd, ctl) = (ch * 2, ch * 2 + 1);
        // A command held back by the limits ends now and then.
        if let Some(q) = quiesce.as_ref().filter(|_| cur.u8() % 4 == 0) {
            q.drain();
        }
        match cur.u8() % 6 {
            // A task file register, or the data port.
            0 | 1 => {
                let reg = cur.below(8) as u16;
                let len = if reg == 0 { cur.pick(&[1usize, 2, 4]) } else { 1 };
                let v = cur.u32();
                ports[cmd].pio_write(reg, &v.to_le_bytes()[..len]);
            }
            2 => {
                let reg = cur.below(8) as u16;
                let len = if reg == 0 { cur.pick(&[1usize, 2, 4]) } else { 1 };
                ports[cmd].pio_read(reg, &mut vec![0u8; len]);
            }
            3 => ports[ctl].pio_write(0, &[cur.u8() & 0x0F]),
            // A complete command: drive select, sector count, LBA, command.
            _ => {
                let drive = cur.below(2) as u8;
                let lba = if cur.u8() % 4 == 0 { cur.u32() } else { cur.below(160) as u32 };
                ports[cmd].pio_write(6, &[0xE0 | drive << 4 | (lba >> 24) as u8 & 0xF]);
                ports[cmd].pio_write(1, &[cur.u8() % 2]);
                ports[cmd].pio_write(2, &[cur.below(9) as u8]);
                ports[cmd].pio_write(3, &[lba as u8]);
                ports[cmd].pio_write(4, &[(lba >> 8) as u8]);
                ports[cmd].pio_write(5, &[(lba >> 16) as u8]);
                let c = if ch == 1 && cur.u8() % 2 == 0 { 0xA0 } else { cur.pick(ATA_COMMANDS) };
                // DMA: PRD table, then the bus master.
                if cur.u8() % 2 == 0 {
                    let prd = ptr(cur);
                    let mut t = Vec::new();
                    for _ in 0..1 + cur.below(3) {
                        t.extend_from_slice(&(ptr(cur) as u32).to_le_bytes());
                        t.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u16() } else { cur.below(4096) as u16 + 1 } as u32).to_le_bytes());
                    }
                    if let Some(last) = t.len().checked_sub(1) {
                        t[last] |= 0x80; // end of table
                    }
                    let _ = mem.write(prd, &t);
                    let bm = ch as u64 * 8;
                    let mut ide = d2.lock().unwrap();
                    ide.bar_write(4, bm + 4, &(prd as u32).to_le_bytes());
                    ide.bar_write(4, bm, &[cur.pick(&[0u8, 1, 8, 9])]);
                }
                ports[cmd].pio_write(7, &[c]);
                if c == 0xA0 {
                    // The packet: twelve bytes through the data port.
                    let mut cdb = [0u8; 12];
                    cdb[0] = cur.pick(SCSI_COMMANDS);
                    for b in &mut cdb[1..] {
                        *b = if cur.u8() % 3 == 0 { cur.u8() } else { 0 };
                    }
                    for pair in cdb.chunks(2) {
                        ports[cmd].pio_write(0, pair);
                    }
                }
            }
        }
    });
    drive_pci(data, ide, env.mem.clone(), rig);
}

// ---- e1000 ----

pub fn e1000(data: &[u8]) {
    let env = Env::new();
    let (tx, rx) = mpsc::channel();
    let (dev, shared) = crate::e1000::E1000::new([2, 0, 0, 0, 0, 2], env.mem.clone(), env.ioapic.clone(), 9, tx);
    let dev = Arc::new(Mutex::new(dev));
    let mut cur = Cur::new(data);
    let mem = env.mem.clone();
    let d2 = dev.clone();
    let w = move |off: u64, v: u32| d2.lock().unwrap().bar_write(0, off, &v.to_le_bytes());
    if cur.u8() % 4 != 0 {
        // Rings of 32 descriptors, receiver and transmitter on.
        w(0x2800, HEAP as u32);
        w(0x2808, 32 * 16);
        w(0x2810, 0);
        w(0x2818, 31);
        w(0x3800, HEAP as u32 + 0x1000);
        w(0x3808, 32 * 16);
        w(0x3810, 0);
        w(0x3818, 0);
        w(0x0100, 0x0400_8002 | cur.u32() & 0x0003_0000);
        w(0x0400, 0x0004_010A);
        w(0x00D0, 0xFFFF_FFFF);
        for i in 0..32u64 {
            let _ = mem.write(HEAP + i * 16, &(HEAP + 0x4000 + i * 0x800).to_le_bytes());
        }
    }
    let mut rig = Rig::new(vec![(0, 0x2_0000), (1, 0x40)]);
    rig.sync = Box::new(move || while rx.try_recv().is_ok() {});
    let d3 = dev.clone();
    let mut tail = 0u32;
    rig.host = Box::new(move |cur| match cur.u8() % 3 {
        // A frame arrives.
        0 => {
            crate::e1000::E1000::queue_frame(&shared, cur.bytes(200));
            d3.lock().unwrap().poll_rx();
        }
        // Transmit descriptors: legacy or extended, with offload contexts.
        _ => {
            for _ in 0..1 + cur.below(3) {
                let buf = HEAP + 0x4000 + (cur.u8() as u64 % 32) * 0x800;
                let mut d = Vec::new();
                match cur.u8() % 3 {
                    0 => {
                        d.extend_from_slice(&buf.to_le_bytes());
                        d.extend_from_slice(&(cur.u16() as u32 & 0xFFF).to_le_bytes());
                        d.push(0);
                        d.push(cur.u8() & 0x2F | 1);
                        d.extend_from_slice(&[0; 2]);
                    }
                    1 => {
                        // Context descriptor: header offsets and segmentation.
                        for _ in 0..4 {
                            d.push(cur.u8());
                        }
                        d.extend_from_slice(&[cur.u8(), cur.u8(), cur.u8(), cur.u8()]);
                        d.extend_from_slice(&(0x2000_0000u32 | cur.u32() & 0x0F00_FFFF).to_le_bytes());
                        d.extend_from_slice(&cur.u32().to_le_bytes());
                    }
                    _ => {
                        d.extend_from_slice(&buf.to_le_bytes());
                        d.extend_from_slice(&(cur.u16() as u32 & 0x3FFF | 0x3000_0000 | (cur.u8() as u32 & 0x0F) << 24).to_le_bytes());
                        d.extend_from_slice(&[cur.u8(), cur.u8() & 0x7, cur.u16() as u8, cur.u8()]);
                    }
                }
                d.resize(16, 0);
                let _ = mem.write(HEAP + 0x1000 + (tail % 32) as u64 * 16, &d);
                tail = (tail + 1) % 32;
            }
            d3.lock().unwrap().bar_write(0, 0x3818, &tail.to_le_bytes());
        }
    });
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}
