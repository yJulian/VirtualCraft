//! NVMe 1.3 controller with one namespace (PCI class 01:08:02).
//!
//! Windows ships `stornvme.sys`, OVMF `NvmExpressDxe` and Linux `nvme`.
//! Admin commands are executed when the guest rings the admin doorbell; I/O
//! commands go to the disk's I/O thread ([`crate::blkio`]), which runs them
//! in submission order and moves the data through the PRP lists, so every
//! I/O queue can have as many commands in flight as its completion queue
//! has room for. Features: admin and I/O queues (physically contiguous),
//! MSI-X (plus pin-based fallback), Read, Write (FUA), Flush, Write Zeroes
//! (with deallocate) and Dataset Management (deallocate; such blocks read
//! as zeros). No SGLs, no namespace management, no end-to-end protection.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vc_disk::DiskImage;

use crate::blkio::{self, IoQueue, Quiesce};
use crate::bus::{read_le, write_le, IrqLine};
use crate::devices::ioapic::IoApic;
use crate::memory::GuestMemory;
use crate::disklimit::{DiskLimits, LimitedDisk, Limiter};
use crate::hv::HvVm;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};

const BAR_SIZE: u64 = 0x4000;
const DOORBELL_BASE: u64 = 0x1000;
const MSIX_TABLE: u64 = 0x2000;
const MSIX_PBA: u64 = 0x3000;
/// I/O queue pairs offered to the guest.
const MAX_IO_QUEUES: usize = 63;
const MAX_QUEUES: usize = MAX_IO_QUEUES + 1;
const MAX_QUEUE_ENTRIES: u32 = 1024;
const PAGE: u64 = 4096;
const SECTOR: u64 = 512;
/// MDTS = 8: at most 2^8 pages (1 MiB) per command.
const MDTS: u8 = 8;
const MAX_TRANSFER: u64 = PAGE << MDTS;
const NSID: u32 = 1;

/// Linux gives up on a command after 30 s (and resets the controller). With
/// limits the queues are kept so short that a full one takes no longer than
/// this many seconds.
const LIMITED_QUEUE_SECS: u64 = 10;
/// ... and with a byte limit a command moves at most 2^5 pages (128 KiB).
const LIMITED_MDTS: u8 = 5;

/// What the controller offers the guest; less for a disk with limits.
#[derive(Debug, Clone, Copy)]
struct Offer {
    io_queues: u32,
    entries: u32,
    mdts: u8,
}

impl Offer {
    fn new(limits: DiskLimits) -> Self {
        if limits.is_none() {
            return Offer { io_queues: MAX_IO_QUEUES as u32, entries: MAX_QUEUE_ENTRIES, mdts: MDTS };
        }
        let mut entries = MAX_QUEUE_ENTRIES as u64;
        let mut mdts = MDTS;
        if limits.iops > 0 {
            entries = entries.min(limits.iops as u64 * LIMITED_QUEUE_SECS);
        }
        if limits.bytes_per_sec > 0 {
            mdts = LIMITED_MDTS;
            entries = entries.min(limits.bytes_per_sec.saturating_mul(LIMITED_QUEUE_SECS) / (PAGE << mdts));
        }
        // A single queue: the depth counts for the disk, not for each vCPU.
        Offer { io_queues: 1, entries: 1 << entries.max(4).ilog2(), mdts }
    }

    fn cap(&self) -> u64 {
        CAP | (self.entries as u64 - 1)
    }
}

// CAP without MQES (see `Offer`): CQR, TO (5 s), DSTRD 0, NVM command set, MPSMIN/MAX = 4 KiB.
const CAP: u64 = 1 << 16 | 10 << 24 | 1 << 37;
const VERSION: u32 = 0x0001_0300;

const CC_EN: u32 = 1;
const CSTS_RDY: u32 = 1;
const CSTS_SHST_DONE: u32 = 2 << 2;

// Status codes (SCT 0 generic unless noted).
const SC_OK: u16 = 0x00;
const SC_INVALID_OPCODE: u16 = 0x01;
const SC_INVALID_FIELD: u16 = 0x02;
const SC_DATA_TRANSFER: u16 = 0x04;
const SC_INTERNAL: u16 = 0x06;
const SC_INVALID_NS: u16 = 0x0B;
const SC_LBA_RANGE: u16 = 0x80;
// Command specific (SCT 1).
const SC_INVALID_QID: u16 = 0x101;
const SC_INVALID_QSIZE: u16 = 0x102;
const SC_INVALID_CQ: u16 = 0x100;
const SC_INVALID_VECTOR: u16 = 0x108;
const SC_INVALID_DELETE_SQ: u16 = 0x10C;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Sq {
    base: u64,
    entries: u32,
    cqid: u16,
    head: u32,
    tail: u32,
    active: bool,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Cq {
    base: u64,
    entries: u32,
    head: u32,
    tail: u32,
    phase: bool,
    ien: bool,
    vector: u16,
    active: bool,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct MsixEntry {
    addr: u64,
    data: u32,
    masked: bool,
}

/// One 64-byte submission queue entry.
#[derive(Clone, Copy)]
struct Command {
    opcode: u8,
    cid: u16,
    nsid: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
}

impl Command {
    fn parse(raw: &[u8; 64]) -> Self {
        let d = |i: usize| u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap());
        let q = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
        Command {
            opcode: raw[0],
            cid: u16::from_le_bytes([raw[2], raw[3]]),
            nsid: d(1),
            prp1: q(24),
            prp2: q(32),
            cdw10: d(10),
            cdw11: d(11),
            cdw12: d(12),
        }
    }
}

/// Completion result: status (SCT << 8 | SC) and command specific dword 0.
type Outcome = (u16, u32);

/// Work for the I/O thread.
enum Job {
    /// An I/O command from submission queue `sqid`.
    Io(u16, Command),
    /// Controller shutdown: flush, no completion entry.
    Flush,
}

/// A finished I/O command: submission queue, command id, result.
type Done = Option<(u16, u16, Outcome)>;

pub struct Nvme {
    cfg: PciConfig,
    msix_cap: usize,
    mem: Arc<GuestMemory>,
    hv: Arc<dyn HvVm>,
    intx: IrqLine,
    sectors: u64,
    io: IoQueue<Job, Done>,
    /// Commands in flight per completion queue: a submission queue is only
    /// read while its completion queue has room for all of them.
    inflight: Vec<u32>,
    serial: String,
    uuid: [u8; 16],
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    intms: u32,
    sqs: Vec<Sq>,
    cqs: Vec<Cq>,
    msix: Vec<MsixEntry>,
    msix_pending: Vec<bool>,
    /// Asynchronous event requests are held forever (no events are generated).
    pending_aer: u32,
    offer: Offer,
}

impl Nvme {
    pub fn new(
        mut disk: Box<dyn DiskImage>,
        limiter: Option<Arc<Limiter>>,
        serial: String,
        mem: Arc<GuestMemory>,
        hv: Arc<dyn HvVm>,
        ioapic: Arc<Mutex<IoApic>>,
        gsi: u8,
    ) -> Self {
        let mut cfg = PciConfig::new(0x1B36, 0x0010, 0x01_08_02, 0x02);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: BAR_SIZE, prefetchable: false });
        let mut msix = vec![0x11, 0];
        msix.extend_from_slice(&((MAX_QUEUES - 1) as u16).to_le_bytes());
        msix.extend_from_slice(&(MSIX_TABLE as u32).to_le_bytes()); // BIR 0
        msix.extend_from_slice(&(MSIX_PBA as u32).to_le_bytes());
        let msix_cap = cfg.add_capability(&msix, &[3]); // enable / function mask

        let mut uuid = [0u8; 16];
        for (i, b) in serial.bytes().enumerate() {
            uuid[i % 16] ^= b.wrapping_add(i as u8);
        }
        uuid[6] = (uuid[6] & 0x0F) | 0x40;
        uuid[8] = (uuid[8] & 0x3F) | 0x80;

        if let Some(l) = &limiter {
            disk = LimitedDisk::wrap(disk, l.clone());
        }
        let offer = Offer::new(limiter.as_ref().map(|l| l.limits()).unwrap_or_default());
        let sectors = disk.size() / SECTOR;
        let mut ns = Namespace { disk, mem: mem.clone(), sectors };
        let io = IoQueue::spawn(&format!("nvme-{serial}"), move |job| match job {
            Job::Io(sqid, cmd) => Some((sqid, cmd.cid, ns.execute(&cmd))),
            Job::Flush => {
                let _ = ns.disk.flush();
                None
            }
        });
        if let Some(l) = limiter {
            io.set_limiter(l);
        }

        Nvme {
            cfg,
            msix_cap,
            mem,
            hv,
            intx: IrqLine::new(ioapic, gsi),
            sectors,
            io,
            inflight: vec![0; MAX_QUEUES],
            serial,
            uuid,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: 0,
            acq: 0,
            intms: 0,
            sqs: vec![Sq::default(); MAX_QUEUES],
            cqs: vec![Cq::default(); MAX_QUEUES],
            msix: vec![MsixEntry { masked: true, ..Default::default() }; MAX_QUEUES],
            msix_pending: vec![false; MAX_QUEUES],
            pending_aer: 0,
            offer,
        }
    }

    /// Lets the I/O thread deliver completions into the shared controller.
    pub fn bind(dev: &Arc<Mutex<Nvme>>) {
        let weak = Arc::downgrade(dev);
        dev.lock().unwrap().io.set_hook(move |block| blkio::deliver(&weak, block, Nvme::reap));
    }

    /// Drains the namespace's commands when the VM pauses.
    pub fn quiesce(&self) -> Arc<dyn Quiesce> {
        self.io.quiesce()
    }

    fn namespace_sectors(&self) -> u64 {
        self.sectors
    }

    /// Posts the completions of finished I/O commands (one interrupt per
    /// completion queue and batch).
    fn reap(&mut self) {
        let mut touched = [false; MAX_QUEUES];
        for (sqid, cid, outcome) in self.io.take_done().into_iter().flatten() {
            let sqid = sqid as usize;
            let cqid = self.sqs[sqid].cqid as usize;
            self.inflight[cqid] = self.inflight[cqid].saturating_sub(1);
            if !self.sqs[sqid].active || !self.cqs[cqid].active || self.cq_full(cqid) {
                continue; // queue deleted meanwhile (cannot be full: room was reserved)
            }
            self.post_entry(sqid, cid, outcome);
            touched[cqid] = true;
        }
        for (cqid, _) in touched.iter().enumerate().filter(|(_, &t)| t) {
            self.notify(cqid);
        }
    }

    /// Waits for the I/O thread and posts what it finished (before queues
    /// change under it).
    fn settle(&mut self) {
        self.io.wait_idle();
        self.reap();
    }

    // ------------------------------------------------------------ interrupts

    fn msix_enabled(&self) -> bool {
        self.cfg.u16_at(self.msix_cap + 2) & 0x8000 != 0
    }

    fn msix_function_masked(&self) -> bool {
        self.cfg.u16_at(self.msix_cap + 2) & 0x4000 != 0
    }

    fn deliver_msix(&mut self, vector: usize) {
        let Some(entry) = self.msix.get(vector).copied() else { return };
        if entry.masked || self.msix_function_masked() {
            self.msix_pending[vector] = true;
            return;
        }
        crate::virtio::deliver_msi(&*self.hv, entry.addr, entry.data);
    }

    /// Pin-based interrupt: asserted while any interrupt-enabled queue holds
    /// completions the guest has not consumed yet.
    fn update_intx(&self) {
        if self.msix_enabled() {
            self.intx.set_level(false);
            return;
        }
        let pending = self
            .cqs
            .iter()
            .any(|q| q.active && q.ien && q.head != q.tail && self.intms & (1 << (q.vector as usize % 32)) == 0);
        let disabled = self.cfg.command() & (1 << 10) != 0;
        self.intx.set_level(pending && !disabled);
    }

    fn notify(&mut self, cqid: usize) {
        let cq = self.cqs[cqid];
        if !cq.ien {
            return;
        }
        if self.msix_enabled() {
            self.deliver_msix(cq.vector as usize);
        } else {
            self.update_intx();
        }
    }

    // ------------------------------------------------------------ PRP access

    fn copy_to_guest(&self, prp1: u64, prp2: u64, data: &[u8]) -> bool {
        copy_to_guest(&self.mem, prp1, prp2, data)
    }

    // ----------------------------------------------------------- controller

    fn enable(&mut self) {
        let asqs = (self.aqa & 0xFFF) + 1;
        let acqs = ((self.aqa >> 16) & 0xFFF) + 1;
        let mps_ok = (self.cc >> 7) & 0xF == 0; // 4 KiB pages
        let css_ok = (self.cc >> 4) & 0x7 == 0;
        if !mps_ok || !css_ok || asqs < 2 || acqs < 2 || self.asq == 0 || self.acq == 0 {
            self.csts |= 0b10; // CFS
            return;
        }
        self.sqs[0] = Sq { base: self.asq, entries: asqs, cqid: 0, head: 0, tail: 0, active: true };
        self.cqs[0] = Cq { base: self.acq, entries: acqs, head: 0, tail: 0, phase: true, ien: true, vector: 0, active: true };
        self.csts = CSTS_RDY;
    }

    fn reset_controller(&mut self) {
        // Commands in flight finish, but their completions are dropped.
        self.io.wait_idle();
        self.io.take_done();
        self.inflight.fill(0);
        self.sqs.fill(Sq::default());
        self.cqs.fill(Cq::default());
        self.msix_pending.fill(false);
        self.pending_aer = 0;
        self.intms = 0;
        self.csts = 0;
        self.update_intx();
    }

    fn write_cc(&mut self, v: u32) {
        let was_enabled = self.cc & CC_EN != 0;
        // EN, CSS, MPS, AMS, SHN, IOSQES, IOCQES
        self.cc = v & 0x00FF_FFF1;
        if v & CC_EN != 0 && !was_enabled {
            self.enable();
        } else if v & CC_EN == 0 && was_enabled {
            self.reset_controller();
        }
        if (v >> 14) & 3 != 0 {
            // Shutdown: everything submitted so far is on disk afterwards.
            self.settle();
            self.io.submit(Job::Flush);
            self.io.wait_idle();
            self.io.take_done();
            self.csts = self.csts & !0xC | CSTS_SHST_DONE;
        } else {
            self.csts &= !0xC;
        }
    }

    // ------------------------------------------------------------- queues

    fn post(&mut self, sqid: usize, cid: u16, outcome: Outcome) {
        self.post_entry(sqid, cid, outcome);
        self.notify(self.sqs[sqid].cqid as usize);
    }

    /// Writes a completion entry (without interrupting).
    fn post_entry(&mut self, sqid: usize, cid: u16, (status, dw0): Outcome) {
        let cqid = self.sqs[sqid].cqid as usize;
        let cq = &mut self.cqs[cqid];
        let mut cqe = [0u8; 16];
        cqe[0..4].copy_from_slice(&dw0.to_le_bytes());
        cqe[8..10].copy_from_slice(&(self.sqs[sqid].head as u16).to_le_bytes());
        cqe[10..12].copy_from_slice(&(sqid as u16).to_le_bytes());
        let sc = status & 0xFF;
        let sct = (status >> 8) & 0x7;
        let dw3 = cid as u32 | (cq.phase as u32) << 16 | (sc as u32) << 17 | (sct as u32) << 25;
        cqe[12..16].copy_from_slice(&dw3.to_le_bytes());
        let _ = self.mem.write(cq.base + cq.tail as u64 * 16, &cqe);
        cq.tail += 1;
        if cq.tail == cq.entries {
            cq.tail = 0;
            cq.phase = !cq.phase;
        }
    }

    fn cq_full(&self, cqid: usize) -> bool {
        let cq = &self.cqs[cqid];
        (cq.tail + 1) % cq.entries == cq.head
    }

    /// Free completion queue entries not reserved by commands in flight.
    fn cq_room(&self, cqid: usize) -> u32 {
        let cq = &self.cqs[cqid];
        let used = (cq.tail + cq.entries - cq.head) % cq.entries;
        (cq.entries - 1 - used).saturating_sub(self.inflight[cqid])
    }

    /// Executes every queued command of all submission queues.
    fn process_all(&mut self) {
        for sqid in 0..MAX_QUEUES {
            self.process_sq(sqid);
        }
    }

    fn process_sq(&mut self, sqid: usize) {
        if self.csts & CSTS_RDY == 0 {
            return;
        }
        while self.sqs[sqid].active && self.sqs[sqid].head != self.sqs[sqid].tail {
            let cqid = self.sqs[sqid].cqid as usize;
            if !self.cqs[cqid].active || self.cq_room(cqid) == 0 {
                return;
            }
            let sq = self.sqs[sqid];
            let mut raw = [0u8; 64];
            let ok = self.mem.read(sq.base + sq.head as u64 * 64, &mut raw).is_ok();
            self.sqs[sqid].head = (sq.head + 1) % sq.entries;
            if !ok {
                continue;
            }
            let cmd = Command::parse(&raw);
            if sqid == 0 {
                if let Some(outcome) = self.admin(&cmd) {
                    self.post(sqid, cmd.cid, outcome);
                }
            } else {
                // The completion is posted when the I/O thread is done.
                self.inflight[cqid] += 1;
                self.io.submit(Job::Io(sqid as u16, cmd));
            }
        }
    }

    fn doorbell(&mut self, offset: u64, v: u32) {
        let idx = ((offset - DOORBELL_BASE) / 4) as usize;
        let qid = idx / 2;
        if qid >= MAX_QUEUES || self.csts & CSTS_RDY == 0 {
            return;
        }
        if idx % 2 == 0 {
            let sq = &mut self.sqs[qid];
            if sq.active && v < sq.entries {
                sq.tail = v;
                self.process_sq(qid);
            }
        } else {
            let cq = &mut self.cqs[qid];
            if cq.active && v < cq.entries {
                cq.head = v;
                self.update_intx();
                // Space freed up: submission queues may have been stalled.
                self.process_all();
            }
        }
    }

    // ------------------------------------------------------ admin commands

    fn admin(&mut self, c: &Command) -> Option<Outcome> {
        Some(match c.opcode {
            0x00 => self.delete_sq(c),
            0x01 => self.create_sq(c),
            0x02 => self.get_log_page(c),
            0x04 => self.delete_cq(c),
            0x05 => self.create_cq(c),
            0x06 => self.identify(c),
            0x08 => (SC_OK, 1), // Abort: command already executed, nothing aborted
            0x09 => self.set_features(c),
            0x0A => self.get_features(c),
            0x0C => {
                // Async Event Request: completes only when an event occurs.
                self.pending_aer += 1;
                return None;
            }
            _ => (SC_INVALID_OPCODE, 0),
        })
    }

    fn create_cq(&mut self, c: &Command) -> Outcome {
        let qid = (c.cdw10 & 0xFFFF) as usize;
        let entries = (c.cdw10 >> 16) + 1;
        let vector = (c.cdw11 >> 16) as u16;
        if qid == 0 || qid >= MAX_QUEUES || self.cqs[qid].active {
            return (SC_INVALID_QID, 0);
        }
        if entries < 2 || entries > self.offer.entries {
            return (SC_INVALID_QSIZE, 0);
        }
        if c.cdw11 & 1 == 0 || c.prp1 & (PAGE - 1) != 0 {
            return (SC_INVALID_FIELD, 0); // only physically contiguous queues
        }
        if vector as usize >= MAX_QUEUES {
            return (SC_INVALID_VECTOR, 0);
        }
        self.cqs[qid] = Cq {
            base: c.prp1,
            entries,
            head: 0,
            tail: 0,
            phase: true,
            ien: c.cdw11 & 2 != 0,
            vector,
            active: true,
        };
        (SC_OK, 0)
    }

    fn create_sq(&mut self, c: &Command) -> Outcome {
        let qid = (c.cdw10 & 0xFFFF) as usize;
        let entries = (c.cdw10 >> 16) + 1;
        let cqid = (c.cdw11 >> 16) as usize;
        if qid == 0 || qid >= MAX_QUEUES || self.sqs[qid].active {
            return (SC_INVALID_QID, 0);
        }
        if cqid == 0 || cqid >= MAX_QUEUES || !self.cqs[cqid].active {
            return (SC_INVALID_CQ, 0);
        }
        if entries < 2 || entries > self.offer.entries {
            return (SC_INVALID_QSIZE, 0);
        }
        if c.cdw11 & 1 == 0 || c.prp1 & (PAGE - 1) != 0 {
            return (SC_INVALID_FIELD, 0);
        }
        self.sqs[qid] = Sq { base: c.prp1, entries, cqid: cqid as u16, head: 0, tail: 0, active: true };
        (SC_OK, 0)
    }

    fn delete_sq(&mut self, c: &Command) -> Outcome {
        let qid = (c.cdw10 & 0xFFFF) as usize;
        if qid == 0 || qid >= MAX_QUEUES || !self.sqs[qid].active {
            return (SC_INVALID_QID, 0);
        }
        // Its commands complete before the queue goes away.
        self.settle();
        self.sqs[qid] = Sq::default();
        (SC_OK, 0)
    }

    fn delete_cq(&mut self, c: &Command) -> Outcome {
        let qid = (c.cdw10 & 0xFFFF) as usize;
        if qid == 0 || qid >= MAX_QUEUES || !self.cqs[qid].active {
            return (SC_INVALID_QID, 0);
        }
        if self.sqs.iter().any(|s| s.active && s.cqid as usize == qid) {
            return (SC_INVALID_DELETE_SQ, 0);
        }
        self.cqs[qid] = Cq::default();
        self.update_intx();
        (SC_OK, 0)
    }

    fn get_log_page(&mut self, c: &Command) -> Outcome {
        let numd = ((c.cdw10 >> 16) & 0xFFF) as u64 + 1;
        let len = (numd * 4).min(MAX_TRANSFER) as usize;
        // No events, errors or health data to report: an all-zero page.
        if self.copy_to_guest(c.prp1, c.prp2, &vec![0u8; len]) {
            (SC_OK, 0)
        } else {
            (SC_DATA_TRANSFER, 0)
        }
    }

    fn identify(&mut self, c: &Command) -> Outcome {
        let mut page = vec![0u8; PAGE as usize];
        match c.cdw10 & 0xFF {
            0 => {
                if c.nsid != NSID {
                    return (SC_INVALID_NS, 0);
                }
                self.fill_identify_namespace(&mut page);
            }
            1 => self.fill_identify_controller(&mut page),
            2 => {
                if c.nsid < NSID {
                    page[0..4].copy_from_slice(&NSID.to_le_bytes());
                }
            }
            3 => {
                if c.nsid != NSID {
                    return (SC_INVALID_NS, 0);
                }
                // One NGUID descriptor (matches Identify Namespace), then the
                // terminating zero entry.
                page[0] = 2;
                page[1] = 16;
                page[4..20].copy_from_slice(&self.uuid);
            }
            _ => return (SC_INVALID_FIELD, 0),
        }
        if self.copy_to_guest(c.prp1, c.prp2, &page) {
            (SC_OK, 0)
        } else {
            (SC_DATA_TRANSFER, 0)
        }
    }

    fn fill_identify_controller(&self, p: &mut [u8]) {
        fn ascii(dst: &mut [u8], s: &str) {
            dst.fill(b' ');
            for (d, b) in dst.iter_mut().zip(s.bytes()) {
                *d = b;
            }
        }
        p[0..2].copy_from_slice(&0x1B36u16.to_le_bytes()); // VID
        p[2..4].copy_from_slice(&0x1AF4u16.to_le_bytes()); // SSVID
        ascii(&mut p[4..24], &self.serial);
        ascii(&mut p[24..64], "VirtualCraft NVMe Controller");
        ascii(&mut p[64..72], "1.0");
        p[72] = 6; // RAB
        p[77] = self.offer.mdts;
        p[80..84].copy_from_slice(&VERSION.to_le_bytes());
        p[258] = 3; // ACL: 4 abort commands
        p[259] = 3; // AERL: 4 async event requests
        p[260] = 0x02; // FRMW: one firmware slot
        p[512] = 0x66; // SQES 64 bytes
        p[513] = 0x44; // CQES 16 bytes
        p[516..520].copy_from_slice(&1u32.to_le_bytes()); // NN
        p[520..522].copy_from_slice(&((1u16 << 2) | (1 << 3)).to_le_bytes()); // ONCS: DSM, Write Zeroes
        let nqn = format!("nqn.2019-08.org.virtualcraft:{}", self.serial); // SUBNQN, NUL-padded
        p[768..768 + nqn.len()].copy_from_slice(nqn.as_bytes());
        p[2048..2050].copy_from_slice(&1u16.to_le_bytes()); // power state 0: MP = 0.01 W
    }

    fn fill_identify_namespace(&self, p: &mut [u8]) {
        let sectors = self.namespace_sectors();
        p[0..8].copy_from_slice(&sectors.to_le_bytes()); // NSZE
        p[8..16].copy_from_slice(&sectors.to_le_bytes()); // NCAP
        p[16..24].copy_from_slice(&sectors.to_le_bytes()); // NUSE
        p[104..120].copy_from_slice(&self.uuid); // NGUID
        // DLFEAT: deallocated blocks read as zeros; Write Zeroes may deallocate.
        p[33] = 0x01 | 0x08;
        p[130] = 9; // LBAF0: LBADS = 512 bytes
    }

    fn set_features(&mut self, c: &Command) -> Outcome {
        match c.cdw10 & 0xFF {
            0x07 => {
                // Number of queues: grant what was asked for, within limits.
                let nsq = (c.cdw11 & 0xFFFF).min(self.offer.io_queues - 1);
                let ncq = (c.cdw11 >> 16).min(self.offer.io_queues - 1);
                (SC_OK, ncq << 16 | nsq)
            }
            // Arbitration, power, temperature, error recovery, write cache,
            // interrupt coalescing / vector config, async events, timestamp.
            0x01 | 0x02 | 0x04 | 0x05 | 0x06 | 0x08 | 0x09 | 0x0B | 0x0E => (SC_OK, 0),
            _ => (SC_INVALID_FIELD, 0),
        }
    }

    fn get_features(&mut self, c: &Command) -> Outcome {
        match c.cdw10 & 0xFF {
            0x07 => {
                let n = self.offer.io_queues - 1;
                (SC_OK, n << 16 | n)
            }
            0x01 | 0x02 | 0x04 | 0x05 | 0x06 | 0x08 | 0x09 | 0x0B | 0x0E => (SC_OK, 0),
            _ => (SC_INVALID_FIELD, 0),
        }
    }

    // ------------------------------------------------------------ registers

    /// Reads the register at `off` (4-byte aligned); 64-bit registers can be
    /// read whole (`wide`) or as two dwords.
    fn reg_read(&self, off: u64, wide: bool) -> u64 {
        match off {
            0x00 if wide => self.offer.cap(),
            0x00 => self.offer.cap() & 0xFFFF_FFFF,
            0x04 => self.offer.cap() >> 32,
            0x08 => VERSION as u64,
            0x0C | 0x10 => self.intms as u64,
            0x14 => self.cc as u64,
            0x1C => self.csts as u64,
            0x24 => self.aqa as u64,
            0x28 if wide => self.asq,
            0x28 => self.asq & 0xFFFF_FFFF,
            0x2C => self.asq >> 32,
            0x30 if wide => self.acq,
            0x30 => self.acq & 0xFFFF_FFFF,
            0x34 => self.acq >> 32,
            _ => 0,
        }
    }

    fn reg_write(&mut self, off: u64, v: u64, len: usize) {
        let set_lo = |r: &mut u64, v: u64| *r = (*r & !0xFFFF_FFFF) | (v & 0xFFFF_FFFF);
        let set_hi = |r: &mut u64, v: u64| *r = (*r & 0xFFFF_FFFF) | (v << 32);
        match (off, len) {
            (0x0C, _) => {
                self.intms |= v as u32;
                self.update_intx();
            }
            (0x10, _) => {
                self.intms &= !(v as u32);
                self.update_intx();
            }
            (0x14, _) => self.write_cc(v as u32),
            (0x24, _) => self.aqa = v as u32,
            (0x28, 8) => self.asq = v & !0xFFF,
            (0x28, _) => set_lo(&mut self.asq, v & !0xFFF),
            (0x2C, _) => set_hi(&mut self.asq, v),
            (0x30, 8) => self.acq = v & !0xFFF,
            (0x30, _) => set_lo(&mut self.acq, v & !0xFFF),
            (0x34, _) => set_hi(&mut self.acq, v),
            _ => {}
        }
    }

    fn msix_read(&self, off: u64) -> u32 {
        let Some(e) = self.msix.get((off / 16) as usize) else { return 0 };
        match off % 16 {
            0 => e.addr as u32,
            4 => (e.addr >> 32) as u32,
            8 => e.data,
            12 => e.masked as u32,
            _ => 0,
        }
    }

    fn msix_write(&mut self, off: u64, v: u32) {
        let entry = (off / 16) as usize;
        let Some(e) = self.msix.get_mut(entry) else { return };
        match off % 16 {
            0 => e.addr = (e.addr & !0xFFFF_FFFF) | v as u64,
            4 => e.addr = (e.addr & 0xFFFF_FFFF) | (v as u64) << 32,
            8 => e.data = v,
            12 => {
                let was_masked = e.masked;
                e.masked = v & 1 != 0;
                if was_masked && !e.masked && self.msix_pending[entry] {
                    self.msix_pending[entry] = false;
                    self.deliver_msix(entry);
                }
            }
            _ => {}
        }
    }
}

/// The namespace's side of I/O commands, owned by the I/O thread.
struct Namespace {
    disk: Box<dyn DiskImage>,
    mem: Arc<GuestMemory>,
    sectors: u64,
}

impl Namespace {
    fn execute(&mut self, c: &Command) -> Outcome {
        match c.opcode {
            0x00 => self.flush(c),
            0x01 => self.read_write(c, true),
            0x02 => self.read_write(c, false),
            0x08 => self.write_zeroes(c),
            0x09 => self.dataset_management(c),
            _ => (SC_INVALID_OPCODE, 0),
        }
    }

    fn valid_ns(&self, c: &Command) -> Result<(), Outcome> {
        if c.nsid == NSID {
            Ok(())
        } else {
            Err((SC_INVALID_NS, 0))
        }
    }

    /// Validates a block range; returns the byte offset and length.
    fn check(&self, slba: u64, blocks: u64) -> Result<(u64, u64), Outcome> {
        if slba.checked_add(blocks).is_none_or(|end| end > self.sectors) {
            return Err((SC_LBA_RANGE, 0));
        }
        Ok((slba * SECTOR, blocks * SECTOR))
    }

    /// Validates SLBA/NLB; returns the byte offset and length.
    fn range(&self, c: &Command) -> Result<(u64, u64), Outcome> {
        self.valid_ns(c)?;
        self.check(c.cdw10 as u64 | (c.cdw11 as u64) << 32, (c.cdw12 & 0xFFFF) as u64 + 1)
    }

    fn flush(&mut self, c: &Command) -> Outcome {
        if let Err(e) = self.valid_ns(c) {
            return e;
        }
        match self.disk.flush() {
            Ok(()) => (SC_OK, 0),
            Err(_) => (SC_INTERNAL, 0),
        }
    }

    fn read_write(&mut self, c: &Command, write: bool) -> Outcome {
        let (offset, len) = match self.range(c) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if len > MAX_TRANSFER {
            return (SC_INVALID_FIELD, 0);
        }
        let mut buf = vec![0u8; len as usize];
        if write {
            if !copy_from_guest(&self.mem, c.prp1, c.prp2, &mut buf) {
                return (SC_DATA_TRANSFER, 0);
            }
            let fua = c.cdw12 & (1 << 30) != 0;
            match self.disk.write_at(offset, &buf).and_then(|()| if fua { self.disk.flush() } else { Ok(()) }) {
                Ok(()) => (SC_OK, 0),
                Err(_) => (SC_INTERNAL, 0),
            }
        } else {
            if self.disk.read_at(offset, &mut buf).is_err() {
                return (SC_INTERNAL, 0);
            }
            if copy_to_guest(&self.mem, c.prp1, c.prp2, &buf) {
                (SC_OK, 0)
            } else {
                (SC_DATA_TRANSFER, 0)
            }
        }
    }

    fn write_zeroes(&mut self, c: &Command) -> Outcome {
        let (offset, len) = match self.range(c) {
            Ok(r) => r,
            Err(e) => return e,
        };
        // DEAC: deallocate if possible (deallocated blocks read as zeros).
        let r = if c.cdw12 & (1 << 25) != 0 {
            self.disk.discard(offset, len)
        } else {
            self.disk.write_zeroes(offset, len)
        };
        match r {
            Ok(()) => (SC_OK, 0),
            Err(_) => (SC_INTERNAL, 0),
        }
    }

    /// Dataset Management: deallocates the listed ranges if AD is set (the
    /// other attributes are hints).
    fn dataset_management(&mut self, c: &Command) -> Outcome {
        if let Err(e) = self.valid_ns(c) {
            return e;
        }
        let count = (c.cdw10 & 0xFF) as usize + 1;
        let mut list = vec![0u8; count * 16];
        if !copy_from_guest(&self.mem, c.prp1, c.prp2, &mut list) {
            return (SC_DATA_TRANSFER, 0);
        }
        if c.cdw11 & (1 << 2) == 0 {
            return (SC_OK, 0);
        }
        let mut ranges = Vec::with_capacity(count);
        for r in list.chunks_exact(16) {
            let blocks = u32::from_le_bytes(r[4..8].try_into().unwrap()) as u64;
            let slba = u64::from_le_bytes(r[8..16].try_into().unwrap());
            match self.check(slba, blocks) {
                Ok(range) => ranges.push(range),
                Err(e) => return e,
            }
        }
        for (offset, len) in ranges {
            if self.disk.discard(offset, len).is_err() {
                return (SC_INTERNAL, 0);
            }
        }
        (SC_OK, 0)
    }
}

/// Splits a data buffer described by PRP1/PRP2 into guest segments.
fn prp_segments(mem: &GuestMemory, prp1: u64, prp2: u64, len: u64) -> Option<Vec<(u64, usize)>> {
    prp_walk(prp1, prp2, len, |gpa| {
        let mut b = [0u8; 8];
        mem.read(gpa, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    })
}

fn copy_to_guest(mem: &GuestMemory, prp1: u64, prp2: u64, data: &[u8]) -> bool {
    let Some(segs) = prp_segments(mem, prp1, prp2, data.len() as u64) else { return false };
    let mut off = 0;
    for (gpa, n) in segs {
        if mem.write(gpa, &data[off..off + n]).is_err() {
            return false;
        }
        off += n;
    }
    true
}

fn copy_from_guest(mem: &GuestMemory, prp1: u64, prp2: u64, data: &mut [u8]) -> bool {
    let Some(segs) = prp_segments(mem, prp1, prp2, data.len() as u64) else { return false };
    let mut off = 0;
    for (gpa, n) in segs {
        if mem.read(gpa, &mut data[off..off + n]).is_err() {
            return false;
        }
        off += n;
    }
    true
}

/// Resolves PRP1/PRP2 for a transfer of `len` bytes into `(gpa, bytes)`
/// segments. `read_entry` fetches one 64-bit PRP list entry.
fn prp_walk(prp1: u64, prp2: u64, len: u64, read_entry: impl Fn(u64) -> Option<u64>) -> Option<Vec<(u64, usize)>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let mut segs = Vec::new();
    let first = len.min(PAGE - (prp1 & (PAGE - 1)));
    segs.push((prp1, first as usize));
    let mut remaining = len - first;
    if remaining == 0 {
        return Some(segs);
    }
    if remaining <= PAGE {
        if prp2 & (PAGE - 1) != 0 {
            return None;
        }
        segs.push((prp2, remaining as usize));
        return Some(segs);
    }
    // PRP list; the last entry of a list page chains to the next one while
    // more than one page of data is outstanding.
    let mut list = prp2;
    while remaining > 0 {
        let entries_in_page = (PAGE - (list & (PAGE - 1))) / 8;
        for i in 0..entries_in_page {
            let entry = read_entry(list + i * 8)?;
            if i == entries_in_page - 1 && remaining > PAGE {
                list = entry;
                break;
            }
            if entry & (PAGE - 1) != 0 {
                return None;
            }
            let n = remaining.min(PAGE);
            segs.push((entry, n as usize));
            remaining -= n;
            if remaining == 0 {
                break;
            }
        }
        if list & 7 != 0 {
            return None;
        }
    }
    Some(segs)
}

impl PciDevice for Nvme {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn config_changed(&mut self) {
        self.update_intx();
    }

    fn save_state(&self) -> Value {
        pci::with_config(save_fields!(self; cc, csts, aqa, asq, acq, intms, sqs, cqs, msix, msix_pending, pending_aer), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; cc, csts, aqa, asq, acq, intms, sqs, cqs, msix, msix_pending, pending_aer);
        self.cfg.restore(&state["config"])?;
        Ok(())
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar != 0 {
            return data.fill(0xFF);
        }
        let v = match off {
            o if o < DOORBELL_BASE => self.reg_read(o & !3, data.len() == 8) >> ((o & 3) * 8),
            o if (MSIX_TABLE..MSIX_PBA).contains(&o) => self.msix_read(o - MSIX_TABLE) as u64,
            o if o >= MSIX_PBA => {
                let bits: u64 = self.msix_pending.iter().enumerate().fold(0, |a, (i, &p)| a | (p as u64) << i);
                bits >> ((o - MSIX_PBA) * 8).min(63)
            }
            _ => 0,
        };
        write_le(data, v);
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar != 0 {
            return;
        }
        let v = read_le(data);
        match off {
            o if o < DOORBELL_BASE => self.reg_write(o & !3, v, data.len()),
            o if (DOORBELL_BASE..MSIX_TABLE).contains(&o) => self.doorbell(o & !3, v as u32),
            o if (MSIX_TABLE..MSIX_PBA).contains(&o) => self.msix_write(o - MSIX_TABLE, v as u32),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn walk(prp1: u64, prp2: u64, len: u64, lists: &HashMap<u64, u64>) -> Option<Vec<(u64, usize)>> {
        prp_walk(prp1, prp2, len, |gpa| lists.get(&gpa).copied())
    }

    /// A full queue of the largest commands is through before Linux gives up
    /// on them (30 s), at every limit.
    #[test]
    fn limited_disks_offer_short_queues() {
        let max = Offer::new(DiskLimits::default());
        assert_eq!((max.io_queues, max.entries, max.mdts), (63, 1024, 8));
        assert_eq!(max.cap() & 0xFFFF, 1023);
        for bytes_per_sec in [0, 1 << 20, 10 << 20, 1 << 30, 1 << 40, u64::MAX] {
            for iops in [0, 10, 500, 100_000_000, u32::MAX] {
                if bytes_per_sec == 0 && iops == 0 {
                    continue;
                }
                let o = Offer::new(DiskLimits { bytes_per_sec, iops });
                assert!((2..=MAX_QUEUE_ENTRIES).contains(&o.entries) && o.io_queues == 1, "{o:?}");
                let n = o.entries as f64;
                if iops > 0 {
                    assert!(n / iops as f64 <= 15.0, "{iops} IOPS: {o:?}");
                }
                if bytes_per_sec > 0 {
                    assert!(n * (PAGE << o.mdts) as f64 / bytes_per_sec as f64 <= 15.0, "{bytes_per_sec} B/s: {o:?}");
                }
            }
        }
    }

    #[test]
    fn single_page_and_unaligned() {
        let none = HashMap::new();
        assert_eq!(walk(0x1000, 0, 512, &none), Some(vec![(0x1000, 512)]));
        // Crosses into the second page, described by PRP2 directly.
        assert_eq!(walk(0x1E00, 0x8000, 1024, &none), Some(vec![(0x1E00, 512), (0x8000, 512)]));
    }

    #[test]
    fn prp_list() {
        // Three pages: PRP1 + a two-entry list.
        let lists = HashMap::from([(0x5000u64, 0x9000u64), (0x5008, 0xA000)]);
        assert_eq!(
            walk(0x1000, 0x5000, 3 * 4096, &lists),
            Some(vec![(0x1000, 4096), (0x9000, 4096), (0xA000, 4096)])
        );
    }

    #[test]
    fn chained_list() {
        // A list page starting at offset 0xFF0 has two entries; the second
        // one chains to the next list page.
        let lists = HashMap::from([
            (0x5FF0u64, 0x9000u64),
            (0x5FF8, 0x6000),
            (0x6000, 0xA000),
            (0x6008, 0xB000),
        ]);
        let segs = walk(0x1000, 0x5FF0, 4 * 4096, &lists).unwrap();
        assert_eq!(segs, vec![(0x1000, 4096), (0x9000, 4096), (0xA000, 4096), (0xB000, 4096)]);
    }

    #[test]
    fn misaligned_entries_are_rejected() {
        let lists = HashMap::from([(0x5000u64, 0x9010u64), (0x5008, 0xA000)]);
        assert_eq!(walk(0x1000, 0x5000, 3 * 4096, &lists), None);
        assert_eq!(walk(0x1000, 0x8010, 8192, &HashMap::new()), None);
    }
}
