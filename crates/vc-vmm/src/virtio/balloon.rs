//! virtio-balloon: the host asks the guest for memory (`num_pages`), the
//! guest hands over pages through the inflate queue, and the host gives
//! them back to Windows. With free page reporting the guest also reports
//! free ranges by itself; the guest's memory statistics arrive on the stats
//! queue.
//!
//! The pages stay mapped in the partition, so "giving back" is
//! `VirtualAlloc(MEM_RESET)` + `VirtualUnlock` (see `GuestMemory::discard`):
//! the pages leave the working set and Windows can reuse them at once; the
//! guest may touch them again at any time (content undefined).
//!
//! Why not `DiscardVirtualMemory`: on memory the hypervisor has mapped (and
//! the guest touched) the kernel has to invalidate the second level tables
//! per call. `examples/balloon_bench.rs` (2 GiB partition, guest wrote every
//! page, every other page given back) measured:
//!
//! | method                                   | 4 KiB runs | 64 KiB runs | 1 MiB runs |
//! |------------------------------------------|-----------:|------------:|-----------:|
//! | DiscardVirtualMemory (the first version) |   0 MiB/s  |    0.2 MiB/s|    4 MiB/s |
//! | OfferVirtualMemory                       |   0 MiB/s  |    0.4 MiB/s|    9 MiB/s |
//! | WHvUnmap + decommit + recommit + remap   |   6 MiB/s  |  110 MiB/s  |  390 MiB/s |
//! | MEM_RESET only (working set stays)       |  144 MiB/s |  1.8 GiB/s  |  3.4 GiB/s |
//! | MEM_RESET + VirtualUnlock (used)         |  122 MiB/s |  0.9 GiB/s  |  1.1 GiB/s |
//!
//! (Discard needed 100-130 ms per scattered page.) `WHvAdviseGpaRange` exists
//! in the DLL but only offers populate/pin hints, nothing that releases.
//! Unmap and decommit are fast only for large runs and cannot be used for
//! free page reporting anyway, because the guest reuses reported pages
//! without telling the host. The first touch of memory by the guest costs
//! about 100 us per 4 KiB page regardless of the method.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{json, Value};

use super::{Virtqueue, VirtioDevice, VirtioPci};
use crate::memory::GuestMemory;

pub const F_STATS_VQ: u64 = 1 << 1;
pub const F_DEFLATE_ON_OOM: u64 = 1 << 2;
pub const F_PAGE_POISON: u64 = 1 << 4;
pub const F_REPORTING: u64 = 1 << 5;

/// Balloon pages are always 4 KiB (`VIRTIO_BALLOON_PFN_SHIFT`).
const PAGE: u64 = 4096;
const Q_INFLATE: usize = 0;
const Q_DEFLATE: usize = 1;
const Q_STATS: usize = 2;
/// inflate, deflate, stats, free page reporting
const QUEUES: usize = 4;
/// Inflate buffers (1 MiB each for Linux) waiting for the discard worker.
const MAX_QUEUED: usize = 4;
/// A stats buffer is returned to the guest at most this often.
const STATS_INTERVAL: Duration = Duration::from_secs(1);

/// Names of the stats tags (`VIRTIO_BALLOON_S_*`), index = tag.
const STAT_NAMES: [&str; 10] = [
    "swap_in",
    "swap_out",
    "major_faults",
    "minor_faults",
    "mem_free",
    "mem_total",
    "mem_available",
    "caches",
    "hugetlb_allocs",
    "hugetlb_failures",
];

#[derive(Default)]
struct StatsState {
    values: [Option<u64>; 10],
    updated: Option<Instant>,
    /// Stats buffer the device keeps until it wants fresh numbers: returning
    /// it is the request to the driver.
    held: Option<u16>,
    requested: Option<Instant>,
}

/// State shared between the device (vCPU thread) and the monitor.
pub struct BalloonShared {
    ram_bytes: u64,
    /// Pages the host wants from the guest.
    target_pages: AtomicU32,
    /// Pages the guest reports as inflated.
    actual_pages: AtomicU32,
    /// Bytes handed back to Windows since the VM started.
    released_bytes: AtomicU64,
    stats: Mutex<StatsState>,
}

impl BalloonShared {
    /// Bytes of guest memory after ballooning (QEMU's `actual`).
    pub fn actual_bytes(&self) -> u64 {
        self.ram_bytes.saturating_sub(self.actual_pages.load(Relaxed) as u64 * PAGE)
    }

    /// Size the guest should shrink to.
    pub fn target_bytes(&self) -> u64 {
        self.ram_bytes.saturating_sub(self.target_pages.load(Relaxed) as u64 * PAGE)
    }

    /// `MemAvailable` of the guest and the age of that reading, once the
    /// driver has delivered statistics.
    pub fn guest_available(&self) -> Option<(u64, Duration)> {
        let s = self.stats.lock().unwrap();
        let v = s.values[6].or(s.values[4])?; // mem_available, else mem_free
        Some((v, s.updated?.elapsed()))
    }

    /// Part of the `vc-stats` reply.
    pub fn to_json(&self) -> Value {
        let s = self.stats.lock().unwrap();
        let mut stats = serde_json::Map::new();
        for (name, v) in STAT_NAMES.iter().zip(&s.values) {
            if let Some(v) = v {
                stats.insert((*name).into(), json!(v));
            }
        }
        json!({
            "ram_bytes": self.ram_bytes,
            "target_bytes": self.target_bytes(),
            "actual_bytes": self.actual_bytes(),
            "released_bytes": self.released_bytes.load(Relaxed),
            "stats": stats,
            "stats_age_ms": s.updated.map(|t| t.elapsed().as_millis() as u64),
        })
    }
}

/// Monitor-side handle: sets the target and asks for fresh guest statistics.
#[derive(Clone)]
pub struct BalloonHandle {
    shared: Arc<BalloonShared>,
    transport: Arc<Mutex<VirtioPci>>,
}

impl BalloonHandle {
    pub fn new(shared: Arc<BalloonShared>, transport: Arc<Mutex<VirtioPci>>) -> Self {
        BalloonHandle { shared, transport }
    }

    pub fn shared(&self) -> &BalloonShared {
        &self.shared
    }

    /// Asks the guest to shrink to `bytes` of memory (monitor command `balloon`).
    pub fn set_target(&self, bytes: u64) {
        let bytes = bytes.min(self.shared.ram_bytes);
        let pages = ((self.shared.ram_bytes - bytes) / PAGE).min(u32::MAX as u64) as u32;
        self.shared.target_pages.store(pages, Relaxed);
        self.transport.lock().unwrap().notify_config_change();
    }

    /// Returns the held stats buffer to the guest (at most once a second), so
    /// the next reading is fresh.
    pub fn refresh_stats(&self) {
        let head = {
            let mut s = self.shared.stats.lock().unwrap();
            if s.requested.is_some_and(|t| t.elapsed() < STATS_INTERVAL) {
                return;
            }
            let Some(head) = s.held.take() else { return };
            s.requested = Some(Instant::now());
            head
        };
        let mut t = self.transport.lock().unwrap();
        t.with_queues(|q, mem| q[Q_STATS].push_used(mem, head, 0));
        t.notify_queue(Q_STATS);
    }
}

/// Discards ballooned pages off the vCPU threads: giving a scattered page
/// back can cost milliseconds (the kernel has to invalidate the hypervisor mapping), so a
/// 1 MiB inflate batch would stall the vCPU for seconds. Ballooned pages are
/// not in use by the guest, so completing the buffer first is safe; the
/// guest may only reuse a page after it deflated it, and drain makes that
/// wait for the discards in flight.
struct Releaser {
    jobs: Sender<Vec<(u64, u64)>>,
    /// Jobs queued or running.
    pending: Arc<(Mutex<usize>, Condvar)>,
}

impl Releaser {
    fn new(mem: Arc<GuestMemory>, shared: Arc<BalloonShared>) -> Self {
        let (jobs, rx) = mpsc::channel::<Vec<(u64, u64)>>();
        let pending: Arc<(Mutex<usize>, Condvar)> = Arc::default();
        let done = pending.clone();
        let spawned = std::thread::Builder::new().name("balloon".into()).spawn(move || {
            for runs in rx {
                let started = Instant::now();
                let bytes: u64 = runs.iter().map(|&(gpa, len)| mem.discard(gpa, len)).sum();
                shared.released_bytes.fetch_add(bytes, Relaxed);
                if trace() {
                    eprintln!("[balloon] inflate: {bytes} bytes in {} runs, {:?}", runs.len(), started.elapsed());
                }
                *done.0.lock().unwrap() -= 1;
                done.1.notify_all();
            }
        });
        if let Err(e) = spawned {
            eprintln!("balloon: worker thread not started: {e}");
        }
        Releaser { jobs, pending }
    }

    /// Queues a discard. The guest is slowed down once the worker falls
    /// behind (MAX_QUEUED jobs), so that the balloon size it reports stays
    /// close to what the host really got back.
    fn submit(&self, runs: Vec<(u64, u64)>) {
        let mut n = self.pending.0.lock().unwrap();
        while *n >= MAX_QUEUED {
            n = self.pending.1.wait(n).unwrap();
        }
        *n += 1;
        drop(n);
        if self.jobs.send(runs).is_err() {
            *self.pending.0.lock().unwrap() -= 1; // no worker: nothing is released
        }
    }

    /// Waits until every submitted discard has happened.
    fn drain(&self) {
        let mut n = self.pending.0.lock().unwrap();
        while *n > 0 {
            n = self.pending.1.wait(n).unwrap();
        }
    }
}

pub struct Balloon {
    releaser: Releaser,
    shared: Arc<BalloonShared>,
    reporting: bool,
    /// Features the driver accepted.
    acked: u64,
    /// Poison value the driver announced (`F_PAGE_POISON`).
    poison: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Role {
    Inflate,
    Deflate,
    Stats,
    Reporting,
}

impl Balloon {
    pub fn new(ram_bytes: u64, free_page_reporting: bool, mem: Arc<GuestMemory>) -> (Self, Arc<BalloonShared>) {
        let shared = Arc::new(BalloonShared {
            ram_bytes,
            target_pages: AtomicU32::new(0),
            actual_pages: AtomicU32::new(0),
            released_bytes: AtomicU64::new(0),
            stats: Mutex::default(),
        });
        let releaser = Releaser::new(mem, shared.clone());
        (Balloon { releaser, shared: shared.clone(), reporting: free_page_reporting, acked: 0, poison: 0 }, shared)
    }

    /// Queues exist only for accepted features, in this order: inflate,
    /// deflate, [stats], [reporting] - so the index of the last two depends
    /// on what the driver took.
    fn role(&self, queue: usize) -> Option<Role> {
        match queue {
            Q_INFLATE => return Some(Role::Inflate),
            Q_DEFLATE => return Some(Role::Deflate),
            _ => {}
        }
        let mut next = Q_STATS;
        if self.acked & F_STATS_VQ != 0 {
            if queue == next {
                return Some(Role::Stats);
            }
            next += 1;
        }
        (self.acked & F_REPORTING != 0 && queue == next).then_some(Role::Reporting)
    }

    /// Reported free pages hold whatever the guest left in them; with page
    /// poisoning (a non-zero fill pattern the guest expects to find again)
    /// they must stay untouched, because discarded pages read as zero.
    fn may_discard_reported(&self) -> bool {
        self.acked & F_PAGE_POISON == 0 || self.poison == 0
    }

    fn release(&self, mem: &GuestMemory, gpa: u64, len: u64) {
        let n = mem.discard(gpa, len);
        self.shared.released_bytes.fetch_add(n, Relaxed);
    }

    fn config_bytes(&self) -> [u8; 16] {
        let mut cfg = [0u8; 16];
        cfg[0..4].copy_from_slice(&self.shared.target_pages.load(Relaxed).to_le_bytes());
        cfg[4..8].copy_from_slice(&self.shared.actual_pages.load(Relaxed).to_le_bytes());
        // 8..12: free_page_hint_cmd_id (not offered)
        cfg[12..16].copy_from_slice(&self.poison.to_le_bytes());
        cfg
    }
}

fn trace() -> bool {
    std::env::var_os("VC_TRACE_BALLOON").is_some()
}

/// Merges page frame numbers into `(gpa, len)` ranges of consecutive pages.
fn pfn_runs(pfns: impl Iterator<Item = u32>) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for pfn in pfns {
        let gpa = pfn as u64 * PAGE;
        match runs.last_mut() {
            Some((start, len)) if *start + *len == gpa => *len += PAGE,
            _ => runs.push((gpa, PAGE)),
        }
    }
    runs
}

/// `(tag, value)` pairs of a stats buffer (packed 10-byte entries).
fn parse_stats(buf: &[u8]) -> Vec<(u16, u64)> {
    buf.chunks_exact(10)
        .map(|e| (u16::from_le_bytes([e[0], e[1]]), u64::from_le_bytes(e[2..10].try_into().unwrap())))
        .collect()
}

impl VirtioDevice for Balloon {
    fn device_type(&self) -> u16 {
        5
    }

    fn pci_class(&self) -> u32 {
        0xFF_00_00 // other
    }

    fn features(&self) -> u64 {
        let mut f = F_STATS_VQ | F_DEFLATE_ON_OOM | F_PAGE_POISON;
        if self.reporting {
            f |= F_REPORTING;
        }
        f
    }

    fn num_queues(&self) -> usize {
        QUEUES
    }

    fn queue_max_size(&self) -> u16 {
        128
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cfg = self.config_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let mut cfg = self.config_bytes();
        for (i, b) in data.iter().enumerate() {
            if let Some(c) = cfg.get_mut(offset as usize + i) {
                *c = *b;
            }
        }
        // num_pages belongs to the host; the driver reports `actual` and the poison value.
        self.shared.actual_pages.store(u32::from_le_bytes(cfg[4..8].try_into().unwrap()), Relaxed);
        self.poison = u32::from_le_bytes(cfg[12..16].try_into().unwrap());
    }

    fn set_driver_features(&mut self, features: u64) {
        self.acked = features;
        if trace() {
            eprintln!("[balloon] driver accepted features {features:#x}");
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let Some(role) = self.role(queue) else { return false };
        let mut used = false;
        while let Some(chain) = queues[queue].pop(mem) {
            match role {
                Role::Inflate => {
                    let buf = chain.read_all(mem);
                    let mut pfns: Vec<u32> = buf.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
                    // Neighbouring pages become one discard.
                    pfns.sort_unstable();
                    pfns.dedup();
                    self.releaser.submit(pfn_runs(pfns.into_iter()));
                }
                // Deflated pages simply come back as fresh memory on access,
                // once the discards of earlier inflates are through.
                Role::Deflate => self.releaser.drain(),
                Role::Reporting => {
                    if trace() {
                        eprintln!("[balloon] free page report: {:?}", chain.descs.iter().map(|d| (d.addr, d.len)).collect::<Vec<_>>());
                    }
                    if self.may_discard_reported() {
                        // The driver posts the ranges as device-writable buffers.
                        let started = Instant::now();
                        for d in &chain.descs {
                            self.release(mem, d.addr, d.len as u64);
                        }
                        if trace() {
                            eprintln!("[balloon] reported pages released in {:?}", started.elapsed());
                        }
                    }
                }
                Role::Stats => {
                    let entries = parse_stats(&chain.read_all(mem));
                    let mut s = self.shared.stats.lock().unwrap();
                    for (tag, value) in entries {
                        if let Some(slot) = s.values.get_mut(tag as usize) {
                            *slot = Some(value);
                        }
                    }
                    s.updated = Some(Instant::now());
                    // Keep the buffer; the previous one (if the driver gave
                    // two) goes back so it is never lost.
                    if let Some(old) = s.held.replace(chain.head) {
                        drop(s);
                        queues[queue].push_used(mem, old, 0);
                        used = true;
                    }
                    continue;
                }
            }
            queues[queue].push_used(mem, chain.head, 0);
            used = true;
        }
        used
    }

    fn reset(&mut self) {
        self.releaser.drain();
        self.acked = 0;
        self.poison = 0;
        self.shared.actual_pages.store(0, Relaxed);
        *self.shared.stats.lock().unwrap() = StatsState::default();
    }

    fn save_state(&self) -> Option<Value> {
        let s = self.shared.stats.lock().unwrap();
        Some(json!({
            "target_pages": self.shared.target_pages.load(Relaxed),
            "actual_pages": self.shared.actual_pages.load(Relaxed),
            "acked": self.acked,
            "poison": self.poison,
            "stats": s.values,
            "stats_held": s.held,
        }))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        self.shared.target_pages.store(state["target_pages"].as_u64().unwrap_or(0) as u32, Relaxed);
        self.shared.actual_pages.store(state["actual_pages"].as_u64().unwrap_or(0) as u32, Relaxed);
        self.acked = state["acked"].as_u64().unwrap_or(0);
        self.poison = state["poison"].as_u64().unwrap_or(0) as u32;
        let mut s = self.shared.stats.lock().unwrap();
        s.values = serde_json::from_value(state["stats"].clone()).unwrap_or_default();
        s.held = state["stats_held"].as_u64().map(|h| h as u16);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::DESC_F_WRITE;

    const GPA_DESC: u64 = 0x1000;
    const GPA_AVAIL: u64 = 0x2000;
    const GPA_USED: u64 = 0x3000;
    const GPA_BUF: u64 = 0x10_000;

    fn ram() -> Arc<GuestMemory> {
        Arc::new(GuestMemory::new(&[(0, 4 << 20)]).unwrap())
    }

    fn queue() -> Virtqueue {
        let mut q = Virtqueue::new(8);
        q.ready = true;
        q.desc = GPA_DESC;
        q.avail = GPA_AVAIL;
        q.used = GPA_USED;
        q
    }

    /// Makes descriptors `descs` (addr, len, device-writable) available as one chain.
    fn post(mem: &GuestMemory, slot: u16, first: u16, descs: &[(u64, u32, bool)]) {
        for (i, (addr, len, write)) in descs.iter().enumerate() {
            let idx = first + i as u16;
            let next = if i + 1 < descs.len() { 1u16 } else { 0 };
            let flags = next | if *write { DESC_F_WRITE } else { 0 };
            let at = GPA_DESC + idx as u64 * 16;
            mem.write_u64(at, *addr).unwrap();
            mem.write_u32(at + 8, *len).unwrap();
            mem.write_u16(at + 12, flags).unwrap();
            mem.write_u16(at + 14, idx + 1).unwrap();
        }
        mem.write_u16(GPA_AVAIL + 4 + slot as u64 * 2, first).unwrap();
        mem.write_u16(GPA_AVAIL + 2, slot + 1).unwrap();
    }

    fn balloon(acked: u64, mem: &Arc<GuestMemory>) -> Balloon {
        let (mut b, _) = Balloon::new(4 << 20, true, mem.clone());
        b.set_driver_features(acked);
        b
    }

    #[test]
    fn queue_roles_follow_the_accepted_features() {
        let mem = ram();
        let all = balloon(F_STATS_VQ | F_REPORTING, &mem);
        assert_eq!(all.role(2), Some(Role::Stats));
        assert_eq!(all.role(3), Some(Role::Reporting));
        let no_stats = balloon(F_REPORTING, &mem);
        assert_eq!(no_stats.role(2), Some(Role::Reporting));
        assert_eq!(no_stats.role(3), None);
        let plain = balloon(0, &mem);
        assert_eq!((plain.role(0), plain.role(1), plain.role(2)), (Some(Role::Inflate), Some(Role::Deflate), None));
    }

    #[test]
    fn page_runs_are_merged() {
        assert_eq!(pfn_runs([5, 6, 7, 20, 21, 9].into_iter()), [(5 * 4096, 3 * 4096), (20 * 4096, 2 * 4096), (9 * 4096, 4096)]);
        assert!(pfn_runs(std::iter::empty()).is_empty());
    }

    #[test]
    fn inflate_releases_pages_and_completes_the_chain() {
        let mem = ram();
        let mut b = balloon(0, &mem);
        let mut qs = vec![queue(), queue(), queue(), queue()];
        // pages 0x40 and 0x41 (consecutive) are inflated
        mem.write(0x40 * 4096, &[0xAA; 8192]).unwrap();
        mem.write(GPA_BUF, &[0x40, 0, 0, 0, 0x41, 0, 0, 0]).unwrap();
        post(&mem, 0, 0, &[(GPA_BUF, 8, false)]);
        assert!(b.process(Q_INFLATE, &mut qs, &mem));
        assert_eq!(mem.read_u16(GPA_USED + 2).unwrap(), 1);
        // The discard runs on the worker; a deflate waits for it.
        post(&mem, 0, 3, &[(GPA_BUF, 8, false)]);
        assert!(b.process(Q_DEFLATE, &mut qs, &mem));
        assert_eq!(b.shared.released_bytes.load(Relaxed), 8192);
        // Nothing left to do on a second kick.
        assert!(!b.process(Q_INFLATE, &mut qs, &mem));
    }

    #[test]
    fn reporting_discards_whole_pages_only_without_poison() {
        let mem = ram();
        let mut qs = vec![queue(), queue(), queue(), queue()];
        // an unaligned range: 0x50100..0x52100 contains one whole page (0x51000)
        let mut b = balloon(F_REPORTING, &mem);
        post(&mem, 0, 0, &[(0x50100, 0x2000, true)]);
        assert!(b.process(2, &mut qs, &mem));
        assert_eq!(b.shared.released_bytes.load(Relaxed), 4096);

        // The guest poisons freed pages: they have to stay as they are.
        let mem = ram();
        let mut b = balloon(F_REPORTING | F_PAGE_POISON, &mem);
        b.write_config(12, &0xAAAA_AAAAu32.to_le_bytes());
        let mut qs = vec![queue(), queue(), queue(), queue()];
        post(&mem, 0, 0, &[(0x60000, 0x4000, true)]);
        assert!(b.process(2, &mut qs, &mem));
        assert_eq!(b.shared.released_bytes.load(Relaxed), 0);
        assert_eq!(mem.read_u16(GPA_USED + 2).unwrap(), 1);
    }

    #[test]
    fn stats_buffer_is_held_until_refreshed() {
        let mem = ram();
        let mut b = balloon(F_STATS_VQ, &mem);
        let mut qs = vec![queue(), queue(), queue(), queue()];
        let mut buf = Vec::new();
        for (tag, v) in [(4u16, 1000u64), (5, 4000), (6, 3000), (99, 1)] {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
        }
        mem.write(GPA_BUF, &buf).unwrap();
        post(&mem, 0, 3, &[(GPA_BUF, buf.len() as u32, false)]);
        assert!(!b.process(Q_STATS, &mut qs, &mem), "the buffer stays with the device");
        let j = b.shared.to_json();
        assert_eq!((j["stats"]["mem_free"].as_u64(), j["stats"]["mem_total"].as_u64()), (Some(1000), Some(4000)));
        assert_eq!(b.shared.stats.lock().unwrap().held, Some(3));
    }

    #[test]
    fn config_and_state_round_trip() {
        let (mut b, shared) = Balloon::new(64 << 20, false, ram());
        shared.target_pages.store(100, Relaxed);
        b.write_config(4, &7u32.to_le_bytes());
        b.write_config(0, &9u32.to_le_bytes()); // num_pages is read-only for the guest
        let mut cfg = [0u8; 8];
        b.read_config(0, &mut cfg);
        assert_eq!((u32::from_le_bytes(cfg[..4].try_into().unwrap()), u32::from_le_bytes(cfg[4..].try_into().unwrap())), (100, 7));
        assert_eq!(shared.actual_bytes(), (64 << 20) - 7 * 4096);
        assert_eq!(b.features() & F_REPORTING, 0);

        let saved = b.save_state().unwrap();
        let (mut c, shared2) = Balloon::new(64 << 20, false, ram());
        c.restore_state(&saved).unwrap();
        assert_eq!((shared2.target_pages.load(Relaxed), shared2.actual_pages.load(Relaxed)), (100, 7));
    }
}
