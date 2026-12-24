//! Live usage of a running VM: counters from the VM process (host side, for
//! every backend) and from the native VMM (`vc-stats`), turned into rates
//! and kept in a ring buffer for the GUI's sparklines.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::config::BackendKind;
use crate::control::Channel;
use crate::monitor::Monitor;
use crate::runtime::RuntimeInfo;

/// Five minutes at one sample per second.
pub const HISTORY: usize = 300;

// ---------------------------------------------------------------------------
// Host process metrics
// ---------------------------------------------------------------------------

/// What the host knows about the VM process itself.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcessMetrics {
    /// Kernel + user CPU time, cumulative.
    pub cpu_time: Duration,
    /// Pages of the process currently in RAM (for the native VMM: the guest
    /// memory the guest has touched, plus the VMM itself).
    pub working_set: u64,
    /// Committed private bytes (for the native VMM about the configured RAM).
    pub private_bytes: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub io_read_ops: u64,
    pub io_write_ops: u64,
}

/// Process metrics by PID, `None` if the process is gone or on non-Windows.
pub fn process_metrics(pid: u32) -> Option<ProcessMetrics> {
    imp::process_metrics(pid)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        /// FILETIME counts 100 ns ticks.
        fn duration(self) -> Duration {
            Duration::from_nanos((((self.high as u64) << 32) | self.low as u64) * 100)
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct MemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set: usize,
        working_set: usize,
        quota_peak_paged_pool: usize,
        quota_paged_pool: usize,
        quota_peak_non_paged_pool: usize,
        quota_non_paged_pool: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_ops: u64,
        write_ops: u64,
        other_ops: u64,
        read_bytes: u64,
        write_bytes: u64,
        other_bytes: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GetProcessTimes(h: *mut c_void, create: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn GetProcessIoCounters(h: *mut c_void, counters: *mut IoCounters) -> i32;
        fn K32GetProcessMemoryInfo(h: *mut c_void, counters: *mut MemoryCounters, cb: u32) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    pub fn process_metrics(pid: u32) -> Option<ProcessMetrics> {
        // SAFETY: plain Win32 calls on a handle we close again; all out
        // structures are correctly sized and live for the call.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let (mut create, mut exit, mut kernel, mut user) = Default::default();
            let times = GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user) != 0;
            let mut mem = MemoryCounters { cb: std::mem::size_of::<MemoryCounters>() as u32, ..Default::default() };
            let mem_ok = K32GetProcessMemoryInfo(h, &mut mem, mem.cb) != 0;
            let mut io = IoCounters::default();
            let io_ok = GetProcessIoCounters(h, &mut io) != 0;
            CloseHandle(h);
            if !times && !mem_ok && !io_ok {
                return None;
            }
            let (kernel, user): (FileTime, FileTime) = (kernel, user);
            Some(ProcessMetrics {
                cpu_time: if times { kernel.duration() + user.duration() } else { Duration::ZERO },
                working_set: mem.working_set as u64,
                private_bytes: mem.private_usage as u64,
                io_read_bytes: io.read_bytes,
                io_write_bytes: io.write_bytes,
                io_read_ops: io.read_ops,
                io_write_ops: io.write_ops,
            })
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn process_metrics(_pid: u32) -> Option<ProcessMetrics> {
        None
    }
}

// ---------------------------------------------------------------------------
// Counters of the native VMM
// ---------------------------------------------------------------------------

/// Reply of the VMM's `vc-stats`: cumulative counters of the current VM
/// object (they restart at zero after a guest reboot; `uptime_ms` shows it).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VmCounters {
    pub uptime_ms: u64,
    pub cpus: u32,
    pub memory_bytes: u64,
    /// Time inside `WHvRunVirtualProcessor`, summed over all vCPUs.
    pub vcpu_run_ns: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub disk_read_ops: u64,
    pub disk_write_ops: u64,
    pub net_rx_bytes: u64,
    pub net_rx_packets: u64,
    pub net_tx_bytes: u64,
    pub net_tx_packets: u64,
    /// Process the VM runs in; not the one that was started if that only
    /// supervises it (sandbox).
    pub pid: Option<u32>,
    /// Balloon device of the VM, if it has one.
    pub balloon: Option<BalloonInfo>,
}

/// Balloon figures of c-stats: what the host asked for and what the
/// guest reports about its own memory (stats queue; missing until the
/// guest driver answered).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BalloonInfo {
    /// Memory size the guest was asked to shrink to.
    pub target_bytes: u64,
    /// Memory the guest has left after ballooning.
    pub actual_bytes: u64,
    /// Bytes given back to Windows so far (balloon and free page reporting).
    pub released_bytes: u64,
    pub mem_total: Option<u64>,
    pub mem_free: Option<u64>,
    pub mem_available: Option<u64>,
    pub caches: Option<u64>,
}

impl BalloonInfo {
    fn from_json(v: &Value) -> Self {
        let n = |k: &str| v.get(k).and_then(Value::as_u64);
        let s = |k: &str| v.get("stats").and_then(|s| s.get(k)).and_then(Value::as_u64);
        BalloonInfo {
            target_bytes: n("target_bytes").unwrap_or(0),
            actual_bytes: n("actual_bytes").unwrap_or(0),
            released_bytes: n("released_bytes").unwrap_or(0),
            mem_total: s("mem_total"),
            mem_free: s("mem_free"),
            mem_available: s("mem_available"),
            caches: s("caches"),
        }
    }

    /// Memory the guest's programs use, as the guest sees it: total minus
    /// what is available without swapping (or, lacking that, minus the free memory).
    pub fn guest_used(&self) -> Option<u64> {
        let total = self.mem_total?;
        Some(total.saturating_sub(self.mem_available.or(self.mem_free)?))
    }
}

impl VmCounters {
    pub fn from_json(v: &Value) -> Result<Self> {
        let n = |k: &str| v.get(k).and_then(Value::as_u64).with_context(|| format!("vc-stats: “{k}” missing"));
        Ok(VmCounters {
            uptime_ms: n("uptime_ms")?,
            cpus: n("cpus")? as u32,
            memory_bytes: n("memory_bytes")?,
            vcpu_run_ns: v
                .get("vcpu_run_ns")
                .and_then(Value::as_array)
                .context("vc-stats: “vcpu_run_ns” missing")?
                .iter()
                .filter_map(Value::as_u64)
                .sum(),
            disk_read_bytes: n("disk_read_bytes")?,
            disk_write_bytes: n("disk_write_bytes")?,
            disk_read_ops: n("disk_read_ops")?,
            disk_write_ops: n("disk_write_ops")?,
            net_rx_bytes: n("net_rx_bytes")?,
            net_rx_packets: n("net_rx_packets")?,
            net_tx_bytes: n("net_tx_bytes")?,
            net_tx_packets: n("net_tx_packets")?,
            pid: v.get("pid").and_then(Value::as_u64).map(|p| p as u32),
            balloon: v.get("balloon").map(BalloonInfo::from_json),
        })
    }

    /// Asks the VMM over an open monitor connection.
    pub fn query(monitor: &mut Monitor) -> Result<Self> {
        Self::from_json(&monitor.execute("vc-stats", None)?)
    }
}

// ---------------------------------------------------------------------------
// Rates
// ---------------------------------------------------------------------------

/// One reading of all counters.
#[derive(Debug, Clone)]
pub struct Raw {
    pub at: Instant,
    pub vm: Option<VmCounters>,
    pub process: Option<ProcessMetrics>,
}

/// One point of the graphs. Rates are per second.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sample {
    /// Share of the VM's vCPU capacity in use, 0..=100.
    pub cpu_percent: f32,
    /// Resident memory of the VM process.
    pub memory_bytes: u64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
}

/// Turns two readings into rates. `cpus` is the VM's vCPU count (for the
/// percentage). Counters of the VMM win over the process-wide ones, which
/// serve as fallback (CPU time of the process, its I/O – for other backends
/// or when the VMM does not answer). Network has no fallback.
pub fn rates(prev: &Raw, cur: &Raw, cpus: u32) -> Option<Sample> {
    let dt = cur.at.checked_duration_since(prev.at)?.as_secs_f64();
    if dt <= 0.0 {
        return None;
    }
    let cpus = cpus.max(1) as f64;
    let per_s = |a: u64, b: u64| b.saturating_sub(a) as f64 / dt;
    let mut s = Sample { memory_bytes: cur.process.map_or(0, |p| p.working_set), ..Default::default() };

    // Counters restart with a new VM object (guest reboot): skip that step.
    let vm = match (&prev.vm, &cur.vm) {
        (Some(a), Some(b)) if b.uptime_ms >= a.uptime_ms => Some((a, b)),
        _ => None,
    };
    let cpu_busy = match (vm, prev.process, cur.process) {
        (Some((a, b)), ..) => Some(b.vcpu_run_ns.saturating_sub(a.vcpu_run_ns) as f64 / 1e9),
        (None, Some(a), Some(b)) => Some(b.cpu_time.saturating_sub(a.cpu_time).as_secs_f64()),
        _ => None,
    };
    s.cpu_percent = cpu_busy.map_or(0.0, |busy| (busy / (dt * cpus) * 100.0).clamp(0.0, 100.0) as f32);
    if let Some((a, b)) = vm {
        s.disk_read_bps = per_s(a.disk_read_bytes, b.disk_read_bytes);
        s.disk_write_bps = per_s(a.disk_write_bytes, b.disk_write_bytes);
        s.net_rx_bps = per_s(a.net_rx_bytes, b.net_rx_bytes);
        s.net_tx_bps = per_s(a.net_tx_bytes, b.net_tx_bytes);
    } else if let (Some(a), Some(b)) = (prev.process, cur.process) {
        s.disk_read_bps = per_s(a.io_read_bytes, b.io_read_bytes);
        s.disk_write_bps = per_s(a.io_write_bytes, b.io_write_bytes);
    }
    Some(s)
}

/// Fixed-capacity history, oldest first.
#[derive(Debug, Clone)]
pub struct Ring<T> {
    items: VecDeque<T>,
    capacity: usize,
}

impl<T> Ring<T> {
    pub fn new(capacity: usize) -> Self {
        Ring { items: VecDeque::with_capacity(capacity), capacity: capacity.max(1) }
    }

    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn last(&self) -> Option<&T> {
        self.items.back()
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter()
    }
}

/// Samples one running VM once per call and keeps the history.
pub struct Sampler {
    pub history: Ring<Sample>,
    /// The VMM delivers network counters (native backend only).
    pub net_available: bool,
    /// CPU, disk and network come from the VMM, not from process totals.
    pub from_vmm: bool,
    /// Latest balloon figures (native backend with a balloon device).
    pub balloon: Option<BalloonInfo>,
    monitor: Option<Monitor>,
    prev: Option<Raw>,
    pid: u32,
}

impl Default for Sampler {
    fn default() -> Self {
        Sampler { history: Ring::new(HISTORY), net_available: false, from_vmm: false, balloon: None, monitor: None, prev: None, pid: 0 }
    }
}

impl Sampler {
    /// Reads the counters now; `cpus` is the configured vCPU count.
    pub fn sample(&mut self, info: &RuntimeInfo, cpus: u32) {
        if info.pid != self.pid {
            // Another VM process (restart): start the history over.
            *self = Sampler { pid: info.pid, ..Default::default() };
        }
        let vm = (info.backend == BackendKind::Native).then(|| self.query_vmm(info)).flatten();
        self.from_vmm = vm.is_some();
        self.net_available = vm.is_some();
        self.balloon = vm.as_ref().and_then(|v| v.balloon.clone());
        let pid = vm.as_ref().and_then(|v| v.pid).unwrap_or(info.pid);
        let cur = Raw { at: Instant::now(), vm, process: process_metrics(pid) };
        if let Some(prev) = self.prev.replace(cur.clone()) {
            // The VMM's own CPU count is authoritative when we have it.
            let n = cur.vm.as_ref().map_or(cpus, |v| v.cpus);
            if let Some(s) = rates(&prev, &cur, n) {
                self.history.push(s);
            }
        }
    }

    fn query_vmm(&mut self, info: &RuntimeInfo) -> Option<VmCounters> {
        if self.monitor.is_none() {
            self.monitor = Monitor::connect(info, Channel::Monitor, Duration::from_millis(400)).ok();
        }
        match VmCounters::query(self.monitor.as_mut()?) {
            Ok(c) => Some(c),
            Err(_) => {
                self.monitor = None;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(uptime_ms: u64, run_ns: u64, disk_r: u64, rx: u64) -> VmCounters {
        VmCounters { uptime_ms, cpus: 2, vcpu_run_ns: run_ns, disk_read_bytes: disk_r, net_rx_bytes: rx, ..Default::default() }
    }

    fn raw(at: Instant, vm: Option<VmCounters>, process: Option<ProcessMetrics>) -> Raw {
        Raw { at, vm, process }
    }

    #[test]
    fn rates_from_vmm_counters() {
        let t0 = Instant::now();
        let a = raw(t0, Some(counters(1000, 0, 0, 0)), None);
        // 2 s later: 2 vCPUs ran 2 s in total = 50 %
        let b = raw(t0 + Duration::from_secs(2), Some(counters(3000, 2_000_000_000, 10_000_000, 4_000)), None);
        let s = rates(&a, &b, 2).unwrap();
        assert!((s.cpu_percent - 50.0).abs() < 0.01);
        assert!((s.disk_read_bps - 5_000_000.0).abs() < 1.0);
        assert!((s.net_rx_bps - 2_000.0).abs() < 1e-6);
    }

    #[test]
    fn counter_restart_skips_the_step() {
        let t0 = Instant::now();
        let a = raw(t0, Some(counters(60_000, 9_000_000_000, 1 << 30, 0)), None);
        let b = raw(t0 + Duration::from_secs(1), Some(counters(500, 100, 10, 0)), None);
        let s = rates(&a, &b, 2).unwrap();
        assert_eq!((s.cpu_percent, s.disk_read_bps), (0.0, 0.0));
    }

    #[test]
    fn process_fallback_and_clamp() {
        let t0 = Instant::now();
        let p = |cpu: u64, rd: u64| ProcessMetrics { cpu_time: Duration::from_millis(cpu), io_read_bytes: rd, working_set: 7, ..Default::default() };
        let a = raw(t0, None, Some(p(0, 0)));
        let b = raw(t0 + Duration::from_secs(1), None, Some(p(500, 2048)));
        let s = rates(&a, &b, 1).unwrap();
        assert!((s.cpu_percent - 50.0).abs() < 0.01);
        assert_eq!((s.disk_read_bps, s.memory_bytes, s.net_rx_bps), (2048.0, 7, 0.0));
        // more CPU time than one core can give is capped
        let c = raw(t0 + Duration::from_secs(2), None, Some(p(5000, 2048)));
        assert_eq!(rates(&b, &c, 1).unwrap().cpu_percent, 100.0);
        // time must advance
        assert!(rates(&b, &a, 1).is_none());
    }

    #[test]
    fn ring_keeps_the_newest() {
        let mut r = Ring::new(3);
        for i in 0..5 {
            r.push(i);
        }
        assert_eq!(r.iter().copied().collect::<Vec<_>>(), [2, 3, 4]);
        assert_eq!((r.len(), r.last().copied()), (3, Some(4)));
    }

    #[test]
    fn parses_vc_stats_reply() {
        let v = serde_json::json!({
            "uptime_ms": 5, "cpus": 2, "memory_bytes": 1024, "vcpu_run_ns": [3, 4],
            "disk_read_bytes": 1, "disk_write_bytes": 2, "disk_read_ops": 3, "disk_write_ops": 4,
            "net_rx_bytes": 5, "net_rx_packets": 6, "net_tx_bytes": 7, "net_tx_packets": 8
        });
        let c = VmCounters::from_json(&v).unwrap();
        assert_eq!((c.vcpu_run_ns, c.net_tx_bytes, c.cpus), (7, 7, 2));
        assert!(VmCounters::from_json(&serde_json::json!({})).is_err());
        assert_eq!(c.balloon, None);
    }

    #[test]
    fn parses_balloon_stats() {
        let v = serde_json::json!({
            "uptime_ms": 5, "cpus": 2, "memory_bytes": 1024, "vcpu_run_ns": [],
            "disk_read_bytes": 0, "disk_write_bytes": 0, "disk_read_ops": 0, "disk_write_ops": 0,
            "net_rx_bytes": 0, "net_rx_packets": 0, "net_tx_bytes": 0, "net_tx_packets": 0,
            "balloon": { "target_bytes": 800, "actual_bytes": 900, "stats": { "mem_total": 1000, "mem_free": 100, "mem_available": 400 } }
        });
        let b = VmCounters::from_json(&v).unwrap().balloon.unwrap();
        assert_eq!((b.target_bytes, b.actual_bytes, b.guest_used()), (800, 900, Some(600)));
        // without the stats queue nothing is known about the guest
        assert_eq!(BalloonInfo::from_json(&serde_json::json!({ "target_bytes": 1 })).guest_used(), None);
    }

    #[cfg(windows)]
    #[test]
    fn reads_own_process() {
        let m = process_metrics(std::process::id()).unwrap();
        assert!(m.working_set > 0);
    }
}
