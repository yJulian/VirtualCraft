//! Cumulative usage counters of one VM, read by the monitor command `vc-stats`.
//!
//! Everything is a relaxed atomic: the counters are written on the hot paths
//! (vCPU loop, disk and network I/O) and only ever sampled by the GUI, which
//! turns them into rates.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use serde_json::{json, Value};
use vc_disk::DiskImage;

#[derive(Debug)]
pub struct Stats {
    started: Instant,
    memory_bytes: u64,
    /// Nanoseconds each vCPU thread spent inside `WHvRunVirtualProcessor`.
    vcpu_run_ns: Vec<AtomicU64>,
    disk_read_bytes: AtomicU64,
    disk_write_bytes: AtomicU64,
    disk_read_ops: AtomicU64,
    disk_write_ops: AtomicU64,
    net_rx_bytes: AtomicU64,
    net_rx_packets: AtomicU64,
    net_tx_bytes: AtomicU64,
    net_tx_packets: AtomicU64,
}

impl Stats {
    pub fn new(cpus: u32, memory_bytes: u64) -> Arc<Stats> {
        Arc::new(Stats {
            started: Instant::now(),
            memory_bytes,
            vcpu_run_ns: (0..cpus).map(|_| AtomicU64::new(0)).collect(),
            disk_read_bytes: AtomicU64::new(0),
            disk_write_bytes: AtomicU64::new(0),
            disk_read_ops: AtomicU64::new(0),
            disk_write_ops: AtomicU64::new(0),
            net_rx_bytes: AtomicU64::new(0),
            net_rx_packets: AtomicU64::new(0),
            net_tx_bytes: AtomicU64::new(0),
            net_tx_packets: AtomicU64::new(0),
        })
    }

    pub fn add_vcpu_run(&self, vp: u32, ns: u64) {
        if let Some(c) = self.vcpu_run_ns.get(vp as usize) {
            c.fetch_add(ns, Relaxed);
        }
    }

    fn add_disk(&self, write: bool, bytes: u64) {
        let (b, o) = if write { (&self.disk_write_bytes, &self.disk_write_ops) } else { (&self.disk_read_bytes, &self.disk_read_ops) };
        b.fetch_add(bytes, Relaxed);
        o.fetch_add(1, Relaxed);
    }

    /// A frame the guest receives.
    pub fn net_rx(&self, bytes: usize) {
        self.net_rx_bytes.fetch_add(bytes as u64, Relaxed);
        self.net_rx_packets.fetch_add(1, Relaxed);
    }

    /// A frame the guest sends.
    pub fn net_tx(&self, bytes: usize) {
        self.net_tx_bytes.fetch_add(bytes as u64, Relaxed);
        self.net_tx_packets.fetch_add(1, Relaxed);
    }

    /// Reply of `vc-stats` (cumulative since the VM object was created, so a
    /// guest reboot starts again at zero; the client detects that by `uptime_ms`).
    pub fn to_json(&self) -> Value {
        json!({
            "uptime_ms": self.started.elapsed().as_millis() as u64,
            "cpus": self.vcpu_run_ns.len(),
            "memory_bytes": self.memory_bytes,
            "vcpu_run_ns": self.vcpu_run_ns.iter().map(|c| c.load(Relaxed)).collect::<Vec<_>>(),
            "disk_read_bytes": self.disk_read_bytes.load(Relaxed),
            "disk_write_bytes": self.disk_write_bytes.load(Relaxed),
            "disk_read_ops": self.disk_read_ops.load(Relaxed),
            "disk_write_ops": self.disk_write_ops.load(Relaxed),
            "net_rx_bytes": self.net_rx_bytes.load(Relaxed),
            "net_rx_packets": self.net_rx_packets.load(Relaxed),
            "net_tx_bytes": self.net_tx_bytes.load(Relaxed),
            "net_tx_packets": self.net_tx_packets.load(Relaxed),
            "pid": std::process::id(),
        })
    }
}

/// Wraps a disk so every device model (AHCI, IDE, NVMe, virtio-blk) is
/// counted in this one place.
pub struct CountingDisk {
    inner: Box<dyn DiskImage>,
    stats: Arc<Stats>,
}

impl CountingDisk {
    pub fn wrap(inner: Box<dyn DiskImage>, stats: Arc<Stats>) -> Box<dyn DiskImage> {
        Box::new(CountingDisk { inner, stats })
    }
}

impl DiskImage for CountingDisk {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)?;
        self.stats.add_disk(false, buf.len() as u64);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.inner.write_at(offset, data)?;
        self.stats.add_disk(true, data.len() as u64);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.inner.discard(offset, len)
    }

    fn write_zeroes(&mut self, offset: u64, len: u64) -> Result<()> {
        self.inner.write_zeroes(offset, len)?;
        self.stats.add_disk(true, len);
        Ok(())
    }

    fn discard_granularity(&self) -> u64 {
        self.inner.discard_granularity()
    }

    fn discard_writes_zeros(&self) -> bool {
        self.inner.discard_writes_zeros()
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
        fn read_at(&mut self, o: u64, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.0[o as usize..o as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, o: u64, d: &[u8]) -> Result<()> {
            self.0[o as usize..o as usize + d.len()].copy_from_slice(d);
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
        fn is_read_only(&self) -> bool {
            false
        }
    }

    #[test]
    fn counts_disk_and_net() {
        let stats = Stats::new(2, 1 << 30);
        let mut d = CountingDisk::wrap(Box::new(Mem(vec![0; 4096])), stats.clone());
        d.write_at(0, &[1; 512]).unwrap();
        let mut buf = [0u8; 1024];
        d.read_at(0, &mut buf).unwrap();
        stats.net_rx(100);
        stats.net_tx(60);
        stats.add_vcpu_run(1, 5);
        let j = stats.to_json();
        assert_eq!(j["disk_write_bytes"], 512);
        assert_eq!(j["disk_read_bytes"], 1024);
        assert_eq!(j["disk_read_ops"], 1);
        assert_eq!(j["net_rx_packets"], 1);
        assert_eq!(j["net_tx_bytes"], 60);
        assert_eq!(j["vcpu_run_ns"], json!([0, 5]));
    }
}
