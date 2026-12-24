//! Per-disk limits: bytes and operations per second.
//!
//! A [`Limiter`] is a token bucket that is paid afterwards: a request runs
//! at once and is charged for what it moved, then the disk's I/O thread
//! holds its *completion* back until the debt is worked off
//! ([`crate::blkio`]; IDE does the same with its busy bit, see
//! [`crate::ide`]). So a request larger than the burst needs no special
//! case, the order of requests never changes (a flush still covers the
//! writes before it), and no vCPU and no device lock ever waits.
//!
//! [`LimitedDisk`] does the charging in one place for every controller.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use vc_disk::DiskImage;

/// Unused budget is kept for this long, so a short burst after a pause
/// runs at full speed.
const BURST_NS: u64 = 100_000_000;

const SECOND_NS: u128 = 1_000_000_000;

/// Limits of one disk; 0 means unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskLimits {
    pub bytes_per_sec: u64,
    pub iops: u32,
}

impl DiskLimits {
    pub fn is_none(&self) -> bool {
        self.bytes_per_sec == 0 && self.iops == 0
    }
}

/// One budget, kept as the moment (in ns) at which everything charged so far
/// is paid for. Before that moment the bucket is in debt.
#[derive(Debug, Default)]
struct Bucket {
    paid_at: u64,
}

impl Bucket {
    fn charge(&mut self, now: u64, amount: u64, per_sec: u64) {
        if per_sec == 0 {
            return;
        }
        let cost = (amount as u128 * SECOND_NS).div_ceil(per_sec as u128);
        let cost = u64::try_from(cost).unwrap_or(u64::MAX);
        self.paid_at = self.paid_at.max(now.saturating_sub(BURST_NS)).saturating_add(cost);
    }
}

pub struct Limiter {
    limits: DiskLimits,
    epoch: Instant,
    /// Bytes and operations.
    buckets: Mutex<[Bucket; 2]>,
    /// Something was charged since the last [`Limiter::take_charged`].
    charged: AtomicBool,
}

impl Limiter {
    /// `None` if the disk has no limits.
    pub fn new(limits: DiskLimits) -> Option<Arc<Limiter>> {
        (!limits.is_none()).then(|| {
            let now = BURST_NS; // so that the first burst is there from the start
            let epoch = Instant::now().checked_sub(Duration::from_nanos(now)).unwrap_or_else(Instant::now);
            Arc::new(Limiter { limits, epoch, buckets: Default::default(), charged: AtomicBool::new(false) })
        })
    }

    pub fn limits(&self) -> DiskLimits {
        self.limits
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn charge(&self, bytes: u64) {
        self.charge_at(self.now(), bytes);
        self.charged.store(true, Ordering::Release);
    }

    /// One operation that moved `bytes`.
    fn charge_at(&self, now: u64, bytes: u64) {
        let mut b = self.buckets.lock().unwrap();
        b[0].charge(now, bytes, self.limits.bytes_per_sec);
        b[1].charge(now, 1, self.limits.iops as u64);
    }

    fn debt_at(&self, now: u64) -> Duration {
        let b = self.buckets.lock().unwrap();
        Duration::from_nanos(b[0].paid_at.max(b[1].paid_at).saturating_sub(now))
    }

    /// How long until everything charged so far is paid for.
    pub fn debt(&self) -> Duration {
        self.debt_at(self.now())
    }

    /// Whether the request that just ran used the disk at all. Commands that
    /// did not (IDENTIFY, ...) are never held back.
    pub fn take_charged(&self) -> bool {
        self.charged.swap(false, Ordering::AcqRel)
    }
}

/// Charges everything a device model does with the image to a [`Limiter`].
pub struct LimitedDisk {
    inner: Box<dyn DiskImage>,
    limiter: Arc<Limiter>,
}

impl LimitedDisk {
    pub fn wrap(inner: Box<dyn DiskImage>, limiter: Arc<Limiter>) -> Box<dyn DiskImage> {
        Box::new(LimitedDisk { inner, limiter })
    }
}

/// What a discard writes: nothing for whole units of `granularity`, zeros for
/// the pieces at both ends.
fn discard_cost(offset: u64, len: u64, granularity: u64) -> u64 {
    let g = granularity.max(1);
    let end = offset.saturating_add(len);
    let first = offset.div_ceil(g).saturating_mul(g);
    let last = end / g * g;
    len - last.saturating_sub(first).min(len)
}

impl DiskImage for LimitedDisk {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.limiter.charge(buf.len() as u64);
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.limiter.charge(data.len() as u64);
        self.inner.write_at(offset, data)
    }

    fn flush(&mut self) -> Result<()> {
        self.limiter.charge(0);
        self.inner.flush()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        let cost = if self.inner.discard_writes_zeros() { len } else { discard_cost(offset, len, self.inner.discard_granularity()) };
        self.limiter.charge(cost);
        self.inner.discard(offset, len)
    }

    fn write_zeroes(&mut self, offset: u64, len: u64) -> Result<()> {
        self.limiter.charge(len);
        self.inner.write_zeroes(offset, len)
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

    const S: u64 = 1_000_000_000;

    fn limiter(bytes_per_sec: u64, iops: u32) -> Arc<Limiter> {
        Limiter::new(DiskLimits { bytes_per_sec, iops }).unwrap()
    }

    #[test]
    fn no_limits_no_limiter() {
        assert!(Limiter::new(DiskLimits::default()).is_none());
    }

    #[test]
    fn long_run_rate_is_the_limit() {
        // Each request waits until the debt is paid, like the I/O thread.
        for (bps, iops, bytes, expect) in [
            (10 << 20, 0, 64 << 10, 160.0), // 10 MiB/s in 64 KiB requests
            (0, 500, 4096, 500.0),
            (10 << 20, 50, 64 << 10, 50.0), // the tighter limit counts
            (1 << 20, 0, 4 << 20, 0.25),    // a request far larger than the burst
        ] {
            let l = limiter(bps, iops);
            let (start, mut now, mut n) = (10 * S, 10 * S, 0u32);
            while now < start + 100 * S {
                l.charge_at(now, bytes);
                now += l.debt_at(now).as_nanos() as u64;
                n += 1;
            }
            let rate = n as f64 / 100.0;
            assert!((rate / expect - 1.0).abs() < 0.05, "{bps} B/s, {iops} IOPS: {rate} instead of {expect}");
        }
    }

    #[test]
    fn burst_is_small_and_does_not_pile_up() {
        let l = limiter(0, 100);
        // Idle for an hour: still only a tenth of a second's worth.
        let now = 3600 * S;
        let mut free = 0;
        while l.debt_at(now).is_zero() {
            l.charge_at(now, 0);
            free += 1;
        }
        assert_eq!(free, 11); // 10 from the burst, the one that goes into debt
    }

    #[test]
    fn extreme_values_neither_overflow_nor_divide_by_zero() {
        for (bps, iops) in [(1, 0), (0, 1), (u64::MAX, u32::MAX), (1, 1)] {
            let l = limiter(bps, iops);
            for now in [0, S, u64::MAX] {
                l.charge_at(now, u64::MAX);
                l.charge_at(now, 0);
                l.debt_at(now);
            }
        }
    }

    #[test]
    fn discards_are_charged_for_what_they_write() {
        assert_eq!(discard_cost(0, 8192, 4096), 0);
        assert_eq!(discard_cost(512, 8192, 4096), 8192 - 4096);
        assert_eq!(discard_cost(512, 1024, 4096), 1024);
        assert_eq!(discard_cost(0, 100, 0), 0);
        assert_eq!(discard_cost(u64::MAX - 10, 100, 4096), 100);
    }
}
