//! CPU limit: the vCPUs together may use a share of the CPU time that many
//! host CPUs would give them.
//!
//! One thread per limited VM measures the CPU time the vCPU threads really
//! used (time in the guest included, a halted vCPU uses none), pays for it
//! from a budget that grows with real time, and stops all vCPUs while the
//! budget is overdrawn. Doing this in the VMM works alike on both hosts and
//! needs no rights. A Windows job object (which does cover the vCPUs) or a
//! Linux cgroup would also slow down the disk, network and control threads,
//! and a cgroup needs an administrator.
//!
//! All vCPUs stop and run together, so none spins for a lock whose holder
//! is stopped. The stops are short (tens of milliseconds at the lowest limit),
//! interrupts stay pending in the hypervisor meanwhile, and pausing or
//! stopping the VM does not wait for them (see `Shared::wait_runnable`).

use std::sync::Mutex;
use std::time::Duration;

/// How long the vCPUs could run on a full budget that nothing refills, at a
/// limit of 100 %. Sets the length of the run and stop phases.
const BURST: Duration = Duration::from_millis(20);
/// Between two measurements: no shorter (cost), no longer (the overdraft and
/// with it the stop after it grow).
const MIN_STEP: Duration = Duration::from_millis(1);
const MAX_STEP: Duration = Duration::from_millis(5);
/// A stop is waited for in pieces, so that the thread notices the VM's end.
const MAX_STOP: Duration = Duration::from_millis(20);

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    /// Let the vCPUs run and measure again after this time.
    Run(Duration),
    /// Keep them stopped for this time.
    Stop(Duration),
}

/// The budget, in nanoseconds of CPU time.
#[derive(Debug)]
pub struct Budget {
    cpus: f64,
    /// CPU time earned per time.
    rate: f64,
    balance: f64,
    stopped: bool,
}

impl Budget {
    pub fn new(cpus: u32, percent: u32) -> Self {
        let mut b = Budget { cpus: cpus.max(1) as f64, rate: 0.0, balance: 0.0, stopped: false };
        b.set_percent(percent);
        b
    }

    pub fn set_percent(&mut self, percent: u32) {
        self.rate = self.cpus * percent.clamp(1, 100) as f64 / 100.0;
    }

    /// The vCPUs used `used` ns of CPU time in the last `elapsed` ns.
    pub fn step(&mut self, elapsed: u64, used: u64) -> Step {
        let burst = self.rate * BURST.as_nanos() as f64;
        self.balance = (self.balance + elapsed as f64 * self.rate - used as f64).min(burst);
        // Once stopped, they get half a burst before they run again, or they
        // would be stopped and started every millisecond.
        let resume_at = if self.stopped { burst / 2.0 } else { 0.0 };
        self.stopped = self.balance < resume_at;
        if self.stopped {
            let ns = (burst / 2.0 - self.balance) / self.rate;
            return Step::Stop(Duration::from_nanos(ns as u64).clamp(MIN_STEP, MAX_STOP));
        }
        // The earliest moment the budget can run out.
        let drain = (self.cpus - self.rate).max(self.cpus / 100.0);
        Step::Run(Duration::from_nanos((self.balance / drain) as u64).clamp(MIN_STEP, MAX_STEP))
    }
}

/// CPU time of the vCPU threads. Each registers itself; anyone reads them.
pub struct CpuClocks {
    threads: Mutex<Vec<Option<sys::ThreadClock>>>,
}

impl CpuClocks {
    pub fn new(cpus: u32) -> Self {
        CpuClocks { threads: Mutex::new((0..cpus).map(|_| None).collect()) }
    }

    /// Called on the thread of vCPU `vp` when it starts and before it ends.
    pub fn register(&self, vp: u32, running: bool) {
        if let Some(t) = self.threads.lock().unwrap().get_mut(vp as usize) {
            *t = if running { sys::ThreadClock::current() } else { None };
        }
    }

    /// Readings of all vCPUs in the host's unit (see [`unit`]).
    pub fn read(&self) -> Vec<Option<u64>> {
        self.threads.lock().unwrap().iter().map(|t| t.as_ref()?.read()).collect()
    }
}

/// CPU time used between two readings; a thread that came or went counts once
/// it is in both.
pub fn used(before: &[Option<u64>], now: &[Option<u64>]) -> u64 {
    before.iter().zip(now).filter_map(|(b, n)| Some((*n)?.saturating_sub((*b)?))).sum()
}

pub use sys::unit;

#[cfg(windows)]
mod sys {
    use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryThreadCycleTime(thread: HANDLE, cycles: *mut u64) -> i32;
    }

    /// Counts the time stamp counter's cycles while the thread runs, also in
    /// the guest under WHPX. (`GetThreadTimes` only moves every 15.6 ms.)
    pub struct ThreadClock(HANDLE);

    // SAFETY: a thread handle may be used from any thread.
    unsafe impl Send for ThreadClock {}

    impl ThreadClock {
        pub fn current() -> Option<Self> {
            let mut h = HANDLE::default();
            // SAFETY: duplicates the pseudo handle of this thread into this process.
            unsafe {
                DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &mut h, 0, false, DUPLICATE_SAME_ACCESS).ok()?;
            }
            Some(ThreadClock(h))
        }

        pub fn read(&self) -> Option<u64> {
            let mut cycles = 0;
            // SAFETY: the handle is ours and valid; writes one u64.
            (unsafe { QueryThreadCycleTime(self.0, &mut cycles) } != 0).then_some(cycles)
        }
    }

    impl Drop for ThreadClock {
        fn drop(&mut self) {
            // SAFETY: our own handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// The clock that runs at the speed of [`ThreadClock::read`] on a busy thread.
    pub fn unit() -> u64 {
        // SAFETY: every 64-bit processor has it.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
}

#[cfg(unix)]
mod sys {
    pub struct ThreadClock(libc::clockid_t);

    fn read(clock: libc::clockid_t) -> Option<u64> {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: writes one timespec; the clock of a thread that ended is an error.
        let ok = unsafe { libc::clock_gettime(clock, &mut t) } == 0;
        ok.then(|| t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
    }

    impl ThreadClock {
        pub fn current() -> Option<Self> {
            let mut clock = 0;
            // SAFETY: the calling thread is alive.
            let ok = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &mut clock) } == 0;
            ok.then_some(ThreadClock(clock))
        }

        pub fn read(&self) -> Option<u64> {
            read(self.0)
        }
    }

    /// The clock that runs at the speed of [`ThreadClock::read`] on a busy thread.
    pub fn unit() -> u64 {
        read(libc::CLOCK_MONOTONIC).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Runs `cpus` vCPUs that are `busy` (0 to 1) against the budget for 100
    /// simulated seconds. Returns the share of all vCPUs used and the longest stop.
    fn simulate(cpus: u32, percent: u32, busy: f64) -> (f64, Duration) {
        let mut b = Budget::new(cpus, percent);
        let (mut elapsed, mut used) = (0u64, 0u64);
        let (mut time, mut total) = (0u64, 0u64);
        let (mut stop, mut longest) = (Duration::ZERO, Duration::ZERO);
        while time < 100_000_000_000 {
            match b.step(elapsed, used) {
                Step::Run(d) => {
                    // The host sleeps longer than asked for.
                    elapsed = d.as_nanos() as u64 + 500_000;
                    used = (elapsed as f64 * cpus as f64 * busy) as u64;
                    stop = Duration::ZERO;
                }
                Step::Stop(d) => {
                    elapsed = d.as_nanos() as u64 + 500_000;
                    used = 0;
                    stop += Duration::from_nanos(elapsed);
                    longest = longest.max(stop);
                }
            }
            time += elapsed;
            total += used;
        }
        (total as f64 / time as f64 / cpus as f64, longest)
    }

    #[test]
    fn busy_guests_get_the_limit() {
        for cpus in [1, 2, 4, 64] {
            for percent in [10, 25, 50, 75, 90, 99] {
                let (share, longest) = simulate(cpus, percent, 1.0);
                assert!((share * 100.0 / percent as f64 - 1.0).abs() < 0.05, "{cpus} CPUs, {percent} %: {share}");
                assert!(longest < Duration::from_millis(100), "{cpus} CPUs, {percent} %: stopped for {longest:?}");
            }
        }
    }

    #[test]
    fn guests_below_the_limit_are_left_alone() {
        for (percent, busy) in [(50, 0.4), (10, 0.05), (90, 0.8)] {
            let (share, longest) = simulate(4, percent, busy);
            assert!((share / busy - 1.0).abs() < 0.01, "{percent} %: {share}");
            assert_eq!(longest, Duration::ZERO);
        }
        // One busy vCPU of four may use its whole CPU at 50 %.
        assert_eq!(simulate(4, 50, 0.25).1, Duration::ZERO);
    }

    #[test]
    fn idle_time_is_not_saved_up() {
        let mut b = Budget::new(2, 50);
        assert!(matches!(b.step(3_600_000_000_000, 0), Step::Run(_)));
        // 100 ms flat out are far more than the burst.
        assert!(matches!(b.step(100_000_000, 200_000_000), Step::Stop(_)));
    }

    #[test]
    fn thread_clock_counts_work_and_not_sleep() {
        let clocks = CpuClocks::new(1);
        clocks.register(0, true);
        let share = |f: &dyn Fn()| {
            let (a, t) = (clocks.read(), unit());
            f();
            used(&a, &clocks.read()) as f64 / (unit() - t) as f64
        };
        let sleeping = share(&|| std::thread::sleep(Duration::from_millis(100)));
        assert!(sleeping < 0.3, "{sleeping}");
        // Other tests compete for the CPU, so only "more than asleep".
        let busy = share(&|| {
            let t = Instant::now();
            while t.elapsed() < Duration::from_millis(200) {
                std::hint::spin_loop();
            }
        });
        assert!(busy > sleeping && busy < 1.05, "{busy} busy, {sleeping} asleep");
        clocks.register(0, false);
        assert_eq!(clocks.read(), vec![None]);
    }
}
