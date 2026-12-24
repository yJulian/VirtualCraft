//! Per-disk I/O threads.
//!
//! A storage controller hands each disk request to its disk's worker
//! instead of doing the image I/O on the vCPU thread that rang the doorbell.
//! The worker runs the requests one after another in submission order (so
//! write-after-write on the same LBA and flushes behave exactly as before),
//! moves the data into guest memory itself and queues a completion. Then the
//! controller's delivery hook takes the completions under the controller's
//! lock and raises the interrupt.
//!
//! The worker never waits for the controller's lock: it only tries it, and
//! if the lock is busy a second thread per disk delivers instead. So a
//! controller may wait for its worker while holding its own lock (reset,
//! queue deletion). Pausing the VM drains every worker ([`Quiesce`]) before
//! state is saved or disk files are switched, so a snapshot never contains
//! a request in flight.
//!
//! Queue depth 1 pays for every hand-off, so the worker polls briefly
//! before it parks and before it gives up on the controller's lock (see
//! [`spin`]). Controllers that only ever have one command in flight (AHCI
//! without NCQ) run a lone request on the vCPU instead
//! ([`IoQueue::run_or_submit`]).
//!
//! A disk with limits ([`crate::disklimit`]) holds the completion of a request
//! back until its budget covers it; only the worker waits for that. Whoever
//! needs the queue empty (pause, snapshot, reset, power-off) ends the waiting:
//! what is queued then runs at full speed and is worked off afterwards.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, TryLockError, Weak};
use std::thread::{JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use crate::disklimit::Limiter;

/// Completions are reported at least every this many requests while more
/// are queued (interrupt coalescing without adding latency to the last one).
const BATCH: usize = 16;

/// How long the worker keeps polling for the next request before it parks,
/// and how long it keeps trying the controller's lock before it leaves the
/// completion to the delivery thread. A lone request (queue depth 1) comes
/// back within microseconds; waking a parked thread costs more than that.
/// `VC_BLK_SPIN_US` overrides it (0: park at once, e.g. on small hosts).
fn spin() -> Duration {
    static SPIN: OnceLock<Duration> = OnceLock::new();
    *SPIN.get_or_init(|| {
        let us = std::env::var("VC_BLK_SPIN_US").ok().and_then(|v| v.parse().ok()).unwrap_or(50);
        Duration::from_micros(us)
    })
}

/// Something that can finish all its outstanding disk requests.
pub trait Quiesce: Send + Sync {
    /// Waits until every submitted request is done and its completion has
    /// been delivered to the controller. The caller must not hold the
    /// controller's lock.
    fn drain(&self);
}

/// Runs `f` on the controller behind `weak` – waiting for its lock only if
/// `block`. Returns false if the lock was busy (nothing done). The usual
/// body of a delivery hook.
pub fn deliver<T: ?Sized>(weak: &Weak<Mutex<T>>, block: bool, f: impl FnOnce(&mut T)) -> bool {
    let Some(dev) = weak.upgrade() else { return true };
    let mut guard = if block {
        dev.lock().unwrap_or_else(|p| p.into_inner())
    } else {
        match dev.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        }
    };
    f(&mut guard);
    true
}

enum Work<J, C> {
    Run(J),
    /// Ran on the submitting thread; its completion is held back by the limits.
    Hold(C),
}

struct State<J, C> {
    jobs: VecDeque<Work<J, C>>,
    done: Vec<C>,
    /// Submitted requests whose completion is not queued yet.
    busy: usize,
    /// Completions wait for the delivery thread.
    undelivered: bool,
    /// Threads waiting for the queue to empty: limits do not count for them.
    hurry: usize,
    stop: bool,
}

/// Delivers completions; the argument says whether it may wait for the
/// controller's lock. Returns false if it did not get the lock.
type Hook = Box<dyn Fn(bool) -> bool + Send + Sync>;

type Exec<J, C> = Mutex<Box<dyn FnMut(J) -> C + Send>>;

struct Inner<J, C> {
    state: Mutex<State<J, C>>,
    work: Condvar,
    idle: Condvar,
    /// Ends the worker's wait for the limiter (`hurry`, `stop`).
    unhold: Condvar,
    /// Wakes the delivery thread.
    pending: Condvar,
    hook: OnceLock<Hook>,
    /// Runs a request: on the worker, or inline on the submitting thread.
    exec: Exec<J, C>,
    /// Counts submissions to the worker (it polls this before parking).
    submitted: AtomicUsize,
    limiter: OnceLock<Arc<Limiter>>,
}

impl<J, C> Inner<J, C> {
    fn wait_idle(&self) {
        let mut s = self.state.lock().unwrap();
        if s.busy == 0 {
            return;
        }
        s.hurry += 1;
        self.unhold.notify_all();
        while s.busy > 0 {
            s = self.idle.wait(s).unwrap();
        }
        s.hurry -= 1;
    }

    /// Whether the request that just ran put the disk over its limits.
    fn over_limit(&self) -> bool {
        self.limiter.get().is_some_and(|l| l.take_charged() && !l.debt().is_zero())
    }

    /// Waits (on the worker) until the disk is within its limits again.
    fn hold(&self) {
        let Some(limiter) = self.limiter.get() else { return };
        let mut s = self.state.lock().unwrap();
        if !s.done.is_empty() {
            // Earlier requests are not part of this wait.
            drop(s);
            self.signal();
            s = self.state.lock().unwrap();
        }
        while s.hurry == 0 && !s.stop {
            let debt = limiter.debt();
            if debt.is_zero() {
                return;
            }
            s = self.unhold.wait_timeout(s, debt).unwrap().0;
        }
    }

    /// Delivers the queued completions from the worker.
    fn signal(&self) {
        if !self.deliver_soon() {
            self.state.lock().unwrap().undelivered = true;
            self.pending.notify_one();
        }
    }

    fn deliver(&self, block: bool) -> bool {
        self.hook.get().is_none_or(|h| h(block))
    }

    /// Tries the controller's lock for a little while (its holder is
    /// usually just returning to the guest).
    fn deliver_soon(&self) -> bool {
        let start = Instant::now();
        loop {
            if self.deliver(false) {
                return true;
            }
            if start.elapsed() >= spin() {
                return false;
            }
            std::hint::spin_loop();
        }
    }
}

impl<J: Send, C: Send> Quiesce for Inner<J, C> {
    fn drain(&self) {
        self.wait_idle();
        if !self.state.lock().unwrap().done.is_empty() {
            self.deliver(true);
        }
    }
}

/// The submitting side of one disk's I/O thread.
pub struct IoQueue<J, C> {
    inner: Arc<Inner<J, C>>,
    thread: Option<(JoinHandle<()>, ThreadId)>,
}

/// Lets the delivery hook take completions without keeping the queue alive.
pub struct Completions<J, C>(Weak<Inner<J, C>>);

impl<J, C> Completions<J, C> {
    /// Takes the completions queued so far (in completion order).
    pub fn take(&self) -> Vec<C> {
        match self.0.upgrade() {
            Some(inner) => std::mem::take(&mut inner.state.lock().unwrap().done),
            None => Vec::new(),
        }
    }
}

/// See [`IoQueue::binder`].
pub struct Binder<J, C>(Arc<Inner<J, C>>);

impl<J, C> Binder<J, C> {
    pub fn completions(&self) -> Completions<J, C> {
        Completions(Arc::downgrade(&self.0))
    }

    pub fn set_hook(self, f: impl Fn(bool) -> bool + Send + Sync + 'static) {
        let _ = self.0.hook.set(Box::new(f));
    }
}

impl<J: Send + 'static, C: Send + 'static> IoQueue<J, C> {
    /// Starts the worker; `exec` runs every request on it.
    pub fn spawn(name: &str, exec: impl FnMut(J) -> C + Send + 'static) -> Self {
        let inner = Arc::new(Inner {
            state: Mutex::new(State {
                jobs: VecDeque::new(),
                done: Vec::new(),
                busy: 0,
                undelivered: false,
                hurry: 0,
                stop: false,
            }),
            work: Condvar::new(),
            idle: Condvar::new(),
            unhold: Condvar::new(),
            pending: Condvar::new(),
            hook: OnceLock::new(),
            exec: Mutex::new(Box::new(exec)),
            submitted: AtomicUsize::new(0),
            limiter: OnceLock::new(),
        });
        let shared = inner.clone();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || loop {
                let job = {
                    let mut s = shared.state.lock().unwrap();
                    if s.jobs.is_empty() && !s.stop {
                        let seen = shared.submitted.load(Ordering::Acquire);
                        drop(s);
                        let start = Instant::now();
                        while shared.submitted.load(Ordering::Acquire) == seen && start.elapsed() < spin() {
                            std::hint::spin_loop();
                        }
                        s = shared.state.lock().unwrap();
                    }
                    while s.jobs.is_empty() && !s.stop {
                        s = shared.work.wait(s).unwrap();
                    }
                    match s.jobs.pop_front() {
                        Some(j) => j,
                        None => return, // stopped and nothing left
                    }
                };
                let c = match job {
                    Work::Run(job) => {
                        let c = (shared.exec.lock().unwrap())(job);
                        if shared.over_limit() {
                            shared.hold();
                        }
                        c
                    }
                    Work::Hold(c) => {
                        shared.hold();
                        c
                    }
                };
                let signal = {
                    let mut s = shared.state.lock().unwrap();
                    s.done.push(c);
                    s.busy -= 1;
                    if s.busy == 0 {
                        shared.idle.notify_all();
                    }
                    s.jobs.is_empty() || s.done.len() >= BATCH
                };
                if signal {
                    shared.signal();
                }
            })
            .expect("start disk I/O thread");
        // Delivers when the worker found the controller busy. It holds no
        // lock the controller could wait for, so it may block on it.
        let shared = inner.clone();
        std::thread::Builder::new()
            .name(format!("{name}-irq"))
            .spawn(move || loop {
                {
                    let mut s = shared.state.lock().unwrap();
                    while !s.undelivered && !s.stop {
                        s = shared.pending.wait(s).unwrap();
                    }
                    if !s.undelivered {
                        return;
                    }
                    s.undelivered = false;
                }
                shared.deliver(true);
            })
            .expect("start disk I/O thread");
        let id = handle.thread().id();
        IoQueue { inner, thread: Some((handle, id)) }
    }

    /// Installs the hook that delivers completions (set once, after the
    /// controller is shared): see [`deliver`].
    pub fn set_hook(&self, f: impl Fn(bool) -> bool + Send + Sync + 'static) {
        let _ = self.inner.hook.set(Box::new(f));
    }

    #[cfg(test)]
    pub fn completions(&self) -> Completions<J, C> {
        Completions(Arc::downgrade(&self.inner))
    }

    /// For installing the hook once the queue itself has moved into the
    /// controller.
    pub fn binder(&self) -> Binder<J, C> {
        Binder(self.inner.clone())
    }

    /// Holds completions back while the disk is over its limits (set once,
    /// before the first request). The requests charge `limiter` themselves,
    /// see [`crate::disklimit::LimitedDisk`].
    pub fn set_limiter(&self, limiter: Arc<Limiter>) {
        let _ = self.inner.limiter.set(limiter);
    }

    pub fn submit(&self, job: J) {
        let mut s = self.inner.state.lock().unwrap();
        s.busy += 1;
        self.enqueue(&mut s, Work::Run(job));
    }

    /// Queues work that already counts as busy.
    fn enqueue(&self, s: &mut State<J, C>, work: Work<J, C>) {
        s.jobs.push_back(work);
        self.inner.submitted.fetch_add(1, Ordering::Release);
        self.inner.work.notify_one();
    }

    /// Runs `job` on the calling thread if the disk is idle (nothing queued
    /// or running, so the order is kept), else queues it like
    /// [`IoQueue::submit`]. Returns true if it ran: its completion is then
    /// queued and the caller delivers it itself (it holds the controller's
    /// lock), saving the hand-off to the worker and back – what a lone
    /// request (queue depth 1) mostly waits for.
    ///
    /// Only for requests that are cheap enough to run on a vCPU; the
    /// worker never waits for the controller, so this cannot deadlock.
    pub fn run_or_submit(&self, job: J) -> bool {
        {
            let mut s = self.inner.state.lock().unwrap();
            if s.busy > 0 || s.stop {
                s.busy += 1;
                self.enqueue(&mut s, Work::Run(job));
                return false;
            }
            s.busy += 1;
        }
        let c = (self.inner.exec.lock().unwrap())(job);
        let over_limit = self.inner.over_limit();
        let mut s = self.inner.state.lock().unwrap();
        if over_limit {
            self.enqueue(&mut s, Work::Hold(c)); // the worker waits, not the vCPU
            return false;
        }
        s.done.push(c);
        s.busy -= 1;
        if s.busy == 0 {
            self.inner.idle.notify_all();
        }
        true
    }

    /// Waits until every submitted request has finished its I/O; the
    /// completions are then queued (see [`IoQueue::take_done`]). Safe to
    /// call with the controller's lock held.
    pub fn wait_idle(&self) {
        self.inner.wait_idle();
    }

    /// Takes the queued completions (with the controller's lock held).
    pub fn take_done(&self) -> Vec<C> {
        std::mem::take(&mut self.inner.state.lock().unwrap().done)
    }

    /// Requests submitted but not completed yet.
    #[cfg(test)]
    pub fn busy(&self) -> usize {
        self.inner.state.lock().unwrap().busy
    }

    pub fn quiesce(&self) -> Arc<dyn Quiesce> {
        self.inner.clone()
    }
}

impl<J, C> Drop for IoQueue<J, C> {
    fn drop(&mut self) {
        self.inner.state.lock().unwrap().stop = true;
        self.inner.work.notify_all();
        self.inner.unhold.notify_all();
        self.inner.pending.notify_all();
        // The worker finishes what is queued and exits. It may itself drop
        // the last reference to the controller (from the hook), so only
        // other threads wait for it. The delivery thread exits on its own.
        if let Some((handle, id)) = self.thread.take() {
            if std::thread::current().id() != id {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disklimit::{DiskLimits, LimitedDisk};
    use vc_disk::DiskImage;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn runs_in_order_and_drains() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let q = IoQueue::spawn("test-io", move |n: u32| {
            // Earlier requests take longer: completion order must still
            // follow submission order.
            std::thread::sleep(Duration::from_millis((10 - n as u64) * 2));
            l.lock().unwrap().push(n);
            n
        });
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let (weak, c) = (Arc::downgrade(&delivered), q.completions());
        q.set_hook(move |block| deliver(&weak, block, |d| d.extend(c.take())));
        for n in 0..10 {
            q.submit(n);
        }
        q.quiesce().drain();
        assert_eq!(*log.lock().unwrap(), (0..10).collect::<Vec<_>>());
        assert_eq!(*delivered.lock().unwrap(), (0..10).collect::<Vec<_>>());
        assert_eq!(q.busy(), 0);
    }

    #[test]
    fn runs_inline_only_when_idle() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let q = IoQueue::spawn("test-io", move |n: u32| {
            if n == 0 {
                std::thread::sleep(Duration::from_millis(30));
            }
            l.lock().unwrap().push((n, std::thread::current().name().map(str::to_owned)));
            n
        });
        let me = std::thread::current().name().map(str::to_owned);
        // Idle: runs on the caller, completion queued for it.
        assert!(q.run_or_submit(9));
        assert_eq!(q.take_done(), vec![9]);
        // Busy: queued behind the running request, order kept.
        q.submit(0);
        assert!(!q.run_or_submit(1));
        q.wait_idle();
        assert_eq!(q.take_done(), vec![0, 1]);
        let log = log.lock().unwrap();
        assert_eq!(log.iter().map(|e| e.0).collect::<Vec<_>>(), vec![9, 0, 1]);
        assert_eq!(log[0].1, me);
        assert_eq!(log[2].1.as_deref(), Some("test-io"));
    }

    #[test]
    fn controller_may_wait_under_its_lock() {
        // A controller waiting for its worker under its own lock (reset)
        // must not deadlock with the worker delivering into it.
        let controller = Arc::new(Mutex::new(0usize));
        let q = IoQueue::spawn("test-io", |n: usize| {
            std::thread::sleep(Duration::from_millis(2));
            n
        });
        let (weak, c) = (Arc::downgrade(&controller), q.completions());
        q.set_hook(move |block| deliver(&weak, block, |n| *n += c.take().len()));
        let guard = controller.lock().unwrap();
        for n in 0..5 {
            q.submit(n);
        }
        q.wait_idle();
        assert_eq!(q.take_done().len(), 5); // "reset" discards them
        drop(guard);
        q.quiesce().drain();
        // Completions arriving while the controller is busy are delivered
        // by the delivery thread once it is free again.
        let guard = controller.lock().unwrap();
        q.submit(7);
        q.wait_idle();
        drop(guard);
        for _ in 0..500 {
            if *controller.lock().unwrap() == 1 {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("completion not delivered");
    }

    /// A queue whose jobs charge a 10 IOPS limiter. The burst covers one
    /// request, every further one costs 100 ms.
    fn limited_queue() -> IoQueue<u32, u32> {
        let limiter = Limiter::new(DiskLimits { bytes_per_sec: 0, iops: 10 }).unwrap();
        let mut disk = LimitedDisk::wrap(Box::new(NoDisk), limiter.clone());
        let q = IoQueue::spawn("test-io", move |n: u32| {
            disk.flush().unwrap();
            n
        });
        q.set_limiter(limiter);
        q
    }

    struct NoDisk;
    impl DiskImage for NoDisk {
        fn size(&self) -> u64 {
            0
        }
        fn read_at(&mut self, _: u64, _: &mut [u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn write_at(&mut self, _: u64, _: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        fn flush(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
        fn is_read_only(&self) -> bool {
            false
        }
    }

    #[test]
    fn limits_hold_completions_back_in_order() {
        let q = limited_queue();
        let start = Instant::now();
        let mut got = Vec::new();
        for n in 0..5 {
            q.submit(n);
        }
        while got.len() < 5 {
            got.extend(q.take_done());
            std::thread::sleep(Duration::from_millis(1));
            assert!(start.elapsed() < Duration::from_secs(20));
        }
        assert_eq!(got, (0..5).collect::<Vec<_>>());
        // 5 requests at 10 per second, one of them from the burst.
        assert!(start.elapsed() >= Duration::from_millis(350), "{:?}", start.elapsed());
    }

    #[test]
    fn nobody_waits_for_a_throttled_queue() {
        // 200 requests at 10 per second would take 20 s.
        let q = limited_queue();
        for n in 0..200 {
            q.submit(n);
        }
        let start = Instant::now();
        q.wait_idle();
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        assert_eq!(q.take_done(), (0..200).collect::<Vec<_>>());
        // The debt stays: a reset is no way around the limit. The lone
        // request runs here, but its completion waits on the worker.
        let start = Instant::now();
        assert!(!q.run_or_submit(7));
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
        assert_eq!(q.busy(), 1);
        assert!(q.take_done().is_empty());
        let start = Instant::now();
        q.submit(8);
        drop(q);
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }

    #[test]
    fn drop_finishes_queued_work() {
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let q = IoQueue::spawn("test-io", move |_: ()| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        for _ in 0..100 {
            q.submit(());
        }
        drop(q);
        assert_eq!(count.load(Ordering::SeqCst), 100);
    }
}
