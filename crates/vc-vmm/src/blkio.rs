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

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock, TryLockError, Weak};
use std::thread::{JoinHandle, ThreadId};

/// Completions are reported at least every this many requests while more
/// are queued (interrupt coalescing without adding latency to the last one).
const BATCH: usize = 16;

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

struct State<J, C> {
    jobs: VecDeque<J>,
    done: Vec<C>,
    /// Submitted requests whose completion is not queued yet.
    busy: usize,
    /// Completions wait for the delivery thread.
    undelivered: bool,
    stop: bool,
}

/// Delivers completions; the argument says whether it may wait for the
/// controller's lock. Returns false if it did not get the lock.
type Hook = Box<dyn Fn(bool) -> bool + Send + Sync>;

struct Inner<J, C> {
    state: Mutex<State<J, C>>,
    work: Condvar,
    idle: Condvar,
    /// Wakes the delivery thread.
    pending: Condvar,
    hook: OnceLock<Hook>,
}

impl<J, C> Inner<J, C> {
    fn wait_idle(&self) {
        let mut s = self.state.lock().unwrap();
        while s.busy > 0 {
            s = self.idle.wait(s).unwrap();
        }
    }

    fn deliver(&self, block: bool) -> bool {
        self.hook.get().is_none_or(|h| h(block))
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
    pub fn spawn(name: &str, mut exec: impl FnMut(J) -> C + Send + 'static) -> Self {
        let inner = Arc::new(Inner {
            state: Mutex::new(State {
                jobs: VecDeque::new(),
                done: Vec::new(),
                busy: 0,
                undelivered: false,
                stop: false,
            }),
            work: Condvar::new(),
            idle: Condvar::new(),
            pending: Condvar::new(),
            hook: OnceLock::new(),
        });
        let shared = inner.clone();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || loop {
                let job = {
                    let mut s = shared.state.lock().unwrap();
                    while s.jobs.is_empty() && !s.stop {
                        s = shared.work.wait(s).unwrap();
                    }
                    match s.jobs.pop_front() {
                        Some(j) => j,
                        None => return, // stopped and nothing left
                    }
                };
                let c = exec(job);
                let signal = {
                    let mut s = shared.state.lock().unwrap();
                    s.done.push(c);
                    s.busy -= 1;
                    if s.busy == 0 {
                        shared.idle.notify_all();
                    }
                    s.jobs.is_empty() || s.done.len() >= BATCH
                };
                if signal && !shared.deliver(false) {
                    shared.state.lock().unwrap().undelivered = true;
                    shared.pending.notify_one();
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

    pub fn submit(&self, job: J) {
        let mut s = self.inner.state.lock().unwrap();
        s.jobs.push_back(job);
        s.busy += 1;
        self.inner.work.notify_one();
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
