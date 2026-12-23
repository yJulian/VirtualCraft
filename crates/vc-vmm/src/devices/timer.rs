//! Host timer thread for periodic or one-shot device interrupts (PIT, RTC).

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    deadline: Option<Instant>,
    period: Option<Duration>,
    stop: bool,
}

struct Inner {
    state: Mutex<State>,
    cv: Condvar,
}

/// Calls a callback at the programmed time(s) from its own thread. Missed
/// periods are dropped instead of being delivered in a burst.
pub struct Timer {
    inner: Arc<Inner>,
}

#[cfg(windows)]
#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
}

/// Raises the host timer resolution to 1 ms for this process (the default
/// 15.6 ms would make guest timer interrupts far too coarse).
#[cfg(windows)]
fn high_resolution() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    // SAFETY: plain winmm call without pointers.
    ONCE.call_once(|| unsafe {
        timeBeginPeriod(1);
    });
}

/// Unix sleeps already have (sub-)millisecond resolution.
#[cfg(not(windows))]
fn high_resolution() {}

impl Timer {
    pub fn new(name: &str, mut callback: impl FnMut() + Send + 'static) -> Self {
        high_resolution();
        let inner = Arc::new(Inner {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
        });
        let thread_inner = inner.clone();
        let _ = std::thread::Builder::new().name(name.into()).spawn(move || {
            let inner = thread_inner;
            let mut st = inner.state.lock().unwrap();
            loop {
                if st.stop {
                    return;
                }
                let Some(deadline) = st.deadline else {
                    st = inner.cv.wait(st).unwrap();
                    continue;
                };
                let now = Instant::now();
                if now < deadline {
                    st = inner.cv.wait_timeout(st, deadline - now).unwrap().0;
                    continue;
                }
                st.deadline = st.period.map(|p| {
                    let next = deadline + p;
                    if next < now { now + p } else { next }
                });
                drop(st);
                callback();
                st = inner.state.lock().unwrap();
            }
        });
        Timer { inner }
    }

    /// Fires at `first`, then every `period` (if any).
    pub fn arm(&self, first: Instant, period: Option<Duration>) {
        let mut st = self.inner.state.lock().unwrap();
        st.deadline = Some(first);
        st.period = period.filter(|p| !p.is_zero());
        self.inner.cv.notify_all();
    }

    pub fn disarm(&self) {
        let mut st = self.inner.state.lock().unwrap();
        st.deadline = None;
        st.period = None;
        self.inner.cv.notify_all();
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.inner.state.lock().unwrap().stop = true;
        self.inner.cv.notify_all();
    }
}
