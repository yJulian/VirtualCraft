//! What turns hangs, runaway allocations and optional coverage into
//! findings: a watchdog thread with a per-input timeout, an allocator that
//! enforces a cap, and the sanitizer-coverage callbacks.
//!
//! A hang or a cap violation cannot be unwound, so both save the current
//! input to the artifacts directory and end the process (exit codes below).

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const EXIT_PANIC: i32 = 101;
pub const EXIT_TIMEOUT: i32 = 3;
pub const EXIT_ALLOC: i32 = 4;

/// The input being executed and where to save it if the process has to end.
struct Current {
    target: &'static str,
    input: Vec<u8>,
    started: Instant,
    artifacts: PathBuf,
}

static CURRENT: Mutex<Option<Current>> = Mutex::new(None);
static TIMEOUT_MS: AtomicUsize = AtomicUsize::new(10_000);

pub fn begin(target: &'static str, input: &[u8], artifacts: &std::path::Path) {
    let current = Current { target, input: input.to_vec(), started: Instant::now(), artifacts: artifacts.to_path_buf() };
    *CURRENT.lock().unwrap() = Some(current);
}

pub fn end() {
    *CURRENT.lock().unwrap() = None;
}

/// Saves `input` as `<artifacts>/<target>/<kind>-<hash>` and returns the path.
pub fn save_artifact(artifacts: &std::path::Path, target: &str, kind: &str, input: &[u8]) -> PathBuf {
    let dir = artifacts.join(target);
    let _ = std::fs::create_dir_all(&dir);
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in input {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    let path = dir.join(format!("{kind}-{h:016x}"));
    let _ = std::fs::write(&path, input);
    path
}

/// Ends the process after saving the running input (watchdog, allocator).
fn die(kind: &str, why: &str, code: i32) -> ! {
    // The allocator must not look at the cap while we format and write.
    ENFORCE.store(false, Relaxed);
    let saved = match CURRENT.try_lock() {
        Ok(c) => c.as_ref().map(|c| (c.target, save_artifact(&c.artifacts, c.target, kind, &c.input))),
        Err(_) => None,
    };
    match saved {
        Some((t, p)) => eprintln!("FAIL {kind} in target {t}: {why}\n  input saved to {}", p.display()),
        None => eprintln!("FAIL {kind}: {why}"),
    }
    if std::env::var_os("VC_FUZZ_BACKTRACE").is_some() {
        eprintln!("{}", std::backtrace::Backtrace::force_capture());
    }
    std::process::exit(code)
}

/// Starts the thread that ends the process when one input runs too long.
pub fn start_watchdog(timeout: Duration) {
    TIMEOUT_MS.store(timeout.as_millis() as usize, Relaxed);
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_millis(50));
        let limit = Duration::from_millis(TIMEOUT_MS.load(Relaxed) as u64);
        let over = matches!(CURRENT.try_lock().as_deref(), Ok(Some(c)) if c.started.elapsed() > limit);
        if over {
            die("timeout", &format!("an input ran longer than {} ms (hang or deadlock)", limit.as_millis()), EXIT_TIMEOUT);
        }
    });
}

// ---- Allocation cap ----

static ENFORCE: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// Largest single allocation, and most memory live at once.
static MAX_ONE: AtomicUsize = AtomicUsize::new(256 << 20);
static MAX_LIVE: AtomicUsize = AtomicUsize::new(1 << 30);

pub fn set_alloc_cap(one: usize, total: usize) {
    MAX_ONE.store(one, Relaxed);
    MAX_LIVE.store(total, Relaxed);
    ENFORCE.store(true, Relaxed);
}

/// Lets the limits be checked only while a target runs (not while the
/// driver loads its corpus).
pub struct Alloc;

impl Alloc {
    fn check(size: usize) {
        if !ENFORCE.load(Relaxed) {
            return;
        }
        let live = LIVE.load(Relaxed);
        if size > MAX_ONE.load(Relaxed) {
            die("alloc", &format!("single allocation of {size} bytes (cap {})", MAX_ONE.load(Relaxed)), EXIT_ALLOC);
        }
        if live.saturating_add(size) > MAX_LIVE.load(Relaxed) {
            die("alloc", &format!("{live} bytes live plus {size} more (cap {})", MAX_LIVE.load(Relaxed)), EXIT_ALLOC);
        }
    }
}

unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        Self::check(l.size());
        LIVE.fetch_add(l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        Self::check(l.size());
        LIVE.fetch_add(l.size(), Relaxed);
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        Self::check(new);
        LIVE.fetch_add(new, Relaxed);
        LIVE.fetch_sub(l.size(), Relaxed);
        System.realloc(p, l, new)
    }
}

// ---- Coverage (optional) ----
//
// Built with `-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3
// -C llvm-args=-sanitizer-coverage-trace-pc-guard`, LLVM calls these for
// every edge of the instrumented crates. Without those flags nothing calls
// them and the fuzzer runs blind.

const MAX_EDGES: usize = 1 << 21;
static SEEN: [std::sync::atomic::AtomicU8; MAX_EDGES] = [const { std::sync::atomic::AtomicU8::new(0) }; MAX_EDGES];
static NEXT_EDGE: AtomicU32 = AtomicU32::new(1);
static NEW_EDGES: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard_init(start: *mut u32, stop: *mut u32) {
    let mut p = start;
    while p < stop {
        if *p == 0 {
            *p = NEXT_EDGE.fetch_add(1, Relaxed);
        }
        p = p.add(1);
    }
}

#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    let id = *guard as usize;
    if id != 0 && SEEN[id % MAX_EDGES].swap(1, Relaxed) == 0 {
        NEW_EDGES.fetch_add(1, Relaxed);
    }
}

/// Edges seen so far; `None` when the binary is not instrumented.
pub fn edges() -> Option<usize> {
    (NEXT_EDGE.load(Relaxed) > 1).then(|| NEW_EDGES.load(Relaxed))
}
