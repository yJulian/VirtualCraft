//! `vc-fuzz`: a fuzzing driver that runs on the stable toolchain.
//!
//! Every target is a plain `fn(&[u8])` (see [`vc_vmm::fuzz`]), so a
//! `cargo-fuzz` `fuzz_target!` can call the same functions later. This driver
//! has what cargo-fuzz does not give for free here: a seeded generator and
//! corpus mutation (reproducible by seed), a per-input timeout, an allocation
//! cap, input minimisation, and optional coverage feedback through LLVM's
//! sanitizer-coverage pass (stable `-C passes` / `-C llvm-args`).
//!
//! ```text
//! cargo run --release --manifest-path fuzz/Cargo.toml -- list
//! cargo run --release --manifest-path fuzz/Cargo.toml -- run virtio-blk --seed 1 --time 60
//! cargo run --release --manifest-path fuzz/Cargo.toml -- repro virtio-blk fuzz/artifacts/virtio-blk/panic-...
//! cargo run --release --manifest-path fuzz/Cargo.toml -- min virtio-blk fuzz/artifacts/virtio-blk/panic-...
//! cargo run --release --manifest-path fuzz/Cargo.toml -- smoke
//! ```

mod extra;
mod guard;
mod mutate;
mod targets;

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mutate::{mutate, random_input, Rng};
use targets::Target;

#[global_allocator]
static ALLOC: guard::Alloc = guard::Alloc;

thread_local! {
    /// `file:line:col` and message of the last panic on this thread.
    static LAST_PANIC: RefCell<String> = const { RefCell::new(String::new()) };
}

struct Opts {
    seed: u64,
    iters: Option<u64>,
    time: Option<Duration>,
    max_len: usize,
    timeout: Duration,
    corpus: PathBuf,
    regressions: PathBuf,
    artifacts: PathBuf,
    keep_going: bool,
    alloc_cap_mb: usize,
    out: Option<PathBuf>,
}

impl Default for Opts {
    fn default() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        Opts {
            seed: 1,
            iters: None,
            time: None,
            max_len: 4096,
            timeout: Duration::from_secs(10),
            corpus: root.join("corpus"),
            regressions: root.join("regressions"),
            artifacts: root.join("artifacts"),
            keep_going: false,
            alloc_cap_mb: 256,
            out: None,
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: vc-fuzz <command> [options]
  list                         the targets
  run <target|all> [options]   mutate a corpus and run the target
  repro <target> <file>...     run the target on files (exit code 0: fine)
  min <target> <file>          shrink a failing input (-o <out>)
  smoke                        replay regressions, then a short fixed-seed run of every target

options: --seed N  --iters N  --time SECONDS  --max-len BYTES  --timeout MS  --alloc-cap MIB
         --corpus DIR  --artifacts DIR  --keep-going  -o FILE
exit codes: 0 fine, 1 failure found, {} panic, {} timeout, {} allocation cap (repro)",
        guard::EXIT_PANIC,
        guard::EXIT_TIMEOUT,
        guard::EXIT_ALLOC
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else { return usage() };
    let mut opts = Opts::default();
    let mut positional = Vec::new();
    while let Some(a) = args.next() {
        let mut val = |name: &str| args.next().unwrap_or_else(|| panic!("{name} needs a value"));
        match a.as_str() {
            "--seed" => opts.seed = val("--seed").parse().expect("number"),
            "--iters" => opts.iters = Some(val("--iters").parse().expect("number")),
            "--time" => opts.time = Some(Duration::from_secs_f64(val("--time").parse().expect("seconds"))),
            "--max-len" => opts.max_len = val("--max-len").parse().expect("number"),
            "--timeout" => opts.timeout = Duration::from_millis(val("--timeout").parse().expect("milliseconds")),
            "--alloc-cap" => opts.alloc_cap_mb = val("--alloc-cap").parse().expect("MiB"),
            "--corpus" => opts.corpus = val("--corpus").into(),
            "--artifacts" => opts.artifacts = val("--artifacts").into(),
            "--keep-going" => opts.keep_going = true,
            "-o" => opts.out = Some(val("-o").into()),
            s if s.starts_with('-') => return usage(),
            _ => positional.push(a),
        }
    }
    install_panic_hook();
    guard::start_watchdog(opts.timeout);
    let all = targets::all();
    let find = |name: &str| all.iter().find(|t| t.name == name).copied();
    match (cmd.as_str(), positional.as_slice()) {
        ("list", _) => {
            for t in &all {
                println!("{}", t.name);
            }
            ExitCode::SUCCESS
        }
        ("run", [name]) => {
            let list: Vec<Target> = if name == "all" {
                all.clone()
            } else {
                match find(name) {
                    Some(t) => vec![t],
                    None => return unknown(name),
                }
            };
            let mut failed = false;
            for t in list {
                failed |= !run(t, &opts);
            }
            ExitCode::from(failed as u8)
        }
        ("repro", [name, files @ ..]) if !files.is_empty() => {
            let Some(t) = find(name) else { return unknown(name) };
            repro(t, files, &opts)
        }
        ("min", [name, file]) => {
            let Some(t) = find(name) else { return unknown(name) };
            minimize(t, Path::new(file), &opts)
        }
        ("smoke", _) => {
            if opts.iters.is_none() && opts.time.is_none() {
                opts.iters = Some(3000);
            }
            let mut failed = false;
            for t in all {
                failed |= !run(t, &opts);
            }
            ExitCode::from(failed as u8)
        }
        _ => usage(),
    }
}

fn unknown(name: &str) -> ExitCode {
    eprintln!("no target named {name} (try `list`)");
    ExitCode::from(2)
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().map(|l| format!("{}:{}", l.file().replace('\\', "/"), l.line())).unwrap_or_default();
        let msg = info.payload().downcast_ref::<&str>().map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        LAST_PANIC.with(|p| *p.borrow_mut() = format!("{loc}: {msg}"));
    }));
}

/// Runs the target once; the panic location and message if it panicked.
fn exec(t: &Target, data: &[u8], artifacts: &Path) -> Option<String> {
    guard::begin(t.name, data, artifacts);
    let r = catch_unwind(AssertUnwindSafe(|| (t.run)(data)));
    guard::end();
    r.err().map(|_| LAST_PANIC.with(|p| std::mem::take(&mut *p.borrow_mut())))
}

fn read_dir_files(dir: &Path) -> Vec<Vec<u8>> {
    let mut names: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    names.sort();
    names.iter().filter_map(|p| std::fs::read(p).ok()).collect()
}

/// Fuzzes one target; false if it found a failure.
fn run(t: Target, o: &Opts) -> bool {
    let started = Instant::now();
    let mut rng = Rng(o.seed ^ hash(t.name));
    let mut corpus: Vec<Vec<u8>> = vec![Vec::new()];
    corpus.extend(crate::extra::seeds(t.name));
    corpus.extend(vc_vmm::fuzz::seeds(t.name));
    corpus.extend(read_dir_files(&o.regressions.join(t.name)));
    corpus.extend(read_dir_files(&o.corpus.join(t.name)));
    for _ in 0..8 {
        corpus.push(random_input(&mut rng, o.max_len));
    }
    guard::set_alloc_cap(o.alloc_cap_mb << 20, 4 * o.alloc_cap_mb << 20);

    let (mut execs, mut ok, mut seen) = (0u64, true, std::collections::HashSet::new());
    let seeds = corpus.len();
    let mut i = 0usize;
    loop {
        if o.iters.is_some_and(|n| execs >= n + seeds as u64) || o.time.is_some_and(|d| started.elapsed() >= d) {
            break;
        }
        // The seeds first, then mutations of random corpus entries.
        let input = if i < seeds {
            i += 1;
            corpus[i - 1].clone()
        } else if rng.chance(25) {
            random_input(&mut rng, o.max_len)
        } else {
            let mut d = corpus[rng.below(corpus.len())].clone();
            let other = corpus[rng.below(corpus.len())].clone();
            mutate(&mut rng, &mut d, &other, o.max_len);
            d
        };
        let before = guard::edges();
        execs += 1;
        if let Some(why) = exec(&t, &input, &o.artifacts) {
            let key = why.split(": ").next().unwrap_or("").to_string();
            if seen.insert(key) {
                let path = guard::save_artifact(&o.artifacts, t.name, "panic", &input);
                println!("FAIL {}: panic after {execs} executions (seed {}): {why}\n  input ({} bytes) saved to {}", t.name, o.seed, input.len(), path.display());
            }
            ok = false;
            if !o.keep_going {
                break;
            }
            continue;
        }
        // Coverage feedback if the binary is instrumented, else a slow random walk.
        let keep = match (before, guard::edges()) {
            (Some(b), Some(a)) => a > b,
            _ => rng.chance(16) && corpus.len() < 512,
        };
        if keep && corpus.len() < 4096 {
            corpus.push(input);
        }
    }
    let edges = guard::edges().map_or("not instrumented".to_string(), |e| format!("{e} edges"));
    println!(
        "{:<18} {} {execs} executions in {:.1}s, seed {}, corpus {}, {edges}",
        t.name,
        if ok { "ok  " } else { "FAIL" },
        started.elapsed().as_secs_f64(),
        o.seed,
        corpus.len()
    );
    ok
}

fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

fn repro(t: Target, files: &[String], o: &Opts) -> ExitCode {
    guard::set_alloc_cap(o.alloc_cap_mb << 20, 4 * o.alloc_cap_mb << 20);
    for f in files {
        let data = match std::fs::read(f) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{f}: {e}");
                return ExitCode::from(2);
            }
        };
        if let Some(why) = exec(&t, &data, &o.artifacts) {
            eprintln!("PANIC {why}");
            return ExitCode::from(guard::EXIT_PANIC as u8);
        }
        eprintln!("{f}: ok");
    }
    ExitCode::SUCCESS
}

/// What `repro` said about an input: `None` if it ran fine.
fn child_verdict(t: &Target, data: &[u8], tmp: &Path, o: &Opts) -> Option<String> {
    let _ = std::fs::write(tmp, data);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["repro", t.name])
        .arg(tmp)
        .args(["--timeout", &o.timeout.as_millis().to_string(), "--alloc-cap", &o.alloc_cap_mb.to_string()])
        .output()
        .ok()?;
    let code = out.status.code().unwrap_or(-1);
    if code == 0 {
        return None;
    }
    let err = String::from_utf8_lossy(&out.stderr);
    // Same failure: the exit code, and for panics the location.
    let loc = err.lines().find_map(|l| l.strip_prefix("PANIC ")).map(|l| l.split(": ").next().unwrap_or("").to_string());
    Some(format!("{code} {}", loc.unwrap_or_default()))
}

/// Shrinks an input by removing chunks, then by zeroing bytes, as long as
/// the same failure remains.
fn minimize(t: Target, file: &Path, o: &Opts) -> ExitCode {
    let mut data = std::fs::read(file).expect("read input");
    let tmp = std::env::temp_dir().join(format!("vc-fuzz-min-{}", std::process::id()));
    let Some(want) = child_verdict(&t, &data, &tmp, o) else {
        eprintln!("the input does not fail");
        return ExitCode::from(2);
    };
    eprintln!("minimizing {} bytes, failure: {want}", data.len());
    let deadline = Instant::now() + o.time.unwrap_or(Duration::from_secs(120));
    let mut chunk = data.len().next_power_of_two() / 2;
    while chunk >= 1 && Instant::now() < deadline {
        let mut at = 0;
        while at < data.len() && Instant::now() < deadline {
            let end = (at + chunk).min(data.len());
            let mut cand = data.clone();
            cand.drain(at..end);
            if child_verdict(&t, &cand, &tmp, o).as_deref() == Some(want.as_str()) {
                data = cand;
            } else {
                at += chunk;
            }
        }
        chunk /= 2;
    }
    for i in 0..data.len() {
        if Instant::now() >= deadline || data[i] == 0 {
            continue;
        }
        let mut cand = data.clone();
        cand[i] = 0;
        if child_verdict(&t, &cand, &tmp, o).as_deref() == Some(want.as_str()) {
            data = cand;
        }
    }
    let _ = std::fs::remove_file(&tmp);
    let out = o.out.clone().unwrap_or_else(|| file.with_extension("min"));
    std::fs::write(&out, &data).expect("write output");
    eprintln!("{} bytes left, saved to {}", data.len(), out.display());
    ExitCode::SUCCESS
}
