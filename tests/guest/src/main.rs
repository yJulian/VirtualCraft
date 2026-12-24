//! Guest tests: boots real guests with the `virtualcraft-cli` and
//! `virtualcraft-vmm` of this tree and checks them over the serial console.
//! `cargo guest-tests` builds both and runs everything; see
//! `docs/technical.md`.

mod cases;
mod image;
mod vm;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::Parser;

use cases::{Env, Outcome, CASES};
use vm::{Host, INTERRUPTED};

/// Nothing was tested, e.g. because the host has no usable hypervisor. Not
/// 0, so that nobody takes it for a pass (automake's value for "skipped").
const EXIT_SKIPPED: u8 = 77;

#[derive(Parser)]
#[command(about = "Boots real guests with virtualcraft-cli and checks them over the serial console")]
struct Args {
    /// Only test cases whose name contains one of these words
    filter: Vec<String>,
    /// List the test cases
    #[arg(long)]
    list: bool,
    /// Test release builds
    #[arg(long)]
    release: bool,
    /// Use the virtualcraft-cli and virtualcraft-vmm in this directory instead of building them
    #[arg(long, value_name = "DIR")]
    bin_dir: Option<PathBuf>,
    /// Where the Alpine ISO is kept (default: the user's cache directory)
    #[arg(long, value_name = "DIR")]
    cache: Option<PathBuf>,
    /// Where the logs of all VMs go (default: guest-tests in the target directory)
    #[arg(long, value_name = "DIR")]
    logs: Option<PathBuf>,
    /// Multiplies every timeout, for slow or nested hosts
    #[arg(long, default_value_t = 1.0)]
    timeout_scale: f64,
    /// Run the fio disk benchmark instead of the tests (needs internet access)
    #[arg(long)]
    bench: bool,
    /// Time this many live snapshots and restores of 2 GiB of random memory instead of the tests
    #[arg(long, value_name = "ROUNDS", conflicts_with = "bench", value_parser = clap::value_parser!(u32).range(1..=20))]
    bench_snapshot: Option<u32>,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(code) => code.into(),
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<u8> {
    let selected: Vec<_> =
        CASES.iter().filter(|c| args.filter.is_empty() || args.filter.iter().any(|f| c.name.contains(f.as_str()))).collect();
    if args.list {
        for c in &selected {
            println!("{:<16} {}", c.name, c.about);
        }
        return Ok(0);
    }
    ensure!(!selected.is_empty(), "no test case matches (see --list)");
    ensure!((0.1..=100.0).contains(&args.timeout_scale), "--timeout-scale has to be between 0.1 and 100");
    catch_interrupt();

    // <target>/debug/vc-guest-tests: the target directory in use.
    let exe = std::env::current_exe()?;
    let target = exe.ancestors().nth(2).context("no target directory")?;
    // Before the build: a VMM left by a killed run would lock its program file.
    sweep_homes()?;
    let bin_dir = match &args.bin_dir {
        Some(dir) => std::path::absolute(dir)?,
        None => build(target, args.release)?,
    };
    let cli = bin_dir.join(format!("virtualcraft-cli{}", std::env::consts::EXE_SUFFIX));
    ensure!(cli.is_file(), "{} not found", cli.display());
    let logs = args.logs.clone().unwrap_or_else(|| target.join("guest-tests"));
    let cache = match args.cache.clone() {
        Some(dir) => dir,
        None => directories::ProjectDirs::from("", "", "virtualcraft-guest-tests")
            .context("no user directory, use --cache")?
            .cache_dir()
            .into(),
    };

    let home = create_home()?;
    let result = run_in(&args, &selected, Host::new(cli, home.clone(), args.timeout_scale), &logs, &cache);
    if let Err(e) = std::fs::remove_dir_all(&home) {
        eprintln!("Warning: {} could not be removed: {e}", home.display());
    }
    result
}

fn run_in(args: &Args, selected: &[&cases::Case], host: Host, logs: &Path, cache: &Path) -> Result<u8> {
    let caps = host.capabilities()?;
    if let Some(why) = &caps.unavailable {
        for case in selected.iter().filter(|_| !args.bench && args.bench_snapshot.is_none()) {
            println!("{:<16} SKIPPED", case.name);
        }
        println!("\nNothing was tested, no usable hypervisor: {why}");
        return Ok(EXIT_SKIPPED);
    }
    println!("{}, logs in {}", caps.summary, logs.display());
    let images = image::prepare(cache, &host.home)?;
    let env = Env { host: &host, caps: &caps, images: &images };
    if args.bench || args.bench_snapshot.is_some() {
        let result = match args.bench_snapshot {
            Some(rounds) => cases::snapshot_benchmark(&env, rounds as usize),
            None => cases::benchmark(&env),
        };
        let report = host.clean_up(&logs_of(logs, "bench")?)?;
        return result.map(|_| 0).inspect_err(|_| print!("{report}"));
    }

    let (mut passed, mut skipped, mut failed) = (0, Vec::new(), Vec::new());
    for case in selected {
        let start = Instant::now();
        let outcome = if case.enlightened && !caps.enlightenments {
            Ok(Outcome::Skipped("this host offers no Hyper-V enlightenments".into()))
        } else {
            // A panic must not keep the VMs from being removed.
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (case.run)(&env)))
                .unwrap_or_else(|_| Err(anyhow!("the test panicked")))
        };
        let cleaned = host.clean_up(&logs_of(logs, case.name)?);
        if INTERRUPTED.load(Ordering::SeqCst) {
            cleaned?;
            bail!("interrupted in {} after {passed} passed tests", case.name);
        }
        let (outcome, report) = match (outcome, cleaned) {
            (Ok(o), Ok(_)) => (Ok(o), String::new()),
            (Ok(_), Err(e)) => (Err(e.context("cleaning up")), String::new()),
            (Err(e), Ok(report)) => (Err(e), report),
            (Err(e), Err(c)) => (Err(e), format!("Cleaning up failed too: {c:#}\n")),
        };
        let time = start.elapsed().as_secs_f64();
        match outcome {
            Ok(Outcome::Passed) => {
                println!("{:<16} ok ({time:.0} s)", case.name);
                passed += 1;
            }
            Ok(Outcome::Skipped(why)) => {
                println!("{:<16} SKIPPED: {why}", case.name);
                skipped.push(case.name);
            }
            Err(e) => {
                println!("{:<16} FAILED ({time:.0} s): {e:#}\n{report}", case.name);
                failed.push(case.name);
            }
        }
    }
    println!("\n{passed} passed, {} failed, {} skipped", failed.len(), skipped.len());
    for (label, names) in [("failed", &failed), ("skipped", &skipped)] {
        if !names.is_empty() {
            println!("{label}: {}", names.join(", "));
        }
    }
    Ok(match (failed.is_empty(), passed) {
        (false, _) => 1,
        (true, 0) => EXIT_SKIPPED,
        _ => 0,
    })
}

/// An empty log directory for one test case.
fn logs_of(logs: &Path, case: &str) -> Result<PathBuf> {
    let dir = logs.join(case);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    Ok(dir)
}

/// Builds CLI and VMM into the target directory this program came from.
fn build(target: &Path, release: bool) -> Result<PathBuf> {
    let mut cmd = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.args(["build", "--quiet", "-p", "virtualcraft-cli", "-p", "virtualcraft-vmm", "--target-dir"]).arg(target);
    if release {
        cmd.arg("--release");
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).context("no workspace directory")?;
    let status = cmd.current_dir(root).status().context("run cargo (or use --bin-dir)")?;
    ensure!(status.success(), "building virtualcraft-cli and virtualcraft-vmm failed");
    Ok(target.join(if release { "release" } else { "debug" }))
}

const HOME_PREFIX: &str = "vc-guest-tests-";

/// Removes the directories of killed runs, with their VMs.
fn sweep_homes() -> Result<()> {
    let temp = std::env::temp_dir();
    for entry in std::fs::read_dir(&temp)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(pid) = name.strip_prefix(HOME_PREFIX).and_then(|p| p.parse().ok()) else { continue };
        if !vc_core::process::process_alive(pid) {
            vm::sweep(&entry.path());
        }
    }
    Ok(())
}

/// The `VIRTUALCRAFT_HOME` of this run: a new directory for this user only.
fn create_home() -> Result<PathBuf> {
    let home = std::env::temp_dir().join(format!("{HOME_PREFIX}{}", std::process::id()));
    #[cfg_attr(windows, allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    // Fails if it exists: in a shared /tmp it could be somebody else's.
    builder.create(&home).with_context(|| format!("create {}", home.display()))?;
    Ok(home)
}

#[cfg(unix)]
fn catch_interrupt() {
    extern "C" fn on_signal(_: libc::c_int) {
        INTERRUPTED.store(true, Ordering::SeqCst);
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

#[cfg(windows)]
fn catch_interrupt() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
    }
    /// Handles Ctrl+C and Ctrl+Break; closing the console still ends the process.
    extern "system" fn on_event(event: u32) -> i32 {
        INTERRUPTED.store(true, Ordering::SeqCst);
        (event <= 1) as i32
    }
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        SetConsoleCtrlHandler(on_event, 1);
    }
}
