//! What the service does with the VMs when it stops.
//!
//! Every VM's `on_host_shutdown` policy is applied: `save` (state is saved,
//! the next start resumes), `shutdown` (ACPI power button, the guest shuts
//! down; the VM process powers it off after 90 s), `nothing` (the VM is left
//! alone). The VMs are handled at the same time; the wait is bounded by a
//! budget the service manager is told about. Nothing is killed from here: a VM
//! that is still running when the budget is spent is reported and left to its
//! own fallback (the VM process powers a stuck guest off by itself).

use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::json;
use vc_core::control::Channel;
use vc_core::monitor::Monitor;
use vc_core::{runtime, BackendKind, HostShutdown, VmBundle};

/// Why the service stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    /// Stopped by hand (`service stop`, Ctrl+C): only the VMs the service
    /// looks after (autostart) are treated; others, e.g. started in the GUI,
    /// stay as they are.
    Stop,
    /// The host shuts down: every running VM of the library with a policy.
    HostShutdown,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub bundle: VmBundle,
    pub action: HostShutdown,
}

/// The running VMs to treat, in library order.
pub fn targets(bundles: Vec<VmBundle>, kind: StopKind, is_active: &dyn Fn(&VmBundle) -> bool) -> Vec<Target> {
    bundles
        .into_iter()
        .filter(|b| b.config.startup.on_host_shutdown != HostShutdown::Nothing)
        .filter(|b| kind == StopKind::HostShutdown || b.config.startup.autostart)
        .filter(|b| is_active(b))
        .map(|b| Target { action: b.config.startup.on_host_shutdown, bundle: b })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Stopped,
    /// Still running when the budget was spent.
    StillRunning,
    Failed(String),
}

impl Outcome {
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Stopped => "stopped",
            Outcome::StillRunning => "still running",
            Outcome::Failed(_) => "stop failed",
        }
    }
}

/// How VMs are stopped (replaced in tests).
pub trait Control: Send + Sync {
    /// Applies the target's policy; returns when the command is done or `deadline` has passed.
    fn apply(&self, target: &Target, deadline: Instant) -> Result<()>;
    fn is_active(&self, vm: &VmBundle) -> bool;
}

/// How long a VM process may take to exit after its command returned.
const EXIT_GRACE: Duration = Duration::from_secs(15);

/// Applies all policies at once and waits up to `budget`. `tick` is called
/// about every `poll` with the number of VMs that are still being stopped.
pub fn run(
    targets: Vec<Target>,
    ctl: Arc<dyn Control>,
    budget: Duration,
    poll: Duration,
    tick: &mut dyn FnMut(usize),
) -> Vec<(Target, Outcome)> {
    let deadline = Instant::now() + budget;
    let (tx, rx) = channel();
    for (i, t) in targets.iter().cloned().enumerate() {
        let (ctl, tx, tx_failed) = (ctl.clone(), tx.clone(), tx.clone());
        let spawned = std::thread::Builder::new().name("vm-stop".into()).spawn(move || {
            let applied = ctl.apply(&t, deadline);
            // The command may end with an error because the VM process is
            // already gone (it exits while answering): look at the VM.
            let grace = Instant::now() + EXIT_GRACE.min(deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(2));
            while ctl.is_active(&t.bundle) && Instant::now() < grace {
                std::thread::sleep(Duration::from_millis(100));
            }
            let outcome = if !ctl.is_active(&t.bundle) {
                Outcome::Stopped
            } else {
                match applied {
                    Err(e) => Outcome::Failed(format!("{e:#}")),
                    Ok(()) => Outcome::StillRunning,
                }
            };
            let _ = tx.send((i, outcome));
        });
        if spawned.is_err() {
            let _ = tx_failed.send((i, Outcome::Failed("cannot start a thread".into())));
        }
    }
    drop(tx);
    let mut done: Vec<Option<Outcome>> = vec![None; targets.len()];
    let mut left = targets.len();
    // A little more than the budget, so that the threads' own deadline fires first.
    let hard = deadline + EXIT_GRACE + Duration::from_secs(2);
    while left > 0 {
        tick(left);
        let wait = poll.min(hard.saturating_duration_since(Instant::now()));
        match rx.recv_timeout(wait) {
            Ok((i, o)) => {
                if done[i].replace(o).is_none() {
                    left -= 1;
                }
            }
            Err(RecvTimeoutError::Timeout) if Instant::now() < hard => {}
            Err(_) => break,
        }
    }
    targets.into_iter().zip(done).map(|(t, o)| (t, o.unwrap_or(Outcome::StillRunning))).collect()
}

/// The real thing: the policy runs inside the VM process (`vc-host-shutdown`
/// monitor command, the same code that serves a Windows sign-out); VMs of
/// other backends get an ACPI shutdown.
pub struct RealControl;

impl Control for RealControl {
    fn apply(&self, t: &Target, deadline: Instant) -> Result<()> {
        let Some(info) = runtime::load(&t.bundle) else { return Ok(()) };
        let left = |min: Duration| deadline.saturating_duration_since(Instant::now()).max(min);
        if info.backend == BackendKind::Native {
            let mut m = Monitor::connect(&info, Channel::Monitor, Duration::from_secs(5)).context("connect to the VM process")?;
            m.set_timeout(left(Duration::from_secs(5)))?;
            m.execute("vc-host-shutdown", Some(json!({ "action": t.action.id() }))).map(drop)
        } else {
            runtime::shutdown(&t.bundle)?;
            while self.is_active(&t.bundle) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(())
        }
    }

    fn is_active(&self, vm: &VmBundle) -> bool {
        runtime::state(vm).is_active()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use vc_core::config::{OsType, VmConfig};

    fn vm(name: &str, autostart: bool, policy: HostShutdown) -> VmBundle {
        let mut cfg = VmConfig::new(name, OsType::Linux);
        cfg.startup.autostart = autostart;
        cfg.startup.on_host_shutdown = policy;
        VmBundle { root: PathBuf::from(name), config: cfg }
    }

    #[test]
    fn target_selection_by_policy_and_kind() {
        let all = || {
            vec![
                vm("auto-save", true, HostShutdown::Save),
                vm("auto-nothing", true, HostShutdown::Nothing),
                vm("manual-shutdown", false, HostShutdown::Shutdown),
                vm("stopped", true, HostShutdown::Shutdown),
            ]
        };
        let active = |b: &VmBundle| b.config.name != "stopped";
        let names = |kind| targets(all(), kind, &active).into_iter().map(|t| (t.bundle.config.name, t.action)).collect::<Vec<_>>();
        assert_eq!(names(StopKind::Stop), [("auto-save".to_string(), HostShutdown::Save)]);
        assert_eq!(
            names(StopKind::HostShutdown),
            [("auto-save".to_string(), HostShutdown::Save), ("manual-shutdown".to_string(), HostShutdown::Shutdown)]
        );
    }

    /// Every VM takes the time given; "stuck" never stops.
    struct Fake {
        running: Mutex<HashMap<String, bool>>,
        applied: Mutex<Vec<(String, HostShutdown)>>,
        times: HashMap<&'static str, Duration>,
    }

    impl Control for Fake {
        fn apply(&self, t: &Target, _deadline: Instant) -> Result<()> {
            let n = t.bundle.config.name.clone();
            self.applied.lock().unwrap().push((n.clone(), t.action));
            if n == "broken" {
                anyhow::bail!("no monitor");
            }
            std::thread::sleep(self.times.get(n.as_str()).copied().unwrap_or_default());
            if n != "stuck" {
                self.running.lock().unwrap().insert(n, false);
            }
            Ok(())
        }
        fn is_active(&self, vm: &VmBundle) -> bool {
            *self.running.lock().unwrap().get(&vm.config.name).unwrap_or(&true)
        }
    }

    #[test]
    fn policies_run_in_parallel_and_the_wait_is_bounded() {
        let ctl = Arc::new(Fake {
            running: Mutex::default(),
            applied: Mutex::default(),
            times: HashMap::from([("a", Duration::from_millis(300)), ("b", Duration::from_millis(300))]),
        });
        let ts = vec![
            Target { bundle: vm("a", true, HostShutdown::Save), action: HostShutdown::Save },
            Target { bundle: vm("b", true, HostShutdown::Shutdown), action: HostShutdown::Shutdown },
            Target { bundle: vm("stuck", true, HostShutdown::Shutdown), action: HostShutdown::Shutdown },
            Target { bundle: vm("broken", true, HostShutdown::Save), action: HostShutdown::Save },
        ];
        let mut ticks = 0;
        let t0 = Instant::now();
        let r = run(ts, ctl.clone(), Duration::from_millis(500), Duration::from_millis(50), &mut |_| ticks += 1);
        let took = t0.elapsed();
        let out: HashMap<_, _> = r.iter().map(|(t, o)| (t.bundle.config.name.as_str(), o.clone())).collect();
        assert_eq!(out["a"], Outcome::Stopped);
        assert_eq!(out["b"], Outcome::Stopped);
        assert_eq!(out["stuck"], Outcome::StillRunning);
        assert!(matches!(out["broken"], Outcome::Failed(_)));
        assert!(ticks > 0);
        // Sequential handling would need 600 ms before "stuck" even starts; the stuck VM is
        // given up after the budget plus the exit grace, never waited for forever.
        assert!(took < EXIT_GRACE + Duration::from_secs(5), "{took:?}");
        let applied = ctl.applied.lock().unwrap();
        assert!(applied.contains(&("a".to_string(), HostShutdown::Save)));
        assert!(applied.contains(&("b".to_string(), HostShutdown::Shutdown)));
    }

    #[test]
    fn nothing_to_do_returns_at_once() {
        let ctl = Arc::new(Fake { running: Mutex::default(), applied: Mutex::default(), times: HashMap::new() });
        let r = run(Vec::new(), ctl, Duration::from_secs(60), Duration::from_millis(50), &mut |_| {});
        assert!(r.is_empty());
    }
}
