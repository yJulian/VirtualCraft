//! Starting the autostart VMs: one implementation for `virtualcraft-cli
//! autostart` (sign-in entry) and for the service.
//!
//! The order and the delays come from [`vc_core::autostart::plan`]. A VM that
//! cannot be started unattended is skipped with a reason instead of being
//! tried: a VM whose encrypted TPM state needs a passphrase is never started
//! (and so never with a fresh TPM, which would lose the guest's keys).

use std::time::Duration;

use anyhow::Result;
use vc_backends::Backends;
use vc_core::tpmkey::{self, Status};
use vc_core::{autostart, runtime, BackendKind, VmBundle};

/// One VM of the plan.
#[derive(Debug, Clone)]
pub struct Step {
    pub bundle: VmBundle,
    /// Wait this long before starting it.
    pub delay: Duration,
    /// Why it is not started, if it is not.
    pub skip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Started { backend: BackendKind, warning: Option<String> },
    AlreadyRunning,
    Skipped(String),
    Failed(String),
    /// The plan was cancelled before this VM.
    NotReached,
}

impl Outcome {
    /// Short word for the status file and `service status`.
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Started { .. } => "started",
            Outcome::AlreadyRunning => "already running",
            Outcome::Skipped(_) => "skipped",
            Outcome::Failed(_) => "failed",
            Outcome::NotReached => "not reached",
        }
    }

    pub fn detail(&self) -> Option<String> {
        match self {
            Outcome::Started { warning, .. } => warning.clone(),
            Outcome::Skipped(s) | Outcome::Failed(s) => Some(s.clone()),
            Outcome::AlreadyRunning | Outcome::NotReached => None,
        }
    }
}

/// Why nobody can start this VM unattended, if so.
fn unattended_problem(vm: &VmBundle, tpm: &dyn Fn(&VmBundle) -> Result<Status>) -> Option<String> {
    if !vm.config.hardware.tpm {
        return None;
    }
    match tpm(vm) {
        Ok(Status::Encrypted { os_store: false, .. }) => Some(
            "its encrypted TPM state needs a passphrase that nobody can enter at boot; unlock it on the account that runs \
             the service (virtualcraft-cli tpm remember) or start the VM by hand"
                .into(),
        ),
        Ok(Status::Interrupted) => Some("encrypting or decrypting its TPM state was interrupted; run `virtualcraft-cli tpm encrypt|decrypt` again".into()),
        Ok(_) => None,
        Err(e) => Some(format!("its TPM key file cannot be read: {e:#}")),
    }
}

/// The plan for `bundles` (order and delays as for the sign-in autostart).
pub fn build(bundles: Vec<VmBundle>) -> Vec<Step> {
    build_with(bundles, &|vm| tpmkey::status(vm))
}

pub fn build_with(bundles: Vec<VmBundle>, tpm: &dyn Fn(&VmBundle) -> Result<Status>) -> Vec<Step> {
    autostart::plan(bundles)
        .into_iter()
        .map(|b| Step {
            delay: Duration::from_secs(u64::from(b.config.startup.delay_secs)),
            skip: unattended_problem(&b, tpm),
            bundle: b,
        })
        .collect()
}

/// What the plan needs from the outside (replaced in tests).
pub trait Starter {
    fn is_active(&self, vm: &VmBundle) -> bool;
    fn start(&self, vm: &VmBundle) -> Result<(BackendKind, Option<String>)>;
}

pub struct RealStarter<'a>(pub &'a Backends);

impl Starter for RealStarter<'_> {
    fn is_active(&self, vm: &VmBundle) -> bool {
        runtime::state(vm).is_active()
    }

    fn start(&self, vm: &VmBundle) -> Result<(BackendKind, Option<String>)> {
        self.0.start_noted(vm, None)
    }
}

/// Runs the plan. `wait` sleeps for the given time and returns `false` if the
/// plan is to be cancelled; `report` is told about every step as it is done
/// (and about all remaining steps as [`Outcome::NotReached`] after a cancel).
/// One VM failing does not keep the others from starting.
pub fn run(steps: &[Step], starter: &dyn Starter, wait: &mut dyn FnMut(Duration) -> bool, report: &mut dyn FnMut(&Step, &Outcome)) {
    let mut cancelled = false;
    for step in steps {
        if cancelled {
            report(step, &Outcome::NotReached);
            continue;
        }
        let outcome = if let Some(why) = &step.skip {
            Outcome::Skipped(why.clone())
        } else if starter.is_active(&step.bundle) {
            Outcome::AlreadyRunning
        } else if !step.delay.is_zero() && !wait(step.delay) {
            cancelled = true;
            Outcome::NotReached
        } else if starter.is_active(&step.bundle) {
            // Somebody else started it during the delay.
            Outcome::AlreadyRunning
        } else {
            match starter.start(&step.bundle) {
                Ok((backend, warning)) => Outcome::Started { backend, warning },
                Err(e) => Outcome::Failed(format!("{e:#}")),
            }
        };
        report(step, &outcome);
    }
}

/// `virtualcraft-cli autostart`: the plan on the console.
pub fn run_console(lib: &vc_core::Library, backends: &Backends, dry_run: bool) -> Result<()> {
    if !dry_run && super::status::service_running(lib) {
        println!("The VirtualCraft service of this library is running and starts the VMs itself; nothing to do.");
        return Ok(());
    }
    let steps = build(lib.bundles());
    if steps.is_empty() {
        println!("No VM is set to start when you sign in (virtualcraft-cli set <vm> --autostart true).");
    }
    if dry_run {
        for s in &steps {
            let c = &s.bundle.config;
            let note = s.skip.as_ref().map(|w| format!("  [skipped: {w}]")).unwrap_or_default();
            println!("{:>4}  {}  (after {} s){note}", c.startup.order, c.name, s.delay.as_secs());
        }
        return Ok(());
    }
    run(
        &steps,
        &RealStarter(backends),
        &mut |d| {
            std::thread::sleep(d);
            true
        },
        &mut |step, outcome| {
            let name = &step.bundle.config.name;
            match outcome {
                Outcome::Started { backend, warning } => {
                    println!("“{name}” started ({}).", backend.label());
                    if let Some(w) = warning {
                        eprintln!("{w}");
                    }
                }
                Outcome::AlreadyRunning => println!("“{name}” is already running."),
                Outcome::Skipped(why) => eprintln!("“{name}” is skipped: {why}"),
                Outcome::Failed(e) => eprintln!("“{name}” could not be started: {e}"),
                Outcome::NotReached => {}
            }
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use vc_core::config::{OsType, VmConfig};

    fn vm(name: &str, order: i32, delay: u32, tpm: bool) -> VmBundle {
        let mut cfg = VmConfig::new(name, OsType::Linux);
        cfg.startup.autostart = true;
        cfg.startup.order = order;
        cfg.startup.delay_secs = delay;
        cfg.hardware.tpm = tpm;
        VmBundle { root: PathBuf::from(name), config: cfg }
    }

    #[derive(Default)]
    struct Fake {
        running: RefCell<Vec<String>>,
        fail: Vec<String>,
        started: RefCell<Vec<String>>,
    }

    impl Starter for Fake {
        fn is_active(&self, vm: &VmBundle) -> bool {
            self.running.borrow().contains(&vm.config.name)
        }
        fn start(&self, vm: &VmBundle) -> Result<(BackendKind, Option<String>)> {
            let n = vm.config.name.clone();
            if self.fail.contains(&n) {
                anyhow::bail!("boom");
            }
            self.started.borrow_mut().push(n);
            Ok((BackendKind::Native, None))
        }
    }

    fn tpm_status(s: Status) -> impl Fn(&VmBundle) -> Result<Status> {
        move |_| Ok(s.clone())
    }

    #[test]
    fn passphrase_only_tpm_vms_are_skipped_and_never_started() {
        let steps = build_with(vec![vm("a", 0, 0, true), vm("b", 1, 0, false)], &tpm_status(Status::Encrypted { passphrase: true, os_store: false }));
        assert!(steps[0].skip.as_deref().unwrap().contains("passphrase"));
        assert!(steps[1].skip.is_none(), "a VM without TPM is not affected");
        let f = Fake::default();
        let mut out = Vec::new();
        run(&steps, &f, &mut |_| true, &mut |s, o| out.push((s.bundle.config.name.clone(), o.clone())));
        assert_eq!(*f.started.borrow(), ["b"]);
        assert!(matches!(out[0].1, Outcome::Skipped(_)));
    }

    #[test]
    fn account_bound_and_plain_tpm_start() {
        for s in [Status::Plain, Status::Encrypted { passphrase: true, os_store: true }] {
            let steps = build_with(vec![vm("a", 0, 0, true)], &tpm_status(s));
            assert!(steps[0].skip.is_none());
        }
        let steps = build_with(vec![vm("a", 0, 0, true)], &tpm_status(Status::Interrupted));
        assert!(steps[0].skip.is_some());
        let steps = build_with(vec![vm("a", 0, 0, true)], &|_| anyhow::bail!("unreadable"));
        assert!(steps[0].skip.as_deref().unwrap().contains("unreadable"));
    }

    #[test]
    fn order_delays_and_failures() {
        let steps = build_with(vec![vm("zeta", 0, 5, false), vm("alpha", 0, 2, false), vm("first", -1, 0, false), vm("bad", 3, 1, false)], &tpm_status(Status::Plain));
        let f = Fake { fail: vec!["bad".into()], ..Default::default() };
        let mut waits = Vec::new();
        let mut out = Vec::new();
        run(&steps, &f, &mut |d| { waits.push(d.as_secs()); true }, &mut |s, o| out.push((s.bundle.config.name.clone(), o.word())));
        assert_eq!(*f.started.borrow(), ["first", "alpha", "zeta"]);
        assert_eq!(waits, [2, 5, 1], "delays of the VMs that are started, in order");
        assert_eq!(out.last().unwrap(), &("bad".to_string(), "failed"));
    }

    #[test]
    fn running_vms_are_not_started_twice() {
        let steps = build_with(vec![vm("a", 0, 7, false)], &tpm_status(Status::Plain));
        let f = Fake { running: RefCell::new(vec!["a".into()]), ..Default::default() };
        let mut waits = 0;
        let mut out = Vec::new();
        run(&steps, &f, &mut |_| { waits += 1; true }, &mut |_, o| out.push(o.clone()));
        assert!(f.started.borrow().is_empty());
        assert_eq!(waits, 0, "no need to wait for a VM that runs");
        assert_eq!(out, [Outcome::AlreadyRunning]);
    }

    #[test]
    fn a_vm_started_during_the_delay_is_not_started_again() {
        let steps = build_with(vec![vm("a", 0, 3, false)], &tpm_status(Status::Plain));
        let f = Fake::default();
        let mut out = Vec::new();
        run(&steps, &f, &mut |_| { f.running.borrow_mut().push("a".into()); true }, &mut |_, o| out.push(o.clone()));
        assert!(f.started.borrow().is_empty());
        assert_eq!(out, [Outcome::AlreadyRunning]);
    }

    #[test]
    fn cancel_leaves_the_rest_unstarted() {
        let steps = build_with(vec![vm("a", 0, 1, false), vm("b", 1, 0, false), vm("c", 2, 0, false)], &tpm_status(Status::Plain));
        let f = Fake::default();
        let mut out = Vec::new();
        run(&steps, &f, &mut |_| false, &mut |s, o| out.push((s.bundle.config.name.clone(), o.clone())));
        assert!(f.started.borrow().is_empty());
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|(_, o)| *o == Outcome::NotReached));
    }
}
