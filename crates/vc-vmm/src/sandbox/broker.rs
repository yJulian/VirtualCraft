//! The supervisor's end: what the confined VM process may ask for.
//!
//! The process has no rights of its own to most files (Windows) or to files
//! that were added after its start (Linux). It asks here; the answer is an
//! open file or an error. Everything that reaches this module comes from a
//! process that may be under the control of a guest.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use vc_core::config::NetworkMode;
use vc_core::snapshot::{self, SnapshotTree};
use vc_core::VmBundle;

#[cfg(windows)]
use super::policy::Scope;
use super::policy::{same, Access, Policy, Rule};
use super::sys;
use crate::netswitch::NetId;

/// Longer messages are refused (a snapshot tree is the biggest).
pub const MAX_MESSAGE: usize = 8 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    /// The first message: whether the process can do its job under the
    /// restrictions it was started with. Answered with a [`Setup`].
    Hello { usable: std::result::Result<(), String> },
    /// Opens a file; the answer carries it.
    Open(sys::OpenRequest),
    Rename { from: PathBuf, to: PathBuf, replace: bool },
    /// The unattended installation is over: forget and delete its disc.
    SetupDone,
    /// Replaces `snapshots.toml`.
    SaveSnapshots(String),
    /// Starts the switch of the VM's named network.
    StartSwitch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Setup {
    pub policy: Policy,
    /// What the supervisor already did.
    pub layers: Vec<super::Layer>,
    /// Why not all restrictions apply.
    pub reduced: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    /// Error text; empty on success.
    pub error: String,
    /// Operating system error code, if there is one.
    pub code: i32,
    /// `Open` found the file (instead of creating it).
    pub existed: bool,
    /// Windows: the opened handle, valid in the asking process.
    pub handle: u64,
    pub setup: Option<Setup>,
    /// Linux: the opened file, passed next to the message.
    #[cfg(unix)]
    #[serde(skip)]
    pub fd: Option<std::os::fd::OwnedFd>,
}

impl Reply {
    pub fn failed(e: &std::io::Error) -> Reply {
        Reply { error: e.to_string(), code: e.raw_os_error().unwrap_or(0), ..Default::default() }
    }
}

/// Modification time and size, to notice that a file was replaced.
type Stamp = Option<(SystemTime, u64)>;

fn stamp(path: &Path) -> Stamp {
    std::fs::metadata(path).ok().and_then(|m| Some((m.modified().ok()?, m.len())))
}

struct Rules {
    policy: Policy,
    config: Stamp,
    dropped: Vec<Rule>,
    drop_list: Stamp,
}

pub struct Broker {
    root: PathBuf,
    ports: Vec<u16>,
    rules: Mutex<Rules>,
}

impl Broker {
    pub fn new(vm: &VmBundle, ports: &[u16]) -> Result<Broker> {
        // The VM process cannot create them, and rules need them to exist.
        for dir in [vm.disks_dir(), vm.nvram_dir(), vm.snapshots_dir(), vm.runtime_dir()] {
            std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        }
        let config = stamp(&vm.config_path());
        Ok(Broker {
            root: vm.root.clone(),
            ports: ports.to_vec(),
            rules: Mutex::new(Rules { policy: Policy::for_vm(vm, ports), config, dropped: Vec::new(), drop_list: None }),
        })
    }

    pub fn policy(&self) -> Policy {
        self.rules.lock().unwrap().policy.clone()
    }

    /// Whether the VM process may access the canonical path. On a miss the
    /// rules are made again if the user changed the VM or dropped files.
    pub fn allows(&self, path: &Path, access: Access) -> bool {
        // Keys for this VM and, in a shared folder with bundles, for others.
        if in_control_dir(path) {
            return false;
        }
        // Other programs end the process and use the ports named there.
        if access == Access::Write && self.is_runtime_info(path) {
            return false;
        }
        let mut r = self.rules.lock().unwrap();
        let hit = |r: &Rules| r.policy.allows(path, access) || r.dropped.iter().any(|d| d.covers(path, access));
        let drop_list = stamp(&vc_core::runtime::drop_list_path(&self.root));
        if drop_list != r.drop_list {
            r.dropped = Policy::dropped(&self.root);
            r.drop_list = drop_list;
        }
        if hit(&r) {
            return true;
        }
        let config = stamp(&self.root.join(vc_core::bundle::CONFIG_FILE));
        if config == r.config {
            return false;
        }
        if let Ok(vm) = VmBundle::open(&self.root) {
            r.policy = Policy::for_vm(&vm, &self.ports);
            r.config = config;
        }
        hit(&r)
    }

    fn is_runtime_info(&self, path: &Path) -> bool {
        let info = self.root.join(vc_core::bundle::RUNTIME_DIR).join(vc_core::runtime::RUNTIME_FILE);
        // The name may be a short one ("RUNTIM~1.JSO").
        let path = path.canonicalize().unwrap_or_else(|_| path.into());
        info.parent().and_then(|d| d.canonicalize().ok()).is_some_and(|d| same(&d.join(vc_core::runtime::RUNTIME_FILE), &path))
    }

    /// Whether the canonical path lies in the bundle.
    #[cfg(windows)]
    pub fn in_bundle(&self, path: &Path) -> bool {
        self.root.canonicalize().is_ok_and(|r| super::policy::below(&r, path))
    }

    /// Whether the path may be deleted or renamed: what the rules name
    /// itself stays where it is.
    #[cfg(windows)]
    pub fn movable(&self, path: &Path) -> bool {
        let r = self.rules.lock().unwrap();
        let rules = &r.policy.rules;
        !rules.iter().any(|r| r.scope == Scope::Tree && same(&r.path, path))
            && rules.iter().any(|r| r.scope != Scope::File && r.covers(path, Access::Write))
    }

    /// Everything but `Hello` and `Open`, which the platform code answers.
    pub fn handle(&self, request: Request) -> Reply {
        let result = match request {
            Request::Rename { from, to, replace } => {
                return sys::rename(self, &from, &to, replace).map_or_else(|e| Reply::failed(&e), |()| Reply::default())
            }
            Request::SetupDone => self.setup_done(),
            Request::SaveSnapshots(text) => self.save_snapshots(&text),
            Request::StartSwitch => self.start_switch(),
            Request::Hello { .. } | Request::Open(_) => Err(anyhow::anyhow!("unexpected request")),
        };
        match result {
            Ok(()) => Reply::default(),
            Err(e) => Reply {
                code: e.downcast_ref::<std::io::Error>().and_then(|e| e.raw_os_error()).unwrap_or(0),
                error: format!("{e:#}"),
                ..Default::default()
            },
        }
    }

    fn setup_done(&self) -> Result<()> {
        let mut vm = VmBundle::open(&self.root)?;
        let Some(removal) = vc_core::unattend::take_setup_disc(&mut vm.config) else { return Ok(()) };
        vm.save()?;
        let file = vm.resolve(&removal.file);
        std::fs::remove_file(&file).with_context(|| format!("delete {}", file.display()))
    }

    fn save_snapshots(&self, text: &str) -> Result<()> {
        let vm = VmBundle::open(&self.root)?;
        let new: SnapshotTree = toml::from_str(text).context("snapshots.toml")?;
        check_snapshots(&vm, &snapshot::load(&vm)?, &new)?;
        snapshot::save(&vm, &new)
    }

    fn start_switch(&self) -> Result<()> {
        let net = VmBundle::open(&self.root)?.config.network;
        let host_only = match net.mode {
            NetworkMode::Internal => false,
            NetworkMode::HostOnly => true,
            _ => bail!("the VM is on no named network"),
        };
        sys::spawn_switch(&NetId::new(net.name.as_deref().unwrap_or_default(), host_only))
    }
}

/// Whether the path is or lies in a bundle's folder for clients.
fn in_control_dir(path: &Path) -> bool {
    let long = path.canonicalize();
    let path = long.as_deref().unwrap_or(path);
    path.components().any(|c| c.as_os_str().eq_ignore_ascii_case(vc_core::bundle::CONTROL_DIR))
}

/// Other programs follow the paths in `snapshots.toml` with the user's full
/// rights (deleting or restoring a snapshot), so a VM process may only
/// record files of the bundle, and nothing about linked clones.
fn check_snapshots(vm: &VmBundle, old: &SnapshotTree, new: &SnapshotTree) -> Result<()> {
    let inside = |p: &Path| p.components().all(|c| matches!(c, std::path::Component::Normal(_)));
    for s in &new.snapshots {
        let before = old.get(s.id);
        if before.is_some_and(|b| b.disks == s.disks && b.state == s.state && b.nvram == s.nvram && b.tpm == s.tpm && b.dependents == s.dependents) {
            continue;
        }
        ensure!(before.is_none() && s.dependents.is_empty(), "existing snapshots cannot be changed by the VM process");
        let disks = s.disks.iter().flat_map(|d| [&d.disk, &d.layer]);
        for path in disks.chain(&s.state).chain(&s.nvram).chain(&s.tpm) {
            ensure!(inside(path), "snapshot file {} is not in the bundle", path.display());
            ensure!(path.components().count() > 1 || vm.config.disks.iter().any(|d| layer_of(&d.file, path)), "{} is no snapshot file", path.display());
        }
    }
    let kept = |id| new.get(id).is_some();
    ensure!(old.snapshots.iter().all(|s| kept(s.id)), "the VM process cannot delete snapshots");
    Ok(())
}

/// Whether `path` is the disk `file` or one of its frozen layers.
fn layer_of(file: &Path, path: &Path) -> bool {
    let stem = |p: &Path| p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    file.parent() == path.parent() && stem(path).starts_with(&stem(file)) && path.extension() == file.extension()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_core::snapshot::{Snapshot, SnapshotDisk};

    fn snapshot(layer: &str) -> Snapshot {
        Snapshot {
            id: vc_core::VmConfig::new("x", vc_core::OsType::Linux).id,
            name: "s".into(),
            created: chrono::Utc::now(),
            parent: None,
            disks: vec![SnapshotDisk { disk: "disks/disk0.vhdx".into(), layer: layer.into() }],
            nvram: Some("nvram/efivars.1.fd".into()),
            tpm: None,
            state: Some("snapshots/1.vmstate".into()),
            dependents: Vec::new(),
            auto: false,
        }
    }

    #[test]
    fn snapshots_from_the_vm_process_are_checked() {
        let vm = VmBundle { root: "/vm".into(), config: vc_core::VmConfig::new("x", vc_core::OsType::Linux) };
        let tree = |s: &[Snapshot]| SnapshotTree { current: None, resume: None, snapshots: s.to_vec() };
        let first = snapshot("disks/disk0.1.vhdx");
        let ok = |old: &[Snapshot], new: &[Snapshot]| check_snapshots(&vm, &tree(old), &tree(new)).is_ok();
        assert!(ok(&[], &[first.clone()]));
        let mut marked = first.clone();
        marked.auto = true;
        assert!(ok(&[first.clone()], &[marked, snapshot("disks/disk0.2.vhdx")]));
        // A file elsewhere, a changed or a removed snapshot.
        let outside = if cfg!(windows) { r"C:\Users\x\file" } else { "/home/x/file" };
        for bad in ["../../secret", outside, "vm.toml"] {
            assert!(!ok(&[], &[snapshot(bad)]), "{bad}");
        }
        let mut changed = first.clone();
        changed.state = Some("disks/disk0.vhdx".into());
        assert!(!ok(&[first.clone()], &[changed]) && !ok(&[first], &[]));
    }
}
