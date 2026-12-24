//! What a VM process may touch on the host, derived from `vm.toml`.
//!
//! The rules are made by the supervisor, which the guest cannot reach, and
//! only from data the confined process cannot write: `vm.toml` and the list
//! of dropped files. The one exception are the parent locators inside the
//! VHDX files; a parent only counts if it is a VHDX image that the child's
//! linkage really belongs to.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use vc_core::config::{Firmware, NetworkMode, SandboxMode};
use vc_core::{runtime, DiskFormat, Library, VmBundle};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Access {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    /// Exactly this file.
    File,
    /// This folder and everything below it.
    Tree,
    /// The VHDX files of this folder that start with the name: a disk and
    /// its snapshot layers.
    Layers(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Canonical path.
    pub path: PathBuf,
    pub scope: Scope,
    pub access: Access,
}

impl Rule {
    pub fn covers(&self, path: &Path, access: Access) -> bool {
        if access > self.access {
            return false;
        }
        match &self.scope {
            Scope::File => same(&self.path, path),
            Scope::Tree => below(&self.path, path),
            Scope::Layers(stem) => {
                path.parent().is_some_and(|p| same(p, &self.path))
                    && path.file_name().is_some_and(|n| {
                        let (n, stem) = (n.to_string_lossy().to_lowercase(), stem.to_lowercase());
                        n.starts_with(&stem) && n.ends_with(".vhdx")
                    })
            }
        }
    }
}

fn component(c: Component) -> String {
    let s = c.as_os_str().to_string_lossy();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s.into_owned()
    }
}

/// Whether `path` is `root` or lies below it. Both are canonical; anything
/// with `..` in it is not and never matches.
pub(super) fn below(root: &Path, path: &Path) -> bool {
    let mut p = path.components();
    let odd = |c: &Component| matches!(c, Component::ParentDir | Component::CurDir);
    !path.components().any(|c| odd(&c)) && root.components().all(|r| p.next().is_some_and(|c| component(c) == component(r)))
}

pub(super) fn same(a: &Path, b: &Path) -> bool {
    a.components().count() == b.components().count() && below(a, b)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    pub mode: SandboxMode,
    pub rules: Vec<Rule>,
    /// TCP ports the VM process listens on.
    pub tcp_listen: Vec<u16>,
    /// Whether it opens TCP connections at all (NAT).
    pub tcp_connect: bool,
    /// Folder of the CA for the TPM's certificates.
    pub ek_ca: Option<PathBuf>,
    /// Why something is wider than usual, for the log.
    pub notes: Vec<String>,
}

impl Policy {
    /// `ports`: what the process listens on for the host (monitor, console, VNC).
    pub fn for_vm(vm: &VmBundle, ports: &[u16]) -> Policy {
        let cfg = &vm.config;
        let net = &cfg.network;
        let nat = net.mode == NetworkMode::User;
        let mut p = Policy {
            mode: cfg.sandbox,
            tcp_listen: ports.to_vec(),
            // The host's end of a host-only network connects to 10.x.y.1 = the host.
            tcp_connect: nat || net.mode == NetworkMode::HostOnly,
            ..Default::default()
        };
        p.tcp_listen.extend(net.forwards.iter().filter(|_| p.tcp_connect).map(|f| f.host_port));

        // `vm.toml` decides what the next start may touch, so the bundle
        // itself is read-only; the supervisor writes the files in it.
        p.tree(&vm.root, Access::Read);
        for dir in [vm.disks_dir(), vm.nvram_dir(), vm.snapshots_dir(), vm.runtime_dir()] {
            p.tree(&dir, Access::Write);
        }
        for d in &cfg.disks {
            let file = vm.resolve(&d.file);
            let writable = !d.readonly && !d.cdrom;
            p.disk(vm, &file, writable);
            if d.format == DiskFormat::Vhdx {
                let mut child = file;
                // `parent_of` opens the image and checks its whole chain.
                while let Ok(Some(parent)) = vc_disk::vhdx::parent_of(&child) {
                    p.file(&parent, Access::Read);
                    child = parent;
                }
            }
        }
        for file in [&cfg.boot.iso, &cfg.boot.kernel, &cfg.boot.initrd].into_iter().flatten() {
            p.file(&vm.resolve(file), Access::Read);
        }
        for s in &cfg.shares {
            p.tree(&s.path, if s.readonly { Access::Read } else { Access::Write });
        }
        if cfg.boot.kernel.is_none() {
            for file in crate::firmware::files(cfg.hardware.firmware == Firmware::Bios) {
                p.file(&file, Access::Read);
            }
        }
        if cfg.hardware.tpm {
            if let Ok(lib) = Library::open_default() {
                // The process may read the CA, not create it.
                match vc_tpm::EkCa::load_or_create(lib.base_dir()) {
                    Ok(_) => {
                        p.file(&lib.base_dir().join(vc_tpm::CA_FILE), Access::Read);
                        p.ek_ca = Some(lib.base_dir().to_path_buf());
                    }
                    Err(e) => p.notes.push(format!("no EK certificates: {e:#}")),
                }
            }
        }
        p
    }

    /// The files being dropped into the guest (see `runtime::DropLink`).
    pub fn dropped(vm_root: &Path) -> Vec<Rule> {
        let mut p = Policy::default();
        for path in runtime::dropped_files(vm_root) {
            if path.is_dir() {
                p.tree(&path, Access::Read);
            } else {
                p.file(&path, Access::Read);
            }
        }
        p.rules
    }

    fn disk(&mut self, vm: &VmBundle, file: &Path, writable: bool) {
        if !writable {
            return self.file(file, Access::Read);
        }
        self.file(file, Access::Write);
        // Live snapshots rename the disk and create a new one next to it.
        let (Some(dir), Some(stem)) = (file.parent(), file.file_stem()) else { return };
        if !vm.contains(file) {
            return;
        }
        if dir != vm.root {
            self.tree(dir, Access::Write);
        } else if cfg!(windows) {
            if let Ok(path) = dir.canonicalize() {
                self.rules.push(Rule { path, scope: Scope::Layers(stem.to_string_lossy().into_owned()), access: Access::Write });
            }
        } else {
            self.tree(dir, Access::Write);
            self.notes.push(format!(
                "{} lies directly in the bundle, so the VM process can also write vm.toml; move the disk to disks/ to prevent that",
                file.display()
            ));
        }
    }

    // Files that do not exist are left out: whoever needs them reports that.

    fn file(&mut self, path: &Path, access: Access) {
        if let Ok(path) = path.canonicalize() {
            self.push(Rule { path, scope: Scope::File, access });
        }
    }

    fn tree(&mut self, path: &Path, access: Access) {
        if let Ok(path) = path.canonicalize() {
            self.push(Rule { path, scope: Scope::Tree, access });
        }
    }

    fn push(&mut self, rule: Rule) {
        if !self.rules.contains(&rule) {
            self.rules.push(rule);
        }
    }

    pub fn allows(&self, path: &Path, access: Access) -> bool {
        self.rules.iter().any(|r| r.covers(path, access))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(p: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) { format!(r"\\?\C:{}", p.replace('/', r"\")) } else { p.to_string() })
    }

    #[test]
    fn rules_cover_what_they_say() {
        let rule = |path: &str, scope, access| Rule { path: abs(path), scope, access };
        let tree = rule("/vm/a", Scope::Tree, Access::Read);
        assert!(tree.covers(&abs("/vm/a"), Access::Read) && tree.covers(&abs("/vm/a/b/c"), Access::Read));
        assert!(!tree.covers(&abs("/vm/a/b"), Access::Write));
        for other in ["/vm/ab", "/vm", "/", "/vm/b/a"] {
            assert!(!tree.covers(&abs(other), Access::Read), "{other}");
        }
        assert!(!tree.covers(&tree.path.join("..").join("b"), Access::Read));
        let file = rule("/vm/disk.img", Scope::File, Access::Write);
        assert!(file.covers(&abs("/vm/disk.img"), Access::Read) && !file.covers(&abs("/vm/disk.img/x"), Access::Read));
        let layers = rule("/vm", Scope::Layers("disk0".into()), Access::Write);
        assert!(layers.covers(&abs("/vm/disk0.1a2b.vhdx"), Access::Write));
        for other in ["/vm/vm.toml", "/vm/disk1.vhdx", "/vm/x/disk0.vhdx"] {
            assert!(!layers.covers(&abs(other), Access::Write), "{other}");
        }
        assert_eq!(tree.covers(&abs("/VM/A/x"), Access::Read), cfg!(windows));
    }

    #[test]
    fn vm_policy() {
        let tmp = std::env::temp_dir().join(format!("vc-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("share")).unwrap();
        for f in ["cd.iso", "other.iso", "secret.txt"] {
            std::fs::write(tmp.join(f), b"x").unwrap();
        }
        let mut cfg = vc_core::VmConfig::new("p", vc_core::OsType::Linux);
        cfg.boot.iso = Some(tmp.join("cd.iso"));
        cfg.shares.push(vc_core::SharedFolder { tag: "s".into(), path: tmp.join("share"), readonly: true });
        cfg.network.mode = NetworkMode::None;
        let vm = VmBundle::create(&tmp, cfg).unwrap();
        // A linked clone: its base disk lies outside the bundle.
        let base = tmp.join("base.vhdx");
        vc_disk::vhdx::create_dynamic(&base, 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        vc_disk::vhdx::create_differencing(&vm.root.join("disks/disk0.vhdx"), &base).unwrap();
        let mut vm = vm;
        vm.config.disks.push(vc_core::Disk {
            file: "disks/disk0.vhdx".into(),
            format: DiskFormat::Vhdx,
            interface: vc_core::DiskInterface::Virtio,
            readonly: false,
            cdrom: false,
            limit: Default::default(),
        });
        let p = Policy::for_vm(&vm, &[1234]);
        let ok = |path: &Path, access| p.allows(&path.canonicalize().unwrap(), access);
        let root = &vm.root;
        assert!(ok(&root.join("vm.toml"), Access::Read) && !ok(&root.join("vm.toml"), Access::Write));
        assert!(ok(&root.join("disks/disk0.vhdx"), Access::Write));
        assert!(ok(&base, Access::Read) && !ok(&base, Access::Write), "the base of a linked clone is read-only");
        assert!(ok(&tmp.join("cd.iso"), Access::Read) && !ok(&tmp.join("cd.iso"), Access::Write));
        assert!(ok(&tmp.join("share"), Access::Read) && !ok(&tmp.join("share"), Access::Write));
        assert!(!ok(&tmp.join("other.iso"), Access::Read) && !ok(&tmp.join("secret.txt"), Access::Read));
        assert_eq!((p.tcp_listen.as_slice(), p.tcp_connect), ([1234].as_slice(), false));

        assert!(Policy::dropped(root).is_empty());
        runtime::set_dropped_files(root, &[tmp.join("secret.txt")]).unwrap();
        let d = Policy::dropped(root);
        assert!(d.len() == 1 && d[0].covers(&tmp.join("secret.txt").canonicalize().unwrap(), Access::Read));
        std::fs::remove_dir_all(tmp).unwrap();
    }
}
