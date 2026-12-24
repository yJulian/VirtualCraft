//! Target: what the supervisor of the sandboxed VMM reads from the confined
//! worker (`sandbox::broker`): the request messages, the snapshot list, file
//! access rules, and the VHDX parent chains the rules are made from.

use std::path::{Component, Path, PathBuf};

use super::Cur;
use crate::sandbox::broker::{Broker, Request};
use crate::sandbox::policy::Access;
use vc_core::{DiskFormat, OsType, VmBundle, VmConfig};

const NAMES: &[&str] = &[
    "disks/disk0.vhdx",
    "disks/disk0.1.vhdx",
    "disks/disk0.2.vhdx",
    "vm.toml",
    "../outside/secret.txt",
    "../vm.toml",
    "/etc/passwd",
    "C:\\Windows\\win.ini",
    "snapshots/1.vmstate",
    "nvram/efivars.fd",
    "disks/../vm.toml",
    "disks/./disk0.vhdx",
    "disks/disk0.vhdx.evil",
    "runtime/runtime.json",
    "a/b/c",
    "",
];

fn name(cur: &mut Cur) -> String {
    if cur.u8() % 4 == 0 {
        let n = cur.below(24);
        cur.bytes(n).iter().map(|b| (b' ' + b % 90) as char).filter(|c| !matches!(c, '"' | '\\')).collect()
    } else {
        cur.pick(NAMES).to_string()
    }
}

fn snapshot_toml(cur: &mut Cur) -> String {
    let mut t = String::new();
    for i in 0..cur.below(4) {
        // A few ids, so that later requests meet earlier snapshots.
        let id = format!("00000000-0000-0000-0000-00000000000{}", cur.below(3) + i % 2);
        t += &format!("[[snapshot]]\nid = \"{id}\"\nname = \"s\"\ncreated = 2024-01-01T00:00:00Z\n");
        if cur.u8() % 3 == 0 {
            t += &format!("parent = \"00000000-0000-0000-0000-00000000000{}\"\n", cur.below(3));
        }
        let disks: Vec<String> = (0..cur.below(3)).map(|_| format!("{{ disk = \"{}\", layer = \"{}\" }}", name(cur), name(cur))).collect();
        t += &format!("disks = [{}]\n", disks.join(", "));
        for key in ["nvram", "tpm", "state"] {
            if cur.u8() % 2 == 0 {
                t += &format!("{key} = \"{}\"\n", name(cur));
            }
        }
        if cur.u8() % 8 == 0 {
            t += "auto = true\n";
        }
    }
    t
}

/// A bundle with one VHDX disk (the input, with a valid base next to it),
/// then requests of a hostile VM process against it.
pub fn broker(data: &[u8]) {
    let Some((&flags, rest)) = data.split_first() else { return };
    // flags, length of the disk image, the image, then the requests.
    let (len, rest) = rest.split_at(rest.len().min(4));
    let len = len.iter().rev().fold(0usize, |a, &b| a << 8 | b as usize).min(rest.len());
    let (disk_bytes, ops) = rest.split_at(len);
    let outer = std::env::temp_dir().join(format!("vc-fuzz-broker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outer);
    let root = outer.join("vm");
    let _guard = Cleanup(outer.clone());
    std::fs::create_dir_all(outer.join("outside")).unwrap();
    std::fs::write(outer.join("outside/secret.txt"), b"secret").unwrap();
    let mut cfg = VmConfig::new("fuzz", OsType::Linux);
    cfg.network.mode = vc_core::config::NetworkMode::None;
    let Ok(mut vm) = VmBundle::create(&root, cfg) else { return };
    let _ = std::fs::create_dir_all(vm.disks_dir());
    // The disk image comes from the input; its parent (if it names one) is
    // the file `base.vhdx` next to it.
    let disk = vm.disks_dir().join("disk0.vhdx");
    let _ = std::fs::write(&disk, disk_bytes);
    if flags & 1 != 0 {
        let _ = vc_disk::vhdx::create_dynamic(&vm.disks_dir().join("base.vhdx"), 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE);
    }
    vm.config.disks.push(vc_core::Disk { file: "disks/disk0.vhdx".into(), format: DiskFormat::Vhdx, interface: vc_core::DiskInterface::Virtio, readonly: false, cdrom: false, limit: Default::default() });
    let _ = vm.save();
    // The policy follows the parent chain of the image (parsing the file).
    let Ok(broker) = Broker::new(&vm, &[5900]) else { return };
    let before = snapshot_of(&outer);

    let mut cur = Cur::new(ops);
    for _ in 0..1 + cur.below(12) {
        match cur.u8() % 6 {
            0 => {
                let _ = broker.handle(Request::SaveSnapshots(snapshot_toml(&mut cur)));
                // Whatever was accepted names files inside of the bundle only.
                if let Ok(tree) = vc_core::snapshot::load(&vm) {
                    for s in &tree.snapshots {
                        let files = s.disks.iter().flat_map(|d| [&d.disk, &d.layer]).chain(&s.state).chain(&s.nvram).chain(&s.tpm);
                        for f in files {
                            assert!(f.components().all(|c| matches!(c, Component::Normal(_))), "{}", f.display());
                        }
                    }
                }
            }
            1 => {
                let _ = broker.handle(Request::SetupDone);
            }
            2 => {
                let _ = broker.handle(Request::StartSwitch);
            }
            3 => {
                // A request as a JSON message from the pipe, valid or not.
                let n = cur.below(200);
                let bytes = cur.bytes(n);
                if let Ok(Request::SaveSnapshots(t)) = serde_json::from_slice::<Request>(&bytes) {
                    let _ = broker.handle(Request::SaveSnapshots(t));
                }
            }
            4 => {
                let (from, to) = (root.join(name(&mut cur)), root.join(name(&mut cur)));
                if matches!(from.parent(), Some(_)) {
                    let _ = broker.handle(Request::Rename { from, to, replace: cur.u8() % 2 == 0 });
                }
            }
            _ => {
                let path = root.join(name(&mut cur));
                let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
                for access in [Access::Read, Access::Write] {
                    if broker.allows(&canonical, access) && access == Access::Write {
                        // Writing is allowed in the bundle only (and never to its configuration).
                        let inside = canonical.starts_with(root.canonicalize().unwrap_or(root.clone()));
                        assert!(inside, "write allowed outside the bundle: {}", canonical.display());
                        assert!(canonical.file_name().is_none_or(|n| n != "vm.toml"), "vm.toml writable");
                    }
                }
            }
        }
    }
    assert_eq!(before, snapshot_of(&outer), "files outside of the bundle changed");
}

/// Names and contents of everything outside of the bundle and the VM's own
/// folders, and of the configuration.
fn snapshot_of(outer: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![outer.join("outside")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A differencing disk and a valid snapshot list to start from.
pub fn seed() -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("vc-fuzz-broker-seed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let base = dir.join("base.vhdx");
    vc_disk::vhdx::create_dynamic(&base, 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
    let child = dir.join("disk0.vhdx");
    vc_disk::vhdx::create_differencing(&child, &base).unwrap();
    let image = std::fs::read(&child).unwrap();
    let mut v = vec![1u8];
    v.extend_from_slice(&(image.len() as u32).to_le_bytes());
    v.extend(image);
    let _ = std::fs::remove_dir_all(&dir);
    v
}
