//! Target: virtio-fs. The guest sends FUSE requests for a shared directory
//! in a temporary tree; afterwards nothing outside the shared directory may
//! have changed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::Cur;
use crate::virtio::fs::Fs;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Names the guest tries: real ones, tricks, and things only Windows minds.
const NAMES: &[&str] = &[
    "a.txt", "dir", "b.txt", "link", "linkfile", "..", ".", "../outside", "outside", "new", "x/y", "", "CON", "a.txt:s", "\\evil",
    "C:\\x", "dir/b.txt", "../outside/secret.txt", "new2", "trail.", "a.txt ", "linkdir",
];

struct Tree {
    root: PathBuf,
}

impl Tree {
    /// `root/share` is shared; `root/outside` must stay as it is.
    fn new() -> Tree {
        let root = std::env::temp_dir().join(format!("vc-fuzz-fs-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&root);
        let (share, outside) = (root.join("share"), root.join("outside"));
        std::fs::create_dir_all(share.join("dir")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(share.join("a.txt"), b"hello").unwrap();
        std::fs::write(share.join("dir").join("b.txt"), b"bee").unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        // Links the host (not the guest) put into the share: they must stay invisible.
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("../outside/secret.txt", share.join("linkfile"));
            let _ = std::os::unix::fs::symlink("../outside", share.join("link"));
            let _ = std::os::unix::fs::symlink("../outside", share.join("linkdir"));
        }
        #[cfg(windows)]
        {
            let _ = std::os::windows::fs::symlink_file("..\\outside\\secret.txt", share.join("linkfile"));
            let _ = std::os::windows::fs::symlink_dir("..\\outside", share.join("link"));
            let _ = std::os::windows::fs::symlink_dir("..\\outside", share.join("linkdir"));
        }
        Tree { root }
    }

    /// Names and contents of everything outside the share.
    fn outside(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let path = e.path();
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                if path.file_name().is_some_and(|n| n == "share") && path.parent() == Some(base) {
                    continue;
                }
                match e.file_type() {
                    Ok(t) if t.is_dir() => {
                        out.push((rel, Vec::new()));
                        walk(&path, base, out);
                    }
                    _ => out.push((rel, std::fs::read(&path).unwrap_or_default())),
                }
            }
        }
        walk(&self.root, &self.root, &mut out);
        out
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A FUSE request: header plus body.
fn request(op: u32, node: u64, body: &[u8]) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&((40 + body.len()) as u32).to_le_bytes());
    r.extend_from_slice(&op.to_le_bytes());
    r.extend_from_slice(&1u64.to_le_bytes()); // unique
    r.extend_from_slice(&node.to_le_bytes());
    r.extend_from_slice(&[0; 16]); // uid, gid, pid, padding
    r.extend_from_slice(body);
    r
}

fn name(cur: &mut Cur) -> Vec<u8> {
    let mut n = cur.pick(NAMES).as_bytes().to_vec();
    if cur.u8() % 16 == 0 {
        n = cur.bytes(12);
    }
    n.push(0);
    n
}

/// Node and handle numbers the server handed out so far, to be used again.
#[derive(Default)]
struct Known {
    nodes: Vec<u64>,
    handles: Vec<u64>,
}

fn node(cur: &mut Cur, k: &Known) -> u64 {
    match cur.u8() % 16 {
        0 => cur.u64(),
        1..=4 => 1 + cur.below(8) as u64,
        _ if !k.nodes.is_empty() => k.nodes[cur.below(k.nodes.len())],
        _ => 1,
    }
}

fn handle(cur: &mut Cur, k: &Known) -> u64 {
    match cur.u8() % 16 {
        0 => cur.u64(),
        _ if !k.handles.is_empty() => k.handles[cur.below(k.handles.len())],
        _ => cur.below(6) as u64,
    }
}

/// One request with a plausible body for its opcode.
fn fuse_request(cur: &mut Cur, k: &Known) -> Vec<u8> {
    const OPS: &[u32] = &[
        1, 2, 3, 4, 9, 10, 11, 12, 14, 15, 16, 17, 18, 20, 25, 26, 27, 28, 29, 30, 34, 35, 38, 42, 44, 45, 5, 6, 7, 13, 23, 31, 99,
    ];
    let op = if cur.u8() % 16 == 0 { cur.u32() } else { cur.pick(OPS) };
    let fh = handle(cur, k);
    let mut b = Vec::new();
    match op {
        1 | 10 | 11 => b = name(cur),
        2 => b.extend_from_slice(&cur.u64().to_le_bytes()),
        3 => {
            b.extend_from_slice(&(cur.u32() & 1).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&fh.to_le_bytes());
        }
        4 => {
            b.extend_from_slice(&cur.u32().to_le_bytes()); // valid
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&fh.to_le_bytes());
            b.extend_from_slice(&(if cur.u8() % 4 == 0 { cur.u64() } else { cur.below(5000) as u64 }).to_le_bytes()); // size
            b.resize(32, 0);
            for _ in 0..4 {
                b.extend_from_slice(&cur.u64().to_le_bytes());
            }
            b.extend_from_slice(&cur.u32().to_le_bytes());
            b.resize(100, 0);
        }
        9 => {
            b.extend_from_slice(&0o755u32.to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend(name(cur));
        }
        12 | 45 => {
            b.extend_from_slice(&node(cur, k).to_le_bytes());
            if op == 45 {
                b.extend_from_slice(&cur.pick(&[0u32, 1, 2, 4]).to_le_bytes());
                b.extend_from_slice(&[0; 4]);
            }
            b.extend(name(cur));
            b.extend(name(cur));
        }
        14 | 27 => {
            let r = cur.u32();
            b.extend_from_slice(&cur.pick(&[0u32, 1, 2, 0o1000, 0o1001, r]).to_le_bytes())
        }
        15 | 28 | 44 => {
            b.extend_from_slice(&fh.to_le_bytes());
            b.extend_from_slice(&(if cur.u8() % 4 == 0 { cur.u64() } else { cur.below(10) as u64 }).to_le_bytes()); // offset
            b.extend_from_slice(&cur.len32().to_le_bytes()); // size
        }
        16 => {
            b.extend_from_slice(&fh.to_le_bytes());
            b.extend_from_slice(&(if cur.u8() % 4 == 0 { cur.u64() } else { cur.below(10) as u64 }).to_le_bytes());
            b.extend_from_slice(&cur.len32().min(200).to_le_bytes());
            b.resize(40, 0);
            b.extend(cur.bytes(120));
        }
        18 | 20 | 25 | 29 | 30 => b.extend_from_slice(&fh.to_le_bytes()),
        26 => {
            b.extend_from_slice(&7u32.to_le_bytes());
            b.extend_from_slice(&cur.u32().to_le_bytes());
            b.extend_from_slice(&cur.u32().to_le_bytes());
            b.extend_from_slice(&cur.u32().to_le_bytes());
        }
        34 => b.extend_from_slice(&cur.u32().to_le_bytes()),
        35 => {
            b.extend_from_slice(&cur.pick(&[0u32, 2, 0o200, 0o1002, 0o301]).to_le_bytes());
            b.resize(16, 0);
            b.extend(name(cur));
        }
        42 => {
            let n = cur.below(4);
            b.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u32() } else { n as u32 }).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            for _ in 0..n {
                b.extend_from_slice(&node(cur, k).to_le_bytes());
                b.extend_from_slice(&cur.u64().to_le_bytes());
            }
        }
        _ => b = cur.bytes(40),
    }
    request(op, node(cur, k), &b)
}

pub fn run(data: &[u8]) {
    let tree = Tree::new();
    let before = tree.outside();
    let mut cur = Cur::new(data);
    let read_only = cur.u8() % 4 == 0;
    let mut fs = Fs::new("fuzz", &tree.root.join("share"), read_only).unwrap();
    let mut known = Known::default();
    let mut steps = 0;
    while !cur.done() && steps < 300 {
        steps += 1;
        let req = fuse_request(&mut cur, &known);
        let op = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let room = if cur.u8() % 8 == 0 { cur.len32() as usize } else { 16 + cur.below(4096) };
        if let Some(reply) = fs.handle(&req, room) {
            assert!(reply.len() >= 16, "a reply is at least a header");
            // Remember what was handed out.
            let body = &reply[16..];
            let num = |at: usize| body.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
            if reply[4..8] == [0; 4] {
                match op {
                    1 | 9 | 35 => known.nodes.extend(num(0)),
                    _ => {}
                }
                match op {
                    14 | 27 => known.handles.extend(num(0)),
                    35 => known.handles.extend(num(128)),
                    _ => {}
                }
            }
        }
    }
    assert!(before == tree.outside(), "the guest changed something outside the shared directory");
}
