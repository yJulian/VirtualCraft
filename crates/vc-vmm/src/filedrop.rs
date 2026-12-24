//! Dropping files from the host into the guest: collecting what is dropped
//! and the two ways to hand it over.
//!
//! * **vc-agent (Windows)**: the files are pushed over the TCLO channel of the
//!   agent in chunks, one command per step, each acknowledged by the agent
//!   (`vc.file.start`, `dir`, `begin`, `part`, `end`, `done`, see
//!   [`AgentSend`]).
//! * **open-vm-tools (Linux)**: the files go on the guest's clipboard through
//!   the copy and paste channel of `dndcp`, inline as `CPFORMAT_FILECONTENTS`
//!   ([`file_contents`]); vmware-user stages them and the user pastes them
//!   (Ctrl+V) in the file manager. The message limit of the protocol (4 MiB)
//!   is the limit of a drop.
//!
//! What open-vm-tools does *not* offer for files from the host (checked in its
//! sources and in a Fedora 45 live guest):
//!
//! * `CPFORMAT_FILELIST` with an HGFS server on the host: the host would have
//!   to write the files through the guest's HGFS server, which only listens on
//!   a `ft.transport` channel that open-vm-tools never registers over GuestRpc
//!   (its transport table has no command string for it).
//! * Drag and drop (`SRC_DRAG_BEGIN` with the same inline data): the GTK 4 build
//!   of vmware-user (Fedora 45) never fills its list of staged files and
//!   aborts on an uncaught `std::out_of_range` in `DnDUIX11::OnSrcDragBegin`
//!   (`erase(size() - n)` on an empty string), which also ends clipboard
//!   sharing until the next login; the GTK 3 build needs an X11 session.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

/// Most files and folders one drop may consist of.
pub const MAX_ENTRIES: usize = 20_000;
/// Total size limit with a guest agent.
pub const MAX_BYTES_AGENT: u64 = 4 << 30;
/// Total size limit of a drag and drop with open-vm-tools: the XDR encoded
/// file contents have to fit into one clipboard item (`CPCLIPITEM_MAX_SIZE_V3`,
/// just under 4 MiB), with some room for the names.
pub const MAX_BYTES_VMTOOLS: u64 = 4_000_000;
/// Raw bytes per `vc.file.part` (48 KiB of base64 in the command).
const CHUNK: usize = 36 * 1024;
/// The agent has to answer a command within this time.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(30);

/// One file or folder of a drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path below the drop root, `/` separated; folders come before their content.
    pub rel: String,
    pub path: PathBuf,
    pub dir: bool,
    pub size: u64,
}

/// What a drop consists of.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub entries: Vec<Entry>,
    pub files: usize,
    pub bytes: u64,
}

impl Plan {
    /// Refuses a drop bigger than `limit` bytes, with a message for the user.
    pub fn check_size(&self, limit: u64, hint: &str) -> Result<()> {
        if self.bytes > limit {
            bail!("{} is too much to drop: at most {} are possible{hint}", human(self.bytes), human(limit));
        }
        Ok(())
    }
}

fn human(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else if bytes >= 1 << 20 {
        format!("{:.1} MiB", bytes as f64 / (1u64 << 20) as f64)
    } else {
        format!("{:.0} KiB", (bytes as f64 / 1024.0).max(1.0))
    }
}

/// Collects the dropped paths; folders are included with everything below
/// them, symbolic links are left out.
pub fn collect(paths: &[PathBuf]) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut top: Vec<String> = Vec::new();
    for path in paths {
        let meta = std::fs::symlink_metadata(path).with_context(|| format!("{}: not readable", path.display()))?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).with_context(|| format!("{}: has no name", path.display()))?;
        let name = unique(&name, &top);
        top.push(name.clone());
        if meta.file_type().is_symlink() {
            continue;
        }
        add(&mut plan, path, name, &meta)?;
    }
    if plan.entries.is_empty() {
        bail!("nothing to drop");
    }
    Ok(plan)
}

fn add(plan: &mut Plan, path: &Path, rel: String, meta: &std::fs::Metadata) -> Result<()> {
    if plan.entries.len() >= MAX_ENTRIES {
        bail!("too many files: at most {MAX_ENTRIES} files and folders can be dropped at once");
    }
    if meta.is_dir() {
        plan.entries.push(Entry { rel: rel.clone(), path: path.to_path_buf(), dir: true, size: 0 });
        let mut children = crate::sandbox::list(path).with_context(|| format!("{}: not readable", path.display()))?;
        children.sort();
        for child in children {
            let child_path = path.join(&child);
            let Ok(meta) = std::fs::symlink_metadata(&child_path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = format!("{rel}/{}", child.to_string_lossy());
            add(plan, &child_path, name, &meta)?;
        }
    } else if meta.is_file() {
        plan.entries.push(Entry { rel, path: path.to_path_buf(), dir: false, size: meta.len() });
        plan.files += 1;
        plan.bytes += meta.len();
    }
    Ok(())
}

/// `name`, or `name (2)`, ... if a top-level item of that name exists.
fn unique(name: &str, taken: &[String]) -> String {
    if !taken.iter().any(|t| t == name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.').filter(|&i| i > 0) {
        Some(i) => (&name[..i], &name[i..]),
        None => (name, ""),
    };
    (2..).map(|n| format!("{stem} ({n}){ext}")).find(|c| !taken.contains(c)).unwrap()
}

// ----------------------------------------------------------------- agent

/// Standard base64 (no dependency for 10 lines).
pub fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Start,
    Next,
    Reading,
    Done,
    Finished,
}

/// Sends a [`Plan`] to the guest agent, one acknowledged command at a time.
pub struct AgentSend {
    plan: Plan,
    index: usize,
    step: Step,
    file: Option<File>,
    /// Bytes of the current file still expected.
    left: u64,
    pub sent: u64,
    awaiting: bool,
    error: Option<String>,
    activity: Instant,
}

impl AgentSend {
    pub fn new(plan: Plan) -> Self {
        AgentSend { plan, index: 0, step: Step::Start, file: None, left: 0, sent: 0, awaiting: false, error: None, activity: Instant::now() }
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Whether the agent stopped answering.
    pub fn stalled(&mut self, now: Instant) -> bool {
        if self.awaiting && self.error.is_none() && now.duration_since(self.activity) > ACK_TIMEOUT {
            self.error = Some("the guest agent stopped answering".into());
        }
        self.error.is_some()
    }

    /// The next command for the agent; `None` while the last one is not yet
    /// acknowledged or when everything is sent.
    pub fn next(&mut self) -> Option<String> {
        if self.awaiting || self.error.is_some() || self.step == Step::Finished {
            return None;
        }
        match self.build() {
            Ok(Some(c)) => {
                self.awaiting = true;
                self.activity = Instant::now();
                Some(c)
            }
            Ok(None) => None,
            Err(e) => {
                self.error = Some(format!("{e:#}"));
                None
            }
        }
    }

    fn build(&mut self) -> Result<Option<String>> {
        loop {
            match self.step {
                Step::Start => {
                    self.step = Step::Next;
                    return Ok(Some(format!("vc.file.start {} {}", self.plan.files, self.plan.bytes)));
                }
                Step::Next => {
                    let Some(e) = self.plan.entries.get(self.index).cloned() else {
                        self.step = Step::Done;
                        continue;
                    };
                    if e.dir {
                        self.index += 1;
                        return Ok(Some(format!("vc.file.dir {}", e.rel)));
                    }
                    let file = crate::sandbox::open_read(&e.path).with_context(|| format!("{}: cannot be read", e.path.display()))?;
                    self.left = e.size;
                    self.file = Some(file);
                    self.step = Step::Reading;
                    return Ok(Some(format!("vc.file.begin {} {}", e.size, e.rel)));
                }
                Step::Reading => {
                    let mut buf = vec![0u8; CHUNK.min(self.left as usize)];
                    let n = if buf.is_empty() { 0 } else { self.file.as_mut().unwrap().read(&mut buf)? };
                    if n == 0 {
                        if self.left > 0 {
                            bail!("{} changed while it was being dropped", self.plan.entries[self.index].path.display());
                        }
                        self.file = None;
                        self.index += 1;
                        self.step = Step::Next;
                        return Ok(Some("vc.file.end".into()));
                    }
                    self.left -= n as u64;
                    self.sent += n as u64;
                    return Ok(Some(format!("vc.file.part {}", base64(&buf[..n]))));
                }
                Step::Done => {
                    self.step = Step::Finished;
                    return Ok(Some("vc.file.done".into()));
                }
                Step::Finished => return Ok(None),
            }
        }
    }

    /// The agent's answer to the command sent last.
    pub fn acked(&mut self, result: &str) {
        self.awaiting = false;
        self.activity = Instant::now();
        if !result.starts_with("OK") {
            self.error = Some(result.strip_prefix("ERROR ").unwrap_or(result).trim().to_string());
        }
    }

    /// Whether the last command was `vc.file.done` and it is acknowledged.
    pub fn complete(&self) -> bool {
        self.step == Step::Finished && !self.awaiting && self.error.is_none()
    }
}

// ----------------------------------------------------------- open-vm-tools

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// An XDR `opaque<>`: length, bytes, padding to a multiple of four.
fn put_opaque(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(4) * 4, 0);
}

/// `CP_FILE_VALID_TYPE | CP_FILE_VALID_SIZE`. Times and permissions are left
/// out on purpose: vmware-user applies those of the *first* item to all.
const VALID_TYPE_SIZE: u64 = 1 | 2;
const TYPE_REGULAR: u32 = 1;
const TYPE_DIRECTORY: u32 = 2;

/// The `CPFileContents` (XDR, `cpFileContents.x`) of `plan`: a version 1
/// list with one item per file or folder; names are in cross-platform form
/// (components separated by NUL, a NUL at the end).
pub fn file_contents(plan: &Plan) -> Result<Vec<u8>> {
    plan.check_size(MAX_BYTES_VMTOOLS, " into a Linux guest (open-vm-tools carries the files in one 4 MB clipboard message; for more use a shared folder)")?;
    let mut out = Vec::with_capacity(plan.bytes as usize + 64 * plan.entries.len() + 32);
    put_u32(&mut out, 1); // CP_FILE_CONTENTS_V1
    put_u32(&mut out, 1); // the list pointer is present
    put_u64(&mut out, plan.bytes);
    put_u32(&mut out, plan.entries.len() as u32);
    for e in &plan.entries {
        put_u64(&mut out, VALID_TYPE_SIZE);
        put_u32(&mut out, if e.dir { TYPE_DIRECTORY } else { TYPE_REGULAR });
        put_u64(&mut out, e.size);
        for _ in 0..5 {
            put_u64(&mut out, 0); // create, access, write and change time, permissions
        }
        put_u64(&mut out, 0); // attributes
        let mut name = e.rel.replace('/', "\0").into_bytes();
        name.push(0);
        put_opaque(&mut out, &name);
        if e.dir {
            put_opaque(&mut out, &[]);
        } else {
            let mut data = Vec::with_capacity(e.size as usize);
            crate::sandbox::open_read(&e.path)
                .and_then(|mut f| f.read_to_end(&mut data))
                .with_context(|| format!("{}: cannot be read", e.path.display()))?;
            if data.len() as u64 != e.size {
                bail!("{} changed while it was being dropped", e.path.display());
            }
            put_opaque(&mut out, &data);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory for one test (tests run in parallel).
    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!("vc-filedrop-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)))
    }

    fn tree() -> (PathBuf, Vec<PathBuf>) {
        let dir = scratch("tree");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("album/sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"hello").unwrap();
        std::fs::write(dir.join("album/one.bin"), vec![7u8; 100_000]).unwrap();
        std::fs::write(dir.join("album/sub/two"), b"xy").unwrap();
        (dir.clone(), vec![dir.join("a.txt"), dir.join("album")])
    }

    #[test]
    fn base64_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xFB, 0xFF, 0xFE]), "+//+");
    }

    #[test]
    fn collect_walks_folders_and_numbers_duplicates() {
        let (dir, paths) = tree();
        let plan = collect(&paths).unwrap();
        let names: Vec<_> = plan.entries.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(names, ["a.txt", "album", "album/one.bin", "album/sub", "album/sub/two"]);
        assert_eq!((plan.files, plan.bytes), (3, 100_007));
        // The same name twice gets a number before the extension.
        let twice = collect(&[dir.join("a.txt"), dir.join("a.txt")]).unwrap();
        assert_eq!(twice.entries[1].rel, "a (2).txt");
        assert!(collect(&[dir.join("missing")]).is_err());
        assert!(plan.check_size(1000, "").unwrap_err().to_string().contains("too much"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn agent_sequence() {
        let (dir, paths) = tree();
        let mut send = AgentSend::new(collect(&paths).unwrap());
        let mut commands = Vec::new();
        let mut data = Vec::new();
        while let Some(c) = send.next() {
            // Nothing more before the acknowledgement.
            assert!(send.next().is_none());
            if let Some(b) = c.strip_prefix("vc.file.part ") {
                data.push(b.len());
            }
            commands.push(c.split(' ').take(2).collect::<Vec<_>>().join(" "));
            send.acked("OK ");
        }
        assert!(send.complete());
        assert_eq!(send.sent, 100_007);
        // "hello", then 100 000 bytes in 36 KiB pieces (three parts), then "xy".
        assert_eq!(data.len(), 1 + 3 + 1);
        assert_eq!(data[1], 36 * 1024 / 3 * 4);
        assert_eq!(commands.first().unwrap(), "vc.file.start 3");
        assert_eq!(commands.last().unwrap(), "vc.file.done");
        assert!(commands.contains(&"vc.file.dir album/sub".to_string()));
        assert!(commands.contains(&"vc.file.begin 5".to_string()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn agent_error_stops_the_transfer() {
        let (dir, paths) = tree();
        let mut send = AgentSend::new(collect(&paths).unwrap());
        send.next();
        send.acked("OK ");
        send.next();
        send.acked("ERROR Disk full");
        assert_eq!(send.error(), Some("Disk full"));
        assert!(send.next().is_none() && !send.complete());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn agent_times_out() {
        let (dir, paths) = tree();
        let mut send = AgentSend::new(collect(&paths).unwrap());
        send.next();
        assert!(!send.stalled(Instant::now()));
        assert!(send.stalled(Instant::now() + ACK_TIMEOUT + Duration::from_secs(1)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_contents_xdr_layout() {
        let dir = scratch("xdr");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("d/f.txt"), b"abcde").unwrap();
        let plan = collect(&[dir.join("d")]).unwrap();
        let x = file_contents(&plan).unwrap();
        let be = |i: usize| u32::from_be_bytes(x[i..i + 4].try_into().unwrap());
        // version, pointer present, total size (u64), item count.
        assert_eq!((be(0), be(4), be(8), be(12), be(16)), (1, 1, 0, 5, 2));
        // First item: a folder named "d\0" (3 bytes, padded to 4), no content.
        let item = 20;
        assert_eq!(be(item), 0); // validFlags high
        assert_eq!(be(item + 4), 3); // TYPE | SIZE
        assert_eq!(be(item + 8), 2); // directory
        let name = item + 12 + 8 * 7;
        assert_eq!(be(name), 2);
        assert_eq!(&x[name + 4..name + 8], b"d\0\0\0");
        assert_eq!(be(name + 8), 0); // empty content
        // Second item: "d\0f.txt\0" = 8 bytes, content "abcde" padded.
        let second = name + 12;
        let name2 = second + 12 + 8 * 7;
        assert_eq!(be(second + 8), 1); // regular file
        assert_eq!(be(name2), 8);
        assert_eq!(&x[name2 + 4..name2 + 12], b"d\0f.txt\0");
        assert_eq!(be(name2 + 12), 5);
        assert_eq!(&x[name2 + 16..name2 + 24], b"abcde\0\0\0");
        assert_eq!(x.len(), name2 + 24);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn vmtools_limit_is_checked() {
        let big = Plan { entries: vec![], files: 1, bytes: MAX_BYTES_VMTOOLS + 1 };
        let e = file_contents(&big).unwrap_err().to_string();
        assert!(e.contains("Linux guest"), "{e}");
    }
}
