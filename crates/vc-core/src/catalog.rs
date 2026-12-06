//! Catalog of well-known installation images and a resumable, verified
//! downloader for them.
//!
//! The table [`CATALOG`] is the only place to edit when a distribution
//! publishes a new release. Entries prefer the distribution's checksum file
//! over hard-coded hashes, and a file name may contain one `*` that is
//! resolved against that checksum file (so "the newest Ubuntu 24.04 point
//! release" needs no edit).

use std::cmp::Ordering;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256, Sha512};

/// Which wizard template an image belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Linux,
    Bsd,
}

/// Where the expected hash comes from.
#[derive(Clone, Copy, Debug)]
pub enum Checksum {
    /// A fixed SHA-256 (hex).
    Sha256(&'static str),
    /// A checksum file next to the image (file name relative to `base`, or a
    /// full URL); the hash is looked up by the image's file name.
    File(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Short stable identifier for the CLI (`iso download fedora`).
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub kind: Kind,
    /// Directory URL (ends with `/`) that contains the image.
    pub base: &'static str,
    /// File name in `base`; may contain one `*` (see [`resolve`]).
    pub file: &'static str,
    /// Approximate size in bytes (only for display before the download).
    pub size: u64,
    pub checksum: Checksum,
}

const GB: u64 = 1_000_000_000;

/// All known images. Edit here when a release changes.
pub const CATALOG: &[Entry] = &[
    Entry {
        id: "fedora",
        name: "Fedora Workstation",
        version: "45",
        kind: Kind::Linux,
        base: "https://download.fedoraproject.org/pub/fedora/linux/releases/45/Workstation/x86_64/iso/",
        file: "Fedora-Workstation-Live-45-1.4.x86_64.iso",
        size: 2_925_092_864,
        checksum: Checksum::File("Fedora-Workstation-45-1.4-x86_64-CHECKSUM"),
    },
    Entry {
        id: "ubuntu",
        name: "Ubuntu Desktop",
        version: "24.04 LTS",
        kind: Kind::Linux,
        base: "https://releases.ubuntu.com/24.04/",
        file: "ubuntu-24.04*-desktop-amd64.iso",
        size: 6 * GB,
        checksum: Checksum::File("SHA256SUMS"),
    },
    Entry {
        id: "ubuntu-server",
        name: "Ubuntu Server",
        version: "24.04 LTS",
        kind: Kind::Linux,
        base: "https://releases.ubuntu.com/24.04/",
        file: "ubuntu-24.04*-live-server-amd64.iso",
        size: 3 * GB,
        checksum: Checksum::File("SHA256SUMS"),
    },
    Entry {
        id: "debian",
        name: "Debian (netinst)",
        version: "13",
        kind: Kind::Linux,
        base: "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/",
        file: "debian-1*-amd64-netinst.iso",
        size: 790_000_000,
        checksum: Checksum::File("SHA256SUMS"),
    },
    Entry {
        id: "mint",
        name: "Linux Mint Cinnamon",
        version: "22.3",
        kind: Kind::Linux,
        base: "https://mirrors.edge.kernel.org/linuxmint/stable/22.3/",
        file: "linuxmint-22.3-cinnamon-64bit.iso",
        size: 3 * GB,
        checksum: Checksum::File("sha256sum.txt"),
    },
    Entry {
        id: "opensuse-leap",
        name: "openSUSE Leap",
        version: "16.0",
        kind: Kind::Linux,
        base: "https://download.opensuse.org/distribution/leap/16.0/offline/",
        file: "Leap-16.0-offline-installer-x86_64.install.iso",
        size: 4_200_000_000,
        checksum: Checksum::File("Leap-16.0-offline-installer-x86_64.install.iso.sha512"),
    },
    Entry {
        id: "opensuse-tumbleweed",
        name: "openSUSE Tumbleweed",
        version: "rolling",
        kind: Kind::Linux,
        base: "https://download.opensuse.org/tumbleweed/iso/",
        file: "openSUSE-Tumbleweed-DVD-x86_64-Current.iso",
        size: 4_700_000_000,
        checksum: Checksum::File("openSUSE-Tumbleweed-DVD-x86_64-Current.iso.sha256"),
    },
    Entry {
        id: "alpine",
        name: "Alpine Linux (standard)",
        version: "3.25.0",
        kind: Kind::Linux,
        base: "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/",
        file: "alpine-standard-3.25.0-x86_64.iso",
        size: 396_361_728,
        checksum: Checksum::File("alpine-standard-3.25.0-x86_64.iso.sha256"),
    },
    Entry {
        id: "freebsd",
        name: "FreeBSD",
        version: "15.1",
        kind: Kind::Bsd,
        base: "https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/15.1/",
        file: "FreeBSD-15.1-RELEASE-amd64-disc1.iso",
        size: 1_352_255_488,
        checksum: Checksum::File("CHECKSUM.SHA256-FreeBSD-15.1-RELEASE-amd64"),
    },
    Entry {
        id: "freebsd-14",
        name: "FreeBSD",
        version: "14.5",
        kind: Kind::Bsd,
        base: "https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/14.5/",
        file: "FreeBSD-14.5-RELEASE-amd64-disc1.iso",
        size: 1_323_923_456,
        checksum: Checksum::File("CHECKSUM.SHA256-FreeBSD-14.5-RELEASE-amd64"),
    },
];

pub fn find(id: &str) -> Option<&'static Entry> {
    CATALOG.iter().find(|e| e.id.eq_ignore_ascii_case(id))
}

/// `<library>/ISOs`.
pub fn iso_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("ISOs")
}

// ------------------------------------------------------------- name matching

/// `*` matches any run of characters (at most one `*` is supported).
fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((pre, post)) => name.len() >= pre.len() + post.len() && name.starts_with(pre) && name.ends_with(post),
    }
}

/// Orders file names so that "24.04.10" > "24.04.5" (digit runs compare as numbers).
fn natural_cmp(a: &str, b: &str) -> Ordering {
    fn chunks(s: &str) -> Vec<(bool, &str)> {
        let mut out = Vec::new();
        let mut start = 0;
        let mut digit = None;
        for (i, c) in s.char_indices() {
            let d = c.is_ascii_digit();
            if digit.is_some_and(|x| x != d) {
                out.push((digit.unwrap(), &s[start..i]));
                start = i;
            }
            digit = Some(d);
        }
        if let Some(d) = digit {
            out.push((d, &s[start..]));
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(&cb) {
        let o = if x.0 && y.0 {
            let (nx, ny) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
            nx.len().cmp(&ny.len()).then_with(|| nx.cmp(ny))
        } else {
            x.1.cmp(y.1)
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    ca.len().cmp(&cb.len())
}

/// The newest of `names` that matches `pattern`.
fn best_match<'a>(pattern: &str, names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    names.into_iter().filter(|n| glob_match(pattern, n)).max_by(|a, b| natural_cmp(a, b))
}

// --------------------------------------------------------- checksum files

/// `(file name, lowercase hex)` pairs of a checksum file. Understands
/// `<hex> *name`, `<hex>  name`, BSD style `SHA256 (name) = <hex>` (FreeBSD,
/// Fedora) and a bare `<hex>`; comments and PGP armor are ignored.
pub fn parse_checksums(text: &str) -> Vec<(String, String)> {
    let is_hex = |s: &str| matches!(s.len(), 64 | 128) && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let (Some(open), Some(close), Some((_, hash))) = (line.find('('), line.rfind(')'), line.rsplit_once('=')) {
            let hash = hash.trim();
            if open < close && is_hex(hash) {
                out.push((line[open + 1..close].to_string(), hash.to_ascii_lowercase()));
                continue;
            }
        }
        let mut it = line.splitn(2, char::is_whitespace);
        let hash = it.next().unwrap_or_default();
        if !is_hex(hash) {
            continue;
        }
        let name = it.next().unwrap_or_default().trim().trim_start_matches('*').trim();
        out.push((name.rsplit(['/', '\\']).next().unwrap_or(name).to_string(), hash.to_ascii_lowercase()));
    }
    out
}

/// The hash for `file`; a checksum file with a single entry is accepted for
/// any name (rolling images such as "…-Current.iso" list the snapshot name).
fn lookup_hash(entries: &[(String, String)], file: &str) -> Option<String> {
    entries
        .iter()
        .find(|(n, _)| n == file)
        .or_else(|| (entries.len() == 1).then(|| &entries[0]))
        .map(|(_, h)| h.clone())
}

// ------------------------------------------------------------------ network

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .user_agent(concat!("VirtualCraft/", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(30))
        .build()
}

fn fetch_text(agent: &ureq::Agent, url: &str) -> Result<String> {
    let body = agent.get(url).call().with_context(|| format!("download {url}"))?;
    let mut s = String::new();
    body.into_reader().take(4 << 20).read_to_string(&mut s).with_context(|| format!("read {url}"))?;
    Ok(s)
}

/// An image whose name and hash are known.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub file: String,
    pub url: String,
    /// Lowercase hex, SHA-256 (64 digits) or SHA-512 (128 digits).
    pub hash: String,
}

/// Looks up the current file name and hash of `entry` (one small request).
pub fn resolve(entry: &Entry) -> Result<Resolved> {
    let ag = agent();
    let sums = match entry.checksum {
        Checksum::Sha256(h) => {
            if entry.file.contains('*') {
                bail!("{}: a fixed hash needs a fixed file name", entry.id);
            }
            return Ok(Resolved { file: entry.file.into(), url: format!("{}{}", entry.base, entry.file), hash: h.to_ascii_lowercase() });
        }
        Checksum::File(f) => {
            let url = if f.starts_with("http") { f.to_string() } else { format!("{}{}", entry.base, f) };
            parse_checksums(&fetch_text(&ag, &url)?)
        }
    };
    let file = if entry.file.contains('*') {
        best_match(entry.file, sums.iter().map(|(n, _)| n.as_str()))
            .with_context(|| format!("{}: no image matching {} in the checksum file", entry.name, entry.file))?
            .to_string()
    } else {
        entry.file.to_string()
    };
    let hash = lookup_hash(&sums, &file).with_context(|| format!("{}: no checksum for {file}", entry.name))?;
    Ok(Resolved { url: format!("{}{}", entry.base, file), file, hash })
}

// ----------------------------------------------------------------- download

/// How to continue a partial download, given the server's answer.
#[derive(Debug, PartialEq, Eq)]
enum Resume {
    /// 206: append to the partial file; `total` is the full size.
    Append { total: u64 },
    /// 200: the server ignored the range; start over.
    Restart { total: u64 },
    /// 416: the partial file is already as large as (or larger than) the image.
    Satisfied,
}

fn plan_resume(offset: u64, status: u16, content_range: Option<&str>, content_length: Option<u64>) -> Resume {
    match status {
        206 => {
            // "bytes 100-999/1000"
            let total = content_range
                .and_then(|r| r.rsplit('/').next())
                .and_then(|t| t.trim().parse::<u64>().ok())
                .or_else(|| content_length.map(|l| l + offset))
                .unwrap_or(0);
            Resume::Append { total }
        }
        416 => Resume::Satisfied,
        _ => Resume::Restart { total: content_length.unwrap_or(0) },
    }
}

fn hash_file(path: &Path, hex_len: usize, cancel: &AtomicBool) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut s256 = Sha256::new();
    let mut s512 = Sha512::new();
    loop {
        if cancel.load(AtomicOrdering::Relaxed) {
            bail!("Cancelled");
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if hex_len == 128 {
            s512.update(&buf[..n]);
        } else {
            s256.update(&buf[..n]);
        }
    }
    let digest: Vec<u8> = if hex_len == 128 { s512.finalize().to_vec() } else { s256.finalize().to_vec() };
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Downloads `entry` into `dir` (resuming a `.part` file), verifies the
/// checksum and returns the final path. `progress(done, total)` is called as
/// data arrives; setting `cancel` stops with an error and keeps the `.part`
/// file for a later resume.
pub fn download(entry: &Entry, dir: &Path, cancel: &AtomicBool, progress: &mut dyn FnMut(u64, u64)) -> Result<PathBuf> {
    download_resolved(&resolve(entry)?, dir, cancel, progress)
}

/// [`download`] for an image that was already [`resolve`]d (the GUI needs the
/// final file name before the download starts).
pub fn download_resolved(r: &Resolved, dir: &Path, cancel: &AtomicBool, progress: &mut dyn FnMut(u64, u64)) -> Result<PathBuf> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let target = dir.join(&r.file);
    if target.is_file() {
        return Ok(target);
    }
    let part = dir.join(format!("{}.part", r.file));
    let ag = agent();
    let mut attempts = 0;
    loop {
        attempts += 1;
        let offset = fs::metadata(&part).map_or(0, |m| m.len());
        let mut req = ag.get(&r.url);
        if offset > 0 {
            req = req.set("Range", &format!("bytes={offset}-"));
        }
        let (status, resp) = match req.call() {
            Ok(resp) => (resp.status(), Some(resp)),
            Err(ureq::Error::Status(416, _)) => (416, None),
            Err(e) => return Err(anyhow::Error::new(e).context(format!("download {}", r.url))),
        };
        let length = resp.as_ref().and_then(|x| x.header("Content-Length")).and_then(|v| v.parse::<u64>().ok());
        let range = resp.as_ref().and_then(|x| x.header("Content-Range")).map(str::to_string);
        let (mut out, total, mut done) = match plan_resume(offset, status, range.as_deref(), length) {
            Resume::Append { total } => (OpenOptions::new().append(true).open(&part)?, total, offset),
            Resume::Restart { total } => (File::create(&part)?, total, 0),
            Resume::Satisfied => {
                // Either complete (verify below) or stale: a failed check restarts once.
                (OpenOptions::new().append(true).open(&part)?, offset, offset)
            }
        };
        if let Some(resp) = resp {
            let mut reader = resp.into_reader();
            let mut buf = vec![0u8; 256 << 10];
            progress(done, total);
            loop {
                if cancel.load(AtomicOrdering::Relaxed) {
                    out.flush()?;
                    bail!("Cancelled");
                }
                let n = reader.read(&mut buf).with_context(|| format!("read {}", r.url))?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                done += n as u64;
                progress(done, total.max(done));
            }
        }
        out.flush()?;
        drop(out);
        if total > 0 && done < total {
            bail!("The connection closed early ({done} of {total} bytes); start the download again to resume");
        }
        let got = hash_file(&part, r.hash.len(), cancel)?;
        if got == r.hash {
            fs::rename(&part, &target).with_context(|| format!("rename {}", part.display()))?;
            return Ok(target);
        }
        let _ = fs::remove_file(&part);
        if status == 416 && attempts == 1 {
            continue; // the old partial file was bad: fetch from scratch
        }
        bail!("The checksum of {} does not match; the file was discarded", r.file);
    }
}

/// The downloaded image of `entry` in `dir`, if any (the newest file that
/// matches the entry's name; `.part` files do not count).
pub fn downloaded(entry: &Entry, dir: &Path) -> Option<PathBuf> {
    let names: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    best_match(entry.file, names.iter().map(String::as_str)).map(|n| dir.join(n))
}

/// Entries of the catalog with their downloaded image, if present.
pub fn list(dir: &Path) -> Vec<(&'static Entry, Option<PathBuf>)> {
    CATALOG.iter().map(|e| (e, downloaded(e, dir))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gnu_and_bsd_checksum_files() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let text = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n# x.iso: 5 bytes\nSHA256 (x.iso) = {h1}\n{h2} *dir/y.iso\n{h1}  z.iso\nnonsense\n"
        );
        let v = parse_checksums(&text);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], ("x.iso".to_string(), h1.clone()));
        assert_eq!(v[1], ("y.iso".to_string(), "b".repeat(64)));
        assert_eq!(v[2].0, "z.iso");
    }

    #[test]
    fn single_entry_serves_rolling_names() {
        let h = "1".repeat(128);
        let v = parse_checksums(&format!("{h}  Snapshot2026-Media.iso\n"));
        assert_eq!(lookup_hash(&v, "Current.iso"), Some(h));
        let two = parse_checksums(&format!("{}  a.iso\n{}  b.iso\n", "1".repeat(64), "2".repeat(64)));
        assert_eq!(lookup_hash(&two, "c.iso"), None);
        assert_eq!(lookup_hash(&two, "b.iso"), Some("2".repeat(64)));
    }

    #[test]
    fn picks_the_newest_point_release() {
        let names = [
            "ubuntu-24.04.3-desktop-amd64.iso",
            "ubuntu-24.04.10-desktop-amd64.iso",
            "ubuntu-24.04.4-desktop-amd64.iso",
            "ubuntu-24.04.5-live-server-amd64.iso",
        ];
        assert_eq!(best_match("ubuntu-24.04*-desktop-amd64.iso", names), Some("ubuntu-24.04.10-desktop-amd64.iso"));
        assert_eq!(best_match("ubuntu-24.04*-live-server-amd64.iso", names), Some("ubuntu-24.04.5-live-server-amd64.iso"));
        assert_eq!(best_match("nothing*.iso", names), None);
        assert!(natural_cmp("24.04.5.1-desktop", "24.04.5-desktop") == Ordering::Greater);
    }

    #[test]
    fn resume_plan() {
        assert_eq!(plan_resume(100, 206, Some("bytes 100-999/1000"), Some(900)), Resume::Append { total: 1000 });
        assert_eq!(plan_resume(100, 206, None, Some(900)), Resume::Append { total: 1000 });
        assert_eq!(plan_resume(100, 200, None, Some(1000)), Resume::Restart { total: 1000 });
        assert_eq!(plan_resume(1000, 416, None, None), Resume::Satisfied);
    }

    #[test]
    fn detects_downloaded_images() {
        let dir = std::env::temp_dir().join(format!("vc-catalog-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ubuntu = find("ubuntu").unwrap();
        assert!(downloaded(ubuntu, &dir).is_none());
        fs::write(dir.join("ubuntu-24.04.5.1-desktop-amd64.iso.part"), b"x").unwrap();
        assert!(downloaded(ubuntu, &dir).is_none());
        fs::write(dir.join("ubuntu-24.04.5.1-desktop-amd64.iso"), b"x").unwrap();
        assert!(downloaded(ubuntu, &dir).is_some());
        assert!(downloaded(find("ubuntu-server").unwrap(), &dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Needs the network: `cargo test -p vc-core -- --ignored catalog`.
    #[test]
    #[ignore]
    fn every_entry_resolves() {
        for e in CATALOG {
            let r = resolve(e).unwrap_or_else(|err| panic!("{}: {err:#}", e.id));
            println!("{}: {} {}", e.id, r.file, r.hash);
        }
    }

    #[test]
    fn catalog_ids_are_unique() {
        for (i, a) in CATALOG.iter().enumerate() {
            assert!(a.base.ends_with('/'));
            assert!(CATALOG[i + 1..].iter().all(|b| b.id != a.id));
        }
    }
}
