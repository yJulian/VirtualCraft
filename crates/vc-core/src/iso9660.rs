//! A small ISO 9660 writer for generated media (unattended-install discs).
//!
//! Handles a handful of small files in a few directories. Every file gets a
//! plain 8.3 name in the primary tree (for firmware and old tools) and its
//! real long name in a Joliet tree (UCS-2), so `autounattend.xml` and
//! `user-data` keep their names. Directory contents must fit one sector
//! (2048 bytes) each, which is plenty for what this is used for.

use std::collections::BTreeMap;

use anyhow::{bail, Result};

const SECTOR: usize = 2048;

#[derive(Default)]
struct Dir {
    dirs: BTreeMap<String, Dir>,
    files: BTreeMap<String, Vec<u8>>,
}

/// Collects files, then renders the image.
pub struct IsoBuilder {
    label: String,
    root: Dir,
}

impl IsoBuilder {
    pub fn new(label: &str) -> Self {
        IsoBuilder { label: label.to_string(), root: Dir::default() }
    }

    /// Adds a file; `path` uses `/` and may contain directories (`a/b.txt`).
    pub fn add_file(&mut self, path: &str, data: Vec<u8>) {
        let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let Some(name) = parts.pop() else { return };
        let mut dir = &mut self.root;
        for p in parts {
            dir = dir.dirs.entry(p.to_string()).or_default();
        }
        dir.files.insert(name.to_string(), data);
    }

    pub fn build(&self) -> Result<Vec<u8>> {
        render(self)
    }
}

/// Flattened directory (breadth first, so the path table order is right).
struct FlatDir<'a> {
    /// Index of the parent in the list (the root is its own parent).
    parent: usize,
    name: String,
    dir: &'a Dir,
}

/// One directory entry of a flat directory.
struct Entry {
    /// Name as stored in the primary (8.3) tree.
    short: String,
    /// Index into the directory list for directories.
    sub: Option<usize>,
    /// Index into the file list for files.
    file: Option<usize>,
    long: String,
}

fn render(b: &IsoBuilder) -> Result<Vec<u8>> {
    // Flatten directories breadth first.
    let mut dirs = vec![FlatDir { parent: 0, name: String::new(), dir: &b.root }];
    let mut i = 0;
    while i < dirs.len() {
        let dir = dirs[i].dir;
        for (name, sub) in &dir.dirs {
            dirs.push(FlatDir { parent: i, name: name.clone(), dir: sub });
        }
        i += 1;
    }
    let mut files: Vec<&Vec<u8>> = Vec::new();
    // Per directory: its entries with the 8.3 names made unique.
    let mut entries: Vec<Vec<Entry>> = Vec::new();
    for (di, d) in dirs.iter().enumerate() {
        let mut list = Vec::new();
        let mut used = Vec::new();
        for (name, _) in &d.dir.dirs {
            let idx = dirs.iter().position(|x| x.parent == di && x.name == *name).unwrap();
            let short = unique(&short_name(name, true), &mut used);
            list.push(Entry { short, sub: Some(idx), file: None, long: name.clone() });
        }
        for (name, data) in &d.dir.files {
            files.push(data);
            let short = format!("{};1", unique(&short_name(name, false), &mut used));
            list.push(Entry { short, sub: None, file: Some(files.len() - 1), long: name.clone() });
        }
        entries.push(list);
    }
    let nd = dirs.len();

    // Layout: 16 system area, PVD, SVD, terminator, 4 path tables, directories (primary, Joliet), files.
    let path_len_p = path_table(&dirs, false, false).len();
    let path_len_j = path_table(&dirs, true, false).len();
    if path_len_p > SECTOR || path_len_j > SECTOR {
        bail!("too many directories for the ISO writer");
    }
    let first_dir = 23usize;
    let dir_lba_p = |i: usize| (first_dir + i) as u32;
    let dir_lba_j = |i: usize| (first_dir + nd + i) as u32;
    let mut next = first_dir + 2 * nd;
    let mut file_lba = Vec::new();
    for f in &files {
        file_lba.push(next as u32);
        next += f.len().div_ceil(SECTOR).max(1);
    }
    let total = next;
    let mut img = vec![0u8; total * SECTOR];
    let now = chrono::Utc::now();

    // Directory sectors.
    let dir_size = |_di: usize, _joliet: bool| SECTOR;
    for (di, d) in dirs.iter().enumerate() {
        for joliet in [false, true] {
            let lba = if joliet { dir_lba_j(di) } else { dir_lba_p(di) };
            let parent_lba = |p: usize| if joliet { dir_lba_j(p) } else { dir_lba_p(p) };
            let mut buf = Vec::new();
            buf.extend(dir_record(&[0], lba, dir_size(di, joliet) as u32, true, &now));
            buf.extend(dir_record(&[1], parent_lba(d.parent), dir_size(d.parent, joliet) as u32, true, &now));
            let mut list: Vec<(Vec<u8>, &Entry)> = entries[di]
                .iter()
                .map(|e| (if joliet { ucs2(&e.long) } else { e.short.as_bytes().to_vec() }, e))
                .collect();
            list.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, e) in list {
                let rec = if let Some(s) = e.sub {
                    dir_record(&name, if joliet { dir_lba_j(s) } else { dir_lba_p(s) }, SECTOR as u32, true, &now)
                } else {
                    let f = e.file.unwrap();
                    dir_record(&name, file_lba[f], files[f].len() as u32, false, &now)
                };
                // A record must not straddle a sector boundary.
                if buf.len() % SECTOR + rec.len() > SECTOR {
                    bail!("directory too large for the ISO writer");
                }
                buf.extend(rec);
            }
            if buf.len() > SECTOR {
                bail!("directory too large for the ISO writer");
            }
            img[lba as usize * SECTOR..lba as usize * SECTOR + buf.len()].copy_from_slice(&buf);
        }
    }
    for (i, f) in files.iter().enumerate() {
        let o = file_lba[i] as usize * SECTOR;
        img[o..o + f.len()].copy_from_slice(f);
    }

    // Path tables.
    for (sector, joliet, big) in [(19, false, false), (20, false, true), (21, true, false), (22, true, true)] {
        let t = path_table_lba(&dirs, joliet, big, |i| if joliet { dir_lba_j(i) } else { dir_lba_p(i) });
        img[sector * SECTOR..sector * SECTOR + t.len()].copy_from_slice(&t);
    }

    // Volume descriptors.
    let label_p = b.label.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(32).collect::<String>();
    for (sector, joliet) in [(16usize, false), (17, true)] {
        let mut v = [0u8; SECTOR];
        v[0] = if joliet { 2 } else { 1 };
        v[1..6].copy_from_slice(b"CD001");
        v[6] = 1;
        let text = |v: &mut [u8], at: usize, len: usize, s: &str| {
            if joliet {
                let u = ucs2(s);
                for k in 0..len / 2 {
                    let (hi, lo) = if 2 * k + 1 < u.len() { (u[2 * k], u[2 * k + 1]) } else { (0, 0x20) };
                    v[at + 2 * k] = hi;
                    v[at + 2 * k + 1] = lo;
                }
            } else {
                for k in 0..len {
                    v[at + k] = s.as_bytes().get(k).copied().unwrap_or(b' ');
                }
            }
        };
        text(&mut v, 8, 32, "");
        text(&mut v, 40, 32, if joliet { &b.label } else { &label_p });
        both32(&mut v[80..88], total as u32);
        if joliet {
            v[88..91].copy_from_slice(&[0x25, 0x2F, 0x45]);
        }
        both16(&mut v[120..124], 1);
        both16(&mut v[124..128], 1);
        both16(&mut v[128..132], SECTOR as u16);
        let plen = if joliet { path_len_j } else { path_len_p } as u32;
        both32(&mut v[132..140], plen);
        let (l, m) = if joliet { (21u32, 22u32) } else { (19, 20) };
        v[140..144].copy_from_slice(&l.to_le_bytes());
        v[148..152].copy_from_slice(&m.to_be_bytes());
        let root = dir_record(&[0], if joliet { dir_lba_j(0) } else { dir_lba_p(0) }, SECTOR as u32, true, &now);
        v[156..156 + root.len()].copy_from_slice(&root);
        for (at, len) in [(190, 128), (318, 128), (446, 128), (574, 128), (702, 37), (739, 37), (776, 37)] {
            text(&mut v, at, len, "");
        }
        let stamp = now.format("%Y%m%d%H%M%S00").to_string();
        for at in [813, 830, 864] {
            v[at..at + 16].copy_from_slice(stamp.as_bytes());
            v[at + 16] = 0;
        }
        v[847..863].copy_from_slice(b"0000000000000000");
        v[881] = 1;
        img[sector * SECTOR..(sector + 1) * SECTOR].copy_from_slice(&v);
    }
    let o = 18 * SECTOR;
    img[o] = 255;
    img[o + 1..o + 6].copy_from_slice(b"CD001");
    img[o + 6] = 1;
    Ok(img)
}

fn both16(out: &mut [u8], v: u16) {
    out[0..2].copy_from_slice(&v.to_le_bytes());
    out[2..4].copy_from_slice(&v.to_be_bytes());
}

fn both32(out: &mut [u8], v: u32) {
    out[0..4].copy_from_slice(&v.to_le_bytes());
    out[4..8].copy_from_slice(&v.to_be_bytes());
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
}

/// 8.3 name in d-characters: `autounattend.xml` -> `AUTOUNAT.XML`.
fn short_name(name: &str, dir: bool) -> String {
    let clean = |s: &str, max: usize| -> String {
        s.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(max).collect()
    };
    if dir {
        return clean(name, 8);
    }
    match name.rsplit_once('.') {
        Some((base, ext)) if !base.is_empty() => format!("{}.{}", clean(base, 8), clean(ext, 3)),
        _ => format!("{}.", clean(name, 8)),
    }
}

fn unique(name: &str, used: &mut Vec<String>) -> String {
    let mut n = name.to_string();
    let mut k = 1;
    while used.contains(&n) {
        let (base, ext) = match name.rsplit_once('.') {
            Some((b, e)) => (b, format!(".{e}")),
            None => (name, String::new()),
        };
        let suffix = k.to_string();
        let keep = base.len().saturating_sub(suffix.len()).min(base.len());
        n = format!("{}{suffix}{ext}", &base[..keep]);
        k += 1;
    }
    used.push(n.clone());
    n
}

fn dir_record(name: &[u8], lba: u32, size: u32, is_dir: bool, now: &chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    use chrono::{Datelike, Timelike};
    let mut len = 33 + name.len();
    if len % 2 == 1 {
        len += 1;
    }
    let mut r = vec![0u8; len];
    r[0] = len as u8;
    r[2..6].copy_from_slice(&lba.to_le_bytes());
    r[6..10].copy_from_slice(&lba.to_be_bytes());
    r[10..14].copy_from_slice(&size.to_le_bytes());
    r[14..18].copy_from_slice(&size.to_be_bytes());
    r[18] = (now.year() - 1900) as u8;
    r[19] = now.month() as u8;
    r[20] = now.day() as u8;
    r[21] = now.hour() as u8;
    r[22] = now.minute() as u8;
    r[23] = now.second() as u8;
    r[25] = if is_dir { 2 } else { 0 };
    r[28..30].copy_from_slice(&1u16.to_le_bytes());
    r[30..32].copy_from_slice(&1u16.to_be_bytes());
    r[32] = name.len() as u8;
    r[33..33 + name.len()].copy_from_slice(name);
    r
}

fn path_table(dirs: &[FlatDir], joliet: bool, big: bool) -> Vec<u8> {
    path_table_lba(dirs, joliet, big, |_| 0)
}

fn path_table_lba(dirs: &[FlatDir], joliet: bool, big: bool, lba: impl Fn(usize) -> u32) -> Vec<u8> {
    let mut t = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let name: Vec<u8> = if i == 0 {
            vec![0]
        } else if joliet {
            ucs2(&d.name)
        } else {
            short_name(&d.name, true).into_bytes()
        };
        t.push(name.len() as u8);
        t.push(0);
        let (l, p) = (lba(i), (d.parent + 1) as u16);
        if big {
            t.extend(l.to_be_bytes());
            t.extend(p.to_be_bytes());
        } else {
            t.extend(l.to_le_bytes());
            t.extend(p.to_le_bytes());
        }
        t.extend(&name);
        if name.len() % 2 == 1 {
            t.push(0);
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le32(b: &[u8]) -> u32 {
        u32::from_le_bytes(b[..4].try_into().unwrap())
    }

    /// Walks a directory and collects (path, content) of all files.
    fn walk(img: &[u8], lba: u32, size: u32, joliet: bool, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
        let base = lba as usize * SECTOR;
        let data = &img[base..base + size as usize];
        let mut p = 0;
        while p < data.len() && data[p] != 0 {
            let rec = &data[p..p + data[p] as usize];
            p += rec.len();
            let nlen = rec[32] as usize;
            let raw = &rec[33..33 + nlen];
            if raw == [0] || raw == [1] {
                continue;
            }
            let mut name = if joliet {
                let u: Vec<u16> = raw.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                String::from_utf16(&u).unwrap()
            } else {
                String::from_utf8(raw.to_vec()).unwrap()
            };
            let (ext, sz) = (le32(&rec[2..]), le32(&rec[10..]));
            if rec[25] & 2 != 0 {
                walk(img, ext, sz, joliet, &format!("{prefix}{name}/"), out);
            } else {
                if !joliet {
                    name = name.trim_end_matches(";1").to_string();
                }
                let s = ext as usize * SECTOR;
                out.push((format!("{prefix}{name}"), img[s..s + sz as usize].to_vec()));
            }
        }
    }

    fn read(img: &[u8], sector: usize) -> Vec<(String, Vec<u8>)> {
        let v = &img[sector * SECTOR..(sector + 1) * SECTOR];
        assert_eq!(&v[1..6], b"CD001");
        let root = &v[156..190];
        let mut out = Vec::new();
        walk(img, le32(&root[2..]), le32(&root[10..]), sector == 17, "", &mut out);
        out
    }

    #[test]
    fn roundtrip_joliet_and_primary() {
        let mut b = IsoBuilder::new("cidata");
        let big = vec![7u8; 5000];
        b.add_file("user-data", b"#cloud-config\n".to_vec());
        b.add_file("meta-data", Vec::new());
        b.add_file("sub/dir/autounattend.xml", big.clone());
        let img = b.build().unwrap();
        assert_eq!(img.len() % SECTOR, 0);
        // Label of the primary descriptor.
        assert_eq!(&img[16 * SECTOR + 40..16 * SECTOR + 46], b"CIDATA");
        assert_eq!(img[18 * SECTOR], 255);

        let mut joliet = read(&img, 17);
        joliet.sort();
        let names: Vec<_> = joliet.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["meta-data", "sub/dir/autounattend.xml", "user-data"]);
        assert_eq!(joliet[0].1, b"");
        assert_eq!(joliet[1].1, big);
        assert_eq!(joliet[2].1, b"#cloud-config\n");

        let mut primary = read(&img, 16);
        primary.sort();
        let names: Vec<_> = primary.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["META_DAT.", "SUB/DIR/AUTOUNAT.XML", "USER_DAT."]);
        assert_eq!(primary[1].1, big);
    }

    #[test]
    fn colliding_short_names_stay_unique() {
        let mut b = IsoBuilder::new("X");
        b.add_file("longfilename1.txt", b"a".to_vec());
        b.add_file("longfilename2.txt", b"b".to_vec());
        let img = b.build().unwrap();
        let p = read(&img, 16);
        assert_eq!(p.len(), 2);
        assert_ne!(p[0].0, p[1].0);
        let j = read(&img, 17);
        assert!(j.iter().any(|(n, c)| n == "longfilename2.txt" && c == b"b"));
    }
}
