//! The guest image: one pinned Alpine ISO in a cache directory. The direct
//! boot tests take kernel and initramfs out of the same ISO and add a small
//! init script of their own, so there is a single download and checksum.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use vc_core::catalog::{self, Resolved};

/// Release branch, also the package repository of the fio benchmark.
pub const ALPINE_BRANCH: &str = "v3.25";
const ISO_FILE: &str = "alpine-virt-3.25.1-x86_64.iso";
/// From `<ISO>.sha256` next to the image.
const ISO_SHA256: &str = "898a1dbca84095f8d154feb34c190d2e7d0c158057bf4013b41b666212d57352";

/// Printed by [`INIT`] right before the shell starts.
pub const READY: &str = "VC-GUEST-READY";

/// PID 1 of the direct boot tests: loads the drivers and keeps a root shell
/// on the serial port. ahci is built into the Alpine kernel.
const INIT: &str = r#"#!/bin/sh
/bin/busybox mkdir -p /proc /sys /dev /tmp
/bin/busybox --install -s
export PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/ PS1='# '
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs -o size=75% tmp /tmp
for m in virtio_pci virtio_blk virtio_net af_packet nvme sd_mod; do modprobe $m; done 2>/dev/null
dmesg -n 1
echo VC-GUEST-READY
while :; do setsid cttyhack sh </dev/ttyS0 >/dev/ttyS0 2>&1; done
"#;

pub struct Images {
    pub iso: PathBuf,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
}

/// Downloads the ISO if needed, verifies it and unpacks the boot files into
/// `work` (the temporary directory of the run).
pub fn prepare(cache: &Path, work: &Path) -> Result<Images> {
    let wanted = Resolved {
        file: ISO_FILE.into(),
        url: format!("https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/x86_64/{ISO_FILE}"),
        hash: ISO_SHA256.into(),
    };
    let iso = cache.join(ISO_FILE);
    // The download checks what it fetched; a cached file could have changed.
    if iso.is_file() && sha256(File::open(&iso)?)? != ISO_SHA256 {
        eprintln!("{} does not match its checksum, downloading it again", iso.display());
        fs::remove_file(&iso)?;
    }
    if !iso.is_file() {
        eprintln!("Downloading {}", wanted.url);
        catalog::download_resolved(&wanted, cache, &AtomicBool::new(false), &mut |_, _| {})?;
    }

    let kernel = work.join("vmlinuz");
    fs::write(&kernel, iso_file(&iso, "boot/vmlinuz-virt")?)?;
    // The kernel unpacks concatenated archives; each starts 4-byte aligned.
    let mut initramfs = iso_file(&iso, "boot/initramfs-virt")?;
    initramfs.resize(initramfs.len().next_multiple_of(4), 0);
    initramfs.extend(cpio(&[("vcinit", 0o100755, INIT.as_bytes())]));
    let initrd = work.join("initramfs");
    File::create(&initrd)?.write_all(&initramfs)?;
    Ok(Images { iso, kernel, initrd })
}

pub fn sha256(mut r: impl Read) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match r.read(&mut buf)? {
            0 => break,
            n => hash.update(&buf[..n]),
        }
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// A "newc" cpio archive of `(name, mode, data)`.
fn cpio(files: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (ino, (name, mode, data)) in files.iter().chain(&[("TRAILER!!!", 0, &[][..])]).enumerate() {
        let fields = [ino as u32 + 1, *mode, 0, 0, 1, 0, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0];
        out.extend(b"070701");
        for f in fields {
            out.extend(format!("{f:08X}").bytes());
        }
        out.extend(name.bytes());
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend(*data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

const SECTOR: u64 = 2048;

fn read_at(f: &mut File, sector: u32, len: u32) -> Result<Vec<u8>> {
    f.seek(SeekFrom::Start(sector as u64 * SECTOR))?;
    let mut buf = vec![0; len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads one file out of an ISO 9660 image.
pub fn iso_file(iso: &Path, path: &str) -> Result<Vec<u8>> {
    let mut f = File::open(iso).with_context(|| format!("open {}", iso.display()))?;
    let volume = read_at(&mut f, 16, SECTOR as u32)?;
    ensure!(&volume[1..6] == b"CD001", "{} is no ISO 9660 image", iso.display());
    let mut data = {
        let (_, sector, len) = dir_record(&volume[156..190]).context("bad root directory")?;
        read_at(&mut f, sector, len)?
    };
    for part in path.split('/') {
        let (_, sector, len) = dir_records(&data)
            .into_iter()
            .find(|(name, ..)| name == part)
            .with_context(|| format!("{path} not found in {}", iso.display()))?;
        data = read_at(&mut f, sector, len)?;
    }
    Ok(data)
}

fn dir_records(dir: &[u8]) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    // Records do not cross sectors; a zero length ends a sector.
    for sector in dir.chunks(SECTOR as usize) {
        let mut rest = sector;
        while let Some(&len) = rest.first().filter(|l| **l >= 34 && **l as usize <= rest.len()) {
            out.extend(dir_record(&rest[..len as usize]));
            rest = &rest[len as usize..];
        }
    }
    out
}

/// Name, first sector and length of a directory record.
fn dir_record(r: &[u8]) -> Option<(String, u32, u32)> {
    let le32 = |at: usize| r.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let id_len = *r.get(32)? as usize;
    let id = String::from_utf8_lossy(r.get(33..33 + id_len)?);
    let plain = id.split(';').next().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
    // Rock Ridge "NM" entries hold the real name.
    let mut name = String::new();
    let mut susp = r.get((33 + id_len).next_multiple_of(2)..).unwrap_or_default();
    while susp.len() >= 4 && susp[2] >= 4 && susp[2] as usize <= susp.len() {
        let (entry, next) = susp.split_at(susp[2] as usize);
        if entry.starts_with(b"NM") && entry.len() > 5 {
            name.push_str(&String::from_utf8_lossy(&entry[5..]));
        }
        susp = next;
    }
    Some((if name.is_empty() { plain } else { name }, le32(2)?, le32(10)?))
}

/// Reproducible bytes that do not compress or repeat (xorshift64*).
pub fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend(x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The SHA-256 of `len` bytes at `offset` of a file.
pub fn sha256_range(path: &Path, offset: u64, len: u64) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    if f.metadata()?.len() < offset + len {
        bail!("{} is shorter than {} bytes", path.display(), offset + len);
    }
    f.seek(SeekFrom::Start(offset))?;
    sha256(f.take(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_files_from_an_iso() {
        let mut b = vc_core::iso9660::IsoBuilder::new("TEST");
        let big = pattern(7, 5000);
        b.add_file("boot/kernel", big.clone());
        b.add_file("readme", b"hello".to_vec());
        let path = std::env::temp_dir().join(format!("vc-guest-iso-{}.iso", std::process::id()));
        fs::write(&path, b.build().unwrap()).unwrap();
        let (kernel, readme, missing) = (iso_file(&path, "boot/kernel"), iso_file(&path, "readme"), iso_file(&path, "x"));
        fs::remove_file(&path).unwrap();
        assert_eq!(kernel.unwrap(), big);
        assert_eq!(readme.unwrap(), b"hello");
        assert!(missing.is_err());
    }

    #[test]
    fn rock_ridge_names_win() {
        let mut r = vec![0u8; 33];
        r[2..6].copy_from_slice(&20u32.to_le_bytes());
        r[10..14].copy_from_slice(&99u32.to_le_bytes());
        r[32] = 9;
        r.extend(b"VMLINUZ.;");
        r.extend(b"NM\x11\x01\x00vmlinuz-virt");
        assert_eq!(dir_record(&r), Some(("vmlinuz-virt".into(), 20, 99)));
    }

    #[test]
    fn cpio_is_aligned() {
        let a = cpio(&[("vcinit", 0o100755, b"abc")]);
        assert_eq!(a.len() % 4, 0);
        assert!(a.starts_with(b"070701"));
        // 110 byte header + "vcinit\0" = 117, padded to 120.
        assert_eq!(&a[120..123], b"abc");
        assert_eq!(&a[124..130], b"070701");
    }
}
