//! Offline disk tools: resize, compact, convert and flatten.
//!
//! All of them work on files nobody has open (the VM must be off) and report
//! progress as `(bytes done, bytes total)`. Nothing here knows about VM
//! snapshots: callers must make sure no other image depends on the file
//! (differencing children) before resizing, compacting or converting it.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::vhdx::{self, VhdxDisk};
use crate::{raw, DiskImage, NativeFormat};

const MB: u64 = 1 << 20;

/// Progress callback: bytes processed so far and the total.
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64);

/// Sniffs the format of an existing image (VHDX signature, else raw).
pub fn detect_format(path: &Path) -> Result<NativeFormat> {
    let mut sig = [0u8; 8];
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(if f.read_exact(&mut sig).is_ok() && &sig == b"vhdxfile" { NativeFormat::Vhdx } else { NativeFormat::Raw })
}

/// What `disk info` shows.
#[derive(Debug, Clone)]
pub struct DiskInfo {
    pub format: NativeFormat,
    pub virtual_size: u64,
    pub file_size: u64,
    pub block_size: Option<u64>,
    pub allocated_blocks: Option<usize>,
    pub parent: Option<PathBuf>,
}

pub fn info(path: &Path) -> Result<DiskInfo> {
    let format = detect_format(path)?;
    let file_size = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?.len();
    Ok(match format {
        NativeFormat::Raw => DiskInfo {
            format,
            virtual_size: file_size,
            file_size,
            block_size: None,
            allocated_blocks: None,
            parent: None,
        },
        NativeFormat::Vhdx => {
            let i = VhdxDisk::open(path, true)?.info();
            DiskInfo {
                format,
                virtual_size: i.virtual_size,
                file_size,
                block_size: Some(i.block_size),
                allocated_blocks: Some(i.allocated_blocks),
                parent: i.parent,
            }
        }
    })
}

/// Grows the image to `new_size` bytes (VHDX: rounded up to 1 MiB) and
/// returns the new virtual size. Shrinking is refused.
pub fn resize(path: &Path, new_size: u64) -> Result<u64> {
    match detect_format(path)? {
        NativeFormat::Vhdx => vhdx::grow(path, new_size).with_context(|| format!("resize {}", path.display())),
        NativeFormat::Raw => {
            let old = std::fs::metadata(path)?.len();
            if new_size < old {
                bail!("shrinking a disk is not supported ({old} -> {new_size} bytes)");
            }
            OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|f| f.set_len(new_size))
                .with_context(|| format!("resize {}", path.display()))?;
            Ok(new_size)
        }
    }
}

/// Geometry of the dynamic image written by a copy.
struct Target {
    size: u64,
    block_size: u32,
    logical_sector: u32,
    physical_sector: u32,
}

fn open_source(path: &Path) -> Result<(Box<dyn DiskImage>, Target)> {
    match detect_format(path)? {
        NativeFormat::Raw => {
            let d = raw::RawDisk::open(path, true)?;
            let size = d.size();
            Ok((
                Box::new(d),
                Target { size, block_size: vhdx::DEFAULT_BLOCK_SIZE, logical_sector: 512, physical_sector: 4096 },
            ))
        }
        NativeFormat::Vhdx => {
            let d = VhdxDisk::open(path, true)?;
            let i = d.info();
            // Differencing disks use small blocks; a standalone image gets the default.
            let block_size = if i.parent.is_some() { vhdx::DEFAULT_BLOCK_SIZE } else { i.block_size as u32 };
            Ok((
                Box::new(d),
                Target {
                    size: i.virtual_size,
                    block_size,
                    logical_sector: i.logical_sector_size,
                    physical_sector: i.physical_sector_size,
                },
            ))
        }
    }
}

/// Calls `f(offset, chunk)` for every `chunk_len` slice of `src` that is not
/// all zeros.
fn for_each_data_chunk(
    src: &mut dyn DiskImage,
    chunk_len: u64,
    progress: Progress,
    mut f: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let total = src.size();
    let mut buf = vec![0u8; chunk_len.min(total.max(1)) as usize];
    let mut offset = 0;
    progress(0, total);
    while offset < total {
        let len = chunk_len.min(total - offset);
        if src.may_have_data(offset, len) {
            let chunk = &mut buf[..len as usize];
            src.read_at(offset, chunk).with_context(|| format!("read at offset {offset:#x}"))?;
            if chunk.iter().any(|&b| b != 0) {
                f(offset, chunk)?;
            }
        }
        offset += len;
        progress(offset, total);
    }
    Ok(())
}

/// Writes the virtual contents of `src` into a new dynamic VHDX at `dst`
/// (zero blocks stay unallocated). `dst` must not exist; it is removed again
/// when the copy fails.
fn copy_to_dynamic(src: &mut dyn DiskImage, t: &Target, dst: &Path, progress: Progress) -> Result<()> {
    vhdx::create_dynamic_like(dst, t.size, t.block_size, t.logical_sector, t.physical_sector)?;
    let result = (|| {
        let mut out = VhdxDisk::open(dst, false)?;
        for_each_data_chunk(src, t.block_size as u64, progress, |off, data| {
            out.write_at(off, data).with_context(|| format!("write at offset {off:#x}"))
        })?;
        out.flush()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    result.with_context(|| format!("write {}", dst.display()))
}

/// Sibling path used while a file is being rewritten.
fn temp_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Result of [`compact`] (file sizes in bytes).
#[derive(Debug, Clone, Copy)]
pub struct CompactResult {
    pub before: u64,
    pub after: u64,
}

/// Rewrites a standalone VHDX without unused and all-zero blocks. The new
/// file replaces the old one in a single rename; when it would not be
/// smaller the original is left untouched. Differencing disks are refused
/// (use [`flatten`]).
pub fn compact(path: &Path, progress: Progress) -> Result<CompactResult> {
    if detect_format(path)? != NativeFormat::Vhdx {
        bail!("{} is not a VHDX image", path.display());
    }
    let before = std::fs::metadata(path)?.len();
    let tmp = temp_sibling(path, ".compact.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let (mut src, target) = open_source(path)?;
        if vhdx::parent_of(path)?.is_some() {
            bail!("{} is a differencing disk; flatten it instead of compacting", path.display());
        }
        copy_to_dynamic(src.as_mut(), &target, &tmp, progress)?;
    }
    let after = std::fs::metadata(&tmp)?.len();
    if after >= before {
        let _ = std::fs::remove_file(&tmp);
        return Ok(CompactResult { before, after: before });
    }
    // Replaces the destination atomically (MoveFileEx / rename(2)).
    std::fs::rename(&tmp, path).with_context(|| format!("replace {} with the compacted copy", path.display()))?;
    Ok(CompactResult { before, after })
}

/// Writes the merged view of `src` (a differencing chain, or any image) as a
/// standalone dynamic VHDX at `dst`, which must not exist.
pub fn flatten(src: &Path, dst: &Path, progress: Progress) -> Result<()> {
    if dst.exists() {
        bail!("{} already exists", dst.display());
    }
    let (mut disk, target) = open_source(src).with_context(|| format!("open {}", src.display()))?;
    copy_to_dynamic(disk.as_mut(), &target, dst, progress)
}

/// Converts a raw image into a dynamic VHDX (`dst` must not exist). Raw
/// images whose size is not a multiple of 1 MiB end up with zero padding.
pub fn raw_to_vhdx(src: &Path, dst: &Path, progress: Progress) -> Result<()> {
    if detect_format(src)? != NativeFormat::Raw {
        bail!("{} is not a raw image", src.display());
    }
    flatten(src, dst, progress)
}

/// Converts a VHDX (a differencing chain is merged) into a raw image; `dst`
/// must not exist. Zero blocks are not written, so the file stays sparse
/// where the file system supports it.
pub fn vhdx_to_raw(src: &Path, dst: &Path, progress: Progress) -> Result<()> {
    if detect_format(src)? != NativeFormat::Vhdx {
        bail!("{} is not a VHDX image", src.display());
    }
    let (mut disk, target) = open_source(src).with_context(|| format!("open {}", src.display()))?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .with_context(|| format!("create {}", dst.display()))?;
    let result: Result<()> = (|| {
        out.set_len(target.size)?;
        for_each_data_chunk(disk.as_mut(), 4 * MB, progress, |off, data| {
            out.seek(SeekFrom::Start(off))?;
            out.write_all(data).with_context(|| format!("write at offset {off:#x}"))
        })?;
        out.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        drop(out);
        let _ = std::fs::remove_file(dst);
    }
    result.with_context(|| format!("write {}", dst.display()))
}

/// Target format of [`import_qcow2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportTarget {
    Vhdx,
    Raw,
}

/// Converts a qcow2 image (untrusted; see [`crate::qcow2`]) into a new image
/// at `dst`, which must not exist. Zero clusters stay unallocated, so the
/// result is sparse. `dst` is removed again when the import fails.
pub fn import_qcow2(src: &Path, dst: &Path, target: ImportTarget, progress: Progress) -> Result<()> {
    if dst.exists() {
        bail!("{} already exists", dst.display());
    }
    let mut disk = crate::qcow2::Qcow2Disk::open(src)?;
    match target {
        ImportTarget::Vhdx => {
            let t = Target { size: disk.size(), block_size: vhdx::DEFAULT_BLOCK_SIZE, logical_sector: 512, physical_sector: 4096 };
            copy_to_dynamic(&mut disk, &t, dst, progress)
        }
        ImportTarget::Raw => {
            let mut out = OpenOptions::new().write(true).create_new(true).open(dst).with_context(|| format!("create {}", dst.display()))?;
            let result: Result<()> = (|| {
                out.set_len(disk.size())?;
                for_each_data_chunk(&mut disk, 4 * MB, progress, |off, data| {
                    out.seek(SeekFrom::Start(off))?;
                    out.write_all(data).with_context(|| format!("write at offset {off:#x}"))
                })?;
                out.sync_all()?;
                Ok(())
            })();
            if result.is_err() {
                drop(out);
                let _ = std::fs::remove_file(dst);
            }
            result.with_context(|| format!("write {}", dst.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vhdx::{create_differencing, create_dynamic, DEFAULT_BLOCK_SIZE};
    use uuid::Uuid;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vc-tools-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
    }

    fn read(path: &Path, offset: u64, len: usize) -> Vec<u8> {
        let mut d = crate::open(path, detect_format(path).unwrap(), true).unwrap();
        let mut buf = vec![0u8; len];
        d.read_at(offset, &mut buf).unwrap();
        buf
    }

    fn write(path: &Path, offset: u64, data: &[u8]) {
        let mut d = crate::open(path, detect_format(path).unwrap(), false).unwrap();
        d.write_at(offset, data).unwrap();
        d.flush().unwrap();
    }

    fn no_progress() -> impl FnMut(u64, u64) {
        |_, _| {}
    }

    #[test]
    fn grow_in_place_and_beyond_old_end() {
        let dir = temp_dir();
        let p = dir.join("d.vhdx");
        create_dynamic(&p, 40 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        write(&p, 39 * MB, &pattern(MB as usize, 1));
        assert_eq!(resize(&p, 100 * MB + 5).unwrap(), 101 * MB);
        assert_eq!(info(&p).unwrap().virtual_size, 101 * MB);
        assert_eq!(read(&p, 39 * MB, MB as usize), pattern(MB as usize, 1));
        assert!(read(&p, 41 * MB, 4096).iter().all(|&b| b == 0));
        write(&p, 100 * MB, &pattern(MB as usize, 2));
        write(&p, 40 * MB - 100, &pattern(5000, 3));
        assert_eq!(read(&p, 100 * MB, MB as usize), pattern(MB as usize, 2));
        assert_eq!(read(&p, 40 * MB - 100, 5000), pattern(5000, 3));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn grow_relocates_bat_when_region_is_full() {
        let dir = temp_dir();
        let p = dir.join("d.vhdx");
        // 1 MiB blocks: 1 MiB BAT region holds ~131k entries (~128 GiB).
        vhdx::create_dynamic(&p, 100 * MB, MB as u32).unwrap();
        write(&p, 50 * MB, &pattern(4096, 7));
        let big = 200 * 1024 * MB; // 200 GiB -> more entries than the region holds
        assert_eq!(resize(&p, big).unwrap(), big);
        assert_eq!(read(&p, 50 * MB, 4096), pattern(4096, 7));
        write(&p, big - 4096, &pattern(4096, 8));
        write(&p, 150 * 1024 * MB, &pattern(4096, 9));
        assert_eq!(read(&p, big - 4096, 4096), pattern(4096, 8));
        assert_eq!(read(&p, 150 * 1024 * MB, 4096), pattern(4096, 9));
        assert_eq!(read(&p, 50 * MB, 4096), pattern(4096, 7));
        assert!(std::fs::metadata(&p).unwrap().len() < 100 * MB);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shrink_and_differencing_are_refused() {
        let dir = temp_dir();
        let (base, child) = (dir.join("b.vhdx"), dir.join("c.vhdx"));
        create_dynamic(&base, 40 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        assert!(resize(&base, 10 * MB).is_err());
        create_differencing(&child, &base).unwrap();
        assert!(resize(&child, 80 * MB).is_err());
        assert_eq!(info(&child).unwrap().parent.as_deref(), Some(base.as_path()));
        let raw_path = dir.join("r.img");
        raw::create(&raw_path, 4 * MB).unwrap();
        assert!(resize(&raw_path, MB).is_err());
        assert_eq!(resize(&raw_path, 8 * MB).unwrap(), 8 * MB);
        assert_eq!(std::fs::metadata(&raw_path).unwrap().len(), 8 * MB);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_keeps_data_and_drops_zero_blocks() {
        let dir = temp_dir();
        let p = dir.join("d.vhdx");
        create_dynamic(&p, 200 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        write(&p, 0, &pattern(4096, 1));
        write(&p, 70 * MB, &pattern(MB as usize, 2));
        // A block that was written and then zeroed again stays allocated.
        write(&p, 130 * MB, &pattern(4096, 3));
        write(&p, 130 * MB, &[0u8; 4096]);
        write(&p, 199 * MB, &pattern(MB as usize, 4));
        let before = std::fs::metadata(&p).unwrap().len();
        assert_eq!(info(&p).unwrap().allocated_blocks, Some(4));

        let mut last = (0, 0);
        let res = compact(&p, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(last, (200 * MB, 200 * MB));
        assert_eq!(res.before, before);
        assert!(res.after < before, "{} !< {}", res.after, before);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), res.after);
        assert_eq!(info(&p).unwrap().allocated_blocks, Some(3));
        assert_eq!(read(&p, 0, 4096), pattern(4096, 1));
        assert_eq!(read(&p, 70 * MB, MB as usize), pattern(MB as usize, 2));
        assert!(read(&p, 130 * MB, 4096).iter().all(|&b| b == 0));
        assert_eq!(read(&p, 199 * MB, MB as usize), pattern(MB as usize, 4));
        assert!(!temp_sibling(&p, ".compact.tmp").exists());
        // Still writable afterwards.
        write(&p, 100 * MB, &pattern(512, 5));
        assert_eq!(read(&p, 100 * MB, 512), pattern(512, 5));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_refuses_differencing() {
        let dir = temp_dir();
        let (base, child) = (dir.join("b.vhdx"), dir.join("c.vhdx"));
        create_dynamic(&base, 8 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        create_differencing(&child, &base).unwrap();
        assert!(compact(&child, &mut no_progress()).is_err());
        assert!(!temp_sibling(&child, ".compact.tmp").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn raw_vhdx_round_trip() {
        let dir = temp_dir();
        let (img, vhdx_path, back) = (dir.join("a.img"), dir.join("a.vhdx"), dir.join("b.img"));
        raw::create(&img, 70 * MB).unwrap();
        write(&img, 0, &pattern(10_000, 1));
        write(&img, 33 * MB + 7, &pattern(300_000, 2));
        write(&img, 70 * MB - 512, &pattern(512, 3));

        let mut last = (0, 0);
        raw_to_vhdx(&img, &vhdx_path, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(last, (70 * MB, 70 * MB));
        let i = info(&vhdx_path).unwrap();
        assert_eq!((i.format, i.virtual_size, i.allocated_blocks), (NativeFormat::Vhdx, 70 * MB, Some(3)));
        assert!(i.file_size <= 4 * MB + 3 * 32 * MB, "zero blocks must not be allocated");

        vhdx_to_raw(&vhdx_path, &back, &mut no_progress()).unwrap();
        assert_eq!(std::fs::read(&img).unwrap(), std::fs::read(&back).unwrap());
        // Existing destinations are never overwritten.
        assert!(vhdx_to_raw(&vhdx_path, &back, &mut no_progress()).is_err());
        assert!(raw_to_vhdx(&img, &vhdx_path, &mut no_progress()).is_err());
        assert!(std::fs::read(&img).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn raw_with_odd_size_is_padded() {
        let dir = temp_dir();
        let (img, v) = (dir.join("a.img"), dir.join("a.vhdx"));
        raw::create(&img, 3 * MB + 1000).unwrap();
        write(&img, 3 * MB, &pattern(1000, 6));
        raw_to_vhdx(&img, &v, &mut no_progress()).unwrap();
        assert_eq!(info(&v).unwrap().virtual_size, 4 * MB);
        assert_eq!(read(&v, 3 * MB, 1000), pattern(1000, 6));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn flatten_two_level_chain() {
        let dir = temp_dir();
        let (base, mid, top, flat) = (dir.join("base.vhdx"), dir.join("mid.vhdx"), dir.join("top.vhdx"), dir.join("flat.vhdx"));
        create_dynamic(&base, 100 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        write(&base, 0, &pattern(3 * MB as usize, 1));
        write(&base, 40 * MB, &pattern(4096, 2));
        write(&base, 90 * MB, &pattern(4096, 8));
        create_differencing(&mid, &base).unwrap();
        write(&mid, 1000, &pattern(512, 3));
        write(&mid, 40 * MB, &[0u8; 4096]); // hides the base data
        create_differencing(&top, &mid).unwrap();
        write(&top, 2 * MB, &pattern(4096, 4));
        write(&top, 60 * MB, &pattern(100, 5));

        let expected = read(&top, 0, 100 * MB as usize);
        let mut last = (0, 0);
        flatten(&top, &flat, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(last, (100 * MB, 100 * MB));
        let i = info(&flat).unwrap();
        assert_eq!((i.parent, i.virtual_size), (None, 100 * MB));
        // Independent of the chain.
        std::fs::remove_file(&top).unwrap();
        std::fs::remove_file(&mid).unwrap();
        std::fs::remove_file(&base).unwrap();
        assert_eq!(read(&flat, 0, 100 * MB as usize), expected);
        assert!(read(&flat, 40 * MB, 4096).iter().all(|&b| b == 0));
        assert_eq!(read(&flat, 60 * MB, 100), pattern(100, 5));
        // The flattened image can be converted to raw as well.
        vhdx_to_raw(&flat, &dir.join("flat.img"), &mut no_progress()).unwrap();
        assert_eq!(read(&dir.join("flat.img"), 90 * MB, 4096), pattern(4096, 8));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
