//! Read-only qcow2 (version 2 and 3) reader, used only to import images.
//!
//! VMs never run from qcow2; [`crate::tools::import_qcow2`] converts it to
//! VHDX or RAW. The file is untrusted: every offset, size and table is
//! checked against the file length and hard limits before it is used,
//! allocations are capped, arithmetic is checked and problems are errors.
//!
//! Refused with a clear message: backing files and external data files
//! (following such a path would read other files of the host), encryption,
//! extended L2 entries, zstd-compressed clusters (no zstd library in the
//! tree) and unknown incompatible features. Snapshots inside the image are
//! ignored (the active state is read).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::DiskImage;

pub const MAGIC: [u8; 4] = *b"QFI\xfb";

const MIN_CLUSTER_BITS: u32 = 9;
const MAX_CLUSTER_BITS: u32 = 21;
/// Largest virtual disk accepted (the VHDX limit is 64 TiB).
const MAX_VIRTUAL_SIZE: u64 = 64 << 40;
/// Largest L1 table accepted in bytes.
const MAX_L1_BYTES: u64 = 64 << 20;
/// L2 tables kept in memory.
const L2_CACHE: usize = 32;
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;

const INCOMPAT_DIRTY: u64 = 1 << 0;
const INCOMPAT_CORRUPT: u64 = 1 << 1;
const INCOMPAT_EXTERNAL_DATA: u64 = 1 << 2;
const INCOMPAT_COMPRESSION_TYPE: u64 = 1 << 3;
const INCOMPAT_EXTENDED_L2: u64 = 1 << 4;
const EXT_END: u32 = 0;
const EXT_EXTERNAL_DATA_FILE: u32 = 0x4441_5441;

/// True if the file starts with the qcow2 magic.
pub fn is_qcow2(path: &Path) -> bool {
    let mut sig = [0u8; 4];
    File::open(path).and_then(|mut f| f.read_exact(&mut sig)).is_ok() && sig == MAGIC
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}
fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}

enum Mapping {
    /// Unallocated or zero cluster.
    Zero,
    Plain(u64),
    Compressed { offset: u64, len: u64 },
}

pub struct Qcow2Disk<R: Read + Seek + Send = File> {
    file: RefCell<R>,
    file_len: u64,
    size: u64,
    cluster_size: u64,
    cluster_bits: u32,
    l2_entries: u64,
    v3: bool,
    zstd: bool,
    l1: Vec<u64>,
    l2_cache: RefCell<HashMap<u64, Vec<u64>>>,
}

impl Qcow2Disk<File> {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        Self::from_reader(file).with_context(|| format!("{} is not an importable qcow2 image", path.display()))
    }
}

/// Walks the header extensions and refuses an external data file name.
fn scan_extensions<R: Read + Seek>(r: &mut R, start: u64, limit: u64) -> Result<()> {
    let mut pos = start;
    for _ in 0..256 {
        if pos.checked_add(8).is_none_or(|e| e > limit) {
            return Ok(());
        }
        let mut hd = [0u8; 8];
        r.seek(SeekFrom::Start(pos))?;
        r.read_exact(&mut hd)?;
        let (ty, len) = (be32(&hd, 0), be32(&hd, 4) as u64);
        if ty == EXT_END {
            return Ok(());
        }
        if ty == EXT_EXTERNAL_DATA_FILE {
            bail!("the image names an external data file; refusing to follow it");
        }
        pos = pos.checked_add(8 + len.div_ceil(8) * 8).context("overflow in header extensions")?;
    }
    bail!("too many header extensions")
}

impl<R: Read + Seek + Send> Qcow2Disk<R> {
    pub fn from_reader(mut r: R) -> Result<Self> {
        let file_len = r.seek(SeekFrom::End(0))?;
        r.seek(SeekFrom::Start(0))?;
        let mut h = vec![0u8; 112.min(file_len as usize)];
        r.read_exact(&mut h).context("file too short for a qcow2 header")?;
        if h.len() < 72 || h[..4] != MAGIC {
            bail!("not a qcow2 file (bad magic)");
        }
        let version = be32(&h, 4);
        if version != 2 && version != 3 {
            bail!("unsupported qcow2 version {version}");
        }
        if be64(&h, 8) != 0 || be32(&h, 16) != 0 {
            bail!("the image uses a backing file; importing it could pull other files of this computer into the disk. Flatten it first (qemu-img convert) and import the result");
        }
        let cluster_bits = be32(&h, 20);
        if !(MIN_CLUSTER_BITS..=MAX_CLUSTER_BITS).contains(&cluster_bits) {
            bail!("invalid cluster size (2^{cluster_bits})");
        }
        let cluster_size = 1u64 << cluster_bits;
        let size = be64(&h, 24);
        if size > MAX_VIRTUAL_SIZE {
            bail!("virtual size {size} exceeds the supported maximum of 64 TiB");
        }
        if be32(&h, 32) != 0 {
            bail!("the image is encrypted; decrypt it first (qemu-img convert) and import the result");
        }
        let l1_size = be32(&h, 36) as u64;
        let l1_offset = be64(&h, 40);

        let mut zstd = false;
        let mut ext_start = 72;
        if version == 3 {
            if h.len() < 104 {
                bail!("truncated qcow2 v3 header");
            }
            let incompat = be64(&h, 72);
            if incompat & INCOMPAT_CORRUPT != 0 {
                bail!("the image is marked corrupt");
            }
            if incompat & INCOMPAT_EXTERNAL_DATA != 0 {
                bail!("the image uses an external data file; refusing to follow it");
            }
            if incompat & INCOMPAT_EXTENDED_L2 != 0 {
                bail!("extended L2 entries are not supported");
            }
            let known = INCOMPAT_DIRTY | INCOMPAT_CORRUPT | INCOMPAT_EXTERNAL_DATA | INCOMPAT_COMPRESSION_TYPE | INCOMPAT_EXTENDED_L2;
            if incompat & !known != 0 {
                bail!("unknown incompatible features {:#x}", incompat & !known);
            }
            let header_len = be32(&h, 100) as u64;
            if header_len < 104 || header_len > cluster_size {
                bail!("invalid header length {header_len}");
            }
            ext_start = header_len;
            if incompat & INCOMPAT_COMPRESSION_TYPE != 0 {
                if h.len() < 105 {
                    bail!("truncated qcow2 header");
                }
                match h[104] {
                    0 => {}
                    1 => zstd = true,
                    t => bail!("unknown compression type {t}"),
                }
            }
        }
        scan_extensions(&mut r, ext_start, cluster_size.min(file_len))?;

        let l2_entries = cluster_size / 8;
        let span = cluster_size.checked_mul(l2_entries).context("overflow")?;
        let needed_l1 = size.div_ceil(span);
        if l1_size < needed_l1 {
            bail!("L1 table too small ({l1_size} entries, {needed_l1} needed)");
        }
        let l1_bytes = l1_size.checked_mul(8).context("overflow")?;
        if l1_bytes > MAX_L1_BYTES {
            bail!("L1 table of {l1_bytes} bytes is unreasonably large");
        }
        let l1 = if needed_l1 == 0 {
            Vec::new()
        } else if l1_offset == 0 {
            vec![0; needed_l1 as usize]
        } else {
            if l1_offset % 8 != 0 || l1_offset.checked_add(l1_bytes).is_none_or(|e| e > file_len) {
                bail!("L1 table outside the file");
            }
            // Only the entries the virtual size needs; the rest is ignored.
            let mut raw = vec![0u8; needed_l1 as usize * 8];
            r.seek(SeekFrom::Start(l1_offset))?;
            r.read_exact(&mut raw).context("read L1 table")?;
            raw.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect()
        };
        Ok(Qcow2Disk {
            file: RefCell::new(r),
            file_len,
            size,
            cluster_size,
            cluster_bits,
            l2_entries,
            v3: version == 3,
            zstd,
            l1,
            l2_cache: RefCell::new(HashMap::new()),
        })
    }

    /// Reads up to `buf.len()` bytes at `off`; bytes beyond the end of the
    /// file read as zeros (writers may leave the last cluster short).
    fn read_file(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        if off >= self.file_len {
            bail!("offset {off:#x} is beyond the end of the file");
        }
        let avail = ((self.file_len - off) as usize).min(buf.len());
        let mut f = self.file.borrow_mut();
        f.seek(SeekFrom::Start(off))?;
        f.read_exact(&mut buf[..avail]).with_context(|| format!("read at file offset {off:#x}"))?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn l2_table(&self, l2_offset: u64) -> Result<Vec<u64>> {
        if let Some(t) = self.l2_cache.borrow().get(&l2_offset) {
            return Ok(t.clone());
        }
        if l2_offset % self.cluster_size != 0 || l2_offset.checked_add(self.cluster_size).is_none_or(|e| e > self.file_len) {
            bail!("L2 table at {l2_offset:#x} is outside the file or misaligned");
        }
        let mut raw = vec![0u8; self.cluster_size as usize];
        self.read_file(l2_offset, &mut raw)?;
        let table: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
        let mut cache = self.l2_cache.borrow_mut();
        if cache.len() >= L2_CACHE {
            cache.clear();
        }
        cache.insert(l2_offset, table.clone());
        Ok(table)
    }

    fn map(&self, cluster: u64) -> Result<Mapping> {
        let l1_entry = *self.l1.get((cluster / self.l2_entries) as usize).context("cluster beyond the L1 table")?;
        let l2_offset = l1_entry & OFFSET_MASK;
        if l2_offset == 0 {
            return Ok(Mapping::Zero);
        }
        let table = self.l2_table(l2_offset)?;
        let e = table[(cluster % self.l2_entries) as usize];
        if e & L2_COMPRESSED != 0 {
            let x = 62 - (self.cluster_bits - 8);
            let offset = e & ((1u64 << x) - 1);
            let sectors = ((e >> x) & ((1u64 << (self.cluster_bits - 8)) - 1)) + 1;
            let len = (sectors * 512).saturating_sub(offset & 511);
            if offset >= self.file_len {
                bail!("compressed cluster at {offset:#x} is outside the file");
            }
            return Ok(Mapping::Compressed { offset, len: len.min(self.file_len - offset) });
        }
        if self.v3 && e & L2_ZERO != 0 {
            return Ok(Mapping::Zero);
        }
        let offset = e & OFFSET_MASK;
        if offset == 0 {
            return Ok(Mapping::Zero);
        }
        if offset % self.cluster_size != 0 || offset >= self.file_len {
            bail!("data cluster at {offset:#x} is misaligned or outside the file");
        }
        Ok(Mapping::Plain(offset))
    }

    fn read_cluster(&self, cluster: u64, out: &mut [u8]) -> Result<()> {
        match self.map(cluster)? {
            Mapping::Zero => out.fill(0),
            Mapping::Plain(off) => self.read_file(off, out)?,
            Mapping::Compressed { offset, len } => {
                if self.zstd {
                    bail!("the image uses zstd-compressed clusters, which are not supported; convert it with qemu-img first");
                }
                let mut comp = vec![0u8; len as usize];
                self.read_file(offset, &mut comp)?;
                let mut dec = flate2::read::DeflateDecoder::new(&comp[..]);
                let mut got = 0;
                while got < out.len() {
                    match dec.read(&mut out[got..]) {
                        Ok(0) => break,
                        Ok(n) => got += n,
                        Err(e) => bail!("corrupt compressed cluster {cluster}: {e}"),
                    }
                }
                out[got..].fill(0);
            }
        }
        Ok(())
    }
}

impl<R: Read + Seek + Send> DiskImage for Qcow2Disk<R> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset.checked_add(buf.len() as u64).is_none_or(|e| e > self.size) {
            bail!("read outside the disk ({offset:#x}+{})", buf.len());
        }
        let mut cluster_buf: Vec<u8> = Vec::new();
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let (cluster, inner) = (pos >> self.cluster_bits, (pos & (self.cluster_size - 1)) as usize);
            let n = (self.cluster_size as usize - inner).min(buf.len() - done);
            if inner == 0 && n == self.cluster_size as usize {
                self.read_cluster(cluster, &mut buf[done..done + n])?;
            } else {
                cluster_buf.resize(self.cluster_size as usize, 0);
                self.read_cluster(cluster, &mut cluster_buf)?;
                buf[done..done + n].copy_from_slice(&cluster_buf[inner..inner + n]);
            }
            done += n;
        }
        Ok(())
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<()> {
        bail!("qcow2 images are read-only (import only)")
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        true
    }

    /// False when every L1 entry of the range is empty.
    fn may_have_data(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        let span = self.cluster_size * self.l2_entries;
        let first = offset / span;
        let last = offset.saturating_add(len - 1) / span;
        (first..=last).any(|i| self.l1.get(i as usize).is_none_or(|e| e & OFFSET_MASK != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    const CB: u32 = 12;
    const CS: usize = 1 << CB;

    enum Kind {
        Data(Vec<u8>),
        Zero,
        Compressed(Vec<u8>),
    }

    /// Builds a small qcow2 in memory: header, one L1 cluster, then L2 and
    /// data clusters. `clusters` maps guest cluster index to contents.
    fn build(version: u32, vsize: u64, clusters: &[(u64, Kind)], incompat: u64, tweak: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let l2n = (CS / 8) as u64;
        let mut img = vec![0u8; CS * 2]; // header + L1
        let mut l2s: HashMap<u64, usize> = HashMap::new(); // l1 index -> file offset
        let mut entries: Vec<(u64, u64)> = Vec::new(); // (cluster, l2 entry)
        for (idx, kind) in clusters {
            let l1i = idx / l2n;
            if !l2s.contains_key(&l1i) {
                l2s.insert(l1i, img.len());
                img.extend(vec![0u8; CS]);
            }
            let e = match kind {
                Kind::Data(d) => {
                    let off = img.len() as u64;
                    let mut c = d.clone();
                    c.resize(CS, 0);
                    img.extend(c);
                    off | (1 << 63)
                }
                Kind::Zero => L2_ZERO,
                Kind::Compressed(d) => {
                    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                    enc.write_all(d).unwrap();
                    let comp = enc.finish().unwrap();
                    let off = img.len() as u64;
                    img.extend(&comp);
                    img.resize(img.len().div_ceil(CS) * CS, 0);
                    let sectors = (off + comp.len() as u64 - 1) / 512 - off / 512; // additional sectors
                    let x = 62 - (CB - 8);
                    L2_COMPRESSED | (sectors << x) | off
                }
            };
            entries.push((*idx, e));
        }
        for (idx, e) in entries {
            let l2off = l2s[&(idx / l2n)];
            let at = l2off + (idx % l2n) as usize * 8;
            img[at..at + 8].copy_from_slice(&e.to_be_bytes());
        }
        let l1_size = vsize.div_ceil(CS as u64 * l2n).max(1);
        for (l1i, off) in &l2s {
            let at = CS + *l1i as usize * 8;
            img[at..at + 8].copy_from_slice(&((*off as u64) | (1 << 63)).to_be_bytes());
        }
        img[..4].copy_from_slice(&MAGIC);
        img[4..8].copy_from_slice(&version.to_be_bytes());
        img[20..24].copy_from_slice(&CB.to_be_bytes());
        img[24..32].copy_from_slice(&vsize.to_be_bytes());
        img[36..40].copy_from_slice(&(l1_size as u32).to_be_bytes());
        img[40..48].copy_from_slice(&(CS as u64).to_be_bytes());
        if version == 3 {
            img[72..80].copy_from_slice(&incompat.to_be_bytes());
            img[96..100].copy_from_slice(&4u32.to_be_bytes());
            img[100..104].copy_from_slice(&104u32.to_be_bytes());
        }
        tweak(&mut img);
        img
    }

    fn open(img: Vec<u8>) -> Result<Qcow2Disk<Cursor<Vec<u8>>>> {
        Qcow2Disk::from_reader(Cursor::new(img))
    }

    fn pat(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed) | 1).collect()
    }

    fn sample(version: u32) -> Vec<u8> {
        build(
            version,
            64 * CS as u64,
            &[(0, Kind::Data(pat(CS, 1))), (2, Kind::Zero), (3, Kind::Compressed(pat(CS, 9))), (63, Kind::Data(pat(100, 5)))],
            0,
            |_| {},
        )
    }

    #[test]
    fn reads_plain_zero_compressed_and_holes() {
        for v in [2, 3] {
            let mut d = open(sample(v)).unwrap();
            assert_eq!(d.size(), 64 * CS as u64);
            let mut b = vec![0u8; CS];
            d.read_at(0, &mut b).unwrap();
            assert_eq!(b, pat(CS, 1));
            d.read_at(CS as u64, &mut b).unwrap(); // unallocated
            assert!(b.iter().all(|&x| x == 0));
            d.read_at(3 * CS as u64, &mut b).unwrap();
            assert_eq!(b, pat(CS, 9));
            // Unaligned read across clusters 0 and 1.
            let mut u = vec![0u8; 200];
            d.read_at(CS as u64 - 100, &mut u).unwrap();
            assert_eq!(&u[..100], &pat(CS, 1)[CS - 100..]);
            assert!(u[100..].iter().all(|&x| x == 0));
            d.read_at(63 * CS as u64, &mut b).unwrap();
            assert_eq!(&b[..100], &pat(100, 5)[..]);
            assert!(d.read_at(64 * CS as u64 - 1, &mut [0u8; 2]).is_err());
            assert!(d.write_at(0, b"x").is_err());
        }
    }

    #[test]
    fn v3_zero_flag_only_in_v3() {
        // In v2 bit 0 is reserved and the (zero) offset still means unallocated.
        let mut d = open(sample(2)).unwrap();
        let mut b = vec![1u8; CS];
        d.read_at(2 * CS as u64, &mut b).unwrap();
        assert!(b.iter().all(|&x| x == 0));
    }

    #[test]
    fn refuses_backing_file() {
        let img = build(3, CS as u64, &[], 0, |i| {
            i[8..16].copy_from_slice(&512u64.to_be_bytes());
            i[16..20].copy_from_slice(&4u32.to_be_bytes());
        });
        assert!(open(img).err().unwrap().to_string().contains("backing file"));
    }

    #[test]
    fn refuses_encryption_external_data_and_unknown_features() {
        let img = build(3, CS as u64, &[], 0, |i| i[32..36].copy_from_slice(&1u32.to_be_bytes()));
        assert!(open(img).err().unwrap().to_string().contains("encrypted"));
        let img = build(3, CS as u64, &[], INCOMPAT_EXTERNAL_DATA, |_| {});
        assert!(open(img).err().unwrap().to_string().contains("external data"));
        let img = build(3, CS as u64, &[], 1 << 20, |_| {});
        assert!(open(img).err().unwrap().to_string().contains("unknown incompatible"));
        let img = build(3, CS as u64, &[], INCOMPAT_CORRUPT, |_| {});
        assert!(open(img).err().unwrap().to_string().contains("corrupt"));
        // External data file as header extension even without the feature bit.
        let img = build(3, CS as u64, &[], 0, |i| {
            i[104..108].copy_from_slice(&EXT_EXTERNAL_DATA_FILE.to_be_bytes());
            i[108..112].copy_from_slice(&4u32.to_be_bytes());
        });
        assert!(open(img).err().unwrap().to_string().contains("external data"));
    }

    #[test]
    fn zstd_is_reported_when_needed() {
        let mut img = build(3, 4 * CS as u64, &[(0, Kind::Compressed(pat(CS, 3)))], INCOMPAT_COMPRESSION_TYPE, |i| {
            i[104] = 1;
            i[100..104].copy_from_slice(&112u32.to_be_bytes());
        });
        img.resize(img.len() + 8, 0);
        let mut d = open(img).unwrap();
        let err = d.read_at(0, &mut vec![0u8; CS]).unwrap_err().to_string();
        assert!(err.contains("zstd"), "{err}");
    }

    #[test]
    fn malformed_files_give_errors_not_panics() {
        // Truncations at every length of a valid image.
        let good = sample(3);
        for cut in (0..good.len()).step_by(37) {
            let _ = open(good[..cut].to_vec()).and_then(|mut d| {
                let mut b = vec![0u8; d.size().min(1 << 20) as usize];
                d.read_at(0, &mut b)
            });
        }
        // Bad magic, version, cluster bits, size.
        assert!(open(vec![0u8; 200]).is_err());
        assert!(open(build(4, CS as u64, &[], 0, |_| {})).is_err());
        assert!(open(build(2, CS as u64, &[], 0, |i| i[20..24].copy_from_slice(&40u32.to_be_bytes()))).is_err());
        assert!(open(build(2, CS as u64, &[], 0, |i| i[20..24].copy_from_slice(&3u32.to_be_bytes()))).is_err());
        assert!(open(build(2, 0, &[], 0, |i| i[24..32].copy_from_slice(&u64::MAX.to_be_bytes()))).is_err());
        // L1 too small for the size, L1 offset outside the file, huge L1.
        assert!(open(build(2, CS as u64, &[], 0, |i| i[24..32].copy_from_slice(&(1u64 << 40).to_be_bytes()))).is_err());
        assert!(open(build(2, CS as u64, &[], 0, |i| i[40..48].copy_from_slice(&(1u64 << 50).to_be_bytes()))).is_err());
        assert!(open(build(2, CS as u64, &[], 0, |i| i[36..40].copy_from_slice(&u32::MAX.to_be_bytes()))).is_err());
        assert!(open(build(2, CS as u64, &[], 0, |i| i[40..48].copy_from_slice(&u64::MAX.to_be_bytes()))).is_err());
        // L2 offset and data offset pointing outside / misaligned, compressed junk.
        let mut img = build(2, 4 * CS as u64, &[(0, Kind::Data(pat(CS, 1)))], 0, |_| {});
        let l2 = (CS * 2) as usize; // first L2 table
        img[CS..CS + 8].copy_from_slice(&(u64::MAX & OFFSET_MASK).to_be_bytes());
        assert!(open(img.clone()).unwrap().read_at(0, &mut [0u8; 8]).is_err());
        img[CS..CS + 8].copy_from_slice(&((l2 as u64 + 512) | 1 << 63).to_be_bytes());
        assert!(open(img.clone()).unwrap().read_at(0, &mut [0u8; 8]).is_err());
        let mut img = build(2, 4 * CS as u64, &[(0, Kind::Data(pat(CS, 1)))], 0, |_| {});
        img[l2..l2 + 8].copy_from_slice(&(1u64 << 40).to_be_bytes());
        assert!(open(img.clone()).unwrap().read_at(0, &mut [0u8; 8]).is_err());
        img[l2..l2 + 8].copy_from_slice(&(CS as u64 * 3 + 512).to_be_bytes());
        assert!(open(img.clone()).unwrap().read_at(0, &mut [0u8; 8]).is_err());
        // Compressed cluster whose data is garbage / points past the end.
        let x = 62 - (CB - 8);
        img[l2..l2 + 8].copy_from_slice(&(L2_COMPRESSED | (7 << x) | (CS as u64 * 2)).to_be_bytes());
        let r = open(img.clone()).unwrap().read_at(0, &mut vec![0u8; CS]);
        assert!(r.is_ok() || r.is_err()); // must simply not panic
        img[l2..l2 + 8].copy_from_slice(&(L2_COMPRESSED | ((1u64 << x) - 1)).to_be_bytes());
        assert!(open(img.clone()).unwrap().read_at(0, &mut vec![0u8; CS]).is_err());
        // Garbage deflate data.
        let mut img = build(2, 4 * CS as u64, &[(0, Kind::Compressed(pat(CS, 1)))], 0, |_| {});
        let at = CS * 3;
        img[at..at + 64].fill(0xff);
        assert!(open(img).unwrap().read_at(0, &mut vec![0u8; CS]).is_err());
    }

    #[test]
    fn decompression_bomb_is_capped() {
        // 100 MiB of zeros deflate to ~100 KiB; only one cluster is produced.
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&vec![0u8; 8 << 20]).unwrap();
        let comp = enc.finish().unwrap();
        let mut img = build(2, 4 * CS as u64, &[(0, Kind::Compressed(vec![0]))], 0, |_| {});
        let off = CS * 3;
        img.truncate(off);
        img.extend(&comp);
        img.resize(img.len().div_ceil(512) * 512, 0);
        let x = 62 - (CB - 8);
        let sectors = ((comp.len() as u64).div_ceil(512) - 1).min((1 << (CB - 8)) - 1);
        let l2 = CS * 2;
        img[l2..l2 + 8].copy_from_slice(&(L2_COMPRESSED | (sectors << x) | off as u64).to_be_bytes());
        let mut d = open(img).unwrap();
        let mut b = vec![1u8; CS];
        let _ = d.read_at(0, &mut b); // truncated stream is fine, memory stays bounded
    }

    #[test]
    fn import_to_vhdx_and_raw() {
        use crate::tools::{import_qcow2, ImportTarget};
        let dir = std::env::temp_dir().join(format!("vc-qcow2-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("a.qcow2");
        std::fs::write(&src, sample(3)).unwrap();
        assert!(is_qcow2(&src));
        let mut expect = vec![0u8; 64 * CS];
        expect[..CS].copy_from_slice(&pat(CS, 1));
        expect[3 * CS..4 * CS].copy_from_slice(&pat(CS, 9));
        expect[63 * CS..63 * CS + 100].copy_from_slice(&pat(100, 5));
        let (v, r) = (dir.join("a.vhdx"), dir.join("a.img"));
        let mut last = (0, 0);
        import_qcow2(&src, &v, ImportTarget::Vhdx, &mut |d, t| last = (d, t)).unwrap();
        assert_eq!(last.0, last.1);
        import_qcow2(&src, &r, ImportTarget::Raw, &mut |_, _| {}).unwrap();
        assert_eq!(std::fs::read(&r).unwrap(), expect);
        let mut d = crate::open(&v, crate::NativeFormat::Vhdx, true).unwrap();
        let mut got = vec![0u8; 64 * CS];
        d.read_at(0, &mut got).unwrap();
        assert_eq!(got, expect);
        assert!(import_qcow2(&src, &r, ImportTarget::Raw, &mut |_, _| {}).is_err()); // exists
        // A refused image leaves nothing behind.
        let bad = dir.join("bad.qcow2");
        std::fs::write(&bad, build(3, CS as u64, &[], 0, |i| i[32..36].copy_from_slice(&1u32.to_be_bytes()))).unwrap();
        let out = dir.join("bad.vhdx");
        assert!(import_qcow2(&bad, &out, ImportTarget::Vhdx, &mut |_, _| {}).is_err());
        assert!(!out.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn may_have_data_uses_l1() {
        let d = open(sample(3)).unwrap();
        assert!(d.may_have_data(0, 10));
        let img = build(3, 1 << 30, &[(0, Kind::Data(pat(CS, 1)))], 0, |_| {});
        let d = open(img).unwrap();
        assert!(d.may_have_data(0, 1));
        assert!(!d.may_have_data(CS as u64 * 512 * 2, 1 << 20));
    }
}
