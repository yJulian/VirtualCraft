use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::DiskImage;

/// Holes are punched in units of this size; the rest of a discard is zeroed.
const HOLE_ALIGN: u64 = 4096;

pub struct RawDisk {
    file: File,
    size: u64,
    read_only: bool,
    /// The file was marked sparse (first discard).
    sparse: bool,
}

impl RawDisk {
    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        Self::from_file(file, read_only)
    }

    /// Uses a file that is open already.
    pub fn from_file(file: File, read_only: bool) -> Result<Self> {
        let size = file.metadata()?.len();
        Ok(RawDisk { file, size, read_only, sparse: false })
    }

    fn check_range(&self, offset: u64, len: u64) -> Result<()> {
        if offset.checked_add(len).is_none_or(|end| end > self.size) {
            bail!("access outside the disk ({offset:#x}+{len})");
        }
        Ok(())
    }
}

/// Creates a sparse-friendly raw image (the file is extended, not written).
pub fn create(path: &Path, size: u64) -> Result<()> {
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    file.set_len(size)?;
    Ok(())
}

impl DiskImage for RawDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_data()?;
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Punches a hole for the aligned middle of the range (the image file
    /// becomes sparse) and zeroes the unaligned edges; writes zeros where
    /// the host file system cannot punch holes.
    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            bail!("disk is read-only");
        }
        self.check_range(offset, len)?;
        let start = offset.div_ceil(HOLE_ALIGN) * HOLE_ALIGN;
        let end = ((offset + len) / HOLE_ALIGN) * HOLE_ALIGN;
        if end <= start {
            return self.write_zeroes(offset, len);
        }
        if !self.sparse {
            // Without the flag Windows still zeroes the range, it just
            // does not free the space.
            self.sparse = crate::sparse::make_sparse(&self.file) || cfg!(windows);
        }
        if !self.sparse || !crate::sparse::punch_hole(&self.file, start, end - start) {
            return self.write_zeroes(offset, len);
        }
        self.write_zeroes(offset, start - offset)?;
        self.write_zeroes(end, offset + len - end)
    }

    fn discard_granularity(&self) -> u64 {
        HOLE_ALIGN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_reads_zeros() {
        let dir = std::env::temp_dir().join(format!("vc-raw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("d.img");
        create(&path, 1 << 20).unwrap();
        let mut d = RawDisk::open(&path, false).unwrap();
        d.write_at(0, &vec![0xAA; 1 << 20]).unwrap();
        // Unaligned on both ends: edges are zeroed, the middle punched.
        d.discard(1000, 20_000).unwrap();
        // Shorter than one hole unit: zeroed only.
        d.discard(40_000, 100).unwrap();
        d.flush().unwrap();
        let mut buf = vec![0u8; 1 << 20];
        d.read_at(0, &mut buf).unwrap();
        for (i, &b) in buf.iter().enumerate() {
            let zero = (1000..21_000).contains(&i) || (40_000..40_100).contains(&i);
            assert_eq!(b, if zero { 0 } else { 0xAA }, "byte {i}");
        }
        assert!(d.discard((1 << 20) - 10, 20).is_err());
        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
