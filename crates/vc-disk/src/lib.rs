//! Disk image formats in pure Rust (VHDX with differencing disks, RAW).
//!
//! * [`raw::RawDisk`] – flat images (`.img`, `.raw`)
//! * [`vhdx::VhdxDisk`] – Hyper-V VHDX (fixed, dynamic and differencing disks)
//! * [`qcow2::Qcow2Disk`] – read-only qcow2 reader for imports

use std::path::Path;

use anyhow::{bail, Result};

pub mod copy;
pub mod crc32c;
pub mod qcow2;
pub mod raw;
mod sparse;
pub mod tools;
pub mod vhdx;

/// Random access to the virtual contents of a disk image.
pub trait DiskImage: Send {
    /// Virtual size in bytes.
    fn size(&self) -> u64;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;
    fn is_read_only(&self) -> bool;
    /// False only when `offset..offset+len` certainly reads as zeros, so copy
    /// tools can skip it without reading (sparse images know this cheaply).
    fn may_have_data(&self, _offset: u64, _len: u64) -> bool {
        true
    }
    /// Makes `offset..offset+len` read as zeros and lets the image release
    /// the space behind it where the format can (TRIM / UNMAP / DISCARD).
    /// Afterwards the range reads as zeros – deterministically, also in a
    /// differencing disk whose parent has data there.
    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.write_zeroes(offset, len)
    }
    /// Writes zeros to `offset..offset+len`.
    fn write_zeroes(&mut self, offset: u64, len: u64) -> Result<()> {
        let zeros = vec![0u8; len.min(ZERO_CHUNK) as usize];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(ZERO_CHUNK) as usize;
            self.write_at(offset + done, &zeros[..n])?;
            done += n as u64;
        }
        Ok(())
    }
    /// Discards of whole, aligned units of this size release space; smaller
    /// pieces are only zeroed. Reported to guests as discard granularity.
    fn discard_granularity(&self) -> u64 {
        4096
    }
    /// True if a discard always writes zeros instead of releasing space (fixed
    /// size images).
    fn discard_writes_zeros(&self) -> bool {
        false
    }
}

/// Zeros are written in pieces of this size.
const ZERO_CHUNK: u64 = 1 << 20;

/// Image formats this crate can open natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeFormat {
    Raw,
    Vhdx,
}

impl NativeFormat {
    /// Maps a VirtualCraft format id (`vhdx`, `raw`, ...) to a native format.
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "raw" => Some(NativeFormat::Raw),
            "vhdx" => Some(NativeFormat::Vhdx),
            _ => None,
        }
    }
}

pub fn open(path: &Path, format: NativeFormat, read_only: bool) -> Result<Box<dyn DiskImage>> {
    Ok(match format {
        NativeFormat::Raw => Box::new(raw::RawDisk::open(path, read_only)?),
        NativeFormat::Vhdx => Box::new(vhdx::VhdxDisk::open(path, read_only)?),
    })
}

/// Creates an empty image of `size` bytes.
pub fn create(path: &Path, format: NativeFormat, size: u64) -> Result<()> {
    if path.exists() {
        bail!("{} already exists", path.display());
    }
    match format {
        NativeFormat::Raw => raw::create(path, size),
        NativeFormat::Vhdx => vhdx::create_dynamic(path, size, vhdx::DEFAULT_BLOCK_SIZE),
    }
}
