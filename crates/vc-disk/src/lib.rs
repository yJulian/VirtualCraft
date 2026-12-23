//! Disk image formats in pure Rust (VHDX with differencing disks, RAW).
//!
//! * [`raw::RawDisk`] – flat images (`.img`, `.raw`)
//! * [`vhdx::VhdxDisk`] – Hyper-V VHDX (fixed, dynamic and differencing disks)

use std::path::Path;

use anyhow::{bail, Result};

pub mod copy;
pub mod crc32c;
pub mod raw;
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
}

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
