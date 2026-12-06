//! Copying images: plain files with progress, and VHDX chains flattened into
//! one standalone dynamic VHDX.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};

use crate::vhdx;
use crate::NativeFormat;

const CHUNK: usize = 1 << 20;

/// Copies a file; `progress` gets the number of bytes written so far.
pub fn copy_file(src: &Path, dst: &Path, progress: &mut dyn FnMut(u64)) -> Result<()> {
    let result = (|| -> Result<()> {
        let mut input = File::open(src).with_context(|| format!("open {}", src.display()))?;
        let mut out = File::create_new(dst).with_context(|| format!("create {}", dst.display()))?;
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
            progress(done);
        }
        out.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(dst);
    }
    result
}

/// Writes the complete contents of the VHDX `src` (following its parent
/// chain) into a new standalone dynamic VHDX at `dst`. All-zero chunks stay
/// unallocated. `progress` gets the bytes of virtual disk handled so far.
pub fn flatten(src: &Path, dst: &Path, progress: &mut dyn FnMut(u64)) -> Result<()> {
    let result = (|| -> Result<()> {
        let mut input = crate::open(src, NativeFormat::Vhdx, true)?;
        let size = input.size();
        vhdx::create_dynamic(dst, size, vhdx::DEFAULT_BLOCK_SIZE)?;
        let mut out = crate::open(dst, NativeFormat::Vhdx, false)?;
        let mut buf = vec![0u8; CHUNK];
        let mut pos = 0u64;
        while pos < size {
            let n = (size - pos).min(CHUNK as u64) as usize;
            input.read_at(pos, &mut buf[..n])?;
            if buf[..n].iter().any(|&b| b != 0) {
                out.write_at(pos, &buf[..n])?;
            }
            pos += n as u64;
            progress(pos);
        }
        out.flush()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(dst);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_merges_the_chain() {
        let dir = std::env::temp_dir().join(format!("vc-copy-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (base, diff, flat) = (dir.join("base.vhdx"), dir.join("diff.vhdx"), dir.join("flat.vhdx"));
        vhdx::create_dynamic(&base, 8 << 20, vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        let mut d = crate::open(&base, NativeFormat::Vhdx, false).unwrap();
        d.write_at(0, b"base").unwrap();
        d.flush().unwrap();
        drop(d);
        vhdx::create_differencing(&diff, &base).unwrap();
        let mut d = crate::open(&diff, NativeFormat::Vhdx, false).unwrap();
        d.write_at(4, b"+top").unwrap();
        d.flush().unwrap();
        drop(d);

        let mut last = 0;
        flatten(&diff, &flat, &mut |n| last = n).unwrap();
        assert_eq!(last, 8 << 20);
        assert_eq!(vhdx::parent_of(&flat).unwrap(), None);
        let mut d = crate::open(&flat, NativeFormat::Vhdx, true).unwrap();
        let mut buf = [0u8; 8];
        d.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"base+top");
        fs::remove_dir_all(dir).unwrap();
    }
}
