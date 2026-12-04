//! Memory objects (MOBs): guest pages described by a page table.

use serde::{Deserialize, Serialize};

use crate::body::{CmdError, CmdResult};
use crate::mem::GuestMem;

pub const PAGE: u64 = 4096;
/// Largest MOB the device accepts (`SVGA_REG_MOB_MAX_SIZE`).
pub const MOB_MAX_SIZE: u64 = 256 << 20;

/// `SVGAMobFormat`
pub mod mobfmt {
    pub const PT_0: u32 = 0;
    pub const PT_1: u32 = 1;
    pub const PT_2: u32 = 2;
    pub const RANGE: u32 = 3;
    pub const PT64_0: u32 = 4;
    pub const PT64_1: u32 = 5;
    pub const PT64_2: u32 = 6;
    pub const EMPTY: u32 = 7;
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Mob {
    /// Guest physical address of each 4 KiB page.
    pages: Vec<u64>,
    /// Size in bytes (0 in states saved before it was recorded: all pages).
    #[serde(default)]
    size: u64,
    /// The page table as defined, to resolve it again after the guest
    /// changed it (`UPDATE_GB_MOB_MAPPING`).
    #[serde(default)]
    format: u32,
    #[serde(default)]
    base: u64,
}

impl Mob {
    /// Resolves a MOB's page table (`base` is a page number).
    pub fn new(mem: &dyn GuestMem, format: u32, base: u64, size: u64) -> Option<Mob> {
        if format == mobfmt::EMPTY {
            return Some(Mob { format, ..Mob::default() });
        }
        if size == 0 || size > MOB_MAX_SIZE {
            return None;
        }
        let count = size.div_ceil(PAGE) as usize;
        let entry = |table: u64, i: usize, wide: bool| -> Option<u64> {
            let ppn = if wide { mem.read_u64(table + i as u64 * 8)? } else { mem.read_u32(table + i as u64 * 4)? as u64 };
            ppn.checked_mul(PAGE)
        };
        let base_addr = base.checked_mul(PAGE)?;
        let pages = match format {
            mobfmt::PT_0 | mobfmt::PT64_0 | mobfmt::RANGE => (0..count as u64).map(|i| base_addr + i * PAGE).collect(),
            mobfmt::PT_1 | mobfmt::PT64_1 => {
                let wide = format == mobfmt::PT64_1;
                (0..count).map(|i| entry(base_addr, i, wide)).collect::<Option<Vec<_>>>()?
            }
            mobfmt::PT_2 | mobfmt::PT64_2 => {
                let wide = format == mobfmt::PT64_2;
                let per_page = if wide { 512 } else { 1024 };
                let mut pages = Vec::with_capacity(count);
                let mut table = 0;
                for i in 0..count {
                    if i % per_page == 0 {
                        table = entry(base_addr, i / per_page, wide)?;
                    }
                    pages.push(entry(table, i % per_page, wide)?);
                }
                pages
            }
            _ => return None,
        };
        Some(Mob { pages, size, format, base })
    }

    /// Resolves the page table again.
    pub fn remap(&self, mem: &dyn GuestMem) -> Option<Mob> {
        Mob::new(mem, self.format, self.base, self.size)
    }

    pub fn size(&self) -> u64 {
        if self.size == 0 {
            self.pages.len() as u64 * PAGE
        } else {
            self.size
        }
    }

    /// Calls `f(gpa, range in buf)` for each page piece of `offset..offset+len`.
    fn pieces(&self, offset: u64, len: usize, mut f: impl FnMut(u64, std::ops::Range<usize>) -> bool) -> CmdResult {
        let end = offset.checked_add(len as u64).ok_or(CmdError::Memory)?;
        if end > self.size() {
            return Err(CmdError::Memory);
        }
        let mut done = 0;
        while done < len {
            let off = offset + done as u64;
            let in_page = (off % PAGE) as usize;
            let n = (PAGE as usize - in_page).min(len - done);
            let gpa = *self.pages.get((off / PAGE) as usize).ok_or(CmdError::Memory)?;
            if !f(gpa + in_page as u64, done..done + n) {
                return Err(CmdError::Memory);
            }
            done += n;
        }
        Ok(())
    }

    pub fn read(&self, mem: &dyn GuestMem, offset: u64, buf: &mut [u8]) -> CmdResult {
        let len = buf.len();
        self.pieces(offset, len, |gpa, r| mem.read(gpa, &mut buf[r]))
    }

    pub fn write(&self, mem: &dyn GuestMem, offset: u64, data: &[u8]) -> CmdResult {
        self.pieces(offset, data.len(), |gpa, r| mem.write(gpa, &data[r]))
    }

    pub fn read_vec(&self, mem: &dyn GuestMem, offset: u64, len: usize) -> CmdResult<Vec<u8>> {
        let mut v = vec![0; len];
        self.read(mem, offset, &mut v)?;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::VecMem;

    #[test]
    fn two_level_table_and_bounds() {
        let mem = VecMem::new(64 * PAGE as usize);
        // Page directory at page 1 -> page table at page 3 -> data pages 10, 20.
        mem.write(PAGE, &3u64.to_le_bytes());
        mem.write(3 * PAGE, &10u64.to_le_bytes());
        mem.write(3 * PAGE + 8, &20u64.to_le_bytes());
        let mob = Mob::new(&mem, mobfmt::PT64_2, 1, 2 * PAGE - 8).unwrap();
        mob.write(&mem, PAGE - 2, &[1, 2, 3, 4]).unwrap();
        let mut b = [0; 2];
        mem.read(10 * PAGE + PAGE - 2, &mut b);
        assert_eq!(b, [1, 2]);
        mem.read(20 * PAGE, &mut b);
        assert_eq!(b, [3, 4]);
        assert_eq!(mob.read_vec(&mem, PAGE - 2, 4).unwrap(), [1, 2, 3, 4]);
        assert_eq!(mob.read_vec(&mem, 2 * PAGE - 9, 2), Err(CmdError::Memory));
        assert!(Mob::new(&mem, mobfmt::PT_0, 0, MOB_MAX_SIZE + 1).is_none());
    }
}
