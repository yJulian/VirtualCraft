//! Guest physical memory backed by `VirtualAlloc`.

use anyhow::{bail, Result};

use crate::sys;

struct Region {
    gpa: u64,
    size: u64,
    host: *mut u8,
}

/// Guest RAM. Regions are allocated with `VirtualAlloc` (zeroed, page aligned)
/// and later mapped into the partition.
///
/// Like every VMM, the guest may modify this memory concurrently from its
/// vCPUs; accessors therefore copy data instead of handing out references.
pub struct GuestMemory {
    regions: Vec<Region>,
}

// SAFETY: the allocations live as long as GuestMemory and are only accessed
// through raw copies; concurrent guest access is inherent to virtualization.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    /// Allocates the given `(gpa, size)` ranges.
    pub fn new(ranges: &[(u64, u64)]) -> Result<Self> {
        let mut regions = Vec::new();
        for &(gpa, size) in ranges {
            if size == 0 {
                continue;
            }
            // SAFETY: plain allocation call.
            let host = unsafe {
                sys::VirtualAlloc(
                    std::ptr::null_mut(),
                    size as usize,
                    sys::MEM_RESERVE | sys::MEM_COMMIT,
                    sys::PAGE_READWRITE,
                )
            } as *mut u8;
            if host.is_null() {
                bail!(
                    "Gastspeicher ({} MiB) konnte nicht reserviert werden",
                    size >> 20
                );
            }
            regions.push(Region { gpa, size, host });
        }
        Ok(GuestMemory { regions })
    }

    /// `(gpa, size, host pointer)` of every region, for mapping.
    pub fn regions(&self) -> impl Iterator<Item = (u64, u64, *mut u8)> + '_ {
        self.regions.iter().map(|r| (r.gpa, r.size, r.host))
    }

    fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        self.regions.iter().find_map(|r| {
            let end = gpa.checked_add(len as u64)?;
            (gpa >= r.gpa && end <= r.gpa + r.size)
                .then(|| unsafe { r.host.add((gpa - r.gpa) as usize) })
        })
    }

    pub fn is_ram(&self, gpa: u64, len: usize) -> bool {
        self.host_ptr(gpa, len).is_some()
    }

    pub fn write(&self, gpa: u64, data: &[u8]) -> Result<()> {
        let Some(p) = self.host_ptr(gpa, data.len()) else {
            bail!("Schreibzugriff außerhalb des Gastspeichers: {gpa:#x}+{}", data.len());
        };
        // SAFETY: range checked above.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
        Ok(())
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<()> {
        let Some(p) = self.host_ptr(gpa, buf.len()) else {
            bail!("Lesezugriff außerhalb des Gastspeichers: {gpa:#x}+{}", buf.len());
        };
        // SAFETY: range checked above.
        unsafe { std::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }

    pub fn write_u16(&self, gpa: u64, v: u16) -> Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }
    pub fn write_u32(&self, gpa: u64, v: u32) -> Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }
    pub fn write_u64(&self, gpa: u64, v: u64) -> Result<()> {
        self.write(gpa, &v.to_le_bytes())
    }

    pub fn read_u16(&self, gpa: u64) -> Result<u16> {
        let mut b = [0; 2];
        self.read(gpa, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    pub fn read_u32(&self, gpa: u64) -> Result<u32> {
        let mut b = [0; 4];
        self.read(gpa, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn read_u64(&self, gpa: u64) -> Result<u64> {
        let mut b = [0; 8];
        self.read(gpa, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        for r in &self.regions {
            // SAFETY: allocated by VirtualAlloc in `new`.
            unsafe { sys::VirtualFree(r.host as _, 0, sys::MEM_RELEASE) };
        }
    }
}
