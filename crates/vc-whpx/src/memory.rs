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
                    "Guest memory ({} MiB) could not be allocated",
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
            bail!("write access outside guest memory: {gpa:#x}+{}", data.len());
        };
        // SAFETY: range checked above.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
        Ok(())
    }

    pub fn read(&self, gpa: u64, buf: &mut [u8]) -> Result<()> {
        let Some(p) = self.host_ptr(gpa, buf.len()) else {
            bail!("read access outside guest memory: {gpa:#x}+{}", buf.len());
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

impl vc_svga3d::GuestMem for GuestMemory {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        GuestMemory::read(self, gpa, buf).is_ok()
    }

    fn write(&self, gpa: u64, data: &[u8]) -> bool {
        GuestMemory::write(self, gpa, data).is_ok()
    }
}

/// A page-aligned host buffer that can be mapped into the guest at a
/// changing address (PCI BARs, firmware flash).
pub struct HostBuffer {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: plain memory; see GuestMemory.
unsafe impl Send for HostBuffer {}
unsafe impl Sync for HostBuffer {}

impl HostBuffer {
    pub fn new(len: usize) -> Result<Self> {
        // SAFETY: plain allocation call.
        let ptr = unsafe {
            sys::VirtualAlloc(std::ptr::null_mut(), len, sys::MEM_RESERVE | sys::MEM_COMMIT, sys::PAGE_READWRITE)
        } as *mut u8;
        if ptr.is_null() {
            bail!("Memory ({len} bytes) could not be allocated");
        }
        Ok(HostBuffer { ptr, len })
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn read(&self, offset: usize, buf: &mut [u8]) {
        let n = buf.len().min(self.len.saturating_sub(offset));
        // SAFETY: bounds clamped above.
        unsafe { std::ptr::copy_nonoverlapping(self.ptr.add(offset), buf.as_mut_ptr(), n) };
        buf[n..].fill(0xFF);
    }

    pub fn write(&self, offset: usize, data: &[u8]) {
        let n = data.len().min(self.len.saturating_sub(offset));
        // SAFETY: bounds clamped above.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(offset), n) };
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = vec![0; self.len];
        self.read(0, &mut v);
        v
    }
}

impl Drop for HostBuffer {
    fn drop(&mut self) {
        // SAFETY: allocated by VirtualAlloc in `new`.
        unsafe { sys::VirtualFree(self.ptr as _, 0, sys::MEM_RELEASE) };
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
