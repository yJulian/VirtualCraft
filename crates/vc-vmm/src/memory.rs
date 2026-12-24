//! Guest physical memory: zeroed, page-aligned host memory from the OS
//! (`VirtualAlloc` on Windows, `mmap` on Unix), mapped into the VM.

use anyhow::{bail, Result};

/// The Win32 memory functions guest RAM is built on (host OS, not hypervisor).
#[cfg(windows)]
pub mod win32 {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
        /// On a range that is not locked: removes it from the working set.
        pub fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
        pub fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        /// Drops the pages of a committed range from the working set; the range
        /// stays committed and mapped. Returns 0 on success, else a Win32 error.
        pub fn DiscardVirtualMemory(addr: *mut c_void, size: usize) -> u32;
    }

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RESET: u32 = 0x8_0000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_READWRITE: u32 = 0x04;
}

/// Host memory allocation, per OS.
mod os {
    /// Zeroed, page-aligned read/write memory; null on failure.
    #[cfg(windows)]
    pub fn alloc(size: usize) -> *mut u8 {
        use super::win32::*;
        // SAFETY: plain allocation call.
        unsafe { VirtualAlloc(std::ptr::null_mut(), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u8 }
    }

    /// # Safety
    /// `p` and `size` must come from one [`alloc`] call.
    #[cfg(windows)]
    pub unsafe fn free(p: *mut u8, _size: usize) {
        super::win32::VirtualFree(p as _, 0, super::win32::MEM_RELEASE);
    }

    /// Gives the pages back to the OS; they stay usable (content undefined).
    ///
    /// # Safety
    /// The range must lie inside one [`alloc`] allocation.
    #[cfg(windows)]
    pub unsafe fn discard(p: *mut u8, size: usize) -> bool {
        use super::win32::*;
        // MEM_RESET marks the pages as garbage (no page file write), and
        // unlocking a range that is not locked removes it from the working
        // set: Windows can reuse the pages right away. DiscardVirtualMemory
        // would free them for real, but costs ~0.1-100 ms per call on
        // memory the hypervisor has mapped (see examples/balloon_bench.rs).
        if !VirtualAlloc(p as _, size, MEM_RESET, PAGE_READWRITE).is_null() {
            VirtualUnlock(p as _, size);
            true
        } else {
            DiscardVirtualMemory(p as _, size) == 0
        }
    }

    /// Like [`alloc`], but placed so that the 2 MiB blocks of the guest
    /// (`gpa`) are 2 MiB blocks of the host, and with huge pages asked for.
    /// `None`: no memory; the error: memory, but no huge pages.
    #[cfg(target_os = "linux")]
    pub fn alloc_large(size: usize, gpa: u64) -> Option<(*mut u8, std::io::Result<()>)> {
        const LARGE: usize = 2 << 20;
        let total = size.checked_add(LARGE)?;
        let start = alloc(total);
        if start.is_null() {
            return None;
        }
        let skip = (gpa as usize % LARGE).wrapping_sub(start as usize) % LARGE;
        // SAFETY: cuts the unused ends (whole pages) off the mapping just made
        // and advises on the rest.
        unsafe {
            let p = start.add(skip);
            if skip > 0 {
                libc::munmap(start as _, skip);
            }
            libc::munmap(p.add(size) as _, total - skip - size);
            let r = libc::madvise(p as _, size, libc::MADV_HUGEPAGE);
            Some((p, if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }))
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn alloc_large(size: usize, _gpa: u64) -> Option<(*mut u8, std::io::Result<()>)> {
        let p = alloc(size);
        (!p.is_null()).then(|| (p, Err(std::io::ErrorKind::Unsupported.into())))
    }

    #[cfg(unix)]
    pub fn alloc(size: usize) -> *mut u8 {
        // SAFETY: anonymous private mapping, no file involved. MAP_NORESERVE:
        // like VirtualAlloc, pages only cost memory once touched.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            std::ptr::null_mut()
        } else {
            p as *mut u8
        }
    }

    /// # Safety
    /// `p` and `size` must come from one [`alloc`] call.
    #[cfg(unix)]
    pub unsafe fn free(p: *mut u8, size: usize) {
        libc::munmap(p as _, size);
    }

    /// # Safety
    /// The range must lie inside one [`alloc`] allocation.
    #[cfg(unix)]
    pub unsafe fn discard(p: *mut u8, size: usize) -> bool {
        // Private anonymous memory reads back as zeroes afterwards; KVM
        // follows the change through its MMU notifier.
        libc::madvise(p as _, size, libc::MADV_DONTNEED) == 0
    }
}

const PAGE: u64 = 4096;

struct Region {
    gpa: u64,
    size: u64,
    host: *mut u8,
}

/// Guest RAM. Regions are allocated with `VirtualAlloc` (zeroed, page aligned)
/// and later mapped into the VM.
///
/// Like every VMM, the guest may modify this memory concurrently from its
/// vCPUs; accessors therefore copy data instead of handing out references.
pub struct GuestMemory {
    regions: Vec<Region>,
    /// Whether large pages were asked for and what came of it.
    large: Option<Result<(), String>>,
}

// SAFETY: the allocations live as long as GuestMemory and are only accessed
// through raw copies; concurrent guest access is inherent to virtualization.
unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    /// Allocates the given `(gpa, size)` ranges.
    pub fn new(ranges: &[(u64, u64)]) -> Result<Self> {
        Self::with_large_pages(ranges, false)
    }

    /// [`GuestMemory::new`], with 2 MiB pages where the host has them if
    /// `large` is set. Without them the memory still works.
    pub fn with_large_pages(ranges: &[(u64, u64)], large: bool) -> Result<Self> {
        let mut regions = Vec::new();
        let mut outcome = large.then_some(Ok(()));
        for &(gpa, size) in ranges {
            if size == 0 {
                continue;
            }
            let host = if large {
                match os::alloc_large(size as usize, gpa) {
                    Some((p, r)) => {
                        if let Err(e) = r {
                            outcome = Some(Err(e.to_string()));
                        }
                        p
                    }
                    None => std::ptr::null_mut(),
                }
            } else {
                os::alloc(size as usize)
            };
            if host.is_null() {
                bail!(
                    "Guest memory ({} MiB) could not be allocated",
                    size >> 20
                );
            }
            regions.push(Region { gpa, size, host });
        }
        Ok(GuestMemory { regions, large: outcome })
    }

    /// `None`: not asked for; the error: asked for but not available.
    pub fn large_pages(&self) -> Option<Result<(), String>> {
        self.large.clone()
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

    /// Gives the whole 4 KiB pages inside `gpa..gpa + len` back to the host
    /// (balloon, free page reporting). The range stays committed and mapped
    /// into the VM, so the guest can touch it again at any time; its
    /// content is undefined afterwards (old data or zeroes). Returns the bytes released.
    pub fn discard(&self, gpa: u64, len: u64) -> u64 {
        let Some(start) = gpa.checked_add(PAGE - 1).map(|g| g & !(PAGE - 1)) else { return 0 };
        let end = gpa.saturating_add(len) & !(PAGE - 1);
        if end <= start {
            return 0;
        }
        let size = (end - start) as usize;
        let Some(p) = self.host_ptr(start, size) else { return 0 };
        // SAFETY: the range lies inside one allocation of ours.
        if unsafe { os::discard(p, size) } {
            size as u64
        } else {
            0
        }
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
        let ptr = os::alloc(len);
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
        // SAFETY: allocated by os::alloc in `new`.
        unsafe { os::free(self.ptr, self.len) };
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        for r in &self.regions {
            // SAFETY: allocated by os::alloc in `new`.
            unsafe { os::free(r.host, r.size as usize) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[repr(C)]
    struct WsExInfo {
        address: *mut u8,
        attributes: usize,
    }

    #[cfg(windows)]
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32QueryWorkingSetEx(process: isize, info: *mut WsExInfo, cb: u32) -> i32;
    }

    /// Whether the page at `p` is in the process working set.
    #[cfg(windows)]
    fn resident(p: *mut u8) -> bool {
        let mut info = WsExInfo { address: p, attributes: 0 };
        // SAFETY: one correctly sized entry for the current process.
        let ok = unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), &mut info, std::mem::size_of::<WsExInfo>() as u32) };
        ok != 0 && info.attributes & 1 != 0
    }

    /// Whether the page at `p` is resident in memory.
    #[cfg(unix)]
    fn resident(p: *mut u8) -> bool {
        let mut vec = 0u8;
        // SAFETY: one page-aligned page of our own mapping, one result byte.
        let ok = unsafe { libc::mincore(p as _, PAGE as usize, &mut vec) };
        ok == 0 && vec & 1 != 0
    }

    #[test]
    fn discard_drops_whole_pages_from_the_working_set() {
        let mem = GuestMemory::new(&[(0x10_0000, 4 << 20)]).unwrap();
        let base = mem.regions().next().unwrap().2;
        mem.write(0x10_0000, &vec![0xAB; 4 << 20]).unwrap();
        assert!(resident(base));

        // 0x10_0800..0x12_0800: pages 0x10_1000..0x12_0000 are whole
        assert_eq!(mem.discard(0x10_0800, 0x2_0000), 0x1_F000);
        let page = |gpa: u64| unsafe { base.add((gpa - 0x10_0000) as usize) };
        assert!(resident(page(0x10_0000)), "the partial first page stays");
        assert!(!resident(page(0x10_1000)));
        assert!(!resident(page(0x11_F000)));
        assert!(resident(page(0x12_0000)), "the partial last page stays");
        assert!(resident(page(0x20_0000)));

        // Still mapped and usable (the content is undefined).
        let mut b = [0xFFu8; 8];
        mem.write(0x10_1000, &[1, 2, 3]).unwrap();
        // Untouched neighbours keep their contents.
        mem.read(0x12_0000, &mut b).unwrap();
        assert_eq!(b, [0xAB; 8]);
    }

    /// Large pages: same content and discard behaviour, and on Linux the
    /// blocks of guest and host line up.
    #[test]
    fn large_page_memory_works_like_any_other() {
        let ranges = [(0, 0xA_0000), (0xC_0000, 6 << 20), (4 << 30, 4 << 20)];
        let mem = GuestMemory::with_large_pages(&ranges, true).unwrap();
        assert!(mem.large_pages().is_some());
        for (gpa, size, host) in mem.regions() {
            if cfg!(target_os = "linux") {
                assert_eq!(host as u64 % (2 << 20), gpa % (2 << 20));
            }
            mem.write(gpa, &vec![0xAB; size as usize]).unwrap();
        }
        // One 4 KiB page out of a 2 MiB block.
        assert_eq!(mem.discard(0x40_1000, 0x1000), 0x1000);
        let base = mem.regions().nth(1).unwrap().2;
        assert!(!resident(unsafe { base.add(0x40_1000 - 0xC_0000) }));
        assert_eq!(mem.read_u64(0x40_0FF8).unwrap(), 0xABAB_ABAB_ABAB_ABAB);
        assert_eq!(mem.read_u64(0x40_2000).unwrap(), 0xABAB_ABAB_ABAB_ABAB);
        mem.write_u64(0x40_1000, 5).unwrap();
        assert_eq!(mem.read_u64(0x40_1000).unwrap(), 5);
    }

    #[test]
    fn discard_outside_ram_or_below_a_page_does_nothing() {
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        // Addresses near the end of the address space must not overflow.
        assert_eq!(mem.discard(u64::MAX - 100, 1 << 20), 0);
        assert_eq!(mem.discard(u64::MAX, u64::MAX), 0);
        assert_eq!(mem.discard(0x800, 0x1000), 0); // no whole page
        assert_eq!(mem.discard(2 << 20, 0x1000), 0); // outside
        assert_eq!(mem.discard(0xF_F000, 0x2000), 0); // crosses the end
    }
}