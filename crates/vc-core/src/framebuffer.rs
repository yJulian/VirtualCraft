//! Shared-memory framebuffer between a VM process and its display windows.
//!
//! The VM process owns a named, pagefile-backed section: a 4 KiB header
//! followed by the picture as RGBA rows (stride = width × 4). Each published
//! frame is guarded by a sequence lock (odd while the writer is busy) and
//! carries the rectangle that changed since the previous frame; a named
//! auto-reset event wakes the reader. The reader bumps a ping counter so the
//! writer can stop rendering while nobody watches.
//!
//! GPU frames: when the reader reports that it can show a shared GPU texture
//! (`set_gpu_capable`), the writer may publish frames as the name of a
//! shared Direct3D 11 texture instead of pixels. The hardware cursor is then
//! not part of the picture; it is published separately (image after the
//! header, position in the header) for the reader to draw on top.

use std::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{bail, Result};

const MAGIC: u32 = u32::from_le_bytes(*b"VCFB");
const VERSION: u32 = 3;
const HEADER_SIZE: usize = 4096;
/// Largest cursor image (256×256 RGBA, premultiplied).
pub const MAX_CURSOR: u32 = 256;
const CURSOR_BYTES: usize = (MAX_CURSOR * MAX_CURSOR * 4) as usize;
const FRAME_OFFSET: usize = HEADER_SIZE + CURSOR_BYTES;
const GPU_NAME_LEN: usize = 64;

/// Largest picture a section is created for (4096×2400).
pub const MAX_FRAME_BYTES: usize = 4096 * 2400 * 4;

/// A frame that lives in a shared GPU texture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuFrame {
    /// Name of the shared Direct3D 11 texture (B8G8R8A8, keyed mutex with key 0).
    pub name: String,
    /// Changes whenever the texture is replaced (size change).
    pub generation: u32,
}

/// The hardware cursor when the reader draws it (always with GPU frames,
/// else when it asked to with `set_draws_cursor`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CursorState {
    pub visible: bool,
    /// Top-left corner of the image in picture coordinates.
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// The pointer's position in the image.
    pub hot_x: u32,
    pub hot_y: u32,
    /// Changes whenever the image changes.
    pub serial: u32,
    /// Premultiplied RGBA, `width × height` (empty if unchanged since the last read).
    pub rgba: Vec<u8>,
}

/// Reader capability values of `gpu_ok`.
const GPU_UNKNOWN: u32 = 0;
const GPU_YES: u32 = 1;
const GPU_NO: u32 = 2;

/// A rectangle in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn full(width: u32, height: u32) -> Rect {
        Rect { x: 0, y: 0, w: width, h: height }
    }

    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Smallest rectangle containing both.
    pub fn union(&self, other: &Rect) -> Rect {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let x1 = (self.x + self.w).max(other.x + other.w);
        let y1 = (self.y + self.h).max(other.y + other.h);
        Rect { x, y, w: x1 - x, h: y1 - y }
    }

    /// Clamped to a `width`×`height` picture.
    pub fn clamp(&self, width: u32, height: u32) -> Rect {
        let x = self.x.min(width);
        let y = self.y.min(height);
        Rect { x, y, w: self.w.min(width - x), h: self.h.min(height - y) }
    }
}

/// A changed region of the guest picture.
#[derive(Debug, Clone)]
pub struct FrameUpdate {
    /// Size of the whole picture.
    pub width: u32,
    pub height: u32,
    /// The region `rgba` covers (the whole picture after a resize).
    pub rect: Rect,
    /// `rect.w × rect.h` RGBA pixels (empty for GPU frames).
    pub rgba: Vec<u8>,
    /// Set when the picture is in a shared GPU texture instead of `rgba`.
    pub gpu: Option<GpuFrame>,
}

#[repr(C)]
struct Header {
    magic: u32,
    version: u32,
    seq: AtomicU64,
    width: u32,
    height: u32,
    dirty: [u32; 4],
    capacity: u64,
    reader_ping: AtomicU64,
    /// Whether the reader can show GPU frames (`GPU_*`).
    gpu_ok: AtomicU32,
    /// The current frame is a GPU texture (under `seq`).
    gpu_active: u32,
    gpu_generation: u32,
    gpu_name: [u16; GPU_NAME_LEN],
    /// Sequence lock of the cursor fields and image.
    cursor_seq: AtomicU64,
    cursor_visible: u32,
    cursor_x: i32,
    cursor_y: i32,
    cursor_w: u32,
    cursor_h: u32,
    cursor_serial: u32,
    cursor_hot_x: u32,
    cursor_hot_y: u32,
    /// The reader draws the cursor itself (at its own pointer position), so
    /// it must not be part of the picture.
    reader_cursor: AtomicU32,
}

/// Copies `rect` out of a `width`-wide RGBA picture.
///
/// # Safety
/// `src` must point to at least `width × (rect.y + rect.h) × 4` readable bytes.
unsafe fn copy_rect_out(src: *const u8, width: u32, rect: Rect) -> Vec<u8> {
    let row = rect.w as usize * 4;
    let mut out = vec![0u8; row * rect.h as usize];
    for (i, dst) in out.chunks_exact_mut(row.max(1)).enumerate().take(rect.h as usize) {
        let off = ((rect.y as usize + i) * width as usize + rect.x as usize) * 4;
        std::ptr::copy_nonoverlapping(src.add(off), dst.as_mut_ptr(), row);
    }
    out
}

/// The VM process's side.
pub struct FramebufferWriter {
    section: imp::Section,
    name: String,
}

impl FramebufferWriter {
    /// Creates a new section with a unique name.
    pub fn create() -> Result<Self> {
        let name = format!("Local\\VirtualCraft-{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
        let section = imp::Section::create(&name, FRAME_OFFSET + MAX_FRAME_BYTES)?;
        let w = FramebufferWriter { section, name };
        // SAFETY: the header lies at the start of the fresh, zeroed view.
        unsafe {
            let p = w.section.ptr() as *mut Header;
            (*p).magic = MAGIC;
            (*p).version = VERSION;
            (*p).capacity = MAX_FRAME_BYTES as u64;
        }
        Ok(w)
    }

    /// The name readers pass to [`FramebufferReader::open`].
    pub fn name(&self) -> &str {
        &self.name
    }

    fn header(&self) -> &Header {
        // SAFETY: the view is at least HEADER_SIZE bytes, suitably aligned.
        unsafe { &*(self.section.ptr() as *const Header) }
    }

    /// Counter the reader increments while it is watching.
    pub fn reader_ping(&self) -> u64 {
        self.header().reader_ping.load(Ordering::Relaxed)
    }

    /// Publishes the picture `rgba` (`width`×`height`), of which `dirty`
    /// changed since the previous call.
    pub fn publish(&self, width: u32, height: u32, rgba: &[u8], dirty: Rect) {
        let bytes = width as usize * height as usize * 4;
        if bytes > MAX_FRAME_BYTES || rgba.len() < bytes {
            return;
        }
        let h = self.header();
        let p = self.section.ptr() as *mut Header;
        let base = self.section.ptr();
        let seq = h.seq.load(Ordering::Relaxed);
        h.seq.store(seq + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        // SAFETY: the section is HEADER_SIZE + MAX_FRAME_BYTES long and
        // `rect` lies inside the `width`×`height` picture.
        unsafe {
            let resized = (*p).width != width || (*p).height != height || (*p).gpu_active != 0;
            let rect = if resized { Rect::full(width, height) } else { dirty.clamp(width, height) };
            (*p).width = width;
            (*p).height = height;
            (*p).gpu_active = 0;
            (*p).dirty = [rect.x, rect.y, rect.w, rect.h];
            let pixels = base.add(FRAME_OFFSET);
            let row = rect.w as usize * 4;
            for y in rect.y..rect.y + rect.h {
                let off = (y as usize * width as usize + rect.x as usize) * 4;
                std::ptr::copy_nonoverlapping(rgba.as_ptr().add(off), pixels.add(off), row);
            }
        }
        h.seq.store(seq + 2, Ordering::Release);
        self.section.signal();
    }

    /// Whether the reader draws the cursor itself (keep it out of the picture).
    pub fn reader_draws_cursor(&self) -> bool {
        self.header().reader_cursor.load(Ordering::Relaxed) != 0
    }

    /// Whether the reader can show GPU frames (it said so and is still watching).
    pub fn reader_gpu_capable(&self) -> bool {
        self.header().gpu_ok.load(Ordering::Relaxed) == GPU_YES
    }

    /// Publishes a frame that is in the shared texture `name`
    /// (`width`×`height`), of which `dirty` changed.
    pub fn publish_gpu(&self, frame: &GpuFrame, width: u32, height: u32, dirty: Rect) {
        let h = self.header();
        let p = self.section.ptr() as *mut Header;
        let seq = h.seq.load(Ordering::Relaxed);
        h.seq.store(seq + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        // SAFETY: plain header fields inside the view.
        unsafe {
            let changed = (*p).gpu_active == 0 || (*p).gpu_generation != frame.generation || ((*p).width, (*p).height) != (width, height);
            let rect = if changed { Rect::full(width, height) } else { dirty.clamp(width, height) };
            (*p).width = width;
            (*p).height = height;
            (*p).dirty = [rect.x, rect.y, rect.w, rect.h];
            (*p).gpu_active = 1;
            (*p).gpu_generation = frame.generation;
            let mut name = [0u16; GPU_NAME_LEN];
            for (d, c) in name.iter_mut().zip(frame.name.encode_utf16().take(GPU_NAME_LEN - 1)) {
                *d = c;
            }
            (*p).gpu_name = name;
        }
        h.seq.store(seq + 2, Ordering::Release);
        self.section.signal();
    }

    /// Publishes the cursor for GPU frames; `rgba` (premultiplied) only when
    /// the image changed, with a new `serial`.
    pub fn publish_cursor(&self, c: &CursorState) {
        let h = self.header();
        let p = self.section.ptr() as *mut Header;
        let seq = h.cursor_seq.load(Ordering::Relaxed);
        h.cursor_seq.store(seq + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        // SAFETY: header fields and the cursor area inside the view.
        unsafe {
            let fits = c.width <= MAX_CURSOR && c.height <= MAX_CURSOR && c.rgba.len() == (c.width * c.height * 4) as usize;
            if !c.rgba.is_empty() && fits {
                std::ptr::copy_nonoverlapping(c.rgba.as_ptr(), self.section.ptr().add(HEADER_SIZE), c.rgba.len());
                (*p).cursor_w = c.width;
                (*p).cursor_h = c.height;
                (*p).cursor_serial = c.serial;
                (*p).cursor_hot_x = c.hot_x.min(c.width);
                (*p).cursor_hot_y = c.hot_y.min(c.height);
            }
            (*p).cursor_visible = c.visible as u32;
            (*p).cursor_x = c.x;
            (*p).cursor_y = c.y;
        }
        h.cursor_seq.store(seq + 2, Ordering::Release);
        self.section.signal();
    }
}

/// A display window's side.
pub struct FramebufferReader {
    section: imp::Section,
    last_seq: u64,
    last_cursor_seq: u64,
    cursor_serial: Option<u32>,
}

impl FramebufferReader {
    pub fn open(name: &str) -> Result<Self> {
        let section = imp::Section::open(name, FRAME_OFFSET + MAX_FRAME_BYTES)?;
        let r = FramebufferReader { section, last_seq: 0, last_cursor_seq: 0, cursor_serial: None };
        let h = r.header();
        if h.magic != MAGIC || h.version != VERSION || h.capacity != MAX_FRAME_BYTES as u64 {
            bail!("incompatible display section");
        }
        Ok(r)
    }

    fn header(&self) -> &Header {
        // SAFETY: see FramebufferWriter::header.
        unsafe { &*(self.section.ptr() as *const Header) }
    }

    /// Waits up to `timeout` for a new frame and returns what changed since
    /// the previous call (everything on the first call or after missed frames).
    pub fn next(&mut self, timeout: Duration) -> Option<FrameUpdate> {
        let h = self.header();
        h.reader_ping.fetch_add(1, Ordering::Relaxed);
        if h.seq.load(Ordering::Acquire) == self.last_seq {
            self.section.wait(timeout);
        }
        let p = h as *const Header;
        for _ in 0..100 {
            let s1 = h.seq.load(Ordering::Acquire);
            if s1 == self.last_seq {
                return None;
            }
            if s1 & 1 != 0 {
                std::thread::yield_now();
                continue;
            }
            // SAFETY: header fields are plain integers; the picture lies
            // inside the section (checked against the capacity).
            let update = unsafe {
                let (width, height, d) = ((*p).width, (*p).height, (*p).dirty);
                if width as usize * height as usize * 4 > MAX_FRAME_BYTES {
                    return None;
                }
                let dirty = Rect { x: d[0], y: d[1], w: d[2], h: d[3] }.clamp(width, height);
                let rect = if self.last_seq != 0 && s1 == self.last_seq + 2 { dirty } else { Rect::full(width, height) };
                if (*p).gpu_active != 0 {
                    let name = (*p).gpu_name;
                    let len = name.iter().position(|&c| c == 0).unwrap_or(GPU_NAME_LEN);
                    let gpu = GpuFrame { name: String::from_utf16_lossy(&name[..len]), generation: (*p).gpu_generation };
                    FrameUpdate { width, height, rect, rgba: Vec::new(), gpu: Some(gpu) }
                } else {
                    let rgba = copy_rect_out(self.section.ptr().add(FRAME_OFFSET), width, rect);
                    FrameUpdate { width, height, rect, rgba, gpu: None }
                }
            };
            fence(Ordering::Acquire);
            if h.seq.load(Ordering::Relaxed) == s1 {
                self.last_seq = s1;
                return Some(update);
            }
        }
        None
    }

    /// Tells the writer that this reader draws the cursor itself.
    pub fn set_draws_cursor(&self, draws: bool) {
        self.header().reader_cursor.store(draws as u32, Ordering::Relaxed);
    }

    /// Tells the writer whether this reader can show GPU frames.
    pub fn set_gpu_capable(&self, capable: bool) {
        self.header().gpu_ok.store(if capable { GPU_YES } else { GPU_NO }, Ordering::Relaxed);
    }

    /// Whether the reader has said if it can show GPU frames.
    pub fn gpu_capability_known(&self) -> bool {
        self.header().gpu_ok.load(Ordering::Relaxed) != GPU_UNKNOWN
    }

    /// The cursor, if it changed since the previous call; the image only
    /// when it is new to this reader.
    pub fn cursor(&mut self) -> Option<CursorState> {
        let h = self.header();
        let p = h as *const Header;
        for _ in 0..100 {
            let s1 = h.cursor_seq.load(Ordering::Acquire);
            if s1 == self.last_cursor_seq {
                return None;
            }
            if s1 & 1 != 0 {
                std::thread::yield_now();
                continue;
            }
            // SAFETY: header fields and the cursor area inside the view.
            let c = unsafe {
                let (w, hgt, serial) = ((*p).cursor_w.min(MAX_CURSOR), (*p).cursor_h.min(MAX_CURSOR), (*p).cursor_serial);
                let rgba = if self.cursor_serial != Some(serial) {
                    let mut v = vec![0u8; (w * hgt * 4) as usize];
                    std::ptr::copy_nonoverlapping(self.section.ptr().add(HEADER_SIZE), v.as_mut_ptr(), v.len());
                    v
                } else {
                    Vec::new()
                };
                CursorState {
                    visible: (*p).cursor_visible != 0,
                    x: (*p).cursor_x,
                    y: (*p).cursor_y,
                    width: w,
                    height: hgt,
                    hot_x: (*p).cursor_hot_x,
                    hot_y: (*p).cursor_hot_y,
                    serial,
                    rgba,
                }
            };
            fence(Ordering::Acquire);
            if h.cursor_seq.load(Ordering::Relaxed) == s1 {
                self.last_cursor_seq = s1;
                if !c.rgba.is_empty() || c.width == 0 {
                    self.cursor_serial = Some(c.serial);
                }
                return Some(c);
            }
        }
        None
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::time::Duration;

    use anyhow::{bail, Result};

    type Handle = *mut c_void;

    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_WRITE: u32 = 0x02;
    const FILE_MAP_READ: u32 = 0x04;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const EVENT_MODIFY_STATE: u32 = 0x0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileMappingW(file: Handle, attrs: *const c_void, protect: u32, size_high: u32, size_low: u32, name: *const u16) -> Handle;
        fn OpenFileMappingW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn MapViewOfFile(mapping: Handle, access: u32, offset_high: u32, offset_low: u32, size: usize) -> *mut c_void;
        fn UnmapViewOfFile(addr: *const c_void) -> i32;
        fn CreateEventW(attrs: *const c_void, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn SetEvent(event: Handle) -> i32;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Section {
        mapping: Handle,
        view: *mut u8,
        event: Handle,
    }

    // SAFETY: the handles and the view may be used from any thread.
    unsafe impl Send for Section {}
    unsafe impl Sync for Section {}

    impl Section {
        fn finish(mapping: Handle, size: usize, event: Handle, what: &str) -> Result<Self> {
            let mut s = Section { mapping, view: std::ptr::null_mut(), event };
            if mapping.is_null() || event.is_null() {
                bail!("{what} display section: {}", std::io::Error::last_os_error());
            }
            // SAFETY: mapping is a valid section of at least `size` bytes.
            s.view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, size) } as *mut u8;
            if s.view.is_null() {
                bail!("map display section: {}", std::io::Error::last_os_error());
            }
            Ok(s)
        }

        pub fn create(name: &str, size: usize) -> Result<Self> {
            // SAFETY: valid null-terminated names; INVALID_HANDLE_VALUE selects the pagefile.
            unsafe {
                let mapping = CreateFileMappingW(
                    -1isize as Handle,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    (size as u64 >> 32) as u32,
                    size as u32,
                    wide(name).as_ptr(),
                );
                let event = CreateEventW(std::ptr::null(), 0, 0, wide(&format!("{name}-event")).as_ptr());
                Self::finish(mapping, size, event, "create")
            }
        }

        pub fn open(name: &str, size: usize) -> Result<Self> {
            // SAFETY: valid null-terminated names.
            unsafe {
                let mapping = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, 0, wide(name).as_ptr());
                let event = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, 0, wide(&format!("{name}-event")).as_ptr());
                Self::finish(mapping, size, event, "open")
            }
        }

        pub fn ptr(&self) -> *mut u8 {
            self.view
        }

        pub fn signal(&self) {
            // SAFETY: valid event handle.
            unsafe { SetEvent(self.event) };
        }

        pub fn wait(&self, timeout: Duration) {
            // SAFETY: valid event handle.
            unsafe { WaitForSingleObject(self.event, timeout.as_millis().min(u32::MAX as u128) as u32) };
        }
    }

    impl Drop for Section {
        fn drop(&mut self) {
            // SAFETY: each handle/view is released exactly once.
            unsafe {
                if !self.view.is_null() {
                    UnmapViewOfFile(self.view as *const c_void);
                }
                if !self.event.is_null() {
                    CloseHandle(self.event);
                }
                if !self.mapping.is_null() {
                    CloseHandle(self.mapping);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    use anyhow::{bail, Result};

    pub struct Section;

    impl Section {
        pub fn create(_name: &str, _size: usize) -> Result<Self> {
            bail!("shared display sections are only implemented on Windows")
        }

        pub fn open(_name: &str, _size: usize) -> Result<Self> {
            bail!("shared display sections are only implemented on Windows")
        }

        pub fn ptr(&self) -> *mut u8 {
            unreachable!()
        }

        pub fn signal(&self) {}

        pub fn wait(&self, _timeout: Duration) {}
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn picture(w: u32, h: u32, v: u8) -> Vec<u8> {
        vec![v; (w * h * 4) as usize]
    }

    #[test]
    fn full_then_dirty_rect() {
        let w = FramebufferWriter::create().unwrap();
        let mut r = FramebufferReader::open(w.name()).unwrap();
        assert!(r.next(Duration::ZERO).is_none());

        let mut pic = picture(8, 4, 1);
        w.publish(8, 4, &pic, Rect::full(8, 4));
        let u = r.next(Duration::ZERO).unwrap();
        assert_eq!((u.width, u.height, u.rect), (8, 4, Rect::full(8, 4)));
        assert!(u.rgba.iter().all(|&b| b == 1));

        // Only the changed rectangle is transferred.
        let rect = Rect { x: 2, y: 1, w: 3, h: 2 };
        for y in 1..3 {
            for x in 2..5 {
                pic[(y * 8 + x) * 4..][..4].copy_from_slice(&[9; 4]);
            }
        }
        w.publish(8, 4, &pic, rect);
        let u = r.next(Duration::ZERO).unwrap();
        assert_eq!(u.rect, rect);
        assert!(u.rgba.iter().all(|&b| b == 9));
        assert!(r.next(Duration::ZERO).is_none());

        // Missed frames or a new size yield the whole picture.
        w.publish(8, 4, &pic, rect);
        w.publish(8, 4, &pic, rect);
        assert_eq!(r.next(Duration::ZERO).unwrap().rect, Rect::full(8, 4));
        w.publish(4, 2, &picture(4, 2, 5), Rect::default());
        assert_eq!(r.next(Duration::ZERO).unwrap().rect, Rect::full(4, 2));
        assert!(w.reader_ping() >= 5);
    }

    #[test]
    fn gpu_frames_and_cursor() {
        let w = FramebufferWriter::create().unwrap();
        let mut r = FramebufferReader::open(w.name()).unwrap();
        assert!(!w.reader_gpu_capable() && !r.gpu_capability_known());
        r.set_gpu_capable(true);
        assert!(w.reader_gpu_capable());

        let tex = GpuFrame { name: "VirtualCraftDisplay-1-1".into(), generation: 1 };
        let rect = Rect { x: 1, y: 1, w: 2, h: 1 };
        w.publish_gpu(&tex, 8, 4, rect);
        let u = r.next(Duration::ZERO).unwrap();
        assert_eq!((u.gpu.as_ref(), u.rect, u.rgba.len()), (Some(&tex), Rect::full(8, 4), 0));
        w.publish_gpu(&tex, 8, 4, rect);
        assert_eq!(r.next(Duration::ZERO).unwrap().rect, rect);
        // A new texture and the switch back to pixels repaint everything.
        let tex2 = GpuFrame { generation: 2, ..tex };
        w.publish_gpu(&tex2, 8, 4, rect);
        assert_eq!(r.next(Duration::ZERO).unwrap().rect, Rect::full(8, 4));
        w.publish(8, 4, &picture(8, 4, 3), rect);
        let u = r.next(Duration::ZERO).unwrap();
        assert_eq!((u.gpu, u.rect), (None, Rect::full(8, 4)));

        // The cursor image travels once per serial; positions every time.
        assert!(r.cursor().is_none());
        let img = vec![7u8; 2 * 3 * 4];
        assert!(!w.reader_draws_cursor());
        r.set_draws_cursor(true);
        assert!(w.reader_draws_cursor());
        w.publish_cursor(&CursorState { visible: true, x: 5, y: 6, width: 2, height: 3, hot_x: 1, hot_y: 2, serial: 1, rgba: img.clone() });
        let c = r.cursor().unwrap();
        assert_eq!((c.visible, c.x, c.y, c.width, c.height, c.hot_x, c.hot_y, c.rgba), (true, 5, 6, 2, 3, 1, 2, img));
        assert!(r.cursor().is_none());
        w.publish_cursor(&CursorState { visible: true, x: 9, y: 1, serial: 1, ..CursorState::default() });
        let c = r.cursor().unwrap();
        assert_eq!((c.x, c.y, c.width, c.rgba.len()), (9, 1, 2, 0));
        r.set_gpu_capable(false);
        assert!(!w.reader_gpu_capable() && r.gpu_capability_known());
    }

    #[test]
    fn rect_union_and_clamp() {
        let a = Rect { x: 1, y: 1, w: 2, h: 2 };
        let b = Rect { x: 4, y: 0, w: 1, h: 1 };
        assert_eq!(a.union(&b), Rect { x: 1, y: 0, w: 4, h: 3 });
        assert_eq!(Rect::default().union(&b), b);
        assert_eq!(Rect { x: 6, y: 6, w: 9, h: 9 }.clamp(8, 8), Rect { x: 6, y: 6, w: 2, h: 2 });
    }
}
