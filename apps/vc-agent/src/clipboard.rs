//! Text clipboard sharing with the host.
//!
//! Guest to host: a message-only window listens for clipboard changes
//! (`AddClipboardFormatListener`) and sends CF_UNICODETEXT as UTF-8 in RPCI
//! messages `vc.clipboard.part <chunk>`* + `vc.clipboard.set <last chunk>`
//! (one RPC message holds 64 KiB at most). Host to guest: the TCLO command
//! `vc.clipboard.push <text>` puts text on the clipboard. A hash of the text we
//! last sent or set keeps the two directions from echoing each other.

use std::collections::hash_map::DefaultHasher;
use std::ffi::c_void;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{log, Channel, RPCI};

const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 2;
const WM_CLIPBOARDUPDATE: u32 = 0x031D;
const HWND_MESSAGE: isize = -3;
/// Bytes of text per RPC message (the host takes 64 KiB).
const CHUNK: usize = 48 * 1024;

type Hwnd = *mut c_void;

#[repr(C)]
struct WndClass {
    style: u32,
    proc_: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: *mut c_void,
    icon: *mut c_void,
    cursor: *mut c_void,
    background: *mut c_void,
    menu: *const u16,
    class: *const u16,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassW(class: *const WndClass) -> u16;
    fn CreateWindowExW(
        ex: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: isize,
        menu: *mut c_void,
        instance: *mut c_void,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn AddClipboardFormatListener(hwnd: Hwnd) -> i32;
    fn OpenClipboard(hwnd: Hwnd) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(format: u32) -> *mut c_void;
    fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    fn GlobalLock(mem: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(mem: *mut c_void) -> i32;
}

/// Hash of the text that was last sent to the host or put there by it.
static LAST: AtomicU64 = AtomicU64::new(0);

fn hash(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish() | 1
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Opens the clipboard, waiting briefly while another program holds it.
fn open_clipboard(owner: Hwnd) -> bool {
    for _ in 0..20 {
        // SAFETY: plain Win32 call.
        if unsafe { OpenClipboard(owner) } != 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

fn read_text() -> Option<String> {
    if !open_clipboard(std::ptr::null_mut()) {
        return None;
    }
    let mut text = None;
    // SAFETY: the clipboard is open; the handle is a NUL-terminated UTF-16
    // string that stays valid until CloseClipboard.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT) != 0 {
            let mem = GetClipboardData(CF_UNICODETEXT);
            if !mem.is_null() {
                let p = GlobalLock(mem) as *const u16;
                if !p.is_null() {
                    let mut len = 0;
                    while *p.add(len) != 0 {
                        len += 1;
                    }
                    text = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
                    GlobalUnlock(mem);
                }
            }
        }
        CloseClipboard();
    }
    text
}

/// Replaces the guest clipboard with `text` (without sending it back).
pub fn set_text(text: &str) -> bool {
    LAST.store(hash(text), Ordering::SeqCst);
    let units = wide(text);
    if !open_clipboard(std::ptr::null_mut()) {
        return false;
    }
    // SAFETY: the clipboard is open; the block is moveable global memory that
    // the system owns after a successful SetClipboardData.
    unsafe {
        EmptyClipboard();
        let bytes = units.len() * 2;
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        let ok = !mem.is_null() && {
            let p = GlobalLock(mem) as *mut u16;
            let locked = !p.is_null();
            if locked {
                std::ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
                GlobalUnlock(mem);
            }
            locked && !SetClipboardData(CF_UNICODETEXT, mem).is_null()
        };
        if !ok && !mem.is_null() {
            GlobalFree(mem);
        }
        CloseClipboard();
        ok
    }
}

/// Splits `text` into pieces of at most `max` bytes on character boundaries.
fn chunks(text: &str, max: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut cut = max;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let (head, tail) = rest.split_at(cut);
        out.push(head);
        rest = tail;
    }
    out.push(rest);
    out
}

/// Sends the guest text to the host: `part` messages and a final `set`.
fn send(text: &str) {
    let Some(rpci) = Channel::open(RPCI) else { return };
    let pieces = chunks(text, CHUNK);
    for (i, piece) in pieces.iter().enumerate() {
        let verb = if i + 1 == pieces.len() { "set" } else { "part" };
        if rpci.request(&format!("vc.clipboard.{verb} {piece}")).is_none() {
            log("clipboard: the host did not take the text");
            return;
        }
    }
}

fn changed() {
    let Some(text) = read_text() else { return };
    let h = hash(&text);
    if LAST.swap(h, Ordering::SeqCst) != h {
        send(&text);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if msg == WM_CLIPBOARDUPDATE {
        changed();
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Starts the listener thread (a message-only window needs a message loop).
pub fn start() {
    std::thread::spawn(|| {
        let class = wide("VirtualCraftClipboard");
        let name = wide("vc-agent clipboard");
        // SAFETY: standard window class registration and message loop.
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let wc = WndClass {
                style: 0,
                proc_: wnd_proc,
                cls_extra: 0,
                wnd_extra: 0,
                instance,
                icon: std::ptr::null_mut(),
                cursor: std::ptr::null_mut(),
                background: std::ptr::null_mut(),
                menu: std::ptr::null(),
                class: class.as_ptr(),
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                instance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() || AddClipboardFormatListener(hwnd) == 0 {
                log("clipboard: cannot listen for changes");
                return;
            }
            // What is on the clipboard at startup is not news for the host.
            if let Some(text) = read_text() {
                LAST.store(hash(&text), Ordering::SeqCst);
            }
            let mut msg: Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                DispatchMessageW(&msg);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::chunks;

    #[test]
    fn chunks_keep_characters_whole() {
        assert_eq!(chunks("", 4), [""]);
        assert_eq!(chunks("abcd", 4), ["abcd"]);
        // "é" takes two bytes: the cut moves before it.
        assert_eq!(chunks("abcéf", 4), ["abc", "éf"]);
        let text = "ä".repeat(100_000);
        let parts = chunks(&text, 48 * 1024);
        assert!(parts.iter().all(|p| p.len() <= 48 * 1024));
        assert_eq!(parts.concat(), text);
    }
}
