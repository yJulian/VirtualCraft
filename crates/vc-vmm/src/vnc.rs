//! VNC (RFB 3.8) server for remote access to a VM's display, keyboard and
//! mouse, on std threads (no async runtime).
//!
//! * Security: None (only on loopback) or VNC Authentication (DES
//!   challenge/response, see [`vnc_encrypt`]); passwords are cut to 8 bytes
//!   by the protocol.
//! * Encodings: Raw and ZRLE (zlib, one stream per connection; solid,
//!   packed-palette, plain-RLE and palette-RLE tiles, whichever is smallest),
//!   CopyRect for vertical scrolling, and the pseudo-encodings DesktopSize,
//!   ExtendedDesktopSize (a client's `SetDesktopSize` asks the guest to
//!   change its resolution), Cursor (the SVGA hardware cursor shape; clients
//!   without it get the cursor drawn into the picture) and the Extended
//!   Clipboard (UTF-8; plain Latin-1 `ServerCutText` otherwise). Any
//!   true-colour pixel format of 8, 16 or 32 bits is converted on the fly;
//!   a colour-map format gets BGR233 with the matching colour map.
//! * Updates are pull-based like the protocol: a client that has a request
//!   pending is served from a diff against what it was already sent, so
//!   idle screens cost nothing on the wire. The display code has no dirty
//!   notification, so a pending request is polled every [`POLL`].
//! * Keys arrive as X11 keysyms and are mapped to physical PC keys for a
//!   US layout ([`keysym_to_qcode`]); the guest's own keyboard layout then
//!   decides which character comes out.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use flate2::{Compress, Compression, FlushCompress};

/// A guest picture as RGBA (stride = width × 4).
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    /// The hardware cursor, which is *not* part of `rgba`; `None` for a
    /// display without one (the guest then draws its pointer into the picture).
    pub cursor: Option<CursorImage>,
}

/// The shape and place of a hardware cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CursorImage {
    pub visible: bool,
    /// Top-left corner of the image on the picture (may be negative).
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    /// Changes whenever the image changes.
    pub serial: u32,
    /// Premultiplied RGBA, `width * height`.
    pub rgba: Vec<u8>,
}

impl Frame {
    /// Identifies the cursor shape to show; `None` = no cursor.
    fn cursor_key(&self) -> Option<u32> {
        self.cursor.as_ref().filter(|c| c.visible && c.width > 0 && c.height > 0 && c.rgba.len() >= (c.width * c.height * 4) as usize).map(|c| c.serial)
    }

    /// A copy with the cursor drawn into the picture.
    fn with_cursor_drawn(&self) -> Frame {
        let mut rgba = self.rgba.clone();
        if let (Some(c), Some(_)) = (&self.cursor, self.cursor_key()) {
            for cy in 0..c.height as i32 {
                let y = c.y + cy;
                if y < 0 || y >= self.height as i32 {
                    continue;
                }
                for cx in 0..c.width as i32 {
                    let x = c.x + cx;
                    if x < 0 || x >= self.width as i32 {
                        continue;
                    }
                    let src = &c.rgba[((cy as u32 * c.width + cx as u32) * 4) as usize..][..4];
                    let a = src[3] as u32;
                    if a == 0 {
                        continue;
                    }
                    let dst = &mut rgba[(y as usize * self.width as usize + x as usize) * 4..][..3];
                    for i in 0..3 {
                        // premultiplied "over"
                        dst[i] = (src[i] as u32 + dst[i] as u32 * (255 - a) / 255).min(255) as u8;
                    }
                }
            }
        }
        Frame { width: self.width, height: self.height, rgba, cursor: None }
    }
}

/// What the server needs from the machine it exposes.
pub trait VncHost: Send + Sync + 'static {
    /// The current picture without the hardware cursor; `None` while there
    /// is none (VM restarting, no display).
    fn frame(&self) -> Option<Frame>;
    /// A physical key (QEMU qcode name, see `keymap`) went down or up.
    fn key(&self, qcode: &str, down: bool);
    /// Absolute pointer (`x`, `y` in 0..=1), `buttons` bit 0 left, bit 1
    /// right, bit 2 middle; `wheel` > 0 = one step up, < 0 = down.
    fn pointer(&self, x: f64, y: f64, buttons: u8, wheel: i32);
    /// The client's clipboard text.
    fn clipboard(&self, text: &str);
    /// Asks the guest for this resolution; false if nothing in it takes such requests.
    fn resize(&self, _width: u32, _height: u32) -> bool {
        false
    }
    /// Grows whenever the guest's clipboard changed (not for [`VncHost::clipboard`]).
    fn clipboard_serial(&self) -> u64 {
        0
    }
    /// The guest's clipboard text.
    fn clipboard_text(&self) -> String {
        String::new()
    }
}

pub struct VncOptions {
    /// Desktop name shown by the viewer.
    pub name: String,
    /// `None`: no authentication (loopback only).
    pub password: Option<String>,
}

const MAX_CLIENTS: usize = 16;
/// A frame younger than this is shared between clients and polls.
const FRAME_MAX_AGE: Duration = Duration::from_millis(25);
const POLL: Duration = Duration::from_millis(30);

/// Serves RFB on `listener` from a background thread.
pub fn serve(listener: TcpListener, host: Arc<dyn VncHost>, opts: VncOptions) -> Result<()> {
    let local = listener.local_addr()?;
    if opts.password.as_deref().map_or(true, str::is_empty) && !local.ip().is_loopback() {
        bail!("VNC without a password is only allowed on a loopback address");
    }
    let ctx = Arc::new(Ctx {
        host,
        name: opts.name,
        password: opts.password.filter(|p| !p.is_empty()),
        cache: Mutex::new(Cache { at: Instant::now(), base: None, drawn: None }),
        clients: AtomicUsize::new(0),
    });
    std::thread::Builder::new().name("vnc".into()).spawn(move || {
        for stream in listener.incoming().flatten() {
            if ctx.clients.load(Ordering::SeqCst) >= MAX_CLIENTS {
                let _ = std::thread::Builder::new().name("vnc-refuse".into()).spawn(move || refuse(stream, "Too many connections"));
                continue;
            }
            ctx.clients.fetch_add(1, Ordering::SeqCst);
            let ctx = ctx.clone();
            let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
            let _ = std::thread::Builder::new().name("vnc-client".into()).spawn(move || {
                if let Err(e) = client(stream, &ctx) {
                    eprintln!("VNC {peer}: {e:#}");
                }
                ctx.clients.fetch_sub(1, Ordering::SeqCst);
            });
        }
    })?;
    Ok(())
}

/// Turns a client away the way the protocol wants it: after the version
/// exchange, a security-type list of length 0 and a reason.
fn refuse(mut s: TcpStream, why: &str) {
    let _ = (|| -> Result<()> {
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.set_write_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"RFB 003.008\n")?;
        let v = read_n(&mut s, 12)?;
        let mut m = Vec::new();
        if v.starts_with(b"RFB 003.00") && v[10] == b'3' {
            // 3.3 has no list: security type 0 = invalid, then the reason.
            m.extend_from_slice(&0u32.to_be_bytes());
        } else {
            m.push(0);
        }
        m.extend_from_slice(&(why.len() as u32).to_be_bytes());
        m.extend_from_slice(why.as_bytes());
        s.write_all(&m)?;
        Ok(())
    })();
    let _ = s.shutdown(Shutdown::Both);
}

struct Ctx {
    host: Arc<dyn VncHost>,
    name: String,
    password: Option<String>,
    cache: Mutex<Cache>,
    clients: AtomicUsize,
}

struct Cache {
    at: Instant,
    base: Option<Arc<Frame>>,
    /// `base` with the cursor drawn in, made when a client needs it.
    drawn: Option<Arc<Frame>>,
}

impl Ctx {
    /// The picture, re-read at most every [`FRAME_MAX_AGE`] however many
    /// clients ask; `draw_cursor` for clients that cannot show the cursor
    /// themselves.
    fn frame(&self, draw_cursor: bool) -> Option<Arc<Frame>> {
        let mut c = self.cache.lock().unwrap();
        if c.base.is_none() || c.at.elapsed() > FRAME_MAX_AGE {
            c.base = self.host.frame().map(Arc::new);
            c.drawn = None;
            c.at = Instant::now();
        }
        let base = c.base.clone()?;
        if !draw_cursor || base.cursor_key().is_none() {
            return Some(base);
        }
        Some(c.drawn.get_or_insert_with(|| Arc::new(base.with_cursor_drawn())).clone())
    }
}

// ---------------------------------------------------------------- DES

#[rustfmt::skip]
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
#[rustfmt::skip]
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
#[rustfmt::skip]
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
#[rustfmt::skip]
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];
#[rustfmt::skip]
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];
#[rustfmt::skip]
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const KEY_SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
#[rustfmt::skip]
const SBOX: [[u8; 64]; 8] = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
];

/// Bit permutation; table entries count from the most significant bit (1-based).
fn permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, &t| (out << 1) | ((input >> (in_bits - t as u32)) & 1))
}

fn des_encrypt_block(key: [u8; 8], block: [u8; 8]) -> [u8; 8] {
    let cd = permute(u64::from_be_bytes(key), 64, &PC1);
    let (mut c, mut d) = ((cd >> 28) & 0x0FFF_FFFF, cd & 0x0FFF_FFFF);
    let rotl = |v: u64, n: u8| ((v << n) | (v >> (28 - n))) & 0x0FFF_FFFF;
    let mut subkeys = [0u64; 16];
    for (i, k) in subkeys.iter_mut().enumerate() {
        c = rotl(c, KEY_SHIFTS[i]);
        d = rotl(d, KEY_SHIFTS[i]);
        *k = permute((c << 28) | d, 56, &PC2);
    }
    let ip = permute(u64::from_be_bytes(block), 64, &IP);
    let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
    for k in subkeys {
        let x = permute(r as u64, 32, &E) ^ k;
        let mut s = 0u32;
        for (i, sbox) in SBOX.iter().enumerate() {
            let six = ((x >> (42 - 6 * i)) & 0x3F) as usize;
            let (row, col) = (((six & 0x20) >> 4) | (six & 1), (six >> 1) & 0xF);
            s = (s << 4) | sbox[row * 16 + col] as u32;
        }
        let f = permute(s as u64, 32, &P) as u32;
        (l, r) = (r, l ^ f);
    }
    permute(((r as u64) << 32) | l as u64, 64, &FP).to_be_bytes()
}

/// The VNC Authentication response: the 16-byte challenge encrypted with
/// DES in ECB mode. The key is the password (first 8 bytes, zero padded)
/// with the bits of every byte reversed - the well-known VNC quirk.
pub fn vnc_encrypt(challenge: &[u8; 16], password: &str) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (k, b) in key.iter_mut().zip(password.bytes()) {
        *k = b.reverse_bits();
    }
    let mut out = [0u8; 16];
    for (o, c) in out.chunks_mut(8).zip(challenge.chunks(8)) {
        o.copy_from_slice(&des_encrypt_block(key, c.try_into().unwrap()));
    }
    out
}

// ------------------------------------------------------------ keysyms

const LETTERS: [&str; 26] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
];
const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];

/// Maps an X11 keysym to a physical key (qcode as in `keymap`) of a US
/// keyboard and whether Shift is needed for that symbol.
pub fn keysym_to_qcode(sym: u32) -> Option<(&'static str, bool)> {
    let plain = |q| Some((q, false));
    let shifted = |q| Some((q, true));
    let c = char::from_u32(sym).filter(|_| (0x20..0x7F).contains(&sym));
    if let Some(c) = c {
        return match c {
            'a'..='z' => plain(LETTERS[(c as u8 - b'a') as usize]),
            'A'..='Z' => shifted(LETTERS[(c as u8 - b'A') as usize]),
            '0'..='9' => plain(DIGITS[(c as u8 - b'0') as usize]),
            ' ' => plain("spc"),
            '!' => shifted("1"),
            '@' => shifted("2"),
            '#' => shifted("3"),
            '$' => shifted("4"),
            '%' => shifted("5"),
            '^' => shifted("6"),
            '&' => shifted("7"),
            '*' => shifted("8"),
            '(' => shifted("9"),
            ')' => shifted("0"),
            '-' => plain("minus"),
            '_' => shifted("minus"),
            '=' => plain("equal"),
            '+' => shifted("equal"),
            '[' => plain("bracket_left"),
            '{' => shifted("bracket_left"),
            ']' => plain("bracket_right"),
            '}' => shifted("bracket_right"),
            '\\' => plain("backslash"),
            '|' => shifted("backslash"),
            ';' => plain("semicolon"),
            ':' => shifted("semicolon"),
            '\'' => plain("apostrophe"),
            '"' => shifted("apostrophe"),
            '`' => plain("grave_accent"),
            '~' => shifted("grave_accent"),
            ',' => plain("comma"),
            '<' => shifted("comma"),
            '.' => plain("dot"),
            '>' => shifted("dot"),
            '/' => plain("slash"),
            '?' => shifted("slash"),
            _ => None,
        };
    }
    const FUNCTION: [&str; 12] = ["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12"];
    const KEYPAD: [&str; 10] = ["kp_0", "kp_1", "kp_2", "kp_3", "kp_4", "kp_5", "kp_6", "kp_7", "kp_8", "kp_9"];
    match sym {
        0xFF08 => plain("backspace"),
        0xFF09 => plain("tab"),
        0xFF0D => plain("ret"),
        0xFF1B => plain("esc"),
        0xFF14 => plain("scroll_lock"),
        0xFF61 => plain("print"),
        0xFF63 => plain("insert"),
        0xFFFF => plain("delete"),
        0xFF50 => plain("home"),
        0xFF51 => plain("left"),
        0xFF52 => plain("up"),
        0xFF53 => plain("right"),
        0xFF54 => plain("down"),
        0xFF55 => plain("pgup"),
        0xFF56 => plain("pgdn"),
        0xFF57 => plain("end"),
        0xFF67 => plain("menu"),
        0xFF7F => plain("num_lock"),
        0xFF8D => plain("kp_enter"),
        0xFFAA => plain("kp_multiply"),
        0xFFAB => plain("kp_add"),
        0xFFAD => plain("kp_subtract"),
        0xFFAE => plain("kp_decimal"),
        0xFFAF => plain("kp_divide"),
        0xFFB0..=0xFFB9 => plain(KEYPAD[(sym - 0xFFB0) as usize]),
        0xFFBE..=0xFFC9 => plain(FUNCTION[(sym - 0xFFBE) as usize]),
        0xFFE1 => plain("shift"),
        0xFFE2 => plain("shift_r"),
        0xFFE3 => plain("ctrl"),
        0xFFE4 => plain("ctrl_r"),
        0xFFE5 => plain("caps_lock"),
        0xFFE9 | 0xFFE7 => plain("alt"),
        0xFFEA | 0xFFE8 | 0xFE03 => plain("alt_r"),
        0xFFEB => plain("meta_l"),
        0xFFEC => plain("meta_r"),
        _ => None,
    }
}

fn is_shift(qcode: &str) -> bool {
    matches!(qcode, "shift" | "shift_r")
}

// ------------------------------------------------------- pixel formats

/// A client's true-colour pixel format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct PixFmt {
    bpp: u8,
    depth: u8,
    big_endian: bool,
    max: [u16; 3],
    shift: [u8; 3],
}

/// What the server announces (and what RGBA memory already is, on little
/// endian: bytes R, G, B, X).
const NATIVE: PixFmt = PixFmt { bpp: 32, depth: 24, big_endian: false, max: [255; 3], shift: [0, 8, 16] };

/// What colour-map clients get: 8 bits, red in bits 0-2, green 3-5, blue 6-7.
const BGR233: PixFmt = PixFmt { bpp: 8, depth: 8, big_endian: false, max: [7, 7, 3], shift: [0, 3, 6] };

/// `SetColourMapEntries` with the 256 colours of [`BGR233`].
fn bgr233_colour_map() -> Vec<u8> {
    let mut m = vec![1, 0, 0, 0, 1, 0];
    for i in 0..256u32 {
        for (v, max) in [(i & 7, 7), ((i >> 3) & 7, 7), ((i >> 6) & 3, 3)] {
            m.extend_from_slice(&((v * 65535 / max) as u16).to_be_bytes());
        }
    }
    m
}

impl PixFmt {
    /// The client's format and whether it is a colour-map one, which gets
    /// [`BGR233`] and a matching colour map.
    fn parse(b: &[u8]) -> Result<(Self, bool)> {
        if b[3] == 0 {
            if b[0] != 8 {
                bail!("client wants a {}-bit colour-map pixel format; only 8 bits can be served", b[0]);
            }
            return Ok((BGR233, true));
        }
        let be16 = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let f = PixFmt {
            bpp: b[0],
            depth: b[1],
            big_endian: b[2] != 0,
            max: [be16(4), be16(6), be16(8)],
            shift: [b[10], b[11], b[12]],
        };
        if ![8, 16, 32].contains(&f.bpp) {
            bail!("unsupported pixel size {} bits", f.bpp);
        }
        if f.max.iter().any(|m| *m == 0 || *m > 255) || f.shift.iter().any(|s| *s >= f.bpp) {
            bail!("unsupported pixel format");
        }
        Ok((f, false))
    }

    fn encode(&self, out: &mut [u8; 16]) {
        out[0] = self.bpp;
        out[1] = self.depth;
        out[2] = self.big_endian as u8;
        out[3] = 1;
        for i in 0..3 {
            out[4 + 2 * i..6 + 2 * i].copy_from_slice(&self.max[i].to_be_bytes());
            out[10 + i] = self.shift[i];
        }
    }

    fn pack(&self, r: u8, g: u8, b: u8) -> u32 {
        let c = |v: u8, i: usize| ((v as u32 * self.max[i] as u32 + 127) / 255) << self.shift[i];
        c(r, 0) | c(g, 1) | c(b, 2)
    }

    fn put(&self, out: &mut Vec<u8>, v: u32) {
        match (self.bpp, self.big_endian) {
            (8, _) => out.push(v as u8),
            (16, false) => out.extend_from_slice(&(v as u16).to_le_bytes()),
            (16, true) => out.extend_from_slice(&(v as u16).to_be_bytes()),
            (_, false) => out.extend_from_slice(&v.to_le_bytes()),
            (_, true) => out.extend_from_slice(&v.to_be_bytes()),
        }
    }

    /// ZRLE's compressed pixel: 3 bytes when all colour bits fit in the
    /// low or high three bytes of a 32-bit pixel.
    fn put_cpixel(&self, out: &mut Vec<u8>, v: u32) {
        if self.bpp == 32 && self.depth <= 24 {
            let mask = (0..3).fold(0u32, |m, i| m | (self.max[i] as u32) << self.shift[i]);
            let range = if mask <= 0x00FF_FFFF {
                Some(if self.big_endian { 1..4 } else { 0..3 })
            } else if mask & 0xFF == 0 {
                Some(if self.big_endian { 0..3 } else { 1..4 })
            } else {
                None
            };
            if let Some(range) = range {
                let bytes = if self.big_endian { v.to_be_bytes() } else { v.to_le_bytes() };
                out.extend_from_slice(&bytes[range]);
                return;
            }
        }
        self.put(out, v);
    }
}

// ------------------------------------------------------------ encoders

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct R {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl R {
    fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    fn clip(&self, w: u32, h: u32) -> R {
        let x = self.x.min(w);
        let y = self.y.min(h);
        R { x, y, w: self.w.min(w - x).min(w), h: self.h.min(h - y) }
    }
}

#[cfg(test)]
fn pixel(frame: &Frame, x: u32, y: u32) -> [u8; 3] {
    let i = (y as usize * frame.width as usize + x as usize) * 4;
    [frame.rgba[i], frame.rgba[i + 1], frame.rgba[i + 2]]
}

fn encode_raw(frame: &Frame, r: R, fmt: &PixFmt, out: &mut Vec<u8>) {
    for y in r.y..r.y + r.h {
        let row = &frame.rgba[(y as usize * frame.width as usize + r.x as usize) * 4..][..r.w as usize * 4];
        if *fmt == NATIVE {
            out.extend_from_slice(row);
        } else {
            for p in row.chunks_exact(4) {
                fmt.put(out, fmt.pack(p[0], p[1], p[2]));
            }
        }
    }
}

/// Number of bytes the run length `len` (>= 1) takes in RLE data.
fn rl_len(len: usize) -> usize {
    (len - 1) / 255 + 1
}

fn put_rl(out: &mut Vec<u8>, len: usize) {
    let mut l = len - 1;
    while l >= 255 {
        out.push(255);
        l -= 255;
    }
    out.push(l as u8);
}

/// ZRLE data before compression: 64×64 tiles as solid colour, packed
/// palette (2-16 colours), plain RLE, palette RLE or raw CPIXELs, whichever
/// comes out smallest.
fn encode_zrle_tiles(frame: &Frame, r: R, fmt: &PixFmt, out: &mut Vec<u8>) {
    let cp = {
        let mut t = Vec::new();
        fmt.put_cpixel(&mut t, 0);
        t.len()
    };
    let mut tile: Vec<u32> = Vec::with_capacity(64 * 64);
    let mut runs: Vec<(u32, usize)> = Vec::new();
    for ty in (r.y..r.y + r.h).step_by(64) {
        for tx in (r.x..r.x + r.w).step_by(64) {
            let (tw, th) = (64.min(r.x + r.w - tx), 64.min(r.y + r.h - ty));
            tile.clear();
            runs.clear();
            for y in ty..ty + th {
                let row = &frame.rgba[(y as usize * frame.width as usize + tx as usize) * 4..][..tw as usize * 4];
                for p in row.chunks_exact(4) {
                    let v = fmt.pack(p[0], p[1], p[2]);
                    tile.push(v);
                    match runs.last_mut() {
                        Some((last, n)) if *last == v => *n += 1,
                        _ => runs.push((v, 1)),
                    }
                }
            }
            // Palette from the runs; more than 127 colours leave only raw and plain RLE.
            let mut palette: Vec<u32> = Vec::new();
            let mut many = false;
            for (v, _) in &runs {
                if !palette.contains(v) {
                    if palette.len() == 127 {
                        many = true;
                        break;
                    }
                    palette.push(*v);
                }
            }
            if !many && palette.len() == 1 {
                out.push(1);
                fmt.put_cpixel(out, palette[0]);
                continue;
            }
            let n = tile.len();
            let raw_size = 1 + n * cp;
            let rle_size = 1 + runs.iter().map(|(_, l)| cp + rl_len(*l)).sum::<usize>();
            let bits = match palette.len() {
                2 => 1,
                3..=4 => 2,
                _ => 4,
            };
            let packed_size = (!many && palette.len() <= 16).then(|| 1 + palette.len() * cp + th as usize * (tw as usize * bits).div_ceil(8));
            let prle_size = (!many).then(|| 1 + palette.len() * cp + runs.iter().map(|(_, l)| if *l == 1 { 1 } else { 1 + rl_len(*l) }).sum::<usize>());
            let best = [Some(raw_size), Some(rle_size), prle_size, packed_size].into_iter().flatten().min().unwrap();
            if packed_size == Some(best) {
                out.push(palette.len() as u8);
                for p in &palette {
                    fmt.put_cpixel(out, *p);
                }
                for row in tile.chunks(tw as usize) {
                    let (mut acc, mut nbits) = (0u8, 0);
                    for v in row {
                        let idx = palette.iter().position(|p| p == v).unwrap() as u8;
                        acc = (acc << bits) | idx;
                        nbits += bits;
                        if nbits == 8 {
                            out.push(acc);
                            (acc, nbits) = (0, 0);
                        }
                    }
                    if nbits > 0 {
                        out.push(acc << (8 - nbits));
                    }
                }
            } else if prle_size == Some(best) {
                out.push(128 + palette.len() as u8);
                for p in &palette {
                    fmt.put_cpixel(out, *p);
                }
                for (v, l) in &runs {
                    let idx = palette.iter().position(|p| p == v).unwrap() as u8;
                    if *l == 1 {
                        out.push(idx);
                    } else {
                        out.push(idx | 128);
                        put_rl(out, *l);
                    }
                }
            } else if rle_size == best {
                out.push(128);
                for (v, l) in &runs {
                    fmt.put_cpixel(out, *v);
                    put_rl(out, *l);
                }
            } else {
                out.push(0);
                for v in &tile {
                    fmt.put_cpixel(out, *v);
                }
            }
        }
    }
}

/// Appends `data` to the connection's zlib stream, ending on a sync point
/// so the client can decode it right away.
fn deflate(z: &mut Compress, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut consumed = 0;
    loop {
        let before = z.total_in();
        out.reserve(data.len() / 2 + 64);
        z.compress_vec(&data[consumed..], out, FlushCompress::Sync).map_err(|e| anyhow!("zlib: {e}"))?;
        consumed += (z.total_in() - before) as usize;
        if consumed == data.len() && out.capacity() > out.len() {
            return Ok(());
        }
    }
}

// -------------------------------------------------------------- clients

#[derive(Clone, Copy)]
struct Request {
    incremental: bool,
    rect: R,
}

#[derive(Clone, Copy, Default)]
struct Encodings {
    zrle: bool,
    copy_rect: bool,
    desktop_size: bool,
    ext_desktop: bool,
    cursor: bool,
    ext_clipboard: bool,
}

/// A `SetDesktopSize` the guest was asked to follow.
#[derive(Clone, Copy)]
struct ResizeWait {
    since: Instant,
    target: (u32, u32),
}

/// How long a resolution request may take before the client is told it failed.
const RESIZE_WAIT: Duration = Duration::from_secs(4);

struct State {
    fmt: PixFmt,
    enc: Encodings,
    request: Option<Request>,
    /// Size the client believes the screen has (for pointer scaling).
    size: (u32, u32),
    dead: bool,
    /// Whole messages for the writer to send as soon as it is free.
    outbox: Vec<Vec<u8>>,
    resize: Option<ResizeWait>,
    /// Status of a refused `SetDesktopSize`, for the next update.
    resize_reply: Option<u32>,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn kill(&self) {
        self.state.lock().unwrap().dead = true;
        self.wake.notify_all();
    }

    fn send(&self, message: Vec<u8>) {
        self.state.lock().unwrap().outbox.push(message);
        self.wake.notify_all();
    }
}

/// A pending request and a newer one become one; a full request is never
/// downgraded by an incremental one.
fn merge(old: Option<Request>, new: Request) -> Request {
    match old {
        Some(old) if !old.incremental || !new.incremental => {
            let (x0, y0) = (old.rect.x.min(new.rect.x), old.rect.y.min(new.rect.y));
            let x1 = (old.rect.x + old.rect.w).max(new.rect.x + new.rect.w);
            let y1 = (old.rect.y + old.rect.h).max(new.rect.y + new.rect.h);
            Request { incremental: old.incremental && new.incremental, rect: R { x: x0, y: y0, w: x1 - x0, h: y1 - y0 } }
        }
        _ => new,
    }
}

fn read_u8(s: &mut impl Read) -> Result<u8> {
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_n(s: &mut impl Read, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

fn client(mut stream: TcpStream, ctx: &Arc<Ctx>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let (width, height) = handshake(&mut stream, ctx)?;
    stream.set_read_timeout(None)?;
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            fmt: NATIVE,
            enc: Encodings::default(),
            request: None,
            size: (width, height),
            dead: false,
            outbox: Vec::new(),
            resize: None,
            resize_reply: None,
        }),
        wake: Condvar::new(),
    });
    let reader = {
        let (stream, shared, ctx) = (stream.try_clone()?, shared.clone(), ctx.clone());
        std::thread::Builder::new().name("vnc-input".into()).spawn(move || {
            let mut s = stream;
            if let Err(e) = read_messages(&mut s, &shared, &ctx) {
                if !shared.state.lock().unwrap().dead {
                    eprintln!("VNC client: {e:#}");
                }
            }
            shared.kill();
            let _ = s.shutdown(Shutdown::Both);
        })?
    };
    let result = write_updates(&mut stream, &shared, ctx, (width, height));
    shared.kill();
    let _ = stream.shutdown(Shutdown::Both);
    let _ = reader.join();
    result
}

fn handshake(s: &mut TcpStream, ctx: &Ctx) -> Result<(u32, u32)> {
    s.write_all(b"RFB 003.008\n")?;
    let version = read_n(s, 12)?;
    // 3.3, 3.7 and 3.8 exist; viewers announcing e.g. 3.889 speak 3.8.
    let minor = match (version.strip_prefix(b"RFB 003."), version.last()) {
        (Some(v), Some(b'\n')) if v.len() == 4 && v[..3].iter().all(u8::is_ascii_digit) => {
            match (v[0] - b'0') as u32 * 100 + (v[1] - b'0') as u32 * 10 + (v[2] - b'0') as u32 {
                8.. => 8,
                7 => 7,
                _ => 3,
            }
        }
        _ => bail!("not an RFB client"),
    };
    let auth = ctx.password.is_some();
    let sec_type: u8 = if auth { 2 } else { 1 };
    if minor < 7 {
        s.write_all(&(sec_type as u32).to_be_bytes())?;
    } else {
        s.write_all(&[1, sec_type])?;
        if read_u8(s)? != sec_type {
            s.write_all(&1u32.to_be_bytes())?;
            bail!("client chose an unavailable security type");
        }
    }
    let fail = |s: &mut TcpStream, minor: u8, why: &str| -> Result<()> {
        std::thread::sleep(Duration::from_secs(1));
        s.write_all(&1u32.to_be_bytes())?;
        if minor >= 8 {
            s.write_all(&(why.len() as u32).to_be_bytes())?;
            s.write_all(why.as_bytes())?;
        }
        bail!("{why}")
    };
    if let Some(password) = &ctx.password {
        let challenge = vc_core::config::random_bytes();
        s.write_all(&challenge)?;
        let response = read_n(s, 16)?;
        if response != vnc_encrypt(&challenge, password) {
            return fail(s, minor, "Authentication failed").map(|_| (0, 0));
        }
        s.write_all(&0u32.to_be_bytes())?;
    } else if minor >= 8 {
        s.write_all(&0u32.to_be_bytes())?;
    }
    read_u8(s)?; // ClientInit: shared flag - every client shares
    let mut frame = None;
    for _ in 0..50 {
        frame = ctx.frame(false);
        if frame.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let frame = frame.context("the VM has no display")?;
    let mut init = Vec::new();
    init.extend_from_slice(&(frame.width as u16).to_be_bytes());
    init.extend_from_slice(&(frame.height as u16).to_be_bytes());
    let mut pf = [0u8; 16];
    NATIVE.encode(&mut pf);
    init.extend_from_slice(&pf);
    init.extend_from_slice(&(ctx.name.len() as u32).to_be_bytes());
    init.extend_from_slice(ctx.name.as_bytes());
    s.write_all(&init)?;
    Ok((frame.width, frame.height))
}

// Extended Clipboard pseudo-encoding (0xC0A1E5CE): actions and formats.
const EXT_CLIPBOARD: i32 = 0xC0A1E5CEu32 as i32;
const CLIP_UTF8: u32 = 1;
const CLIP_CAPS: u32 = 1 << 24;
const CLIP_REQUEST: u32 = 1 << 25;
const CLIP_PEEK: u32 = 1 << 26;
const CLIP_NOTIFY: u32 = 1 << 27;
const CLIP_PROVIDE: u32 = 1 << 28;
/// Largest clipboard text taken or sent.
const CLIP_MAX: usize = 1 << 20;

/// A `ServerCutText` in the extended form: negative length, flags, payload.
fn ext_clip_msg(flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = vec![3, 0, 0, 0];
    m.extend_from_slice(&(-(4 + payload.len() as i32)).to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(payload);
    m
}

/// Plain `ServerCutText`: Latin-1, what does not fit becomes '?'.
fn latin1_clip_msg(text: &str) -> Vec<u8> {
    let bytes: Vec<u8> = text.chars().map(|c| u8::try_from(c as u32).unwrap_or(b'?')).collect();
    let mut m = vec![3, 0, 0, 0];
    m.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    m.extend_from_slice(&bytes);
    m
}

/// "Provide" with UTF-8 text: CRLF line ends and a trailing NUL, zlib packed.
fn ext_clip_provide(text: &str) -> Vec<u8> {
    use flate2::write::ZlibEncoder;
    let mut data = text.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
    data.push(0);
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = z.write_all(&(data.len() as u32).to_be_bytes());
    let _ = z.write_all(&data);
    ext_clip_msg(CLIP_PROVIDE | CLIP_UTF8, &z.finish().unwrap_or_default())
}

/// The UTF-8 text of a "Provide" payload (zlib packed length + data per format).
fn ext_clip_text(flags: u32, packed: &[u8]) -> Option<String> {
    let mut inflated = Vec::new();
    flate2::read::ZlibDecoder::new(packed).take(CLIP_MAX as u64 + 64).read_to_end(&mut inflated).ok()?;
    let mut rest = &inflated[..];
    for bit in 0..16 {
        if flags >> bit & 1 == 0 {
            continue;
        }
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let data = rest.get(4..4 + len)?;
        rest = &rest[4 + len..];
        if bit == 0 {
            let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
            return Some(String::from_utf8_lossy(&data[..end]).replace("\r\n", "\n"));
        }
    }
    None
}

/// An extended-clipboard message from the client.
fn handle_ext_clipboard(data: &[u8], shared: &Shared, ctx: &Ctx) {
    let Some(flags) = data.get(..4).map(|b| u32::from_be_bytes(b.try_into().unwrap())) else { return };
    let utf8 = flags & CLIP_UTF8 != 0;
    if flags & CLIP_CAPS != 0 {
        // The client's limits do not matter: text is capped at CLIP_MAX anyway.
    } else if flags & CLIP_PEEK != 0 {
        shared.send(ext_clip_msg(CLIP_NOTIFY | CLIP_UTF8, &[]));
    } else if flags & CLIP_NOTIFY != 0 {
        if utf8 {
            shared.send(ext_clip_msg(CLIP_REQUEST | CLIP_UTF8, &[]));
        }
    } else if flags & CLIP_REQUEST != 0 {
        if utf8 {
            shared.send(ext_clip_provide(&ctx.host.clipboard_text()));
        }
    } else if flags & CLIP_PROVIDE != 0 {
        if let Some(text) = ext_clip_text(flags & 0xFFFF, &data[4..]) {
            ctx.host.clipboard(&text);
        }
    }
}

/// Client-to-server messages: settings, requests and input.
fn read_messages(s: &mut TcpStream, shared: &Shared, ctx: &Ctx) -> Result<()> {
    let mut pressed: Vec<&'static str> = Vec::new();
    let mut shift_held = false;
    let mut buttons = 0u8;
    let mut caps_sent = false;
    let mut last_pos = (0.0, 0.0);
    let result = (|| loop {
        let kind = match read_u8(s) {
            Ok(k) => k,
            Err(_) if shared.state.lock().unwrap().dead => return Ok(()),
            Err(e) => return Err(e),
        };
        match kind {
            0 => {
                let b = read_n(s, 19)?;
                let (fmt, colour_map) = PixFmt::parse(&b[3..])?;
                let mut st = shared.state.lock().unwrap();
                st.fmt = fmt;
                if colour_map {
                    // Pixels are indices into this map; it goes out before the next update.
                    st.outbox.push(bgr233_colour_map());
                }
                drop(st);
                shared.wake.notify_all();
            }
            2 => {
                let b = read_n(s, 3)?;
                let n = u16::from_be_bytes([b[1], b[2]]) as usize;
                let list = read_n(s, n * 4)?;
                let has = |e: i32| list.chunks_exact(4).any(|c| i32::from_be_bytes(c.try_into().unwrap()) == e);
                let enc = Encodings {
                    zrle: has(16),
                    copy_rect: has(1),
                    desktop_size: has(-223),
                    ext_desktop: has(-308),
                    cursor: has(-239),
                    ext_clipboard: has(EXT_CLIPBOARD),
                };
                let mut st = shared.state.lock().unwrap();
                st.enc = enc;
                if enc.ext_clipboard && !caps_sent {
                    caps_sent = true;
                    let flags = CLIP_CAPS | CLIP_UTF8 | CLIP_REQUEST | CLIP_PEEK | CLIP_NOTIFY | CLIP_PROVIDE;
                    // After the flags: the largest size accepted per format.
                    st.outbox.push(ext_clip_msg(flags, &(CLIP_MAX as u32).to_be_bytes()));
                }
                drop(st);
                shared.wake.notify_all();
            }
            3 => {
                let b = read_n(s, 9)?;
                let g = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as u32;
                let rect = R { x: g(1), y: g(3), w: g(5), h: g(7) };
                let mut st = shared.state.lock().unwrap();
                st.request = Some(merge(st.request.take(), Request { incremental: b[0] != 0, rect }));
                drop(st);
                shared.wake.notify_all();
            }
            4 => {
                let b = read_n(s, 7)?;
                let down = b[0] != 0;
                let sym = u32::from_be_bytes([b[3], b[4], b[5], b[6]]);
                let Some((q, needs_shift)) = keysym_to_qcode(sym) else { continue };
                if is_shift(q) {
                    shift_held = down;
                }
                if down {
                    // Some viewers send "!" without a Shift press of their own.
                    let synthetic = needs_shift && !shift_held;
                    if synthetic {
                        ctx.host.key("shift", true);
                    }
                    ctx.host.key(q, true);
                    if synthetic {
                        ctx.host.key("shift", false);
                    }
                    if !pressed.contains(&q) {
                        pressed.push(q);
                    }
                } else {
                    ctx.host.key(q, false);
                    pressed.retain(|p| *p != q);
                }
            }
            5 => {
                let b = read_n(s, 5)?;
                let mask = b[0];
                let (w, h) = shared.state.lock().unwrap().size;
                let unit = |v: u16, n: u32| (v as f64 / (n.max(2) - 1) as f64).clamp(0.0, 1.0);
                let x = unit(u16::from_be_bytes([b[1], b[2]]), w);
                let y = unit(u16::from_be_bytes([b[3], b[4]]), h);
                let now = (mask & 1) | ((mask >> 2 & 1) << 1) | ((mask >> 1 & 1) << 2);
                let was_wheel = buttons >> 4;
                let wheel_now = mask >> 3 & 3;
                let wheel = (wheel_now & 1 & !was_wheel) as i32 - (wheel_now >> 1 & 1 & !(was_wheel >> 1)) as i32;
                buttons = now | (wheel_now << 4);
                last_pos = (x, y);
                ctx.host.pointer(x, y, now, wheel);
            }
            6 => {
                let b = read_n(s, 7)?;
                let len = i32::from_be_bytes([b[3], b[4], b[5], b[6]]);
                if len < 0 {
                    let n = len.unsigned_abs() as usize;
                    if n > 2 * CLIP_MAX {
                        bail!("clipboard data too large");
                    }
                    let data = read_n(s, n)?;
                    handle_ext_clipboard(&data, shared, ctx);
                } else {
                    if len as usize > CLIP_MAX {
                        bail!("clipboard text too large");
                    }
                    let text = read_n(s, len as usize)?;
                    // RFB text is Latin-1.
                    let text: String = text.iter().map(|b| *b as char).collect();
                    ctx.host.clipboard(&text);
                }
            }
            251 => {
                // SetDesktopSize: the guest is asked for a new resolution.
                let b = read_n(s, 7)?;
                let (w, h) = (u16::from_be_bytes([b[1], b[2]]) as u32, u16::from_be_bytes([b[3], b[4]]) as u32);
                let screens = b[5] as usize;
                read_n(s, screens * 16)?;
                let valid = screens == 1 && (64..=8192).contains(&w) && (64..=8192).contains(&h);
                // Status codes: 1 = prohibited (the guest has nothing that resizes), 3 = invalid layout.
                let status = if !valid { 3 } else if ctx.host.resize(w, h) { 0 } else { 1 };
                let mut st = shared.state.lock().unwrap();
                if status == 0 {
                    st.resize = Some(ResizeWait { since: Instant::now(), target: (w, h) });
                } else {
                    st.resize_reply = Some(status);
                }
            }
            other => bail!("unknown client message {other}"),
        }
    })();
    for q in pressed {
        ctx.host.key(q, false);
    }
    // Let go of held buttons where the pointer is; moving it to a corner would
    // trigger the guest's hot corners.
    if buttons & 7 != 0 {
        ctx.host.pointer(last_pos.0, last_pos.1, 0, 0);
    }
    result
}

/// Bounding box of the pixels in `r` that differ between the client's copy
/// and the frame (both clipped to `r` by the caller).
fn diff_box(shadow: &[u8], shadow_w: u32, frame: &Frame, r: R) -> R {
    let (mut x0, mut x1, mut y0, mut y1) = (u32::MAX, 0u32, u32::MAX, 0u32);
    for y in r.y..r.y + r.h {
        let a = &shadow[(y as usize * shadow_w as usize + r.x as usize) * 4..][..r.w as usize * 4];
        let b = &frame.rgba[(y as usize * frame.width as usize + r.x as usize) * 4..][..r.w as usize * 4];
        if a == b {
            continue;
        }
        let differs = |i: &usize| a[i * 4..i * 4 + 4] != b[i * 4..i * 4 + 4];
        let n = r.w as usize;
        let first = (0..n).find(differs).unwrap_or(0) as u32;
        let last = (0..n).rev().find(differs).unwrap_or(0) as u32;
        x0 = x0.min(first);
        x1 = x1.max(last);
        y0 = y0.min(y);
        y1 = y1.max(y);
    }
    if y0 == u32::MAX {
        return R::default();
    }
    R { x: r.x + x0, y: y0, w: x1 - x0 + 1, h: y1 - y0 + 1 }
}

fn row_hash(buf: &[u8], stride: u32, y: u32, x: u32, w: u32) -> u64 {
    let row = &buf[(y as usize * stride as usize + x as usize) * 4..][..w as usize * 4];
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for c in row.chunks(8) {
        let mut b = [0u8; 8];
        b[..c.len()].copy_from_slice(c);
        h = (h ^ u64::from_le_bytes(b)).wrapping_mul(0x0100_0000_01b3);
        h ^= h >> 29;
    }
    h
}

/// Looks for a vertical scroll inside `b`, the changed box: the largest block
/// of rows that moved by the same distance. Returns the block's new place and
/// the row it came from; the client's picture (`shadow`) and `frame` have the
/// same size.
fn detect_scroll(shadow: &[u8], width: u32, frame: &Frame, b: R) -> Option<(R, u32)> {
    use std::collections::HashMap;
    if b.h < 48 || b.w < 64 {
        return None;
    }
    let old: Vec<u64> = (b.y..b.y + b.h).map(|y| row_hash(shadow, width, y, b.x, b.w)).collect();
    let new: Vec<u64> = (b.y..b.y + b.h).map(|y| row_hash(&frame.rgba, width, y, b.x, b.w)).collect();
    // Rows that exist once in the old picture say where a new row came from.
    let mut seen: HashMap<u64, (usize, u32)> = HashMap::new();
    for (i, h) in old.iter().enumerate() {
        seen.entry(*h).or_insert((i, 0)).1 += 1;
    }
    let mut votes: HashMap<i64, u32> = HashMap::new();
    for (j, h) in new.iter().enumerate() {
        if let Some(&(i, 1)) = seen.get(h) {
            if i != j {
                *votes.entry(j as i64 - i as i64).or_default() += 1;
            }
        }
    }
    let (&dy, &n) = votes.iter().max_by_key(|(d, n)| (**n, -d.abs()))?;
    if n < 16 || n * 4 < b.h {
        return None;
    }
    // The longest run of rows that match the old picture shifted by dy.
    let matches = |j: usize| {
        let i = j as i64 - dy;
        i >= 0 && (i as usize) < old.len() && new[j] == old[i as usize]
    };
    let (mut best, mut start) = ((0usize, 0usize), 0usize);
    for j in 0..=new.len() {
        if j < new.len() && matches(j) {
            continue;
        }
        if j - start > best.1 {
            best = (start, j - start);
        }
        start = j + 1;
    }
    let (first, len) = best;
    if len < 24 {
        return None;
    }
    // Hashes can collide: compare the real pixels.
    let row_len = b.w as usize * 4;
    for j in first..first + len {
        let src_y = (b.y as i64 + j as i64 - dy) as usize;
        let a = &shadow[(src_y * width as usize + b.x as usize) * 4..][..row_len];
        let c = &frame.rgba[((b.y as usize + j) * width as usize + b.x as usize) * 4..][..row_len];
        if a != c {
            return None;
        }
    }
    let dst = R { x: b.x, y: b.y + first as u32, w: b.w, h: len as u32 };
    Some((dst, (dst.y as i64 - dy) as u32))
}

/// Does what the client does on `CopyRect`: moves the block inside its picture.
fn apply_copy(shadow: &mut [u8], width: u32, dst: R, src_y: u32) {
    let (stride, row) = (width as usize * 4, dst.w as usize * 4);
    let at = |y: u32| y as usize * stride + dst.x as usize * 4;
    let rows: Box<dyn Iterator<Item = u32>> = if dst.y > src_y { Box::new((0..dst.h).rev()) } else { Box::new(0..dst.h) };
    for i in rows {
        let from = at(src_y + i);
        shadow.copy_within(from..from + row, at(dst.y + i));
    }
}

fn put_rect_header(msg: &mut Vec<u8>, x: u32, y: u32, w: u32, h: u32, encoding: i32) {
    for v in [x, y, w, h] {
        msg.extend_from_slice(&(v as u16).to_be_bytes());
    }
    msg.extend_from_slice(&encoding.to_be_bytes());
}

/// The Cursor pseudo-encoding: the shape in the client's pixel format and a
/// bitmask; no cursor at all is an empty one.
fn put_cursor(msg: &mut Vec<u8>, cursor: Option<&CursorImage>, fmt: &PixFmt) {
    let Some(c) = cursor else {
        put_rect_header(msg, 0, 0, 0, 0, -239);
        return;
    };
    put_rect_header(msg, c.hot_x.min(c.width), c.hot_y.min(c.height), c.width, c.height, -239);
    let pixels = &c.rgba[..(c.width * c.height * 4) as usize];
    for p in pixels.chunks_exact(4) {
        let un = |v: u8| if p[3] == 0 { 0 } else { (v as u32 * 255 / p[3] as u32).min(255) as u8 };
        fmt.put(msg, fmt.pack(un(p[0]), un(p[1]), un(p[2])));
    }
    for row in pixels.chunks_exact(c.width as usize * 4) {
        for byte in row.chunks(32) {
            let mut m = 0u8;
            for (i, p) in byte.chunks_exact(4).enumerate() {
                m |= ((p[3] >= 128) as u8) << (7 - i);
            }
            msg.push(m);
        }
    }
}

/// Server-to-client updates, for as long as the connection lives.
fn write_updates(s: &mut TcpStream, shared: &Shared, ctx: &Ctx, initial: (u32, u32)) -> Result<()> {
    let mut known = initial;
    let mut shadow = vec![0u8; known.0 as usize * known.1 as usize * 4];
    let mut zlib = Compress::new(Compression::fast(), true);
    let mut msg = Vec::new();
    let mut body = Vec::new();
    // The cursor shape the client has (`Some(None)`: none), and whether it
    // was told that it may resize the desktop.
    let mut cursor_sent: Option<Option<u32>> = None;
    let mut ext_sent = false;
    let mut clip_serial = ctx.host.clipboard_serial();
    loop {
        let (request, fmt, enc, outbox) = {
            let mut st = shared.state.lock().unwrap();
            if st.dead {
                return Ok(());
            }
            (st.request.take(), st.fmt, st.enc, std::mem::take(&mut st.outbox))
        };
        for m in outbox {
            s.write_all(&m)?;
        }
        let serial = ctx.host.clipboard_serial();
        if serial != clip_serial {
            clip_serial = serial;
            let text = ctx.host.clipboard_text();
            if text.len() <= CLIP_MAX {
                s.write_all(&if enc.ext_clipboard { ext_clip_msg(CLIP_NOTIFY | CLIP_UTF8, &[]) } else { latin1_clip_msg(&text) })?;
            }
        }
        let Some(request) = request else {
            // Nothing asked for: sleep until something does (the clipboard may change meanwhile).
            let st = shared.state.lock().unwrap();
            if !st.dead && st.request.is_none() && st.outbox.is_empty() {
                let _ = shared.wake.wait_timeout(st, POLL).unwrap();
            }
            continue;
        };
        // Requests that arrive while this one is served must not get lost.
        let keep = |request: Request| {
            let mut st = shared.state.lock().unwrap();
            st.request = Some(merge(Some(request), st.request.take().unwrap_or(request)).clone());
        };
        let Some(frame) = ctx.frame(!enc.cursor) else {
            keep(request);
            std::thread::sleep(POLL);
            continue;
        };
        let mut resized = false;
        if (frame.width, frame.height) != known && (enc.desktop_size || enc.ext_desktop) {
            known = (frame.width, frame.height);
            shadow = vec![0u8; known.0 as usize * known.1 as usize * 4];
            shared.state.lock().unwrap().size = known;
            resized = true;
        }
        // ExtendedDesktopSize: announces the feature, answers SetDesktopSize
        // (x = reason: 0 the server, 1 this client; y = status).
        let mut ext_rect: Option<(u32, u32)> = None;
        if enc.ext_desktop {
            let mut st = shared.state.lock().unwrap();
            if let Some(status) = st.resize_reply.take() {
                ext_rect = Some((1, status));
            } else if let Some(wait) = st.resize {
                if resized || known == wait.target {
                    ext_rect = Some((1, 0));
                    st.resize = None;
                } else if wait.since.elapsed() > RESIZE_WAIT {
                    ext_rect = Some((1, 2));
                    st.resize = None;
                }
            }
            if ext_rect.is_none() && (resized || !ext_sent) {
                ext_rect = Some((0, 0));
            }
            ext_sent = true;
        }
        // Without a size encoding the client keeps its old size: send what fits.
        let (w, h) = (known.0.min(frame.width), known.1.min(frame.height));
        let wanted = request.rect.clip(w, h);
        let region = if resized {
            R { x: 0, y: 0, w, h }
        } else if request.incremental {
            diff_box(&shadow, known.0, &frame, wanted)
        } else {
            wanted
        };
        let mut parts = if region.is_empty() { Vec::new() } else { vec![region] };
        let mut copy = None;
        if enc.copy_rect && request.incremental && !resized && known == (frame.width, frame.height) {
            if let Some((dst, src_y)) = detect_scroll(&shadow, known.0, &frame, region) {
                apply_copy(&mut shadow, known.0, dst, src_y);
                copy = Some((dst, src_y));
                let (end, dst_end) = (region.y + region.h, dst.y + dst.h);
                parts = [R { h: dst.y - region.y, ..region }, R { y: dst_end, h: end - dst_end, ..region }]
                    .into_iter()
                    .filter(|p| p.h > 0)
                    .map(|p| diff_box(&shadow, known.0, &frame, p))
                    .filter(|p| !p.is_empty())
                    .collect();
            }
        }
        let key = frame.cursor_key();
        let cursor_update = enc.cursor && cursor_sent != Some(key);
        let size_rect = ext_rect.is_some() || (resized && enc.desktop_size);
        if parts.is_empty() && copy.is_none() && !size_rect && !cursor_update {
            // Nothing new: keep the request pending and look again soon.
            keep(request);
            let st = shared.state.lock().unwrap();
            if !st.dead {
                let _ = shared.wake.wait_timeout(st, POLL).unwrap();
            }
            continue;
        }
        msg.clear();
        msg.extend_from_slice(&[0, 0]);
        let count = size_rect as usize + copy.is_some() as usize + parts.len() + cursor_update as usize;
        msg.extend_from_slice(&(count as u16).to_be_bytes());
        if let Some((reason, status)) = ext_rect {
            put_rect_header(&mut msg, reason, status, known.0, known.1, -308);
            // One screen, covering all of it.
            msg.extend_from_slice(&[1, 0, 0, 0]);
            msg.extend_from_slice(&1u32.to_be_bytes());
            for v in [0, 0, known.0, known.1] {
                msg.extend_from_slice(&(v as u16).to_be_bytes());
            }
            msg.extend_from_slice(&0u32.to_be_bytes());
        } else if size_rect {
            put_rect_header(&mut msg, 0, 0, known.0, known.1, -223);
        }
        if let Some((dst, src_y)) = copy {
            put_rect_header(&mut msg, dst.x, dst.y, dst.w, dst.h, 1);
            msg.extend_from_slice(&(dst.x as u16).to_be_bytes());
            msg.extend_from_slice(&(src_y as u16).to_be_bytes());
        }
        for part in &parts {
            if enc.zrle {
                put_rect_header(&mut msg, part.x, part.y, part.w, part.h, 16);
                body.clear();
                encode_zrle_tiles(&frame, *part, &fmt, &mut body);
                let mut packed = Vec::new();
                deflate(&mut zlib, &body, &mut packed)?;
                msg.extend_from_slice(&(packed.len() as u32).to_be_bytes());
                msg.extend_from_slice(&packed);
            } else {
                put_rect_header(&mut msg, part.x, part.y, part.w, part.h, 0);
                encode_raw(&frame, *part, &fmt, &mut msg);
            }
        }
        if cursor_update {
            put_cursor(&mut msg, frame.cursor.as_ref().filter(|_| key.is_some()), &fmt);
            cursor_sent = Some(key);
        }
        s.write_all(&msg)?;
        for part in &parts {
            for y in part.y..part.y + part.h {
                let a = (y as usize * known.0 as usize + part.x as usize) * 4;
                let b = (y as usize * frame.width as usize + part.x as usize) * 4;
                let n = part.w as usize * 4;
                shadow[a..a + n].copy_from_slice(&frame.rgba[b..b + n]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Decompress, FlushDecompress};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn des_known_answer() {
        // Classic DES example (Stallings / FIPS 81 style vector).
        let out = des_encrypt_block(hex("133457799BBCDFF1").try_into().unwrap(), hex("0123456789ABCDEF").try_into().unwrap());
        assert_eq!(out.to_vec(), hex("85E813540F0AB405"));
        // Another well-known vector: key 0e329232ea6d0d73, plaintext 8787878787878787 -> 0000000000000000.
        let out = des_encrypt_block(hex("0e329232ea6d0d73").try_into().unwrap(), hex("8787878787878787").try_into().unwrap());
        assert_eq!(out.to_vec(), vec![0u8; 8]);
    }

    #[test]
    fn vnc_auth_reverses_key_bits() {
        let challenge: [u8; 16] = std::array::from_fn(|i| i as u8 * 7 + 1);
        let got = vnc_encrypt(&challenge, "Pa55");
        // "Pa55" zero padded, every byte bit-reversed, ECB over both halves.
        let key: [u8; 8] = [b'P', b'a', b'5', b'5', 0, 0, 0, 0].map(u8::reverse_bits);
        let mut want = [0u8; 16];
        want[..8].copy_from_slice(&des_encrypt_block(key, challenge[..8].try_into().unwrap()));
        want[8..].copy_from_slice(&des_encrypt_block(key, challenge[8..].try_into().unwrap()));
        assert_eq!(got, want);
        assert_ne!(got, vnc_encrypt(&challenge, "Pa56"));
        // Characters beyond the eighth do not matter.
        assert_eq!(vnc_encrypt(&challenge, "12345678"), vnc_encrypt(&challenge, "12345678XYZ"));
    }

    #[test]
    fn keysyms() {
        assert_eq!(keysym_to_qcode('a' as u32), Some(("a", false)));
        assert_eq!(keysym_to_qcode('A' as u32), Some(("a", true)));
        assert_eq!(keysym_to_qcode('!' as u32), Some(("1", true)));
        assert_eq!(keysym_to_qcode('?' as u32), Some(("slash", true)));
        assert_eq!(keysym_to_qcode('7' as u32), Some(("7", false)));
        assert_eq!(keysym_to_qcode(0xFF0D), Some(("ret", false)));
        assert_eq!(keysym_to_qcode(0xFFBE + 11), Some(("f12", false)));
        assert_eq!(keysym_to_qcode(0xFFB3), Some(("kp_3", false)));
        assert_eq!(keysym_to_qcode(0xFFE3), Some(("ctrl", false)));
        assert_eq!(keysym_to_qcode(0xFF53), Some(("right", false)));
        assert_eq!(keysym_to_qcode(0x1F600), None);
        // Every mapped name must be a key the i8042 path knows.
        #[cfg(windows)]
        for sym in (0x20..0x7F).chain(0xFF00..0x10000) {
            if let Some((q, _)) = keysym_to_qcode(sym) {
                assert!(crate::keymap::encode(q, true).is_some(), "{q} has no scancode");
            }
        }
    }

    fn test_frame(w: u32, h: u32) -> Frame {
        let mut rgba = Vec::new();
        for y in 0..h {
            for x in 0..w {
                // Left third solid, middle two colours, right many colours.
                let c = if x < w / 3 {
                    [10, 20, 30]
                } else if x < 2 * w / 3 {
                    if (x + y) % 2 == 0 { [255, 0, 0] } else { [0, 0, 255] }
                } else {
                    [(x * 3) as u8, (y * 5) as u8, (x + y) as u8]
                };
                rgba.extend_from_slice(&[c[0], c[1], c[2], 0xFF]);
            }
        }
        Frame { width: w, height: h, rgba, cursor: None }
    }

    /// Reference decoder for the tiles `encode_zrle_tiles` makes.
    fn decode_zrle(data: &[u8], w: u32, h: u32, fmt: &PixFmt) -> Vec<[u8; 3]> {
        let cp = if fmt.bpp == 32 && fmt.depth <= 24 { 3 } else { fmt.bpp as usize / 8 };
        let unpack = |d: &[u8]| -> [u8; 3] {
            let mut bytes = [0u8; 4];
            let pix = if cp == 3 { &mut bytes[..3] } else { &mut bytes[..cp] };
            pix.copy_from_slice(d);
            let v = u32::from_le_bytes(bytes);
            let ch = |i: usize| (((v >> fmt.shift[i]) & fmt.max[i] as u32) * 255 / fmt.max[i] as u32) as u8;
            [ch(0), ch(1), ch(2)]
        };
        let mut out = vec![[0u8; 3]; (w * h) as usize];
        let mut pos = 0;
        for ty in (0..h).step_by(64) {
            for tx in (0..w).step_by(64) {
                let (tw, th) = (64.min(w - tx), 64.min(h - ty));
                let kind = data[pos];
                pos += 1;
                let mut put = |x: u32, y: u32, c: [u8; 3]| out[((ty + y) * w + tx + x) as usize] = c;
                match kind {
                    0 => {
                        for y in 0..th {
                            for x in 0..tw {
                                put(x, y, unpack(&data[pos..pos + cp]));
                                pos += cp;
                            }
                        }
                    }
                    1 => {
                        let c = unpack(&data[pos..pos + cp]);
                        pos += cp;
                        for y in 0..th {
                            for x in 0..tw {
                                put(x, y, c);
                            }
                        }
                    }
                    n @ 2..=16 => {
                        let pal: Vec<[u8; 3]> = (0..n as usize).map(|i| unpack(&data[pos + i * cp..pos + (i + 1) * cp])).collect();
                        pos += n as usize * cp;
                        let bits = match n {
                            2 => 1,
                            3..=4 => 2,
                            _ => 4,
                        };
                        for y in 0..th {
                            let row_bytes = (tw as usize * bits).div_ceil(8);
                            for x in 0..tw {
                                let bit = x as usize * bits;
                                let byte = data[pos + bit / 8];
                                let idx = (byte >> (8 - bits - bit % 8)) & ((1 << bits) - 1);
                                put(x, y, pal[idx as usize]);
                            }
                            pos += row_bytes;
                        }
                    }
                    128 | 130..=255 => {
                        // RLE: a run's length is 1 plus the sum of bytes up to the first one below 255.
                        let pal: Vec<[u8; 3]> = if kind == 128 {
                            Vec::new()
                        } else {
                            let n = kind as usize - 128;
                            pos += n * cp;
                            (0..n).map(|i| unpack(&data[pos - (n - i) * cp..pos - (n - i - 1) * cp])).collect()
                        };
                        let mut left = (tw * th) as usize;
                        let mut at = 0u32;
                        while left > 0 {
                            let (colour, run_follows) = if kind == 128 {
                                let c = unpack(&data[pos..pos + cp]);
                                pos += cp;
                                (c, true)
                            } else {
                                let b = data[pos];
                                pos += 1;
                                (pal[(b & 127) as usize], b & 128 != 0)
                            };
                            let mut run = 1usize;
                            if run_follows {
                                loop {
                                    let b = data[pos];
                                    pos += 1;
                                    run += b as usize;
                                    if b != 255 {
                                        break;
                                    }
                                }
                            }
                            assert!(run <= left, "run beyond the tile");
                            for _ in 0..run {
                                put(at % tw, at / tw, colour);
                                at += 1;
                            }
                            left -= run;
                        }
                    }
                    k => panic!("unexpected subencoding {k}"),
                }
            }
        }
        assert_eq!(pos, data.len());
        out
    }

    #[test]
    fn zrle_roundtrip() {
        // Wider and taller than a tile so edge tiles and all three kinds occur.
        let frame = test_frame(150, 70);
        for fmt in [NATIVE, PixFmt { bpp: 16, depth: 16, big_endian: false, max: [31, 63, 31], shift: [11, 5, 0] }] {
            let mut raw = Vec::new();
            encode_zrle_tiles(&frame, R { x: 0, y: 0, w: 150, h: 70 }, &fmt, &mut raw);
            let mut z = Compress::new(Compression::fast(), true);
            let mut packed = Vec::new();
            deflate(&mut z, &raw, &mut packed).unwrap();
            let mut d = Decompress::new(true);
            let mut inflated = Vec::with_capacity(raw.len() + 16);
            d.decompress_vec(&packed, &mut inflated, FlushDecompress::Sync).unwrap();
            assert_eq!(inflated, raw);
            // A second rectangle continues the same zlib stream.
            let mut packed2 = Vec::new();
            deflate(&mut z, &raw, &mut packed2).unwrap();
            let mut inflated2 = Vec::with_capacity(raw.len() + 16);
            d.decompress_vec(&packed2, &mut inflated2, FlushDecompress::Sync).unwrap();
            assert_eq!(inflated2, raw);

            let pixels = decode_zrle(&inflated, 150, 70, &fmt);
            for y in 0..70 {
                for x in 0..150 {
                    let want = pixel(&frame, x, y);
                    let got = pixels[(y * 150 + x) as usize];
                    // 16-bit colour loses the low bits.
                    let tol = if fmt.bpp == 16 { 8 } else { 0 };
                    assert!(want.iter().zip(got).all(|(a, b)| a.abs_diff(b) <= tol), "({x},{y}): {want:?} vs {got:?}");
                }
            }
            // Palette tiles are much smaller than raw ones: the picture compresses.
            assert!(raw.len() < 150 * 70 * 3);
        }
    }

    #[test]
    fn cpixel_is_three_bytes_for_24_bit_depth() {
        let mut out = Vec::new();
        NATIVE.put_cpixel(&mut out, NATIVE.pack(1, 2, 3));
        assert_eq!(out, vec![1, 2, 3]);
        // Colours in the high three bytes (shifts 8/16/24): the top three bytes go out.
        let high = PixFmt { bpp: 32, depth: 24, big_endian: false, max: [255; 3], shift: [8, 16, 24] };
        out.clear();
        high.put_cpixel(&mut out, high.pack(1, 2, 3));
        assert_eq!(out, vec![1, 2, 3]);
    }

    #[derive(Default)]
    struct MockHost {
        frame: Mutex<Option<(u32, u32, Vec<u8>)>>,
        cursor: Mutex<Option<CursorImage>>,
        events: Mutex<Vec<String>>,
        /// What `resize` answers; the picture is not changed by it.
        can_resize: std::sync::atomic::AtomicBool,
        clip: Mutex<(u64, String)>,
    }

    impl VncHost for MockHost {
        fn frame(&self) -> Option<Frame> {
            let cursor = self.cursor.lock().unwrap().clone();
            self.frame.lock().unwrap().clone().map(|(width, height, rgba)| Frame { width, height, rgba, cursor })
        }
        fn resize(&self, width: u32, height: u32) -> bool {
            self.events.lock().unwrap().push(format!("resize {width}x{height}"));
            self.can_resize.load(Ordering::SeqCst)
        }
        fn clipboard_serial(&self) -> u64 {
            self.clip.lock().unwrap().0
        }
        fn clipboard_text(&self) -> String {
            self.clip.lock().unwrap().1.clone()
        }
        fn key(&self, qcode: &str, down: bool) {
            self.events.lock().unwrap().push(format!("key {qcode} {}", if down { "down" } else { "up" }));
        }
        fn pointer(&self, x: f64, y: f64, buttons: u8, wheel: i32) {
            self.events.lock().unwrap().push(format!("ptr {x:.2} {y:.2} {buttons} {wheel}"));
        }
        fn clipboard(&self, text: &str) {
            self.events.lock().unwrap().push(format!("clip {text}"));
        }
    }

    fn start(host: Arc<MockHost>, password: Option<&str>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        serve(listener, host, VncOptions { name: "Test VM".into(), password: password.map(str::to_string) }).unwrap();
        addr
    }

    fn rect_request(incremental: bool, w: u16, h: u16) -> Vec<u8> {
        let mut m = vec![3, incremental as u8, 0, 0, 0, 0];
        m.extend_from_slice(&w.to_be_bytes());
        m.extend_from_slice(&h.to_be_bytes());
        m
    }

    fn wait_for(host: &MockHost, n: usize) -> Vec<String> {
        for _ in 0..100 {
            let e = host.events.lock().unwrap().clone();
            if e.len() >= n {
                return e;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        host.events.lock().unwrap().clone()
    }

    /// Version, security and ClientInit as a viewer does it; returns the
    /// server's `(w, h, name)`.
    fn connect(addr: std::net::SocketAddr, password: Option<&str>) -> Result<(TcpStream, u16, u16, String)> {
        let mut c = TcpStream::connect(addr)?;
        c.set_read_timeout(Some(Duration::from_secs(5)))?;
        assert_eq!(read_n(&mut c, 12)?, b"RFB 003.008\n");
        c.write_all(b"RFB 003.008\n")?;
        let n = read_u8(&mut c)?;
        assert_eq!(n, 1);
        let ty = read_u8(&mut c)?;
        assert_eq!(ty, if password.is_some() { 2 } else { 1 });
        c.write_all(&[ty])?;
        if let Some(p) = password {
            let ch: [u8; 16] = read_n(&mut c, 16)?.try_into().unwrap();
            c.write_all(&vnc_encrypt(&ch, p))?;
        }
        let mut res = [0u8; 4];
        c.read_exact(&mut res)?;
        if res != [0; 4] {
            let len = {
                let mut l = [0u8; 4];
                c.read_exact(&mut l)?;
                u32::from_be_bytes(l) as usize
            };
            bail!("{}", String::from_utf8_lossy(&read_n(&mut c, len)?));
        }
        c.write_all(&[1])?;
        let head = read_n(&mut c, 24)?;
        let (w, h) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[2], head[3]]));
        assert_eq!(&head[4..20], &{
            let mut pf = [0u8; 16];
            NATIVE.encode(&mut pf);
            pf
        });
        let len = u32::from_be_bytes(head[20..24].try_into().unwrap()) as usize;
        let name = String::from_utf8(read_n(&mut c, len)?).unwrap();
        Ok((c, w, h, name))
    }

    fn set_encodings(c: &mut TcpStream, encodings: &[i32]) {
        let mut m = vec![2, 0];
        m.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
        for e in encodings {
            m.extend_from_slice(&e.to_be_bytes());
        }
        c.write_all(&m).unwrap();
    }

    /// Reads one FramebufferUpdate with a single rectangle.
    fn read_update(c: &mut TcpStream) -> (Vec<(R, i32)>, Vec<u8>) {
        let (rects, mut datas) = read_update_all(c);
        (rects, datas.pop().unwrap_or_default())
    }

    /// Every rectangle's data.
    fn read_update_all(c: &mut TcpStream) -> (Vec<(R, i32)>, Vec<Vec<u8>>) {
        let head = read_n(c, 4).unwrap();
        assert_eq!(head[0], 0);
        let n = u16::from_be_bytes([head[2], head[3]]);
        let (mut rects, mut datas) = (Vec::new(), Vec::new());
        for _ in 0..n {
            let mut data = Vec::new();
            let h = read_n(c, 12).unwrap();
            let g = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]) as u32;
            let enc = i32::from_be_bytes(h[8..12].try_into().unwrap());
            let r = R { x: g(0), y: g(2), w: g(4), h: g(6) };
            rects.push((r, enc));
            match enc {
                0 => data = read_n(c, (r.w * r.h * 4) as usize).unwrap(),
                16 => {
                    let len = u32::from_be_bytes(read_n(c, 4).unwrap().try_into().unwrap()) as usize;
                    data = read_n(c, len).unwrap();
                }
                -223 => {}
                -308 => data = read_n(c, 4 + 16).unwrap(),
                1 => data = read_n(c, 4).unwrap(),
                -239 => {
                    // Cursor: 4 bytes per pixel in the native format plus the mask.
                    let n = (r.w * r.h * 4 + r.w.div_ceil(8) * r.h) as usize;
                    data = read_n(c, n).unwrap();
                }
                e => panic!("encoding {e}"),
            }
            datas.push(data);
        }
        (rects, datas)
    }

    #[test]
    fn handshake_raw_zrle_input_and_resize() {
        let host = Arc::new(MockHost::default());
        let frame = test_frame(100, 80);
        *host.frame.lock().unwrap() = Some((100, 80, frame.rgba.clone()));
        let addr = start(host.clone(), None);
        let (mut c, w, h, name) = connect(addr, None).unwrap();
        assert_eq!((w, h, name.as_str()), (100, 80, "Test VM"));

        // Raw, native format: bytes are the RGBA memory.
        set_encodings(&mut c, &[0]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let (rects, data) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 0, y: 0, w: 100, h: 80 }, 0)]);
        assert_eq!(data, frame.rgba);

        // Incremental request on an unchanged screen waits; then one pixel changes.
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let mut changed = frame.rgba.clone();
        let i = (5 * 100 + 7) * 4;
        changed[i] ^= 0xFF;
        *host.frame.lock().unwrap() = Some((100, 80, changed));
        let (rects, data) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 7, y: 5, w: 1, h: 1 }, 0)]);
        assert_eq!(data.len(), 4);

        // ZRLE with a 16-bit client format.
        let mut pf = vec![0, 0, 0, 0];
        let fmt16 = PixFmt { bpp: 16, depth: 16, big_endian: false, max: [31, 63, 31], shift: [11, 5, 0] };
        let mut p = [0u8; 16];
        fmt16.encode(&mut p);
        pf.extend_from_slice(&p);
        c.write_all(&pf).unwrap();
        set_encodings(&mut c, &[16, -223, 0]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let (rects, data) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 0, y: 0, w: 100, h: 80 }, 16)]);
        let mut inflated = Vec::with_capacity(64 * 1024);
        Decompress::new(true).decompress_vec(&data, &mut inflated, FlushDecompress::Sync).unwrap();
        let pixels = decode_zrle(&inflated, 100, 80, &fmt16);
        assert_eq!(pixels[0], {
            let c = fmt16.pack(10, 20, 30);
            [((c >> 11) * 255 / 31) as u8, ((c >> 5 & 63) * 255 / 63) as u8, ((c & 31) * 255 / 31) as u8]
        });

        // Input: Shift-less "A" gets a synthetic Shift, wheel, clipboard.
        c.write_all(&[4, 1, 0, 0, 0, 0, 0, b'A']).unwrap();
        c.write_all(&[4, 0, 0, 0, 0, 0, 0, b'A']).unwrap();
        c.write_all(&[5, 0b1000, 0, 99, 0, 79]).unwrap();
        let mut cut = vec![6, 0, 0, 0];
        cut.extend_from_slice(&2u32.to_be_bytes());
        cut.extend_from_slice(b"hi");
        c.write_all(&cut).unwrap();
        let events = wait_for(&host, 6);
        assert_eq!(
            events,
            ["key shift down", "key a down", "key shift up", "key a up", "ptr 1.00 1.00 0 1", "clip hi"]
        );

        // Resolution change reaches DesktopSize clients.
        let big = test_frame(120, 90);
        *host.frame.lock().unwrap() = Some((120, 90, big.rgba));
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        let (rects, _) = read_update(&mut c);
        assert_eq!(rects[0], (R { x: 0, y: 0, w: 120, h: 90 }, -223));
        assert_eq!(rects[1].0, R { x: 0, y: 0, w: 120, h: 90 });
    }

    #[test]
    fn vnc_authentication() {
        let host = Arc::new(MockHost::default());
        *host.frame.lock().unwrap() = Some((8, 8, vec![0; 8 * 8 * 4]));
        let addr = start(host, Some("s3cret"));
        assert!(connect(addr, Some("s3cret")).is_ok());
        let err = connect(addr, Some("wrong")).err().expect("wrong password must fail");
        assert!(format!("{err}").contains("Authentication failed"), "{err}");
    }

    #[test]
    fn no_password_only_on_loopback() {
        let host: Arc<dyn VncHost> = Arc::new(MockHost::default());
        let any = TcpListener::bind("0.0.0.0:0").unwrap();
        assert!(serve(any, host.clone(), VncOptions { name: "x".into(), password: None }).is_err());
        let any = TcpListener::bind("0.0.0.0:0").unwrap();
        assert!(serve(any, host, VncOptions { name: "x".into(), password: Some("pw".into()) }).is_ok());
    }

    fn rle_frame() -> Frame {
        let (w, h) = (128u32, 64u32);
        let mut rgba = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let c = if x < 64 {
                    // 20 colours in runs of 8: palette RLE is the smallest.
                    let i = (x / 8 + y) % 20 * 12;
                    [i as u8, 255 - i as u8, 30]
                } else {
                    // Hundreds of colours in runs of 3: plain RLE.
                    let i = (x - 64) / 3;
                    [(i * 11 + y * 7) as u8, (i * 5 + y * 13) as u8, (i * 3 + y) as u8]
                };
                rgba.extend_from_slice(&[c[0], c[1], c[2], 0xFF]);
            }
        }
        Frame { width: w, height: h, rgba, cursor: None }
    }

    #[test]
    fn zrle_rle_tiles() {
        let frame = rle_frame();
        let (mut left, mut right) = (Vec::new(), Vec::new());
        encode_zrle_tiles(&frame, R { x: 0, y: 0, w: 64, h: 64 }, &NATIVE, &mut left);
        encode_zrle_tiles(&frame, R { x: 64, y: 0, w: 64, h: 64 }, &NATIVE, &mut right);
        assert_eq!(left[0], 128 + 20, "palette RLE tile");
        assert_eq!(right[0], 128, "plain RLE tile");
        assert!(left.len() < 64 * 64 * 3 / 3 && right.len() < 64 * 64 * 3 / 2);
        let mut all = Vec::new();
        encode_zrle_tiles(&frame, R { x: 0, y: 0, w: 128, h: 64 }, &NATIVE, &mut all);
        assert_eq!(all, [left, right].concat());
        let pixels = decode_zrle(&all, 128, 64, &NATIVE);
        for y in 0..64 {
            for x in 0..128 {
                assert_eq!(pixels[y * 128 + x], pixel(&frame, x as u32, y as u32), "({x},{y})");
            }
        }
        // 16-bit clients get RLE tiles too.
        let f16 = PixFmt { bpp: 16, depth: 16, big_endian: true, max: [31, 63, 31], shift: [11, 5, 0] };
        let mut raw = Vec::new();
        encode_zrle_tiles(&frame, R { x: 0, y: 0, w: 128, h: 64 }, &f16, &mut raw);
        assert_eq!(decode_zrle_be16(&raw, 128, 64).len(), 128 * 64);
    }

    /// Only checks that 16-bit big-endian data parses to the end (the decoder
    /// above reads little-endian pixels, which does not matter for lengths).
    fn decode_zrle_be16(data: &[u8], w: u32, h: u32) -> Vec<[u8; 3]> {
        let fmt = PixFmt { bpp: 16, depth: 16, big_endian: false, max: [31, 63, 31], shift: [11, 5, 0] };
        decode_zrle(data, w, h, &fmt)
    }

    #[test]
    fn run_lengths() {
        for (len, bytes) in [(1usize, vec![0u8]), (255, vec![254]), (256, vec![255, 0]), (511, vec![255, 255, 0]), (600, vec![255, 255, 89])] {
            let mut out = Vec::new();
            put_rl(&mut out, len);
            assert_eq!(out, bytes, "{len}");
            assert_eq!(rl_len(len), bytes.len());
        }
    }

    #[test]
    fn cursor_shape_or_drawn_in() {
        let host = Arc::new(MockHost::default());
        let frame = test_frame(100, 80);
        *host.frame.lock().unwrap() = Some((100, 80, frame.rgba.clone()));
        let cursor = CursorImage {
            visible: true,
            x: 10,
            y: 12,
            width: 2,
            height: 2,
            hot_x: 1,
            hot_y: 0,
            serial: 1,
            // opaque red, nothing, half red (premultiplied), nothing
            rgba: vec![255, 0, 0, 255, 0, 0, 0, 0, 128, 0, 0, 128, 0, 0, 0, 0],
        };
        *host.cursor.lock().unwrap() = Some(cursor.clone());
        let addr = start(host.clone(), None);

        // Client with Cursor: the picture stays clean, the shape comes along.
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[0, -239]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let (rects, datas) = read_update_all(&mut c);
        assert_eq!(rects, vec![(R { x: 0, y: 0, w: 100, h: 80 }, 0), (R { x: 1, y: 0, w: 2, h: 2 }, -239)]);
        assert_eq!(datas[0], frame.rgba);
        // Pixels (R, G, B, unused) un-premultiplied, then one mask byte per row, MSB first.
        assert_eq!(datas[1], vec![255, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x80]);
        // The same shape is not sent again, a new one is.
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        host.cursor.lock().unwrap().as_mut().unwrap().serial = 2;
        let (rects, _) = read_update(&mut c);
        assert_eq!(rects.len(), 1);
        assert_eq!(rects[0].1, -239);
        // A hidden cursor is an empty one.
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        host.cursor.lock().unwrap().as_mut().unwrap().visible = false;
        let (rects, datas) = read_update_all(&mut c);
        assert_eq!(rects, vec![(R { x: 0, y: 0, w: 0, h: 0 }, -239)]);
        assert!(datas[0].is_empty());
        host.cursor.lock().unwrap().as_mut().unwrap().visible = true;

        // Client without it: the cursor is part of the picture.
        std::thread::sleep(Duration::from_millis(60)); // the shared frame is rebuilt
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[0]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let (rects, data) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 0, y: 0, w: 100, h: 80 }, 0)]);
        let at = |x: usize, y: usize| data[(y * 100 + x) * 4..][..3].to_vec();
        let was = |x: usize, y: usize| frame.rgba[(y * 100 + x) * 4..][..3].to_vec();
        assert_eq!(at(10, 12), vec![255, 0, 0]);
        assert_eq!(at(11, 12), was(11, 12));
        assert_eq!(at(10, 13)[0], (128 + was(10, 13)[0] as u32 * 127 / 255) as u8);
        // Partly off the picture is clipped, not a crash.
        let mut edge = frame.with_cursor_drawn();
        edge.cursor = Some(CursorImage { x: -1, y: 79, ..cursor });
        assert_eq!(edge.with_cursor_drawn().rgba.len(), frame.rgba.len());
    }

    fn set_desktop_size(c: &mut TcpStream, w: u16, h: u16) {
        let mut m = vec![251, 0];
        m.extend_from_slice(&w.to_be_bytes());
        m.extend_from_slice(&h.to_be_bytes());
        m.extend_from_slice(&[1, 0]);
        m.extend_from_slice(&1u32.to_be_bytes());
        for v in [0u16, 0, w, h] {
            m.extend_from_slice(&v.to_be_bytes());
        }
        m.extend_from_slice(&0u32.to_be_bytes());
        c.write_all(&m).unwrap();
    }

    #[test]
    fn extended_desktop_size() {
        let host = Arc::new(MockHost::default());
        *host.frame.lock().unwrap() = Some((100, 80, test_frame(100, 80).rgba));
        let addr = start(host.clone(), None);
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[0, -223, -308]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let (rects, datas) = read_update_all(&mut c);
        // Announced with the first update: reason 0 (server), status 0.
        assert_eq!(rects[0], (R { x: 0, y: 0, w: 100, h: 80 }, -308));
        assert_eq!(rects[1].1, 0);
        // One screen: id 1 at 0,0 with the full size.
        assert_eq!(&datas[0][..4], &[1, 0, 0, 0]);
        assert_eq!(&datas[0][4..], [0, 0, 0, 1, 0, 0, 0, 0, 0, 100, 0, 80, 0, 0, 0, 0]);

        // A guest without anything that resizes: "prohibited" (1), still 100x80.
        set_desktop_size(&mut c, 640, 480);
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        let (rects, _) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 1, y: 1, w: 100, h: 80 }, -308)]);
        // Out of range: invalid layout (3).
        set_desktop_size(&mut c, 10, 10);
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        let (rects, _) = read_update(&mut c);
        assert_eq!(rects, vec![(R { x: 1, y: 3, w: 100, h: 80 }, -308)]);
        assert_eq!(host.events.lock().unwrap().iter().filter(|e| e.starts_with("resize")).count(), 1);

        // A guest that follows: the answer comes with the new size.
        host.can_resize.store(true, Ordering::SeqCst);
        set_desktop_size(&mut c, 120, 90);
        c.write_all(&rect_request(true, 100, 80)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        *host.frame.lock().unwrap() = Some((120, 90, test_frame(120, 90).rgba));
        let (rects, _) = read_update(&mut c);
        assert_eq!(rects[0], (R { x: 1, y: 0, w: 120, h: 90 }, -308));
        assert_eq!(rects[1], (R { x: 0, y: 0, w: 120, h: 90 }, 0));
        assert!(host.events.lock().unwrap().contains(&"resize 120x90".to_string()));
    }

    #[test]
    fn clipboard_to_client() {
        let host = Arc::new(MockHost::default());
        *host.frame.lock().unwrap() = Some((8, 8, vec![0; 8 * 8 * 4]));
        let addr = start(host.clone(), None);

        // Plain ServerCutText is Latin-1.
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[0]);
        std::thread::sleep(Duration::from_millis(100));
        *host.clip.lock().unwrap() = (1, "h\u{e9}llo \u{20ac}".into());
        let head = read_n(&mut c, 8).unwrap();
        assert_eq!(&head[..4], &[3, 0, 0, 0]);
        let len = u32::from_be_bytes(head[4..].try_into().unwrap()) as usize;
        assert_eq!(read_n(&mut c, len).unwrap(), b"h\xe9llo ?");

        // Extended Clipboard: capabilities, notify, request, provide as UTF-8.
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[0, EXT_CLIPBOARD]);
        // The client's form of the message has type 6.
        let from_client = |flags: u32, payload: &[u8]| {
            let mut m = ext_clip_msg(flags, payload);
            m[0] = 6;
            m
        };
        let read_ext = |c: &mut TcpStream| {
            let head = read_n(c, 8).unwrap();
            assert_eq!(&head[..4], &[3, 0, 0, 0]);
            let len = i32::from_be_bytes(head[4..].try_into().unwrap());
            assert!(len < 0);
            let body = read_n(c, len.unsigned_abs() as usize).unwrap();
            (u32::from_be_bytes(body[..4].try_into().unwrap()), body[4..].to_vec())
        };
        let (flags, rest) = read_ext(&mut c);
        assert_eq!(flags, CLIP_CAPS | CLIP_UTF8 | CLIP_REQUEST | CLIP_PEEK | CLIP_NOTIFY | CLIP_PROVIDE);
        assert_eq!(rest, (CLIP_MAX as u32).to_be_bytes());
        *host.clip.lock().unwrap() = (2, "gr\u{fc}\u{df}e \u{20ac}\nzwei".into());
        assert_eq!(read_ext(&mut c).0, CLIP_NOTIFY | CLIP_UTF8);
        c.write_all(&from_client(CLIP_REQUEST | CLIP_UTF8, &[])).unwrap();
        let (flags, packed) = read_ext(&mut c);
        assert_eq!(flags, CLIP_PROVIDE | CLIP_UTF8);
        assert_eq!(ext_clip_text(CLIP_UTF8, &packed).unwrap(), "gr\u{fc}\u{df}e \u{20ac}\nzwei");

        // And back: the client provides text (CRLF, NUL terminated).
        use flate2::write::ZlibEncoder;
        let text = "\u{e4}\u{20ac}\r\nx\0";
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&(text.len() as u32).to_be_bytes()).unwrap();
        z.write_all(text.as_bytes()).unwrap();
        c.write_all(&from_client(CLIP_PROVIDE | CLIP_UTF8, &z.finish().unwrap())).unwrap();
        assert_eq!(wait_for(&host, 1), ["clip \u{e4}\u{20ac}\nx"]);
        // A notify gets a request for UTF-8.
        c.write_all(&from_client(CLIP_NOTIFY | CLIP_UTF8, &[])).unwrap();
        assert_eq!(read_ext(&mut c).0, CLIP_REQUEST | CLIP_UTF8);
    }

    #[test]
    fn colour_map_clients_get_bgr233() {
        let host = Arc::new(MockHost::default());
        let frame = test_frame(100, 80);
        *host.frame.lock().unwrap() = Some((100, 80, frame.rgba.clone()));
        let addr = start(host, None);
        let (mut c, ..) = connect(addr, None).unwrap();
        let set_format = |c: &mut TcpStream, bpp: u8| {
            let mut m = vec![0, 0, 0, 0, bpp, bpp, 0, 0];
            m.extend_from_slice(&[0; 12]);
            c.write_all(&m).unwrap();
        };
        set_format(&mut c, 8);
        set_encodings(&mut c, &[0]);
        c.write_all(&rect_request(false, 100, 80)).unwrap();
        let head = read_n(&mut c, 6).unwrap();
        assert_eq!(head, [1, 0, 0, 0, 1, 0]);
        let map = read_n(&mut c, 256 * 6).unwrap();
        let entry = |i: usize| [0, 2, 4].map(|o| u16::from_be_bytes([map[i * 6 + o], map[i * 6 + o + 1]]));
        assert_eq!(entry(0b11_111_111), [65535; 3]);
        assert_eq!(entry(0b01_000_101), [(65535u32 * 5 / 7) as u16, 0, 65535 / 3]);
        // One byte per pixel (the test reader assumes four).
        assert_eq!(read_n(&mut c, 4 + 12).unwrap()[..2], [0, 0]);
        let data = read_n(&mut c, 100 * 80).unwrap();
        // Every index maps back to roughly the colour that was there.
        for (i, p) in frame.rgba.chunks_exact(4).enumerate().step_by(97) {
            let e = entry(data[i] as usize);
            for k in 0..3 {
                assert!((e[k] as i32 / 257 - p[k] as i32).abs() <= [19, 19, 43][k], "pixel {i}");
            }
        }
        // Wider colour maps cannot be served: the connection ends.
        set_format(&mut c, 16);
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert!(c.read(&mut [0u8; 1]).map_or(true, |n| n == 0), "connection should be closed");
    }

    #[test]
    fn scrolling_becomes_copyrect() {
        let host = Arc::new(MockHost::default());
        let (w, h) = (128u32, 160u32);
        let row = |y: u32| -> Vec<u8> {
            (0..w).flat_map(|x| [(x * 7 + y * 31) as u8 ^ (y >> 2) as u8, (x * 3 + y * 17) as u8, (y * 5 + x) as u8, 0xFF]).collect()
        };
        let picture = |shift: u32| -> Vec<u8> { (0..h).flat_map(|y| row(y + shift)).collect() };
        let first = picture(0);
        *host.frame.lock().unwrap() = Some((w, h, first.clone()));
        let addr = start(host.clone(), None);
        let (mut c, ..) = connect(addr, None).unwrap();
        set_encodings(&mut c, &[1, 0]);
        c.write_all(&rect_request(false, w as u16, h as u16)).unwrap();
        let (_, data) = read_update(&mut c);
        assert_eq!(data, first);
        // Content moves up by 16 rows, new rows appear at the bottom.
        c.write_all(&rect_request(true, w as u16, h as u16)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let second = picture(16);
        *host.frame.lock().unwrap() = Some((w, h, second.clone()));
        let (rects, datas) = read_update_all(&mut c);
        assert_eq!(rects[0], (R { x: 0, y: 0, w, h: 144 }, 1));
        assert_eq!(datas[0], [0, 0, 0, 16]);
        assert_eq!(rects[1], (R { x: 0, y: 144, w, h: 16 }, 0));
        // What a client makes of it is the new picture.
        let mut client = first;
        apply_copy(&mut client, w, rects[0].0, 16);
        client[144 * w as usize * 4..].copy_from_slice(&datas[1]);
        assert_eq!(client, second);
        // ...and scrolling the other way, with the copy running downwards.
        c.write_all(&rect_request(true, w as u16, h as u16)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let third = picture(8);
        *host.frame.lock().unwrap() = Some((w, h, third.clone()));
        let (rects, datas) = read_update_all(&mut c);
        assert_eq!(rects[0].1, 1);
        assert_eq!(datas[0], [0, 0, 0, 0]);
        assert_eq!(rects[0].0.y, 8);
        let mut client = second;
        apply_copy(&mut client, w, rects[0].0, 0);
        for (r, d) in rects[1..].iter().zip(&datas[1..]) {
            for y in 0..r.0.h {
                let at = ((r.0.y + y) * w + r.0.x) as usize * 4;
                client[at..at + r.0.w as usize * 4].copy_from_slice(&d[(y * r.0.w) as usize * 4..][..r.0.w as usize * 4]);
            }
        }
        assert_eq!(client, third);
    }

    #[test]
    fn too_many_clients_are_told_so() {
        let host = Arc::new(MockHost::default());
        *host.frame.lock().unwrap() = Some((8, 8, vec![0; 8 * 8 * 4]));
        let addr = start(host, None);
        let _held: Vec<_> = (0..MAX_CLIENTS).map(|_| connect(addr, None).unwrap()).collect();
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(read_n(&mut c, 12).unwrap(), b"RFB 003.008\n");
        c.write_all(b"RFB 003.008\n").unwrap();
        assert_eq!(read_u8(&mut c).unwrap(), 0);
        let len = u32::from_be_bytes(read_n(&mut c, 4).unwrap().try_into().unwrap()) as usize;
        assert_eq!(read_n(&mut c, len).unwrap(), b"Too many connections");
    }
}

/// Serves one connection on the calling thread (fuzzing and tests).
#[cfg(feature = "fuzzing")]
pub(crate) fn serve_one(stream: TcpStream, host: Arc<dyn VncHost>, password: Option<String>) -> Result<()> {
    let ctx = Arc::new(Ctx {
        host,
        name: "fuzz".into(),
        password,
        cache: Mutex::new(Cache { at: Instant::now(), base: None, drawn: None }),
        clients: AtomicUsize::new(0),
    });
    client(stream, &ctx)
}
