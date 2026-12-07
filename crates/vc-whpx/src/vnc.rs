//! VNC (RFB 3.8) server for remote access to a VM's display, keyboard and
//! mouse, on std threads (no async runtime).
//!
//! * Security: None (only on loopback) or VNC Authentication (DES
//!   challenge/response, see [`vnc_encrypt`]); passwords are cut to 8 bytes
//!   by the protocol.
//! * Encodings: Raw and ZRLE (zlib, one stream per connection), plus the
//!   DesktopSize pseudo-encoding for resolution changes. Any true-colour
//!   pixel format of 8, 16 or 32 bits is converted on the fly.
//! * Updates are pull-based like the protocol: a client that has a request
//!   pending is served from a diff against what it was already sent, so
//!   idle screens cost nothing on the wire. The hardware cursor is part of
//!   the picture (no Cursor pseudo-encoding).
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
}

/// What the server needs from the machine it exposes.
pub trait VncHost: Send + Sync + 'static {
    /// The current picture; `None` while there is none (VM restarting, no display).
    fn frame(&self) -> Option<Frame>;
    /// A physical key (QEMU qcode name, see `keymap`) went down or up.
    fn key(&self, qcode: &str, down: bool);
    /// Absolute pointer (`x`, `y` in 0..=1), `buttons` bit 0 left, bit 1
    /// right, bit 2 middle; `wheel` > 0 = one step up, < 0 = down.
    fn pointer(&self, x: f64, y: f64, buttons: u8, wheel: i32);
    /// The client's clipboard text.
    fn clipboard(&self, text: &str);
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
        cache: Mutex::new((Instant::now(), None)),
        clients: AtomicUsize::new(0),
    });
    std::thread::Builder::new().name("vnc".into()).spawn(move || {
        for stream in listener.incoming().flatten() {
            if ctx.clients.load(Ordering::SeqCst) >= MAX_CLIENTS {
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

struct Ctx {
    host: Arc<dyn VncHost>,
    name: String,
    password: Option<String>,
    cache: Mutex<(Instant, Option<Arc<Frame>>)>,
    clients: AtomicUsize,
}

impl Ctx {
    /// The picture, re-read at most every [`FRAME_MAX_AGE`] however many
    /// clients ask.
    fn frame(&self) -> Option<Arc<Frame>> {
        let mut c = self.cache.lock().unwrap();
        if c.1.is_none() || c.0.elapsed() > FRAME_MAX_AGE {
            c.1 = self.host.frame().map(Arc::new);
            c.0 = Instant::now();
        }
        c.1.clone()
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

impl PixFmt {
    fn parse(b: &[u8]) -> Result<Self> {
        let be16 = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let f = PixFmt {
            bpp: b[0],
            depth: b[1],
            big_endian: b[2] != 0,
            max: [be16(4), be16(6), be16(8)],
            shift: [b[10], b[11], b[12]],
        };
        if b[3] == 0 {
            bail!("client wants a colour-map pixel format, which is not supported");
        }
        if ![8, 16, 32].contains(&f.bpp) {
            bail!("unsupported pixel size {} bits", f.bpp);
        }
        if f.max.iter().any(|m| *m == 0 || *m > 255) || f.shift.iter().any(|s| *s >= f.bpp) {
            bail!("unsupported pixel format");
        }
        Ok(f)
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

/// ZRLE data before compression: 64×64 tiles as solid colour, packed
/// palette (2-16 colours) or raw CPIXELs.
fn encode_zrle_tiles(frame: &Frame, r: R, fmt: &PixFmt, out: &mut Vec<u8>) {
    let mut tile = Vec::with_capacity(64 * 64);
    for ty in (r.y..r.y + r.h).step_by(64) {
        for tx in (r.x..r.x + r.w).step_by(64) {
            let (tw, th) = (64.min(r.x + r.w - tx), 64.min(r.y + r.h - ty));
            tile.clear();
            let mut palette: Vec<u32> = Vec::new();
            let mut many = false;
            for y in ty..ty + th {
                for x in tx..tx + tw {
                    let [pr, pg, pb] = pixel(frame, x, y);
                    let v = fmt.pack(pr, pg, pb);
                    tile.push(v);
                    if !many && !palette.contains(&v) {
                        if palette.len() == 16 {
                            many = true;
                        } else {
                            palette.push(v);
                        }
                    }
                }
            }
            if !many && palette.len() == 1 {
                out.push(1);
                fmt.put_cpixel(out, palette[0]);
            } else if !many {
                out.push(palette.len() as u8);
                for p in &palette {
                    fmt.put_cpixel(out, *p);
                }
                let bits = match palette.len() {
                    2 => 1,
                    3..=4 => 2,
                    _ => 4,
                };
                for row in tile.chunks(tw as usize) {
                    let (mut acc, mut n) = (0u8, 0);
                    for v in row {
                        let idx = palette.iter().position(|p| p == v).unwrap() as u8;
                        acc = (acc << bits) | idx;
                        n += bits;
                        if n == 8 {
                            out.push(acc);
                            (acc, n) = (0, 0);
                        }
                    }
                    if n > 0 {
                        out.push(acc << (8 - n));
                    }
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
    desktop_size: bool,
}

struct State {
    fmt: PixFmt,
    enc: Encodings,
    request: Option<Request>,
    /// Size the client believes the screen has (for pointer scaling).
    size: (u32, u32),
    dead: bool,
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
        state: Mutex::new(State { fmt: NATIVE, enc: Encodings::default(), request: None, size: (width, height), dead: false }),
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
        frame = ctx.frame();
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

/// Client-to-server messages: settings, requests and input.
fn read_messages(s: &mut TcpStream, shared: &Shared, ctx: &Ctx) -> Result<()> {
    let mut pressed: Vec<&'static str> = Vec::new();
    let mut shift_held = false;
    let mut buttons = 0u8;
    let result = (|| loop {
        let kind = match read_u8(s) {
            Ok(k) => k,
            Err(_) if shared.state.lock().unwrap().dead => return Ok(()),
            Err(e) => return Err(e),
        };
        match kind {
            0 => {
                let b = read_n(s, 19)?;
                shared.state.lock().unwrap().fmt = PixFmt::parse(&b[3..])?;
            }
            2 => {
                let b = read_n(s, 3)?;
                let n = u16::from_be_bytes([b[1], b[2]]) as usize;
                let list = read_n(s, n * 4)?;
                let has = |e: i32| list.chunks_exact(4).any(|c| i32::from_be_bytes(c.try_into().unwrap()) == e);
                shared.state.lock().unwrap().enc = Encodings { zrle: has(16), desktop_size: has(-223) };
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
                ctx.host.pointer(x, y, now, wheel);
            }
            6 => {
                let b = read_n(s, 7)?;
                let len = u32::from_be_bytes([b[3], b[4], b[5], b[6]]) as usize;
                if len > 1 << 20 {
                    bail!("clipboard text too large");
                }
                let text = read_n(s, len)?;
                // RFB text is Latin-1.
                let text: String = text.iter().map(|b| *b as char).collect();
                ctx.host.clipboard(&text);
            }
            other => bail!("unknown client message {other}"),
        }
    })();
    for q in pressed {
        ctx.host.key(q, false);
    }
    ctx.host.pointer(0.0, 0.0, 0, 0);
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

/// Server-to-client updates, for as long as the connection lives.
fn write_updates(s: &mut TcpStream, shared: &Shared, ctx: &Ctx, initial: (u32, u32)) -> Result<()> {
    let mut known = initial;
    let mut shadow = vec![0u8; known.0 as usize * known.1 as usize * 4];
    let mut zlib = Compress::new(Compression::fast(), true);
    let mut msg = Vec::new();
    let mut body = Vec::new();
    loop {
        let (request, fmt, enc) = {
            let mut st = shared.state.lock().unwrap();
            loop {
                if st.dead {
                    return Ok(());
                }
                if let Some(r) = st.request.take() {
                    break (r, st.fmt, st.enc);
                }
                st = shared.wake.wait(st).unwrap();
            }
        };
        // Requests that arrive while this one is served must not get lost.
        let keep = |request: Request| {
            let mut st = shared.state.lock().unwrap();
            st.request = Some(merge(Some(request), st.request.take().unwrap_or(request)).clone());
        };
        let Some(frame) = ctx.frame() else {
            keep(request);
            std::thread::sleep(POLL);
            continue;
        };
        let mut resized = false;
        if (frame.width, frame.height) != known && enc.desktop_size {
            known = (frame.width, frame.height);
            shadow = vec![0u8; known.0 as usize * known.1 as usize * 4];
            shared.state.lock().unwrap().size = known;
            resized = true;
        }
        // Without DesktopSize support the client keeps its old size: send what fits.
        let (w, h) = (known.0.min(frame.width), known.1.min(frame.height));
        let wanted = request.rect.clip(w, h);
        let region = if resized {
            R { x: 0, y: 0, w, h }
        } else if request.incremental {
            diff_box(&shadow, known.0, &frame, wanted)
        } else {
            wanted
        };
        if region.is_empty() && !resized {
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
        msg.extend_from_slice(&(1 + resized as u16).to_be_bytes());
        if resized {
            msg.extend_from_slice(&[0, 0, 0, 0]);
            msg.extend_from_slice(&(known.0 as u16).to_be_bytes());
            msg.extend_from_slice(&(known.1 as u16).to_be_bytes());
            msg.extend_from_slice(&(-223i32).to_be_bytes());
        }
        for v in [region.x, region.y, region.w, region.h] {
            msg.extend_from_slice(&(v as u16).to_be_bytes());
        }
        if enc.zrle {
            msg.extend_from_slice(&16i32.to_be_bytes());
            body.clear();
            encode_zrle_tiles(&frame, region, &fmt, &mut body);
            let mut packed = Vec::new();
            deflate(&mut zlib, &body, &mut packed)?;
            msg.extend_from_slice(&(packed.len() as u32).to_be_bytes());
            msg.extend_from_slice(&packed);
        } else {
            msg.extend_from_slice(&0i32.to_be_bytes());
            encode_raw(&frame, region, &fmt, &mut msg);
        }
        s.write_all(&msg)?;
        for y in region.y..region.y + region.h {
            let a = (y as usize * known.0 as usize + region.x as usize) * 4;
            let b = (y as usize * frame.width as usize + region.x as usize) * 4;
            let n = region.w as usize * 4;
            shadow[a..a + n].copy_from_slice(&frame.rgba[b..b + n]);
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
        Frame { width: w, height: h, rgba }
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
        events: Mutex<Vec<String>>,
    }

    impl VncHost for MockHost {
        fn frame(&self) -> Option<Frame> {
            self.frame.lock().unwrap().clone().map(|(width, height, rgba)| Frame { width, height, rgba })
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
        let head = read_n(c, 4).unwrap();
        assert_eq!(head[0], 0);
        let n = u16::from_be_bytes([head[2], head[3]]);
        let (mut rects, mut data) = (Vec::new(), Vec::new());
        for _ in 0..n {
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
                e => panic!("encoding {e}"),
            }
        }
        (rects, data)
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
}
