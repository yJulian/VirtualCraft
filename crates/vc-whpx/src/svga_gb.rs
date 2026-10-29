//! Guest-backed objects of the VMware SVGA device: memory objects (MOBs,
//! guest pages described by a page table), surfaces stored in MOBs and the
//! screen targets that show them. With these, Linux' `vmwgfx` uses screen
//! target display units, whose cursor plane it actually drives.
//!
//! Surface contents stay in guest memory; the host reads the bound surface
//! of a screen target when the guest reports an update.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use vc_core::Rect;

use crate::memory::GuestMemory;

const INVALID_ID: u32 = u32::MAX;
const PAGE: u64 = 4096;
/// Largest MOB the device accepts (`SVGA_REG_MOB_MAX_SIZE`).
pub const MOB_MAX_SIZE: u64 = 256 << 20;

mod cmd {
    pub const DEFINE_GB_MOB: u32 = 1093;
    pub const DESTROY_GB_MOB: u32 = 1094;
    pub const DEFINE_GB_SURFACE: u32 = 1097;
    pub const DESTROY_GB_SURFACE: u32 = 1098;
    pub const BIND_GB_SURFACE: u32 = 1099;
    pub const DEFINE_GB_SCREENTARGET: u32 = 1124;
    pub const DESTROY_GB_SCREENTARGET: u32 = 1125;
    pub const BIND_GB_SCREENTARGET: u32 = 1126;
    pub const UPDATE_GB_SCREENTARGET: u32 = 1127;
    pub const DEFINE_GB_SURFACE_V2: u32 = 1134;
    pub const DEFINE_GB_MOB64: u32 = 1135;
    pub const DEFINE_GB_SURFACE_V3: u32 = 1239;
    pub const DEFINE_GB_SURFACE_V4: u32 = 1267;
}

/// `SVGAMobFormat`
mod mobfmt {
    pub const PT_0: u32 = 0;
    pub const PT_1: u32 = 1;
    pub const PT_2: u32 = 2;
    pub const RANGE: u32 = 3;
    pub const PT64_0: u32 = 4;
    pub const PT64_1: u32 = 5;
    pub const PT64_2: u32 = 6;
}

#[derive(Clone, Serialize, Deserialize)]
struct Mob {
    /// Guest physical address of each 4 KiB page.
    pages: Vec<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Surface {
    format: u32,
    width: u32,
    height: u32,
    mob: Option<u32>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Target {
    width: u32,
    height: u32,
    surface: Option<u32>,
}

/// What a screen target currently shows (changes force a full redraw).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TargetKey {
    pub stid: u32,
    pub sid: u32,
    pub mob: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct GbObjects {
    mobs: HashMap<u32, Mob>,
    surfaces: HashMap<u32, Surface>,
    targets: BTreeMap<u32, Target>,
}

fn word(body: &[u32], i: usize) -> u32 {
    body.get(i).copied().unwrap_or(0)
}

/// Bytes per pixel of the surface formats a screen target can show
/// (all little-endian BGR(A/X) except R5G6B5).
fn bytes_per_pixel(format: u32) -> Option<usize> {
    match format {
        // X8R8G8B8, A8R8G8B8, B8G8R8A8_UNORM, B8G8R8X8_UNORM, B8G8R8X8_UNORM_SRGB
        1 | 2 | 117 | 141 | 142 => Some(4),
        // R5G6B5
        3 => Some(2),
        _ => None,
    }
}

/// Resolves a MOB's page table into the list of its data pages.
fn mob_pages(mem: &GuestMemory, format: u32, base: u64, size: u64) -> Option<Vec<u64>> {
    if size == 0 || size > MOB_MAX_SIZE {
        return None;
    }
    let count = size.div_ceil(PAGE) as usize;
    let entry = |table: u64, i: usize, wide: bool| -> Option<u64> {
        let ppn = if wide {
            mem.read_u64(table + i as u64 * 8).ok()?
        } else {
            mem.read_u32(table + i as u64 * 4).ok()? as u64
        };
        Some(ppn * PAGE)
    };
    let pages = match format {
        mobfmt::PT_0 | mobfmt::PT64_0 | mobfmt::RANGE => (0..count as u64).map(|i| (base + i) * PAGE).collect(),
        mobfmt::PT_1 | mobfmt::PT64_1 => {
            let wide = format == mobfmt::PT64_1;
            (0..count).map(|i| entry(base * PAGE, i, wide)).collect::<Option<Vec<_>>>()?
        }
        mobfmt::PT_2 | mobfmt::PT64_2 => {
            let wide = format == mobfmt::PT64_2;
            let per_page = if wide { 512 } else { 1024 };
            let mut pages = Vec::with_capacity(count);
            for i in 0..count {
                let table = entry(base * PAGE, i / per_page, wide)?;
                pages.push(entry(table, i % per_page, wide)?);
            }
            pages
        }
        _ => return None,
    };
    Some(pages)
}

impl GbObjects {
    /// Executes a guest-backed object command (`body` without the 3D
    /// header); returns the screen target region it updated.
    pub fn execute(&mut self, id: u32, body: &[u32], mem: &GuestMemory) -> Option<(u32, Rect)> {
        match id {
            cmd::DEFINE_GB_MOB64 | cmd::DEFINE_GB_MOB => {
                let (base, size) = if id == cmd::DEFINE_GB_MOB64 {
                    (word(body, 2) as u64 | (word(body, 3) as u64) << 32, word(body, 4) as u64)
                } else {
                    (word(body, 2) as u64, word(body, 3) as u64)
                };
                match mob_pages(mem, word(body, 1), base, size) {
                    Some(pages) => {
                        self.mobs.insert(word(body, 0), Mob { pages });
                    }
                    None => {
                        self.mobs.remove(&word(body, 0));
                    }
                }
            }
            cmd::DESTROY_GB_MOB => {
                self.mobs.remove(&word(body, 0));
            }
            cmd::DEFINE_GB_SURFACE | cmd::DEFINE_GB_SURFACE_V2 => {
                self.define_surface(word(body, 0), word(body, 2), word(body, 6), word(body, 7));
            }
            cmd::DEFINE_GB_SURFACE_V3 | cmd::DEFINE_GB_SURFACE_V4 => {
                // 64-bit surface flags
                self.define_surface(word(body, 0), word(body, 3), word(body, 9), word(body, 10));
            }
            cmd::DESTROY_GB_SURFACE => {
                self.surfaces.remove(&word(body, 0));
            }
            cmd::BIND_GB_SURFACE => {
                if let Some(s) = self.surfaces.get_mut(&word(body, 0)) {
                    let mob = word(body, 1);
                    s.mob = (mob != INVALID_ID).then_some(mob);
                }
            }
            cmd::DEFINE_GB_SCREENTARGET => {
                let (w, h) = (word(body, 1), word(body, 2));
                self.targets.insert(word(body, 0), Target { width: w, height: h, surface: None });
            }
            cmd::DESTROY_GB_SCREENTARGET => {
                self.targets.remove(&word(body, 0));
            }
            cmd::BIND_GB_SCREENTARGET => {
                let stid = word(body, 0);
                let sid = word(body, 1);
                if let Some(t) = self.targets.get_mut(&stid) {
                    t.surface = (sid != INVALID_ID).then_some(sid);
                    return Some((stid, Rect::full(t.width, t.height)));
                }
            }
            cmd::UPDATE_GB_SCREENTARGET => {
                let rect = Rect { x: word(body, 1), y: word(body, 2), w: word(body, 3), h: word(body, 4) };
                return Some((word(body, 0), rect));
            }
            // Object tables, image updates/readbacks: surface data lives in
            // guest memory, nothing to do.
            _ => {}
        }
        None
    }

    fn define_surface(&mut self, sid: u32, format: u32, width: u32, height: u32) {
        self.surfaces.insert(sid, Surface { format, width, height, mob: None });
    }

    /// The screen target to show: the lowest-numbered one with a surface
    /// in a MOB.
    pub fn primary(&self) -> Option<TargetKey> {
        self.targets.iter().find_map(|(&stid, t)| {
            let sid = t.surface?;
            let s = self.surfaces.get(&sid)?;
            let mob = s.mob?;
            self.mobs.get(&mob)?;
            bytes_per_pixel(s.format)?;
            Some(TargetKey {
                stid,
                sid,
                mob,
                format: s.format,
                width: t.width.min(s.width),
                height: t.height.min(s.height),
            })
        })
    }

    /// Reads row `y`, columns `x..x+w` of the target's surface as RGBA.
    pub fn read_row(&self, key: &TargetKey, mem: &GuestMemory, x: u32, y: u32, out: &mut [u8]) {
        let (Some(mob), Some(s)) = (self.mobs.get(&key.mob), self.surfaces.get(&key.sid)) else { return };
        let Some(bpp) = bytes_per_pixel(key.format) else { return };
        let w = out.len() / 4;
        let mut raw = vec![0u8; w * bpp];
        let mut off = (y as u64 * s.width as u64 + x as u64) * bpp as u64;
        let mut done = 0;
        while done < raw.len() {
            let page = (off / PAGE) as usize;
            let in_page = (off % PAGE) as usize;
            let n = (PAGE as usize - in_page).min(raw.len() - done);
            if let Some(&gpa) = mob.pages.get(page) {
                let _ = mem.read(gpa + in_page as u64, &mut raw[done..done + n]);
            }
            done += n;
            off += n as u64;
        }
        for (dst, p) in out.chunks_exact_mut(4).zip(raw.chunks_exact(bpp)) {
            let (r, g, b) = if bpp == 4 {
                (p[2], p[1], p[0])
            } else {
                let v = u16::from_le_bytes([p[0], p[1]]);
                let (r, g, b) = ((v >> 11) as u8 & 0x1F, (v >> 5) as u8 & 0x3F, v as u8 & 0x1F);
                ((r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2))
            };
            dst.copy_from_slice(&[r, g, b, 0xFF]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_target_follows_bindings() {
        let mem = GuestMemory::new(&[(0, 64 * PAGE)]).unwrap();
        // Two data pages listed in a one-level 64-bit page table at page 1.
        mem.write_u64(PAGE, 10).unwrap();
        mem.write_u64(PAGE + 8, 20).unwrap();
        // Pixel (1, 0) of a 1024-wide X8R8G8B8 surface: blue 0x11, green 0x22, red 0x33.
        mem.write(10 * PAGE + 4, &[0x11, 0x22, 0x33, 0]).unwrap();
        // Pixel (0, 1) starts at byte 4096: the second page.
        mem.write(20 * PAGE, &[0x44, 0x55, 0x66, 0]).unwrap();

        let mut gb = GbObjects::default();
        gb.execute(cmd::DEFINE_GB_MOB64, &[7, mobfmt::PT64_1, 1, 0, 2 * PAGE as u32], &mem);
        gb.execute(cmd::DEFINE_GB_SURFACE, &[3, 0, 1, 1, 0, 0, 1024, 2, 1], &mem);
        gb.execute(cmd::BIND_GB_SURFACE, &[3, 7], &mem);
        gb.execute(cmd::DEFINE_GB_SCREENTARGET, &[0, 1024, 2, 0, 0, 1, 0], &mem);
        assert!(gb.primary().is_none());
        assert_eq!(gb.execute(cmd::BIND_GB_SCREENTARGET, &[0, 3, 0, 0], &mem), Some((0, Rect::full(1024, 2))));
        let key = gb.primary().unwrap();
        assert_eq!((key.width, key.height), (1024, 2));

        let mut px = [0u8; 8];
        gb.read_row(&key, &mem, 0, 0, &mut px);
        assert_eq!(px[4..], [0x33, 0x22, 0x11, 0xFF]);
        gb.read_row(&key, &mem, 0, 1, &mut px[..4]);
        assert_eq!(px[..4], [0x66, 0x55, 0x44, 0xFF]);
    }
}
