//! Guest-backed surfaces: description, guest memory layout and where their
//! current contents live.
//!
//! In its MOB a surface is laid out as VMware's `vmw_surface_get_image_offset`
//! describes it: one mip chain per array slice (cube faces count as slices),
//! each image tightly packed in rows of texel blocks.

use serde::{Deserialize, Serialize};

use crate::body::{CmdError, CmdResult};
use crate::format::{self, FormatInfo};
use crate::proto::surface_flags as sf;

const MAX_DIM: u32 = 16384;
const MAX_DEPTH: u32 = 2048;
const MAX_SLICES: u32 = 2048;
const MAX_MIPS: u32 = 15;
/// Upper bound of one surface's guest memory size.
const MAX_BYTES: u64 = 1 << 30;

/// A box of texels (`x`, `y`, `z` origin and extent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Box3 {
    pub x: u32,
    pub y: u32,
    pub z: u32,
    pub w: u32,
    pub h: u32,
    pub d: u32,
}

impl Box3 {
    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0 || self.d == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dimension {
    Buffer,
    Tex1D,
    Tex2D,
    Tex3D,
}

/// Where the newest contents of a surface are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostState {
    /// Only in the MOB; the host has no resource.
    #[default]
    None,
    /// The host resource and the MOB agree (as far as the guest can tell).
    Clean,
    /// The host resource is newer (rendered to, copied to).
    Dirty,
}

fn one() -> u32 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Surface {
    pub format: u32,
    pub width: u32,
    pub height: u32,
    #[serde(default = "one")]
    pub depth: u32,
    #[serde(default = "one")]
    pub mip_levels: u32,
    /// Array slices, cube faces included (6 per cube).
    #[serde(default = "one")]
    pub slices: u32,
    #[serde(default)]
    pub flags: u64,
    #[serde(default = "one")]
    pub samples: u32,
    #[serde(default)]
    pub buffer_stride: u32,
    pub mob: Option<u32>,
    #[serde(skip)]
    pub host: HostState,
}

impl Surface {
    /// Validates a surface definition. `array_size` 0 means "one slice,
    /// or six faces for a cube map".
    #[allow(clippy::too_many_arguments)]
    pub fn define(
        format: u32,
        flags: u64,
        mip_levels: u32,
        samples: u32,
        (width, height, depth): (u32, u32, u32),
        array_size: u32,
        buffer_stride: u32,
    ) -> CmdResult<Surface> {
        format::info(format).ok_or(CmdError::Invalid("surface format"))?;
        let slices = match array_size {
            0 if flags & sf::CUBEMAP != 0 => 6,
            0 => 1,
            n => n,
        };
        let s = Surface {
            format,
            width,
            height,
            depth,
            mip_levels: mip_levels.max(1),
            slices,
            flags,
            samples: samples.max(1),
            buffer_stride,
            mob: None,
            host: HostState::None,
        };
        let buffer = s.dimension() == Dimension::Buffer;
        let max_dim = if buffer { MAX_BYTES as u32 } else { MAX_DIM };
        let valid = (1..=max_dim).contains(&width)
            && (1..=MAX_DIM).contains(&height)
            && (1..=MAX_DEPTH).contains(&depth)
            && s.mip_levels <= MAX_MIPS
            && s.mip_levels <= 32 - width.max(height).max(depth).leading_zeros()
            && slices <= MAX_SLICES
            && (flags & sf::CUBEMAP == 0 || slices % 6 == 0)
            && s.samples <= 32
            && s.total_bytes() <= MAX_BYTES;
        if !valid {
            return Err(CmdError::Invalid("surface size"));
        }
        Ok(s)
    }

    pub fn info(&self) -> FormatInfo {
        format::info(self.format).expect("validated in define")
    }

    pub fn dimension(&self) -> Dimension {
        if self.format == format::BUFFER || self.flags & sf::BUFFER_BINDS != 0 {
            Dimension::Buffer
        } else if self.flags & sf::VOLUME != 0 || self.depth > 1 {
            Dimension::Tex3D
        } else if self.flags & sf::ONE_D != 0 {
            Dimension::Tex1D
        } else {
            Dimension::Tex2D
        }
    }

    pub fn is_cube(&self) -> bool {
        self.flags & sf::CUBEMAP != 0
    }

    pub fn subresources(&self) -> u32 {
        self.slices * self.mip_levels
    }

    pub fn mip_size(&self, level: u32) -> (u32, u32, u32) {
        ((self.width >> level).max(1), (self.height >> level).max(1), (self.depth >> level).max(1))
    }

    /// Bytes of one row of texel blocks of mip `level`.
    pub fn row_pitch(&self, level: u32) -> u64 {
        let i = self.info();
        self.mip_size(level).0.div_ceil(i.block_w) as u64 * i.bytes as u64
    }

    /// Bytes of one depth slice of mip `level`.
    pub fn slice_pitch(&self, level: u32) -> u64 {
        self.row_pitch(level) * self.mip_size(level).1.div_ceil(self.info().block_h) as u64
    }

    pub fn image_bytes(&self, level: u32) -> u64 {
        self.slice_pitch(level) * self.mip_size(level).2 as u64
    }

    fn chain_bytes(&self) -> u64 {
        (0..self.mip_levels).map(|l| self.image_bytes(l)).sum()
    }

    pub fn total_bytes(&self) -> u64 {
        self.chain_bytes() * self.slices as u64
    }

    /// Offset of subresource `sub` (slice × mips + level) in the MOB.
    pub fn sub_offset(&self, sub: u32) -> CmdResult<u64> {
        if sub >= self.subresources() {
            return Err(CmdError::Invalid("subresource"));
        }
        let (slice, level) = (sub / self.mip_levels, sub % self.mip_levels);
        Ok(slice as u64 * self.chain_bytes() + (0..level).map(|l| self.image_bytes(l)).sum::<u64>())
    }

    pub fn level(&self, sub: u32) -> u32 {
        sub % self.mip_levels
    }

    pub fn full_box(&self, sub: u32) -> Box3 {
        let (w, h, d) = self.mip_size(self.level(sub));
        Box3 { x: 0, y: 0, z: 0, w, h, d }
    }

    /// Checks that `b` lies within subresource `sub` and widens it to whole
    /// texel blocks.
    pub fn clip_box(&self, sub: u32, b: &Box3) -> CmdResult<Box3> {
        if sub >= self.subresources() {
            return Err(CmdError::Invalid("subresource"));
        }
        let (w, h, d) = self.mip_size(self.level(sub));
        let inside = |o: u32, e: u32, max: u32| o.checked_add(e).is_some_and(|end| end <= max);
        if !inside(b.x, b.w, w) || !inside(b.y, b.h, h) || !inside(b.z, b.d, d) {
            return Err(CmdError::Invalid("box"));
        }
        let i = self.info();
        let x0 = b.x / i.block_w * i.block_w;
        let y0 = b.y / i.block_h * i.block_h;
        let x1 = (b.x + b.w).div_ceil(i.block_w).saturating_mul(i.block_w).min(w);
        let y1 = (b.y + b.h).div_ceil(i.block_h).saturating_mul(i.block_h).min(h);
        Ok(Box3 { x: x0, y: y0, z: b.z, w: x1 - x0, h: y1 - y0, d: b.d })
    }

    /// Row and slice pitch of `b` packed tightly.
    pub fn packed_pitches(&self, b: &Box3) -> (u32, u32) {
        let i = self.info();
        let row = b.w.div_ceil(i.block_w) * i.bytes;
        (row, row * b.h.div_ceil(i.block_h))
    }

    /// Calls `f(offset in the MOB, offset in the packed box, length)` for
    /// every block row of `b` (a box returned by [`Surface::clip_box`]).
    pub fn for_rows(&self, sub: u32, b: &Box3, mut f: impl FnMut(u64, usize, usize) -> CmdResult) -> CmdResult {
        let base = self.sub_offset(sub)?;
        let level = self.level(sub);
        let i = self.info();
        let (row_pitch, slice_pitch) = (self.row_pitch(level), self.slice_pitch(level));
        let (packed_row, packed_slice) = self.packed_pitches(b);
        let rows = b.h.div_ceil(i.block_h);
        let x_bytes = (b.x / i.block_w * i.bytes) as u64;
        for z in 0..b.d {
            for r in 0..rows {
                let src = base + (b.z + z) as u64 * slice_pitch + (b.y / i.block_h + r) as u64 * row_pitch + x_bytes;
                let dst = z as usize * packed_slice as usize + r as usize * packed_row as usize;
                f(src, dst, packed_row as usize)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_follows_vmware() {
        // 8x8 X8R8G8B8 with 4 mips and 2 slices: chain = 256 + 64 + 16 + 4 bytes.
        let s = Surface::define(1, 0, 4, 1, (8, 8, 1), 2, 0).unwrap();
        assert_eq!(s.total_bytes(), 2 * 340);
        assert_eq!(s.sub_offset(1).unwrap(), 256);
        assert_eq!(s.sub_offset(5).unwrap(), 340 + 256);
        assert!(s.sub_offset(8).is_err());

        // BC1: 4x4 blocks of 8 bytes; a box inside a block widens to it.
        let bc = Surface::define(136, 0, 1, 1, (16, 8, 1), 0, 0).unwrap();
        assert_eq!(bc.total_bytes(), 4 * 2 * 8);
        let b = bc.clip_box(0, &Box3 { x: 5, y: 1, z: 0, w: 2, h: 2, d: 1 }).unwrap();
        assert_eq!(b, Box3 { x: 4, y: 0, z: 0, w: 4, h: 4, d: 1 });
        let mut rows = vec![];
        bc.for_rows(0, &b, |src, dst, len| {
            rows.push((src, dst, len));
            Ok(())
        })
        .unwrap();
        assert_eq!(rows, [(8, 0, 8)]);
        assert!(bc.clip_box(0, &Box3 { x: 15, y: 0, z: 0, w: 2, h: 1, d: 1 }).is_err());
    }

    #[test]
    fn rejects_bad_definitions() {
        assert!(Surface::define(1, 0, 1, 1, (0, 1, 1), 0, 0).is_err());
        assert!(Surface::define(1, 0, 5, 1, (8, 8, 1), 0, 0).is_err());
        assert!(Surface::define(9999, 0, 1, 1, (8, 8, 1), 0, 0).is_err());
        assert!(Surface::define(1, sf::CUBEMAP, 1, 1, (8, 8, 1), 4, 0).is_err());
        assert!(Surface::define(1, 0, 1, 1, (16384, 16384, 2048), 0, 0).is_err());
        let cube = Surface::define(1, sf::CUBEMAP, 1, 1, (8, 8, 1), 0, 0).unwrap();
        assert_eq!(cube.slices, 6);
        let buf = Surface::define(format::BUFFER, sf::BIND_VERTEX_BUFFER, 1, 1, (1 << 20, 1, 1), 0, 0).unwrap();
        assert_eq!(buf.dimension(), Dimension::Buffer);
    }
}
