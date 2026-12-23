//! The SVGA3D device core: object tables, command dispatch and the
//! guest-backed object commands. DX commands are in `dx.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::body::{Body, CmdError, CmdResult};
use crate::dx::DxContext;
use crate::format;
use crate::mem::GuestMem;
use crate::mob::Mob;
use crate::proto::{cmd, INVALID_ID};
use crate::renderer::{Renderer, SharedTexture};
use crate::surface::{Box3, HostState, Surface};

/// A screen target (`DEFINE_GB_SCREENTARGET`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub width: u32,
    pub height: u32,
    pub surface: Option<u32>,
    /// Position in the guest's desktop (`xRoot`, `yRoot`; several monitors).
    #[serde(default)]
    pub x: i32,
    #[serde(default)]
    pub y: i32,
}

/// What a screen target currently shows (a change forces a full redraw).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TargetKey {
    pub stid: u32,
    pub sid: u32,
    pub mob: Option<u32>,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    /// Position in the guest's desktop.
    pub x: i32,
    pub y: i32,
}

/// A rectangle of a screen target the guest has updated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Damage {
    pub stid: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Svga3d {
    pub(crate) mobs: HashMap<u32, Mob>,
    pub(crate) surfaces: HashMap<u32, Surface>,
    pub(crate) targets: BTreeMap<u32, Target>,
    #[serde(default)]
    pub(crate) contexts: HashMap<u32, DxContext>,
    #[serde(skip)]
    pub(crate) renderer: Option<Box<dyn Renderer>>,
    /// Commands reported as unsupported (each only once).
    #[serde(skip)]
    logged: HashSet<u32>,
}

/// `VC_SVGA3D_TRACE=<file>`: every 3D command (id, context, the first
/// words of its body) is written there, for debugging guest drivers.
fn trace(id: u32, body: &[u8], dx_cid: Option<u32>) {
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};
    static TRACE: OnceLock<Option<Mutex<std::io::BufWriter<std::fs::File>>>> = OnceLock::new();
    let out = TRACE.get_or_init(|| {
        let path = std::env::var_os("VC_SVGA3D_TRACE")?;
        Some(Mutex::new(std::io::BufWriter::new(std::fs::File::create(path).ok()?)))
    });
    let Some(out) = out else { return };
    let words: Vec<String> = body.chunks_exact(4).take(24).map(|c| format!("{:x}", u32::from_le_bytes(c.try_into().unwrap()))).collect();
    let cid = dx_cid.map_or("-".to_string(), |c| c.to_string());
    let mut out = out.lock().unwrap();
    let _ = writeln!(out, "{id} ctx {cid} len {} : {}", body.len(), words.join(" "));
    if id == crate::proto::cmd::UPDATE_GB_SCREENTARGET {
        let _ = out.flush();
    }
}

fn image_id(b: &Body, off: usize) -> CmdResult<(u32, u32, u32)> {
    Ok((b.u32(off)?, b.u32(off + 4)?, b.u32(off + 8)?))
}

pub(crate) fn read_box(b: &Body, off: usize) -> CmdResult<Box3> {
    Ok(Box3 { x: b.u32(off)?, y: b.u32(off + 4)?, z: b.u32(off + 8)?, w: b.u32(off + 12)?, h: b.u32(off + 16)?, d: b.u32(off + 20)? })
}

impl Svga3d {
    /// A device without host rendering (2D guests): surfaces stay in guest
    /// memory and only screen targets are shown.
    pub fn new(renderer: Option<Box<dyn Renderer>>) -> Self {
        Svga3d { renderer, ..Default::default() }
    }

    pub fn has_renderer(&self) -> bool {
        self.renderer.is_some()
    }

    pub fn renderer_description(&self) -> Option<String> {
        self.renderer.as_ref().map(|r| r.description())
    }

    /// `SVGA_REG_DEV_CAP` value for capability `index`.
    pub fn devcap(&self, index: u32) -> u32 {
        crate::devcaps::devcap(index, self.renderer.as_deref())
    }

    /// Reads `buf.len()` bytes at `offset` of MOB `id` (command buffers in MOBs).
    pub fn read_mob(&self, id: u32, offset: u64, buf: &mut [u8], mem: &dyn GuestMem) -> CmdResult {
        self.mob(id)?.read(mem, offset, buf)
    }

    /// Takes over the objects of a saved state, keeping the renderer. Host
    /// resources are created again on first use; DX objects right away.
    pub fn restore(&mut self, saved: Svga3d, mem: &dyn GuestMem) {
        if let Some(r) = self.renderer.as_mut() {
            for (&sid, s) in &self.surfaces {
                if s.host != HostState::None {
                    r.destroy_surface(sid);
                }
            }
            for &cid in self.contexts.keys() {
                r.destroy_context(cid);
            }
        }
        self.mobs = saved.mobs;
        self.surfaces = saved.surfaces;
        self.targets = saved.targets;
        self.contexts = saved.contexts;
        if self.renderer.is_some() {
            let cids: Vec<u32> = self.contexts.keys().copied().collect();
            for cid in cids {
                if let Err(e) = self.recreate_context_objects(cid, mem) {
                    eprintln!("svga3d: DX context {cid} could not be restored: {e}");
                }
            }
        }
    }

    /// Executes one 3D command (`id` 1000..1999, `body` without the
    /// `id`/`size` header). `dx_cid` is the DX context of the command
    /// buffer, if any.
    pub fn execute(&mut self, id: u32, body: &[u8], mem: &dyn GuestMem, dx_cid: Option<u32>) -> CmdResult<Option<Damage>> {
        trace(id, body, dx_cid);
        let b = Body::new(id, body);
        match id {
            cmd::DEFINE_GB_MOB | cmd::DEFINE_GB_MOB64 | cmd::REDEFINE_GB_MOB64 => {
                let (mobid, fmt) = (b.u32(0)?, b.u32(4)?);
                let (base, size) = if id == cmd::DEFINE_GB_MOB { (b.u32(8)? as u64, b.u32(12)? as u64) } else { (b.u64(8)?, b.u32(16)? as u64) };
                match Mob::new(mem, fmt, base, size) {
                    Some(m) => {
                        self.mobs.insert(mobid, m);
                    }
                    None => {
                        self.mobs.remove(&mobid);
                        return Err(CmdError::Invalid("MOB page table"));
                    }
                }
            }
            cmd::DESTROY_GB_MOB => {
                self.mobs.remove(&b.u32(0)?);
            }
            cmd::UPDATE_GB_MOB_MAPPING => {
                let mobid = b.u32(0)?;
                let m = self.mobs.get(&mobid).ok_or(CmdError::NoObject { what: "MOB", id: mobid })?;
                let m = m.remap(mem).ok_or(CmdError::Invalid("MOB page table"))?;
                self.mobs.insert(mobid, m);
            }
            cmd::DEFINE_GB_SURFACE => {
                let s = Surface::define(b.u32(8)?, b.u32(4)? as u64, b.u32(12)?, b.u32(16)?, (b.u32(24)?, b.u32(28)?, b.u32(32)?), 0, 0)?;
                self.define_surface(b.u32(0)?, s);
            }
            cmd::DEFINE_GB_SURFACE_V2 => {
                let size = (b.u32(24)?, b.u32(28)?, b.u32(32)?);
                let s = Surface::define(b.u32(8)?, b.u32(4)? as u64, b.u32(12)?, b.u32(16)?, size, b.u32(36)?, 0)?;
                self.define_surface(b.u32(0)?, s);
            }
            cmd::DEFINE_GB_SURFACE_V3 | cmd::DEFINE_GB_SURFACE_V4 => {
                let size = (b.u32(36)?, b.u32(40)?, b.u32(44)?);
                let stride = if id == cmd::DEFINE_GB_SURFACE_V4 { b.u32(52)? } else { 0 };
                let s = Surface::define(b.u32(12)?, b.u64(4)?, b.u32(16)?, b.u32(20)?, size, b.u32(48)?, stride)?;
                self.define_surface(b.u32(0)?, s);
            }
            cmd::DESTROY_GB_SURFACE => {
                let sid = b.u32(0)?;
                if let Some(s) = self.surfaces.remove(&sid) {
                    if s.host != HostState::None {
                        if let Some(r) = self.renderer.as_mut() {
                            r.destroy_surface(sid);
                        }
                    }
                }
            }
            cmd::BIND_GB_SURFACE | cmd::BIND_GB_SURFACE_WITH_PITCH => {
                let (sid, mob) = (b.u32(0)?, b.u32(4)?);
                self.surface_mut(sid)?.mob = (mob != INVALID_ID).then_some(mob);
            }
            cmd::COND_BIND_GB_SURFACE => {
                let (sid, test, mob, flags) = (b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?);
                let current = self.surface(sid)?.mob.unwrap_or(INVALID_ID);
                if current == test {
                    if flags & 1 != 0 {
                        self.readback_surface(sid, mem)?;
                    }
                    self.surface_mut(sid)?.mob = (mob != INVALID_ID).then_some(mob);
                    if flags & 2 != 0 {
                        self.update_surface(sid, mem)?;
                    }
                }
            }
            cmd::UPDATE_GB_IMAGE => {
                let (sid, face, mip) = image_id(&b, 0)?;
                let sub = self.image_sub(sid, face, mip)?;
                self.upload(sid, sub, Some(read_box(&b, 12)?), mem)?;
            }
            cmd::UPDATE_GB_SURFACE => self.update_surface(b.u32(0)?, mem)?,
            cmd::READBACK_GB_IMAGE | cmd::READBACK_GB_IMAGE_PARTIAL => {
                let (sid, face, mip) = image_id(&b, 0)?;
                let sub = self.image_sub(sid, face, mip)?;
                let bx = if id == cmd::READBACK_GB_IMAGE_PARTIAL { Some(read_box(&b, 12)?) } else { None };
                self.readback(sid, sub, bx, mem)?;
            }
            cmd::READBACK_GB_SURFACE => self.readback_surface(b.u32(0)?, mem)?,
            // The host keeps its copy; the guest just may not rely on it.
            cmd::INVALIDATE_GB_IMAGE | cmd::INVALIDATE_GB_SURFACE | cmd::INVALIDATE_GB_IMAGE_PARTIAL => {}
            cmd::DEFINE_GB_SCREENTARGET => {
                let (stid, w, h) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
                let (x, y) = (b.u32(12)? as i32, b.u32(16)? as i32);
                if w == 0 || h == 0 || w > 16384 || h > 16384 {
                    return Err(CmdError::Invalid("screen target size"));
                }
                self.targets.insert(stid, Target { width: w, height: h, surface: None, x, y });
            }
            cmd::DESTROY_GB_SCREENTARGET => {
                self.targets.remove(&b.u32(0)?);
            }
            cmd::BIND_GB_SCREENTARGET => {
                let (stid, sid) = (b.u32(0)?, b.u32(4)?);
                let t = self.targets.get_mut(&stid).ok_or(CmdError::NoObject { what: "screen target", id: stid })?;
                t.surface = (sid != INVALID_ID).then_some(sid);
                return Ok(Some(Damage { stid, x: 0, y: 0, w: t.width, h: t.height }));
            }
            cmd::UPDATE_GB_SCREENTARGET | cmd::UPDATE_GB_SCREENTARGET_V2 => {
                let stid = b.u32(0)?;
                return Ok(Some(Damage { stid, x: b.u32(4)?, y: b.u32(8)?, w: b.u32(12)?, h: b.u32(16)? }));
            }
            cmd::GB_MOB_FENCE => {
                let (value, mobid, off) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
                self.mob(mobid)?.write(mem, off as u64, &value.to_le_bytes())?;
            }
            cmd::DX_MOB_FENCE_64 => {
                let (value, mobid, off) = (b.u64(0)?, b.u32(8)?, b.u32(12)?);
                self.mob(mobid)?.write(mem, off as u64, &value.to_le_bytes())?;
            }
            // Legacy context queries (vmwgfx's dummy query): report completion.
            cmd::END_GB_QUERY | cmd::WAIT_FOR_GB_QUERY => {
                let (mobid, off) = (b.u32(8)?, b.u32(12)?);
                let mut result = [0u8; 12];
                result[0..4].copy_from_slice(&12u32.to_le_bytes());
                result[4..8].copy_from_slice(&crate::proto::query::STATE_SUCCEEDED.to_le_bytes());
                self.mob(mobid)?.write(mem, off as u64, &result)?;
            }
            cmd::SURFACE_COPY => self.surface_copy(&b, mem)?,
            cmd::WHOLE_SURFACE_COPY => self.whole_surface_copy(b.u32(0)?, b.u32(4)?, mem)?,
            // The device does not use the object tables: object definitions
            // arrive as commands.
            cmd::SET_OTABLE_BASE | cmd::SET_OTABLE_BASE64 | cmd::READBACK_OTABLE | cmd::NOP => {}
            cmd::NOP_ERROR => return Err(CmdError::Invalid("NOP_ERROR")),
            // Legacy (pre-DX) contexts are not offered; accept their lifetime.
            cmd::DEFINE_GB_CONTEXT
            | cmd::DESTROY_GB_CONTEXT
            | cmd::BIND_GB_CONTEXT
            | cmd::READBACK_GB_CONTEXT
            | cmd::INVALIDATE_GB_CONTEXT
            | cmd::BEGIN_GB_QUERY => {}
            cmd::DX_DEFINE_CONTEXT..=cmd::DX_COND_BIND_ALL_SHADER
            | cmd::DX_GROW_COTABLE
            | cmd::DX_DEFINE_DEPTHSTENCIL_VIEW_V2
            | cmd::DX_DEFINE_RASTERIZER_STATE_V2 => return self.execute_dx(id, &b, mem, dx_cid).map(|()| None),
            _ => self.unsupported(id),
        }
        Ok(None)
    }

    /// Reports a command the device ignores (once per command).
    pub(crate) fn unsupported(&mut self, id: u32) {
        if self.logged.insert(id) {
            eprintln!("svga3d: command {id} not supported, ignored");
        }
    }

    /// Ends a command buffer: submits queued host work.
    pub fn flush(&mut self) {
        if let Some(r) = self.renderer.as_mut() {
            r.flush();
        }
    }

    // -----------------------------------------------------------------
    // Objects
    // -----------------------------------------------------------------

    pub(crate) fn mob(&self, id: u32) -> CmdResult<&Mob> {
        self.mobs.get(&id).ok_or(CmdError::NoObject { what: "MOB", id })
    }

    pub(crate) fn surface(&self, sid: u32) -> CmdResult<&Surface> {
        self.surfaces.get(&sid).ok_or(CmdError::NoObject { what: "surface", id: sid })
    }

    pub(crate) fn surface_mut(&mut self, sid: u32) -> CmdResult<&mut Surface> {
        self.surfaces.get_mut(&sid).ok_or(CmdError::NoObject { what: "surface", id: sid })
    }

    fn define_surface(&mut self, sid: u32, s: Surface) {
        if let Some(old) = self.surfaces.insert(sid, s) {
            if old.host != HostState::None {
                if let Some(r) = self.renderer.as_mut() {
                    r.destroy_surface(sid);
                }
            }
        }
    }

    fn image_sub(&self, sid: u32, face: u32, mip: u32) -> CmdResult<u32> {
        let s = self.surface(sid)?;
        if face >= s.slices || mip >= s.mip_levels {
            return Err(CmdError::Invalid("surface image"));
        }
        Ok(face * s.mip_levels + mip)
    }

    /// Makes sure the host has a resource for `sid`, filled from its MOB
    /// when it is created.
    pub(crate) fn ensure_host(&mut self, sid: u32, mem: &dyn GuestMem) -> CmdResult {
        let s = self.surfaces.get(&sid).ok_or(CmdError::NoObject { what: "surface", id: sid })?;
        if s.host != HostState::None {
            return Ok(());
        }
        let r = self.renderer.as_mut().ok_or(CmdError::Invalid("3D command without 3D support"))?;
        r.create_surface(sid, s).map_err(CmdError::Host)?;
        let has_mob = s.mob.is_some_and(|m| self.mobs.contains_key(&m));
        let subresources = s.subresources();
        self.surface_mut(sid)?.host = HostState::Clean;
        if has_mob {
            for sub in 0..subresources {
                self.upload(sid, sub, None, mem)?;
            }
        }
        Ok(())
    }

    /// Marks a surface as changed on the host (rendered or copied to).
    pub(crate) fn host_written(&mut self, sid: u32) {
        if let Some(s) = self.surfaces.get_mut(&sid) {
            if s.host != HostState::None {
                s.host = HostState::Dirty;
            }
        }
    }

    // -----------------------------------------------------------------
    // Transfers between the MOB and the host
    // -----------------------------------------------------------------

    /// Guest memory → host for box `bx` (all of it if `None`) of `sub`.
    /// Without a host resource the MOB stays the only copy.
    pub(crate) fn upload(&mut self, sid: u32, sub: u32, bx: Option<Box3>, mem: &dyn GuestMem) -> CmdResult {
        let s = self.surfaces.get(&sid).ok_or(CmdError::NoObject { what: "surface", id: sid })?;
        let bx = s.clip_box(sub, &bx.unwrap_or_else(|| s.full_box(sub)))?;
        if s.host == HostState::None || bx.is_empty() {
            return Ok(());
        }
        let mobid = s.mob.ok_or(CmdError::Invalid("surface without MOB"))?;
        let mob = self.mobs.get(&mobid).ok_or(CmdError::NoObject { what: "MOB", id: mobid })?;
        let (_, slice) = s.packed_pitches(&bx);
        let mut data = vec![0u8; slice as usize * bx.d as usize];
        s.for_rows(sub, &bx, |src, dst, len| mob.read(mem, src, &mut data[dst..dst + len]))?;
        let r = self.renderer.as_mut().expect("host surface implies a renderer");
        r.upload(sid, s, sub, &bx, &data).map_err(CmdError::Host)
    }

    fn update_surface(&mut self, sid: u32, mem: &dyn GuestMem) -> CmdResult {
        for sub in 0..self.surface(sid)?.subresources() {
            self.upload(sid, sub, None, mem)?;
        }
        Ok(())
    }

    /// Host → guest memory. Without a host resource the MOB is current.
    pub(crate) fn readback(&mut self, sid: u32, sub: u32, bx: Option<Box3>, mem: &dyn GuestMem) -> CmdResult {
        let s = self.surfaces.get(&sid).ok_or(CmdError::NoObject { what: "surface", id: sid })?;
        let bx = s.clip_box(sub, &bx.unwrap_or_else(|| s.full_box(sub)))?;
        if s.host == HostState::None || bx.is_empty() {
            return Ok(());
        }
        let mobid = s.mob.ok_or(CmdError::Invalid("surface without MOB"))?;
        let mob = self.mobs.get(&mobid).ok_or(CmdError::NoObject { what: "MOB", id: mobid })?;
        let (_, slice) = s.packed_pitches(&bx);
        let mut data = vec![0u8; slice as usize * bx.d as usize];
        let r = self.renderer.as_mut().expect("host surface implies a renderer");
        r.readback(sid, s, sub, &bx, &mut data).map_err(CmdError::Host)?;
        s.for_rows(sub, &bx, |dst, src, len| mob.write(mem, dst, &data[src..src + len]))
    }

    fn readback_surface(&mut self, sid: u32, mem: &dyn GuestMem) -> CmdResult {
        for sub in 0..self.surface(sid)?.subresources() {
            self.readback(sid, sub, None, mem)?;
        }
        if let Some(s) = self.surfaces.get_mut(&sid) {
            if s.host == HostState::Dirty {
                s.host = HostState::Clean;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Copies
    // -----------------------------------------------------------------

    /// Copies box `b` (in source coordinates) between two surfaces on the
    /// host.
    pub(crate) fn copy_region(
        &mut self,
        (dst, dst_sub, at): (u32, u32, (u32, u32, u32)),
        (src, src_sub, b): (u32, u32, Box3),
        mem: &dyn GuestMem,
    ) -> CmdResult {
        let (ds, ss) = (self.surface(dst)?, self.surface(src)?);
        if format::info(ds.format).map(|i| i.bytes) != format::info(ss.format).map(|i| i.bytes) {
            return Err(CmdError::Invalid("copy between incompatible formats"));
        }
        let b = ss.clip_box(src_sub, &b)?;
        ds.clip_box(dst_sub, &Box3 { x: at.0, y: at.1, z: at.2, ..b })?;
        if b.is_empty() {
            return Ok(());
        }
        self.ensure_host(src, mem)?;
        self.ensure_host(dst, mem)?;
        let r = self.renderer.as_mut().expect("checked by ensure_host");
        r.copy_region(dst, dst_sub, at, src, src_sub, &b).map_err(CmdError::Host)?;
        self.host_written(dst);
        Ok(())
    }

    /// `SURFACE_COPY`: source image, destination image, copy boxes.
    fn surface_copy(&mut self, b: &Body, mem: &dyn GuestMem) -> CmdResult {
        let (src, sface, smip) = image_id(b, 0)?;
        let (dst, dface, dmip) = image_id(b, 12)?;
        let (ssub, dsub) = (self.image_sub(src, sface, smip)?, self.image_sub(dst, dface, dmip)?);
        for c in b.records(24, 36)? {
            let bx = Box3 { x: c.u32(24)?, y: c.u32(28)?, z: c.u32(32)?, w: c.u32(12)?, h: c.u32(16)?, d: c.u32(20)? };
            let at = (c.u32(0)?, c.u32(4)?, c.u32(8)?);
            self.copy_region((dst, dsub, at), (src, ssub, bx), mem)?;
        }
        Ok(())
    }

    pub(crate) fn whole_surface_copy(&mut self, src: u32, dst: u32, mem: &dyn GuestMem) -> CmdResult {
        let (ss, ds) = (self.surface(src)?.clone(), self.surface(dst)?);
        if (ss.width, ss.height, ss.depth, ss.mip_levels, ss.slices) != (ds.width, ds.height, ds.depth, ds.mip_levels, ds.slices) {
            return Err(CmdError::Invalid("whole surface copy between different sizes"));
        }
        for sub in 0..ss.subresources() {
            self.copy_region((dst, sub, (0, 0, 0)), (src, sub, ss.full_box(sub)), mem)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Screen targets
    // -----------------------------------------------------------------

    /// The screen target to show: the lowest-numbered one bound to a
    /// displayable surface.
    pub fn primary(&self) -> Option<TargetKey> {
        self.targets.keys().find_map(|&stid| self.target(stid))
    }

    /// Screen target `stid`, if it is bound to a displayable surface
    /// (`vmwgfx` numbers its screen targets after its display units, so
    /// target `n` is monitor `n`).
    pub fn target(&self, stid: u32) -> Option<TargetKey> {
        let t = self.targets.get(&stid)?;
        let sid = t.surface?;
        let s = self.surfaces.get(&sid)?;
        let mob = s.mob.filter(|m| self.mobs.contains_key(m));
        if mob.is_none() && s.host == HostState::None {
            return None;
        }
        format::display_bytes(s.format)?;
        let (width, height) = (t.width.min(s.width), t.height.min(s.height));
        Some(TargetKey { stid, sid, mob, format: s.format, width, height, x: t.x, y: t.y })
    }

    /// Brings rectangle `rect` (x, y, w, h) of the shared display texture up
    /// to date with the target's surface: copied on the GPU when the host
    /// has the surface, else uploaded from guest memory.
    pub fn present(&mut self, key: &TargetKey, mem: &dyn GuestMem, rect: (u32, u32, u32, u32)) -> Result<SharedTexture, String> {
        let on_host = self.surfaces.get(&key.sid).is_some_and(|s| s.host != HostState::None);
        let r = self.renderer.as_mut().ok_or("no renderer")?;
        if on_host {
            if let Ok(t) = r.present_surface(key.sid, key.width, key.height, rect) {
                return Ok(t);
            }
        }
        let (x, y, w, h) = rect;
        let (w, h) = (w.min(key.width.saturating_sub(x)), h.min(key.height.saturating_sub(y)));
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        self.read_rect(key, mem, (x, y, w, h), &mut rgba);
        self.present_pixels(key.width, key.height, (x, y, w, h), &rgba)
    }

    /// Writes RGBA pixels (firmware and 2D pictures) into the shared display texture.
    pub fn present_pixels(&mut self, width: u32, height: u32, rect: (u32, u32, u32, u32), rgba: &[u8]) -> Result<SharedTexture, String> {
        self.renderer.as_mut().ok_or("no renderer")?.present_pixels(width, height, rect, rgba)
    }

    /// Reads a rectangle of the target's surface as RGBA rows of `w` pixels:
    /// from the host if it has newer contents, else from guest memory.
    pub fn read_rect(&mut self, key: &TargetKey, mem: &dyn GuestMem, (x, y, w, h): (u32, u32, u32, u32), out: &mut [u8]) {
        let Some(s) = self.surfaces.get(&key.sid) else { return };
        let Some(bpp) = format::display_bytes(s.format) else { return };
        let bx = Box3 { x, y, z: 0, w, h, d: 1 };
        let mut raw = vec![0u8; w as usize * h as usize * bpp];
        let from_host = s.host == HostState::Dirty;
        if from_host {
            let r = self.renderer.as_mut().expect("host surface implies a renderer");
            if let Err(e) = r.readback(key.sid, s, 0, &bx, &mut raw) {
                eprintln!("svga3d: screen readback failed: {e}");
                return;
            }
        } else if let Some(mob) = key.mob.and_then(|m| self.mobs.get(&m)) {
            let row = w as usize * bpp;
            let pitch = s.row_pitch(0);
            for r in 0..h as usize {
                let off = (y as u64 + r as u64) * pitch + x as u64 * bpp as u64;
                let _ = mob.read(mem, off, &mut raw[r * row..(r + 1) * row]);
            }
        }
        format::texels_to_rgba(s.format, &raw, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::VecMem;
    use crate::mob::{mobfmt, PAGE};

    fn words(w: &[u32]) -> Vec<u8> {
        w.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    /// Without a renderer (2D guests) screen targets show surface MOBs.
    #[test]
    fn screen_target_follows_bindings() {
        let mem = VecMem::new(64 * PAGE as usize);
        // Two data pages listed in a one-level 64-bit page table at page 1.
        mem.write(PAGE, &10u64.to_le_bytes());
        mem.write(PAGE + 8, &20u64.to_le_bytes());
        // Pixel (1, 0) of a 1024-wide X8R8G8B8 surface: blue 0x11, green 0x22, red 0x33.
        mem.write(10 * PAGE + 4, &[0x11, 0x22, 0x33, 0]);
        // Pixel (0, 1) starts at byte 4096: the second page.
        mem.write(20 * PAGE, &[0x44, 0x55, 0x66, 0]);

        let mut gb = Svga3d::new(None);
        let mut run = |id, body: &[u32]| gb.execute(id, &words(body), &mem, None).unwrap();
        run(cmd::DEFINE_GB_MOB64, &[7, mobfmt::PT64_1, 1, 0, 2 * PAGE as u32]);
        run(cmd::DEFINE_GB_SURFACE, &[3, 0, 1, 1, 0, 0, 1024, 2, 1]);
        run(cmd::BIND_GB_SURFACE, &[3, 7]);
        run(cmd::DEFINE_GB_SCREENTARGET, &[0, 1024, 2, 0, 0, 1, 0]);
        let damage = run(cmd::BIND_GB_SCREENTARGET, &[0, 3, 0, 0]);
        assert_eq!(damage, Some(Damage { stid: 0, x: 0, y: 0, w: 1024, h: 2 }));
        let key = gb.primary().unwrap();
        assert_eq!((key.width, key.height), (1024, 2));

        let mut px = [0u8; 8];
        gb.read_rect(&key, &mem, (0, 0, 2, 1), &mut px);
        assert_eq!(px[4..], [0x33, 0x22, 0x11, 0xFF]);
        gb.read_rect(&key, &mem, (0, 1, 1, 1), &mut px[..4]);
        assert_eq!(px[..4], [0x66, 0x55, 0x44, 0xFF]);

        // DX contexts need 3D; transfers on MOB-only surfaces are no-ops.
        assert!(gb.execute(cmd::DX_DEFINE_CONTEXT, &words(&[1]), &mem, None).is_err());
        assert!(gb.execute(cmd::UPDATE_GB_SURFACE, &words(&[3]), &mem, None).is_ok());
        assert_eq!(gb.execute(cmd::DX_DRAW, &words(&[3, 0]), &mem, None), Err(CmdError::NoContext));
        // vmwgfx sends surface transfers outside DX contexts.
        assert!(gb.execute(cmd::DX_UPDATE_SUBRESOURCE, &words(&[3, 0, 0, 0, 0, 16, 1, 1]), &mem, None).is_ok());
    }

    /// Every monitor of `vmwgfx` is a screen target with its place in the desktop.
    #[test]
    fn screen_targets_per_monitor() {
        let mem = VecMem::new(64 * PAGE as usize);
        mem.write(PAGE, &10u64.to_le_bytes());
        mem.write(PAGE + 8, &11u64.to_le_bytes());
        let mut gb = Svga3d::new(None);
        let run = |gb: &mut Svga3d, id, body: &[u32]| gb.execute(id, &words(body), &mem, None).unwrap();
        run(&mut gb, cmd::DEFINE_GB_MOB64, &[7, mobfmt::PT64_1, 1, 0, 2 * PAGE as u32]);
        run(&mut gb, cmd::DEFINE_GB_SURFACE, &[3, 0, 1, 1, 0, 0, 16, 16, 1]);
        run(&mut gb, cmd::DEFINE_GB_SURFACE, &[4, 0, 1, 1, 0, 0, 8, 8, 1]);
        run(&mut gb, cmd::BIND_GB_SURFACE, &[3, 7]);
        run(&mut gb, cmd::BIND_GB_SURFACE, &[4, 7]);
        run(&mut gb, cmd::DEFINE_GB_SCREENTARGET, &[0, 16, 16, 0, 0, 1, 0]);
        run(&mut gb, cmd::DEFINE_GB_SCREENTARGET, &[1, 8, 8, 16, (-4i32) as u32, 0, 0]);
        assert_eq!(gb.target(1), None, "not bound yet");
        run(&mut gb, cmd::BIND_GB_SCREENTARGET, &[1, 4, 0, 0]);
        let second = gb.target(1).unwrap();
        assert_eq!((second.sid, second.x, second.y, second.width), (4, 16, -4, 8));
        // Monitor 0 is off: the lowest shown target is the primary one.
        assert_eq!(gb.primary().map(|k| k.stid), Some(1));
        run(&mut gb, cmd::BIND_GB_SCREENTARGET, &[0, 3, 0, 0]);
        assert_eq!(gb.primary().map(|k| (k.stid, k.x, k.y)), Some((0, 0, 0)));
        run(&mut gb, cmd::DESTROY_GB_SCREENTARGET, &[1]);
        assert_eq!(gb.target(1), None);
    }

    /// Saved states from before 3D (no sizes, no contexts) still load.
    #[test]
    fn loads_states_without_3d_fields() {
        let json = r#"{"mobs":{"7":{"pages":[40960,81920]}},"surfaces":{"3":{"format":1,"width":1024,"height":2,"mob":7}},"targets":{"0":{"width":1024,"height":2,"surface":3}}}"#;
        let saved: Svga3d = serde_json::from_str(json).unwrap();
        let mut gb = Svga3d::new(None);
        gb.restore(saved, &VecMem::new(4096));
        let key = gb.primary().unwrap();
        assert_eq!((key.sid, key.mob, key.width), (3, Some(7), 1024));
        assert_eq!(gb.surfaces[&3].mip_levels, 1);
        assert_eq!(gb.mobs[&7].size(), 2 * PAGE);
    }
}
