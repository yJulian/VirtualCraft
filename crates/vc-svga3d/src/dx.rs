//! DX contexts (`SVGA3D_CMD_DX_*`): per-context object definitions, the
//! bound pipeline state, and the commands that change or use them.
//!
//! Object ids are scoped to a context, as in the protocol's context object
//! tables (COTables). The device keeps the definitions itself; the COTable
//! MOBs the guest provides are only recorded.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::body::{Body, CmdError, CmdResult};
use crate::device::{read_box, Svga3d};
use crate::dxbc;
use crate::mem::GuestMem;
use crate::proto::{self, cmd, query, shader_type, INVALID_ID};
use crate::renderer::{DrawCall, DxObject, ObjectKind};
use crate::surface::Box3;

/// A view of a surface. Field meaning by kind:
/// render target and depth/stencil views use `mip` (mip slice), `first`
/// and `count` (array slices, or W slices of a volume); shader resource
/// views add `mip_count`; buffer views put the first element and element
/// count into `first` and `count`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ViewDesc {
    pub sid: u32,
    pub format: u32,
    /// `SVGA3dResourceType`
    pub dim: u32,
    pub mip: u32,
    pub mip_count: u32,
    pub first: u32,
    pub count: u32,
    /// Depth/stencil views: read-only depth (1) and stencil (2).
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct InputElement {
    pub slot: u32,
    pub offset: u32,
    pub format: u32,
    /// 0 per vertex, 1 per instance
    pub class: u32,
    pub step_rate: u32,
    /// Input register of the vertex shader.
    pub register: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RtBlend {
    pub enable: bool,
    pub src: u8,
    pub dst: u8,
    pub op: u8,
    pub src_alpha: u8,
    pub dst_alpha: u8,
    pub op_alpha: u8,
    pub write_mask: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BlendDesc {
    pub alpha_to_coverage: bool,
    pub independent: bool,
    pub rt: [RtBlend; proto::MAX_RENDER_TARGETS],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StencilOps {
    pub fail: u8,
    pub depth_fail: u8,
    pub pass: u8,
    pub func: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DepthStencilDesc {
    pub depth_enable: bool,
    pub depth_write: bool,
    pub depth_func: u8,
    pub stencil_enable: bool,
    pub read_mask: u8,
    pub write_mask: u8,
    pub front: StencilOps,
    pub back: StencilOps,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RasterizerDesc {
    pub fill: u8,
    pub cull: u8,
    pub front_ccw: bool,
    pub depth_bias: i32,
    pub depth_bias_clamp: f32,
    pub slope_scaled_depth_bias: f32,
    pub depth_clip: bool,
    pub scissor: bool,
    pub multisample: bool,
    pub antialiased_lines: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SamplerDesc {
    /// `SVGA3dFilter` (same bits as `D3D11_FILTER`)
    pub filter: u32,
    pub address: [u8; 3],
    pub mip_lod_bias: f32,
    pub max_anisotropy: u8,
    pub comparison: u8,
    pub border: [f32; 4],
    pub min_lod: f32,
    pub max_lod: f32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ShaderDef {
    pub stage: u32,
    pub size: u32,
    /// The DXBC container, once the guest bound the bytecode.
    pub dxbc: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct QueryDef {
    pub ty: u32,
    pub mob: Option<u32>,
    pub offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VertexBuffer {
    pub sid: u32,
    pub stride: u32,
    pub offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantBuffer {
    pub sid: u32,
    pub offset: u32,
    pub size: u32,
}

const NO_VB: VertexBuffer = VertexBuffer { sid: INVALID_ID, stride: 0, offset: 0 };
const NO_CB: ConstantBuffer = ConstantBuffer { sid: INVALID_ID, offset: 0, size: 0 };

/// The state bound in a DX context (what `SVGADXContextMobFormat` holds).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PipelineState {
    pub input_layout: u32,
    pub vertex_buffers: Vec<VertexBuffer>,
    pub index_buffer: u32,
    pub index_format: u32,
    pub index_offset: u32,
    /// `SVGA3dPrimitiveType`
    pub topology: u32,
    pub render_targets: [u32; proto::MAX_RENDER_TARGETS],
    pub depth_stencil_view: u32,
    pub blend: u32,
    pub blend_factor: [f32; 4],
    pub sample_mask: u32,
    pub depth_stencil: u32,
    pub stencil_ref: u32,
    pub rasterizer: u32,
    /// x, y, width, height, min depth, max depth
    pub viewports: Vec<[f32; 6]>,
    /// left, top, right, bottom
    pub scissors: Vec<[i32; 4]>,
    /// Bound shader per stage (`SVGA3dShaderType` − 1).
    pub shaders: [u32; shader_type::COUNT],
    pub constant_buffers: Vec<Vec<ConstantBuffer>>,
    pub shader_resources: Vec<Vec<u32>>,
    pub samplers: Vec<Vec<u32>>,
}

impl Default for PipelineState {
    fn default() -> Self {
        PipelineState {
            input_layout: INVALID_ID,
            vertex_buffers: vec![NO_VB; proto::MAX_VERTEX_BUFFERS],
            index_buffer: INVALID_ID,
            index_format: 0,
            index_offset: 0,
            topology: 0,
            render_targets: [INVALID_ID; proto::MAX_RENDER_TARGETS],
            depth_stencil_view: INVALID_ID,
            blend: INVALID_ID,
            blend_factor: [0.0; 4],
            sample_mask: u32::MAX,
            depth_stencil: INVALID_ID,
            stencil_ref: 0,
            rasterizer: INVALID_ID,
            viewports: Vec::new(),
            scissors: Vec::new(),
            shaders: [INVALID_ID; shader_type::COUNT],
            constant_buffers: vec![vec![NO_CB; proto::MAX_CONSTBUFFERS]; shader_type::COUNT],
            shader_resources: vec![vec![INVALID_ID; proto::MAX_SRVIEWS]; shader_type::COUNT],
            samplers: vec![vec![INVALID_ID; proto::MAX_SAMPLERS]; shader_type::COUNT],
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DxContext {
    pub mob: Option<u32>,
    pub cotables: [Option<u32>; proto::COTABLE_COUNT],
    pub rt_views: BTreeMap<u32, ViewDesc>,
    pub ds_views: BTreeMap<u32, ViewDesc>,
    pub sr_views: BTreeMap<u32, ViewDesc>,
    pub layouts: BTreeMap<u32, Vec<InputElement>>,
    pub blends: BTreeMap<u32, BlendDesc>,
    pub depth_stencils: BTreeMap<u32, DepthStencilDesc>,
    pub rasterizers: BTreeMap<u32, RasterizerDesc>,
    pub samplers: BTreeMap<u32, SamplerDesc>,
    pub shaders: BTreeMap<u32, ShaderDef>,
    pub queries: BTreeMap<u32, QueryDef>,
    pub state: PipelineState,
}

/// Shader stage index (0-based) of an `SVGA3dShaderType`; DX10 stages only.
fn stage(ty: u32) -> CmdResult<usize> {
    match ty {
        shader_type::VS | shader_type::PS | shader_type::GS => Ok(ty as usize - 1),
        _ => Err(CmdError::Invalid("shader type")),
    }
}

/// Ids following a header, at most `max` of them, written to `slots[start..]`.
fn set_ids(slots: &mut [u32], start: u32, ids: &[u8]) -> CmdResult {
    let ids: Vec<u32> = ids.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let start = start as usize;
    let end = start.checked_add(ids.len()).filter(|&e| e <= slots.len()).ok_or(CmdError::Invalid("binding range"))?;
    slots[start..end].copy_from_slice(&ids);
    Ok(())
}

impl ViewDesc {
    fn parse(b: &Body, kind: ObjectKind) -> CmdResult<ViewDesc> {
        let mut v = ViewDesc { sid: b.u32(4)?, format: b.u32(8)?, dim: b.u32(12)?, ..Default::default() };
        let buffer = v.dim == proto::resource::BUFFER;
        match kind {
            ObjectKind::ShaderResourceView if buffer => {
                (v.first, v.count) = (b.u32(16)?, b.u32(20)?);
            }
            ObjectKind::ShaderResourceView => {
                (v.mip, v.first, v.mip_count, v.count) = (b.u32(16)?, b.u32(20)?, b.u32(24)?, b.u32(28)?);
            }
            ObjectKind::RenderTargetView if buffer => {
                (v.first, v.count) = (b.u32(16)?, b.u32(20)?);
            }
            _ => {
                (v.mip, v.first, v.count) = (b.u32(16)?, b.u32(20)?, b.u32(24)?);
                if kind == ObjectKind::DepthStencilView {
                    v.flags = b.u8(28)? as u32 & 3;
                }
            }
        }
        if !(proto::resource::BUFFER..=proto::resource::TEXTURECUBE).contains(&v.dim) {
            return Err(CmdError::Invalid("view dimension"));
        }
        Ok(v)
    }
}

fn parse_blend(b: &Body) -> CmdResult<BlendDesc> {
    let mut d = BlendDesc { alpha_to_coverage: b.u8(4)? != 0, independent: b.u8(5)? != 0, ..Default::default() };
    for (i, rt) in d.rt.iter_mut().enumerate() {
        let o = 8 + i * 12;
        *rt = RtBlend {
            enable: b.u8(o)? != 0,
            src: b.u8(o + 1)?,
            dst: b.u8(o + 2)?,
            op: b.u8(o + 3)?,
            src_alpha: b.u8(o + 4)?,
            dst_alpha: b.u8(o + 5)?,
            op_alpha: b.u8(o + 6)?,
            write_mask: b.u8(o + 7)?,
        };
    }
    Ok(d)
}

fn parse_depth_stencil(b: &Body) -> CmdResult<DepthStencilDesc> {
    let ops = |o: usize| -> CmdResult<StencilOps> {
        Ok(StencilOps { fail: b.u8(o)?, depth_fail: b.u8(o + 1)?, pass: b.u8(o + 2)?, func: b.u8(o + 3)? })
    };
    Ok(DepthStencilDesc {
        depth_enable: b.u8(4)? != 0,
        depth_write: b.u8(5)? != 0,
        depth_func: b.u8(6)?,
        stencil_enable: b.u8(7)? != 0,
        read_mask: b.u8(10)?,
        write_mask: b.u8(11)?,
        front: ops(12)?,
        back: ops(16)?,
    })
}

fn parse_rasterizer(b: &Body) -> CmdResult<RasterizerDesc> {
    Ok(RasterizerDesc {
        fill: b.u8(4)?,
        cull: b.u8(5)?,
        front_ccw: b.u8(6)? != 0,
        depth_bias: b.i32(8)?,
        depth_bias_clamp: b.f32(12)?,
        slope_scaled_depth_bias: b.f32(16)?,
        depth_clip: b.u8(20)? != 0,
        scissor: b.u8(21)? != 0,
        multisample: b.u8(22)? != 0,
        antialiased_lines: b.u8(23)? != 0,
    })
}

fn parse_sampler(b: &Body) -> CmdResult<SamplerDesc> {
    Ok(SamplerDesc {
        filter: b.u32(4)?,
        address: [b.u8(8)?, b.u8(9)?, b.u8(10)?],
        mip_lod_bias: b.f32(12)?,
        max_anisotropy: b.u8(16)?,
        comparison: b.u8(17)?,
        border: b.f32x4(20)?,
        min_lod: b.f32(36)?,
        max_lod: b.f32(40)?,
    })
}

/// The result a query reports: state `SUCCEEDED` and plausible values
/// (occlusion queries count one sample so nothing gets culled).
fn query_result(ty: u32) -> Vec<u8> {
    let mut v = query::STATE_SUCCEEDED.to_le_bytes().to_vec();
    match ty {
        query::OCCLUSION | query::OCCLUSIONPREDICATE => v.extend_from_slice(&1u32.to_le_bytes()),
        query::OCCLUSION64 => v.extend_from_slice(&1u64.to_le_bytes()),
        query::TIMESTAMP => {
            let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
            v.extend_from_slice(&ns.to_le_bytes());
        }
        query::TIMESTAMPDISJOINT => {
            v.extend_from_slice(&1_000_000_000u64.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
        }
        query::PIPELINESTATS => v.extend_from_slice(&[0; 88]),
        query::STREAMOUTPUTSTATS => v.extend_from_slice(&[0; 16]),
        _ => v.extend_from_slice(&[0; 4]),
    }
    v
}

impl Svga3d {
    pub(crate) fn execute_dx(&mut self, id: u32, b: &Body, mem: &dyn GuestMem, dx_cid: Option<u32>) -> CmdResult {
        match id {
            cmd::DX_DEFINE_CONTEXT => {
                if self.renderer.is_none() {
                    return Err(CmdError::Invalid("DX context without 3D support"));
                }
                let cid = b.u32(0)?;
                if self.contexts.insert(cid, DxContext::default()).is_some() {
                    self.renderer.as_mut().unwrap().destroy_context(cid);
                }
            }
            cmd::DX_DESTROY_CONTEXT => {
                let cid = b.u32(0)?;
                if self.contexts.remove(&cid).is_some() {
                    if let Some(r) = self.renderer.as_mut() {
                        r.destroy_context(cid);
                    }
                }
            }
            cmd::DX_BIND_CONTEXT => {
                let (cid, mob) = (b.u32(0)?, b.u32(4)?);
                self.context_mut(cid)?.mob = (mob != INVALID_ID).then_some(mob);
            }
            // The device keeps the context state itself, so nothing is lost
            // when the guest unbinds the context MOB.
            cmd::DX_READBACK_CONTEXT => {
                self.context_mut(b.u32(0)?)?;
            }
            cmd::DX_INVALIDATE_CONTEXT => {
                self.context_mut(b.u32(0)?)?.state = PipelineState::default();
            }
            cmd::DX_SET_COTABLE | cmd::DX_GROW_COTABLE => {
                let (cid, mob, ty) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
                let slot = self.context_mut(cid)?.cotables.get_mut(ty as usize).ok_or(CmdError::Invalid("COTable type"))?;
                *slot = (mob != INVALID_ID).then_some(mob);
            }
            cmd::DX_READBACK_COTABLE => {
                self.context_mut(b.u32(0)?)?;
            }
            cmd::DX_BIND_SHADER => self.bind_shader(b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?, mem)?,
            // Bytecode is taken when a shader is bound individually.
            cmd::DX_BIND_ALL_SHADER | cmd::DX_COND_BIND_ALL_SHADER => {
                self.context_mut(b.u32(0)?)?;
            }
            cmd::DX_BIND_ALL_QUERY => {
                let (cid, mob) = (b.u32(0)?, b.u32(4)?);
                for q in self.context_mut(cid)?.queries.values_mut() {
                    q.mob = (mob != INVALID_ID).then_some(mob);
                }
            }
            cmd::DX_READBACK_ALL_QUERY => {
                let ids: Vec<u32> = self.context_mut(b.u32(0)?)?.queries.keys().copied().collect();
                for qid in ids {
                    self.write_query(b.u32(0)?, qid, mem)?;
                }
            }
            cmd::DX_PRED_COPY_REGION
            | cmd::DX_PRED_COPY
            | cmd::DX_PRESENTBLT
            | cmd::DX_BUFFER_COPY
            | cmd::DX_SURFACE_COPY_AND_READBACK
            | cmd::DX_UPDATE_SUBRESOURCE
            | cmd::DX_BUFFER_UPDATE
            | cmd::DX_READBACK_SUBRESOURCE
            | cmd::DX_INVALIDATE_SUBRESOURCE
            | cmd::DX_TRANSFER_FROM_BUFFER
            | cmd::DX_PRED_TRANSFER_FROM_BUFFER
            | cmd::DX_HINT => self.surface_command(id, b, mem)?,
            _ => {
                let cid = dx_cid.ok_or(CmdError::NoContext)?;
                let mut ctx = self.contexts.remove(&cid).ok_or(CmdError::NoObject { what: "DX context", id: cid })?;
                let result = self.execute_in_context(cid, &mut ctx, id, b, mem);
                self.contexts.insert(cid, ctx);
                result?;
            }
        }
        Ok(())
    }

    fn context_mut(&mut self, cid: u32) -> CmdResult<&mut DxContext> {
        self.contexts.get_mut(&cid).ok_or(CmdError::NoObject { what: "DX context", id: cid })
    }

    fn bind_shader(&mut self, cid: u32, shid: u32, mobid: u32, offset: u32, mem: &dyn GuestMem) -> CmdResult {
        let def = self.context_mut(cid)?.shaders.get(&shid).ok_or(CmdError::NoObject { what: "shader", id: shid })?;
        if mobid == INVALID_ID {
            return Ok(());
        }
        let (ty, size) = (def.stage, def.size);
        let code = self.mob(mobid)?.read_vec(mem, offset as u64, size as usize)?;
        let container = dxbc::from_vgpu10(ty, &code).map_err(CmdError::Invalid)?;
        let r = self.renderer.as_mut().ok_or(CmdError::Invalid("DX context without 3D support"))?;
        let result = r.define(cid, shid, DxObject::Shader { stage: ty, dxbc: &container });
        // VC_SVGA3D_DUMP=<dir>: keep every shader (rejected ones marked), for analysis.
        if let Some(dir) = std::env::var_os("VC_SVGA3D_DUMP") {
            let mark = if result.is_err() { "-rejected" } else { "" };
            let path = std::path::Path::new(&dir).join(format!("shader-{cid}-{shid}-{mobid:x}-{offset:x}{mark}.dxbc"));
            let _ = std::fs::write(&path, &container);
        }
        result.map_err(CmdError::Host)?;
        self.context_mut(cid)?.shaders.get_mut(&shid).expect("checked above").dxbc = Some(container);
        Ok(())
    }

    fn write_query(&mut self, cid: u32, qid: u32, mem: &dyn GuestMem) -> CmdResult {
        let q = *self.context_mut(cid)?.queries.get(&qid).ok_or(CmdError::NoObject { what: "query", id: qid })?;
        if let Some(mob) = q.mob {
            self.mob(mob)?.write(mem, q.offset as u64, &query_result(q.ty))?;
        }
        Ok(())
    }

    /// Hands an object definition to the renderer (creating the host
    /// resource of a view's surface first).
    fn define_object(&mut self, cid: u32, id: u32, obj: DxObject<'_>, mem: &dyn GuestMem) -> CmdResult {
        if let DxObject::RenderTargetView(v) | DxObject::DepthStencilView(v) | DxObject::ShaderResourceView(v) = &obj {
            self.ensure_host(v.sid, mem)?;
        }
        let r = self.renderer.as_mut().ok_or(CmdError::Invalid("DX context without 3D support"))?;
        r.define(cid, id, obj).map_err(CmdError::Host)
    }

    fn destroy_object(&mut self, cid: u32, kind: ObjectKind, id: u32) {
        if let Some(r) = self.renderer.as_mut() {
            r.destroy(cid, kind, id);
        }
    }

    /// Defines all objects of a context on the host again (after a restore).
    pub(crate) fn recreate_context_objects(&mut self, cid: u32, mem: &dyn GuestMem) -> CmdResult {
        let ctx = self.contexts.get(&cid).cloned().ok_or(CmdError::NoObject { what: "DX context", id: cid })?;
        for (&id, v) in &ctx.rt_views {
            self.define_object(cid, id, DxObject::RenderTargetView(v), mem)?;
        }
        for (&id, v) in &ctx.ds_views {
            self.define_object(cid, id, DxObject::DepthStencilView(v), mem)?;
        }
        for (&id, v) in &ctx.sr_views {
            self.define_object(cid, id, DxObject::ShaderResourceView(v), mem)?;
        }
        for (&id, l) in &ctx.layouts {
            self.define_object(cid, id, DxObject::ElementLayout(l), mem)?;
        }
        for (&id, d) in &ctx.blends {
            self.define_object(cid, id, DxObject::Blend(d), mem)?;
        }
        for (&id, d) in &ctx.depth_stencils {
            self.define_object(cid, id, DxObject::DepthStencil(d), mem)?;
        }
        for (&id, d) in &ctx.rasterizers {
            self.define_object(cid, id, DxObject::Rasterizer(d), mem)?;
        }
        for (&id, d) in &ctx.samplers {
            self.define_object(cid, id, DxObject::Sampler(d), mem)?;
        }
        for (&id, s) in &ctx.shaders {
            if let Some(code) = &s.dxbc {
                self.define_object(cid, id, DxObject::Shader { stage: s.stage, dxbc: code }, mem)?;
            }
        }
        Ok(())
    }

    /// DX commands that only use surfaces. The guest driver also sends them
    /// outside DX contexts (e.g. vmwgfx's dirty tracking uploads).
    fn surface_command(&mut self, id: u32, b: &Body, mem: &dyn GuestMem) -> CmdResult {
        match id {
        cmd::DX_PRED_COPY_REGION => {
            let (dst, dst_sub, src, src_sub) = (b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?);
            let bx = Box3 { x: b.u32(40)?, y: b.u32(44)?, z: b.u32(48)?, w: b.u32(28)?, h: b.u32(32)?, d: b.u32(36)? };
            self.copy_region((dst, dst_sub, (b.u32(16)?, b.u32(20)?, b.u32(24)?)), (src, src_sub, bx), mem)?;
        }
        cmd::DX_PRED_COPY => self.whole_surface_copy(b.u32(4)?, b.u32(0)?, mem)?,
        cmd::DX_PRESENTBLT => {
            let (src, src_sub, dst, dst_sub) = (b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?);
            let (sb, db) = (read_box(b, 16)?, read_box(b, 40)?);
            if (sb.w, sb.h, sb.d) == (db.w, db.h, db.d) {
                self.copy_region((dst, dst_sub, (db.x, db.y, db.z)), (src, src_sub, sb), mem)?;
            } else {
                self.unsupported(id);
            }
        }
        cmd::DX_BUFFER_COPY => {
            let (dst, src, dst_x, src_x, width) = (b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?, b.u32(16)?);
            let bx = Box3 { x: src_x, y: 0, z: 0, w: width, h: 1, d: 1 };
            self.copy_region((dst, 0, (dst_x, 0, 0)), (src, 0, bx), mem)?;
        }
        cmd::DX_SURFACE_COPY_AND_READBACK => {
            let (src, dst) = (b.u32(0)?, b.u32(4)?);
            let bx = Box3 { x: b.u32(32)?, y: b.u32(36)?, z: b.u32(40)?, w: b.u32(20)?, h: b.u32(24)?, d: b.u32(28)? };
            self.copy_region((dst, 0, (b.u32(8)?, b.u32(12)?, b.u32(16)?)), (src, 0, bx), mem)?;
            self.readback(dst, 0, None, mem)?;
        }
        // Transfers
        cmd::DX_UPDATE_SUBRESOURCE => {
            let (sid, sub) = (b.u32(0)?, b.u32(4)?);
            self.upload(sid, sub, Some(read_box(b, 8)?), mem)?;
        }
        cmd::DX_BUFFER_UPDATE => {
            let (sid, x, w) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
            self.upload(sid, 0, Some(Box3 { x, y: 0, z: 0, w, h: 1, d: 1 }), mem)?;
        }
        cmd::DX_READBACK_SUBRESOURCE => self.readback(b.u32(0)?, b.u32(4)?, None, mem)?,
        cmd::DX_TRANSFER_FROM_BUFFER | cmd::DX_PRED_TRANSFER_FROM_BUFFER => self.transfer_from_buffer(b, mem)?,


            cmd::DX_INVALIDATE_SUBRESOURCE | cmd::DX_HINT => {}
            _ => unreachable!("dispatched by execute_dx"),
        }
        Ok(())
    }

    fn execute_in_context(&mut self, cid: u32, ctx: &mut DxContext, id: u32, b: &Body, mem: &dyn GuestMem) -> CmdResult {
        let st = &mut ctx.state;
        match id {
            // Bindings
            cmd::DX_SET_SINGLE_CONSTANT_BUFFER => {
                let (slot, stage) = (b.u32(0)? as usize, stage(b.u32(4)?)?);
                let cb = ConstantBuffer { sid: b.u32(8)?, offset: b.u32(12)?, size: b.u32(16)? };
                if cb.size > proto::MAX_CONSTBUF_BINDING_SIZE {
                    return Err(CmdError::Invalid("constant buffer size"));
                }
                *st.constant_buffers[stage].get_mut(slot).ok_or(CmdError::Invalid("constant buffer slot"))? = cb;
            }
            cmd::DX_SET_VS_CONSTANT_BUFFER_OFFSET..=cmd::DX_SET_CS_CONSTANT_BUFFER_OFFSET => {
                let stage = stage(id - cmd::DX_SET_VS_CONSTANT_BUFFER_OFFSET + 1)?;
                let (slot, offset) = (b.u32(0)? as usize, b.u32(4)?);
                st.constant_buffers[stage].get_mut(slot).ok_or(CmdError::Invalid("constant buffer slot"))?.offset = offset;
            }
            cmd::DX_SET_SHADER_RESOURCES => {
                let stage = stage(b.u32(4)?)?;
                set_ids(&mut st.shader_resources[stage], b.u32(0)?, b.rest(8)?)?;
            }
            cmd::DX_SET_SAMPLERS => {
                let stage = stage(b.u32(4)?)?;
                set_ids(&mut st.samplers[stage], b.u32(0)?, b.rest(8)?)?;
            }
            cmd::DX_SET_SHADER => {
                let (shid, stage) = (b.u32(0)?, stage(b.u32(4)?)?);
                st.shaders[stage] = shid;
            }
            cmd::DX_SET_INPUT_LAYOUT => st.input_layout = b.u32(0)?,
            cmd::DX_SET_VERTEX_BUFFERS => {
                let start = b.u32(0)? as usize;
                let vbs: Vec<VertexBuffer> = b
                    .records(4, 12)?
                    .map(|r| Ok(VertexBuffer { sid: r.u32(0)?, stride: r.u32(4)?, offset: r.u32(8)? }))
                    .collect::<CmdResult<_>>()?;
                let end = start.checked_add(vbs.len()).filter(|&e| e <= proto::MAX_VERTEX_BUFFERS).ok_or(CmdError::Invalid("vertex buffer slots"))?;
                st.vertex_buffers[start..end].copy_from_slice(&vbs);
            }
            cmd::DX_SET_INDEX_BUFFER => {
                (st.index_buffer, st.index_format, st.index_offset) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
                // R16_UINT, R32_UINT
                if st.index_buffer != INVALID_ID && !matches!(st.index_format, 89 | 77) {
                    return Err(CmdError::Invalid("index format"));
                }
            }
            cmd::DX_SET_TOPOLOGY => {
                let t = b.u32(0)?;
                // 6 (triangle fan) is drawn as a list by the renderer.
                if !(1..=10).contains(&t) {
                    return Err(CmdError::Invalid("topology"));
                }
                st.topology = t;
            }
            cmd::DX_SET_RENDERTARGETS => {
                st.depth_stencil_view = b.u32(0)?;
                let rest = b.rest(4)?;
                if rest.len() / 4 > proto::MAX_RENDER_TARGETS {
                    return Err(CmdError::Invalid("render target count"));
                }
                st.render_targets = [INVALID_ID; proto::MAX_RENDER_TARGETS];
                set_ids(&mut st.render_targets, 0, rest)?;
            }
            cmd::DX_SET_BLEND_STATE => {
                (st.blend, st.blend_factor, st.sample_mask) = (b.u32(0)?, b.f32x4(4)?, b.u32(20)?);
            }
            cmd::DX_SET_DEPTHSTENCIL_STATE => (st.depth_stencil, st.stencil_ref) = (b.u32(0)?, b.u32(4)?),
            cmd::DX_SET_RASTERIZER_STATE => st.rasterizer = b.u32(0)?,
            cmd::DX_SET_VIEWPORTS => {
                st.viewports = b
                    .records(4, 24)?
                    .map(|r| Ok([r.f32(0)?, r.f32(4)?, r.f32(8)?, r.f32(12)?, r.f32(16)?, r.f32(20)?]))
                    .collect::<CmdResult<_>>()?;
                st.viewports.truncate(proto::MAX_VIEWPORTS);
            }
            cmd::DX_SET_SCISSORRECTS => {
                st.scissors = b
                    .records(4, 16)?
                    .map(|r| Ok([r.i32(0)?, r.i32(4)?, r.i32(8)?, r.i32(12)?]))
                    .collect::<CmdResult<_>>()?;
                st.scissors.truncate(proto::MAX_VIEWPORTS);
            }
            cmd::DX_SET_PREDICATION => {}
            cmd::DX_SET_SOTARGETS => {
                if b.records(4, 12)?.any(|r| r.u32(0).is_ok_and(|sid| sid != INVALID_ID)) {
                    self.unsupported(id);
                }
            }
            cmd::DX_DEFINE_STREAMOUTPUT | cmd::DX_DESTROY_STREAMOUTPUT => {}
            cmd::DX_SET_STREAMOUTPUT => {
                if b.u32(0)? != INVALID_ID {
                    self.unsupported(id);
                }
            }

            // Draws
            cmd::DX_DRAW => self.draw(cid, ctx, DrawCall::Draw { vertex_count: b.u32(0)?, start_vertex: b.u32(4)? }, mem)?,
            cmd::DX_DRAW_INDEXED => {
                let call = DrawCall::Indexed { index_count: b.u32(0)?, start_index: b.u32(4)?, base_vertex: b.i32(8)? };
                self.draw(cid, ctx, call, mem)?;
            }
            cmd::DX_DRAW_INSTANCED => {
                let call = DrawCall::Instanced {
                    vertex_count: b.u32(0)?,
                    instance_count: b.u32(4)?,
                    start_vertex: b.u32(8)?,
                    start_instance: b.u32(12)?,
                };
                self.draw(cid, ctx, call, mem)?;
            }
            cmd::DX_DRAW_INDEXED_INSTANCED => {
                let call = DrawCall::IndexedInstanced {
                    index_count: b.u32(0)?,
                    instance_count: b.u32(4)?,
                    start_index: b.u32(8)?,
                    base_vertex: b.i32(12)?,
                    start_instance: b.u32(16)?,
                };
                self.draw(cid, ctx, call, mem)?;
            }

            // Clears and copies
            cmd::DX_CLEAR_RENDERTARGET_VIEW => {
                let view = b.u32(0)?;
                let sid = ctx.rt_views.get(&view).ok_or(CmdError::NoObject { what: "render target view", id: view })?.sid;
                self.ensure_host(sid, mem)?;
                let r = self.renderer.as_mut().expect("contexts imply a renderer");
                r.clear_render_target(cid, view, b.f32x4(4)?).map_err(CmdError::Host)?;
                self.host_written(sid);
            }
            cmd::DX_CLEAR_DEPTHSTENCIL_VIEW => {
                let (flags, stencil, view, depth) = (b.u16(0)? as u32, b.u16(2)?, b.u32(4)?, b.f32(8)?);
                let sid = ctx.ds_views.get(&view).ok_or(CmdError::NoObject { what: "depth/stencil view", id: view })?.sid;
                self.ensure_host(sid, mem)?;
                let r = self.renderer.as_mut().expect("contexts imply a renderer");
                // SVGA3D_CLEAR_DEPTH = 2, SVGA3D_CLEAR_STENCIL = 4
                r.clear_depth_stencil(cid, view, (flags >> 1) & 3, depth, stencil as u8).map_err(CmdError::Host)?;
                self.host_written(sid);
            }
            cmd::DX_GENMIPS => {
                let view = b.u32(0)?;
                let sid = ctx.sr_views.get(&view).ok_or(CmdError::NoObject { what: "shader resource view", id: view })?.sid;
                let r = self.renderer.as_mut().expect("contexts imply a renderer");
                r.generate_mips(cid, view).map_err(CmdError::Host)?;
                self.host_written(sid);
            }

            // Views
            cmd::DX_DEFINE_SHADERRESOURCE_VIEW => {
                let v = ViewDesc::parse(b, ObjectKind::ShaderResourceView)?;
                self.define_object(cid, b.u32(0)?, DxObject::ShaderResourceView(&v), mem)?;
                ctx.sr_views.insert(b.u32(0)?, v);
            }
            cmd::DX_DEFINE_RENDERTARGET_VIEW => {
                let v = ViewDesc::parse(b, ObjectKind::RenderTargetView)?;
                self.define_object(cid, b.u32(0)?, DxObject::RenderTargetView(&v), mem)?;
                ctx.rt_views.insert(b.u32(0)?, v);
            }
            cmd::DX_DEFINE_DEPTHSTENCIL_VIEW | cmd::DX_DEFINE_DEPTHSTENCIL_VIEW_V2 => {
                let v = ViewDesc::parse(b, ObjectKind::DepthStencilView)?;
                self.define_object(cid, b.u32(0)?, DxObject::DepthStencilView(&v), mem)?;
                ctx.ds_views.insert(b.u32(0)?, v);
            }
            cmd::DX_DESTROY_SHADERRESOURCE_VIEW => {
                ctx.sr_views.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::ShaderResourceView, b.u32(0)?);
            }
            cmd::DX_DESTROY_RENDERTARGET_VIEW => {
                ctx.rt_views.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::RenderTargetView, b.u32(0)?);
            }
            cmd::DX_DESTROY_DEPTHSTENCIL_VIEW => {
                ctx.ds_views.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::DepthStencilView, b.u32(0)?);
            }

            // States and layouts
            cmd::DX_DEFINE_ELEMENTLAYOUT => {
                let elems: Vec<InputElement> = b
                    .records(4, 24)?
                    .map(|r| {
                        Ok(InputElement {
                            slot: r.u32(0)?,
                            offset: r.u32(4)?,
                            format: r.u32(8)?,
                            class: r.u32(12)?,
                            step_rate: r.u32(16)?,
                            register: r.u32(20)?,
                        })
                    })
                    .collect::<CmdResult<_>>()?;
                if elems.len() > proto::MAX_INPUT_ELEMENTS || elems.iter().any(|e| e.slot as usize >= proto::MAX_VERTEX_BUFFERS || e.class > 1) {
                    return Err(CmdError::Invalid("element layout"));
                }
                self.define_object(cid, b.u32(0)?, DxObject::ElementLayout(&elems), mem)?;
                ctx.layouts.insert(b.u32(0)?, elems);
            }
            cmd::DX_DEFINE_BLEND_STATE => {
                let d = parse_blend(b)?;
                self.define_object(cid, b.u32(0)?, DxObject::Blend(&d), mem)?;
                ctx.blends.insert(b.u32(0)?, d);
            }
            cmd::DX_DEFINE_DEPTHSTENCIL_STATE => {
                let d = parse_depth_stencil(b)?;
                self.define_object(cid, b.u32(0)?, DxObject::DepthStencil(&d), mem)?;
                ctx.depth_stencils.insert(b.u32(0)?, d);
            }
            cmd::DX_DEFINE_RASTERIZER_STATE | cmd::DX_DEFINE_RASTERIZER_STATE_V2 => {
                let d = parse_rasterizer(b)?;
                self.define_object(cid, b.u32(0)?, DxObject::Rasterizer(&d), mem)?;
                ctx.rasterizers.insert(b.u32(0)?, d);
            }
            cmd::DX_DEFINE_SAMPLER_STATE => {
                let d = parse_sampler(b)?;
                self.define_object(cid, b.u32(0)?, DxObject::Sampler(&d), mem)?;
                ctx.samplers.insert(b.u32(0)?, d);
            }
            cmd::DX_DESTROY_ELEMENTLAYOUT => {
                ctx.layouts.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::ElementLayout, b.u32(0)?);
            }
            cmd::DX_DESTROY_BLEND_STATE => {
                ctx.blends.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::Blend, b.u32(0)?);
            }
            cmd::DX_DESTROY_DEPTHSTENCIL_STATE => {
                ctx.depth_stencils.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::DepthStencil, b.u32(0)?);
            }
            cmd::DX_DESTROY_RASTERIZER_STATE => {
                ctx.rasterizers.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::Rasterizer, b.u32(0)?);
            }
            cmd::DX_DESTROY_SAMPLER_STATE => {
                ctx.samplers.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::Sampler, b.u32(0)?);
            }

            // Shaders
            cmd::DX_DEFINE_SHADER => {
                let (shid, ty, size) = (b.u32(0)?, b.u32(4)?, b.u32(8)?);
                stage(ty)?;
                if size > dxbc::MAX_SHADER_SIZE {
                    return Err(CmdError::Invalid("shader size"));
                }
                if ctx.shaders.insert(shid, ShaderDef { stage: ty, size, dxbc: None }).is_some() {
                    self.destroy_object(cid, ObjectKind::Shader, shid);
                }
            }
            cmd::DX_DESTROY_SHADER => {
                ctx.shaders.remove(&b.u32(0)?);
                self.destroy_object(cid, ObjectKind::Shader, b.u32(0)?);
            }

            // Queries
            cmd::DX_DEFINE_QUERY => {
                ctx.queries.insert(b.u32(0)?, QueryDef { ty: b.u32(4)?, mob: None, offset: 0 });
            }
            cmd::DX_DESTROY_QUERY => {
                ctx.queries.remove(&b.u32(0)?);
            }
            cmd::DX_BIND_QUERY | cmd::DX_SET_QUERY_OFFSET | cmd::DX_MOVE_QUERY => {
                let qid = b.u32(0)?;
                let q = ctx.queries.get_mut(&qid).ok_or(CmdError::NoObject { what: "query", id: qid })?;
                match id {
                    cmd::DX_BIND_QUERY => q.mob = Some(b.u32(4)?).filter(|&m| m != INVALID_ID),
                    cmd::DX_SET_QUERY_OFFSET => q.offset = b.u32(4)?,
                    _ => (q.mob, q.offset) = (Some(b.u32(4)?).filter(|&m| m != INVALID_ID), b.u32(8)?),
                }
            }
            cmd::DX_BEGIN_QUERY => {
                let qid = b.u32(0)?;
                ctx.queries.get(&qid).ok_or(CmdError::NoObject { what: "query", id: qid })?;
            }
            cmd::DX_END_QUERY | cmd::DX_READBACK_QUERY => {
                let qid = b.u32(0)?;
                let q = *ctx.queries.get(&qid).ok_or(CmdError::NoObject { what: "query", id: qid })?;
                if let Some(mob) = q.mob {
                    self.mob(mob)?.write(mem, q.offset as u64, &query_result(q.ty))?;
                }
            }
            _ => self.unsupported(id),
        }
        Ok(())
    }

    /// Draws with the context's state: brings every surface it reads to
    /// the host first and marks the render targets as changed afterwards.
    fn draw(&mut self, cid: u32, ctx: &DxContext, call: DrawCall, mem: &dyn GuestMem) -> CmdResult {
        let st = &ctx.state;
        let mut reads: Vec<u32> = st.vertex_buffers.iter().map(|v| v.sid).collect();
        reads.push(st.index_buffer);
        for (stage, &shader) in st.shaders.iter().enumerate() {
            if shader == INVALID_ID {
                continue;
            }
            reads.extend(st.constant_buffers[stage].iter().map(|c| c.sid));
            reads.extend(st.shader_resources[stage].iter().filter_map(|v| ctx.sr_views.get(v).map(|v| v.sid)));
        }
        reads.sort_unstable();
        reads.dedup();
        for sid in reads.into_iter().filter(|&s| s != INVALID_ID) {
            self.ensure_host(sid, mem)?;
        }
        let r = self.renderer.as_mut().expect("contexts imply a renderer");
        r.draw(cid, st, call).map_err(CmdError::Host)?;
        let written = st.render_targets.iter().filter_map(|v| ctx.rt_views.get(v)).chain(ctx.ds_views.get(&st.depth_stencil_view));
        for sid in written.map(|v| v.sid).collect::<Vec<_>>() {
            self.host_written(sid);
        }
        self.capture(cid, ctx, call);
        Ok(())
    }

    /// `VC_SVGA3D_CAPTURE=<dir>,<context>`: after each draw of that context,
    /// writes its first render target (mip 0 of slice 0) as a BMP file.
    fn capture(&mut self, cid: u32, ctx: &DxContext, call: DrawCall) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let Some(spec) = std::env::var("VC_SVGA3D_CAPTURE").ok() else { return };
        let Some((dir, want)) = spec.rsplit_once(',') else { return };
        if want.parse::<u32>().ok() != Some(cid) {
            return;
        }
        let Some(v) = ctx.state.render_targets.iter().find_map(|v| ctx.rt_views.get(v)) else { return };
        let Some(s) = self.surfaces.get(&v.sid) else { return };
        let Some(bpp) = crate::format::display_bytes(s.format) else { return };
        let (w, h) = (s.width, s.height);
        let bx = Box3 { x: 0, y: 0, z: 0, w, h, d: 1 };
        let mut raw = vec![0u8; (w * h) as usize * bpp];
        let r = self.renderer.as_mut().expect("contexts imply a renderer");
        if r.readback(v.sid, s, 0, &bx, &mut raw).is_err() {
            return;
        }
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        crate::format::texels_to_rgba(s.format, &raw, &mut rgba);
        // 32-bit top-down BMP
        let mut bmp = Vec::with_capacity(54 + rgba.len());
        let size = 54 + rgba.len() as u32;
        bmp.extend_from_slice(b"BM");
        for v in [size, 0, 54, 40, w, (h as i32).wrapping_neg() as u32] {
            bmp.extend_from_slice(&v.to_le_bytes());
        }
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&32u16.to_le_bytes());
        for v in [0u32, rgba.len() as u32, 2835, 2835, 0, 0] {
            bmp.extend_from_slice(&v.to_le_bytes());
        }
        for px in rgba.chunks_exact(4) {
            bmp.extend_from_slice(&[px[2], px[1], px[0], 255]);
        }
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("draw-{n:05}-ctx{cid}-sid{:x}-{call:?}.bmp", v.sid).replace([' ', '{', '}', ':', ','], "");
        let _ = std::fs::write(std::path::Path::new(dir).join(name), bmp);
    }

    /// `TRANSFER_FROM_BUFFER`: texels from a buffer surface (with the given
    /// pitches) into a box of another surface.
    fn transfer_from_buffer(&mut self, b: &Body, mem: &dyn GuestMem) -> CmdResult {
        let (src, src_offset, src_pitch, src_slice) = (b.u32(0)?, b.u32(4)?, b.u32(8)?, b.u32(12)?);
        let (dst, dst_sub) = (b.u32(16)?, b.u32(20)?);
        let ds = self.surface(dst)?;
        let bx = ds.clip_box(dst_sub, &read_box(b, 24)?)?;
        let (row, slice) = ds.packed_pitches(&bx);
        let rows = bx.h.div_ceil(ds.info().block_h);
        // The newest source bytes: on the host if it rendered into them.
        if self.surface(src)?.host == crate::surface::HostState::Dirty {
            self.readback(src, 0, None, mem)?;
            self.surface_mut(src)?.host = crate::surface::HostState::Clean;
        }
        let ss = self.surface(src)?;
        let mob = self.mob(ss.mob.ok_or(CmdError::Invalid("buffer without MOB"))?)?;
        let mut data = vec![0u8; slice as usize * bx.d as usize];
        for z in 0..bx.d {
            for r in 0..rows {
                let from = src_offset as u64 + z as u64 * src_slice as u64 + r as u64 * src_pitch as u64;
                let to = z as usize * slice as usize + r as usize * row as usize;
                if from + row as u64 > ss.total_bytes() {
                    return Err(CmdError::Invalid("transfer beyond the buffer"));
                }
                mob.read(mem, from, &mut data[to..to + row as usize])?;
            }
        }
        self.ensure_host(dst, mem)?;
        let ds = self.surfaces.get(&dst).expect("checked above");
        let r = self.renderer.as_mut().expect("checked by ensure_host");
        r.upload(dst, ds, dst_sub, &bx, &data).map_err(CmdError::Host)?;
        Ok(())
    }
}
