//! The host side of SVGA3D: a renderer executes what the device core has
//! validated. The core keeps every object's description (for snapshots and
//! checks); the renderer keeps the host API objects, keyed by the guest's
//! ids, per DX context where the protocol scopes them so.

use crate::dx::{BlendDesc, DepthStencilDesc, InputElement, PipelineState, RasterizerDesc, SamplerDesc, ViewDesc};
use crate::surface::{Box3, Surface};

pub type HostResult<T = ()> = Result<T, String>;

/// Kinds of per-context objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    RenderTargetView,
    DepthStencilView,
    ShaderResourceView,
    ElementLayout,
    Blend,
    DepthStencil,
    Rasterizer,
    Sampler,
    Shader,
}

/// A per-context object definition handed to the renderer.
pub enum DxObject<'a> {
    RenderTargetView(&'a ViewDesc),
    DepthStencilView(&'a ViewDesc),
    ShaderResourceView(&'a ViewDesc),
    ElementLayout(&'a [InputElement]),
    Blend(&'a BlendDesc),
    DepthStencil(&'a DepthStencilDesc),
    Rasterizer(&'a RasterizerDesc),
    Sampler(&'a SamplerDesc),
    /// A shader as a complete DXBC container (see `dxbc`).
    Shader { stage: u32, dxbc: &'a [u8] },
}

impl DxObject<'_> {
    pub fn kind(&self) -> ObjectKind {
        match self {
            DxObject::RenderTargetView(_) => ObjectKind::RenderTargetView,
            DxObject::DepthStencilView(_) => ObjectKind::DepthStencilView,
            DxObject::ShaderResourceView(_) => ObjectKind::ShaderResourceView,
            DxObject::ElementLayout(_) => ObjectKind::ElementLayout,
            DxObject::Blend(_) => ObjectKind::Blend,
            DxObject::DepthStencil(_) => ObjectKind::DepthStencil,
            DxObject::Rasterizer(_) => ObjectKind::Rasterizer,
            DxObject::Sampler(_) => ObjectKind::Sampler,
            DxObject::Shader { .. } => ObjectKind::Shader,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawCall {
    Draw { vertex_count: u32, start_vertex: u32 },
    Indexed { index_count: u32, start_index: u32, base_vertex: i32 },
    Instanced { vertex_count: u32, instance_count: u32, start_vertex: u32, start_instance: u32 },
    IndexedInstanced { index_count: u32, instance_count: u32, start_index: u32, base_vertex: i32, start_instance: u32 },
}

/// Host renderer. Called with the device lock held, from one thread at a
/// time.
pub trait Renderer: Send {
    /// Adapter and API, for logs.
    fn description(&self) -> String;

    /// `SVGA3D_DXFMT_*` support flags of an `SVGA3dSurfaceFormat`.
    fn format_caps(&self, format: u32) -> u32;

    /// Creates the host resource of a surface (contents undefined).
    fn create_surface(&mut self, sid: u32, s: &Surface) -> HostResult;
    fn destroy_surface(&mut self, sid: u32);

    /// Writes box `b` of subresource `sub`; `data` holds it packed as
    /// [`Surface::packed_pitches`] describes.
    fn upload(&mut self, sid: u32, s: &Surface, sub: u32, b: &Box3, data: &[u8]) -> HostResult;

    /// Reads box `b` of subresource `sub` into `out`, packed the same way.
    fn readback(&mut self, sid: u32, s: &Surface, sub: u32, b: &Box3, out: &mut [u8]) -> HostResult;

    /// Copies box `b` of `src`/`src_sub` to `dst`/`dst_sub` at `at`.
    fn copy_region(&mut self, dst: u32, dst_sub: u32, at: (u32, u32, u32), src: u32, src_sub: u32, b: &Box3) -> HostResult;

    /// Defines (or redefines) object `id` of context `cid`. The surfaces a
    /// view refers to exist on the host already.
    fn define(&mut self, cid: u32, id: u32, obj: DxObject<'_>) -> HostResult;
    fn destroy(&mut self, cid: u32, kind: ObjectKind, id: u32);
    fn destroy_context(&mut self, cid: u32);

    fn clear_render_target(&mut self, cid: u32, view: u32, rgba: [f32; 4]) -> HostResult;
    /// `flags`: bit 0 depth, bit 1 stencil (`SVGA3D_CLEAR_DEPTH/STENCIL` >> 1).
    fn clear_depth_stencil(&mut self, cid: u32, view: u32, flags: u32, depth: f32, stencil: u8) -> HostResult;
    fn generate_mips(&mut self, cid: u32, view: u32) -> HostResult;

    /// Draws with the complete pipeline state of context `cid`; every
    /// surface it refers to exists on the host.
    fn draw(&mut self, cid: u32, state: &PipelineState, call: DrawCall) -> HostResult;

    /// Submits queued work (end of a command buffer).
    fn flush(&mut self) {}

    /// Copies rectangle `rect` (x, y, w, h) of surface `sid` (subresource 0,
    /// a BGRA/BGRX format) into the shared display texture, which is
    /// (re)created at `width`×`height`.
    fn present_surface(&mut self, _sid: u32, _width: u32, _height: u32, _rect: (u32, u32, u32, u32)) -> HostResult<SharedTexture> {
        Err("no shared display texture".into())
    }

    /// Writes `rgba` (the rectangle `rect` as RGBA rows) into the shared
    /// display texture, which is (re)created at `width`×`height`.
    fn present_pixels(&mut self, _width: u32, _height: u32, _rect: (u32, u32, u32, u32), _rgba: &[u8]) -> HostResult<SharedTexture> {
        Err("no shared display texture".into())
    }
}

/// The shared display texture: other processes open it by name (Direct3D
/// 11, B8G8R8A8_UNORM, keyed mutex with key 0 around every access).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedTexture {
    pub name: String,
    /// Changes whenever the texture is replaced.
    pub generation: u32,
}
