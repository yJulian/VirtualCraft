//! Direct3D 11 renderer.
//!
//! Surfaces become D3D11 resources. Textures with views are created with
//! the typeless format of their family so the guest can view them with
//! any format of that family (UNORM/SRGB, depth as texture). Constant
//! buffers are bound through per-slot copies, since SVGA buffers can serve
//! as vertex and constant buffer at once, which D3D11 does not allow.

use std::collections::HashMap;

use windows::core::{Interface, HSTRING, PCSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::{IDXGIDevice, IDXGIKeyedMutex, IDXGIResource1, DXGI_SHARED_RESOURCE_READ, DXGI_SHARED_RESOURCE_WRITE};

use crate::dx::{BlendDesc, DepthStencilDesc, InputElement, PipelineState, RasterizerDesc, SamplerDesc, ViewDesc};
use crate::format::{self, dxgi};
use crate::proto::{resource, shader_type, surface_flags as sf, INVALID_ID};
use crate::renderer::{DrawCall, DxObject, HostResult, ObjectKind, Renderer, SharedTexture};
use crate::surface::{Box3, Dimension, Surface};

/// `SVGA3D_DXFMT_*`
mod dxfmt {
    pub const SUPPORTED: u32 = 1 << 0;
    pub const SHADER_SAMPLE: u32 = 1 << 1;
    pub const COLOR_RENDERTARGET: u32 = 1 << 2;
    pub const DEPTH_RENDERTARGET: u32 = 1 << 3;
    pub const BLENDABLE: u32 = 1 << 4;
    pub const MIPS: u32 = 1 << 5;
    pub const ARRAY: u32 = 1 << 6;
    pub const VOLUME: u32 = 1 << 7;
    pub const DX_VERTEX_BUFFER: u32 = 1 << 8;
}

/// Constant buffer slots D3D11 offers to applications.
const CB_SLOTS: usize = 14;

fn err(what: &str, e: windows::core::Error) -> String {
    format!("{what}: {e}")
}

/// BGRX formats are handled as BGRA so both can view the same resource.
fn host_format(d: u32) -> u32 {
    match d {
        dxgi::B8G8R8X8_UNORM => dxgi::B8G8R8A8_UNORM,
        dxgi::B8G8R8X8_TYPELESS => dxgi::B8G8R8A8_TYPELESS,
        dxgi::B8G8R8X8_UNORM_SRGB => dxgi::B8G8R8A8_UNORM_SRGB,
        other => other,
    }
}

fn fmt(d: u32) -> DXGI_FORMAT {
    DXGI_FORMAT(d as i32)
}

/// The DXGI format of a view (`SVGA3dSurfaceFormat`).
fn view_format(svga: u32) -> HostResult<DXGI_FORMAT> {
    format::to_dxgi(svga).map(|d| fmt(host_format(d))).ok_or_else(|| format!("view format {svga} not supported"))
}

struct HostSurface {
    res: ID3D11Resource,
    dim: Dimension,
    /// Format of the resource (typeless where views reinterpret it).
    format: u32,
    width: u32,
    height: u32,
    depth: u32,
    slices: u32,
    cube: bool,
    multisampled: bool,
    /// A depth/stencil format (copies and uploads take whole subresources).
    depth_format: bool,
    /// D3D11 bind flags (diagnostics).
    bind: u32,
}

impl HostSurface {
    fn is_depth(&self) -> bool {
        self.depth_format
    }
}

enum Shader {
    Vs(ID3D11VertexShader, Vec<u8>),
    Ps(ID3D11PixelShader),
    Gs(ID3D11GeometryShader),
}

#[derive(Default)]
struct Context {
    rtvs: HashMap<u32, ID3D11RenderTargetView>,
    dsvs: HashMap<u32, ID3D11DepthStencilView>,
    srvs: HashMap<u32, ID3D11ShaderResourceView>,
    layouts: HashMap<u32, Vec<InputElement>>,
    /// Input layouts by (element layout, vertex shader).
    input_layouts: HashMap<(u32, u32), ID3D11InputLayout>,
    blends: HashMap<u32, ID3D11BlendState>,
    depth_stencils: HashMap<u32, ID3D11DepthStencilState>,
    rasterizers: HashMap<u32, ID3D11RasterizerState>,
    samplers: HashMap<u32, ID3D11SamplerState>,
    shaders: HashMap<u32, Shader>,
}

pub struct D3d11Renderer {
    device: ID3D11Device,
    ctx: ID3D11DeviceContext,
    description: String,
    surfaces: HashMap<u32, HostSurface>,
    contexts: HashMap<u32, Context>,
    /// Constant buffer copies per (stage, slot) with their size.
    constant_buffers: HashMap<(usize, usize), (ID3D11Buffer, u32)>,
    /// CPU-accessible copies of one subresource, by resource kind and size.
    staging: HashMap<(u8, u32, u32, u32, u32), ID3D11Resource>,
    /// `CheckFormatSupport` flags of whole typeless families.
    family_caps: HashMap<u32, u32>,
    /// Index buffer for triangle fans drawn as lists, with its size.
    fan_buffer: Option<(ID3D11Buffer, u32)>,
    /// How often each debug layer message was seen.
    debug_seen: HashMap<i32, u32>,
    /// The shared display texture and how many were created.
    display: Option<DisplayTexture>,
    display_generation: u32,
}

/// A texture other processes open by name to show the guest picture.
struct DisplayTexture {
    tex: ID3D11Texture2D,
    mutex: IDXGIKeyedMutex,
    handle: HANDLE,
    name: String,
    generation: u32,
    width: u32,
    height: u32,
}

impl Drop for DisplayTexture {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateSharedHandle and is closed once.
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

/// `WAIT_TIMEOUT`, which `AcquireSync` returns as a success code.
const WAIT_TIMEOUT: i32 = 0x102;

/// Takes the keyed mutex of a shared texture (key 0); `false` on timeout.
fn acquire(mutex: &IDXGIKeyedMutex, ms: u32) -> bool {
    // SAFETY: plain COM call through the vtable, to see the exact status.
    let hr = unsafe { (Interface::vtable(mutex).AcquireSync)(Interface::as_raw(mutex), 0, ms) };
    hr.0 >= 0 && hr.0 != WAIT_TIMEOUT
}

// SAFETY: the device is free-threaded; the immediate context is only used
// through `&mut self`, i.e. by one thread at a time under the device lock.
unsafe impl Send for D3d11Renderer {}

impl D3d11Renderer {
    /// Creates a device on the default adapter, or on WARP if it has none.
    pub fn new() -> Result<Self, String> {
        let levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0];
        let mut last = String::new();
        // VC_SVGA3D_DEBUG=1: D3D11 debug layer, its messages go to stderr.
        let mut flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
        if std::env::var_os("VC_SVGA3D_DEBUG").is_some() {
            flags |= D3D11_CREATE_DEVICE_DEBUG;
        }
        // VC_SVGA3D_WARP=1: render in software (to tell driver bugs from ours).
        let drivers = if std::env::var_os("VC_SVGA3D_WARP").is_some() {
            vec![D3D_DRIVER_TYPE_WARP]
        } else {
            vec![D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP]
        };
        for driver in drivers {
            // Runtimes without D3D 11.1 reject the list that names it.
            for levels in [&levels[..], &levels[1..]] {
                let (mut device, mut ctx, mut level) = (None, None, D3D_FEATURE_LEVEL::default());
                // SAFETY: out-pointers to locals.
                let r = unsafe {
                    D3D11CreateDevice(
                        None,
                        driver,
                        HMODULE::default(),
                        flags,
                        Some(levels),
                        D3D11_SDK_VERSION,
                        Some(&mut device),
                        Some(&mut level),
                        Some(&mut ctx),
                    )
                };
                match (r, device, ctx) {
                    (Ok(()), Some(device), Some(ctx)) => return Ok(Self::with_device(device, ctx, level)),
                    (Err(e), ..) => last = e.to_string(),
                    _ => last = "no device".into(),
                }
            }
        }
        Err(format!("Direct3D 11 is not available: {last}"))
    }

    fn with_device(device: ID3D11Device, ctx: ID3D11DeviceContext, level: D3D_FEATURE_LEVEL) -> Self {
        let adapter = device
            .cast::<IDXGIDevice>()
            .and_then(|d| unsafe { d.GetAdapter() })
            .and_then(|a| unsafe { a.GetDesc() })
            .map(|d| String::from_utf16_lossy(&d.Description).trim_end_matches('\0').to_string())
            .unwrap_or_else(|_| "unknown adapter".into());
        let description = format!("Direct3D 11 (feature level {}.{}) on {adapter}", level.0 >> 12, (level.0 >> 8) & 0xF);
        D3d11Renderer {
            device,
            ctx,
            description,
            surfaces: HashMap::new(),
            contexts: HashMap::new(),
            constant_buffers: HashMap::new(),
            staging: HashMap::new(),
            family_caps: HashMap::new(),
            fan_buffer: None,
            debug_seen: HashMap::new(),
            display: None,
            display_generation: 0,
        }
    }

    /// Prints (and clears) the debug layer's messages, if it is on; each
    /// distinct message only a few times.
    fn print_debug_messages(&mut self) {
        let Ok(queue) = self.device.cast::<ID3D11InfoQueue>() else { return };
        // SAFETY: two-call pattern; the buffer is 8-byte aligned and large enough.
        unsafe {
            for i in 0..queue.GetNumStoredMessages() {
                let mut len = 0usize;
                let _ = queue.GetMessage(i, None, &mut len);
                let mut buf = vec![0u64; len.div_ceil(8)];
                let msg = buf.as_mut_ptr() as *mut D3D11_MESSAGE;
                if queue.GetMessage(i, Some(msg), &mut len).is_ok() {
                    let m = &*msg;
                    let text = String::from_utf8_lossy(std::slice::from_raw_parts(m.pDescription, m.DescriptionByteLength));
                    let seen = self.debug_seen.entry(m.ID.0).or_insert(0);
                    *seen += 1;
                    if *seen <= 3 {
                        eprintln!("d3d11: {}", text.trim_end_matches('\0'));
                    }
                }
            }
            queue.ClearStoredMessages();
        }
    }

    fn support(&self, d: u32) -> u32 {
        // SAFETY: plain query.
        unsafe { self.device.CheckFormatSupport(fmt(d)) }.unwrap_or(0)
    }

    /// What any format of `d`'s typeless family supports: a typeless
    /// resource can be bound wherever one of its typed views can.
    fn family_support(&mut self, d: u32) -> u32 {
        let family = format::typeless(d);
        if let Some(&s) = self.family_caps.get(&family) {
            return s;
        }
        let s = (1..=115).filter(|&f| format::typeless(f) == family).fold(self.support(d), |acc, f| acc | self.support(f));
        self.family_caps.insert(family, s);
        s
    }

    fn surface(&self, sid: u32) -> HostResult<&HostSurface> {
        self.surfaces.get(&sid).ok_or_else(|| format!("surface {sid} has no host resource"))
    }

    fn context(&mut self, cid: u32) -> &mut Context {
        self.contexts.entry(cid).or_default()
    }

    /// A CPU-readable and -writable resource shaped like one subresource
    /// (mip `level`) of `hs`.
    fn staging_for(&mut self, hs_sid: u32, level: u32) -> HostResult<ID3D11Resource> {
        let hs = self.surface(hs_sid)?;
        let (w, h, d) = ((hs.width >> level).max(1), (hs.height >> level).max(1), (hs.depth >> level).max(1));
        let kind = match hs.dim {
            Dimension::Buffer => 0,
            Dimension::Tex1D => 1,
            Dimension::Tex2D => 2,
            Dimension::Tex3D => 3,
        };
        let key = (kind, hs.format, w, h, d);
        if let Some(r) = self.staging.get(&key) {
            return Ok(r.clone());
        }
        let usage = D3D11_USAGE_STAGING;
        let cpu = (D3D11_CPU_ACCESS_READ.0 | D3D11_CPU_ACCESS_WRITE.0) as u32;
        let format = fmt(hs.format);
        // SAFETY: descriptors are complete; out-pointers to locals.
        let res: ID3D11Resource = unsafe {
            match hs.dim {
                Dimension::Buffer => {
                    let desc = D3D11_BUFFER_DESC { ByteWidth: w, Usage: usage, CPUAccessFlags: cpu, ..Default::default() };
                    let mut b = None;
                    self.device.CreateBuffer(&desc, None, Some(&mut b)).map_err(|e| err("staging buffer", e))?;
                    b.unwrap().cast().unwrap()
                }
                Dimension::Tex1D => {
                    let desc = D3D11_TEXTURE1D_DESC { Width: w, MipLevels: 1, ArraySize: 1, Format: format, Usage: usage, CPUAccessFlags: cpu, ..Default::default() };
                    let mut t = None;
                    self.device.CreateTexture1D(&desc, None, Some(&mut t)).map_err(|e| err("staging texture", e))?;
                    t.unwrap().cast().unwrap()
                }
                Dimension::Tex2D => {
                    let desc = D3D11_TEXTURE2D_DESC {
                        Width: w,
                        Height: h,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: format,
                        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                        Usage: usage,
                        CPUAccessFlags: cpu,
                        ..Default::default()
                    };
                    let mut t = None;
                    self.device.CreateTexture2D(&desc, None, Some(&mut t)).map_err(|e| err("staging texture", e))?;
                    t.unwrap().cast().unwrap()
                }
                Dimension::Tex3D => {
                    let desc = D3D11_TEXTURE3D_DESC { Width: w, Height: h, Depth: d, MipLevels: 1, Format: format, Usage: usage, CPUAccessFlags: cpu, ..Default::default() };
                    let mut t = None;
                    self.device.CreateTexture3D(&desc, None, Some(&mut t)).map_err(|e| err("staging texture", e))?;
                    t.unwrap().cast().unwrap()
                }
            }
        };
        if self.staging.len() > 32 {
            self.staging.clear();
        }
        self.staging.insert(key, res.clone());
        Ok(res)
    }

    /// Calls `f(row pointer, row index, slice index)` for each block row of
    /// box `b` in the mapped staging copy of `sid`'s subresource.
    fn with_mapped(
        &mut self,
        sid: u32,
        s: &Surface,
        sub: u32,
        b: &Box3,
        map: D3D11_MAP,
        mut f: impl FnMut(*mut u8, usize, usize),
    ) -> HostResult<ID3D11Resource> {
        let staging = self.staging_for(sid, s.level(sub))?;
        let info = s.info();
        let mut m = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: the staging resource was created CPU-accessible.
        unsafe { self.ctx.Map(&staging, 0, map, 0, Some(&mut m)) }.map_err(|e| err("map", e))?;
        let rows = b.h.div_ceil(info.block_h) as usize;
        let x_bytes = (b.x / info.block_w * info.bytes) as usize;
        for z in 0..b.d as usize {
            for r in 0..rows {
                let off = (b.z as usize + z) * m.DepthPitch as usize + (b.y / info.block_h) as usize * m.RowPitch as usize + r * m.RowPitch as usize + x_bytes;
                // SAFETY: inside the mapped subresource (box checked by the core).
                f(unsafe { (m.pData as *mut u8).add(off) }, r, z);
            }
        }
        // SAFETY: mapped above.
        unsafe { self.ctx.Unmap(&staging, 0) };
        Ok(staging)
    }

    fn d3d_box(hs: &HostSurface, b: &Box3) -> D3D11_BOX {
        if hs.dim == Dimension::Buffer {
            D3D11_BOX { left: b.x, right: b.x + b.w, top: 0, bottom: 1, front: 0, back: 1 }
        } else {
            D3D11_BOX { left: b.x, top: b.y, front: b.z, right: b.x + b.w, bottom: b.y + b.h, back: b.z + b.d }
        }
    }

    fn create_view(&self, kind: ObjectKind, v: &ViewDesc) -> HostResult<ID3D11View> {
        let hs = self.surface(v.sid)?;
        let format = view_format(v.format)?;
        let array = hs.slices > 1;
        let res = &hs.res;
        // SAFETY: descriptors are complete; out-pointers to locals.
        unsafe {
            match kind {
                ObjectKind::RenderTargetView => {
                    let mut d = D3D11_RENDER_TARGET_VIEW_DESC { Format: format, ..Default::default() };
                    match (v.dim, hs.dim) {
                        (resource::BUFFER, _) => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_BUFFER;
                            d.Anonymous.Buffer.Anonymous1.FirstElement = v.first;
                            d.Anonymous.Buffer.Anonymous2.NumElements = v.count;
                        }
                        (_, Dimension::Tex3D) => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE3D;
                            d.Anonymous.Texture3D = D3D11_TEX3D_RTV { MipSlice: v.mip, FirstWSlice: v.first, WSize: v.count };
                        }
                        (_, Dimension::Tex1D) if array => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE1DARRAY;
                            d.Anonymous.Texture1DArray = D3D11_TEX1D_ARRAY_RTV { MipSlice: v.mip, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        (_, Dimension::Tex1D) => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE1D;
                            d.Anonymous.Texture1D = D3D11_TEX1D_RTV { MipSlice: v.mip };
                        }
                        _ if hs.multisampled => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DMSARRAY;
                            d.Anonymous.Texture2DMSArray = D3D11_TEX2DMS_ARRAY_RTV { FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        _ if array => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2DARRAY;
                            d.Anonymous.Texture2DArray = D3D11_TEX2D_ARRAY_RTV { MipSlice: v.mip, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        _ => {
                            d.ViewDimension = D3D11_RTV_DIMENSION_TEXTURE2D;
                            d.Anonymous.Texture2D = D3D11_TEX2D_RTV { MipSlice: v.mip };
                        }
                    }
                    let mut view = None;
                    self.device.CreateRenderTargetView(res, Some(&d), Some(&mut view)).map_err(|e| err("render target view", e))?;
                    Ok(view.unwrap().cast().unwrap())
                }
                ObjectKind::DepthStencilView => {
                    let mut d = D3D11_DEPTH_STENCIL_VIEW_DESC { Format: format, Flags: v.flags, ..Default::default() };
                    match hs.dim {
                        Dimension::Tex1D if array => {
                            d.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE1DARRAY;
                            d.Anonymous.Texture1DArray = D3D11_TEX1D_ARRAY_DSV { MipSlice: v.mip, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        Dimension::Tex1D => {
                            d.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE1D;
                            d.Anonymous.Texture1D = D3D11_TEX1D_DSV { MipSlice: v.mip };
                        }
                        Dimension::Tex2D if hs.multisampled => {
                            d.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2DMSARRAY;
                            d.Anonymous.Texture2DMSArray = D3D11_TEX2DMS_ARRAY_DSV { FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        Dimension::Tex2D if array => {
                            d.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2DARRAY;
                            d.Anonymous.Texture2DArray = D3D11_TEX2D_ARRAY_DSV { MipSlice: v.mip, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        Dimension::Tex2D => {
                            d.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2D;
                            d.Anonymous.Texture2D = D3D11_TEX2D_DSV { MipSlice: v.mip };
                        }
                        _ => return Err("depth/stencil view of a buffer or volume".into()),
                    }
                    let mut view = None;
                    self.device.CreateDepthStencilView(res, Some(&d), Some(&mut view)).map_err(|e| {
                        err(&format!("depth/stencil view {v:?} on {:?} resource format {} bind {:#x} ({} slices)", hs.dim, hs.format, hs.bind, hs.slices), e)
                    })?;
                    Ok(view.unwrap().cast().unwrap())
                }
                _ => {
                    let mut d = D3D11_SHADER_RESOURCE_VIEW_DESC { Format: format, ..Default::default() };
                    match (v.dim, hs.dim) {
                        (resource::BUFFER, _) => {
                            d.ViewDimension = D3D_SRV_DIMENSION_BUFFER;
                            d.Anonymous.Buffer.Anonymous1.FirstElement = v.first;
                            d.Anonymous.Buffer.Anonymous2.NumElements = v.count;
                        }
                        (resource::BUFFEREX, _) => return Err("raw buffer views need shader model 5".into()),
                        (_, Dimension::Tex3D) => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE3D;
                            d.Anonymous.Texture3D = D3D11_TEX3D_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count };
                        }
                        (_, Dimension::Tex1D) if array => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE1DARRAY;
                            d.Anonymous.Texture1DArray = D3D11_TEX1D_ARRAY_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        (_, Dimension::Tex1D) => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE1D;
                            d.Anonymous.Texture1D = D3D11_TEX1D_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count };
                        }
                        (resource::TEXTURECUBE, _) if hs.cube && hs.slices > 6 => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURECUBEARRAY;
                            d.Anonymous.TextureCubeArray =
                                D3D11_TEXCUBE_ARRAY_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count, First2DArrayFace: v.first, NumCubes: (v.count / 6).max(1) };
                        }
                        (resource::TEXTURECUBE, _) if hs.cube => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURECUBE;
                            d.Anonymous.TextureCube = D3D11_TEXCUBE_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count };
                        }
                        _ if hs.multisampled => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE2DMSARRAY;
                            d.Anonymous.Texture2DMSArray = D3D11_TEX2DMS_ARRAY_SRV { FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        _ if array => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE2DARRAY;
                            d.Anonymous.Texture2DArray = D3D11_TEX2D_ARRAY_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count, FirstArraySlice: v.first, ArraySize: v.count };
                        }
                        _ => {
                            d.ViewDimension = D3D_SRV_DIMENSION_TEXTURE2D;
                            d.Anonymous.Texture2D = D3D11_TEX2D_SRV { MostDetailedMip: v.mip, MipLevels: v.mip_count };
                        }
                    }
                    let mut view = None;
                    self.device.CreateShaderResourceView(res, Some(&d), Some(&mut view)).map_err(|e| err("shader resource view", e))?;
                    Ok(view.unwrap().cast().unwrap())
                }
            }
        }
    }

    fn blend_state(&self, d: &BlendDesc) -> HostResult<ID3D11BlendState> {
        let mut desc = D3D11_BLEND_DESC { AlphaToCoverageEnable: d.alpha_to_coverage.into(), IndependentBlendEnable: d.independent.into(), ..Default::default() };
        let factor = |f: u8| {
            D3D11_BLEND(match f {
                12 | 18 => 14, // blend factor (alpha only approximated)
                13 | 19 => 15,
                14..=17 => f as i32 + 2,
                1..=11 => f as i32,
                _ => 2,
            })
        };
        let op = |o: u8| D3D11_BLEND_OP(if (1..=5).contains(&o) { o as i32 } else { 1 });
        for (dst, src) in desc.RenderTarget.iter_mut().zip(d.rt.iter()) {
            *dst = D3D11_RENDER_TARGET_BLEND_DESC {
                BlendEnable: src.enable.into(),
                SrcBlend: factor(src.src),
                DestBlend: factor(src.dst),
                BlendOp: op(src.op),
                SrcBlendAlpha: factor(src.src_alpha),
                DestBlendAlpha: factor(src.dst_alpha),
                BlendOpAlpha: op(src.op_alpha),
                RenderTargetWriteMask: src.write_mask & 0xF,
            };
        }
        let mut s = None;
        // SAFETY: complete descriptor.
        unsafe { self.device.CreateBlendState(&desc, Some(&mut s)) }.map_err(|e| err("blend state", e))?;
        Ok(s.unwrap())
    }

    fn depth_stencil_state(&self, d: &DepthStencilDesc) -> HostResult<ID3D11DepthStencilState> {
        let cmp = |f: u8| D3D11_COMPARISON_FUNC(if (1..=8).contains(&f) { f as i32 } else { 8 });
        let sop = |o: u8| D3D11_STENCIL_OP(if (1..=8).contains(&o) { o as i32 } else { 1 });
        let ops = |s: &crate::dx::StencilOps| D3D11_DEPTH_STENCILOP_DESC {
            StencilFailOp: sop(s.fail),
            StencilDepthFailOp: sop(s.depth_fail),
            StencilPassOp: sop(s.pass),
            StencilFunc: cmp(s.func),
        };
        let desc = D3D11_DEPTH_STENCIL_DESC {
            DepthEnable: d.depth_enable.into(),
            DepthWriteMask: D3D11_DEPTH_WRITE_MASK(d.depth_write as i32),
            DepthFunc: cmp(d.depth_func),
            StencilEnable: d.stencil_enable.into(),
            StencilReadMask: d.read_mask,
            StencilWriteMask: d.write_mask,
            FrontFace: ops(&d.front),
            BackFace: ops(&d.back),
        };
        let mut s = None;
        // SAFETY: complete descriptor.
        unsafe { self.device.CreateDepthStencilState(&desc, Some(&mut s)) }.map_err(|e| err("depth/stencil state", e))?;
        Ok(s.unwrap())
    }

    fn rasterizer_state(&self, d: &RasterizerDesc) -> HostResult<ID3D11RasterizerState> {
        let desc = D3D11_RASTERIZER_DESC {
            // SVGA: point 1, line 2, fill 3; D3D11: wireframe 2, solid 3.
            FillMode: D3D11_FILL_MODE(if d.fill == 3 { 3 } else { 2 }),
            CullMode: D3D11_CULL_MODE(if (1..=3).contains(&d.cull) { d.cull as i32 } else { 1 }),
            FrontCounterClockwise: d.front_ccw.into(),
            DepthBias: d.depth_bias,
            DepthBiasClamp: d.depth_bias_clamp,
            SlopeScaledDepthBias: d.slope_scaled_depth_bias,
            DepthClipEnable: d.depth_clip.into(),
            ScissorEnable: d.scissor.into(),
            MultisampleEnable: d.multisample.into(),
            AntialiasedLineEnable: d.antialiased_lines.into(),
        };
        let mut s = None;
        // SAFETY: complete descriptor.
        unsafe { self.device.CreateRasterizerState(&desc, Some(&mut s)) }.map_err(|e| err("rasterizer state", e))?;
        Ok(s.unwrap())
    }

    fn sampler_state(&self, d: &SamplerDesc) -> HostResult<ID3D11SamplerState> {
        // Same bit layout as D3D11_FILTER; anisotropic implies all linear.
        let mut filter = d.filter & 0x95;
        if d.filter & 0x40 != 0 {
            filter = 0x55 | (d.filter & 0x80);
        }
        let address = |a: u8| D3D11_TEXTURE_ADDRESS_MODE(if (1..=5).contains(&a) { a as i32 } else { 3 });
        let desc = D3D11_SAMPLER_DESC {
            Filter: D3D11_FILTER(filter as i32),
            AddressU: address(d.address[0]),
            AddressV: address(d.address[1]),
            AddressW: address(d.address[2]),
            MipLODBias: d.mip_lod_bias,
            MaxAnisotropy: (d.max_anisotropy as u32).clamp(1, 16),
            ComparisonFunc: D3D11_COMPARISON_FUNC(if (1..=8).contains(&d.comparison) { d.comparison as i32 } else { 1 }),
            BorderColor: d.border,
            MinLOD: d.min_lod,
            MaxLOD: d.max_lod,
        };
        let mut s = None;
        // SAFETY: complete descriptor.
        unsafe { self.device.CreateSamplerState(&desc, Some(&mut s)) }.map_err(|e| err("sampler state", e))?;
        Ok(s.unwrap())
    }

    fn shader(&self, stage: u32, code: &[u8]) -> HostResult<Shader> {
        // SAFETY: the runtime validates the container.
        unsafe {
            match stage {
                shader_type::VS => {
                    let mut s = None;
                    self.device.CreateVertexShader(code, None::<&ID3D11ClassLinkage>, Some(&mut s)).map_err(|e| err("vertex shader", e))?;
                    Ok(Shader::Vs(s.unwrap(), code.to_vec()))
                }
                shader_type::PS => {
                    let mut s = None;
                    self.device.CreatePixelShader(code, None::<&ID3D11ClassLinkage>, Some(&mut s)).map_err(|e| err("pixel shader", e))?;
                    Ok(Shader::Ps(s.unwrap()))
                }
                shader_type::GS => {
                    let mut s = None;
                    self.device.CreateGeometryShader(code, None::<&ID3D11ClassLinkage>, Some(&mut s)).map_err(|e| err("geometry shader", e))?;
                    Ok(Shader::Gs(s.unwrap()))
                }
                _ => Err(format!("shader stage {stage} not supported")),
            }
        }
    }

    /// The input layout for an element layout and a vertex shader.
    fn input_layout(&mut self, cid: u32, layout: u32, vs: u32) -> HostResult<Option<ID3D11InputLayout>> {
        if layout == INVALID_ID {
            return Ok(None);
        }
        let device = self.device.clone();
        let c = self.context(cid);
        if let Some(il) = c.input_layouts.get(&(layout, vs)) {
            return Ok(Some(il.clone()));
        }
        let elems = c.layouts.get(&layout).ok_or_else(|| format!("element layout {layout} not defined"))?;
        let Some(Shader::Vs(_, code)) = c.shaders.get(&vs) else { return Err("input layout without a vertex shader".into()) };
        let descs = elems
            .iter()
            .map(|e| {
                Ok(D3D11_INPUT_ELEMENT_DESC {
                    SemanticName: PCSTR(c"ATTRIB".as_ptr() as *const u8),
                    SemanticIndex: e.register,
                    Format: view_format(e.format)?,
                    InputSlot: e.slot,
                    AlignedByteOffset: e.offset,
                    InputSlotClass: D3D11_INPUT_CLASSIFICATION(e.class as i32),
                    InstanceDataStepRate: e.step_rate,
                })
            })
            .collect::<HostResult<Vec<_>>>()?;
        let mut il = None;
        // SAFETY: element names point to a static string.
        unsafe { device.CreateInputLayout(&descs, code, Some(&mut il)) }.map_err(|e| err("input layout", e))?;
        let il = il.unwrap();
        c.input_layouts.insert((layout, vs), il.clone());
        Ok(Some(il))
    }

    /// A constant buffer for (stage, slot) holding `size` bytes of `sid`
    /// from `offset`.
    fn constant_buffer(&mut self, stage: usize, slot: usize, sid: u32, offset: u32, size: u32) -> HostResult<Option<ID3D11Buffer>> {
        let Some(src) = self.surfaces.get(&sid) else { return Ok(None) };
        let available = src.width.saturating_sub(offset);
        let size = if size == 0 { available } else { size.min(available) }.min(crate::proto::MAX_CONSTBUF_BINDING_SIZE);
        if size == 0 {
            return Ok(None);
        }
        let src = src.res.clone();
        let needed = size.div_ceil(16) * 16;
        let current = self.constant_buffers.get(&(stage, slot)).filter(|(_, s)| *s >= needed).map(|(b, _)| b.clone());
        let buf = match current {
            Some(b) => b,
            None => {
                let desc = D3D11_BUFFER_DESC { ByteWidth: needed, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32, ..Default::default() };
                let mut b = None;
                // SAFETY: complete descriptor.
                unsafe { self.device.CreateBuffer(&desc, None, Some(&mut b)) }.map_err(|e| err("constant buffer", e))?;
                let b = b.unwrap();
                self.constant_buffers.insert((stage, slot), (b.clone(), needed));
                b
            }
        };
        let bx = D3D11_BOX { left: offset, right: offset + size, top: 0, bottom: 1, front: 0, back: 1 };
        // SAFETY: the box lies inside the source buffer.
        unsafe { self.ctx.CopySubresourceRegion(&buf, 0, 0, 0, 0, &src, 0, Some(&bx)) };
        Ok(Some(buf))
    }
}

impl D3d11Renderer {
    /// The shared display texture at `width`×`height` (replaced when the size changes).
    fn display_texture(&mut self, width: u32, height: u32) -> HostResult<&DisplayTexture> {
        if self.display.as_ref().is_some_and(|d| (d.width, d.height) == (width, height)) {
            return Ok(self.display.as_ref().unwrap());
        }
        self.display = None;
        self.display_generation += 1;
        let generation = self.display_generation;
        let name = format!("VirtualCraftDisplay-{}-{generation}", std::process::id());
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: (D3D11_RESOURCE_MISC_SHARED_NTHANDLE.0 | D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX.0) as u32,
        };
        let mut tex = None;
        // SAFETY: complete descriptor; out-pointer to a local.
        unsafe { self.device.CreateTexture2D(&desc, None, Some(&mut tex)) }.map_err(|e| err("display texture", e))?;
        let tex = tex.unwrap();
        let resource: IDXGIResource1 = tex.cast().map_err(|e| err("display texture", e))?;
        let access = DXGI_SHARED_RESOURCE_READ.0 | DXGI_SHARED_RESOURCE_WRITE.0;
        // SAFETY: names the shared handle so a viewer process can open it.
        let handle = unsafe { resource.CreateSharedHandle(None, access, &HSTRING::from(&name)) }.map_err(|e| err("share display texture", e))?;
        let mutex: IDXGIKeyedMutex = tex.cast().map_err(|e| err("display texture mutex", e))?;
        self.display = Some(DisplayTexture { tex, mutex, handle, name, generation, width, height });
        Ok(self.display.as_ref().unwrap())
    }

    /// Runs `f` on the display texture with its keyed mutex held, then
    /// submits the work.
    fn update_display(&mut self, width: u32, height: u32, f: impl FnOnce(&ID3D11DeviceContext, &ID3D11Texture2D)) -> HostResult<SharedTexture> {
        let d = self.display_texture(width, height)?;
        let (tex, mutex) = (d.tex.clone(), d.mutex.clone());
        let shared = SharedTexture { name: d.name.clone(), generation: d.generation };
        // A viewer holds the mutex only while it draws; after a timeout the
        // frame is written anyway (at worst it tears).
        let locked = acquire(&mutex, 100);
        f(&self.ctx, &tex);
        // SAFETY: plain calls; the mutex is ours if `locked`.
        unsafe {
            if locked {
                let _ = mutex.ReleaseSync(0);
            }
            self.ctx.Flush();
        }
        Ok(shared)
    }
}

/// `SVGA3D_PRIMITIVE_TRIANGLEFAN`
const TRIANGLEFAN: u32 = 6;

/// Triangle list indices of a fan over `vertices` (in fan order).
fn fan_list(vertices: &[u32]) -> Vec<u32> {
    (1..vertices.len().saturating_sub(1)).flat_map(|i| [vertices[0], vertices[i], vertices[i + 1]]).collect()
}

impl D3d11Renderer {
    /// Turns a draw of a triangle fan into an indexed draw of a triangle
    /// list; returns the new call and the index buffer that holds the list.
    fn fan_to_list(&mut self, st: &PipelineState, call: DrawCall) -> HostResult<(DrawCall, Option<ID3D11Buffer>)> {
        let (indices, call) = match call {
            DrawCall::Draw { vertex_count, start_vertex } => {
                let list = fan_list(&(start_vertex..start_vertex + vertex_count).collect::<Vec<_>>());
                let n = list.len() as u32;
                (list, DrawCall::Indexed { index_count: n, start_index: 0, base_vertex: 0 })
            }
            DrawCall::Instanced { vertex_count, instance_count, start_vertex, start_instance } => {
                let list = fan_list(&(start_vertex..start_vertex + vertex_count).collect::<Vec<_>>());
                let n = list.len() as u32;
                (list, DrawCall::IndexedInstanced { index_count: n, instance_count, start_index: 0, base_vertex: 0, start_instance })
            }
            DrawCall::Indexed { index_count, start_index, base_vertex } => {
                let list = fan_list(&self.read_indices(st, start_index, index_count)?);
                let n = list.len() as u32;
                (list, DrawCall::Indexed { index_count: n, start_index: 0, base_vertex })
            }
            DrawCall::IndexedInstanced { index_count, instance_count, start_index, base_vertex, start_instance } => {
                let list = fan_list(&self.read_indices(st, start_index, index_count)?);
                let n = list.len() as u32;
                (list, DrawCall::IndexedInstanced { index_count: n, instance_count, start_index: 0, base_vertex, start_instance })
            }
        };
        if indices.is_empty() {
            return Ok((call, None));
        }
        let bytes: Vec<u8> = indices.iter().flat_map(|i| i.to_le_bytes()).collect();
        let size = bytes.len() as u32;
        let buf = match &self.fan_buffer {
            Some((b, cap)) if *cap >= size => b.clone(),
            _ => {
                let cap = size.next_power_of_two().max(4096);
                let desc = D3D11_BUFFER_DESC { ByteWidth: cap, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_INDEX_BUFFER.0 as u32, ..Default::default() };
                let mut b = None;
                // SAFETY: complete descriptor.
                unsafe { self.device.CreateBuffer(&desc, None, Some(&mut b)) }.map_err(|e| err("fan index buffer", e))?;
                let b = b.unwrap();
                self.fan_buffer = Some((b.clone(), cap));
                b
            }
        };
        let bx = D3D11_BOX { left: 0, right: size, top: 0, bottom: 1, front: 0, back: 1 };
        // SAFETY: `bytes` holds `size` bytes.
        unsafe { self.ctx.UpdateSubresource(&buf, 0, Some(&bx), bytes.as_ptr() as *const _, size, size) };
        Ok((call, Some(buf)))
    }

    /// `count` indices from `start` of the bound index buffer (read back from the host).
    fn read_indices(&mut self, st: &PipelineState, start: u32, count: u32) -> HostResult<Vec<u32>> {
        let wide = st.index_format == 77;
        let size = if wide { 4 } else { 2 };
        let hs = self.surface(st.index_buffer)?;
        let res = hs.res.clone();
        let begin = st.index_offset as u64 + start as u64 * size;
        let end = (begin + count as u64 * size).min(hs.width as u64);
        if begin >= end {
            return Ok(Vec::new());
        }
        let staging = self.staging_for(st.index_buffer, 0)?;
        let bx = D3D11_BOX { left: begin as u32, right: end as u32, top: 0, bottom: 1, front: 0, back: 1 };
        let mut m = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: the box lies inside the buffer; the staging copy has its size.
        let data = unsafe {
            self.ctx.CopySubresourceRegion(&staging, 0, begin as u32, 0, 0, &res, 0, Some(&bx));
            self.ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut m)).map_err(|e| err("map indices", e))?;
            let data = std::slice::from_raw_parts((m.pData as *const u8).add(begin as usize), (end - begin) as usize).to_vec();
            self.ctx.Unmap(&staging, 0);
            data
        };
        Ok(if wide {
            data.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
        } else {
            data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]) as u32).collect()
        })
    }
}

fn topology(t: u32) -> D3D_PRIMITIVE_TOPOLOGY {
    D3D_PRIMITIVE_TOPOLOGY(match t {
        1 => 4,  // triangle list
        2 => 1,  // point list
        3 => 2,  // line list
        4 => 3,  // line strip
        5 => 5,  // triangle strip
        7 => 10, // line list adj
        8 => 11, // line strip adj
        9 => 12, // triangle list adj
        10 => 13, // triangle strip adj
        _ => 0,
    })
}

impl Renderer for D3d11Renderer {
    fn description(&self) -> String {
        self.description.clone()
    }

    fn format_caps(&self, svga: u32) -> u32 {
        if svga == format::BUFFER {
            return dxfmt::SUPPORTED | dxfmt::DX_VERTEX_BUFFER;
        }
        let Some(d) = format::to_dxgi(svga) else { return 0 };
        let d = host_format(d);
        // A typeless format can do what its typed views can.
        let s = if format::typeless(d) == d {
            (1..=115).filter(|&f| format::typeless(f) == d).fold(self.support(d), |acc, f| acc | self.support(f))
        } else {
            self.support(d)
        };
        if s == 0 {
            return 0;
        }
        let has = |f: D3D11_FORMAT_SUPPORT| s & f.0 as u32 != 0;
        let mut caps = dxfmt::SUPPORTED;
        for (f, c) in [
            (D3D11_FORMAT_SUPPORT_SHADER_SAMPLE, dxfmt::SHADER_SAMPLE),
            (D3D11_FORMAT_SUPPORT_RENDER_TARGET, dxfmt::COLOR_RENDERTARGET),
            (D3D11_FORMAT_SUPPORT_DEPTH_STENCIL, dxfmt::DEPTH_RENDERTARGET),
            (D3D11_FORMAT_SUPPORT_BLENDABLE, dxfmt::BLENDABLE),
            (D3D11_FORMAT_SUPPORT_MIP, dxfmt::MIPS),
            (D3D11_FORMAT_SUPPORT_TEXTURE2D, dxfmt::ARRAY),
            (D3D11_FORMAT_SUPPORT_TEXTURE3D, dxfmt::VOLUME),
            (D3D11_FORMAT_SUPPORT_IA_VERTEX_BUFFER, dxfmt::DX_VERTEX_BUFFER),
        ] {
            if has(f) {
                caps |= c;
            }
        }
        caps
    }

    fn create_surface(&mut self, sid: u32, s: &Surface) -> HostResult {
        self.destroy_surface(sid);
        let dim = s.dimension();
        let usage = D3D11_USAGE_DEFAULT;
        let (res, format, bind): (ID3D11Resource, u32, u32) = if dim == Dimension::Buffer {
            let mut bind = 0;
            for (flag, b) in [
                (sf::BIND_VERTEX_BUFFER | sf::HINT_VERTEXBUFFER, D3D11_BIND_VERTEX_BUFFER),
                (sf::BIND_INDEX_BUFFER | sf::HINT_INDEXBUFFER, D3D11_BIND_INDEX_BUFFER),
                (sf::BIND_SHADER_RESOURCE, D3D11_BIND_SHADER_RESOURCE),
                (sf::BIND_STREAM_OUTPUT, D3D11_BIND_STREAM_OUTPUT),
            ] {
                if s.flags & flag != 0 {
                    bind |= b.0 as u32;
                }
            }
            if bind == 0 {
                // Constant-only buffers are read through copies (see module docs).
                bind = D3D11_BIND_VERTEX_BUFFER.0 as u32;
            }
            let desc = D3D11_BUFFER_DESC { ByteWidth: s.width, Usage: usage, BindFlags: bind, ..Default::default() };
            let mut b = None;
            // SAFETY: complete descriptor.
            unsafe { self.device.CreateBuffer(&desc, None, Some(&mut b)) }.map_err(|e| err("buffer", e))?;
            (b.unwrap().cast().unwrap(), dxgi::UNKNOWN, bind)
        } else {
            let typed = format::to_dxgi(s.format).map(host_format).ok_or_else(|| format!("surface format {} not supported by the host", s.format))?;
            let support = self.family_support(typed);
            let has = |f: D3D11_FORMAT_SUPPORT| support & f.0 as u32 != 0;
            let mut bind = 0;
            if s.flags & (sf::BIND_SHADER_RESOURCE | sf::HINT_TEXTURE) != 0 && (has(D3D11_FORMAT_SUPPORT_SHADER_SAMPLE) || has(D3D11_FORMAT_SUPPORT_SHADER_LOAD)) {
                bind |= D3D11_BIND_SHADER_RESOURCE.0 as u32;
            }
            if s.flags & (sf::BIND_RENDER_TARGET | sf::HINT_RENDERTARGET) != 0 && has(D3D11_FORMAT_SUPPORT_RENDER_TARGET) {
                bind |= D3D11_BIND_RENDER_TARGET.0 as u32;
            }
            if s.flags & (sf::BIND_DEPTH_STENCIL | sf::HINT_DEPTHSTENCIL) != 0 && has(D3D11_FORMAT_SUPPORT_DEPTH_STENCIL) {
                bind |= D3D11_BIND_DEPTH_STENCIL.0 as u32;
            }
            // Depth formats as texture need the typeless family; so do views
            // in another format of the family.
            let format = if bind != 0 { format::typeless(typed) } else { typed };
            let mut misc = 0;
            if s.is_cube() && dim == Dimension::Tex2D && s.width == s.height {
                misc |= D3D11_RESOURCE_MISC_TEXTURECUBE.0 as u32;
            }
            let autogen = D3D11_BIND_SHADER_RESOURCE.0 as u32 | D3D11_BIND_RENDER_TARGET.0 as u32;
            if bind & autogen == autogen && s.mip_levels > 1 && has(D3D11_FORMAT_SUPPORT_MIP_AUTOGEN) {
                misc |= D3D11_RESOURCE_MISC_GENERATE_MIPS.0 as u32;
            }
            let samples = if s.flags & sf::MULTISAMPLE != 0 { s.samples } else { 1 };
            // SAFETY: complete descriptors; out-pointers to locals.
            let res: ID3D11Resource = unsafe {
                match dim {
                    Dimension::Tex1D => {
                        let desc = D3D11_TEXTURE1D_DESC {
                            Width: s.width,
                            MipLevels: s.mip_levels,
                            ArraySize: s.slices,
                            Format: fmt(format),
                            Usage: usage,
                            BindFlags: bind,
                            CPUAccessFlags: 0,
                            MiscFlags: misc,
                        };
                        let mut t = None;
                        self.device.CreateTexture1D(&desc, None, Some(&mut t)).map_err(|e| err("1D texture", e))?;
                        t.unwrap().cast().unwrap()
                    }
                    Dimension::Tex3D => {
                        let desc = D3D11_TEXTURE3D_DESC {
                            Width: s.width,
                            Height: s.height,
                            Depth: s.depth,
                            MipLevels: s.mip_levels,
                            Format: fmt(format),
                            Usage: usage,
                            BindFlags: bind,
                            CPUAccessFlags: 0,
                            MiscFlags: misc,
                        };
                        let mut t = None;
                        self.device.CreateTexture3D(&desc, None, Some(&mut t)).map_err(|e| err("3D texture", e))?;
                        t.unwrap().cast().unwrap()
                    }
                    _ => {
                        let desc = D3D11_TEXTURE2D_DESC {
                            Width: s.width,
                            Height: s.height,
                            MipLevels: s.mip_levels,
                            ArraySize: s.slices,
                            Format: fmt(format),
                            SampleDesc: DXGI_SAMPLE_DESC { Count: samples, Quality: 0 },
                            Usage: usage,
                            BindFlags: bind,
                            CPUAccessFlags: 0,
                            MiscFlags: misc,
                        };
                        let mut t = None;
                        self.device.CreateTexture2D(&desc, None, Some(&mut t)).map_err(|e| err("2D texture", e))?;
                        t.unwrap().cast().unwrap()
                    }
                }
            };
            (res, format, bind)
        };
        // Typeless depth surfaces (R24G8 and friends) count by their bind flag.
        let depth_format = format::is_depth(format::to_dxgi(s.format).unwrap_or(0)) || bind & D3D11_BIND_DEPTH_STENCIL.0 as u32 != 0;
        self.surfaces.insert(
            sid,
            HostSurface {
                res,
                dim,
                format,
                width: s.width,
                height: s.height,
                depth: s.depth,
                slices: s.slices,
                cube: s.is_cube(),
                multisampled: s.flags & sf::MULTISAMPLE != 0 && s.samples > 1,
                depth_format,
                bind,
            },
        );
        Ok(())
    }

    fn destroy_surface(&mut self, sid: u32) {
        self.surfaces.remove(&sid);
    }

    fn upload(&mut self, sid: u32, s: &Surface, sub: u32, b: &Box3, data: &[u8]) -> HostResult {
        let hs = self.surface(sid)?;
        if hs.multisampled {
            return Err("upload to a multisampled surface".into());
        }
        let (row, slice) = s.packed_pitches(b);
        if !hs.is_depth() {
            let bx = Self::d3d_box(hs, b);
            // SAFETY: `data` holds the packed box (checked by the core).
            unsafe { self.ctx.UpdateSubresource(&hs.res, sub, Some(&bx), data.as_ptr() as *const _, row, slice) };
            return Ok(());
        }
        // Depth/stencil resources take whole-subresource copies only.
        let res = hs.res.clone();
        let staging = self.staging_for(sid, s.level(sub))?;
        // SAFETY: same shape (one subresource).
        unsafe { self.ctx.CopySubresourceRegion(&staging, 0, 0, 0, 0, &res, sub, None) };
        self.with_mapped(sid, s, sub, b, D3D11_MAP_READ_WRITE, |p, r, z| {
            let src = &data[z * slice as usize + r * row as usize..][..row as usize];
            // SAFETY: the mapped row has room for the box row.
            unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), p, src.len()) };
        })?;
        // SAFETY: same shape (one subresource).
        unsafe { self.ctx.CopySubresourceRegion(&res, sub, 0, 0, 0, &staging, 0, None) };
        Ok(())
    }

    fn readback(&mut self, sid: u32, s: &Surface, sub: u32, b: &Box3, out: &mut [u8]) -> HostResult {
        let hs = self.surface(sid)?;
        if hs.multisampled {
            return Err("readback of a multisampled surface".into());
        }
        let res = hs.res.clone();
        let whole = hs.is_depth();
        let bx = Self::d3d_box(hs, b);
        let staging = self.staging_for(sid, s.level(sub))?;
        // SAFETY: the box lies inside the subresource; the staging copy has its shape.
        unsafe {
            if whole {
                self.ctx.CopySubresourceRegion(&staging, 0, 0, 0, 0, &res, sub, None);
            } else {
                self.ctx.CopySubresourceRegion(&staging, 0, bx.left, bx.top, bx.front, &res, sub, Some(&bx));
            }
        }
        let (row, slice) = s.packed_pitches(b);
        self.with_mapped(sid, s, sub, b, D3D11_MAP_READ, |p, r, z| {
            let dst = &mut out[z * slice as usize + r * row as usize..][..row as usize];
            // SAFETY: the mapped row holds the box row.
            unsafe { std::ptr::copy_nonoverlapping(p, dst.as_mut_ptr(), dst.len()) };
        })?;
        Ok(())
    }

    fn copy_region(&mut self, dst: u32, dst_sub: u32, at: (u32, u32, u32), src: u32, src_sub: u32, b: &Box3) -> HostResult {
        let (d, s) = (self.surface(dst)?, self.surface(src)?);
        let bx = Self::d3d_box(s, b);
        let whole = d.is_depth() || s.is_depth() || d.multisampled || s.multisampled;
        // SAFETY: boxes checked by the core.
        unsafe {
            if whole {
                self.ctx.CopySubresourceRegion(&d.res, dst_sub, 0, 0, 0, &s.res, src_sub, None);
            } else {
                self.ctx.CopySubresourceRegion(&d.res, dst_sub, at.0, at.1, at.2, &s.res, src_sub, Some(&bx));
            }
        }
        Ok(())
    }

    fn define(&mut self, cid: u32, id: u32, obj: DxObject<'_>) -> HostResult {
        self.destroy(cid, obj.kind(), id);
        match obj {
            DxObject::RenderTargetView(v) => {
                let view = self.create_view(ObjectKind::RenderTargetView, v)?.cast().unwrap();
                self.context(cid).rtvs.insert(id, view);
            }
            DxObject::DepthStencilView(v) => {
                let view = self.create_view(ObjectKind::DepthStencilView, v)?.cast().unwrap();
                self.context(cid).dsvs.insert(id, view);
            }
            DxObject::ShaderResourceView(v) => {
                let view = self.create_view(ObjectKind::ShaderResourceView, v)?.cast().unwrap();
                self.context(cid).srvs.insert(id, view);
            }
            DxObject::ElementLayout(l) => {
                self.context(cid).layouts.insert(id, l.to_vec());
            }
            DxObject::Blend(d) => {
                let s = self.blend_state(d)?;
                self.context(cid).blends.insert(id, s);
            }
            DxObject::DepthStencil(d) => {
                let s = self.depth_stencil_state(d)?;
                self.context(cid).depth_stencils.insert(id, s);
            }
            DxObject::Rasterizer(d) => {
                let s = self.rasterizer_state(d)?;
                self.context(cid).rasterizers.insert(id, s);
            }
            DxObject::Sampler(d) => {
                let s = self.sampler_state(d)?;
                self.context(cid).samplers.insert(id, s);
            }
            DxObject::Shader { stage, dxbc } => {
                let s = self.shader(stage, dxbc)?;
                self.context(cid).shaders.insert(id, s);
            }
        }
        Ok(())
    }

    fn destroy(&mut self, cid: u32, kind: ObjectKind, id: u32) {
        let Some(c) = self.contexts.get_mut(&cid) else { return };
        match kind {
            ObjectKind::RenderTargetView => drop(c.rtvs.remove(&id)),
            ObjectKind::DepthStencilView => drop(c.dsvs.remove(&id)),
            ObjectKind::ShaderResourceView => drop(c.srvs.remove(&id)),
            ObjectKind::ElementLayout => {
                c.layouts.remove(&id);
                c.input_layouts.retain(|(l, _), _| *l != id);
            }
            ObjectKind::Blend => drop(c.blends.remove(&id)),
            ObjectKind::DepthStencil => drop(c.depth_stencils.remove(&id)),
            ObjectKind::Rasterizer => drop(c.rasterizers.remove(&id)),
            ObjectKind::Sampler => drop(c.samplers.remove(&id)),
            ObjectKind::Shader => {
                c.shaders.remove(&id);
                c.input_layouts.retain(|(_, vs), _| *vs != id);
            }
        }
    }

    fn destroy_context(&mut self, cid: u32) {
        self.contexts.remove(&cid);
    }

    fn clear_render_target(&mut self, cid: u32, view: u32, rgba: [f32; 4]) -> HostResult {
        let v = self.context(cid).rtvs.get(&view).cloned().ok_or_else(|| format!("render target view {view} not defined"))?;
        // SAFETY: valid view.
        unsafe { self.ctx.ClearRenderTargetView(&v, &rgba) };
        Ok(())
    }

    fn clear_depth_stencil(&mut self, cid: u32, view: u32, flags: u32, depth: f32, stencil: u8) -> HostResult {
        let v = self.context(cid).dsvs.get(&view).cloned().ok_or_else(|| format!("depth/stencil view {view} not defined"))?;
        // SAFETY: valid view; D3D11_CLEAR_DEPTH = 1, D3D11_CLEAR_STENCIL = 2.
        unsafe { self.ctx.ClearDepthStencilView(&v, flags, depth, stencil) };
        Ok(())
    }

    fn generate_mips(&mut self, cid: u32, view: u32) -> HostResult {
        let v = self.context(cid).srvs.get(&view).cloned().ok_or_else(|| format!("shader resource view {view} not defined"))?;
        // SAFETY: valid view (without GENERATE_MIPS the runtime ignores the call).
        unsafe { self.ctx.GenerateMips(&v) };
        Ok(())
    }

    fn draw(&mut self, cid: u32, st: &PipelineState, call: DrawCall) -> HostResult {
        // D3D11 has no triangle fans: draw them as indexed triangle lists.
        let (call, fan_indices) = if st.topology == TRIANGLEFAN { self.fan_to_list(st, call)? } else { (call, None) };
        let vs_id = st.shaders[shader_type::VS as usize - 1];
        let il = self.input_layout(cid, st.input_layout, vs_id)?;

        // Vertex buffers up to the last bound slot (feature level 10 has 16) and the index buffer
        let bound = &st.vertex_buffers[..st.vertex_buffers.iter().rposition(|v| v.sid != INVALID_ID).map_or(0, |i| i + 1)];
        let vbs: Vec<Option<ID3D11Buffer>> = bound.iter().map(|v| self.surfaces.get(&v.sid).and_then(|s| s.res.cast::<ID3D11Buffer>().ok())).collect();
        let strides: Vec<u32> = bound.iter().map(|v| v.stride).collect();
        let offsets: Vec<u32> = bound.iter().map(|v| v.offset).collect();
        let (ib, index_format, index_offset) = match fan_indices {
            Some(ib) => (Some(ib), DXGI_FORMAT_R32_UINT, 0),
            None => (
                self.surfaces.get(&st.index_buffer).and_then(|s| s.res.cast::<ID3D11Buffer>().ok()),
                if st.index_format == 77 { DXGI_FORMAT_R32_UINT } else { DXGI_FORMAT_R16_UINT },
                st.index_offset,
            ),
        };
        let topology = if st.topology == TRIANGLEFAN { D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST } else { topology(st.topology) };

        // Constant buffers of the bound stages
        let mut cbs: Vec<Vec<Option<ID3D11Buffer>>> = Vec::new();
        for stage in 0..3 {
            let mut slots = vec![None; CB_SLOTS];
            if st.shaders[stage] != INVALID_ID {
                for (slot, cb) in st.constant_buffers[stage].iter().take(CB_SLOTS).enumerate() {
                    if cb.sid != INVALID_ID {
                        slots[slot] = self.constant_buffer(stage, slot, cb.sid, cb.offset, cb.size)?;
                    }
                }
            }
            cbs.push(slots);
        }

        let c = self.contexts.entry(cid).or_default();
        let get_srvs = |stage: usize| -> Vec<Option<ID3D11ShaderResourceView>> {
            let ids = &st.shader_resources[stage];
            let n = ids.iter().rposition(|&v| v != INVALID_ID).map_or(0, |i| i + 1);
            ids[..n].iter().map(|v| c.srvs.get(v).cloned()).collect()
        };
        let get_samplers = |stage: usize| -> Vec<Option<ID3D11SamplerState>> {
            let ids = &st.samplers[stage];
            let n = ids.iter().rposition(|&v| v != INVALID_ID).map_or(0, |i| i + 1);
            ids[..n].iter().map(|v| c.samplers.get(v).cloned()).collect()
        };
        let (vs, ps, gs) = (c.shaders.get(&vs_id), c.shaders.get(&st.shaders[1]), c.shaders.get(&st.shaders[2]));
        let vs = match vs {
            Some(Shader::Vs(s, _)) => Some(s.clone()),
            _ => None,
        };
        let ps = match ps {
            Some(Shader::Ps(s)) => Some(s.clone()),
            _ => None,
        };
        let gs = match gs {
            Some(Shader::Gs(s)) => Some(s.clone()),
            _ => None,
        };
        let rtv_count = st.render_targets.iter().rposition(|&v| v != INVALID_ID).map_or(0, |i| i + 1);
        let rtvs: Vec<Option<ID3D11RenderTargetView>> = st.render_targets[..rtv_count].iter().map(|v| c.rtvs.get(v).cloned()).collect();
        let dsv = c.dsvs.get(&st.depth_stencil_view).cloned();
        let blend = c.blends.get(&st.blend).cloned();
        let ds = c.depth_stencils.get(&st.depth_stencil).cloned();
        let rs = c.rasterizers.get(&st.rasterizer).cloned();
        let viewports: Vec<D3D11_VIEWPORT> = st
            .viewports
            .iter()
            .map(|v| D3D11_VIEWPORT { TopLeftX: v[0], TopLeftY: v[1], Width: v[2], Height: v[3], MinDepth: v[4], MaxDepth: v[5] })
            .collect();
        let scissors: Vec<RECT> = st.scissors.iter().map(|r| RECT { left: r[0], top: r[1], right: r[2], bottom: r[3] }).collect();
        let srvs = [get_srvs(0), get_srvs(1), get_srvs(2)];
        let samplers = [get_samplers(0), get_samplers(1), get_samplers(2)];

        let ctx = &self.ctx;
        // SAFETY: all objects are alive for the duration of the calls.
        unsafe {
            ctx.ClearState();
            ctx.IASetInputLayout(il.as_ref());
            if !vbs.is_empty() {
                ctx.IASetVertexBuffers(0, vbs.len() as u32, Some(vbs.as_ptr()), Some(strides.as_ptr()), Some(offsets.as_ptr()));
            }
            ctx.IASetIndexBuffer(ib.as_ref(), index_format, index_offset);
            ctx.IASetPrimitiveTopology(topology);
            ctx.VSSetShader(vs.as_ref(), None);
            ctx.PSSetShader(ps.as_ref(), None);
            ctx.GSSetShader(gs.as_ref(), None);
            ctx.VSSetConstantBuffers(0, Some(&cbs[0]));
            ctx.PSSetConstantBuffers(0, Some(&cbs[1]));
            ctx.GSSetConstantBuffers(0, Some(&cbs[2]));
            if !srvs[0].is_empty() {
                ctx.VSSetShaderResources(0, Some(&srvs[0]));
            }
            if !srvs[1].is_empty() {
                ctx.PSSetShaderResources(0, Some(&srvs[1]));
            }
            if !srvs[2].is_empty() {
                ctx.GSSetShaderResources(0, Some(&srvs[2]));
            }
            if !samplers[0].is_empty() {
                ctx.VSSetSamplers(0, Some(&samplers[0]));
            }
            if !samplers[1].is_empty() {
                ctx.PSSetSamplers(0, Some(&samplers[1]));
            }
            if !samplers[2].is_empty() {
                ctx.GSSetSamplers(0, Some(&samplers[2]));
            }
            ctx.OMSetRenderTargets(Some(&rtvs), dsv.as_ref());
            ctx.OMSetBlendState(blend.as_ref(), Some(&st.blend_factor), st.sample_mask);
            ctx.OMSetDepthStencilState(ds.as_ref(), st.stencil_ref);
            ctx.RSSetState(rs.as_ref());
            if !viewports.is_empty() {
                ctx.RSSetViewports(Some(&viewports));
            }
            if !scissors.is_empty() {
                ctx.RSSetScissorRects(Some(&scissors));
            }
            match call {
                DrawCall::Draw { vertex_count, start_vertex } => ctx.Draw(vertex_count, start_vertex),
                DrawCall::Indexed { index_count, start_index, base_vertex } => ctx.DrawIndexed(index_count, start_index, base_vertex),
                DrawCall::Instanced { vertex_count, instance_count, start_vertex, start_instance } => {
                    ctx.DrawInstanced(vertex_count, instance_count, start_vertex, start_instance)
                }
                DrawCall::IndexedInstanced { index_count, instance_count, start_index, base_vertex, start_instance } => {
                    ctx.DrawIndexedInstanced(index_count, instance_count, start_index, base_vertex, start_instance)
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self) {
        // SAFETY: plain call.
        unsafe { self.ctx.Flush() };
        self.print_debug_messages();
    }

    fn present_surface(&mut self, sid: u32, width: u32, height: u32, (x, y, w, h): (u32, u32, u32, u32)) -> HostResult<SharedTexture> {
        let hs = self.surface(sid)?;
        if hs.dim != Dimension::Tex2D || hs.multisampled || format::typeless(hs.format) != dxgi::B8G8R8A8_TYPELESS {
            return Err("surface cannot be copied to the display texture".into());
        }
        let src = hs.res.clone();
        let (sw, sh) = (hs.width, hs.height);
        let (x1, y1) = ((x + w).min(width).min(sw), (y + h).min(height).min(sh));
        self.update_display(width, height, |ctx, tex| {
            if x1 > x && y1 > y {
                let bx = D3D11_BOX { left: x, top: y, front: 0, right: x1, bottom: y1, back: 1 };
                // SAFETY: the box lies inside both textures (same format family).
                unsafe { ctx.CopySubresourceRegion(tex, 0, x, y, 0, &src, 0, Some(&bx)) };
            }
        })
    }

    fn present_pixels(&mut self, width: u32, height: u32, (x, y, w, h): (u32, u32, u32, u32), rgba: &[u8]) -> HostResult<SharedTexture> {
        if x + w > width || y + h > height || rgba.len() < (w * h * 4) as usize {
            return Err("pixels outside the display texture".into());
        }
        let bgra: Vec<u8> = rgba.chunks_exact(4).flat_map(|p| [p[2], p[1], p[0], 255]).collect();
        self.update_display(width, height, |ctx, tex| {
            if w > 0 && h > 0 {
                let bx = D3D11_BOX { left: x, top: y, front: 0, right: x + w, bottom: y + h, back: 1 };
                // SAFETY: `bgra` holds `w`×`h` pixels.
                unsafe { ctx.UpdateSubresource(tex, 0, Some(&bx), bgra.as_ptr() as *const _, w * 4, 0) };
            }
        })
    }
}
