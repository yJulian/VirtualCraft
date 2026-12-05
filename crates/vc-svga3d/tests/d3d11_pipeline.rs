//! End-to-end: a guest-style SVGA3D command stream renders a triangle with
//! Direct3D 11 (hardware or WARP), and the pixels arrive in guest memory.
//!
//! The "guest" shaders are SM4 token streams taken from fxc output, with
//! the SVGA signature block appended, exactly as Mesa's VGPU10 backend
//! hands them to the device.

#![cfg(windows)]

use vc_svga3d::mem::VecMem;
use vc_svga3d::proto::{cmd, shader_type, surface_flags as sf, INVALID_ID};
use vc_svga3d::{dxbc, GuestMem, Svga3d};
use windows::core::{s, PCSTR};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::{ID3DBlob, ID3DInclude};

const PAGE: u64 = 4096;
const CID: u32 = 1;

fn compile(src: &str, target: PCSTR) -> Vec<u8> {
    let mut code: Option<ID3DBlob> = None;
    let mut errors: Option<ID3DBlob> = None;
    // SAFETY: valid source buffer and out-pointers.
    let r = unsafe {
        D3DCompile(src.as_ptr() as *const _, src.len(), PCSTR::null(), None, None::<&ID3DInclude>, s!("main"), target, 0, 0, &mut code, Some(&mut errors))
    };
    if let Err(e) = r {
        let msg = errors.map(|b| unsafe { String::from_utf8_lossy(std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize())).into_owned() });
        panic!("fxc failed: {e} {msg:?}");
    }
    let b = code.unwrap();
    // SAFETY: blob memory is valid while `b` lives.
    unsafe { std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize()).to_vec() }
}

/// A chunk of a DXBC container.
fn chunk(dxbc: &[u8], tag: &[u8; 4]) -> Vec<u8> {
    let u32_at = |o: usize| u32::from_le_bytes(dxbc[o..o + 4].try_into().unwrap()) as usize;
    let count = u32_at(28);
    for i in 0..count {
        let off = u32_at(32 + i * 4);
        if &dxbc[off..off + 4] == tag {
            return dxbc[off + 8..off + 8 + u32_at(off + 4)].to_vec();
        }
    }
    panic!("no {} chunk", String::from_utf8_lossy(tag));
}

/// The SHDR chunk (token stream) of a DXBC container.
fn shdr(dxbc: &[u8]) -> Vec<u8> {
    chunk(dxbc, b"SHDR")
}

/// (register, system value, mask, read/write mask) of a signature chunk.
fn signature(dxbc: &[u8], tag: &[u8; 4]) -> Vec<(u32, u32, u8, u8)> {
    let c = chunk(dxbc, tag);
    let u32_at = |o: usize| u32::from_le_bytes(c[o..o + 4].try_into().unwrap());
    (0..u32_at(0) as usize)
        .map(|i| {
            let e = 8 + i * 24;
            (u32_at(e + 16), u32_at(e + 8), c[e + 20], c[e + 21])
        })
        .collect()
}

/// Mesa sends no signature block: the device derives the signatures from
/// the declarations, matching what fxc puts into ISGN/OSGN.
#[test]
fn signatures_from_declarations_match_fxc() {
    let vs = "struct O { float4 pos : SV_Position; float4 a : TEXCOORD0; float4 b : TEXCOORD1; };
              O main(float4 p : P0, float4 c : C1, uint id : SV_VertexID) { O o; o.pos = p; o.a = c * id; o.b = c; return o; }";
    let ps = "float4 main(float4 pos : SV_Position, float4 a : TEXCOORD0, float4 b : TEXCOORD1, bool front : SV_IsFrontFace,
              out float4 c1 : SV_Target1, out float d : SV_Depth) : SV_Target0 { c1 = b; d = pos.z; return front ? a : b; }";
    for (src, target, ty) in [(vs, s!("vs_4_0"), shader_type::VS), (ps, s!("ps_4_0"), shader_type::PS)] {
        let fxc = compile(src, target);
        let ours = dxbc::from_vgpu10(ty, &shdr(&fxc)).unwrap();
        let used = |v: Vec<(u32, u32, u8, u8)>| v.into_iter().map(|(r, s, _, rw)| (r, s, rw)).collect::<Vec<_>>();
        let written = |v: Vec<(u32, u32, u8, u8)>| v.into_iter().map(|(r, s, m, _)| (r, s, m)).collect::<Vec<_>>();
        // Inputs: the declared (used) components; outputs: the full mask.
        assert_eq!(used(signature(&ours, b"ISGN")), used(signature(&fxc, b"ISGN")), "inputs of {src}");
        assert_eq!(written(signature(&ours, b"OSGN")), written(signature(&fxc, b"OSGN")), "outputs of {src}");
    }
}

/// Tokens followed by an SVGA signature block: entries are
/// (register, semantic name, mask).
fn guest_shader(tokens: &[u8], inputs: &[(u32, u32, u32)], outputs: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut v = tokens.to_vec();
    for w in [0x08a9_2d12, inputs.len() as u32, outputs.len() as u32, 0] {
        v.extend_from_slice(&w.to_le_bytes());
    }
    for &(reg, name, mask) in inputs.iter().chain(outputs) {
        for w in [reg, name, mask, 3, 0] {
            v.extend_from_slice(&w.to_le_bytes());
        }
    }
    v
}

/// Opens a shared display texture by name on a new device and reads it (BGRA).
fn read_shared(name: &str, w: u32, h: u32) -> Vec<u8> {
    use windows::core::{Interface, HSTRING};
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0};
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dxgi::{IDXGIKeyedMutex, DXGI_SHARED_RESOURCE_READ};
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};

    let (mut device, mut ctx) = (None, None);
    // SAFETY: plain D3D11 calls with out-pointers to locals.
    unsafe {
        D3D11CreateDevice(None, D3D_DRIVER_TYPE_HARDWARE, HMODULE::default(), D3D11_CREATE_DEVICE_FLAG(0), Some(&[D3D_FEATURE_LEVEL_11_0]), D3D11_SDK_VERSION, Some(&mut device), None, Some(&mut ctx))
            .unwrap();
        let (device, ctx): (ID3D11Device, ID3D11DeviceContext) = (device.unwrap(), ctx.unwrap());
        let device1: ID3D11Device1 = device.cast().unwrap();
        let tex: ID3D11Texture2D = device1.OpenSharedResourceByName(&HSTRING::from(name), DXGI_SHARED_RESOURCE_READ.0).expect("open shared texture");
        let mutex: IDXGIKeyedMutex = tex.cast().unwrap();
        let desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut staging = None;
        device.CreateTexture2D(&desc, None, Some(&mut staging)).unwrap();
        let staging = staging.unwrap();
        mutex.AcquireSync(0, 1000).unwrap();
        ctx.CopyResource(&staging, &tex);
        mutex.ReleaseSync(0).unwrap();
        let mut m = D3D11_MAPPED_SUBRESOURCE::default();
        ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut m)).unwrap();
        let mut out = vec![0u8; (w * h * 4) as usize];
        for y in 0..h as usize {
            let src = std::slice::from_raw_parts((m.pData as *const u8).add(y * m.RowPitch as usize), w as usize * 4);
            out[y * w as usize * 4..][..w as usize * 4].copy_from_slice(src);
        }
        ctx.Unmap(&staging, 0);
        out
    }
}

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

struct Guest {
    dev: Svga3d,
    mem: VecMem,
}

impl Guest {
    fn run(&mut self, id: u32, body: &[u32]) {
        if let Err(e) = self.dev.execute(id, &words(body), &self.mem, Some(CID)) {
            panic!("command {id} failed: {e}");
        }
    }

    fn run_bytes(&mut self, id: u32, body: &[u8]) {
        if let Err(e) = self.dev.execute(id, body, &self.mem, Some(CID)) {
            panic!("command {id} failed: {e}");
        }
    }

    /// A MOB over `pages` contiguous pages starting at page `first`.
    fn mob(&mut self, id: u32, first: u64, size: u32) {
        self.run(cmd::DEFINE_GB_MOB64, &[id, 0, first as u32, (first >> 32) as u32, size]);
    }

    /// DEFINE_GB_SURFACE_V3 + BIND_GB_SURFACE.
    fn surface(&mut self, sid: u32, flags: u64, format: u32, (w, h): (u32, u32), mob: u32) {
        self.run(cmd::DEFINE_GB_SURFACE_V3, &[sid, flags as u32, (flags >> 32) as u32, format, 1, 0, 0, 0, 0, w, h, 1, 0]);
        self.run(cmd::BIND_GB_SURFACE, &[sid, mob]);
    }
}

/// Shaders of many sizes, so every way the last MD5 block can end is hit.
#[test]
fn checksum_matches_fxc() {
    let mut tails = std::collections::BTreeSet::new();
    // Instruction count and semantic name length vary the size in 4-byte steps.
    for (n, name) in (1..12).flat_map(|n| (1..9).map(move |l| (n, "P".repeat(l)))) {
        let body: String = (0..n).map(|i| format!("p = p * {i}.5 + p.yzwx;")).collect();
        let blob = compile(&format!("float4 main(float4 p : {name}) : SV_Position {{ {body} return p; }}"), s!("vs_4_0"));
        tails.insert((blob.len() - 20) % 64);
        assert_eq!(blob[4..20], dxbc::checksum(&blob), "DXBC checksum differs from fxc's ({} bytes)", blob.len());
    }
    assert!(tails.iter().any(|&t| t >= 56), "no shader ends its last block late: {tails:?}");
}

/// A textured full-screen quad: shader resource view, sampler and the
/// varyings between the stages, with shaders as Mesa sends them (tokens
/// only, signatures from the declarations).
#[test]
fn texture_sampling() {
    let renderer = match vc_svga3d::create_renderer() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipped: {e}");
            return;
        }
    };
    let mut g = Guest { dev: Svga3d::new(Some(renderer)), mem: VecMem::new(1 << 20) };
    let (rt, vb, tex) = (10, 11, 12);
    g.mob(1, 16, 64 * 64 * 4);
    g.mob(2, 32, 4096);
    g.mob(3, 33, 4096);
    g.mob(4, 34, 2 * 4096);
    // A quad as triangle fan (as Mesa draws them; D3D11 has no fans).
    let verts: [f32; 8] = [-1.0, -1.0, -1.0, 1.0, 1.0, 1.0, 1.0, -1.0];
    g.mem.write(32 * PAGE, &verts.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<_>>());
    // 2x2 R8G8B8A8_UNORM texture: red, green / blue, white (row 0 first).
    g.mem.write(33 * PAGE, &[255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255]);

    g.surface(rt, sf::BIND_RENDER_TARGET | sf::BIND_SHADER_RESOURCE, 141, (64, 64), 1);
    g.surface(vb, sf::BIND_VERTEX_BUFFER, 37, (32, 1), 2);
    g.surface(tex, sf::BIND_SHADER_RESOURCE, 68, (2, 2), 3);

    let vs = shdr(&compile(
        "struct O { float4 pos : SV_Position; float2 uv : TEXCOORD0; };
         O main(float2 p : ATTRIB0) { O o; o.pos = float4(p, 0, 1); o.uv = p * 0.5 + 0.5; return o; }",
        s!("vs_4_0"),
    ));
    let ps = shdr(&compile(
        "Texture2D t : register(t0); SamplerState s : register(s0);
         float4 main(float4 pos : SV_Position, float2 uv : TEXCOORD0) : SV_Target { return t.Sample(s, uv); }",
        s!("ps_4_0"),
    ));
    g.mem.write(34 * PAGE, &vs);
    g.mem.write(35 * PAGE, &ps);

    g.run(cmd::DX_DEFINE_CONTEXT, &[CID]);
    g.run(cmd::DX_DEFINE_SHADER, &[0, shader_type::VS, vs.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 0, 4, 0]);
    g.run(cmd::DX_DEFINE_SHADER, &[1, shader_type::PS, ps.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 1, 4, 4096]);
    g.run(cmd::DX_DEFINE_RENDERTARGET_VIEW, &[0, rt, 141, 3, 0, 0, 1]);
    // SRV 0: TEXTURE2D, mip 0, 1 mip level.
    g.run(cmd::DX_DEFINE_SHADERRESOURCE_VIEW, &[0, tex, 68, 3, 0, 0, 1, 1]);
    // Sampler 0: point filtering, clamp, LOD 0..1000.
    let mut sampler = vec![0u8; 44];
    sampler[8..11].copy_from_slice(&[3, 3, 3]);
    sampler[16] = 1;
    sampler[40..44].copy_from_slice(&1000.0f32.to_le_bytes());
    g.run_bytes(cmd::DX_DEFINE_SAMPLER_STATE, &sampler);
    g.run(cmd::DX_DEFINE_ELEMENTLAYOUT, &[0, 0, 0, 125, 0, 0, 0]);

    g.run(cmd::DX_SET_SHADER, &[0, shader_type::VS]);
    g.run(cmd::DX_SET_SHADER, &[1, shader_type::PS]);
    g.run(cmd::DX_SET_SHADER_RESOURCES, &[0, shader_type::PS, 0]);
    g.run(cmd::DX_SET_SAMPLERS, &[0, shader_type::PS, 0]);
    g.run(cmd::DX_SET_INPUT_LAYOUT, &[0]);
    g.run(cmd::DX_SET_VERTEX_BUFFERS, &[0, vb, 8, 0]);
    g.run(cmd::DX_SET_TOPOLOGY, &[6]);
    g.run(cmd::DX_SET_RENDERTARGETS, &[INVALID_ID, 0]);
    let vp = [0.0f32, 0.0, 64.0, 64.0, 0.0, 1.0];
    g.run(cmd::DX_SET_VIEWPORTS, &[0, vp[0].to_bits(), vp[1].to_bits(), vp[2].to_bits(), vp[3].to_bits(), vp[4].to_bits(), vp[5].to_bits()]);
    g.run(cmd::DX_DRAW, &[4, 0]);

    g.run(cmd::DEFINE_GB_SCREENTARGET, &[0, 64, 64, 0, 0, 1, 0]);
    g.run(cmd::BIND_GB_SCREENTARGET, &[0, rt, 0, 0]);
    let key = g.dev.primary().unwrap();
    let mut rgba = vec![0u8; 64 * 64 * 4];
    g.dev.read_rect(&key, &g.mem, (0, 0, 64, 64), &mut rgba);
    let px = |x: usize, y: usize| rgba[(y * 64 + x) * 4..][..4].to_vec();
    // Screen y grows downwards, uv.y upwards: the bottom row of the screen shows texel row 0.
    assert_eq!(px(8, 56), [255, 0, 0, 255], "bottom left: red");
    assert_eq!(px(56, 56), [0, 255, 0, 255], "bottom right: green");
    assert_eq!(px(8, 8), [0, 0, 255, 255], "top left: blue");
    assert_eq!(px(56, 8), [255, 255, 255, 255], "top right: white");
}

/// Positions from a constant buffer indexed by the vertex id, without vertex
/// buffers, and with the constant buffer declared immediately indexed although
/// it is indexed by a register (as Mesa declares them; GTK's quads do this).
#[test]
fn constant_buffer_indexed_by_vertex_id() {
    let renderer = match vc_svga3d::create_renderer() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipped: {e}");
            return;
        }
    };
    let mut g = Guest { dev: Svga3d::new(Some(renderer)), mem: VecMem::new(1 << 20) };
    let (rt, cb) = (10, 12);
    g.mob(1, 16, 64 * 64 * 4);
    g.mob(3, 33, 4096);
    g.mob(4, 34, 2 * 4096);
    let corners: [f32; 12] = [-1.0, -1.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, -1.0, 0.0, 1.0];
    g.mem.write(33 * PAGE, &corners.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<_>>());
    g.surface(rt, sf::BIND_RENDER_TARGET, 141, (64, 64), 1);
    g.surface(cb, sf::BIND_CONSTANT_BUFFER, 37, (48, 1), 3);

    let mut vs = shdr(&compile(
        "cbuffer c : register(b0) { float4 corners[3]; }; float4 main(uint id : SV_VertexID) : SV_Position { return corners[id]; }",
        s!("vs_4_0"),
    ));
    // Declare the constant buffer immediately indexed and the vertex id as
    // dcl_input_siv (fxc: dcl_input_sgv), as Mesa does.
    let (mut cb_found, mut sgv_found) = (false, false);
    for w in vs.chunks_exact_mut(4) {
        let t = u32::from_le_bytes(w.try_into().unwrap());
        if t & 0x7FF == 89 && (t >> 24) & 0x7F == 4 {
            w.copy_from_slice(&(t & !(1 << 11)).to_le_bytes());
            cb_found = true;
        }
        if t & 0x7FF == 96 && (t >> 24) & 0x7F == 4 {
            w.copy_from_slice(&((t & !0x7FF) | 97).to_le_bytes());
            sgv_found = true;
        }
    }
    assert!(cb_found && sgv_found, "no dcl_constantbuffer / dcl_input_sgv");
    let ps = shdr(&compile("float4 main() : SV_Target { return float4(0, 1, 0, 1); }", s!("ps_4_0")));
    g.mem.write(34 * PAGE, &vs);
    g.mem.write(35 * PAGE, &ps);

    g.run(cmd::DX_DEFINE_CONTEXT, &[CID]);
    g.run(cmd::DX_DEFINE_SHADER, &[0, shader_type::VS, vs.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 0, 4, 0]);
    g.run(cmd::DX_DEFINE_SHADER, &[1, shader_type::PS, ps.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 1, 4, 4096]);
    g.run(cmd::DX_DEFINE_RENDERTARGET_VIEW, &[0, rt, 141, 3, 0, 0, 1]);
    g.run(cmd::DX_SET_SHADER, &[0, shader_type::VS]);
    g.run(cmd::DX_SET_SHADER, &[1, shader_type::PS]);
    g.run(cmd::DX_SET_SINGLE_CONSTANT_BUFFER, &[0, shader_type::VS, cb, 0, 48]);
    g.run(cmd::DX_SET_TOPOLOGY, &[1]);
    g.run(cmd::DX_SET_RENDERTARGETS, &[INVALID_ID, 0]);
    let vp = [0.0f32, 0.0, 64.0, 64.0, 0.0, 1.0];
    g.run(cmd::DX_SET_VIEWPORTS, &[0, vp[0].to_bits(), vp[1].to_bits(), vp[2].to_bits(), vp[3].to_bits(), vp[4].to_bits(), vp[5].to_bits()]);
    g.run(cmd::DX_DRAW, &[3, 0]);
    g.run(cmd::READBACK_GB_SURFACE, &[rt]);
    let mut b = [0u8; 4];
    g.mem.read(16 * PAGE + (60 * 64 + 2) * 4, &mut b);
    assert_eq!(b, [0, 255, 0, 255], "triangle from constant buffer corners");
}

#[test]
fn triangle_reaches_guest_memory() {
    let renderer = match vc_svga3d::create_renderer() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipped: {e}");
            return;
        }
    };
    eprintln!("renderer: {}", renderer.description());
    let mut g = Guest { dev: Svga3d::new(Some(renderer)), mem: VecMem::new(1 << 20) };

    // Guest memory: render target at page 16 (64x64 BGRA = 4 pages), vertex
    // buffer at page 32, constant buffer at 33, shaders at 34/35, query at 40.
    let (rt, vb, cb) = (10, 11, 12);
    g.mob(1, 16, 64 * 64 * 4);
    g.mob(2, 32, 4096);
    g.mob(3, 33, 4096);
    g.mob(4, 34, 2 * 4096);
    g.mob(5, 40, 4096);
    let verts: [f32; 6] = [-1.0, -1.0, -1.0, 1.0, 1.0, -1.0];
    g.mem.write(32 * PAGE, &verts.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<_>>());
    let green: [f32; 4] = [0.0, 1.0, 0.0, 1.0];
    g.mem.write(33 * PAGE, &green.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<_>>());

    // B8G8R8A8_UNORM render target, vertex and constant buffers.
    g.surface(rt, sf::BIND_RENDER_TARGET | sf::BIND_SHADER_RESOURCE, 141, (64, 64), 1);
    g.surface(vb, sf::BIND_VERTEX_BUFFER, 37, (24, 1), 2);
    g.surface(cb, sf::BIND_CONSTANT_BUFFER, 37, (16, 1), 3);

    // Shaders, as a guest driver would put them into a MOB.
    let vs = shdr(&compile("float4 main(float2 p : ATTRIB0) : SV_Position { return float4(p, 0, 1); }", s!("vs_4_0")));
    let ps = shdr(&compile("cbuffer c : register(b0) { float4 color; }; float4 main() : SV_Target { return color; }", s!("ps_4_0")));
    // The vertex shader with a signature block, the pixel shader without (as Mesa sends it).
    let vs = guest_shader(&vs, &[(0, 0, 0x3)], &[(0, 1, 0xF)]);
    g.mem.write(34 * PAGE, &vs);
    g.mem.write(35 * PAGE, &ps);

    g.run(cmd::DX_DEFINE_CONTEXT, &[CID]);
    g.run(cmd::DX_DEFINE_SHADER, &[0, shader_type::VS, vs.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 0, 4, 0]);
    g.run(cmd::DX_DEFINE_SHADER, &[1, shader_type::PS, ps.len() as u32]);
    g.run(cmd::DX_BIND_SHADER, &[CID, 1, 4, 4096]);

    // RTV 0 on the render target (TEXTURE2D), cleared to blue.
    g.run(cmd::DX_DEFINE_RENDERTARGET_VIEW, &[0, rt, 141, 3, 0, 0, 1]);
    g.run(cmd::DX_CLEAR_RENDERTARGET_VIEW, &[0, 0, 0, 1.0f32.to_bits(), 1.0f32.to_bits()]);

    // Element layout: float2 position (R32G32_FLOAT) in register 0.
    g.run(cmd::DX_DEFINE_ELEMENTLAYOUT, &[0, 0, 0, 125, 0, 0, 0]);
    // Rasterizer: solid, no culling, depth clip.
    let mut rs = vec![0u8; 36];
    rs[4] = 3;
    rs[5] = 1;
    rs[20] = 1;
    rs[24..28].copy_from_slice(&1.0f32.to_le_bytes());
    g.run_bytes(cmd::DX_DEFINE_RASTERIZER_STATE, &rs);

    g.run(cmd::DX_SET_SHADER, &[0, shader_type::VS]);
    g.run(cmd::DX_SET_SHADER, &[1, shader_type::PS]);
    g.run(cmd::DX_SET_SINGLE_CONSTANT_BUFFER, &[0, shader_type::PS, cb, 0, 16]);
    g.run(cmd::DX_SET_INPUT_LAYOUT, &[0]);
    g.run(cmd::DX_SET_VERTEX_BUFFERS, &[0, vb, 8, 0]);
    g.run(cmd::DX_SET_TOPOLOGY, &[1]);
    g.run(cmd::DX_SET_RASTERIZER_STATE, &[0]);
    g.run(cmd::DX_SET_RENDERTARGETS, &[INVALID_ID, 0]);
    let vp = [0.0f32, 0.0, 64.0, 64.0, 0.0, 1.0];
    g.run(cmd::DX_SET_VIEWPORTS, &[0, vp[0].to_bits(), vp[1].to_bits(), vp[2].to_bits(), vp[3].to_bits(), vp[4].to_bits(), vp[5].to_bits()]);
    g.run(cmd::DX_DRAW, &[3, 0]);

    // An occlusion query reports completion in its MOB.
    g.run(cmd::DX_DEFINE_QUERY, &[7, 0, 0]);
    g.run(cmd::DX_BIND_QUERY, &[7, 5]);
    g.run(cmd::DX_END_QUERY, &[7]);
    assert_eq!(g.mem.read_u32(40 * PAGE), Some(1), "query state");

    // The screen target shows the rendered surface straight from the host.
    g.run(cmd::DEFINE_GB_SCREENTARGET, &[0, 64, 64, 0, 0, 1, 0]);
    g.run(cmd::BIND_GB_SCREENTARGET, &[0, rt, 0, 0]);
    let key = g.dev.primary().expect("screen target");
    let mut rgba = vec![0u8; 64 * 64 * 4];
    g.dev.read_rect(&key, &g.mem, (0, 0, 64, 64), &mut rgba);
    let px = |buf: &[u8], x: usize, y: usize| buf[(y * 64 + x) * 4..][..4].to_vec();
    assert_eq!(px(&rgba, 2, 60), [0, 255, 0, 255], "triangle (lower left) is green");
    assert_eq!(px(&rgba, 60, 2), [0, 0, 255, 255], "background (upper right) is the clear color");

    // The shared display texture, opened on another device as a viewer process would.
    let shared = g.dev.present(&key, &g.mem, (0, 0, 64, 64)).expect("present");
    let bgra = read_shared(&shared.name, 64, 64);
    assert_eq!(bgra[(60 * 64 + 2) * 4..][..3], [0, 255, 0], "shared texture: green triangle");
    assert_eq!(bgra[(2 * 64 + 60) * 4..][..3], [255, 0, 0], "shared texture: blue background");
    // CPU pixels go the same way; the texture stays the same while the size does.
    let again = g.dev.present_pixels(64, 64, (0, 0, 1, 1), &[10, 20, 30, 255]).unwrap();
    assert_eq!(again, shared);
    assert_eq!(read_shared(&shared.name, 64, 64)[..4], [30, 20, 10, 255]);

    // Readback into the MOB: BGRA in guest memory.
    g.run(cmd::READBACK_GB_SURFACE, &[rt]);
    let mut b = [0u8; 4];
    g.mem.read(16 * PAGE + (60 * 64 + 2) * 4, &mut b);
    assert_eq!(b, [0, 255, 0, 255]);
    g.mem.read(16 * PAGE + (2 * 64 + 60) * 4, &mut b);
    assert_eq!(b, [255, 0, 0, 255]);

    // Malformed commands are errors, not panics.
    assert!(g.dev.execute(cmd::DX_DRAW, &[1, 2], &g.mem, Some(CID)).is_err());
    assert!(g.dev.execute(cmd::DX_SET_VERTEX_BUFFERS, &words(&[31, vb, 8, 0, vb, 8, 0]), &g.mem, Some(CID)).is_err());
    assert!(g.dev.execute(cmd::UPDATE_GB_IMAGE, &words(&[rt, 0, 0, 60, 60, 0, 8, 8, 1]), &g.mem, None).is_err());
}
