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

/// The SHDR chunk (token stream) of a DXBC container.
fn shdr(dxbc: &[u8]) -> Vec<u8> {
    let u32_at = |o: usize| u32::from_le_bytes(dxbc[o..o + 4].try_into().unwrap()) as usize;
    let count = u32_at(28);
    for i in 0..count {
        let off = u32_at(32 + i * 4);
        if &dxbc[off..off + 4] == b"SHDR" {
            return dxbc[off + 8..off + 8 + u32_at(off + 4)].to_vec();
        }
    }
    panic!("no SHDR chunk");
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

#[test]
fn checksum_matches_fxc() {
    let blob = compile("float4 main(float2 p : ATTRIB0) : SV_Position { return float4(p, 0, 1); }", s!("vs_4_0"));
    assert_eq!(blob[4..20], dxbc::checksum(&blob), "DXBC checksum differs from fxc's");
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
    let vs = guest_shader(&vs, &[(0, 0, 0x3)], &[(0, 1, 0xF)]);
    let ps = guest_shader(&ps, &[], &[(0, 0, 0xF)]);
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
