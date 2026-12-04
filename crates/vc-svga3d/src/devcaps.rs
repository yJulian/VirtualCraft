//! `SVGA3D_DEVCAP_*` values: what the device reports through
//! `SVGA_REG_DEV_CAP`. With a renderer it offers DX10 (shader model 4.0)
//! contexts; format support comes from the host.

use crate::renderer::Renderer;

mod idx {
    pub const DEVCAP_3D: u32 = 0;
    pub const MAX_LIGHTS: u32 = 1;
    pub const MAX_TEXTURES: u32 = 2;
    pub const MAX_CLIP_PLANES: u32 = 3;
    pub const MAX_RENDER_TARGETS: u32 = 8;
    pub const MAX_POINT_SIZE: u32 = 17;
    pub const MAX_SHADER_TEXTURES: u32 = 18;
    pub const MAX_TEXTURE_WIDTH: u32 = 19;
    pub const MAX_TEXTURE_HEIGHT: u32 = 20;
    pub const MAX_VOLUME_EXTENT: u32 = 21;
    pub const MAX_TEXTURE_REPEAT: u32 = 22;
    pub const MAX_TEXTURE_ASPECT_RATIO: u32 = 23;
    pub const MAX_TEXTURE_ANISOTROPY: u32 = 24;
    pub const MAX_PRIMITIVE_COUNT: u32 = 25;
    pub const MAX_VERTEX_INDEX: u32 = 26;
    pub const MAX_VERTEX_SHADER_TEXTURES: u32 = 63;
    pub const MAX_SIMULTANEOUS_RENDER_TARGETS: u32 = 64;
    pub const MAX_LINE_WIDTH: u32 = 89;
    pub const MAX_AA_LINE_WIDTH: u32 = 90;
    pub const DXCONTEXT: u32 = 95;
    pub const DX_MAX_VERTEXBUFFERS: u32 = 97;
    pub const DX_MAX_CONSTANT_BUFFERS: u32 = 98;
    pub const DX_PROVOKING_VERTEX: u32 = 99;
    pub const DXFMT_FIRST: u32 = 100;
    pub const DXFMT_LAST: u32 = 243;
    pub const DXFMT_BC6H_FIRST: u32 = 251;
    pub const DXFMT_BC7_LAST: u32 = 256;
}

/// The surface format a `SVGA3D_DEVCAP_DXFMT_*` index asks about.
pub fn dxfmt_format(index: u32) -> Option<u32> {
    match index {
        // DXFMT_X8R8G8B8 (100) .. DXFMT_BC5_UNORM (243) follow the format enum (1 .. 144).
        idx::DXFMT_FIRST..=idx::DXFMT_LAST => Some(index - idx::DXFMT_FIRST + 1),
        // DXFMT_BC6H_TYPELESS (251) .. DXFMT_BC7_UNORM_SRGB (256): formats 146 .. 151.
        idx::DXFMT_BC6H_FIRST..=idx::DXFMT_BC7_LAST => Some(index - idx::DXFMT_BC6H_FIRST + 146),
        _ => None,
    }
}

/// Value of device capability `index`. Without a renderer only the texture
/// size limits are reported (they bound the display modes).
pub fn devcap(index: u32, renderer: Option<&dyn Renderer>) -> u32 {
    use idx::*;
    let Some(r) = renderer else {
        return match index {
            MAX_TEXTURE_WIDTH | MAX_TEXTURE_HEIGHT => 8192,
            _ => 0,
        };
    };
    if let Some(format) = dxfmt_format(index) {
        return r.format_caps(format);
    }
    match index {
        DEVCAP_3D | DXCONTEXT => 1,
        MAX_LIGHTS => 8,
        MAX_TEXTURES | MAX_SHADER_TEXTURES | MAX_VERTEX_SHADER_TEXTURES => 16,
        MAX_CLIP_PLANES => 6,
        MAX_RENDER_TARGETS | MAX_SIMULTANEOUS_RENDER_TARGETS => 8,
        MAX_POINT_SIZE => 1.0f32.to_bits(),
        MAX_TEXTURE_WIDTH | MAX_TEXTURE_HEIGHT => 8192,
        MAX_VOLUME_EXTENT => 2048,
        MAX_TEXTURE_REPEAT | MAX_TEXTURE_ASPECT_RATIO => 8192,
        MAX_TEXTURE_ANISOTROPY => 16,
        MAX_PRIMITIVE_COUNT | MAX_VERTEX_INDEX => 0x00FF_FFFF,
        MAX_LINE_WIDTH | MAX_AA_LINE_WIDTH => 1.0f32.to_bits(),
        DX_MAX_VERTEXBUFFERS => 16,
        // D3D11's 14 API slots (the rest are reserved).
        DX_MAX_CONSTANT_BUFFERS => 14,
        // D3D11 always provokes from the first vertex; the guest driver
        // compensates where its API wants the last.
        DX_PROVOKING_VERTEX => 0,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dxfmt_indices_follow_the_format_enum() {
        assert_eq!(dxfmt_format(100), Some(1)); // X8R8G8B8
        assert_eq!(dxfmt_format(136), Some(37)); // BUFFER
        assert_eq!(dxfmt_format(241), Some(142)); // B8G8R8X8_UNORM
        assert_eq!(dxfmt_format(243), Some(144)); // BC5_UNORM
        assert_eq!(dxfmt_format(256), Some(151)); // BC7_UNORM_SRGB
        assert_eq!(dxfmt_format(244), None);
    }
}
