//! `SVGA3dSurfaceFormat`: texel block layout in guest memory and the
//! matching DXGI format.
//!
//! DXGI numbers are used instead of the `windows` types so this table stays
//! backend independent; they are stable ABI values.

/// `SVGA3D_BUFFER`
pub const BUFFER: u32 = 37;

/// DXGI_FORMAT values used below.
#[allow(dead_code)]
pub mod dxgi {
    pub const UNKNOWN: u32 = 0;
    pub const R32G32B32A32_TYPELESS: u32 = 1;
    pub const R32G32B32A32_FLOAT: u32 = 2;
    pub const R32G32B32A32_UINT: u32 = 3;
    pub const R32G32B32A32_SINT: u32 = 4;
    pub const R32G32B32_TYPELESS: u32 = 5;
    pub const R32G32B32_FLOAT: u32 = 6;
    pub const R32G32B32_UINT: u32 = 7;
    pub const R32G32B32_SINT: u32 = 8;
    pub const R16G16B16A16_TYPELESS: u32 = 9;
    pub const R16G16B16A16_FLOAT: u32 = 10;
    pub const R16G16B16A16_UNORM: u32 = 11;
    pub const R16G16B16A16_UINT: u32 = 12;
    pub const R16G16B16A16_SNORM: u32 = 13;
    pub const R16G16B16A16_SINT: u32 = 14;
    pub const R32G32_TYPELESS: u32 = 15;
    pub const R32G32_FLOAT: u32 = 16;
    pub const R32G32_UINT: u32 = 17;
    pub const R32G32_SINT: u32 = 18;
    pub const R32G8X24_TYPELESS: u32 = 19;
    pub const D32_FLOAT_S8X24_UINT: u32 = 20;
    pub const R32_FLOAT_X8X24_TYPELESS: u32 = 21;
    pub const X32_TYPELESS_G8X24_UINT: u32 = 22;
    pub const R10G10B10A2_TYPELESS: u32 = 23;
    pub const R10G10B10A2_UNORM: u32 = 24;
    pub const R10G10B10A2_UINT: u32 = 25;
    pub const R11G11B10_FLOAT: u32 = 26;
    pub const R8G8B8A8_TYPELESS: u32 = 27;
    pub const R8G8B8A8_UNORM: u32 = 28;
    pub const R8G8B8A8_UNORM_SRGB: u32 = 29;
    pub const R8G8B8A8_UINT: u32 = 30;
    pub const R8G8B8A8_SNORM: u32 = 31;
    pub const R8G8B8A8_SINT: u32 = 32;
    pub const R16G16_TYPELESS: u32 = 33;
    pub const R16G16_FLOAT: u32 = 34;
    pub const R16G16_UNORM: u32 = 35;
    pub const R16G16_UINT: u32 = 36;
    pub const R16G16_SNORM: u32 = 37;
    pub const R16G16_SINT: u32 = 38;
    pub const R32_TYPELESS: u32 = 39;
    pub const D32_FLOAT: u32 = 40;
    pub const R32_FLOAT: u32 = 41;
    pub const R32_UINT: u32 = 42;
    pub const R32_SINT: u32 = 43;
    pub const R24G8_TYPELESS: u32 = 44;
    pub const D24_UNORM_S8_UINT: u32 = 45;
    pub const R24_UNORM_X8_TYPELESS: u32 = 46;
    pub const X24_TYPELESS_G8_UINT: u32 = 47;
    pub const R8G8_TYPELESS: u32 = 48;
    pub const R8G8_UNORM: u32 = 49;
    pub const R8G8_UINT: u32 = 50;
    pub const R8G8_SNORM: u32 = 51;
    pub const R8G8_SINT: u32 = 52;
    pub const R16_TYPELESS: u32 = 53;
    pub const R16_FLOAT: u32 = 54;
    pub const D16_UNORM: u32 = 55;
    pub const R16_UNORM: u32 = 56;
    pub const R16_UINT: u32 = 57;
    pub const R16_SNORM: u32 = 58;
    pub const R16_SINT: u32 = 59;
    pub const R8_TYPELESS: u32 = 60;
    pub const R8_UNORM: u32 = 61;
    pub const R8_UINT: u32 = 62;
    pub const R8_SNORM: u32 = 63;
    pub const R8_SINT: u32 = 64;
    pub const A8_UNORM: u32 = 65;
    pub const R9G9B9E5_SHAREDEXP: u32 = 67;
    pub const R8G8_B8G8_UNORM: u32 = 68;
    pub const G8R8_G8B8_UNORM: u32 = 69;
    pub const BC1_TYPELESS: u32 = 70;
    pub const BC1_UNORM: u32 = 71;
    pub const BC1_UNORM_SRGB: u32 = 72;
    pub const BC2_TYPELESS: u32 = 73;
    pub const BC2_UNORM: u32 = 74;
    pub const BC2_UNORM_SRGB: u32 = 75;
    pub const BC3_TYPELESS: u32 = 76;
    pub const BC3_UNORM: u32 = 77;
    pub const BC3_UNORM_SRGB: u32 = 78;
    pub const BC4_TYPELESS: u32 = 79;
    pub const BC4_UNORM: u32 = 80;
    pub const BC4_SNORM: u32 = 81;
    pub const BC5_TYPELESS: u32 = 82;
    pub const BC5_UNORM: u32 = 83;
    pub const BC5_SNORM: u32 = 84;
    pub const B5G6R5_UNORM: u32 = 85;
    pub const B5G5R5A1_UNORM: u32 = 86;
    pub const B8G8R8A8_UNORM: u32 = 87;
    pub const B8G8R8X8_UNORM: u32 = 88;
    pub const R10G10B10_XR_BIAS_A2_UNORM: u32 = 89;
    pub const B8G8R8A8_TYPELESS: u32 = 90;
    pub const B8G8R8A8_UNORM_SRGB: u32 = 91;
    pub const B8G8R8X8_TYPELESS: u32 = 92;
    pub const B8G8R8X8_UNORM_SRGB: u32 = 93;
    pub const BC6H_TYPELESS: u32 = 94;
    pub const BC6H_UF16: u32 = 95;
    pub const BC6H_SF16: u32 = 96;
    pub const BC7_TYPELESS: u32 = 97;
    pub const BC7_UNORM: u32 = 98;
    pub const BC7_UNORM_SRGB: u32 = 99;
    pub const B4G4R4A4_UNORM: u32 = 115;
}

/// Layout of one format in guest memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatInfo {
    /// Texels per block (4×4 for block compression, 2×1 for packed YUV-like
    /// formats, 1×1 otherwise).
    pub block_w: u32,
    pub block_h: u32,
    /// Bytes per block.
    pub bytes: u32,
    /// The DXGI format the host uses, `dxgi::UNKNOWN` if none.
    pub dxgi: u32,
}

const fn px(bytes: u32, dxgi: u32) -> Option<FormatInfo> {
    Some(FormatInfo { block_w: 1, block_h: 1, bytes, dxgi })
}

const fn block(w: u32, h: u32, bytes: u32, dxgi: u32) -> Option<FormatInfo> {
    Some(FormatInfo { block_w: w, block_h: h, bytes, dxgi })
}

/// Guest memory layout and host format of `format`.
pub fn info(format: u32) -> Option<FormatInfo> {
    use dxgi::*;
    match format {
        1 => px(4, B8G8R8X8_UNORM),  // X8R8G8B8
        2 => px(4, B8G8R8A8_UNORM),  // A8R8G8B8
        3 => px(2, B5G6R5_UNORM),    // R5G6B5
        4 => px(2, B5G5R5A1_UNORM),  // X1R5G5B5
        5 => px(2, B5G5R5A1_UNORM),  // A1R5G5B5
        6 => px(2, B4G4R4A4_UNORM),  // A4R4G4B4
        7 => px(4, D32_FLOAT),       // Z_D32
        8 => px(2, D16_UNORM),       // Z_D16
        9 => px(4, D24_UNORM_S8_UINT), // Z_D24S8
        10 => px(2, UNKNOWN),        // Z_D15S1
        11 => px(1, R8_UNORM),       // LUMINANCE8
        12 => px(1, UNKNOWN),        // LUMINANCE4_ALPHA4
        13 => px(2, R16_UNORM),      // LUMINANCE16
        14 => px(2, R8G8_UNORM),     // LUMINANCE8_ALPHA8
        15 => block(4, 4, 8, BC1_UNORM),  // DXT1
        16 | 17 => block(4, 4, 16, BC2_UNORM), // DXT2, DXT3
        18 | 19 => block(4, 4, 16, BC3_UNORM), // DXT4, DXT5
        20 => px(2, R8G8_SNORM),     // BUMPU8V8
        21 => px(2, UNKNOWN),        // BUMPL6V5U5
        22 => px(4, UNKNOWN),        // BUMPX8L8V8U8
        24 => px(8, R16G16B16A16_FLOAT), // ARGB_S10E5
        25 => px(16, R32G32B32A32_FLOAT), // ARGB_S23E8
        26 => px(4, R10G10B10A2_UNORM), // A2R10G10B10
        27 => px(2, R8G8_SNORM),     // V8U8
        28 => px(4, R8G8B8A8_SNORM), // Q8W8V8U8
        29 => px(2, UNKNOWN),        // CxV8U8
        30 | 31 => px(4, UNKNOWN),   // X8L8V8U8, A2W10V10U10
        32 => px(1, A8_UNORM),       // ALPHA8
        33 => px(2, R16_FLOAT),      // R_S10E5
        34 => px(4, R32_FLOAT),      // R_S23E8
        35 => px(4, R16G16_FLOAT),   // RG_S10E5
        36 => px(8, R32G32_FLOAT),   // RG_S23E8
        BUFFER => px(1, UNKNOWN),
        38 => px(4, D24_UNORM_S8_UINT), // Z_D24X8
        39 => px(4, R16G16_SNORM),   // V16U16
        40 => px(4, R16G16_UNORM),   // G16R16
        41 => px(8, R16G16B16A16_UNORM), // A16B16G16R16
        42 | 43 => block(2, 1, 4, UNKNOWN), // UYVY, YUY2
        46 => px(16, R32G32B32A32_TYPELESS),
        47 => px(16, R32G32B32A32_UINT),
        48 => px(16, R32G32B32A32_SINT),
        49 => px(12, R32G32B32_TYPELESS),
        50 => px(12, R32G32B32_FLOAT),
        51 => px(12, R32G32B32_UINT),
        52 => px(12, R32G32B32_SINT),
        53 => px(8, R16G16B16A16_TYPELESS),
        54 => px(8, R16G16B16A16_UINT),
        55 => px(8, R16G16B16A16_SNORM),
        56 => px(8, R16G16B16A16_SINT),
        57 => px(8, R32G32_TYPELESS),
        58 => px(8, R32G32_UINT),
        59 => px(8, R32G32_SINT),
        60 => px(8, R32G8X24_TYPELESS),
        61 => px(8, D32_FLOAT_S8X24_UINT),
        62 => px(8, R32_FLOAT_X8X24_TYPELESS),
        63 => px(8, X32_TYPELESS_G8X24_UINT),
        64 => px(4, R10G10B10A2_TYPELESS),
        65 => px(4, R10G10B10A2_UINT),
        66 => px(4, R11G11B10_FLOAT),
        67 => px(4, R8G8B8A8_TYPELESS),
        68 => px(4, R8G8B8A8_UNORM),
        69 => px(4, R8G8B8A8_UNORM_SRGB),
        70 => px(4, R8G8B8A8_UINT),
        71 => px(4, R8G8B8A8_SINT),
        72 => px(4, R16G16_TYPELESS),
        73 => px(4, R16G16_UINT),
        74 => px(4, R16G16_SINT),
        75 => px(4, R32_TYPELESS),
        76 => px(4, D32_FLOAT),
        77 => px(4, R32_UINT),
        78 => px(4, R32_SINT),
        79 => px(4, R24G8_TYPELESS),
        80 => px(4, D24_UNORM_S8_UINT),
        81 => px(4, R24_UNORM_X8_TYPELESS),
        82 => px(4, X24_TYPELESS_G8_UINT),
        83 => px(2, R8G8_TYPELESS),
        84 => px(2, R8G8_UNORM),
        85 => px(2, R8G8_UINT),
        86 => px(2, R8G8_SINT),
        87 => px(2, R16_TYPELESS),
        88 => px(2, R16_UNORM),
        89 => px(2, R16_UINT),
        90 => px(2, R16_SNORM),
        91 => px(2, R16_SINT),
        92 => px(1, R8_TYPELESS),
        93 => px(1, R8_UNORM),
        94 => px(1, R8_UINT),
        95 => px(1, R8_SNORM),
        96 => px(1, R8_SINT),
        97 => px(1, UNKNOWN), // P8
        98 => px(4, R9G9B9E5_SHAREDEXP),
        99 => block(2, 1, 4, R8G8_B8G8_UNORM),
        100 => block(2, 1, 4, G8R8_G8B8_UNORM),
        101 => block(4, 4, 8, BC1_TYPELESS),
        102 => block(4, 4, 8, BC1_UNORM_SRGB),
        103 => block(4, 4, 16, BC2_TYPELESS),
        104 => block(4, 4, 16, BC2_UNORM_SRGB),
        105 => block(4, 4, 16, BC3_TYPELESS),
        106 => block(4, 4, 16, BC3_UNORM_SRGB),
        107 => block(4, 4, 8, BC4_TYPELESS),
        108 => block(4, 4, 8, BC4_UNORM), // ATI1
        109 => block(4, 4, 8, BC4_SNORM),
        110 => block(4, 4, 16, BC5_TYPELESS),
        111 => block(4, 4, 16, BC5_UNORM), // ATI2
        112 => block(4, 4, 16, BC5_SNORM),
        113 => px(4, R10G10B10_XR_BIAS_A2_UNORM),
        114 => px(4, B8G8R8A8_TYPELESS),
        115 => px(4, B8G8R8A8_UNORM_SRGB),
        116 => px(4, B8G8R8X8_TYPELESS),
        117 => px(4, B8G8R8X8_UNORM_SRGB),
        118 => px(2, D16_UNORM),         // Z_DF16
        119 | 120 => px(4, D24_UNORM_S8_UINT), // Z_DF24, Z_D24S8_INT
        122 => px(16, R32G32B32A32_FLOAT),
        123 => px(8, R16G16B16A16_FLOAT),
        124 => px(8, R16G16B16A16_UNORM),
        125 => px(8, R32G32_FLOAT),
        126 => px(4, R10G10B10A2_UNORM),
        127 => px(4, R8G8B8A8_SNORM),
        128 => px(4, R16G16_FLOAT),
        129 => px(4, R16G16_UNORM),
        130 => px(4, R16G16_SNORM),
        131 => px(4, R32_FLOAT),
        132 => px(2, R8G8_SNORM),
        133 => px(2, R16_FLOAT),
        134 => px(2, D16_UNORM),
        135 => px(1, A8_UNORM),
        136 => block(4, 4, 8, BC1_UNORM),
        137 => block(4, 4, 16, BC2_UNORM),
        138 => block(4, 4, 16, BC3_UNORM),
        139 => px(2, B5G6R5_UNORM),
        140 => px(2, B5G5R5A1_UNORM),
        141 => px(4, B8G8R8A8_UNORM),
        142 => px(4, B8G8R8X8_UNORM),
        143 => block(4, 4, 8, BC4_UNORM),
        144 => block(4, 4, 16, BC5_UNORM),
        145 => px(2, B4G4R4A4_UNORM),
        146 => block(4, 4, 16, BC6H_TYPELESS),
        147 => block(4, 4, 16, BC6H_UF16),
        148 => block(4, 4, 16, BC6H_SF16),
        149 => block(4, 4, 16, BC7_TYPELESS),
        150 => block(4, 4, 16, BC7_UNORM),
        151 => block(4, 4, 16, BC7_UNORM_SRGB),
        152 => px(4, UNKNOWN), // AYUV
        153 => px(4, R11G11B10_FLOAT), // R11G11B10_TYPELESS
        _ => None,
    }
}

/// The DXGI format the host uses for `format` (`None` if it has none).
pub fn to_dxgi(format: u32) -> Option<u32> {
    info(format).map(|i| i.dxgi).filter(|&d| d != dxgi::UNKNOWN)
}

/// Whether `dxgi` is a depth/stencil format.
pub fn is_depth(dxgi: u32) -> bool {
    matches!(dxgi, dxgi::D32_FLOAT_S8X24_UINT | dxgi::D32_FLOAT | dxgi::D24_UNORM_S8_UINT | dxgi::D16_UNORM)
}

/// The typeless format of a format family, so views can reinterpret the
/// resource (UNORM vs. SRGB, depth as texture); `dxgi` itself if it has none.
pub fn typeless(dxgi: u32) -> u32 {
    use dxgi::*;
    match dxgi {
        1..=4 => R32G32B32A32_TYPELESS,
        5..=8 => R32G32B32_TYPELESS,
        9..=14 => R16G16B16A16_TYPELESS,
        15..=18 => R32G32_TYPELESS,
        19..=22 => R32G8X24_TYPELESS,
        23..=25 => R10G10B10A2_TYPELESS,
        27..=32 => R8G8B8A8_TYPELESS,
        33..=38 => R16G16_TYPELESS,
        39..=43 => R32_TYPELESS,
        44..=47 => R24G8_TYPELESS,
        48..=52 => R8G8_TYPELESS,
        53..=59 => R16_TYPELESS,
        60..=64 => R8_TYPELESS,
        70..=72 => BC1_TYPELESS,
        73..=75 => BC2_TYPELESS,
        76..=78 => BC3_TYPELESS,
        79..=81 => BC4_TYPELESS,
        82..=84 => BC5_TYPELESS,
        87 | 90 | 91 => B8G8R8A8_TYPELESS,
        88 | 92 | 93 => B8G8R8X8_TYPELESS,
        94..=96 => BC6H_TYPELESS,
        97..=99 => BC7_TYPELESS,
        other => other,
    }
}

/// Converts `n` texels of a displayable format to RGBA.
pub fn texels_to_rgba(format: u32, raw: &[u8], out: &mut [u8]) -> bool {
    match format {
        // BGRA/BGRX (alpha is ignored for display)
        1 | 2 | 114..=117 | 141 | 142 => {
            for (dst, p) in out.chunks_exact_mut(4).zip(raw.chunks_exact(4)) {
                dst.copy_from_slice(&[p[2], p[1], p[0], 0xFF]);
            }
        }
        // RGBA
        67..=71 | 127 => {
            for (dst, p) in out.chunks_exact_mut(4).zip(raw.chunks_exact(4)) {
                dst.copy_from_slice(&[p[0], p[1], p[2], 0xFF]);
            }
        }
        // R5G6B5
        3 | 139 => {
            for (dst, p) in out.chunks_exact_mut(4).zip(raw.chunks_exact(2)) {
                let v = u16::from_le_bytes([p[0], p[1]]);
                let (r, g, b) = ((v >> 11) as u8 & 0x1F, (v >> 5) as u8 & 0x3F, v as u8 & 0x1F);
                dst.copy_from_slice(&[(r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2), 0xFF]);
            }
        }
        _ => return false,
    }
    true
}

/// Bytes per texel of the formats [`texels_to_rgba`] converts.
pub fn display_bytes(format: u32) -> Option<usize> {
    match format {
        1 | 2 | 67..=71 | 114..=117 | 127 | 141 | 142 => Some(4),
        3 | 139 => Some(2),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        for f in 1..160 {
            let Some(i) = info(f) else { continue };
            assert!(i.bytes > 0 && i.block_w > 0 && i.block_h > 0, "format {f}");
            assert_eq!(typeless(typeless(i.dxgi)), typeless(i.dxgi));
        }
        assert_eq!(to_dxgi(1), Some(dxgi::B8G8R8X8_UNORM));
        assert_eq!(typeless(dxgi::B8G8R8A8_UNORM_SRGB), dxgi::B8G8R8A8_TYPELESS);
        assert_eq!(typeless(dxgi::D24_UNORM_S8_UINT), dxgi::R24G8_TYPELESS);
        assert_eq!(info(15).unwrap().bytes, 8);
    }
}
