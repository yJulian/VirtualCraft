//! Clipboard images: Windows bitmaps (`CF_DIB`, `CF_DIBV5`) from and to PNG,
//! plus base64 for the RPC messages. Pure functions, no Win32 here.

use std::io::Cursor;

/// The largest picture taken from or put on the clipboard (width * height).
const MAX_PIXELS: u64 = 64 * 1024 * 1024;

const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn encode_png(width: u32, height: u32, color: png::ColorType, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, width, height);
    enc.set_color(color);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Fast);
    let mut w = enc.write_header().ok()?;
    w.write_image_data(data).ok()?;
    w.finish().ok()?;
    Some(out)
}

/// Converts a packed DIB (what `CF_DIB` holds: header, optional masks and
/// palette, pixels) to a PNG file. Handles 8, 24 and 32 bits per pixel; a
/// 32 bit bitmap whose alpha bytes are all zero counts as opaque (many
/// programs leave them unused).
pub fn dib_to_png(dib: &[u8]) -> Option<Vec<u8>> {
    let header = u32_at(dib, 0)? as usize;
    if header < 40 || dib.len() < header {
        return None;
    }
    let width = u32_at(dib, 4)? as i32;
    let height = u32_at(dib, 8)? as i32;
    let bits = u16::from_le_bytes(dib.get(14..16)?.try_into().ok()?) as usize;
    let compression = u32_at(dib, 16)?;
    let used = u32_at(dib, 32)? as usize;
    // BI_RGB, or BI_BITFIELDS with the usual BGRA / BGR masks (checked below).
    if width <= 0 || height == 0 || !(compression == 0 || compression == 3) {
        return None;
    }
    let (w, h, top_down) = (width as usize, height.unsigned_abs() as usize, height < 0);
    if (w as u64) * (h as u64) > MAX_PIXELS || !matches!(bits, 8 | 24 | 32) {
        return None;
    }
    let mut at = header;
    if compression == 3 {
        if bits != 32 {
            return None;
        }
        let (r, g, b) = if header >= 52 { (u32_at(dib, 40)?, u32_at(dib, 44)?, u32_at(dib, 48)?) } else { (u32_at(dib, at)?, u32_at(dib, at + 4)?, u32_at(dib, at + 8)?) };
        if (r, g, b) != (0x00FF_0000, 0x0000_FF00, 0x0000_00FF) {
            return None;
        }
        if header == 40 {
            at += 12;
        }
    }
    let palette = if bits == 8 {
        let n = if used == 0 { 256 } else { used.min(256) };
        let p = dib.get(at..at + n * 4)?;
        at += n * 4;
        Some(p)
    } else {
        None
    };
    let stride = (w * bits).div_ceil(32) * 4;
    let pixels = dib.get(at..at + stride.checked_mul(h)?)?;
    let alpha = bits == 32 && pixels.chunks_exact(4).any(|p| p[3] != 0);
    let channels = if alpha { 4 } else { 3 };
    let mut raw = Vec::with_capacity(w * h * channels);
    for y in 0..h {
        let src = if top_down { y } else { h - 1 - y };
        let row = &pixels[src * stride..(src + 1) * stride];
        for x in 0..w {
            match bits {
                8 => {
                    let c = palette?.get(row[x] as usize * 4..row[x] as usize * 4 + 3).unwrap_or(&[0, 0, 0]);
                    raw.extend_from_slice(&[c[2], c[1], c[0]]);
                }
                24 => raw.extend_from_slice(&[row[x * 3 + 2], row[x * 3 + 1], row[x * 3]]),
                _ => {
                    raw.extend_from_slice(&[row[x * 4 + 2], row[x * 4 + 1], row[x * 4]]);
                    if alpha {
                        raw.push(row[x * 4 + 3]);
                    }
                }
            }
        }
    }
    let color = if alpha { png::ColorType::Rgba } else { png::ColorType::Rgb };
    encode_png(w as u32, h as u32, color, &raw)
}

/// Converts a PNG file to a `CF_DIBV5` block: a 124 byte header and
/// bottom-up 32 bit BGRA pixels with alpha (masks like a plain ARGB bitmap).
pub fn png_to_dibv5(data: &[u8]) -> Option<Vec<u8>> {
    let mut dec = png::Decoder::new(Cursor::new(data));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().ok()?;
    let info = reader.info();
    let (w, h) = (info.width as usize, info.height as usize);
    if w == 0 || h == 0 || (w as u64) * (h as u64) > MAX_PIXELS {
        return None;
    }
    let mut buf = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buf).ok()?;
    let (color, src) = (frame.color_type, &buf[..frame.buffer_size()]);
    let channels = color.samples();
    let mut out = Vec::with_capacity(124 + w * h * 4);
    let words: [u32; 31] = {
        let mut v = [0u32; 31];
        v[0] = 124; // bV5Size
        v[1] = w as u32;
        v[2] = h as u32; // positive: bottom-up
        v[3] = 1 | 32 << 16; // planes, bit count
        v[4] = 3; // BI_BITFIELDS
        v[5] = (w * h * 4) as u32;
        v[10] = 0x00FF_0000; // red mask
        v[11] = 0x0000_FF00;
        v[12] = 0x0000_00FF;
        v[13] = 0xFF00_0000; // alpha mask
        v[14] = 0x7352_4742; // LCS_sRGB
        v[26] = 4; // LCS_GM_IMAGES (after the 36 byte endpoints and 3 gammas)
        v
    };
    for v in words {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for y in (0..h).rev() {
        for px in src[y * w * channels..(y + 1) * w * channels].chunks_exact(channels) {
            let (r, g, b, a) = match color {
                png::ColorType::Grayscale => (px[0], px[0], px[0], 255),
                png::ColorType::GrayscaleAlpha => (px[0], px[0], px[0], px[1]),
                png::ColorType::Rgb => (px[0], px[1], px[2], 255),
                _ => (px[0], px[1], px[2], px[3]),
            };
            out.extend_from_slice(&[b, g, r, a]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dib24(w: usize, h: usize, rgb: &[[u8; 3]]) -> Vec<u8> {
        let stride = (w * 24).div_ceil(32) * 4;
        let mut d = Vec::new();
        for v in [40u32, w as u32, h as u32, 1 | 24 << 16, 0, (stride * h) as u32, 0, 0, 0, 0] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        for y in (0..h).rev() {
            let mut row = Vec::new();
            for x in 0..w {
                let p = rgb[y * w + x];
                row.extend_from_slice(&[p[2], p[1], p[0]]);
            }
            row.resize(stride, 0);
            d.extend(row);
        }
        d
    }

    fn decode(png_file: &[u8]) -> (png::OutputInfo, Vec<u8>) {
        let mut r = png::Decoder::new(Cursor::new(png_file)).read_info().unwrap();
        let mut buf = vec![0; r.output_buffer_size().unwrap()];
        let info = r.next_frame(&mut buf).unwrap();
        (info, buf)
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    }

    #[test]
    fn dib_becomes_png() {
        // 3x2 with padded rows (3 * 3 = 9 bytes, stride 12).
        let px = [[1, 2, 3], [4, 5, 6], [7, 8, 9], [10, 11, 12], [13, 14, 15], [16, 17, 18]];
        let png_file = dib_to_png(&dib24(3, 2, &px)).unwrap();
        let (info, buf) = decode(&png_file);
        assert_eq!((info.width, info.height, info.color_type), (3, 2, png::ColorType::Rgb));
        assert_eq!(&buf[..18], px.concat().as_slice());
        // Truncated pixel data and unknown depths are refused.
        let mut cut = dib24(3, 2, &px);
        cut.truncate(60);
        assert!(dib_to_png(&cut).is_none());
        let mut weird = dib24(3, 2, &px);
        weird[14] = 16;
        assert!(dib_to_png(&weird).is_none());
    }

    #[test]
    fn png_becomes_dibv5_and_back() {
        // 2x2 RGBA with a transparent pixel.
        let rgba = [255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 255, 9, 9, 9, 0];
        let file = encode_png(2, 2, png::ColorType::Rgba, &rgba).unwrap();
        let dib = png_to_dibv5(&file).unwrap();
        assert_eq!(u32_at(&dib, 0), Some(124));
        assert_eq!(dib.len(), 124 + 16);
        // Bottom row first, BGRA.
        assert_eq!(&dib[124..128], &[255, 0, 0, 255]);
        assert_eq!(&dib[128..132], &[9, 9, 9, 0]);
        assert_eq!(&dib[132..136], &[0, 0, 255, 255]);
        // A 32 bit DIB with alpha converts back to the same pixels (cut the
        // V5 header down to the 40 bytes of the classic one).
        let mut classic = dib[..40].to_vec();
        classic[0..4].copy_from_slice(&40u32.to_le_bytes());
        classic[16..20].copy_from_slice(&0u32.to_le_bytes());
        classic.extend_from_slice(&dib[124..]);
        let back = dib_to_png(&classic).unwrap();
        let (info, buf) = decode(&back);
        assert_eq!(info.color_type, png::ColorType::Rgba);
        assert_eq!(&buf[..16], &rgba);
        // Garbage is no PNG.
        assert!(png_to_dibv5(b"not a png").is_none());
    }

    #[test]
    fn palette_and_gray_images() {
        // Grayscale PNG takes the grey value for all channels.
        let file = encode_png(1, 1, png::ColorType::Grayscale, &[77]).unwrap();
        assert_eq!(&png_to_dibv5(&file).unwrap()[124..], &[77, 77, 77, 255]);
    }
}
