//! Replaces the boot logo (FFS file "Logo", 7BB28B99-61BB-11D5-9A5D-0090273FC14D) inside an OVMF flash image.
//!
//! ```text
//! ovmf-logo dump  <OVMF_CODE.fd>
//! ovmf-logo patch <OVMF_CODE.fd> <logo.bmp> <out.fd>
//! ```
//!
//! The logo lives in the DXE firmware volume, which sits LZMA-compressed inside the FV_IMAGE file of the
//! outer volume (FVMAIN_COMPACT). The tool unpacks that, swaps the BMP of the Logo file, packs it again
//! (same layout, leftover space becomes free space / a pad file) and verifies the result by parsing it again.
//! Image size and everything outside the replaced FFS file stay byte-identical.

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::io::Read;
use xz2::stream::{Action, LzmaOptions, Status, Stream};

const LZMA_GUID: [u8; 16] = guid(0xEE4E5898, 0x3914, 0x4259, [0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF]);

const LOGODXE_GUID: [u8; 16] = guid(0xF74D20EE, 0x37E7, 0x48FC, [0x97, 0xF7, 0x9B, 0x10, 0x47, 0x74, 0x9C, 0x69]);
fn is_logo(g: &[u8; 16]) -> bool {
    *g == LOGODXE_GUID
}
const FFS_FV_IMAGE: u8 = 0x0B;
const FFS_PAD: u8 = 0xF0;
const ATTR_LARGE_FILE: u8 = 0x01;
const ATTR_CHECKSUM: u8 = 0x40;
const SEC_GUID_DEFINED: u8 = 0x02;
const SEC_FV_IMAGE: u8 = 0x17;
const FFS_HDR: usize = 24;

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

fn fmt_guid(g: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes(g[0..4].try_into().unwrap()),
        u16::from_le_bytes(g[4..6].try_into().unwrap()),
        u16::from_le_bytes(g[6..8].try_into().unwrap()),
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn u16le(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}
fn u32le(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn align(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

/// A firmware volume at `base` inside some buffer.
struct Fv {
    base: usize,
    len: usize,
    hdr_len: usize,
    files: Vec<Ffs>,
}

#[derive(Clone)]
struct Ffs {
    /// Offset relative to the start of the volume.
    off: usize,
    /// Total size including the header (without alignment to the next file).
    size: usize,
    hdr_len: usize,
    name: [u8; 16],
    ftype: u8,
    attr: u8,
}

fn sum16(b: &[u8]) -> u16 {
    b.chunks(2).fold(0u16, |s, c| s.wrapping_add(u16::from_le_bytes([c[0], c[1]])))
}

fn parse_fv(buf: &[u8], base: usize) -> Result<Fv> {
    ensure!(buf.len() >= base + 64, "buffer too small for FV header");
    ensure!(&buf[base + 40..base + 44] == b"_FVH", "no _FVH signature at {base:#x}");
    let len = u64le(buf, base + 32) as usize;
    let hdr_len = u16le(buf, base + 48);
    ensure!(base + len <= buf.len(), "FV at {base:#x} exceeds buffer");
    ensure!(sum16(&buf[base..base + hdr_len]) == 0, "FV header checksum wrong at {base:#x}");
    let mut files = Vec::new();
    let mut off = align(hdr_len, 8);
    while off + FFS_HDR <= len {
        let h = &buf[base + off..base + off + FFS_HDR];
        if h.iter().all(|&b| b == 0xFF) {
            break;
        }
        let attr = h[19];
        let mut size = h[20] as usize | (h[21] as usize) << 8 | (h[22] as usize) << 16;
        let mut hl = FFS_HDR;
        if attr & ATTR_LARGE_FILE != 0 {
            hl = 32;
            size = u64le(h_ext(buf, base + off), 24) as usize;
        }
        ensure!(size >= hl && off + size <= len, "bad FFS size {size:#x} at {:#x}", base + off);
        let sum = h[..FFS_HDR].iter().fold(0u8, |s, &b| s.wrapping_add(b)).wrapping_sub(h[23]).wrapping_sub(h[17]);
        ensure!(sum == 0, "FFS header checksum wrong at {:#x}", base + off);
        let mut name = [0u8; 16];
        name.copy_from_slice(&h[..16]);
        files.push(Ffs { off, size, hdr_len: hl, name, ftype: h[18], attr });
        off = align(off + size, 8);
    }
    Ok(Fv { base, len, hdr_len, files })
}

fn h_ext(buf: &[u8], at: usize) -> &[u8] {
    &buf[at..at + 32]
}

/// (type, offset relative to the parent data, total size, header length)
fn parse_sections(data: &[u8]) -> Result<Vec<(u8, usize, usize, usize)>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= data.len() {
        let mut size = data[off] as usize | (data[off + 1] as usize) << 8 | (data[off + 2] as usize) << 16;
        let mut hl = 4;
        if size == 0xFFFFFF {
            size = u32le(data, off + 4);
            hl = 8;
        }
        ensure!(size >= hl && off + size <= data.len(), "bad section size {size:#x} at {off:#x}");
        out.push((data[off + 3], off, size, hl));
        off = align(off + size, 4);
    }
    Ok(out)
}

/// Body of an FFS file (after the header).
fn file_data<'a>(buf: &'a [u8], fv: &Fv, f: &Ffs) -> &'a [u8] {
    &buf[fv.base + f.off + f.hdr_len..fv.base + f.off + f.size]
}

fn set_ffs_size(h: &mut [u8], size: usize) -> Result<()> {
    ensure!(h[19] & ATTR_LARGE_FILE == 0 && size < 0x100_0000, "large FFS files are not supported");
    h[20] = size as u8;
    h[21] = (size >> 8) as u8;
    h[22] = (size >> 16) as u8;
    Ok(())
}

/// Recomputes both integrity bytes of a complete FFS file (header + body).
fn fix_ffs_checksums(file: &mut [u8]) {
    let hl = if file[19] & ATTR_LARGE_FILE != 0 { 32 } else { FFS_HDR };
    file[16] = 0;
    file[17] = 0;
    let sum = file[..FFS_HDR].iter().fold(0u8, |s, &b| s.wrapping_add(b)).wrapping_sub(file[23]);
    file[16] = 0u8.wrapping_sub(sum);
    file[17] = if file[19] & ATTR_CHECKSUM != 0 {
        0u8.wrapping_sub(file[hl..].iter().fold(0u8, |s, &b| s.wrapping_add(b)))
    } else {
        0xAA
    };
}

fn make_pad_file(size: usize, state: u8) -> Result<Vec<u8>> {
    ensure!(size >= FFS_HDR, "pad file too small");
    let mut f = vec![0xFFu8; size];
    f[16] = 0;
    f[17] = 0;
    f[18] = FFS_PAD; // name stays 0xFF.. like the pad files of the original
    f[19] = 0;
    set_ffs_size(&mut f, size)?;
    f[23] = state;
    fix_ffs_checksums(&mut f[..FFS_HDR]); // pad file body is 0xFF; integrity byte stays 0xAA
    Ok(f)
}

/// Replaces file `idx` of the volume by `new_file` (complete FFS file). Everything after stays where it is:
/// a smaller file leaves free space or a pad file behind, a larger one may only grow into trailing free space.
fn replace_file(vol: &mut [u8], fv: &Fv, idx: usize, new_file: &[u8]) -> Result<()> {
    let old = &fv.files[idx];
    let start = old.off;
    let old_end = align(start + old.size, 8);
    let new_end = start + new_file.len();
    let last = idx + 1 == fv.files.len();
    let limit = if last { fv.len } else { old_end };
    ensure!(
        new_end <= limit,
        "new file ({} bytes) does not fit: {} bytes available{}",
        new_file.len(),
        limit - start,
        if last { "" } else { " (files follow, cannot shift them)" }
    );
    let state = vol[start + 23];
    vol[start..new_end].copy_from_slice(new_file);
    let gap_start = align(new_end, 8);
    for b in &mut vol[new_end..gap_start] {
        *b = 0xFF;
    }
    let gap = old_end.saturating_sub(gap_start);
    if last {
        // Tail of the volume: free space is erased flash.
        for b in &mut vol[gap_start..old_end] {
            *b = 0xFF;
        }
    } else if gap > 0 {
        let pad = if gap >= FFS_HDR { make_pad_file(gap, state)? } else { bail!("gap of {gap} bytes cannot hold a pad file") };
        vol[gap_start..old_end].copy_from_slice(&pad);
    }
    Ok(())
}

fn lzma_compress(data: &[u8]) -> Result<Vec<u8>> {
    // EDK2 (LzmaCompress): lc=3 lp=0 pb=2, 16 MiB dictionary, header = props + dict size + 8 byte size.
    let mut o = LzmaOptions::new_preset(9).map_err(|e| anyhow!("{e}"))?;
    o.dict_size(1 << 24).literal_context_bits(3).literal_position_bits(0).position_bits(2).nice_len(273);
    let mut s = Stream::new_lzma_encoder(&o).map_err(|e| anyhow!("{e}"))?;
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    loop {
        let done = s.total_in() as usize;
        match s.process_vec(&data[done..], &mut out, Action::Finish).map_err(|e| anyhow!("{e}"))? {
            Status::StreamEnd => break,
            _ => out.reserve(1 << 16),
        }
    }
    // liblzma writes "unknown size" (and an end marker); EDK2 needs the real size in the header.
    out[5..13].copy_from_slice(&(data.len() as u64).to_le_bytes());
    Ok(out)
}

fn lzma_decompress(data: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len() > 13, "LZMA stream too short");
    let size = u64le(data, 5) as usize;
    ensure!(size < 1 << 30, "implausible LZMA size {size}");
    let mut hdr = data[..13].to_vec();
    // The known-size header without end marker would trip liblzma's strictness; decode as "unknown size, read until size".
    hdr[5..13].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut input = hdr;
    input.extend_from_slice(&data[13..]);
    let s = Stream::new_lzma_decoder(u64::MAX).map_err(|e| anyhow!("{e}"))?;
    let mut dec = xz2::read::XzDecoder::new_stream(&input[..], s);
    let mut out = vec![0u8; size];
    dec.read_exact(&mut out).context("LZMA decode")?;
    Ok(out)
}

/// Everything found in the image that the patch needs.
struct Layout {
    outer: Fv,
    compact: usize,       // index of the FV_IMAGE file in the outer FV
    guid_sec: (usize, usize, usize), // GUID-defined section: offset/size/header in the file body
    inner: Vec<u8>,       // decompressed section data
    inner_fv: Fv,         // DXE FV (base = inner_sec_off + 4 within `inner`)
    logo: usize,          // index of the Logo file in the DXE FV
}

fn analyze(image: &[u8], verbose: bool) -> Result<Layout> {
    let outer = parse_fv(image, 0)?;
    if verbose {
        println!("image {} bytes, outer FV: length {:#x}, {} files", image.len(), outer.len, outer.files.len());
        for f in &outer.files {
            println!("  {} type {:#04x} attr {:#04x} off {:#x} size {:#x}", fmt_guid(&f.name), f.ftype, f.attr, f.off, f.size);
        }
    }
    let compact = outer.files.iter().position(|f| f.ftype == FFS_FV_IMAGE).context("no FV_IMAGE file in the outer FV")?;
    let body = file_data(image, &outer, &outer.files[compact]);
    let secs = parse_sections(body)?;
    let g = secs.iter().find(|s| s.0 == SEC_GUID_DEFINED).context("no GUID-defined section")?;
    ensure!(body[g.1 + 4..g.1 + 20] == LZMA_GUID, "GUID-defined section is not LZMA ({})", fmt_guid(&body[g.1 + 4..g.1 + 20]));
    let data_off = u16le(body, g.1 + 20);
    let inner = lzma_decompress(&body[g.1 + data_off..g.1 + g.2])?;
    let isecs = parse_sections(&inner)?;
    // The compressed data holds several FV image sections (PEIFV, DXEFV); the Logo is in the DXE one.
    let mut found = None;
    for fvs in isecs.iter().filter(|s| s.0 == SEC_FV_IMAGE) {
        let fv = parse_fv(&inner, fvs.1 + fvs.3)?;
        if verbose {
            println!("compressed FV at {:#x}: length {:#x}, {} files", fv.base, fv.len, fv.files.len());
        }
        if verbose { for f in &fv.files { println!("    {} type {:#04x} size {:#x}", fmt_guid(&f.name), f.ftype, f.size); } }
        if found.is_none() && fv.files.iter().any(|f| is_logo(&f.name)) {
            found = Some((*fvs, fv));
        }
    }
    let (_, inner_fv) = found.context("no FV with a Logo file in the compressed data")?;
    if verbose {
        println!(
            "compact file {} (GUID section {:#x} bytes, LZMA {} -> {} bytes); DXE FV length {:#x}, {} files",
            fmt_guid(&outer.files[compact].name), g.2, g.2 - data_off, inner.len(), inner_fv.len, inner_fv.files.len()
        );
        for f in &inner_fv.files {
            println!("  {} type {:#04x} attr {:#04x} off {:#x} size {:#x}", fmt_guid(&f.name), f.ftype, f.attr, f.off, f.size);
        }
    }
    let logo = inner_fv.files.iter().position(|f| is_logo(&f.name)).context("Logo file not found in the DXE FV")?;
    Ok(Layout { outer, compact, guid_sec: (g.1, g.2, g.3), inner, inner_fv, logo })
}

/// The logo is an 8-bit HII image inside the resources of LogoDxe.efi (PE32 section of the LogoDxe FFS file).
struct HiiLogo {
    /// Offset of the PE image inside the FFS file body.
    pe_off: usize,
    pe_len: usize,
    /// Offsets relative to the PE image.
    block: usize,        // the IMAGE_8BIT block
    block_room: usize,   // bytes from the block up to the palette
    palette: usize,      // palette entries (BGR)
    width: usize,
    height: usize,
}

fn find_hii_logo(body: &[u8]) -> Result<HiiLogo> {
    let (_, soff, ssize, shl) = parse_sections(body)?.into_iter().find(|s| s.0 == 0x10).context("LogoDxe has no PE32 section")?;
    let pe = &body[soff + shl..soff + ssize];
    // HII package list: GUID (= file GUID), u32 length, then packages (u24 length + u8 type).
    let mut p = 0;
    while p + 28 <= pe.len() {
        if pe[p..p + 16] == LOGODXE_GUID && pe[p + 23] == 0x06 && u32le(pe, p + 16) <= pe.len() - p {
            break;
        }
        p += 1;
    }
    ensure!(p + 28 <= pe.len(), "HII package list not found in LogoDxe.efi");
    let list_end = p + u32le(pe, p + 16);
    let mut q = p + 20;
    while q + 4 <= list_end {
        let len = u32le(pe, q) & 0xFF_FFFF;
        let ty = pe[q + 3];
        ensure!(len >= 4 && q + len <= list_end, "bad HII package");
        if ty == 0x06 {
            let (info, pal) = (u32le(pe, q + 4), u32le(pe, q + 8));
            ensure!(pe[q + info] == 0x14, "first image block is not IIBT_IMAGE_8BIT (type {:#04x})", pe[q + info]);
            let (w, h) = (u16le(pe, q + info + 2), u16le(pe, q + info + 4));
            ensure!(u16le(pe, q + pal) == 1 && u16le(pe, q + pal + 2) == 768, "unexpected palette layout");
            return Ok(HiiLogo { pe_off: soff + shl, pe_len: pe.len(), block: q + info, block_room: pal - info, palette: q + pal + 4, width: w, height: h });
        }
        q += len;
    }
    bail!("no image package in LogoDxe.efi")
}

/// 24-bit uncompressed BMP -> (width, height, RGB top-down).
fn read_bmp(b: &[u8]) -> Result<(usize, usize, Vec<[u8; 3]>)> {
    ensure!(b.len() > 54 && b.starts_with(b"BM") && u32le(b, 2) == b.len(), "not a valid BMP file");
    let (off, dib) = (u32le(b, 10), u32le(b, 14));
    ensure!(dib >= 40, "unsupported BMP header");
    let w = i32::from_le_bytes(b[18..22].try_into()?);
    let h = i32::from_le_bytes(b[22..26].try_into()?);
    ensure!(u16le(b, 28) == 24 && u32le(b, 30) == 0, "BMP must be 24 bit and uncompressed");
    ensure!(w > 0 && h != 0, "bad BMP size");
    let (w, top_down, hh) = (w as usize, h < 0, h.unsigned_abs() as usize);
    let stride = align(w * 3, 4);
    ensure!(off + stride * hh <= b.len(), "BMP pixel data truncated");
    let mut px = Vec::with_capacity(w * hh);
    for y in 0..hh {
        let row = off + stride * if top_down { y } else { hh - 1 - y };
        for x in 0..w {
            let p = &b[row + x * 3..];
            px.push([p[2], p[1], p[0]]);
        }
    }
    Ok((w, hh, px))
}

fn dist(a: [u8; 3], b: [u8; 3]) -> i32 {
    (0..3).map(|i| (a[i] as i32 - b[i] as i32).pow(2) * [3, 4, 2][i]).sum()
}

/// Palette of at most 256 colors (entry 0 is exact black) by median cut over the non-black colors.
fn make_palette(px: &[[u8; 3]]) -> Vec<[u8; 3]> {
    let mut hist = std::collections::BTreeMap::new();
    for p in px.iter().filter(|p| **p != [0, 0, 0]) {
        *hist.entry(*p).or_insert(0usize) += 1;
    }
    let mut boxes: Vec<Vec<([u8; 3], usize)>> = vec![hist.into_iter().collect()];
    while boxes.len() < 255 {
        // Split the box with the largest range (weighted by pixel count).
        let Some((bi, ch)) = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| b.len() > 1)
            .flat_map(|(i, b)| {
                (0..3).map(move |c| {
                    let (lo, hi) = b.iter().fold((255u8, 0u8), |(lo, hi), (p, _)| (lo.min(p[c]), hi.max(p[c])));
                    (i, c, (hi - lo) as usize * b.iter().map(|x| x.1).sum::<usize>())
                })
            })
            .max_by_key(|x| x.2)
            .map(|x| (x.0, x.1))
        else {
            break;
        };
        let mut b = boxes.swap_remove(bi);
        b.sort_by_key(|(p, _)| p[ch]);
        let total: usize = b.iter().map(|x| x.1).sum();
        let (mut acc, mut cut) = (0, 1);
        for (i, x) in b.iter().enumerate() {
            acc += x.1;
            if acc * 2 >= total {
                cut = (i + 1).min(b.len() - 1);
                break;
            }
        }
        let hi = b.split_off(cut);
        boxes.push(b);
        boxes.push(hi);
    }
    let mut pal = vec![[0u8, 0, 0]];
    for b in boxes {
        let n: usize = b.iter().map(|x| x.1).sum();
        if n == 0 {
            continue;
        }
        let avg = |c: usize| ((b.iter().map(|x| x.0[c] as usize * x.1).sum::<usize>() + n / 2) / n) as u8;
        pal.push([avg(0), avg(1), avg(2)]);
    }
    pal
}

/// Decodes the logo currently in the image into a 24-bit BMP.
fn extract(image: &[u8]) -> Result<Vec<u8>> {
    let l = analyze(image, false)?;
    let f = &l.inner_fv.files[l.logo];
    let body = file_data(&l.inner, &l.inner_fv, f);
    let h = find_hii_logo(body)?;
    let pe = &body[h.pe_off..h.pe_off + h.pe_len];
    let stride = align(h.width * 3, 4);
    let mut out = vec![0u8; 54 + stride * h.height];
    out[..2].copy_from_slice(b"BM");
    let total = out.len() as u32;
    out[2..6].copy_from_slice(&total.to_le_bytes());
    out[10..14].copy_from_slice(&54u32.to_le_bytes());
    out[14..18].copy_from_slice(&40u32.to_le_bytes());
    out[18..22].copy_from_slice(&(h.width as i32).to_le_bytes());
    out[22..26].copy_from_slice(&(h.height as i32).to_le_bytes());
    out[26..28].copy_from_slice(&1u16.to_le_bytes());
    out[28..30].copy_from_slice(&24u16.to_le_bytes());
    for y in 0..h.height {
        for x in 0..h.width {
            let idx = pe[h.block + 6 + y * h.width + x] as usize;
            let row = 54 + stride * (h.height - 1 - y) + x * 3;
            out[row..row + 3].copy_from_slice(&pe[h.palette + idx * 3..h.palette + idx * 3 + 3]); // palette is B,G,R like BMP
        }
    }
    Ok(out)
}

fn dump(image: &[u8]) -> Result<()> {
    let l = analyze(image, true)?;
    let f = &l.inner_fv.files[l.logo];
    let body = file_data(&l.inner, &l.inner_fv, f);
    let h = find_hii_logo(body)?;
    println!(
        "logo: {}x{} 8-bit HII image in LogoDxe.efi ({} bytes), room for {} pixels",
        h.width, h.height, h.pe_len, h.block_room - 7
    );
    Ok(())
}

/// Replaces the HII image in LogoDxe.efi by `bmp` (quantized to 256 colors). Layout of the PE and the file stays.
fn patch_logo_file(file: &mut [u8], hdr_len: usize, bmp: &[u8]) -> Result<()> {
    let (w, h, px) = read_bmp(bmp)?;
    let info = find_hii_logo(&file[hdr_len..])?;
    ensure!(
        w <= 0xFFFF && h <= 0xFFFF && w * h + 7 <= info.block_room,
        "{w}x{h} = {} pixels do not fit: the image slot holds {} pixels ({}x{} in the original)",
        w * h,
        info.block_room - 7,
        info.width,
        info.height
    );
    let pal = make_palette(&px);
    let pe = &mut file[hdr_len + info.pe_off..hdr_len + info.pe_off + info.pe_len];
    let block = &mut pe[info.block..info.block + info.block_room];
    block.fill(0);
    block[0] = 0x14;
    block[1] = 1; // palette 1
    block[2..4].copy_from_slice(&(w as u16).to_le_bytes());
    block[4..6].copy_from_slice(&(h as u16).to_le_bytes());
    for (i, p) in px.iter().enumerate() {
        let idx = if *p == [0, 0, 0] { 0 } else { (0..pal.len()).min_by_key(|&j| dist(*p, pal[j])).unwrap() };
        block[6 + i] = idx as u8;
    }
    // block[6 + w*h] = 0 is IIBT_END; the rest of the slot stays zero.
    let pal_bytes = &mut pe[info.palette..info.palette + 768];
    pal_bytes.fill(0);
    for (i, c) in pal.iter().enumerate() {
        pal_bytes[i * 3..i * 3 + 3].copy_from_slice(&[c[2], c[1], c[0]]);
    }
    Ok(())
}

fn patch(image: &[u8], bmp: &[u8]) -> Result<Vec<u8>> {
    let mut l = analyze(image, false)?;

    // 1. Swap the HII image inside LogoDxe.efi (file stays the same size).
    let f = l.inner_fv.files[l.logo].clone();
    let at = l.inner_fv.base + f.off;
    let mut file = l.inner[at..at + f.size].to_vec();
    patch_logo_file(&mut file, f.hdr_len, bmp)?;
    fix_ffs_checksums(&mut file);
    let mut inner = l.inner.clone();
    {
        let (fv_base, fv_len) = (l.inner_fv.base, l.inner_fv.len);
        let vol = &mut inner[fv_base..fv_base + fv_len];
        replace_file(vol, &l.inner_fv, l.logo, &file).context("DXE FV")?;
    }
    // 2. Recompress and rebuild the GUID-defined section and the compact FFS file.
    let packed = lzma_compress(&inner)?;
    let old = &l.outer.files[l.compact];
    let old_body = file_data(image, &l.outer, old);
    let (gs_off, gs_size, _) = l.guid_sec;
    let data_off = u16le(old_body, gs_off + 20);
    let mut sec = old_body[gs_off..gs_off + data_off].to_vec();
    sec.extend_from_slice(&packed);
    let n = sec.len();
    ensure!(n < 0xFF_FFFF, "section too large");
    sec[0] = n as u8;
    sec[1] = (n >> 8) as u8;
    sec[2] = (n >> 16) as u8;
    let mut cbody = old_body[..gs_off].to_vec();
    cbody.extend_from_slice(&sec);
    let tail = &old_body[align(gs_off + gs_size, 4).min(old_body.len())..];
    if !tail.is_empty() {
        while cbody.len() % 4 != 0 {
            cbody.push(0);
        }
        cbody.extend_from_slice(tail);
    }
    let hb = l.outer.base + old.off;
    let mut cfile = image[hb..hb + old.hdr_len].to_vec();
    cfile.extend_from_slice(&cbody);
    // If the file would end up a few bytes short of the 8 byte alignment of the old end, keep the gap >= pad size.
    let old_end = align(old.off + old.size, 8);
    let last = l.compact + 1 == l.outer.files.len();
    if !last {
        let gap = old_end.saturating_sub(align(old.off + cfile.len(), 8));
        if gap > 0 && gap < FFS_HDR {
            let want = align(old_end - FFS_HDR - old.off, 8).max(cfile.len());
            cfile.resize(want.min(old_end - old.off), 0); // trailing zeros are ignored by the LZMA decoder
        }
    }
    let n = cfile.len();
    set_ffs_size(&mut cfile, n)?;
    fix_ffs_checksums(&mut cfile);
    let mut out = image.to_vec();
    let (ob, ol) = (l.outer.base, l.outer.len);
    replace_file(&mut out[ob..ob + ol], &l.outer, l.compact, &cfile).context("outer FV")?;
    l.inner = inner;
    Ok(out)
}

/// Parses the patched image again and compares everything that must not change.
fn verify(orig: &[u8], new: &[u8], bmp: &[u8]) -> Result<()> {
    ensure!(orig.len() == new.len(), "image size changed");
    let a = analyze(orig, false)?;
    let b = analyze(new, false)?;
    ensure!(a.outer.len == b.outer.len && a.inner_fv.len == b.inner_fv.len, "FV length changed");
    ensure!(orig[..a.outer.hdr_len] == new[..b.outer.hdr_len], "outer FV header changed");
    let (s, e) = (a.inner_fv.base, a.inner_fv.base + a.inner_fv.len);
    ensure!(a.inner[..a.inner_fv.hdr_len + s] == b.inner[..b.inner_fv.hdr_len + s], "DXE FV header changed");
    ensure!(a.inner[..s] == b.inner[..s] && a.inner[e..] == b.inner[e..], "data outside the DXE FV changed");
    // Everything behind the outer FV (SEC/reset vector) is untouched.
    ensure!(orig[a.outer.len..] == new[b.outer.len..], "data after the outer FV changed");
    // Same files in the DXE FV, all but the logo with identical bytes.
    ensure!(a.inner_fv.files.len() <= b.inner_fv.files.len() && b.inner_fv.files.len() <= a.inner_fv.files.len() + 1, "file count");
    for (i, f) in a.inner_fv.files.iter().enumerate() {
        let g = &b.inner_fv.files[i];
        ensure!(f.name == g.name && f.off == g.off, "file {i} moved");
        if i != a.logo {
            let (x, y) = (a.inner_fv.base + f.off, b.inner_fv.base + g.off);
            ensure!(a.inner[x..x + f.size] == b.inner[y..y + g.size], "file {} changed", fmt_guid(&f.name));
        }
    }
    let (_, w, h) = {
        let f = &b.inner_fv.files[b.logo];
        let hl = find_hii_logo(file_data(&b.inner, &b.inner_fv, f))?;
        ((), hl.width, hl.height)
    };
    let (bw, bh, _) = read_bmp(bmp)?;
    ensure!((w, h) == (bw, bh), "logo size in the image differs from the BMP");
    // The decompressed DXE FV must have exactly the original size.
    ensure!(a.inner.len() == b.inner.len(), "decompressed size changed");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["dump", img] => dump(&std::fs::read(img)?),
        ["extract", img, out] => Ok(std::fs::write(out, extract(&std::fs::read(img)?)?)?),
        ["patch", img, bmp, out] => {
            let image = std::fs::read(img)?;
            let bmp = std::fs::read(bmp)?;
            let l0 = analyze(&image, false)?;
            let old_size = l0.outer.files[l0.compact].size;
            let new = patch(&image, &bmp)?;
            verify(&image, &new, &bmp)?;
            std::fs::write(out, &new)?;
            let l = analyze(&new, false)?;
            let c = &l.outer.files[l.compact];
            println!("wrote {out}: {} bytes, compact file {} -> {} bytes, BMP {} bytes, verified", new.len(), old_size, c.size, bmp.len());
            Ok(())
        }
        _ => bail!("usage: ovmf-logo dump <OVMF_CODE.fd> | ovmf-logo patch <OVMF_CODE.fd> <logo.bmp> <out.fd>"),
    }
}

