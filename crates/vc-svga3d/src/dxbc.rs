//! VGPU10 shaders → DXBC containers for Direct3D 11.
//!
//! The guest's shader bytecode is a Shader Model 4/5 token stream as D3D
//! uses it, followed by an `SVGA3dDXSignatureHeader` and signature entries.
//! D3D 11 wants a DXBC container with input/output signature chunks and a
//! checksum it verifies, so the host builds one. Signature elements have no
//! names in the protocol; system values get their `SV_*` names, everything
//! else is called `ATTRIB` with the register as semantic index, which links
//! the stages register by register (as the guest driver assigns them) and
//! matches the input layouts the renderer builds.

use crate::proto::shader_type;

/// Largest shader bytecode accepted.
pub const MAX_SHADER_SIZE: u32 = 1 << 20;

const SIGNATURE_VERSION: u32 = 0x08a9_2d12;

/// Program types in the version token.
const PROGRAM_PIXEL: u32 = 0;
const PROGRAM_VERTEX: u32 = 1;
const PROGRAM_GEOMETRY: u32 = 2;

/// `D3D_NAME` values (identical to `SVGA3dDXSignatureSemanticName`).
const NAME_UNDEFINED: u32 = 0;
#[cfg(test)]
const NAME_POSITION: u32 = 1;
const NAME_TARGET: u32 = 64;
const NAME_DEPTH: u32 = 65;

/// `D3D_REGISTER_COMPONENT_TYPE`
const COMPONENT_UINT32: u32 = 1;
const COMPONENT_FLOAT32: u32 = 3;

/// Name used for elements that are not system values.
pub const ATTRIB: &str = "ATTRIB";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SigEntry {
    register: u32,
    semantic: u32,
    mask: u32,
    component_type: u32,
}

fn word(code: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(code.get(i * 4..i * 4 + 4)?.try_into().ok()?))
}

fn system_value_name(semantic: u32) -> Option<&'static str> {
    Some(match semantic {
        1 => "SV_Position",
        2 => "SV_ClipDistance",
        3 => "SV_CullDistance",
        4 => "SV_RenderTargetArrayIndex",
        5 => "SV_ViewportArrayIndex",
        6 => "SV_VertexID",
        7 => "SV_PrimitiveID",
        8 => "SV_InstanceID",
        9 => "SV_IsFrontFace",
        10 => "SV_SampleIndex",
        11..=19 | 21 | 22 => "SV_TessFactor",
        20 => "SV_InsideTessFactor",
        _ => return None,
    })
}

/// Builds a DXBC container from guest shader bytecode of `SVGA3dShaderType`
/// `ty`.
pub fn from_vgpu10(ty: u32, code: &[u8]) -> Result<Vec<u8>, &'static str> {
    let version = word(code, 0).ok_or("shader too short")?;
    let len = word(code, 1).ok_or("shader too short")? as usize;
    let program = version >> 16;
    let major = (version >> 4) & 0xF;
    let expected = match ty {
        shader_type::VS => PROGRAM_VERTEX,
        shader_type::PS => PROGRAM_PIXEL,
        shader_type::GS => PROGRAM_GEOMETRY,
        _ => return Err("shader stage"),
    };
    if program != expected || !(4..=5).contains(&major) {
        return Err("shader version token");
    }
    if len < 2 || len * 4 > code.len() {
        return Err("shader length token");
    }
    let tokens = &code[..len * 4];
    // Without a signature block (Mesa sends none) the declarations tell.
    let (inputs, outputs) = match parse_signatures(&code[len * 4..]) {
        Some(sigs) => sigs,
        None => declared_signatures(tokens).ok_or("shader declarations")?,
    };
    let ps = ty == shader_type::PS;
    let chunks: [(&[u8; 4], Vec<u8>); 3] = [
        (b"ISGN", signature_chunk(&inputs, false, ps)),
        (b"OSGN", signature_chunk(&outputs, true, ps)),
        (if major == 5 { b"SHEX" } else { b"SHDR" }, patch_tokens(tokens).ok_or("shader instructions")?),
    ];
    Ok(container(&chunks))
}

/// The signature block after the tokens: inputs and outputs.
fn parse_signatures(sig: &[u8]) -> Option<(Vec<SigEntry>, Vec<SigEntry>)> {
    if word(sig, 0)? != SIGNATURE_VERSION {
        return None;
    }
    let (n_in, n_out, n_patch) = (word(sig, 1)? as usize, word(sig, 2)? as usize, word(sig, 3)? as usize);
    if n_in > 64 || n_out > 64 || n_patch > 64 {
        return None;
    }
    let entry = |i: usize| -> Option<SigEntry> {
        let w = 4 + i * 5;
        Some(SigEntry { register: word(sig, w)?, semantic: word(sig, w + 1)?, mask: word(sig, w + 2)?, component_type: word(sig, w + 3)? })
    };
    let inputs = (0..n_in).map(entry).collect::<Option<Vec<_>>>()?;
    let outputs = (n_in..n_in + n_out).map(entry).collect::<Option<Vec<_>>>()?;
    Some((inputs, outputs))
}

/// SM4 opcodes (`D3D10_SB_OPCODE_TYPE`) of the declarations that make up
/// the signatures.
mod op {
    pub const CUSTOMDATA: u32 = 53;
    pub const DCL_INPUT: u32 = 95;
    pub const DCL_INPUT_SGV: u32 = 96;
    pub const DCL_INPUT_SIV: u32 = 97;
    pub const DCL_INPUT_PS_SGV: u32 = 99;
    pub const DCL_INPUT_PS_SIV: u32 = 100;
    pub const DCL_OUTPUT: u32 = 101;
    pub const DCL_OUTPUT_SGV: u32 = 102;
    pub const DCL_OUTPUT_SIV: u32 = 103;

    /// Operand types
    pub const OPERAND_INPUT: u32 = 1;
    pub const OPERAND_OUTPUT: u32 = 2;
    pub const OPERAND_OUTPUT_DEPTH: u32 = 12;
}

/// The token stream with the declarations D3D drivers expect: generated
/// system values (vertex, instance and primitive id, front face, sample
/// index) declared as `dcl_input_sgv`/`dcl_input_ps_sgv`. Mesa declares
/// them with the `_siv` forms; D3D accepts the shader, but the driver then
/// supplies zeros (GTK's quads, positioned by vertex id, vanish).
fn patch_tokens(tokens: &[u8]) -> Option<Vec<u8>> {
    let mut words: Vec<u32> = tokens.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let mut i = 2;
    while i < words.len() {
        let t = words[i];
        let opcode = t & 0x7FF;
        let len = if opcode == op::CUSTOMDATA { *words.get(i + 1)? as usize } else { ((t >> 24) & 0x7F) as usize };
        if len == 0 || i + len > words.len() {
            return None;
        }
        let generated = (6..=10).contains(&words[i + len - 1]);
        if generated && (opcode == op::DCL_INPUT_SIV || opcode == op::DCL_INPUT_PS_SIV) {
            words[i] = (t & !0x7FF) | (opcode - 1);
        }
        i += len;
    }
    Some(words.iter().flat_map(|w| w.to_le_bytes()).collect())
}

/// Input and output signatures from the `dcl_input*`/`dcl_output*`
/// declarations of a token stream (`None` if it is malformed).
fn declared_signatures(tokens: &[u8]) -> Option<(Vec<SigEntry>, Vec<SigEntry>)> {
    let words: Vec<u32> = tokens.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let (mut inputs, mut outputs) = (Vec::new(), Vec::new());
    let mut i = 2;
    while i < words.len() {
        let t = words[i];
        let opcode = t & 0x7FF;
        let len = if opcode == op::CUSTOMDATA { *words.get(i + 1)? as usize } else { ((t >> 24) & 0x7F) as usize };
        let instr = words.get(i..i.checked_add(len)?)?;
        if len == 0 {
            return None;
        }
        if (op::DCL_INPUT..=op::DCL_OUTPUT_SIV).contains(&opcode) {
            let operand = *instr.get(1)?;
            // An extended operand token follows the operand token.
            let index_at = if operand >> 31 != 0 { 3 } else { 2 };
            let kind = (operand >> 12) & 0xFF;
            let dims = (operand >> 20) & 3;
            // Four components with a component mask; otherwise all of them.
            let mask = if operand & 3 == 2 && (operand >> 2) & 3 == 0 { (operand >> 4) & 0xF } else { 0xF };
            let semantic = match opcode {
                op::DCL_INPUT_SGV | op::DCL_INPUT_SIV | op::DCL_INPUT_PS_SGV | op::DCL_INPUT_PS_SIV | op::DCL_OUTPUT_SGV | op::DCL_OUTPUT_SIV => {
                    *instr.last()?
                }
                _ => NAME_UNDEFINED,
            };
            let entry = match (kind, dims) {
                // GS inputs are v[vertex][register]: the last index is the register.
                (op::OPERAND_INPUT | op::OPERAND_OUTPUT, 1 | 2) => {
                    SigEntry { register: *instr.get(index_at + dims as usize - 1)?, semantic, mask, component_type: 0 }
                }
                (op::OPERAND_OUTPUT_DEPTH, _) => SigEntry { register: u32::MAX, semantic, mask: 1, component_type: 0 },
                // Inputs without a register (primitive id in the GS, ...) are not in signatures.
                _ => {
                    i += len;
                    continue;
                }
            };
            let list = if opcode >= op::DCL_OUTPUT { &mut outputs } else { &mut inputs };
            // Several declarations of one register (packed components) are one element.
            match list.iter_mut().find(|e: &&mut SigEntry| e.register == entry.register && e.semantic == entry.semantic) {
                Some(e) => e.mask |= entry.mask,
                None => list.push(entry),
            }
        }
        i += len;
    }
    for list in [&mut inputs, &mut outputs] {
        list.sort_by_key(|e| e.register);
    }
    Some((inputs, outputs))
}

/// An `ISGN`/`OSGN` chunk body.
fn signature_chunk(entries: &[SigEntry], output: bool, pixel_shader: bool) -> Vec<u8> {
    let mut names: Vec<&str> = Vec::new();
    // name, semantic index, system value, component type, register, mask, read/write mask
    let mut elems: Vec<(&str, u32, u32, u32, u32, u8, u8)> = Vec::new();
    for e in entries {
        let (name, sysval, index, register, mask) = if output && pixel_shader && e.register == u32::MAX {
            ("SV_Depth", NAME_DEPTH, 0, u32::MAX, 1)
        } else if output && pixel_shader && e.semantic == NAME_UNDEFINED {
            ("SV_Target", NAME_TARGET, e.register, e.register, e.mask)
        } else if let Some(name) = system_value_name(e.semantic) {
            let index = elems.iter().filter(|(n, ..)| *n == name).count() as u32;
            (name, e.semantic, index, e.register, e.mask)
        } else {
            (ATTRIB, NAME_UNDEFINED, e.register, e.register, e.mask)
        };
        if !names.contains(&name) {
            names.push(name);
        }
        // Like fxc: pixel shader outputs are identified by name only.
        let sysval = if matches!(sysval, NAME_TARGET | NAME_DEPTH) { NAME_UNDEFINED } else { sysval };
        let component = match (e.component_type, sysval) {
            // array indices, vertex/primitive/instance id, front face, sample index
            (0, 4..=10) => COMPONENT_UINT32,
            (0, _) => COMPONENT_FLOAT32,
            (t, _) => t,
        };
        // Inputs: components read; outputs: components never written.
        let rw = if output { 0 } else { mask };
        elems.push((name, index, sysval, component, register, mask as u8, rw as u8));
    }
    let header = 8 + elems.len() * 24;
    let mut strings = Vec::new();
    let mut name_offsets = Vec::new();
    for n in &names {
        name_offsets.push((*n, header + strings.len()));
        strings.extend_from_slice(n.as_bytes());
        strings.push(0);
    }
    while strings.len() % 4 != 0 {
        strings.push(0);
    }
    let mut out = Vec::with_capacity(header + strings.len());
    out.extend_from_slice(&(elems.len() as u32).to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    for (name, index, sysval, component, register, mask, rw) in elems {
        let off = name_offsets.iter().find(|(n, _)| *n == name).expect("collected above").1;
        for v in [off as u32, index, sysval, component, register] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&[mask, rw, 0, 0]);
    }
    out.extend_from_slice(&strings);
    out
}

/// A DXBC container around `chunks`, with its checksum.
fn container(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let header = 32 + chunks.len() * 4;
    let total = header + chunks.iter().map(|(_, c)| 8 + c.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DXBC");
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut off = header;
    for (_, c) in chunks {
        out.extend_from_slice(&(off as u32).to_le_bytes());
        off += 8 + c.len();
    }
    for (tag, c) in chunks {
        out.extend_from_slice(*tag);
        out.extend_from_slice(&(c.len() as u32).to_le_bytes());
        out.extend_from_slice(c);
    }
    let sum = checksum(&out);
    out[4..20].copy_from_slice(&sum);
    out
}

/// The DXBC checksum: MD5 over everything after the checksum field, with
/// the bit count placed at the start of the last block instead of the end.
pub fn checksum(dxbc: &[u8]) -> [u8; 16] {
    let data = &dxbc[20..];
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let full = data.len() & !63;
    for block in data[..full].chunks_exact(64) {
        md5_block(&mut state, block);
    }
    let rest = &data[full..];
    let bits = (data.len() as u32).wrapping_mul(8);
    let tail = |block: &mut [u8; 64]| {
        block[0..4].copy_from_slice(&bits.to_le_bytes());
        block[60..64].copy_from_slice(&((bits >> 2) | 1).to_le_bytes());
    };
    let mut block = [0u8; 64];
    if rest.len() >= 56 {
        block[..rest.len()].copy_from_slice(rest);
        block[rest.len()] = 0x80;
        md5_block(&mut state, &block);
        // The second block holds only the bit counts.
        block.fill(0);
        tail(&mut block);
        md5_block(&mut state, &block);
    } else {
        block[4..4 + rest.len()].copy_from_slice(rest);
        block[4 + rest.len()] = 0x80;
        tail(&mut block);
        md5_block(&mut state, &block);
    }
    let mut out = [0u8; 16];
    for (i, s) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&s.to_le_bytes());
    }
    out
}

// The round index selects the shift, the constant and the message word.
#[allow(clippy::needless_range_loop)]
fn md5_block(state: &mut [u32; 4], block: &[u8]) {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16,
        23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k = |i: usize| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
    let m: Vec<u32> = block.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let t = d;
        d = c;
        c = b;
        b = b.wrapping_add(a.wrapping_add(f).wrapping_add(k(i)).wrapping_add(m[g]).rotate_left(S[i]));
        a = t;
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain MD5 built from the same block function, against RFC 1321.
    fn md5(data: &[u8]) -> [u8; 16] {
        let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&((data.len() as u64) * 8).to_le_bytes());
        for block in msg.chunks_exact(64) {
            md5_block(&mut state, block);
        }
        let mut out = [0u8; 16];
        for (i, s) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&s.to_le_bytes());
        }
        out
    }

    #[test]
    fn md5_block_function() {
        let hex = |d: [u8; 16]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(md5(b"The quick brown fox jumps over the lazy dog")), "9e107d9d372bb6826bd81d3542a419d6");
    }

    #[test]
    fn signatures_name_system_values_and_targets() {
        let mut code = vec![];
        let mut push = |v: u32| code.extend_from_slice(&v.to_le_bytes());
        // ps_4_0, length 2 (no instructions), then 1 input (SV_Position) and 2 outputs.
        push(0x0000_0040);
        push(2);
        for v in [SIGNATURE_VERSION, 1, 2, 0] {
            push(v);
        }
        for v in [0, NAME_POSITION, 0xF, 0, 0, 0, 0, 0xF, 0, 0, u32::MAX, 0, 1, 0, 0] {
            push(v);
        }
        let dxbc = from_vgpu10(shader_type::PS, &code).unwrap();
        assert_eq!(&dxbc[0..4], b"DXBC");
        assert_eq!(dxbc[4..20], checksum(&dxbc));
        let text = String::from_utf8_lossy(&dxbc);
        assert!(text.contains("SV_Position") && text.contains("SV_Target") && text.contains("SV_Depth"));
        assert!(from_vgpu10(shader_type::VS, &code).is_err());
        // Without the signature block the (empty) declarations are used;
        // a token stream shorter than its length token is an error.
        assert!(from_vgpu10(shader_type::PS, &code[..8]).is_ok());
        assert!(from_vgpu10(shader_type::PS, &code[..4]).is_err());
        let mut short = code[..8].to_vec();
        short[4] = 3;
        assert!(from_vgpu10(shader_type::PS, &short).is_err());
    }
}
