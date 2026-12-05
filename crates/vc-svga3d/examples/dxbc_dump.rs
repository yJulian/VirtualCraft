//! Shows a DXBC container: fxc's disassembly when it understands the
//! shader, and the opcode of every instruction (to find what D3D rejects).
//! Usage: dxbc_dump <file.dxbc>...

#[cfg(windows)]
fn main() {
    use windows::Win32::Graphics::Direct3D::Fxc::D3DDisassemble;

    for path in std::env::args().skip(1) {
        let mut data = std::fs::read(&path).expect("read");
        // HLSL source: compile it as ps_4_0 first (to compare encodings).
        if path.ends_with(".hlsl") {
            use windows::core::{s, PCSTR};
            use windows::Win32::Graphics::Direct3D::{Fxc::D3DCompile, ID3DBlob, ID3DInclude};
            let mut code: Option<ID3DBlob> = None;
            // SAFETY: valid source buffer and out-pointer.
            unsafe {
                D3DCompile(data.as_ptr() as *const _, data.len(), PCSTR::null(), None, None::<&ID3DInclude>, s!("main"), s!("ps_4_0"), 0, 0, &mut code, None)
                    .expect("compile");
                let b = code.unwrap();
                data = std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize()).to_vec();
            }
        }
        println!("== {path} ({} bytes)", data.len());
        // SAFETY: valid buffer.
        match unsafe { D3DDisassemble(data.as_ptr() as *const _, data.len(), 0, None) } {
            Ok(b) => {
                // SAFETY: blob memory is valid while `b` lives.
                let text = unsafe { std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize()) };
                println!("{}", String::from_utf8_lossy(text));
            }
            Err(e) => println!("(fxc cannot disassemble it: {e})"),
        }
        create_with_debug_layer(&data);
        // Build the container again from its tokens with the current code.
        if !path.ends_with(".hlsl") {
            let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            if let Some(o) = (0..u32_at(28) as usize).map(|c| u32_at(32 + c * 4) as usize).find(|&o| &data[o..o + 2] == b"SH") {
                let mut words: Vec<u32> =
                    data[o + 8..o + 8 + u32_at(o + 4) as usize].chunks_exact(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
                println!("version {:#010x} length {}", words[0], words[1]);
                // VC_STRIP=<opcode>,...: leave these instructions out (experiments).
                if let Ok(strip) = std::env::var("VC_STRIP") {
                    let strip: Vec<u32> = strip.split(',').filter_map(|s| s.parse().ok()).collect();
                    let mut out = words[..2].to_vec();
                    let mut i = 2;
                    while i < words.len() {
                        let opcode = words[i] & 0x7FF;
                        let len = if opcode == 53 { words[i + 1] as usize } else { ((words[i] >> 24) & 0x7F) as usize };
                        if !strip.contains(&opcode) {
                            out.extend_from_slice(&words[i..i + len]);
                        }
                        i += len;
                    }
                    out[1] = out.len() as u32;
                    words = out;
                }
                let tokens: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
                let tokens = &tokens[..];
                let stage = match u32_at(o + 8) >> 16 {
                    0 => 2,
                    1 => 1,
                    _ => 3,
                };
                match vc_svga3d::dxbc::from_vgpu10(stage, tokens) {
                    Ok(rebuilt) => {
                        print!("rebuilt: ");
                        create_with_debug_layer(&rebuilt);
                    }
                    Err(e) => println!("rebuild failed: {e}"),
                }
            }
        }
        let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        for c in 0..u32_at(28) as usize {
            let off = u32_at(32 + c * 4) as usize;
            if &data[off..off + 4] != b"SHDR" && &data[off..off + 4] != b"SHEX" {
                continue;
            }
            let words: Vec<u32> = data[off + 8..off + 8 + u32_at(off + 4) as usize]
                .chunks_exact(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .collect();
            let mut i = 2;
            while i < words.len() {
                let opcode = words[i] & 0x7FF;
                let len = if opcode == 53 { words[i + 1] as usize } else { ((words[i] >> 24) & 0x7F) as usize };
                println!("{i:5}: opcode {opcode:3} len {len:2}  {:08x?}", &words[i..(i + len.max(1)).min(words.len())]);
                i += len.max(1);
            }
        }
    }
}

/// Creates the shader on a debug device and prints what the debug layer says.
#[cfg(windows)]
fn create_with_debug_layer(data: &[u8]) {
    use windows::core::Interface;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::*;
    use windows::Win32::Graphics::Direct3D11::*;

    let (mut device, mut level) = (None, D3D_FEATURE_LEVEL::default());
    // SAFETY: out-pointers to locals.
    let r = unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_WARP,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_DEBUG,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            Some(&mut level),
            None,
        )
    };
    let Some(device): Option<ID3D11Device> = device.filter(|_| r.is_ok()) else {
        println!("(no debug device: {r:?})");
        return;
    };
    // Program type: high word of the first SHDR token; find it through the chunk table.
    let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
    let shdr = (0..u32_at(28) as usize).map(|c| u32_at(32 + c * 4) as usize).find(|&o| &data[o..o + 2] == b"SH").unwrap();
    // SAFETY: the runtime validates the container.
    let result = unsafe {
        match u32_at(shdr + 8) >> 16 {
            0 => device.CreatePixelShader(data, None::<&ID3D11ClassLinkage>, None).map(|_| ()),
            1 => device.CreateVertexShader(data, None::<&ID3D11ClassLinkage>, None).map(|_| ()),
            _ => device.CreateGeometryShader(data, None::<&ID3D11ClassLinkage>, None).map(|_| ()),
        }
    };
    println!("create: {result:?}");
    let Ok(queue) = device.cast::<ID3D11InfoQueue>() else { return };
    // SAFETY: two-call pattern for each message.
    unsafe {
        for i in 0..queue.GetNumStoredMessages() {
            let mut len = 0usize;
            let _ = queue.GetMessage(i, None, &mut len);
            let mut buf = vec![0u64; len.div_ceil(8)];
            let msg = buf.as_mut_ptr() as *mut D3D11_MESSAGE;
            if queue.GetMessage(i, Some(msg), &mut len).is_ok() {
                let m = &*msg;
                let text = std::slice::from_raw_parts(m.pDescription, m.DescriptionByteLength);
                println!("debug layer: {}", String::from_utf8_lossy(text).trim_end_matches('\0'));
            }
        }
    }
}

#[cfg(not(windows))]
fn main() {}
