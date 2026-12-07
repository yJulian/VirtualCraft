//! Clipboard sync while a VM display is open: text and images copied on the
//! host go to the guest and the other way round, depending on
//! `display.clipboard`.
//!
//! The guest side is the VMM's `vc-clipboard-get/-set` (see `vc_core::runtime::
//! ClipboardLink`). Echo loops are avoided by remembering the last text or
//! image each side handed over (hash) and the guest's change counter. Images
//! travel as PNG files (at most 16 MiB; open-vm-tools guests take 4 MiB).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vc_core::runtime::ClipboardLink;
use vc_core::{ClipboardMode, VmBundle};

const POLL: Duration = Duration::from_millis(300);
/// The largest PNG that is sent to the guest.
const MAX_PNG: usize = 16 << 20;

fn hash(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

fn hash_image(img: &arboard::ImageData) -> u64 {
    let mut h = DefaultHasher::new();
    (img.width, img.height).hash(&mut h);
    img.bytes.hash(&mut h);
    h.finish() ^ 1
}

/// A counter that grows with every change of the host clipboard.
#[cfg(windows)]
fn sequence() -> u32 {
    // SAFETY: plain Win32 call without arguments.
    unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

#[cfg(not(windows))]
fn sequence() -> u32 {
    0
}

/// RGBA pixels as a PNG file.
fn encode_png(img: &arboard::ImageData) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, img.width as u32, img.height as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Fast);
    let mut w = enc.write_header().ok()?;
    w.write_image_data(&img.bytes).ok()?;
    w.finish().ok()?;
    Some(out)
}

/// A PNG file as RGBA pixels (any color type or depth).
fn decode_png(data: &[u8]) -> Option<arboard::ImageData<'static>> {
    let mut dec = png::Decoder::new(Cursor::new(data));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buf).ok()?;
    let (w, h) = (frame.width as usize, frame.height as usize);
    let src = &buf[..frame.buffer_size()];
    let rgba: Vec<u8> = match frame.color_type {
        png::ColorType::Rgba => src.to_vec(),
        png::ColorType::Rgb => src.chunks_exact(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => src.chunks_exact(2).flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        png::ColorType::Grayscale => src.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    (rgba.len() == w * h * 4).then(|| arboard::ImageData { width: w, height: h, bytes: rgba.into() })
}

/// What the two sides last handed over.
#[derive(Default)]
struct State {
    /// Hash of the host text or image the guest already has (or gave us).
    synced: Option<u64>,
    /// The guest's change counter at the last look.
    serial: Option<u64>,
    /// The host clipboard sequence number at the last look, and whether the
    /// image seen then still has to reach a guest that was not ready.
    seq: Option<u32>,
    pending_image: bool,
}

/// Runs the sync on a background thread until `stop` is set.
pub fn spawn(vm: &VmBundle, stop: Arc<AtomicBool>) {
    let mode = vm.config.display.clipboard;
    if mode == ClipboardMode::Off {
        return;
    }
    let vm = vm.clone();
    std::thread::spawn(move || run(&vm, mode, &stop));
}

fn run(vm: &VmBundle, mode: ClipboardMode, stop: &AtomicBool) {
    let Ok(mut host) = arboard::Clipboard::new() else { return };
    let mut state = State::default();
    let mut link: Option<ClipboardLink> = None;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(POLL);
        if link.is_none() {
            match ClipboardLink::open(vm) {
                Ok(l) => link = Some(l),
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
        }
        if step(link.as_mut().unwrap(), &mut host, mode, &mut state).is_err() {
            // The VM restarted or the VMM has no clipboard: reconnect later.
            link = None;
            state.serial = None;
            state.pending_image = false;
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

fn step(link: &mut ClipboardLink, host: &mut arboard::Clipboard, mode: ClipboardMode, st: &mut State) -> anyhow::Result<()> {
    let guest = link.get()?;
    // Guest to host: the first reading is the baseline, not news.
    if let Some(seen) = st.serial {
        if seen != guest.serial && mode == ClipboardMode::Both {
            if guest.image_latest {
                if let Some(img) = decode_png(&link.get_image()?) {
                    st.synced = Some(hash_image(&img));
                    if host.set_image(img).is_ok() {
                        // Our own change, not news for the host-to-guest side.
                        st.seq = Some(sequence());
                    }
                }
            } else {
                st.synced = Some(hash(&guest.text));
                let _ = host.set_text(guest.text.clone());
            }
        }
    }
    st.serial = Some(guest.serial);
    // Host to guest: text first, a picture only when there is no text.
    if let Some(text) = host.get_text().ok().filter(|t| !t.is_empty()) {
        st.seq = Some(sequence());
        let h = hash(&text);
        if st.synced != Some(h) {
            // Without a guest agent there is nobody to take it: try again later.
            if link.set(&text)? {
                st.synced = Some(h);
            }
        }
        return Ok(());
    }
    let seq = sequence();
    if st.seq != Some(seq) || st.pending_image {
        st.seq = Some(seq);
        st.pending_image = false;
        if let Ok(img) = host.get_image() {
            let h = hash_image(&img);
            if st.synced != Some(h) {
                match encode_png(&img) {
                    Some(png) if png.len() <= MAX_PNG => {
                        if link.set_image(&png)? {
                            st.synced = Some(h);
                        } else {
                            st.pending_image = true;
                        }
                    }
                    _ => {
                        eprintln!("clipboard: the image is over {} MiB as PNG, not shared with the guest", MAX_PNG >> 20);
                        st.synced = Some(h);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_round_trip() {
        let img = arboard::ImageData { width: 3, height: 2, bytes: (0..24u8).map(|v| v * 9).collect::<Vec<_>>().into() };
        let png = encode_png(&img).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        let back = decode_png(&png).unwrap();
        assert_eq!((back.width, back.height), (3, 2));
        assert_eq!(back.bytes, img.bytes);
        assert_eq!(hash_image(&back), hash_image(&img));
    }

    #[test]
    fn other_color_types_become_rgba() {
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, 2, 1);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&[1, 2, 3, 4, 5, 6]).unwrap();
        assert_eq!(&*decode_png(&out).unwrap().bytes, &[1, 2, 3, 255, 4, 5, 6, 255]);
        assert!(decode_png(b"nope").is_none());
    }
}
