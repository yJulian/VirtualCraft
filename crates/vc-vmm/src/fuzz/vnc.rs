//! Target: the VNC server, fed by a hostile client over a loopback socket.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use crate::vnc::{serve_one, CursorImage, Frame, VncHost};

struct Host;

impl VncHost for Host {
    fn frame(&self) -> Option<Frame> {
        let (w, h) = (40u32, 30u32);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for (i, p) in rgba.chunks_exact_mut(4).enumerate() {
            p.copy_from_slice(&[(i % 7) as u8 * 30, (i / 40) as u8 * 8, 0x40, 255]);
        }
        let cursor = CursorImage { visible: true, x: 3, y: 2, width: 4, height: 4, hot_x: 1, hot_y: 1, serial: 1, rgba: vec![0x80; 64] };
        Some(Frame { width: w, height: h, rgba, cursor: Some(cursor) })
    }
    fn key(&self, _qcode: &str, _down: bool) {}
    fn pointer(&self, _x: f64, _y: f64, _buttons: u8, _wheel: i32) {}
    fn clipboard(&self, _text: &str) {}
    fn resize(&self, _width: u32, _height: u32) -> bool {
        true
    }
}

/// The client side of a handshake without password, then the fuzz input as
/// the stream of client messages.
pub fn vnc(data: &[u8]) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else { return };
    let Ok(addr) = listener.local_addr() else { return };
    let server = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = serve_one(stream, Arc::new(Host), None);
        }
    });
    if let Ok(mut c) = TcpStream::connect(addr) {
        let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
        let mut hello = [0u8; 12];
        let _ = c.read_exact(&mut hello);
        let mut open = b"RFB 003.008\n".to_vec();
        // Skip the handshake in some inputs, to fuzz it too.
        if data.first().is_none_or(|b| b % 4 != 0) {
            open.push(1); // security type: none
            open.push(1); // ClientInit: shared
        }
        let _ = c.write_all(&open);
        let _ = c.write_all(data);
        let _ = c.shutdown(Shutdown::Write);
        // Drain what the server answers until it hangs up.
        let mut sink = [0u8; 65536];
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            match c.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = c.shutdown(Shutdown::Both);
    }
    let _ = server.join();
}

/// A session with the usual messages.
pub fn seed() -> Vec<u8> {
    let mut m = vec![1u8];
    // SetPixelFormat: 32 bpp, depth 24, little endian, true colour
    m.extend_from_slice(&[0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    // SetEncodings: raw, copyrect, zrle, cursor, desktop size, ext clipboard
    m.extend_from_slice(&[2, 0, 0, 6]);
    for e in [0i32, 1, 16, -239, -223, -1063131698] {
        m.extend_from_slice(&e.to_be_bytes());
    }
    m.extend_from_slice(&[3, 0, 0, 0, 0, 40, 0, 30]); // FramebufferUpdateRequest
    m.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0xFF, 0x0D]); // KeyEvent
    m.extend_from_slice(&[5, 1, 0, 10, 0, 10]); // PointerEvent
    m.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c']); // ClientCutText
    m.extend_from_slice(&[251, 0, 0, 1, 0, 40, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0]); // SetDesktopSize-ish
    m.extend_from_slice(&[3, 1, 0, 0, 0, 40, 0, 30]);
    m
}
