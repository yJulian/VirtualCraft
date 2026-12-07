//! A minimal scriptable VNC client to test the built-in VNC server without a
//! GUI: `vnc_probe HOST:PORT PASSWORD|- COMMAND...`, commands:
//! `wait MS`, `shot FILE.png`, `type TEXT`, `key NAME` (ret, tab, esc, up, down, ...),
//! `combo ctrl+alt+t`, `move X Y`, `click X Y [BUTTON]`, `scroll up|down`,
//! `resize WxH`, `clip TEXT`, `info`.
//! It asks for Raw + CopyRect + Cursor + DesktopSize + ExtendedDesktopSize and
//! prints what the server announces (size, cursor shape, clipboard, resize replies).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Screen {
    w: usize,
    h: usize,
    rgba: Vec<u8>,
    log: Vec<String>,
    updates: u64,
}

fn rd(s: &mut impl Read, n: usize) -> std::io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

fn be16(b: &[u8]) -> usize {
    u16::from_be_bytes([b[0], b[1]]) as usize
}

fn keysym(name: &str) -> u32 {
    match name {
        "ret" => 0xFF0D,
        "tab" => 0xFF09,
        "esc" => 0xFF1B,
        "bksp" => 0xFF08,
        "up" => 0xFF52,
        "down" => 0xFF54,
        "left" => 0xFF51,
        "right" => 0xFF53,
        "super" => 0xFFEB,
        "ctrl" => 0xFFE3,
        "alt" => 0xFFE9,
        "shift" => 0xFFE1,
        "f2" => 0xFFBF,
        n if n.len() == 1 => n.chars().next().unwrap() as u32,
        n => panic!("unknown key {n}"),
    }
}

fn send_key(s: &mut TcpStream, sym: u32, down: bool) {
    let mut m = vec![4, down as u8, 0, 0];
    m.extend_from_slice(&sym.to_be_bytes());
    s.write_all(&m).unwrap();
}

fn send_pointer(s: &mut TcpStream, x: u16, y: u16, mask: u8) {
    let mut m = vec![5, mask];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    s.write_all(&m).unwrap();
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut s = TcpStream::connect(&args[1])?;
    s.set_nodelay(true)?;
    rd(&mut s, 12)?;
    s.write_all(b"RFB 003.008\n")?;
    let n = rd(&mut s, 1)?[0] as usize;
    let types = rd(&mut s, n)?;
    if types.contains(&2) {
        s.write_all(&[2])?;
        let ch: [u8; 16] = rd(&mut s, 16)?.try_into().unwrap();
        s.write_all(&vc_whpx::vnc::vnc_encrypt(&ch, &args[2]))?;
    } else {
        s.write_all(&[1])?;
    }
    anyhow::ensure!(rd(&mut s, 4)? == [0; 4], "security failed");
    s.write_all(&[1])?;
    let head = rd(&mut s, 24)?;
    let name = rd(&mut s, u32::from_be_bytes(head[20..24].try_into()?) as usize)?;
    let screen = Arc::new(Mutex::new(Screen { w: be16(&head[0..]), h: be16(&head[2..]), ..Default::default() }));
    {
        let mut sc = screen.lock().unwrap();
        sc.rgba = vec![0; sc.w * sc.h * 4];
        let line = format!("connected to {:?}: {}x{}", String::from_utf8_lossy(&name), sc.w, sc.h);
        sc.log.push(line);
    }
    let encs: [i32; 5] = [0, 1, -239, -223, -308];
    let mut m = vec![2, 0, 0, encs.len() as u8];
    for e in encs {
        m.extend_from_slice(&e.to_be_bytes());
    }
    s.write_all(&m)?;
    let request = |s: &mut TcpStream, inc: bool, sc: &Screen| {
        let mut m = vec![3, inc as u8, 0, 0, 0, 0];
        m.extend_from_slice(&(sc.w as u16).to_be_bytes());
        m.extend_from_slice(&(sc.h as u16).to_be_bytes());
        s.write_all(&m).unwrap();
    };
    request(&mut s, false, &screen.lock().unwrap());

    let reader = {
        let (mut s, screen) = (s.try_clone()?, screen.clone());
        std::thread::spawn(move || -> std::io::Result<()> {
            loop {
                let kind = rd(&mut s, 1)?[0];
                match kind {
                    0 => {
                        let h = rd(&mut s, 3)?;
                        for _ in 0..be16(&h[1..]) {
                            let r = rd(&mut s, 12)?;
                            let (x, y, w, hh) = (be16(&r[0..]), be16(&r[2..]), be16(&r[4..]), be16(&r[6..]));
                            let enc = i32::from_be_bytes(r[8..12].try_into().unwrap());
                            let mut sc = screen.lock().unwrap();
                            match enc {
                                0 => {
                                    let d = rd(&mut s, w * hh * 4)?;
                                    for row in 0..hh {
                                        let at = ((y + row) * sc.w + x) * 4;
                                        for px in 0..w {
                                            let (a, b) = (at + px * 4, (row * w + px) * 4);
                                            sc.rgba[a..a + 3].copy_from_slice(&d[b..b + 3]);
                                            sc.rgba[a + 3] = 255;
                                        }
                                    }
                                }
                                1 => {
                                    let src = rd(&mut s, 4)?;
                                    let (sx, sy) = (be16(&src[0..]), be16(&src[2..]));
                                    let old = sc.rgba.clone();
                                    for row in 0..hh {
                                        let (a, b) = (((y + row) * sc.w + x) * 4, ((sy + row) * sc.w + sx) * 4);
                                        sc.rgba[a..a + w * 4].copy_from_slice(&old[b..b + w * 4]);
                                    }
                                    sc.log.push(format!("CopyRect {w}x{hh} -> ({x},{y}) from ({sx},{sy})"));
                                }
                                -239 => {
                                    rd(&mut s, w * hh * 4 + w.div_ceil(8) * hh)?;
                                    sc.log.push(format!("cursor {w}x{hh} hotspot ({x},{y})"));
                                }
                                -223 | -308 => {
                                    if enc == -308 {
                                        let d = rd(&mut s, 4)?;
                                        rd(&mut s, d[0] as usize * 16)?;
                                        sc.log.push(format!("ExtendedDesktopSize {w}x{hh} reason {x} status {y}"));
                                    } else {
                                        sc.log.push(format!("DesktopSize {w}x{hh}"));
                                    }
                                    if (w, hh) != (sc.w, sc.h) {
                                        sc.w = w;
                                        sc.h = hh;
                                        sc.rgba = vec![0; w * hh * 4];
                                    }
                                }
                                e => panic!("encoding {e}"),
                            }
                        }
                        let mut sc = screen.lock().unwrap();
                        sc.updates += 1;
                        let mut m = vec![3, 1, 0, 0, 0, 0];
                        m.extend_from_slice(&(sc.w as u16).to_be_bytes());
                        m.extend_from_slice(&(sc.h as u16).to_be_bytes());
                        s.write_all(&m)?;
                    }
                    2 => {}
                    3 => {
                        let h = rd(&mut s, 7)?;
                        let len = i32::from_be_bytes(h[3..7].try_into().unwrap());
                        let text = rd(&mut s, len.unsigned_abs() as usize)?;
                        screen.lock().unwrap().log.push(format!("ServerCutText {len}: {:?}", String::from_utf8_lossy(&text)));
                    }
                    k => panic!("server message {k}"),
                }
            }
        })
    };

    let mut i = 3;
    while i < args.len() {
        let cmd = args[i].as_str();
        i += 1;
        let arg = |i: &mut usize| {
            *i += 1;
            args[*i - 1].clone()
        };
        match cmd {
            "wait" => std::thread::sleep(Duration::from_millis(arg(&mut i).parse()?)),
            "shot" => {
                let f = arg(&mut i);
                let sc = screen.lock().unwrap();
                std::fs::write(&f, vc_whpx::png::encode_rgb(sc.w as u32, sc.h as u32, &sc.rgba))?;
                println!("saved {f} ({}x{}, {} updates)", sc.w, sc.h, sc.updates);
            }
            "dump" => {
                let f = arg(&mut i);
                let sc = screen.lock().unwrap();
                let mut d = (sc.w as u32).to_le_bytes().to_vec();
                d.extend_from_slice(&(sc.h as u32).to_le_bytes());
                d.extend_from_slice(&sc.rgba);
                std::fs::write(f, d)?;
            }
            "type" => {
                for c in arg(&mut i).chars() {
                    let sym = if c == '\n' { 0xFF0D } else { c as u32 };
                    send_key(&mut s, sym, true);
                    send_key(&mut s, sym, false);
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
            "key" => {
                let sym = keysym(&arg(&mut i));
                send_key(&mut s, sym, true);
                send_key(&mut s, sym, false);
            }
            "combo" => {
                let names: Vec<u32> = arg(&mut i).split('+').map(keysym).collect();
                names.iter().for_each(|k| send_key(&mut s, *k, true));
                names.iter().rev().for_each(|k| send_key(&mut s, *k, false));
            }
            "move" | "click" => {
                let (x, y): (u16, u16) = (arg(&mut i).parse()?, arg(&mut i).parse()?);
                send_pointer(&mut s, x, y, 0);
                if cmd == "click" {
                    let b: u8 = if args.get(i).is_some_and(|a| a.parse::<u8>().is_ok()) { arg(&mut i).parse()? } else { 1 };
                    send_pointer(&mut s, x, y, b);
                    std::thread::sleep(Duration::from_millis(60));
                    send_pointer(&mut s, x, y, 0);
                }
            }
            "scroll" => {
                let b = if arg(&mut i) == "up" { 8 } else { 16 };
                send_pointer(&mut s, 100, 100, b);
                send_pointer(&mut s, 100, 100, 0);
            }
            "resize" => {
                let a = arg(&mut i);
                let (w, h) = a.split_once('x').unwrap();
                let (w, h): (u16, u16) = (w.parse()?, h.parse()?);
                let mut m = vec![251, 0];
                m.extend_from_slice(&w.to_be_bytes());
                m.extend_from_slice(&h.to_be_bytes());
                m.extend_from_slice(&[1, 0]);
                m.extend_from_slice(&1u32.to_be_bytes());
                for v in [0u16, 0, w, h] {
                    m.extend_from_slice(&v.to_be_bytes());
                }
                m.extend_from_slice(&0u32.to_be_bytes());
                s.write_all(&m)?;
            }
            "clip" => {
                let t = arg(&mut i);
                let mut m = vec![6, 0, 0, 0];
                m.extend_from_slice(&(t.len() as u32).to_be_bytes());
                m.extend_from_slice(t.as_bytes());
                s.write_all(&m)?;
            }
            "info" => {
                let mut sc = screen.lock().unwrap();
                for l in sc.log.drain(..) {
                    println!("{l}");
                }
            }
            other => anyhow::bail!("unknown command {other}"),
        }
    }
    drop(reader);
    Ok(())
}
