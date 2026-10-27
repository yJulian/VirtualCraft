//! Interactive serial console in the terminal (raw mode).

use std::io::{Read, Write};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use vc_core::{runtime, VmBundle};

/// Translates a key press into the bytes a serial terminal would send.
fn key_bytes(k: &KeyEvent) -> Option<Vec<u8>> {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let alt = k.modifiers.contains(KeyModifiers::ALT);
    let mut bytes = match k.code {
        KeyCode::Char(c) if ctrl && c.is_ascii_alphabetic() => vec![(c.to_ascii_lowercase() as u8) - b'a' + 1],
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Backspace => vec![0x7F],
        KeyCode::Tab => vec![b'\t'],
        KeyCode::BackTab => b"\x1b[Z".to_vec(),
        KeyCode::Esc => vec![0x1B],
        KeyCode::Up => b"\x1b[A".to_vec(),
        KeyCode::Down => b"\x1b[B".to_vec(),
        KeyCode::Right => b"\x1b[C".to_vec(),
        KeyCode::Left => b"\x1b[D".to_vec(),
        KeyCode::Home => b"\x1b[H".to_vec(),
        KeyCode::End => b"\x1b[F".to_vec(),
        KeyCode::Insert => b"\x1b[2~".to_vec(),
        KeyCode::Delete => b"\x1b[3~".to_vec(),
        KeyCode::PageUp => b"\x1b[5~".to_vec(),
        KeyCode::PageDown => b"\x1b[6~".to_vec(),
        KeyCode::F(n @ 1..=4) => format!("\x1bO{}", (b'P' + n - 1) as char).into_bytes(),
        KeyCode::F(n @ 5..=11) => {
            let code = [15, 17, 18, 19, 20, 21, 23][(n - 5) as usize];
            format!("\x1b[{code}~").into_bytes()
        }
        _ => return None,
    };
    if alt && !ctrl {
        bytes.insert(0, 0x1B);
    }
    Some(bytes)
}

fn is_escape(k: &KeyEvent) -> bool {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    matches!(k.code, KeyCode::F(12))
        || (ctrl && matches!(k.code, KeyCode::Char(']') | KeyCode::Char('5')))
}

pub fn attach(vm: &VmBundle) -> Result<()> {
    let stream = runtime::open_console(vm)?;
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    eprintln!(
        "Connected to “{}”. Exit with Ctrl+] or F12.\r",
        vm.config.name
    );

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut out = std::io::stdout();
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            let _ = out.write_all(&buf[..n]);
            let _ = out.flush();
        }
        eprintln!("\r\n[Console disconnected – VM stopped?]\r");
    });

    terminal::enable_raw_mode()?;
    let result = (|| -> Result<()> {
        loop {
            if let Event::Key(k) = event::read()? {
                if k.kind == KeyEventKind::Release {
                    continue;
                }
                if is_escape(&k) {
                    break;
                }
                if let Some(bytes) = key_bytes(&k) {
                    if writer.write_all(&bytes).is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();
    terminal::disable_raw_mode()?;
    eprintln!("\nConsole disconnected.");
    result
}
