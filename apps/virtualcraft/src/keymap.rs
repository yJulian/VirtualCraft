//! egui keys → qcode key names (display input) and → terminal bytes (console).

use eframe::egui::{Key, Modifiers};

/// Maps a (physical) egui key to a qcode naming the US-layout key position.
pub fn qcode(key: Key) -> Option<&'static str> {
    let name = key.name();
    Some(match name {
        "Down" | "ArrowDown" => "down",
        "Up" | "ArrowUp" => "up",
        "Left" | "ArrowLeft" => "left",
        "Right" | "ArrowRight" => "right",
        "Escape" => "esc",
        "Tab" => "tab",
        "Backspace" => "backspace",
        "Enter" => "ret",
        "Space" => "spc",
        "Insert" => "insert",
        "Delete" => "delete",
        "Home" => "home",
        "End" => "end",
        "PageUp" => "pgup",
        "PageDown" => "pgdn",
        "Minus" => "minus",
        "Equals" | "Plus" => "equal",
        "Comma" => "comma",
        "Period" => "dot",
        "Semicolon" | "Colon" => "semicolon",
        "Slash" | "Questionmark" => "slash",
        "Backslash" | "Pipe" => "backslash",
        "OpenBracket" => "bracket_left",
        "CloseBracket" => "bracket_right",
        "Backtick" => "grave_accent",
        "Quote" => "apostrophe",
        n if n.len() == 1 => {
            let c = n.chars().next()?;
            return match c {
                'A'..='Z' => Some(LETTERS[(c as u8 - b'A') as usize]),
                '0'..='9' => Some(DIGITS[(c as u8 - b'0') as usize]),
                _ => None,
            };
        }
        n if n.starts_with('F') => {
            let num: usize = n[1..].parse().ok()?;
            return FKEYS.get(num.checked_sub(1)?).copied();
        }
        _ => return None,
    })
}

const LETTERS: [&str; 26] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s",
    "t", "u", "v", "w", "x", "y", "z",
];
const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
const FKEYS: [&str; 12] = [
    "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12",
];

/// Bytes a serial terminal sends for a special key (text comes via `Event::Text`).
pub fn terminal_bytes(key: Key, mods: Modifiers) -> Option<Vec<u8>> {
    if mods.ctrl && !mods.alt {
        let name = key.name();
        if name.len() == 1 {
            let c = name.chars().next()?;
            if c.is_ascii_alphabetic() {
                return Some(vec![(c.to_ascii_lowercase() as u8) - b'a' + 1]);
            }
        }
    }
    Some(match key.name() {
        "Enter" => b"\r".to_vec(),
        "Backspace" => vec![0x7F],
        "Tab" => b"\t".to_vec(),
        "Escape" => vec![0x1B],
        "Up" | "ArrowUp" => b"\x1b[A".to_vec(),
        "Down" | "ArrowDown" => b"\x1b[B".to_vec(),
        "Right" | "ArrowRight" => b"\x1b[C".to_vec(),
        "Left" | "ArrowLeft" => b"\x1b[D".to_vec(),
        "Home" => b"\x1b[H".to_vec(),
        "End" => b"\x1b[F".to_vec(),
        "Insert" => b"\x1b[2~".to_vec(),
        "Delete" => b"\x1b[3~".to_vec(),
        "PageUp" => b"\x1b[5~".to_vec(),
        "PageDown" => b"\x1b[6~".to_vec(),
        _ => return None,
    })
}
