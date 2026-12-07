//! Files dropped from the host onto the VM window.
//!
//! The VMM sends them as TCLO commands, one at a time, each answered with
//! "OK" or "ERROR <reason>": `vc.file.start <files> <bytes>`, then per entry
//! `vc.file.dir <path>` or `vc.file.begin <size> <path>` + `vc.file.part
//! <base64>`* + `vc.file.end`, and finally `vc.file.done`. Paths are relative,
//! `/` separated. Everything lands in "VirtualCraft Drops" on the Desktop
//! (nothing is overwritten: a taken name gets " (2)"), and Explorer shows it.

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Folder on the Desktop that receives the files.
const FOLDER: &str = "VirtualCraft Drops";

#[derive(Default)]
struct State {
    /// Where the drops go (the Desktop folder, unless a test sets it).
    base: Option<PathBuf>,
    root: Option<PathBuf>,
    /// The host's top-level names and what they were called here.
    names: HashMap<String, String>,
    /// The first top-level item, shown by Explorer in the end.
    first: Option<PathBuf>,
    file: Option<(File, u64, u64)>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Runs one `vc.file.*` command; the answer for the host.
pub fn handle(command: &str) -> String {
    let mut guard = STATE.lock().unwrap();
    let state = guard.get_or_insert_with(State::default);
    match state.run(command) {
        Ok(()) => "OK ".into(),
        Err(e) => format!("ERROR {e}"),
    }
}

impl State {
    fn run(&mut self, command: &str) -> Result<(), String> {
        let (name, args) = command.split_once(' ').unwrap_or((command, ""));
        match name {
            "vc.file.start" => {
                let base = match &self.base {
                    Some(b) => b.clone(),
                    None => drops_dir(),
                };
                std::fs::create_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
                self.root = Some(base);
                self.names.clear();
                self.first = None;
                self.file = None;
                Ok(())
            }
            "vc.file.dir" => {
                let path = self.local(args)?;
                std::fs::create_dir_all(&path).map_err(|e| format!("{}: {e}", path.display()))
            }
            "vc.file.begin" => {
                let (size, rel) = args.split_once(' ').ok_or("size and name missing")?;
                let size: u64 = size.parse().map_err(|_| "bad size")?;
                let path = self.local(rel)?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
                }
                let file = File::create_new(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                self.file = Some((file, size, 0));
                Ok(())
            }
            "vc.file.part" => {
                let (file, _, written) = self.file.as_mut().ok_or("no file open")?;
                let data = decode_base64(args).ok_or("bad data")?;
                file.write_all(&data).map_err(|e| e.to_string())?;
                *written += data.len() as u64;
                Ok(())
            }
            "vc.file.end" => {
                let (mut file, size, written) = self.file.take().ok_or("no file open")?;
                file.flush().map_err(|e| e.to_string())?;
                if size != written {
                    return Err(format!("{written} of {size} bytes arrived"));
                }
                Ok(())
            }
            "vc.file.done" => {
                self.file = None;
                if let Some(first) = self.first.take() {
                    show(&first);
                }
                Ok(())
            }
            _ => Err("unknown command".into()),
        }
    }

    /// The local path of the host's relative `rel`; its first component is
    /// made unique once per drop.
    fn local(&mut self, rel: &str) -> Result<PathBuf, String> {
        let root = self.root.clone().ok_or("no drop started")?;
        let mut parts = rel.split('/');
        let top = parts.next().filter(|p| !p.is_empty()).ok_or("empty name")?;
        let local = match self.names.get(top) {
            Some(n) => n.clone(),
            None => {
                let n = unique(&root, &sanitize(top));
                self.names.insert(top.to_string(), n.clone());
                n
            }
        };
        let mut path = root.join(&local);
        if self.first.is_none() {
            self.first = Some(path.clone());
        }
        for part in parts {
            if part == ".." || part == "." || part.is_empty() {
                return Err("unsafe path".into());
            }
            path.push(sanitize(part));
        }
        Ok(path)
    }
}

/// A name Windows accepts: no reserved characters, no trailing dots or
/// spaces, no device names.
fn sanitize(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push('_');
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit());
    if device {
        s.insert(0, '_');
    }
    s
}

/// `name`, or `name (2)`, ... if it exists in `dir`.
fn unique(dir: &Path, name: &str) -> String {
    if !dir.join(name).exists() {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.').filter(|&i| i > 0) {
        Some(i) => (&name[..i], &name[i..]),
        None => (name, ""),
    };
    (2..).map(|n| format!("{stem} ({n}){ext}")).find(|c| !dir.join(c).exists()).unwrap()
}

pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut bits = 0u32;
    let mut n = 0;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = bits << 6 | v as u32;
        n += 1;
        if n == 4 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            bits = 0;
            n = 0;
        }
    }
    match n {
        0 => {}
        2 => out.push((bits >> 4) as u8),
        3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => return None,
    }
    Some(out)
}

// ----------------------------------------------------------------- Windows

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

#[link(name = "shell32")]
extern "system" {
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: *mut std::ffi::c_void, path: *mut *mut u16) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoTaskMemFree(p: *mut std::ffi::c_void);
}

/// The Desktop (also when OneDrive moved it), `FOLDERID_Desktop`.
fn desktop() -> Option<PathBuf> {
    let id = Guid(0xB4BF_CC3A, 0xDB2C, 0x424C, [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41]);
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: `p` receives a CoTaskMem string that is copied and freed here.
    unsafe {
        let hr = SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut p);
        if hr < 0 || p.is_null() {
            return None;
        }
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let path = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        CoTaskMemFree(p as *mut _);
        Some(PathBuf::from(path))
    }
}

/// "VirtualCraft Drops" on the Desktop (the profile or temp folder if there is none).
fn drops_dir() -> PathBuf {
    let base = desktop()
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Desktop")))
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    base.join(FOLDER)
}

/// Opens Explorer with `path` selected.
fn show(path: &Path) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", path.display())).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_decodes_all_paddings() {
        assert_eq!(decode_base64("").unwrap(), b"");
        assert_eq!(decode_base64("Zg==").unwrap(), b"f");
        assert_eq!(decode_base64("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_base64("Zm9v").unwrap(), b"foo");
        assert_eq!(decode_base64("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode_base64("+//+").unwrap(), [0xFB, 0xFF, 0xFE]);
        assert!(decode_base64("Zm9v!").is_none());
        assert!(decode_base64("Z").is_none());
    }

    #[test]
    fn names_are_made_safe_and_unique() {
        assert_eq!(sanitize("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize("name. "), "name");
        assert_eq!(sanitize("..."), "_");
        assert_eq!(sanitize("con.txt"), "_con.txt");
        assert_eq!(sanitize("COM1"), "_COM1");
        assert_eq!(sanitize("COM10"), "COM10");
        assert_eq!(sanitize("Ünï cödé.txt"), "Ünï cödé.txt");

        let dir = std::env::temp_dir().join(format!("vc-agent-unique-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(unique(&dir, "a.txt"), "a.txt");
        std::fs::write(dir.join("a.txt"), b"").unwrap();
        assert_eq!(unique(&dir, "a.txt"), "a (2).txt");
        std::fs::write(dir.join("a (2).txt"), b"").unwrap();
        assert_eq!(unique(&dir, "a.txt"), "a (3).txt");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_drop_is_written_below_the_base_folder() {
        let dir = std::env::temp_dir().join(format!("vc-agent-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = State { base: Some(dir.clone()), ..Default::default() };
        let mut run = |c: &str| s.run(c);
        run("vc.file.start 2 7").unwrap();
        run("vc.file.dir album").unwrap();
        run("vc.file.begin 5 album/a:b.txt").unwrap();
        run("vc.file.part aGVs").unwrap();
        run("vc.file.part bG8=").unwrap();
        run("vc.file.end").unwrap();
        run("vc.file.begin 2 note.txt").unwrap();
        run("vc.file.part eHk=").unwrap();
        run("vc.file.end").unwrap();
        assert_eq!(std::fs::read(dir.join("album/a_b.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(dir.join("note.txt")).unwrap(), b"xy");

        // A second drop with the same names does not overwrite.
        run("vc.file.start 1 1").unwrap();
        run("vc.file.begin 1 note.txt").unwrap();
        run("vc.file.part eg==").unwrap();
        run("vc.file.end").unwrap();
        assert_eq!(std::fs::read(dir.join("note (2).txt")).unwrap(), b"z");
        assert_eq!(std::fs::read(dir.join("note.txt")).unwrap(), b"xy");

        // Wrong sizes, unsafe paths and stray commands are refused.
        run("vc.file.begin 3 short.txt").unwrap();
        run("vc.file.part eA==").unwrap();
        assert!(run("vc.file.end").unwrap_err().contains("1 of 3"));
        assert!(run("vc.file.begin 1 album/../../evil").is_err());
        assert!(run("vc.file.part eA==").is_err());
        assert!(run("vc.file.bogus").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
