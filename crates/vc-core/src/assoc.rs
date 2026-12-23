//! File association for `.vcraft` packages (Windows, per user): double-clicking
//! a package opens it in the VirtualCraft GUI.
//!
//! ```text
//! HKCU\Software\Classes\.vcraft                       (default) = VirtualCraft.Package
//! HKCU\Software\Classes\VirtualCraft.Package          (default) = VirtualCraft VM package
//!     DefaultIcon                                     (default) = "<exe>",0
//!     shell\open\command                              (default) = "<exe>" "%1"
//! ```

use std::path::Path;

use anyhow::Result;

use crate::package::PACKAGE_EXTENSION;

#[cfg_attr(not(windows), allow(dead_code))]
const PROG_ID: &str = "VirtualCraft.Package";

/// Who handles `.vcraft` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Association {
    /// Nobody.
    None,
    /// This program (`exe`).
    Current,
    /// VirtualCraft at another location (e.g. a moved portable installation).
    Stale,
    /// Another program.
    Other,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn command_for(exe: &Path) -> String {
    format!("\"{}\" \"%1\"", exe.display())
}

#[cfg(windows)]
mod reg {
    use std::ffi::c_void;

    use anyhow::{bail, Result};

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            key: isize,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            access: u32,
            security: *const c_void,
            result: *mut isize,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(key: isize, subkey: *const u16, options: u32, access: u32, result: *mut isize) -> i32;
        fn RegSetValueExW(key: isize, name: *const u16, reserved: u32, kind: u32, data: *const u8, len: u32) -> i32;
        fn RegQueryValueExW(key: isize, name: *const u16, reserved: *mut u32, kind: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegDeleteTreeW(key: isize, subkey: *const u16) -> i32;
        fn RegCloseKey(key: isize) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(event: i32, flags: u32, item1: *const c_void, item2: *const c_void);
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path(subkey: &str) -> Vec<u16> {
        wide(&format!("Software\\Classes\\{subkey}"))
    }

    /// Sets the default value of `HKCU\Software\Classes\<subkey>`.
    pub fn set_default(subkey: &str, value: &str) -> Result<()> {
        let mut key = 0isize;
        // SAFETY: valid null-terminated strings and out pointers.
        let rc = unsafe {
            RegCreateKeyExW(HKEY_CURRENT_USER, path(subkey).as_ptr(), 0, std::ptr::null(), 0, KEY_WRITE, std::ptr::null(), &mut key, std::ptr::null_mut())
        };
        if rc != ERROR_SUCCESS {
            bail!("registry: create {subkey} failed ({rc})");
        }
        let data = wide(value);
        // SAFETY: data is a null-terminated UTF-16 buffer of the given byte length.
        let rc = unsafe { RegSetValueExW(key, std::ptr::null(), 0, REG_SZ, data.as_ptr() as *const u8, (data.len() * 2) as u32) };
        // SAFETY: key was opened above.
        unsafe { RegCloseKey(key) };
        if rc != ERROR_SUCCESS {
            bail!("registry: write {subkey} failed ({rc})");
        }
        Ok(())
    }

    /// Default value of `HKCU\Software\Classes\<subkey>`, if the key exists.
    pub fn get_default(subkey: &str) -> Option<String> {
        let mut key = 0isize;
        // SAFETY: valid string and out pointer.
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path(subkey).as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        let mut kind = 0u32;
        // SAFETY: buf has len writable bytes.
        let rc = unsafe { RegQueryValueExW(key, std::ptr::null(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut len) };
        // SAFETY: key was opened above.
        unsafe { RegCloseKey(key) };
        if rc != ERROR_SUCCESS || kind != REG_SZ {
            return None;
        }
        buf.truncate(len as usize / 2);
        Some(String::from_utf16_lossy(&buf).trim_end_matches('\0').to_string())
    }

    pub fn delete_tree(subkey: &str) {
        // SAFETY: valid null-terminated string.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path(subkey).as_ptr()) };
    }

    /// Tells Explorer to refresh icons and handlers.
    pub fn notify() {
        // SAFETY: no item pointers for SHCNE_ASSOCCHANGED.
        unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, 0, std::ptr::null(), std::ptr::null()) };
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn extension_key() -> String {
    format!(".{PACKAGE_EXTENSION}")
}

/// Who currently opens `.vcraft` files.
pub fn status(exe: &Path) -> Association {
    #[cfg(windows)]
    {
        match reg::get_default(&extension_key()) {
            None => Association::None,
            Some(id) if id == PROG_ID => match reg::get_default(&format!("{PROG_ID}\\shell\\open\\command")) {
                Some(cmd) if cmd.eq_ignore_ascii_case(&command_for(exe)) => Association::Current,
                _ => Association::Stale,
            },
            Some(id) if id.is_empty() => Association::None,
            Some(_) => Association::Other,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Association::None
    }
}

/// Makes `exe` open `.vcraft` files (for the current user).
pub fn register(exe: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        reg::set_default(PROG_ID, "VirtualCraft VM package")?;
        reg::set_default(&format!("{PROG_ID}\\DefaultIcon"), &format!("\"{}\",0", exe.display()))?;
        reg::set_default(&format!("{PROG_ID}\\shell\\open\\command"), &command_for(exe))?;
        reg::set_default(&extension_key(), PROG_ID)?;
        reg::notify();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        anyhow::bail!("file associations are only set up on Windows")
    }
}

/// Registers `exe` unless another program owns `.vcraft` files; returns
/// whether the association changed.
pub fn ensure(exe: &Path) -> Result<bool> {
    match status(exe) {
        Association::None | Association::Stale => register(exe).map(|_| true),
        Association::Current | Association::Other => Ok(false),
    }
}

/// Removes VirtualCraft's association (leaves other programs' alone).
pub fn unregister() -> Result<()> {
    #[cfg(windows)]
    {
        if reg::get_default(&extension_key()).as_deref() == Some(PROG_ID) {
            reg::delete_tree(&extension_key());
        }
        reg::delete_tree(PROG_ID);
        reg::notify();
        Ok(())
    }
    #[cfg(not(windows))]
    anyhow::bail!("file associations are only set up on Windows")
}
