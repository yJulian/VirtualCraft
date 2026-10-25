//! Locating the UEFI firmware (OVMF/EDK2) for the native backend.
//!
//! VirtualCraft does not need QEMU, only the two OVMF files. They are
//! searched in this order:
//! 1. `VIRTUALCRAFT_FIRMWARE_DIR`
//! 2. `<program dir>\firmware\`
//! 3. the program directory
//! 4. a QEMU installation's `share` folder (it ships EDK2 builds)

use std::path::{Path, PathBuf};

const CODE_NAMES: [&str; 3] = ["OVMF_CODE.fd", "OVMF_CODE_4M.fd", "edk2-x86_64-code.fd"];
const VARS_NAMES: [&str; 3] = ["OVMF_VARS.fd", "OVMF_VARS_4M.fd", "edk2-i386-vars.fd"];

#[derive(Debug, Clone)]
pub struct UefiFirmware {
    pub code: PathBuf,
    /// Template for a new VM's variable store.
    pub vars_template: PathBuf,
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = std::env::var_os("VIRTUALCRAFT_FIRMWARE_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(exe_dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        dirs.push(exe_dir.join("firmware"));
        dirs.push(exe_dir);
    }
    if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| r"C:\Program Files".into());
        dirs.push(pf.join("qemu").join("share"));
    } else {
        dirs.extend(["/usr/share/OVMF", "/usr/share/edk2/x64", "/usr/share/qemu"].map(PathBuf::from));
    }
    dirs
}

pub fn locate() -> Option<UefiFirmware> {
    for dir in search_dirs() {
        let code = CODE_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file());
        let vars = VARS_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file());
        if let (Some(code), Some(vars_template)) = (code, vars) {
            return Some(UefiFirmware { code, vars_template });
        }
    }
    None
}

pub fn missing_hint() -> String {
    "UEFI-Firmware (OVMF_CODE.fd + OVMF_VARS.fd) nicht gefunden – bitte in den Ordner \
     „firmware“ neben VirtualCraft legen (z.B. aus dem EDK2/OVMF-Projekt)"
        .into()
}
