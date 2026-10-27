//! Locating the UEFI firmware (OVMF/EDK2) for the native backend.
//!
//! VirtualCraft ships OVMF inside its binaries (feature `bundled-firmware`,
//! see `firmware/README.md`), so it needs neither QEMU nor extra files.
//! External firmware takes precedence and is searched in this order:
//! 1. `VIRTUALCRAFT_FIRMWARE_DIR`
//! 2. `<program dir>\firmware\`
//! 3. the program directory
//!
//! Without the bundled copy, a QEMU installation's `share` folder (it ships
//! EDK2 builds) is used as a last resort.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const CODE_NAMES: [&str; 3] = ["OVMF_CODE.fd", "OVMF_CODE_4M.fd", "edk2-x86_64-code.fd"];
const VARS_NAMES: [&str; 3] = ["OVMF_VARS.fd", "OVMF_VARS_4M.fd", "edk2-i386-vars.fd"];

#[cfg(feature = "bundled-firmware")]
static BUNDLED_CODE: &[u8] = include_bytes!("../../../firmware/OVMF_CODE.fd");
#[cfg(feature = "bundled-firmware")]
static BUNDLED_VARS: &[u8] = include_bytes!("../../../firmware/OVMF_VARS.fd");

#[derive(Debug, Clone)]
enum Source {
    Files { code: PathBuf, vars_template: PathBuf },
    #[cfg(feature = "bundled-firmware")]
    Bundled,
}

#[derive(Debug, Clone)]
pub struct UefiFirmware {
    source: Source,
}

impl UefiFirmware {
    /// The firmware code volume (`OVMF_CODE.fd`).
    pub fn code(&self) -> Result<Vec<u8>> {
        match &self.source {
            Source::Files { code, .. } => std::fs::read(code).with_context(|| format!("{} lesen", code.display())),
            #[cfg(feature = "bundled-firmware")]
            Source::Bundled => Ok(BUNDLED_CODE.to_vec()),
        }
    }

    /// Template for a new VM's variable store (`OVMF_VARS.fd`).
    pub fn vars_template(&self) -> Result<Vec<u8>> {
        match &self.source {
            Source::Files { vars_template, .. } => {
                std::fs::read(vars_template).with_context(|| format!("{} lesen", vars_template.display()))
            }
            #[cfg(feature = "bundled-firmware")]
            Source::Bundled => Ok(BUNDLED_VARS.to_vec()),
        }
    }

    /// Where the firmware comes from, for display.
    pub fn describe(&self) -> String {
        match &self.source {
            Source::Files { code, .. } => code.display().to_string(),
            #[cfg(feature = "bundled-firmware")]
            Source::Bundled => "OVMF (in VirtualCraft enthalten)".into(),
        }
    }
}

fn override_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = std::env::var_os("VIRTUALCRAFT_FIRMWARE_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(exe_dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        dirs.push(exe_dir.join("firmware"));
        dirs.push(exe_dir);
    }
    dirs
}

fn system_dirs() -> Vec<PathBuf> {
    if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| r"C:\Program Files".into());
        vec![pf.join("qemu").join("share")]
    } else {
        ["/usr/share/OVMF", "/usr/share/edk2/x64", "/usr/share/qemu"].map(PathBuf::from).to_vec()
    }
}

fn find_in(dirs: Vec<PathBuf>) -> Option<UefiFirmware> {
    for dir in dirs {
        let code = CODE_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file());
        let vars = VARS_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file());
        if let (Some(code), Some(vars_template)) = (code, vars) {
            return Some(UefiFirmware { source: Source::Files { code, vars_template } });
        }
    }
    None
}

pub fn locate() -> Option<UefiFirmware> {
    if let Some(fw) = find_in(override_dirs()) {
        return Some(fw);
    }
    #[cfg(feature = "bundled-firmware")]
    {
        Some(UefiFirmware { source: Source::Bundled })
    }
    #[cfg(not(feature = "bundled-firmware"))]
    {
        find_in(system_dirs())
    }
}

/// QEMU-style firmware locations (used by tests and tools).
pub fn system_firmware() -> Option<UefiFirmware> {
    find_in(system_dirs())
}

pub fn missing_hint() -> String {
    "UEFI firmware (OVMF_CODE.fd + OVMF_VARS.fd) not found – please put it into the \
     “firmware” folder next to VirtualCraft (e.g. from the EDK2/OVMF project)"
        .into()
}
