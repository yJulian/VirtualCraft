//! Locating the firmware for the native backend: UEFI (OVMF/EDK2) and the
//! legacy BIOS (SeaBIOS with SeaVGABIOS).
//!
//! VirtualCraft ships both inside its binaries (feature `bundled-firmware`,
//! see `firmware/README.md`), so it needs no extra files.
//! External firmware takes precedence and is searched in this order:
//! 1. `VIRTUALCRAFT_FIRMWARE_DIR`
//! 2. `<program dir>\firmware\`
//! 3. the program directory
//!
//! Without the bundled copy, the firmware packages of a Linux distribution
//! (`ovmf`, `edk2`, `seabios`) are used as a last resort.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

const CODE_NAMES: [&str; 3] = ["OVMF_CODE.fd", "OVMF_CODE_4M.fd", "edk2-x86_64-code.fd"];
const SECBOOT_CODE_NAME: &str = "OVMF_CODE.secboot.fd";
const VARS_NAMES: [&str; 3] = ["OVMF_VARS.fd", "OVMF_VARS_4M.fd", "edk2-i386-vars.fd"];

#[cfg(feature = "bundled-firmware")]
static BUNDLED_CODE: &[u8] = include_bytes!("../../../firmware/OVMF_CODE.fd");
#[cfg(feature = "bundled-firmware")]
static BUNDLED_VARS: &[u8] = include_bytes!("../../../firmware/OVMF_VARS.fd");
/// Build with `SECURE_BOOT_ENABLE`, without SMM (see `firmware/README.md`).
#[cfg(feature = "bundled-firmware")]
static BUNDLED_CODE_SECBOOT: &[u8] = include_bytes!("../../../firmware/OVMF_CODE.secboot.fd");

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
            Source::Files { code, .. } => std::fs::read(code).with_context(|| format!("read {}", code.display())),
            #[cfg(feature = "bundled-firmware")]
            Source::Bundled => Ok(BUNDLED_CODE.to_vec()),
        }
    }

    /// The code volume built with Secure Boot support (`OVMF_CODE.secboot.fd`), if available.
    pub fn secure_boot_code(&self) -> Result<Option<Vec<u8>>> {
        match &self.source {
            Source::Files { code, .. } => {
                let p = code.with_file_name(SECBOOT_CODE_NAME);
                if p.is_file() {
                    Ok(Some(std::fs::read(&p).with_context(|| format!("read {}", p.display()))?))
                } else {
                    Ok(None)
                }
            }
            #[cfg(feature = "bundled-firmware")]
            Source::Bundled => Ok(Some(BUNDLED_CODE_SECBOOT.to_vec())),
        }
    }

    /// Template for a new VM's variable store (`OVMF_VARS.fd`).
    pub fn vars_template(&self) -> Result<Vec<u8>> {
        match &self.source {
            Source::Files { vars_template, .. } => {
                std::fs::read(vars_template).with_context(|| format!("read {}", vars_template.display()))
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
            Source::Bundled => "OVMF (bundled with VirtualCraft)".into(),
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

/// Firmware packages of the host system (Linux distributions ship OVMF and
/// SeaBIOS on their own; Windows has no such place).
#[cfg(not(feature = "bundled-firmware"))]
fn system_dirs() -> Vec<PathBuf> {
    if cfg!(windows) {
        Vec::new()
    } else {
        ["/usr/share/OVMF", "/usr/share/edk2/x64", "/usr/share/seabios"].map(PathBuf::from).to_vec()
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

/// The external firmware files a VM would use (none: the bundled copy).
pub fn files(bios: bool) -> Vec<PathBuf> {
    // `match` with one arm if no firmware is bundled.
    #[allow(clippy::match_single_binding, unreachable_patterns)]
    if bios {
        match locate_bios().map(|f| f.source) {
            Some(BiosSource::Files { bios, vga }) => vec![bios, vga],
            _ => Vec::new(),
        }
    } else {
        match locate().map(|f| f.source) {
            Some(Source::Files { code, vars_template }) => vec![code.with_file_name(SECBOOT_CODE_NAME), code, vars_template],
            _ => Vec::new(),
        }
    }
}

pub fn missing_hint() -> String {
    "UEFI firmware (OVMF_CODE.fd + OVMF_VARS.fd) not found – please put it into the \
     “firmware” folder next to VirtualCraft (e.g. from the EDK2/OVMF project)"
        .into()
}

// ---------------------------------------------------------------------------
// Legacy BIOS (SeaBIOS + SeaVGABIOS)
// ---------------------------------------------------------------------------

const BIOS_NAMES: [&str; 2] = ["bios-256k.bin", "bios.bin"];
const VGA_BIOS_NAME: &str = "vgabios-stdvga.bin";

#[cfg(feature = "bundled-firmware")]
static BUNDLED_BIOS: &[u8] = include_bytes!("../../../firmware/bios-256k.bin");
#[cfg(feature = "bundled-firmware")]
static BUNDLED_VGA_BIOS: &[u8] = include_bytes!("../../../firmware/vgabios-stdvga.bin");

#[derive(Debug, Clone)]
enum BiosSource {
    Files { bios: PathBuf, vga: PathBuf },
    #[cfg(feature = "bundled-firmware")]
    Bundled,
}

/// SeaBIOS image plus the option ROM of the standard VGA adapter.
#[derive(Debug, Clone)]
pub struct BiosFirmware {
    source: BiosSource,
}

impl BiosFirmware {
    /// The BIOS image (128 or 256 KiB, mapped below 4 GiB).
    pub fn bios(&self) -> Result<Vec<u8>> {
        match &self.source {
            BiosSource::Files { bios, .. } => std::fs::read(bios).with_context(|| format!("read {}", bios.display())),
            #[cfg(feature = "bundled-firmware")]
            BiosSource::Bundled => Ok(BUNDLED_BIOS.to_vec()),
        }
    }

    /// The VGA BIOS for the Bochs/QEMU standard VGA (PCI 1234:1111).
    pub fn vga_rom(&self) -> Result<Vec<u8>> {
        match &self.source {
            BiosSource::Files { vga, .. } => std::fs::read(vga).with_context(|| format!("read {}", vga.display())),
            #[cfg(feature = "bundled-firmware")]
            BiosSource::Bundled => Ok(BUNDLED_VGA_BIOS.to_vec()),
        }
    }

    pub fn describe(&self) -> String {
        match &self.source {
            BiosSource::Files { bios, .. } => bios.display().to_string(),
            #[cfg(feature = "bundled-firmware")]
            BiosSource::Bundled => "SeaBIOS (bundled with VirtualCraft)".into(),
        }
    }
}

fn find_bios_in(dirs: Vec<PathBuf>) -> Option<BiosFirmware> {
    for dir in dirs {
        let bios = BIOS_NAMES.iter().map(|n| dir.join(n)).find(|p| p.is_file());
        let vga = dir.join(VGA_BIOS_NAME);
        if let (Some(bios), true) = (bios, vga.is_file()) {
            return Some(BiosFirmware { source: BiosSource::Files { bios, vga } });
        }
    }
    None
}

pub fn locate_bios() -> Option<BiosFirmware> {
    if let Some(fw) = find_bios_in(override_dirs()) {
        return Some(fw);
    }
    #[cfg(feature = "bundled-firmware")]
    {
        Some(BiosFirmware { source: BiosSource::Bundled })
    }
    #[cfg(not(feature = "bundled-firmware"))]
    {
        find_bios_in(system_dirs())
    }
}

pub fn missing_bios_hint() -> String {
    "BIOS firmware (bios-256k.bin + vgabios-stdvga.bin, SeaBIOS) not found – please put it into the \
     “firmware” folder next to VirtualCraft"
        .into()
}
