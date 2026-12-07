//! Native VirtualCraft hypervisor on the Windows Hypervisor Platform.
//!
//! This crate is a small virtual machine monitor (VMM) that talks to
//! `WinHvPlatform.dll` directly – no QEMU involved. It boots Linux via the
//! Linux boot protocol, any UEFI OS (Linux, Windows) through OVMF, or
//! BIOS-era systems through SeaBIOS, on a PC device model: i440FX/PIIX
//! PCI, IOAPIC, 8259 PIC, PIT, RTC, i8042 keyboard and mouse, 16550 UART,
//! PIIX3 IDE, AHCI (SATA disks, ATAPI DVD), virtio-blk/-net, e1000,
//! Bochs/standard VGA, Intel HD Audio (WASAPI output), ACPI and SMBIOS.

pub mod backend;
pub mod firmware;
pub mod secureboot;
pub mod vnc;
#[cfg(windows)]
mod vnc_host;
mod autosnap;
mod hostshutdown;
#[cfg(windows)]
pub mod keymap;
#[cfg(windows)]
pub mod png;
#[cfg(windows)]
pub mod vmm;

pub use backend::NativeBackend;

/// Disk formats the native VMM can attach.
pub fn native_disk_format(format: vc_core::DiskFormat) -> Option<vc_disk::NativeFormat> {
    match format {
        vc_core::DiskFormat::Vhdx => Some(vc_disk::NativeFormat::Vhdx),
        vc_core::DiskFormat::Raw => Some(vc_disk::NativeFormat::Raw),
        _ => None,
    }
}

#[cfg(windows)]
mod acpi;
#[cfg(windows)]
mod ahci;
#[cfg(windows)]
mod aml;
#[cfg(windows)]
mod balloon_auto;
#[cfg(windows)]
mod ata;
#[cfg(windows)]
mod audio_in;
#[cfg(windows)]
mod audio_out;
#[cfg(windows)]
mod e1000;
#[cfg(windows)]
mod hda;
#[cfg(windows)]
mod ide;
#[cfg(windows)]
mod nvme;
#[cfg(windows)]
mod smbios;
#[cfg(windows)]
pub(crate) mod stats;
#[cfg(windows)]
mod state;
#[cfg(windows)]
mod tpm;
#[cfg(windows)]
mod usb;
#[cfg(windows)]
mod xhci;
#[cfg(windows)]
pub mod usb_host;
#[cfg(windows)]
pub mod boot;
#[cfg(windows)]
pub mod bus;
#[cfg(windows)]
pub mod devices;
#[cfg(windows)]
pub mod memory;
#[cfg(windows)]
mod mptable;
#[cfg(windows)]
pub mod partition;
#[cfg(windows)]
pub mod sys;
#[cfg(windows)]
pub mod vm;
#[cfg(windows)]
mod vmstate;
#[cfg(windows)]
mod flash;
#[cfg(windows)]
mod fw_cfg;
#[cfg(windows)]
pub mod nat;
#[cfg(windows)]
pub mod bridge;
pub mod bridge_wifi;
#[cfg(windows)]
pub mod pci;
pub mod screen;
#[cfg(windows)]
mod dndcp;
mod filedrop;
mod guest_rpc;
#[cfg(windows)]
pub mod svga;
#[cfg(windows)]
mod vga;
#[cfg(windows)]
pub mod virtio;

/// Result of probing the host for WHPX support.
#[derive(Debug, Clone)]
pub struct WhpxProbe {
    pub available: bool,
    pub detail: String,
    pub processor_vendor: Option<&'static str>,
    pub tsc_frequency_hz: Option<u64>,
    pub apic_frequency_hz: Option<u64>,
}

/// Checks whether the Windows Hypervisor Platform is installed and usable.
pub fn probe() -> WhpxProbe {
    #[cfg(windows)]
    {
        probe_windows()
    }
    #[cfg(not(windows))]
    {
        WhpxProbe {
            available: false,
            detail: "WHPX is only available on Windows".into(),
            processor_vendor: None,
            tsc_frequency_hz: None,
            apic_frequency_hz: None,
        }
    }
}

#[cfg(windows)]
fn capability<T: Default>(api: &sys::Api, code: u32) -> Option<T> {
    let mut value = T::default();
    let mut written = 0u32;
    // SAFETY: buffer has size_of::<T>() bytes.
    let hr = unsafe {
        (api.get_capability)(
            code,
            &mut value as *mut T as *mut std::ffi::c_void,
            std::mem::size_of::<T>() as u32,
            &mut written,
        )
    };
    (hr >= 0).then_some(value)
}

#[cfg(windows)]
fn probe_windows() -> WhpxProbe {
    let api = match sys::api() {
        Ok(api) => api,
        Err(e) => {
            return WhpxProbe {
                available: false,
                detail: e,
                processor_vendor: None,
                tsc_frequency_hz: None,
                apic_frequency_hz: None,
            }
        }
    };
    let present = capability::<i32>(api, sys::capability::HYPERVISOR_PRESENT).unwrap_or(0) != 0;
    let vendor = capability::<u32>(api, sys::capability::PROCESSOR_VENDOR).map(|v| match v {
        0 => "AMD",
        1 => "Intel",
        2 => "Hygon",
        _ => "unknown",
    });
    let tsc = capability::<u64>(api, sys::capability::PROCESSOR_CLOCK_FREQUENCY).filter(|&f| f > 0);
    let apic = capability::<u64>(api, sys::capability::INTERRUPT_CLOCK_FREQUENCY).filter(|&f| f > 0);
    WhpxProbe {
        available: present,
        detail: if present {
            format!("Windows Hypervisor Platform active ({})", vendor.unwrap_or("?"))
        } else {
            "WinHvPlatform.dll present, but no hypervisor is active (enable virtualization in the BIOS/UEFI?)"
                .into()
        },
        processor_vendor: vendor,
        tsc_frequency_hz: tsc,
        apic_frequency_hz: apic,
    }
}
