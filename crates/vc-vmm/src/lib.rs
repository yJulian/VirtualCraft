//! The native VirtualCraft VMM.
//!
//! This crate is a small virtual machine monitor that drives the host's
//! hypervisor directly through the [`hv`] abstraction – the Windows
//! Hypervisor Platform today, KVM on Linux next. It boots Linux via the
//! Linux boot protocol, any UEFI OS (Linux, Windows) through OVMF, or
//! BIOS-era systems through SeaBIOS, on a PC device model: i440FX/PIIX
//! PCI, IOAPIC, 8259 PIC, PIT, RTC, i8042 keyboard and mouse, 16550 UART,
//! PIIX3 IDE, AHCI (SATA disks, ATAPI DVD), virtio-blk/-net, e1000,
//! Bochs/standard VGA, Intel HD Audio (WASAPI output), ACPI and SMBIOS.

pub mod backend;
pub mod firmware;
pub mod hv;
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

/// Checks whether the host's hypervisor is present and usable.
pub fn probe() -> hv::HvProbe {
    hv::host().probe()
}
