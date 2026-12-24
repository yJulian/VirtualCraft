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
mod vnc_host;
mod autosnap;
mod hostshutdown;
pub mod keymap;
pub mod pinning;
pub mod png;
pub mod sandbox;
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

mod acpi;
mod ahci;
mod aml;
mod balloon_auto;
mod blkio;
mod cpulimit;
mod disklimit;
mod largepages;
mod ata;
#[cfg(windows)]
mod audio_in;
#[cfg(not(windows))]
#[path = "unix/audio_in.rs"]
mod audio_in;
#[cfg(windows)]
mod audio_out;
#[cfg(not(windows))]
#[path = "unix/audio_out.rs"]
mod audio_out;
mod e1000;
mod hda;
mod ide;
mod nvme;
mod smbios;
pub(crate) mod stats;
mod state;
pub use state::StateReader;
mod tpm;
mod usb;
mod xhci;
#[cfg(windows)]
pub mod usb_host;
#[cfg(not(windows))]
#[path = "unix/usb_host.rs"]
pub mod usb_host;
pub mod boot;
pub mod bus;
pub mod devices;
#[cfg(feature = "fuzzing")]
pub mod fuzz;
pub mod memory;
mod mptable;
pub mod vm;
pub mod vmstate;
mod flash;
mod fw_cfg;
pub mod nat;
pub mod netswitch;
#[cfg(windows)]
pub mod bridge;
#[cfg(not(windows))]
#[path = "unix/bridge.rs"]
pub mod bridge;
pub mod bridge_wifi;
pub mod pci;
pub mod screen;
mod dndcp;
mod filedrop;
mod guest_rpc;
pub mod svga;
mod vga;
pub mod virtio;
#[cfg(windows)]
mod vsock_host;
#[cfg(not(windows))]
#[path = "unix/vsock_host.rs"]
mod vsock_host;

/// Checks whether the host's hypervisor is present and usable.
pub fn probe() -> hv::HvProbe {
    hv::host().probe()
}
