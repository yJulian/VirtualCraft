//! Linux x86 boot protocol (64-bit entry): loads a bzImage + initrd, builds
//! the zero page, e820 map, identity page tables and the initial CPU state.

use anyhow::{bail, Context, Result};

use crate::memory::GuestMemory;
use crate::hv::{HvVm, Reg, RegValue, Segment};

const GDT_ADDR: u64 = 0x500;
const BOOT_PARAMS_ADDR: u64 = 0x7000;
const STACK_TOP: u64 = 0x8FF0;
const PML4_ADDR: u64 = 0x9000;
const PDPT_ADDR: u64 = 0xA000;
const PD_ADDR: u64 = 0xB000; // 4 pages: identity map of the first 4 GiB
const CMDLINE_ADDR: u64 = 0x2_0000;
const CMDLINE_MAX: usize = 0xFFFF;
const EBDA_START: u64 = 0x9_FC00;
const BIOS_START: u64 = 0xE_0000; // ACPI + MP tables live here
pub const HIGH_MEM_START: u64 = 0x1_0000_0000;

const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;

/// Guest physical memory layout.
#[derive(Debug, Clone, Copy)]
pub struct MemoryLayout {
    /// RAM below the 32-bit MMIO hole: `[0, low_end)`.
    pub low_end: u64,
    /// RAM above 4 GiB: `[4 GiB, 4 GiB + high_size)`.
    pub high_size: u64,
}

impl MemoryLayout {
    /// RAM below 3 GiB, the rest above 4 GiB.
    pub fn for_size(bytes: u64) -> Self {
        const LOW_LIMIT: u64 = 0xC000_0000;
        MemoryLayout {
            low_end: bytes.min(LOW_LIMIT),
            high_size: bytes.saturating_sub(LOW_LIMIT),
        }
    }

    pub fn ranges(&self) -> Vec<(u64, u64)> {
        let mut r = vec![(0, self.low_end)];
        if self.high_size > 0 {
            r.push((HIGH_MEM_START, self.high_size));
        }
        r
    }
}

/// Linear framebuffer handed to the kernel via `screen_info` (efifb/simpledrm).
#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    pub base: u64,
    pub width: u32,
    pub height: u32,
}

impl FramebufferInfo {
    pub fn stride(&self) -> u32 {
        self.width * 4
    }
    pub fn size(&self) -> u64 {
        (self.stride() * self.height) as u64
    }
}

pub struct BootImage<'a> {
    pub kernel: &'a [u8],
    pub initrd: Option<&'a [u8]>,
    pub cmdline: &'a str,
    pub framebuffer: Option<FramebufferInfo>,
}

pub struct BootState {
    pub entry: u64,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Loads kernel, initrd and boot parameters into guest memory.
pub fn load_linux(mem: &GuestMemory, layout: &MemoryLayout, image: &BootImage) -> Result<BootState> {
    let k = image.kernel;
    if k.len() < 0x1000 || &k[0x202..0x206] != b"HdrS" {
        bail!("Kernel is not a valid bzImage (header 'HdrS' missing)");
    }
    let version = u16_at(k, 0x206);
    if version < 0x020C {
        bail!("Boot protocol {version:#x} too old (2.12 or newer required)");
    }
    let xloadflags = u16_at(k, 0x236);
    if xloadflags & 0x1 == 0 {
        bail!("Kernel does not support a 64-bit entry point (XLF_KERNEL_64)");
    }
    let setup_sects = match k[0x1F1] {
        0 => 4,
        n => n as usize,
    };
    let kernel_offset = (setup_sects + 1) * 512;
    let payload = &k[kernel_offset..];
    let pref_address = u64_at(k, 0x258);
    let init_size = u32_at(k, 0x260) as u64;
    let load_addr = if pref_address >= 0x10_0000 { pref_address } else { 0x100_0000 };
    if load_addr + init_size.max(payload.len() as u64) > layout.low_end {
        bail!("Not enough memory for the kernel");
    }
    mem.write(load_addr, payload).context("load kernel")?;

    // --- zero page -------------------------------------------------------
    let mut bp = vec![0u8; 4096];
    let hdr_end = (0x202 + k[0x201] as usize).min(0x290);
    bp[0x1F1..hdr_end].copy_from_slice(&k[0x1F1..hdr_end]);
    bp[0x1FA..0x1FC].copy_from_slice(&0xFFFFu16.to_le_bytes()); // vid_mode: normal
    bp[0x210] = 0xFF; // type_of_loader: undefined
    bp[0x211] |= 0x01 | 0x80; // LOADED_HIGH | CAN_USE_HEAP
    bp[0x224..0x226].copy_from_slice(&0xFE00u16.to_le_bytes()); // heap_end_ptr

    // Command line
    let cmdline = image.cmdline.as_bytes();
    if cmdline.len() >= CMDLINE_MAX {
        bail!("Kernel command line too long");
    }
    let mut cl = cmdline.to_vec();
    cl.push(0);
    mem.write(CMDLINE_ADDR, &cl)?;
    bp[0x228..0x22C].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());

    // Initrd at the top of low memory.
    if let Some(initrd) = image.initrd {
        let max = (u32_at(k, 0x22C) as u64).min(layout.low_end - 1);
        let addr = (max + 1 - initrd.len() as u64) & !0xFFF;
        if addr < load_addr + init_size {
            bail!("Not enough memory for the initrd");
        }
        mem.write(addr, initrd).context("load initrd")?;
        bp[0x218..0x21C].copy_from_slice(&(addr as u32).to_le_bytes());
        bp[0x21C..0x220].copy_from_slice(&(initrd.len() as u32).to_le_bytes());
    }

    // Framebuffer (screen_info at offset 0).
    if let Some(fb) = image.framebuffer {
        bp[0x0F] = 0x70; // VIDEO_TYPE_EFI
        bp[0x12..0x14].copy_from_slice(&(fb.width as u16).to_le_bytes());
        bp[0x14..0x16].copy_from_slice(&(fb.height as u16).to_le_bytes());
        bp[0x16..0x18].copy_from_slice(&32u16.to_le_bytes());
        bp[0x18..0x1C].copy_from_slice(&(fb.base as u32).to_le_bytes());
        bp[0x1C..0x20].copy_from_slice(&(fb.size() as u32).to_le_bytes());
        bp[0x24..0x26].copy_from_slice(&(fb.stride() as u16).to_le_bytes());
        // x8r8g8b8
        bp[0x26] = 8;
        bp[0x27] = 16;
        bp[0x28] = 8;
        bp[0x29] = 8;
        bp[0x2A] = 8;
        bp[0x2B] = 0;
        bp[0x2C] = 8;
        bp[0x2D] = 24;
    }

    // e820 map
    let mut e820: Vec<(u64, u64, u32)> = vec![
        (0, EBDA_START, E820_RAM),
        (EBDA_START, 0xA_0000 - EBDA_START, E820_RESERVED),
        (BIOS_START, 0x10_0000 - BIOS_START, E820_RESERVED),
        (0x10_0000, layout.low_end - 0x10_0000, E820_RAM),
    ];
    if let Some(fb) = image.framebuffer {
        // Keep PCI resource allocation away from the framebuffer.
        e820.push((fb.base, (fb.size() + 0xFFF) & !0xFFF, E820_RESERVED));
    }
    if layout.high_size > 0 {
        e820.push((HIGH_MEM_START, layout.high_size, E820_RAM));
    }
    bp[0x1E8] = e820.len() as u8;
    for (i, (addr, size, kind)) in e820.iter().enumerate() {
        let off = 0x2D0 + i * 20;
        bp[off..off + 8].copy_from_slice(&addr.to_le_bytes());
        bp[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
        bp[off + 16..off + 20].copy_from_slice(&kind.to_le_bytes());
    }
    mem.write(BOOT_PARAMS_ADDR, &bp)?;

    // --- GDT and identity mapped page tables (2 MiB pages, 4 GiB) --------
    let gdt: [u64; 4] = [0, 0, 0x00AF_9B00_0000_FFFF, 0x00CF_9300_0000_FFFF];
    for (i, d) in gdt.iter().enumerate() {
        mem.write_u64(GDT_ADDR + i as u64 * 8, *d)?;
    }
    mem.write_u64(PML4_ADDR, PDPT_ADDR | 0x3)?;
    for i in 0..4u64 {
        mem.write_u64(PDPT_ADDR + i * 8, (PD_ADDR + i * 0x1000) | 0x3)?;
        for j in 0..512u64 {
            let phys = (i << 30) | (j << 21);
            mem.write_u64(PD_ADDR + i * 0x1000 + j * 8, phys | 0x83)?;
        }
    }

    Ok(BootState { entry: load_addr + 0x200 })
}

/// Switches the local APIC of `vp` to x2APIC mode, as firmware does when an
/// APIC ID does not fit into 8 bits: Linux only takes the MADT's x2APIC
/// entries when x2APIC is on before it parses them.
pub fn enable_x2apic(hv: &dyn HvVm, vp: u32) -> Result<()> {
    const ENABLE: u64 = 1 << 11;
    const X2APIC: u64 = 1 << 10;
    const BSP: u64 = 1 << 8;
    let base = 0xFEE0_0000 | ENABLE | X2APIC | if vp == 0 { BSP } else { 0 };
    hv.set_registers(vp, &[(Reg::ApicBase, RegValue::U64(base))])
}

/// Puts the boot CPU into 64-bit long mode at the kernel entry point.
pub fn setup_boot_cpu(hv: &dyn HvVm, vp: u32, boot: &BootState) -> Result<()> {
    let segment = |limit, selector, attributes| RegValue::Segment(Segment { base: 0, limit, selector, attributes });
    let code = segment(0xFFFF_FFFF, 0x10, 0xA09B);
    let data = segment(0xFFFF_FFFF, 0x18, 0xC093);
    hv.set_registers(
        vp,
        &[
            (Reg::Cr0, RegValue::U64(0x8000_0031)), // PG | NE | ET | PE
            (Reg::Cr3, RegValue::U64(PML4_ADDR)),
            (Reg::Cr4, RegValue::U64(0x20)), // PAE
            (Reg::Efer, RegValue::U64(0x500)), // LME | LMA
            (Reg::Gdtr, RegValue::Table { base: GDT_ADDR, limit: 4 * 8 - 1 }),
            (Reg::Idtr, RegValue::Table { base: 0, limit: 0 }),
            (Reg::Cs, code),
            (Reg::Ds, data),
            (Reg::Es, data),
            (Reg::Ss, data),
            (Reg::Fs, data),
            (Reg::Gs, data),
            (Reg::Tr, segment(0xFFFF, 0, 0x008B)),
            (Reg::Ldtr, segment(0xFFFF, 0, 0x0082)),
            (Reg::Rip, RegValue::U64(boot.entry)),
            (Reg::Rsi, RegValue::U64(BOOT_PARAMS_ADDR)),
            (Reg::Rsp, RegValue::U64(STACK_TOP)),
            (Reg::Rbp, RegValue::U64(0)),
            (Reg::Rflags, RegValue::U64(0x2)),
        ],
    )
}
