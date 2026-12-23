//! Intel MultiProcessor Specification 1.4 tables. They tell Linux about the
//! CPUs, the IOAPIC and how ISA interrupts are wired, without needing ACPI.

use anyhow::Result;

use crate::devices::ioapic::{ioapic_id, IOAPIC_BASE};
use crate::memory::GuestMemory;

pub const MPTABLE_ADDR: u64 = 0xF_0000;
const LAPIC_BASE: u32 = 0xFEE0_0000;

fn checksum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)))
}

/// Writes the floating pointer and configuration table to [`MPTABLE_ADDR`].
pub fn write(mem: &GuestMemory, cpus: u32) -> Result<()> {
    let ioapic_id = ioapic_id(cpus);
    let mut entries: Vec<u8> = Vec::new();
    let mut count: u16 = 0;

    // 8-bit APIC IDs only; x2APIC CPUs are in the MADT alone.
    for cpu in 0..cpus.min(crate::hv::MAX_XAPIC_VCPUS) {
        let mut e = [0u8; 20];
        e[0] = 0; // processor
        e[1] = cpu as u8; // local APIC id
        e[2] = 0x14; // local APIC version
        e[3] = 0x01 | if cpu == 0 { 0x02 } else { 0 }; // enabled, BSP
        e[4..8].copy_from_slice(&0x600u32.to_le_bytes()); // signature: family 6
        e[8..12].copy_from_slice(&0x201u32.to_le_bytes()); // FPU | APIC
        entries.extend_from_slice(&e);
        count += 1;
    }

    // Bus 0: ISA
    entries.extend_from_slice(&[1, 0, b'I', b'S', b'A', b' ', b' ', b' ']);
    count += 1;

    // IOAPIC
    let mut e = [0u8; 8];
    e[0] = 2;
    e[1] = ioapic_id;
    e[2] = 0x11;
    e[3] = 0x01;
    e[4..8].copy_from_slice(&(IOAPIC_BASE as u32).to_le_bytes());
    entries.extend_from_slice(&e);
    count += 1;

    // ISA IRQ 0..15 -> IOAPIC pin (IRQ0 is wired to pin 2 like on real PCs).
    for irq in 0u8..16 {
        let pin = if irq == 0 { 2 } else { irq };
        if irq == 2 {
            continue;
        }
        entries.extend_from_slice(&[3, 0, 0, 0, 0, irq, ioapic_id, pin]);
        count += 1;
    }

    // Local interrupts: ExtINT on LINT0, NMI on LINT1 of all CPUs.
    entries.extend_from_slice(&[4, 3, 0, 0, 0, 0, 0xFF, 0]);
    entries.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0xFF, 1]);
    count += 2;

    let table_addr = MPTABLE_ADDR + 16;
    let mut header = [0u8; 44];
    header[0..4].copy_from_slice(b"PCMP");
    header[4..6].copy_from_slice(&((44 + entries.len()) as u16).to_le_bytes());
    header[6] = 4; // spec revision 1.4
    header[8..16].copy_from_slice(b"VCRAFT  ");
    header[16..28].copy_from_slice(b"VIRTUALCRAFT");
    header[34..36].copy_from_slice(&count.to_le_bytes());
    header[36..40].copy_from_slice(&LAPIC_BASE.to_le_bytes());
    let mut table = header.to_vec();
    table.extend_from_slice(&entries);
    table[7] = checksum(&table);

    let mut fp = [0u8; 16];
    fp[0..4].copy_from_slice(b"_MP_");
    fp[4..8].copy_from_slice(&(table_addr as u32).to_le_bytes());
    fp[8] = 1; // length in 16-byte units
    fp[9] = 4; // spec revision
    fp[10] = checksum(&fp);

    mem.write(MPTABLE_ADDR, &fp)?;
    mem.write(table_addr, &table)?;
    Ok(())
}
