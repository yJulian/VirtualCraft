//! Minimal ACPI tables: RSDP → XSDT → { FADT → DSDT, MADT }.
//!
//! * MADT describes the CPUs (local APICs) and the IOAPIC.
//! * FADT describes a classic (non hardware-reduced) PM1 register block in
//!   I/O space, so Linux keeps the ISA interrupts 0-15. ACPI is permanently
//!   enabled (no SMI command port). The DSDT declares `\_S5`, so a guest
//!   `poweroff` ends up as a write to the PM1 control register.

use anyhow::Result;

use crate::devices::ioapic::IOAPIC_BASE;
use crate::memory::GuestMemory;

pub const ACPI_BASE: u64 = 0xE_0000;
/// PM1a event block (status + enable, 4 bytes), control block (2 bytes) and
/// reset register, all inside one 9 byte I/O window.
pub const PM_BASE_PORT: u16 = 0x600;
pub const PM1_EVT_OFFSET: u16 = 0;
pub const PM1_CNT_OFFSET: u16 = 4;
pub const RESET_OFFSET: u16 = 8;
pub const PM_PORT_COUNT: u16 = 9;
pub const RESET_VALUE: u8 = 0x1;
pub const SCI_IRQ: u8 = 9;
/// SLP_TYP value we declare for S5 in the DSDT.
pub const S5_SLEEP_TYPE: u16 = 5;

const OEM_ID: &[u8; 6] = b"VCRAFT";
const OEM_TABLE_ID: &[u8; 8] = b"VCRAFTVM";

fn checksum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)))
}

fn header(signature: &[u8; 4], revision: u8) -> Vec<u8> {
    let mut h = vec![0u8; 36];
    h[0..4].copy_from_slice(signature);
    h[8] = revision;
    h[10..16].copy_from_slice(OEM_ID);
    h[16..24].copy_from_slice(OEM_TABLE_ID);
    h[24..28].copy_from_slice(&1u32.to_le_bytes());
    h[28..32].copy_from_slice(b"VCRF");
    h[32..36].copy_from_slice(&1u32.to_le_bytes());
    h
}

fn finish(mut table: Vec<u8>) -> Vec<u8> {
    let len = table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
    table[9] = 0;
    table[9] = checksum(&table);
    table
}

/// Generic Address Structure for an I/O port range.
fn gas_io(port: u16, bit_width: u8, access_size: u8) -> [u8; 12] {
    let mut g = [0u8; 12];
    g[0] = 1; // system I/O
    g[1] = bit_width;
    g[3] = access_size; // 1 = byte, 2 = word
    g[4..12].copy_from_slice(&(port as u64).to_le_bytes());
    g
}

fn dsdt() -> Vec<u8> {
    let mut t = header(b"DSDT", 2);
    // Name (\_S5, Package () { 5, 5 })
    let typ = S5_SLEEP_TYPE as u8;
    t.extend_from_slice(&[
        0x08, b'\\', b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0A, typ, 0x0A, typ,
    ]);
    finish(t)
}

fn fadt(dsdt_addr: u64) -> Vec<u8> {
    let mut t = header(b"FACP", 6);
    t.resize(276, 0);
    let evt = PM_BASE_PORT + PM1_EVT_OFFSET;
    let cnt = PM_BASE_PORT + PM1_CNT_OFFSET;
    let reset = PM_BASE_PORT + RESET_OFFSET;
    t[40..44].copy_from_slice(&(dsdt_addr as u32).to_le_bytes());
    t[46..48].copy_from_slice(&(SCI_IRQ as u16).to_le_bytes());
    // SMI_CMD = 0: ACPI mode is always on.
    t[56..60].copy_from_slice(&(evt as u32).to_le_bytes()); // PM1a_EVT_BLK
    t[64..68].copy_from_slice(&(cnt as u32).to_le_bytes()); // PM1a_CNT_BLK
    t[88] = 4; // PM1_EVT_LEN
    t[89] = 2; // PM1_CNT_LEN
    t[96..98].copy_from_slice(&101u16.to_le_bytes()); // P_LVL2_LAT: C2 unsupported
    t[98..100].copy_from_slice(&1001u16.to_le_bytes()); // P_LVL3_LAT: C3 unsupported
    t[108] = 0x32; // CENTURY register in CMOS
    // IAPC_BOOT_ARCH: legacy devices + 8042 present.
    t[109..111].copy_from_slice(&0x0003u16.to_le_bytes());
    // Flags: WBINVD | PROC_C1 | PWR_BUTTON (control method, i.e. none fixed)
    //        | SLP_BUTTON | RESET_REG_SUP
    let flags: u32 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 10);
    t[112..116].copy_from_slice(&flags.to_le_bytes());
    t[116..128].copy_from_slice(&gas_io(reset, 8, 1));
    t[128] = RESET_VALUE;
    t[131] = 5; // FADT minor version
    t[140..148].copy_from_slice(&dsdt_addr.to_le_bytes());
    t[148..160].copy_from_slice(&gas_io(evt, 32, 2)); // X_PM1a_EVT_BLK
    t[172..184].copy_from_slice(&gas_io(cnt, 16, 2)); // X_PM1a_CNT_BLK
    t[268..276].copy_from_slice(b"VCRAFTHV");
    finish(t)
}

fn madt(cpus: u32) -> Vec<u8> {
    let mut t = header(b"APIC", 5);
    t.extend_from_slice(&0xFEE0_0000u32.to_le_bytes()); // local APIC address
    // PCAT_COMPAT: the 8259 stand-in exists (and gets masked by the guest).
    t.extend_from_slice(&1u32.to_le_bytes());
    for cpu in 0..cpus {
        // Processor Local APIC
        t.extend_from_slice(&[0, 8, cpu as u8, cpu as u8]);
        t.extend_from_slice(&1u32.to_le_bytes()); // enabled
    }
    // I/O APIC
    t.extend_from_slice(&[1, 12, cpus as u8, 0]);
    t.extend_from_slice(&(IOAPIC_BASE as u32).to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes()); // GSI base
    // Interrupt source overrides: IRQ0 -> GSI 2; SCI (IRQ9) level/high.
    t.extend_from_slice(&[2, 10, 0, 0]);
    t.extend_from_slice(&2u32.to_le_bytes());
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&[2, 10, 0, SCI_IRQ]);
    t.extend_from_slice(&(SCI_IRQ as u32).to_le_bytes());
    t.extend_from_slice(&0x000Du16.to_le_bytes()); // active high, level
    // Local APIC NMI on LINT1 for all processors
    t.extend_from_slice(&[4, 6, 0xFF, 0, 0, 1]);
    finish(t)
}

/// Writes all tables starting at [`ACPI_BASE`].
pub fn write(mem: &GuestMemory, cpus: u32) -> Result<()> {
    let rsdp_addr = ACPI_BASE;
    let mut cursor = ACPI_BASE + 0x40;
    let mut place = |table: &[u8]| -> Result<u64> {
        let addr = cursor;
        mem.write(addr, table)?;
        cursor = (cursor + table.len() as u64 + 0xF) & !0xF;
        Ok(addr)
    };

    let dsdt_addr = place(&dsdt())?;
    let fadt_addr = place(&fadt(dsdt_addr))?;
    let madt_addr = place(&madt(cpus))?;

    let mut xsdt = header(b"XSDT", 1);
    for addr in [fadt_addr, madt_addr] {
        xsdt.extend_from_slice(&addr.to_le_bytes());
    }
    let xsdt_addr = place(&finish(xsdt))?;

    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(OEM_ID);
    rsdp[15] = 2; // ACPI 2.0+
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
    rsdp[8] = checksum(&rsdp[0..20]);
    rsdp[32] = checksum(&rsdp);
    mem.write(rsdp_addr, &rsdp)?;
    Ok(())
}
