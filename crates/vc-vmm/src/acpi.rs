//! ACPI tables: RSDP → XSDT → { FADT → (FACS, DSDT), MADT }.
//!
//! The FADT describes the PIIX4-style PM block at [`PM_IO_BASE`] (event,
//! control and a 32-bit PM timer) and the 0xCF9 reset register; the DSDT
//! declares `\_S5` so a guest `poweroff` writes SLP_TYP/SLP_EN to PM1a_CNT.
//!
//! Tables are built position independent: for direct kernel boot they are
//! written to fixed guest addresses, for UEFI they are handed to OVMF
//! through `fw_cfg` with a table-loader script.

use anyhow::Result;

use crate::aml::{self, Resources};
use crate::devices::ioapic::IOAPIC_BASE;
use crate::pci;
use crate::fw_cfg::{FwCfg, TableLoader};
use crate::memory::GuestMemory;
use crate::tpm::{TPM_CRB_BASE, TPM_CRB_SIZE};
pub use crate::pci::PM_IO_BASE;

pub const PM1_EVT_OFFSET: u16 = 0;
pub const PM1_CNT_OFFSET: u16 = 4;
pub const PM_TMR_OFFSET: u16 = 8;
pub const PM_PORT_COUNT: u16 = 12;
pub const SCI_IRQ: u8 = 9;
/// SLP_TYP value we declare for S5 in the DSDT.
pub const S5_SLEEP_TYPE: u16 = 5;

/// Fixed location for direct kernel boot (below the MP table at 0xF0000).
pub const ACPI_BASE: u64 = 0xE_0000;

const OEM_ID: &[u8; 6] = b"VCRAFT";
const OEM_TABLE_ID: &[u8; 8] = b"VCRAFTVM";
const RSDP_FILE: &str = "etc/acpi/rsdp";
const TABLES_FILE: &str = "etc/acpi/tables";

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

fn set_len(table: &mut [u8]) {
    let len = table.len() as u32;
    table[4..8].copy_from_slice(&len.to_le_bytes());
}

/// Generic Address Structure for an I/O port range.
fn gas_io(port: u16, bit_width: u8, access_size: u8) -> [u8; 12] {
    let mut g = [0u8; 12];
    g[0] = 1; // system I/O
    g[1] = bit_width;
    g[3] = access_size; // 1 = byte, 2 = word, 3 = dword
    g[4..12].copy_from_slice(&(port as u64).to_le_bytes());
    g
}

fn facs() -> Vec<u8> {
    let mut t = vec![0u8; 64];
    t[0..4].copy_from_slice(b"FACS");
    t[4..8].copy_from_slice(&64u32.to_le_bytes());
    t[32] = 2; // version
    t
}

/// Legacy devices behind the PIIX ISA bridge. Windows only binds i8042prt,
/// the RTC and serial drivers to devices described here.
fn isa_devices() -> Vec<u8> {
    let dev = |name: &str, hid: &str, crs: Vec<u8>| {
        let mut d = aml::name("_HID", aml::eisa_id(hid));
        d.extend(aml::name("_CRS", crs));
        aml::device(name, &d)
    };
    let mut isa = aml::name("_ADR", aml::integer(0x0001_0000));
    isa.extend(dev("KBD_", "PNP0303", Resources::default().io_fixed(0x60, 1).io_fixed(0x64, 1).irq(1).finish()));
    isa.extend(dev("MOU_", "PNP0F13", Resources::default().irq(12).finish()));
    isa.extend(dev("RTC_", "PNP0B00", Resources::default().io_fixed(0x70, 2).irq(8).finish()));
    isa.extend(dev("TMR_", "PNP0100", Resources::default().io_fixed(0x40, 4).irq(0).finish()));
    isa.extend(dev("SPKR", "PNP0800", Resources::default().io_fixed(0x61, 1).finish()));
    isa.extend(dev("COM1", "PNP0501", Resources::default().io_fixed(0x3F8, 8).irq(4).finish()));
    isa
}

/// TPM 2.0 device with the CRB interface (`MSFT0101`).
fn tpm_device() -> Vec<u8> {
    let mut d = aml::name("_HID", aml::string("MSFT0101"));
    d.extend(aml::name("_STA", aml::integer(0x0F)));
    d.extend(aml::name(
        "_CRS",
        Resources::default().mem32_fixed(TPM_CRB_BASE as u32, TPM_CRB_SIZE as u32).finish(),
    ));
    aml::device("TPM_", &d)
}

/// TPM2 table (revision 4, no log area): start method 7 = Command Response
/// Buffer; the control area is the CRB's CTRL_REQ register.
fn tpm2() -> Vec<u8> {
    let mut t = header(b"TPM2", 4);
    t.extend_from_slice(&0u16.to_le_bytes()); // platform class: client
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&(TPM_CRB_BASE + 0x40).to_le_bytes());
    t.extend_from_slice(&7u32.to_le_bytes());
    t.extend_from_slice(&[0u8; 4]); // start method specific parameters
    set_len(&mut t);
    t
}

/// `Processor (Cnnn, id, 0, 0) {}` – the ACPI 1.0/2.0 processor object that
/// guests from before ACPI 3.0 (Windows XP/2003) look for.
fn processor(cpu: u32) -> Vec<u8> {
    let mut body = format!("C{cpu:03X}").into_bytes();
    body.push(cpu as u8);
    body.extend_from_slice(&0u32.to_le_bytes()); // no P_BLK
    body.push(0);
    let mut v = vec![0x5B, 0x83];
    // Processor bodies are tiny: one-byte PkgLength.
    v.push((body.len() + 1) as u8);
    v.extend(body);
    v
}

/// DSDT: PCI root bridge (resources + INTx routing), ISA devices,
/// processors, the TPM and `\_S5`. `legacy`: processors as `Processor`
/// objects in `\_PR` and a revision 1 table (32-bit AML integers).
fn dsdt(cpus: u32, pci_mem_start: u32, tpm: bool, legacy: bool) -> Vec<u8> {
    let crs = Resources::default()
        .bus_numbers(0, 0xFF)
        .io_fixed(pci::CONFIG_ADDRESS_PORT, 8)
        .io_window(0x0000, 0x0CF7)
        .io_window(0x0D00, 0xFFFF)
        .mem32_window(0x000A_0000, 0x000B_FFFF)
        .mem32_window(pci_mem_start, 0xFEBF_FFFF)
        .finish();
    let mut prt = Vec::new();
    for slot in 1u8..32 {
        for pin in 0u8..4 {
            prt.push(aml::package(&[
                aml::integer(((slot as u64) << 16) | 0xFFFF),
                aml::integer(pin as u64),
                aml::integer(0),
                aml::integer(pci::intx_gsi(slot, pin) as u64),
            ]));
        }
    }
    let mut pci0 = Vec::new();
    pci0.extend(aml::name("_HID", aml::eisa_id("PNP0A03")));
    pci0.extend(aml::name("_ADR", aml::integer(0)));
    pci0.extend(aml::name("_UID", aml::integer(0)));
    pci0.extend(aml::name("_CRS", crs));
    pci0.extend(aml::name("_PRT", aml::package(&prt)));
    pci0.extend(aml::device("ISA_", &isa_devices()));

    let mut sb = aml::device("PCI0", &pci0);
    // Processor objects for every MADT entry (Windows only starts CPUs it
    // finds in the namespace).
    let mut pr = Vec::new();
    for cpu in 0..cpus {
        if legacy {
            pr.extend(processor(cpu));
        } else {
            let mut c = aml::name("_HID", aml::string("ACPI0007"));
            c.extend(aml::name("_UID", aml::integer(cpu as u64)));
            sb.extend(aml::device(&format!("C{cpu:03X}"), &c));
        }
    }
    if tpm {
        sb.extend(tpm_device());
    }

    let mut t = header(b"DSDT", if legacy { 1 } else { 2 });
    if legacy {
        t.extend(aml::scope_root("_PR_", &pr));
    }
    t.extend(aml::scope_root("_SB_", &sb));
    // Name (\_S5, Package () { 5, 5 })
    let typ = S5_SLEEP_TYPE as u8;
    t.extend_from_slice(&[0x08, b'\\', b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0A, typ, 0x0A, typ]);
    set_len(&mut t);
    t
}

/// FADT revision 6, or for `legacy` guests revision 3 (ACPI 2.0, as QEMU's
/// i440FX machine, which Windows XP/2003 accept).
fn fadt(pm_base: u16, legacy: bool) -> Vec<u8> {
    let mut t = header(b"FACP", if legacy { 3 } else { 6 });
    t.resize(276, 0);
    let evt = pm_base + PM1_EVT_OFFSET;
    let cnt = pm_base + PM1_CNT_OFFSET;
    let tmr = pm_base + PM_TMR_OFFSET;
    t[46..48].copy_from_slice(&(SCI_IRQ as u16).to_le_bytes());
    // SMI_CMD = 0: ACPI mode is always on.
    t[56..60].copy_from_slice(&(evt as u32).to_le_bytes()); // PM1a_EVT_BLK
    t[64..68].copy_from_slice(&(cnt as u32).to_le_bytes()); // PM1a_CNT_BLK
    t[76..80].copy_from_slice(&(tmr as u32).to_le_bytes()); // PM_TMR_BLK
    t[88] = 4; // PM1_EVT_LEN
    t[89] = 2; // PM1_CNT_LEN
    t[91] = 4; // PM_TMR_LEN
    t[96..98].copy_from_slice(&101u16.to_le_bytes()); // C2 unsupported
    t[98..100].copy_from_slice(&1001u16.to_le_bytes()); // C3 unsupported
    t[108] = 0x32; // CENTURY register in CMOS
    t[109..111].copy_from_slice(&0x0003u16.to_le_bytes()); // legacy devices + 8042
    // WBINVD | PROC_C1 | SLP_BUTTON (none) | TMR_VAL_EXT | RESET_REG_SUP;
    // PWR_BUTTON (bit 4) clear = fixed-feature power button present.
    let flags: u32 = (1 << 0) | (1 << 2) | (1 << 5) | (1 << 8) | (1 << 10);
    t[112..116].copy_from_slice(&flags.to_le_bytes());
    t[116..128].copy_from_slice(&gas_io(crate::pci::RESET_CONTROL_PORT, 8, 1));
    t[128] = 0x06; // reset value for 0xCF9
    t[131] = 5; // FADT minor version
    t[148..160].copy_from_slice(&gas_io(evt, 32, 2)); // X_PM1a_EVT_BLK
    t[172..184].copy_from_slice(&gas_io(cnt, 16, 2)); // X_PM1a_CNT_BLK
    t[208..220].copy_from_slice(&gas_io(tmr, 32, 3)); // X_PM_TMR_BLK
    if legacy {
        t[131] = 0;
        t.truncate(244);
    } else {
        t[268..276].copy_from_slice(b"VCRAFTHV");
    }
    set_len(&mut t);
    t
}

fn madt(cpus: u32, legacy: bool) -> Vec<u8> {
    let mut t = header(b"APIC", if legacy { 1 } else { 5 });
    t.extend_from_slice(&0xFEE0_0000u32.to_le_bytes()); // local APIC address
    // PCAT_COMPAT: the 8259 stand-in exists (and gets masked by the guest).
    t.extend_from_slice(&1u32.to_le_bytes());
    for cpu in 0..cpus {
        t.extend_from_slice(&[0, 8, cpu as u8, cpu as u8]);
        t.extend_from_slice(&1u32.to_le_bytes()); // enabled
    }
    t.extend_from_slice(&[1, 12, cpus as u8, 0]);
    t.extend_from_slice(&(IOAPIC_BASE as u32).to_le_bytes());
    t.extend_from_slice(&0u32.to_le_bytes()); // GSI base
    // Interrupt source overrides: IRQ0 -> GSI 2; SCI (IRQ9) level/high.
    t.extend_from_slice(&[2, 10, 0, 0]);
    t.extend_from_slice(&2u32.to_le_bytes());
    t.extend_from_slice(&0u16.to_le_bytes());
    t.extend_from_slice(&[2, 10, 0, SCI_IRQ]);
    t.extend_from_slice(&(SCI_IRQ as u32).to_le_bytes());
    t.extend_from_slice(&0x000Du16.to_le_bytes());
    // Local APIC NMI on LINT1 for all processors
    t.extend_from_slice(&[4, 6, 0xFF, 0, 0, 1]);
    set_len(&mut t);
    t
}

/// Position-independent ACPI tables.
pub struct AcpiTables {
    rsdp: Vec<u8>,
    tables: Vec<u8>,
    /// (in_rsdp, offset, size): fields holding offsets into `tables`.
    pointers: Vec<(bool, usize, u8)>,
    /// (in_rsdp, result offset, start, len)
    checksums: Vec<(bool, usize, usize, usize)>,
}

/// Base of the ACPI PM register block: where OVMF puts it on i440FX, or
/// where SeaBIOS programs it for BIOS boots.
pub fn pm_io_base(legacy: bool) -> u16 {
    if legacy {
        PM_IO_BASE_BIOS
    } else {
        PM_IO_BASE
    }
}

pub const PM_IO_BASE_BIOS: u16 = 0x600;

impl AcpiTables {
    /// `pci_mem_start`: start of the 32-bit PCI memory window (end of low RAM);
    /// `tpm`: describe the TPM 2.0 CRB device; `legacy`: tables for BIOS
    /// guests (RSDP 1.0 with an RSDT, revision 3 FADT, `Processor` objects).
    pub fn build(cpus: u32, pci_mem_start: u32, tpm: bool, legacy: bool) -> Self {
        let mut tables = Vec::new();
        let mut pointers = Vec::new();
        let mut checksums = Vec::new();
        let place = |tables: &mut Vec<u8>, t: Vec<u8>, align: usize| -> usize {
            while tables.len() % align != 0 {
                tables.push(0);
            }
            let off = tables.len();
            tables.extend_from_slice(&t);
            off
        };

        let facs_off = place(&mut tables, facs(), 64);
        let dsdt_t = dsdt(cpus, pci_mem_start, tpm, legacy);
        let dsdt_len = dsdt_t.len();
        let dsdt_off = place(&mut tables, dsdt_t, 8);
        checksums.push((false, dsdt_off + 9, dsdt_off, dsdt_len));

        let mut f = fadt(pm_io_base(legacy), legacy);
        f[36..40].copy_from_slice(&(facs_off as u32).to_le_bytes());
        f[40..44].copy_from_slice(&(dsdt_off as u32).to_le_bytes());
        f[140..148].copy_from_slice(&(dsdt_off as u64).to_le_bytes());
        let fadt_len = f.len();
        let fadt_off = place(&mut tables, f, 8);
        pointers.push((false, fadt_off + 36, 4));
        pointers.push((false, fadt_off + 40, 4));
        pointers.push((false, fadt_off + 140, 8));
        checksums.push((false, fadt_off + 9, fadt_off, fadt_len));

        let m = madt(cpus, legacy);
        let madt_len = m.len();
        let madt_off = place(&mut tables, m, 8);
        checksums.push((false, madt_off + 9, madt_off, madt_len));

        let mut entries = vec![fadt_off, madt_off];
        if tpm {
            let t = tpm2();
            let len = t.len();
            let off = place(&mut tables, t, 8);
            checksums.push((false, off + 9, off, len));
            entries.push(off);
        }

        // Root table: XSDT (64-bit pointers) or for legacy guests the RSDT.
        let (signature, entry_size) = if legacy { (b"RSDT", 4) } else { (b"XSDT", 8) };
        let mut x = header(signature, 1);
        for &t in &entries {
            x.extend_from_slice(&(t as u64).to_le_bytes()[..entry_size]);
        }
        set_len(&mut x);
        let root_len = x.len();
        let root_off = place(&mut tables, x, 8);
        for i in 0..entries.len() {
            pointers.push((false, root_off + 36 + i * entry_size, entry_size as u8));
        }
        checksums.push((false, root_off + 9, root_off, root_len));

        let mut rsdp = vec![0u8; if legacy { 20 } else { 36 }];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[9..15].copy_from_slice(OEM_ID);
        if legacy {
            // ACPI 1.0 RSDP: revision 0, RSDT address.
            rsdp[16..20].copy_from_slice(&(root_off as u32).to_le_bytes());
            pointers.push((true, 16, 4));
            checksums.push((true, 8, 0, 20));
        } else {
            rsdp[15] = 2; // ACPI 2.0+
            rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
            rsdp[24..32].copy_from_slice(&(root_off as u64).to_le_bytes());
            pointers.push((true, 24, 8));
            checksums.push((true, 8, 0, 20));
            checksums.push((true, 32, 0, 36));
        }

        AcpiTables {
            rsdp,
            tables,
            pointers,
            checksums,
        }
    }

    /// Patches pointers for fixed addresses and writes everything to RAM.
    pub fn write_to_memory(&self, mem: &GuestMemory, rsdp_addr: u64, tables_addr: u64) -> Result<()> {
        let mut rsdp = self.rsdp.clone();
        let mut tables = self.tables.clone();
        for &(in_rsdp, off, size) in &self.pointers {
            let buf = if in_rsdp { &mut rsdp } else { &mut tables };
            let n = size as usize;
            let mut v = [0u8; 8];
            v[..n].copy_from_slice(&buf[off..off + n]);
            let patched = u64::from_le_bytes(v) + tables_addr;
            buf[off..off + n].copy_from_slice(&patched.to_le_bytes()[..n]);
        }
        for &(in_rsdp, result, start, len) in &self.checksums {
            let buf = if in_rsdp { &mut rsdp } else { &mut tables };
            buf[result] = 0;
            buf[result] = checksum(&buf[start..start + len]);
        }
        mem.write(rsdp_addr, &rsdp)?;
        mem.write(tables_addr, &tables)?;
        Ok(())
    }

    /// Hands the tables to the firmware via fw_cfg (QEMU table-loader ABI).
    pub fn add_to_fw_cfg(&self, fw: &mut FwCfg) {
        let mut loader = TableLoader::default();
        loader.allocate(RSDP_FILE, 16, true);
        loader.allocate(TABLES_FILE, 64, false);
        for &(in_rsdp, off, size) in &self.pointers {
            let dst = if in_rsdp { RSDP_FILE } else { TABLES_FILE };
            loader.add_pointer(dst, TABLES_FILE, off as u32, size);
        }
        for &(in_rsdp, result, start, len) in &self.checksums {
            let file = if in_rsdp { RSDP_FILE } else { TABLES_FILE };
            loader.add_checksum(file, result as u32, start as u32, len as u32);
        }
        fw.add_file(RSDP_FILE, self.rsdp.clone());
        fw.add_file(TABLES_FILE, self.tables.clone());
        fw.add_file("etc/table-loader", loader.into_bytes());
    }
}
