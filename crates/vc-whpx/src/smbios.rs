//! SMBIOS 3.0 tables, handed to OVMF through `fw_cfg`
//! (`etc/smbios/smbios-anchor` + `etc/smbios/smbios-tables`). OVMF adds its
//! own BIOS information (type 0); we describe system, chassis, processors
//! and memory so guests (Windows' WMI, `dmidecode`) see a consistent machine.

use crate::fw_cfg::FwCfg;

struct Builder {
    tables: Vec<u8>,
    count: u16,
}

impl Builder {
    /// Appends one structure: formatted part (after the 4-byte header) + strings.
    fn add(&mut self, kind: u8, formatted: &[u8], strings: &[&str]) -> u16 {
        let handle = self.count;
        self.count += 1;
        self.tables.push(kind);
        self.tables.push((formatted.len() + 4) as u8);
        self.tables.extend_from_slice(&handle.to_le_bytes());
        self.tables.extend_from_slice(formatted);
        if strings.is_empty() {
            self.tables.push(0);
        }
        for s in strings {
            self.tables.extend_from_slice(s.as_bytes());
            self.tables.push(0);
        }
        self.tables.push(0);
        handle
    }
}

/// Memory regions as `(guest physical start, size)`.
pub fn add_to_fw_cfg(fw: &mut FwCfg, uuid: [u8; 16], cpus: u32, ram: &[(u64, u64)]) {
    let mut b = Builder { tables: Vec::new(), count: 0x100 };
    let total: u64 = ram.iter().map(|r| r.1).sum();

    // Type 1: system information. The first three UUID fields are little-endian.
    let mut u = uuid;
    u[0..4].reverse();
    u[4..6].reverse();
    u[6..8].reverse();
    let mut t1 = vec![1, 2, 3, 4];
    t1.extend_from_slice(&u);
    t1.extend_from_slice(&[0x06, 5, 6]); // wake-up: power switch, SKU, family
    b.add(1, &t1, &["VirtualCraft", "VirtualCraft VM", "1.0", "VC-0001", "VirtualCraft", "Virtual Machine"]);

    // Type 3: chassis
    b.add(3, &[1, 0x01, 2, 3, 0, 0x03, 0x03, 0x03, 0x02, 0, 0, 0, 0, 0, 0, 0, 0], &["VirtualCraft", "1.0", "VC-0001"]);

    // Type 4: one socket per vCPU (Windows counts sockets for licensing,
    // two are allowed on client editions; cores would need CPUID topology).
    for cpu in 0..cpus {
        let mut t4 = vec![1, 0x03, 0x01, 2];
        t4.extend_from_slice(&[0u8; 8]); // processor id
        t4.push(3); // version string
        t4.push(0); // voltage
        t4.extend_from_slice(&0u16.to_le_bytes()); // external clock
        t4.extend_from_slice(&2000u16.to_le_bytes()); // max speed
        t4.extend_from_slice(&2000u16.to_le_bytes()); // current speed
        t4.push(0x41); // populated, enabled
        t4.push(0x01); // upgrade: other
        for _ in 0..3 {
            t4.extend_from_slice(&0xFFFFu16.to_le_bytes()); // no cache info
        }
        t4.extend_from_slice(&[0, 0, 0]); // serial, asset tag, part number
        t4.extend_from_slice(&[1, 1, 1]); // cores, enabled cores, threads
        t4.extend_from_slice(&0x0004u16.to_le_bytes()); // 64-bit capable
        t4.extend_from_slice(&0x0001u16.to_le_bytes()); // family 2: other
        let socket = format!("CPU {cpu}");
        b.add(4, &t4, &[&socket, "VirtualCraft", "Virtual CPU"]);
    }

    // Type 16: physical memory array
    let mut t16 = vec![0x01, 0x03, 0x03];
    let kib = total >> 10;
    t16.extend_from_slice(&(kib.min(0x8000_0000) as u32).to_le_bytes());
    t16.extend_from_slice(&0xFFFEu16.to_le_bytes());
    t16.extend_from_slice(&1u16.to_le_bytes());
    t16.extend_from_slice(&(if kib >= 0x8000_0000 { total } else { 0 }).to_le_bytes());
    let array = b.add(16, &t16, &[]);

    // Type 17: one memory device holding all RAM
    let mib = total >> 20;
    let mut t17 = Vec::new();
    t17.extend_from_slice(&array.to_le_bytes());
    t17.extend_from_slice(&0xFFFEu16.to_le_bytes());
    t17.extend_from_slice(&64u16.to_le_bytes()); // total width
    t17.extend_from_slice(&64u16.to_le_bytes()); // data width
    t17.extend_from_slice(&(if mib < 0x7FFF { mib as u16 } else { 0x7FFF }).to_le_bytes());
    t17.extend_from_slice(&[0x09, 0, 1, 0, 0x07]); // DIMM, set, locator, bank, RAM
    t17.extend_from_slice(&0x0002u16.to_le_bytes()); // type detail: other
    t17.extend_from_slice(&0u16.to_le_bytes()); // speed
    t17.extend_from_slice(&[2, 0, 0, 0, 0]); // manufacturer, serial, asset, part, attributes
    t17.extend_from_slice(&(if mib >= 0x7FFF { mib as u32 } else { 0 }).to_le_bytes());
    t17.extend_from_slice(&0u16.to_le_bytes()); // configured speed
    b.add(17, &t17, &["DIMM 0", "VirtualCraft"]);

    // Type 19: memory array mapped addresses
    for &(start, size) in ram.iter().filter(|r| r.1 > 0) {
        let end = start + size - 1;
        let mut t19 = Vec::new();
        let fits = (end >> 10) < 0xFFFF_FFFF;
        t19.extend_from_slice(&(if fits { (start >> 10) as u32 } else { 0xFFFF_FFFF }).to_le_bytes());
        t19.extend_from_slice(&(if fits { (end >> 10) as u32 } else { 0xFFFF_FFFF }).to_le_bytes());
        t19.extend_from_slice(&array.to_le_bytes());
        t19.push(1);
        t19.extend_from_slice(&(if fits { 0 } else { start }).to_le_bytes());
        t19.extend_from_slice(&(if fits { 0 } else { end }).to_le_bytes());
        b.add(19, &t19, &[]);
    }

    // Type 32: system boot information, type 127: end of table
    b.add(32, &[0, 0, 0, 0, 0, 0, 0], &[]);
    b.add(127, &[], &[]);

    // SMBIOS 3.0 entry point; OVMF fills in the table address.
    let mut anchor = vec![0u8; 24];
    anchor[0..5].copy_from_slice(b"_SM3_");
    anchor[6] = 24;
    anchor[7] = 3;
    anchor[8] = 0;
    anchor[10] = 1; // entry point revision
    anchor[12..16].copy_from_slice(&(b.tables.len() as u32).to_le_bytes());
    let sum = anchor.iter().fold(0u8, |a, &x| a.wrapping_add(x));
    anchor[5] = 0u8.wrapping_sub(sum);

    fw.add_file("etc/smbios/smbios-anchor", anchor);
    fw.add_file("etc/smbios/smbios-tables", b.tables);
}
