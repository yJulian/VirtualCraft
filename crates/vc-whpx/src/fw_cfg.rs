//! QEMU-compatible firmware configuration device (`fw_cfg`, I/O 0x510/0x511).
//! OVMF reads the memory map, CPU count, boot order and ACPI tables from it.

use anyhow::Result;
use serde_json::Value;

use crate::bus::PioDevice;
use crate::state::{load_fields, save_fields};

pub const FW_CFG_PORT: u16 = 0x510;

const KEY_SIGNATURE: u16 = 0x00;
const KEY_ID: u16 = 0x01;
const KEY_UUID: u16 = 0x02;
const KEY_RAM_SIZE: u16 = 0x03;
const KEY_NB_CPUS: u16 = 0x05;
const KEY_MAX_CPUS: u16 = 0x0F;
const KEY_FILE_DIR: u16 = 0x19;
const FIRST_FILE: u16 = 0x20;

#[derive(Default)]
pub struct FwCfg {
    selector: u16,
    offset: usize,
    items: Vec<(u16, Vec<u8>)>,
    files: Vec<(String, u16, usize)>,
}

impl FwCfg {
    pub fn new(cpus: u16, ram_size: u64, uuid: [u8; 16]) -> Self {
        let mut f = FwCfg::default();
        f.set(KEY_SIGNATURE, b"QEMU".to_vec());
        f.set(KEY_ID, 1u32.to_le_bytes().to_vec()); // traditional interface only
        f.set(KEY_UUID, uuid.to_vec());
        f.set(KEY_RAM_SIZE, ram_size.to_le_bytes().to_vec());
        f.set(KEY_NB_CPUS, cpus.to_le_bytes().to_vec());
        f.set(KEY_MAX_CPUS, cpus.to_le_bytes().to_vec());
        f.set(KEY_FILE_DIR, 0u32.to_be_bytes().to_vec());
        f
    }

    fn set(&mut self, key: u16, data: Vec<u8>) {
        match self.items.iter_mut().find(|(k, _)| *k == key) {
            Some(item) => item.1 = data,
            None => self.items.push((key, data)),
        }
    }

    pub fn add_file(&mut self, name: &str, data: Vec<u8>) {
        let key = FIRST_FILE + self.files.len() as u16;
        self.files.push((name.to_string(), key, data.len()));
        self.set(key, data);
        let mut dir = (self.files.len() as u32).to_be_bytes().to_vec();
        for (name, key, size) in &self.files {
            dir.extend_from_slice(&(*size as u32).to_be_bytes());
            dir.extend_from_slice(&key.to_be_bytes());
            dir.extend_from_slice(&[0, 0]);
            let mut n = [0u8; 56];
            n[..name.len().min(55)].copy_from_slice(&name.as_bytes()[..name.len().min(55)]);
            dir.extend_from_slice(&n);
        }
        self.set(KEY_FILE_DIR, dir);
    }

    fn current(&self) -> &[u8] {
        self.items
            .iter()
            .find(|(k, _)| *k == self.selector & 0x3FFF)
            .map(|(_, d)| d.as_slice())
            .unwrap_or(&[])
    }
}

impl PioDevice for FwCfg {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; selector, offset))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; selector, offset);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        if offset != 1 {
            return data.fill(0);
        }
        for b in data.iter_mut() {
            *b = self.current().get(self.offset).copied().unwrap_or(0);
            self.offset += 1;
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        if offset == 0 && data.len() >= 2 {
            self.selector = u16::from_le_bytes([data[0], data[1]]);
            self.offset = 0;
        }
    }
}

/// ACPI "table-loader" script (see QEMU hw/acpi/bios-linker-loader.c).
#[derive(Default)]
pub struct TableLoader {
    script: Vec<u8>,
}

fn name56(s: &str) -> [u8; 56] {
    let mut n = [0u8; 56];
    n[..s.len()].copy_from_slice(s.as_bytes());
    n
}

impl TableLoader {
    fn command(&mut self, body: &[u8]) {
        let mut c = body.to_vec();
        c.resize(128, 0);
        self.script.extend_from_slice(&c);
    }

    /// `fseg`: allocate in the 0xE0000-0xFFFFF area (for the RSDP).
    pub fn allocate(&mut self, file: &str, align: u32, fseg: bool) {
        let mut c = 1u32.to_le_bytes().to_vec();
        c.extend_from_slice(&name56(file));
        c.extend_from_slice(&align.to_le_bytes());
        c.push(if fseg { 2 } else { 1 });
        self.command(&c);
    }

    /// Adds the address of `src` to the `size`-byte value at `dst`+`offset`.
    pub fn add_pointer(&mut self, dst: &str, src: &str, offset: u32, size: u8) {
        let mut c = 2u32.to_le_bytes().to_vec();
        c.extend_from_slice(&name56(dst));
        c.extend_from_slice(&name56(src));
        c.extend_from_slice(&offset.to_le_bytes());
        c.push(size);
        self.command(&c);
    }

    pub fn add_checksum(&mut self, file: &str, result: u32, start: u32, len: u32) {
        let mut c = 3u32.to_le_bytes().to_vec();
        c.extend_from_slice(&name56(file));
        c.extend_from_slice(&result.to_le_bytes());
        c.extend_from_slice(&start.to_le_bytes());
        c.extend_from_slice(&len.to_le_bytes());
        self.command(&c);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.script
    }
}
