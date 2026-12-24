//! QEMU-compatible firmware configuration device (`fw_cfg`, I/O 0x510/0x511,
//! optionally the DMA interface at 0x514). OVMF and SeaBIOS read the memory
//! map, CPU count, boot order, ACPI tables and option ROMs from it.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::bus::PioDevice;
use crate::memory::GuestMemory;
use crate::state::{load_fields, save_fields};

pub const FW_CFG_PORT: u16 = 0x510;
/// Ports claimed: selector, data and (with DMA) the 64-bit DMA address.
pub const FW_CFG_PORT_COUNT: u16 = 0x0C;
const DMA_OFFSET: u16 = 4;
const DMA_SIGNATURE: &[u8; 8] = b"QEMU CFG";
const DMA_ERROR: u32 = 0x01;
const DMA_READ: u32 = 0x02;
const DMA_SKIP: u32 = 0x04;
/// Most bytes moved by one step of a DMA read.
const DMA_CHUNK: usize = 64 << 10;
const DMA_SELECT: u32 = 0x08;
const DMA_WRITE: u32 = 0x10;

const KEY_SIGNATURE: u16 = 0x00;
const KEY_ID: u16 = 0x01;
const KEY_UUID: u16 = 0x02;
const KEY_RAM_SIZE: u16 = 0x03;
const KEY_NB_CPUS: u16 = 0x05;
const KEY_MAX_CPUS: u16 = 0x0F;
const KEY_FILE_DIR: u16 = 0x19;
const FIRST_FILE: u16 = 0x20;

/// Called with the whole item after the guest wrote to it.
pub type WriteHook = Box<dyn Fn(&[u8]) + Send>;

#[derive(Default)]
pub struct FwCfg {
    selector: u16,
    offset: usize,
    items: Vec<(u16, Vec<u8>)>,
    files: Vec<(String, u16, usize)>,
    /// Items the guest may write (DMA only), e.g. `etc/ramfb`.
    writable: Vec<(u16, WriteHook)>,
    /// Guest memory for the DMA interface (`None`: traditional only).
    dma: Option<Arc<GuestMemory>>,
    dma_address: u64,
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

    /// Offers the DMA interface: the firmware then transfers whole items
    /// with one access instead of one I/O exit per byte.
    pub fn enable_dma(&mut self, mem: Arc<GuestMemory>) {
        self.dma = Some(mem);
        self.set(KEY_ID, 3u32.to_le_bytes().to_vec());
    }

    /// Runs the `FWCfgDmaAccess` request at `addr` (big-endian fields:
    /// control, length, address).
    fn dma_transfer(&mut self, addr: u64) {
        let Some(mem) = self.dma.clone() else { return };
        let mut req = [0u8; 16];
        if mem.read(addr, &mut req).is_err() {
            return;
        }
        let control = u32::from_be_bytes(req[0..4].try_into().unwrap());
        let length = u32::from_be_bytes(req[4..8].try_into().unwrap()) as usize;
        let target = u64::from_be_bytes(req[8..16].try_into().unwrap());
        if control & DMA_SELECT != 0 {
            self.selector = (control >> 16) as u16;
            self.offset = 0;
        }
        let mut status = 0;
        if control & (DMA_READ | DMA_SKIP | DMA_WRITE) != 0 {
            let data = self.current();
            let available = data.len().saturating_sub(self.offset).min(length);
            if control & DMA_READ != 0 {
                // The length is the guest's (up to 4 GiB): in pieces, so that
                // the host never allocates what the guest asks for.
                let mut done = 0;
                while done < length {
                    let n = (length - done).min(DMA_CHUNK);
                    let mut buf = vec![0u8; n];
                    if done < available {
                        let k = (available - done).min(n);
                        buf[..k].copy_from_slice(&data[self.offset + done..self.offset + done + k]);
                    }
                    if target.checked_add(done as u64).is_none_or(|at| mem.write(at, &buf).is_err()) {
                        status = DMA_ERROR;
                        break;
                    }
                    done += n;
                }
            } else if control & DMA_WRITE != 0 {
                let key = self.selector & 0x3FFF;
                let mut buf = vec![0u8; available];
                let offset = self.offset;
                match self.writable.iter().position(|(k, _)| *k == key) {
                    Some(w) if mem.read(target, &mut buf).is_ok() => {
                        if let Some(item) = self.items.iter_mut().find(|(k, _)| *k == key) {
                            item.1[offset..offset + available].copy_from_slice(&buf);
                            (self.writable[w].1)(&item.1);
                        }
                    }
                    _ => status = DMA_ERROR,
                }
            }
            self.offset += available;
        }
        let _ = mem.write(addr, &status.to_be_bytes());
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

    /// A file the guest may overwrite through DMA; `hook` sees each update.
    pub fn add_writable_file(&mut self, name: &str, data: Vec<u8>, hook: WriteHook) {
        let key = FIRST_FILE + self.files.len() as u16;
        self.add_file(name, data);
        self.writable.push((key, hook));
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
        if offset >= DMA_OFFSET && self.dma.is_some() {
            // The DMA address register reads back the "QEMU CFG" signature.
            for (i, b) in data.iter_mut().enumerate() {
                *b = DMA_SIGNATURE.get((offset - DMA_OFFSET) as usize + i).copied().unwrap_or(0);
            }
            return;
        }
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
        } else if offset >= DMA_OFFSET && self.dma.is_some() {
            // Big-endian address: high half at 0x514, the low half at 0x518
            // starts the transfer (a 64-bit write would do both).
            let mut v = 0u64;
            for &b in data {
                v = v << 8 | b as u64;
            }
            match (offset - DMA_OFFSET, data.len()) {
                (0, 4) => self.dma_address = v << 32,
                (4, 4) => {
                    let addr = self.dma_address | v;
                    self.dma_address = 0;
                    self.dma_transfer(addr);
                }
                (0, 8) => self.dma_transfer(v),
                _ => {}
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dma_read_of_gigabytes_allocates_no_gigabytes() {
        let mem = Arc::new(GuestMemory::new(&[(0, 1 << 20)]).unwrap());
        let mut f = FwCfg::new(1, 1 << 20, [0; 16]);
        f.enable_dma(mem.clone());
        // Read 3.6 GB of the signature item to a place outside of RAM, and a
        // few bytes inside of it.
        let request = |length: u32, target: u64| {
            let mut r = Vec::new();
            r.extend_from_slice(&(DMA_SELECT | DMA_READ).to_be_bytes());
            r.extend_from_slice(&length.to_be_bytes());
            r.extend_from_slice(&target.to_be_bytes());
            r
        };
        let mut run = |r: Vec<u8>| {
            mem.write(0x100, &r).unwrap();
            f.dma_transfer(0x100);
            mem.read_u32(0x100).unwrap()
        };
        // (the allocation itself is covered by fuzz/regressions/platform)
        assert_eq!(run(request(0xD900_0000, 0x4000_0000)), DMA_ERROR.swap_bytes());
        let mut four = [0u8; 4];
        assert_eq!(run(request(8, 0x2000)), 0);
        mem.read(0x2000, &mut four).unwrap();
        assert_eq!(&four, b"QEMU");
    }
}
