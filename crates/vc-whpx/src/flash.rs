//! UEFI firmware flash at the top of 4 GiB: the code volume as ROM and the
//! variable store as Intel-style CFI flash (persisted to the bundle's
//! `nvram/efivars.fd`), as expected by OVMF.
//!
//! In read-array mode the variable store is mapped read-only into the guest
//! (fast reads); writes exit and are interpreted as flash commands. While a
//! command is in progress the region is unmapped so status reads trap too.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::bus::MmioDevice;
use crate::memory::HostBuffer;
use crate::partition::Partition;
use crate::sys::map_flags;

const BLOCK_SIZE: usize = 4096;
const STATUS_READY: u8 = 0x80;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    ReadArray,
    Status,
    Query,
}

pub struct Flash {
    partition: Arc<Partition>,
    /// Variable store followed by the code volume.
    buf: HostBuffer,
    base: u64,
    vars_len: usize,
    mode: Mode,
    pending: Option<u8>,
    mapped: bool,
    dirty: bool,
    vars_path: PathBuf,
}

impl Flash {
    /// Places `vars` + `code` so that the code volume ends at 4 GiB.
    pub fn new(partition: Arc<Partition>, code: &[u8], vars: Vec<u8>, vars_path: PathBuf) -> Result<Self> {
        if code.len() % 4096 != 0 || vars.len() % 4096 != 0 {
            bail!("Firmware-Dateien haben keine gültige Größe (Vielfaches von 4 KiB erwartet)");
        }
        let total = code.len() + vars.len();
        let buf = HostBuffer::new(total)?;
        buf.write(0, &vars);
        buf.write(vars.len(), code);
        let base = 0x1_0000_0000 - total as u64;
        let mut f = Flash {
            partition,
            buf,
            base,
            vars_len: vars.len(),
            mode: Mode::ReadArray,
            pending: None,
            mapped: false,
            dirty: false,
            vars_path,
        };
        // SAFETY: the buffer lives as long as the Flash (which is kept by the VM).
        unsafe {
            f.partition.map_range(
                f.buf.as_ptr().add(f.vars_len),
                f.base + f.vars_len as u64,
                code.len() as u64,
                map_flags::ROM,
            )?;
        }
        f.update_mapping();
        Ok(f)
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> u64 {
        self.buf.len() as u64
    }

    fn update_mapping(&mut self) {
        let want = self.mode == Mode::ReadArray && self.pending.is_none();
        if want == self.mapped {
            return;
        }
        if want {
            // SAFETY: see `new`.
            let ok = unsafe {
                self.partition
                    .map_range(self.buf.as_ptr(), self.base, self.vars_len as u64, map_flags::ROM)
                    .is_ok()
            };
            self.mapped = ok;
        } else {
            let _ = self.partition.unmap_range(self.base, self.vars_len as u64);
            self.mapped = false;
        }
    }

    pub fn persist(&mut self) {
        if self.dirty {
            let mut vars = vec![0u8; self.vars_len];
            self.buf.read(0, &mut vars);
            if std::fs::write(&self.vars_path, vars).is_ok() {
                self.dirty = false;
            }
        }
    }

    fn command(&mut self, offset: usize, value: u8) {
        if offset >= self.vars_len {
            return; // code volume is ROM
        }
        match self.pending.take() {
            Some(0x10 | 0x40) => {
                self.buf.write(offset, &[value]);
                self.dirty = true;
                self.mode = Mode::Status;
            }
            Some(0x20) => {
                if value == 0xD0 {
                    let start = offset & !(BLOCK_SIZE - 1);
                    self.buf.write(start, &[0xFF; BLOCK_SIZE]);
                    self.dirty = true;
                }
                self.mode = Mode::Status;
            }
            _ => match value {
                0x10 | 0x40 | 0x20 => self.pending = Some(value),
                0x50 => {} // clear status
                0x70 => self.mode = Mode::Status,
                0x98 => self.mode = Mode::Query,
                0xFF | 0x00 => {
                    self.mode = Mode::ReadArray;
                    self.persist();
                }
                _ => {}
            },
        }
        self.update_mapping();
    }
}

impl MmioDevice for Flash {
    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        let off = offset as usize;
        match (self.mode, self.pending) {
            (Mode::ReadArray, _) | (_, Some(_)) => self.buf.read(off, data),
            (Mode::Status, _) => data.fill(STATUS_READY),
            (Mode::Query, _) => data.fill(0),
        }
        if off >= self.vars_len {
            self.buf.read(off, data);
        }
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        let off = offset as usize;
        if matches!(self.pending, Some(0x10 | 0x40)) && off < self.vars_len {
            // Program with a wide write: store all bytes.
            self.pending = None;
            self.buf.write(off, data);
            self.dirty = true;
            self.mode = Mode::Status;
            self.update_mapping();
        } else {
            self.command(off, data[0]);
        }
    }
}

impl Drop for Flash {
    fn drop(&mut self) {
        self.persist();
        if self.mapped {
            let _ = self.partition.unmap_range(self.base, self.vars_len as u64);
        }
        let code_len = (self.buf.len() - self.vars_len) as u64;
        let _ = self.partition.unmap_range(self.base + self.vars_len as u64, code_len);
    }
}
