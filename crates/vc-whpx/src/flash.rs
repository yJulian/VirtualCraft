//! UEFI firmware flash at the top of 4 GiB, emulated like QEMU's two
//! Intel-style CFI flash chips: the variable store (writable, persisted to
//! the bundle's `nvram/efivars.fd`) followed by the code volume (read-only).
//!
//! In read-array mode a bank is mapped read-only into the guest (fast
//! reads, execute in place); writes exit and are interpreted as flash
//! commands. While a bank is in a command mode it is unmapped so that
//! status reads trap as well.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::bus::MmioDevice;
use crate::memory::HostBuffer;
use crate::partition::Partition;
use crate::sys::map_flags;

const BLOCK_SIZE: usize = 4096;
const STATUS_READY: u8 = 0x80;
const STATUS_PROGRAM_ERROR: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    ReadArray,
    Status,
    Query,
}

struct Bank {
    /// Offset inside the host buffer.
    start: usize,
    len: usize,
    read_only: bool,
    mode: Mode,
    pending: Option<u8>,
    status: u8,
    mapped: bool,
}

pub struct Flash {
    partition: Arc<Partition>,
    /// Variable store followed by the code volume.
    buf: HostBuffer,
    base: u64,
    banks: [Bank; 2],
    dirty: bool,
    vars_path: PathBuf,
    trace: bool,
}

impl Flash {
    /// Places `vars` + `code` so that the code volume ends at 4 GiB.
    pub fn new(partition: Arc<Partition>, code: &[u8], vars: Vec<u8>, vars_path: PathBuf) -> Result<Self> {
        if code.len() % BLOCK_SIZE != 0 || vars.len() % BLOCK_SIZE != 0 {
            bail!("Firmware-Dateien haben keine gültige Größe (Vielfaches von 4 KiB erwartet)");
        }
        let total = code.len() + vars.len();
        let buf = HostBuffer::new(total)?;
        buf.write(0, &vars);
        buf.write(vars.len(), code);
        let bank = |start, len, read_only| Bank {
            start,
            len,
            read_only,
            mode: Mode::ReadArray,
            pending: None,
            status: STATUS_READY,
            mapped: false,
        };
        let mut f = Flash {
            partition,
            buf,
            base: 0x1_0000_0000 - total as u64,
            banks: [bank(0, vars.len(), false), bank(vars.len(), code.len(), true)],
            dirty: false,
            vars_path,
            trace: std::env::var_os("VC_TRACE").is_some(),
        };
        f.update_mapping(0);
        f.update_mapping(1);
        if !f.banks[1].mapped {
            bail!("Firmware konnte nicht eingeblendet werden");
        }
        Ok(f)
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> u64 {
        self.buf.len() as u64
    }

    fn bank_of(&self, offset: usize) -> Option<usize> {
        self.banks.iter().position(|b| offset >= b.start && offset < b.start + b.len)
    }

    fn update_mapping(&mut self, i: usize) {
        let b = &self.banks[i];
        let want = b.mode == Mode::ReadArray && b.pending.is_none();
        if want == b.mapped {
            return;
        }
        let gpa = self.base + b.start as u64;
        let len = b.len as u64;
        let mapped = if want {
            // SAFETY: the buffer lives as long as the Flash; unmapped in Drop.
            unsafe { self.partition.map_range(self.buf.as_ptr().add(b.start), gpa, len, map_flags::ROM).is_ok() }
        } else {
            self.partition.unmap_range(gpa, len).is_err()
        };
        self.banks[i].mapped = mapped;
    }

    pub fn persist(&mut self) {
        if self.dirty {
            let mut vars = vec![0u8; self.banks[0].len];
            self.buf.read(0, &mut vars);
            if std::fs::write(&self.vars_path, vars).is_ok() {
                self.dirty = false;
            }
        }
    }

    fn command(&mut self, i: usize, offset: usize, data: &[u8]) {
        let b = &mut self.banks[i];
        // Semantics follow QEMU's pflash_cfi01 model, which OVMF is tuned to.
        match b.pending.take() {
            Some(0x10 | 0x40) => {
                if b.read_only {
                    b.status |= STATUS_PROGRAM_ERROR;
                } else {
                    self.buf.write(offset, data);
                    self.dirty = true;
                }
                b.status |= STATUS_READY;
                b.mode = Mode::Status;
            }
            Some(0x20) => {
                if data[0] == 0xD0 {
                    if b.read_only {
                        b.status |= STATUS_PROGRAM_ERROR;
                    } else {
                        let start = offset & !(BLOCK_SIZE - 1);
                        self.buf.write(start, &[0xFF; BLOCK_SIZE]);
                        self.dirty = true;
                    }
                    b.status |= STATUS_READY;
                }
                b.mode = Mode::Status;
            }
            _ => match data[0] {
                0x10 | 0x40 | 0x20 => b.pending = Some(data[0]),
                // Clear status: status := 0 and back to read-array mode.
                0x50 => {
                    b.status = 0;
                    b.mode = Mode::ReadArray;
                }
                0x70 => b.mode = Mode::Status,
                0x98 => b.mode = Mode::Query,
                0xFF | 0x00 => b.mode = Mode::ReadArray,
                _ => {}
            },
        }
        if self.banks[i].mode == Mode::ReadArray && self.banks[i].pending.is_none() {
            self.persist();
        }
        self.update_mapping(i);
    }
}

impl MmioDevice for Flash {
    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        let off = offset as usize;
        let Some(i) = self.bank_of(off) else { return data.fill(0xFF) };
        let b = &self.banks[i];
        if self.trace {
            eprintln!("[flash] read {off:#x} len {} mode {:?}", data.len(), b.mode);
        }
        match (b.mode, b.pending) {
            (Mode::ReadArray, _) | (_, Some(_)) => self.buf.read(off, data),
            (Mode::Status, _) => data.fill(b.status),
            (Mode::Query, _) => data.fill(0),
        }
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        let off = offset as usize;
        if self.trace {
            eprintln!("[flash] write {off:#x} {data:02x?}");
        }
        if let Some(i) = self.bank_of(off) {
            self.command(i, off, data);
        }
    }
}

impl Drop for Flash {
    fn drop(&mut self) {
        self.persist();
        for b in &self.banks {
            if b.mapped {
                let _ = self.partition.unmap_range(self.base + b.start as u64, b.len as u64);
            }
        }
    }
}
