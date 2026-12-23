//! TPM 2.0 Command Response Buffer (CRB) interface at the PC Client
//! address 0xFED40000 (TCG PC Client Platform TPM Profile, locality 0 only).
//!
//! OVMF (`Tpm2DeviceLibDTpm`), Linux (`tpm_crb`) and Windows (`tpm.sys` via
//! the ACPI TPM2 table, start method 7) all drive this interface. Commands
//! run synchronously when the guest sets `CTRL_START`.

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use vc_tpm::{EkCa, Tpm};

use crate::bus::{read_le, write_le, MmioDevice};
use crate::state::{self, load_fields, save_fields};

pub const TPM_CRB_BASE: u64 = 0xFED4_0000;
pub const TPM_CRB_SIZE: u64 = 0x1000;

const LOC_STATE: u64 = 0x00;
const LOC_CTRL: u64 = 0x08;
const LOC_STS: u64 = 0x0C;
const INTF_ID: u64 = 0x30;
const INTF_ID_HI: u64 = 0x34;
const CTRL_REQ: u64 = 0x40;
const CTRL_STS: u64 = 0x44;
const CTRL_CANCEL: u64 = 0x48;
const CTRL_START: u64 = 0x4C;
const CMD_SIZE: u64 = 0x58;
const CMD_LADDR: u64 = 0x5C;
const CMD_HADDR: u64 = 0x60;
const RSP_SIZE: u64 = 0x64;
const RSP_ADDR: u64 = 0x68;
const RSP_ADDR_HI: u64 = 0x6C;
pub const BUFFER: u64 = 0x80;
const BUFFER_SIZE: usize = (TPM_CRB_SIZE - BUFFER) as usize;

/// TPM_CRB_INTF_ID: CRB interface (type 1, version 1), 64-byte transfers,
/// CRB capability, CRB selected; vendor/device in the upper half.
const INTERFACE_ID: u32 = 1 | 1 << 4 | 3 << 11 | 1 << 14 | 1 << 17;
const VENDOR_DEVICE: u32 = 0x1AF4 | 0x0001 << 16;

const LOC_STATE_ESTABLISHED: u32 = 1 << 0;
const LOC_STATE_ASSIGNED: u32 = 1 << 1;
const LOC_STATE_REG_VALID: u32 = 1 << 7;
const STS_IDLE: u32 = 1 << 1;

pub struct TpmCrb {
    tpm: Tpm,
    assigned: bool,
    idle: bool,
    cancel: u32,
    buffer: Vec<u8>,
}

impl TpmCrb {
    /// `state`: file holding the TPM's persistent state (`None`: volatile);
    /// `ek_ca`: directory of the CA that certifies the EK.
    pub fn new(state: Option<&Path>, ek_ca: Option<&Path>) -> Result<Self> {
        let mut tpm = Tpm::open(state)?;
        if let Some(dir) = ek_ca {
            // Without certificates the TPM still works; attestation does not.
            if let Err(e) = EkCa::load_or_create(dir).and_then(|ca| tpm.provision_ek_certificates(&ca)) {
                eprintln!("TPM: no EK certificates: {e:#}");
            }
        }
        Ok(TpmCrb {
            tpm,
            assigned: false,
            idle: true,
            cancel: 0,
            buffer: vec![0; BUFFER_SIZE],
        })
    }

    fn reg(&self, off: u64) -> u32 {
        match off {
            LOC_STATE => {
                LOC_STATE_REG_VALID | LOC_STATE_ESTABLISHED | if self.assigned { LOC_STATE_ASSIGNED } else { 0 }
            }
            LOC_STS => self.assigned as u32, // granted
            INTF_ID => INTERFACE_ID,
            INTF_ID_HI => VENDOR_DEVICE,
            CTRL_STS => if self.idle { STS_IDLE } else { 0 },
            CTRL_CANCEL => self.cancel,
            CMD_SIZE | RSP_SIZE => BUFFER_SIZE as u32,
            CMD_LADDR | RSP_ADDR => (TPM_CRB_BASE + BUFFER) as u32,
            CMD_HADDR | RSP_ADDR_HI => 0,
            _ => 0, // CTRL_REQ and CTRL_START read back as done
        }
    }

    fn start(&mut self) {
        let size = u32::from_be_bytes(self.buffer[2..6].try_into().unwrap()) as usize;
        let command = &self.buffer[..size.clamp(10, BUFFER_SIZE)];
        let response = self.tpm.execute(command, 0);
        if std::env::var_os("VC_TRACE_TPM").is_some() {
            let code = u32::from_be_bytes(command[6..10].try_into().unwrap());
            let rc = u32::from_be_bytes(response[6..10].try_into().unwrap());
            eprintln!("[tpm] command {code:#05x} -> rc {rc:#05x} ({} bytes)", response.len());
        }
        let n = response.len().min(BUFFER_SIZE);
        self.buffer[..n].copy_from_slice(&response[..n]);
    }
}

impl MmioDevice for TpmCrb {
    fn save_state(&self) -> Option<Value> {
        let mut s = save_fields!(self; assigned, idle, cancel, buffer);
        s["tpm"] = json!(String::from_utf8(self.tpm.save_volatile()).expect("JSON"));
        Some(s)
    }

    fn restore_state(&mut self, s: &Value) -> Result<()> {
        load_fields!(self, s; assigned, idle, cancel, buffer);
        let tpm: String = state::field(s, "tpm")?;
        self.tpm.restore_volatile(tpm.as_bytes()).context("TPM")
    }

    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        if offset >= BUFFER {
            let start = (offset - BUFFER) as usize;
            for (i, b) in data.iter_mut().enumerate() {
                *b = self.buffer.get(start + i).copied().unwrap_or(0);
            }
            return;
        }
        let aligned = offset & !3;
        let mut v = self.reg(aligned) as u64;
        if data.len() == 8 {
            v |= (self.reg(aligned + 4) as u64) << 32;
        }
        write_le(data, v >> ((offset & 3) * 8));
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        if offset >= BUFFER {
            let start = (offset - BUFFER) as usize;
            for (i, &b) in data.iter().enumerate() {
                if let Some(slot) = self.buffer.get_mut(start + i) {
                    *slot = b;
                }
            }
            return;
        }
        let v = read_le(data) as u32;
        match offset {
            LOC_CTRL => {
                if v & 1 != 0 {
                    self.assigned = true; // requestAccess
                }
                if v & 2 != 0 {
                    self.assigned = false; // relinquish
                }
            }
            CTRL_REQ => {
                if v & 1 != 0 {
                    self.idle = false; // cmdReady
                }
                if v & 2 != 0 {
                    self.idle = true; // goIdle
                }
            }
            CTRL_CANCEL => self.cancel = v & 1,
            CTRL_START if v & 1 != 0 => {
                self.idle = false;
                self.start();
            }
            _ => {}
        }
    }
}
