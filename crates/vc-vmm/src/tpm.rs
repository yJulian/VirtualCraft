//! TPM 2.0 Command Response Buffer (CRB) interface at the PC Client
//! address 0xFED40000 (TCG PC Client Platform TPM Profile, locality 0 only).
//!
//! OVMF (`Tpm2DeviceLibDTpm`), Linux (`tpm_crb`) and Windows (`tpm.sys` via
//! the ACPI TPM2 table, start method 7) all drive this interface. Commands
//! run synchronously when the guest sets `CTRL_START`.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use vc_tpm::{EkCa, Purpose, StateKey, Tpm};

use crate::bus::{read_le, write_le, MmioDevice};
use crate::state::{self, load_fields, save_fields};
use crate::vm::TpmSpec;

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
    /// Encrypts the volatile state in live snapshots.
    key: Option<StateKey>,
    /// Opens it again (also after the encryption was turned off).
    volatile_key: Option<StateKey>,
}

impl TpmCrb {
    pub fn new(spec: &TpmSpec) -> Result<Self> {
        let mut tpm = Tpm::open_with(spec.state.as_deref(), spec.key.as_ref())?;
        if let Some(dir) = &spec.ek_ca {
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
            key: spec.key.clone(),
            volatile_key: spec.volatile_key.clone(),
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
        if let Some(key) = &self.key {
            // Loaded keys, sessions and the last command go into the
            // snapshot encrypted, like the state file.
            let secret = zeroize::Zeroizing::new(serde_json::to_vec(&json!({ "tpm": s["tpm"], "buffer": s["buffer"] })).expect("JSON"));
            let sealed = String::from_utf8(key.seal(Purpose::Volatile, &secret)).expect("JSON");
            s = save_fields!(self; assigned, idle, cancel);
            s["sealed"] = json!(sealed);
        }
        Some(s)
    }

    fn restore_state(&mut self, s: &Value) -> Result<()> {
        load_fields!(self, s; assigned, idle, cancel);
        let opened: Value;
        let secret = match s.get("sealed").and_then(Value::as_str) {
            Some(sealed) => {
                let key = self.volatile_key.as_ref().context("the snapshot's TPM state is encrypted, but its key is gone")?;
                opened = serde_json::from_slice(&key.open(Purpose::Volatile, sealed.as_bytes()).context("TPM")?).context("TPM")?;
                &opened
            }
            None => s,
        };
        load_fields!(self, secret; buffer);
        let tpm: String = state::field(secret, "tpm")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn run(crb: &mut TpmCrb, command: &[u8]) -> Vec<u8> {
        crb.mmio_write(BUFFER, command);
        crb.mmio_write(CTRL_START, &1u32.to_le_bytes());
        let mut head = [0u8; 10];
        crb.mmio_read(BUFFER, &mut head);
        let mut response = vec![0u8; u32::from_be_bytes(head[2..6].try_into().unwrap()) as usize];
        crb.mmio_read(BUFFER, &mut response);
        response
    }

    const STARTUP: &[u8] = &[0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0];
    /// PCR_Event on PCR 7 with an empty password.
    const EVENT: &[u8] = &[
        0x80, 2, 0, 0, 0, 31, 0, 0, 1, 0x3C, 0, 0, 0, 7, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0, 0, 2, b'h', b'i',
    ];
    /// PCR_Read of PCR 7, SHA-256.
    const READ: &[u8] = &[0x80, 1, 0, 0, 0, 20, 0, 0, 1, 0x7E, 0, 0, 0, 1, 0, 0x0B, 3, 0x80, 0, 0];

    #[test]
    fn volatile_state_in_snapshots_is_encrypted_with_the_state() {
        let dir = std::env::temp_dir().join(format!("vc-crb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("tpm2.json");
        let key = StateKey::generate([3; 16]);
        vc_tpm::seal::write_atomic(&path, &key.seal(Purpose::State, &vc_tpm::new_state())).unwrap();
        let spec = |state_key: bool, volatile_key: bool| TpmSpec {
            state: state_key.then(|| path.clone()),
            key: state_key.then(|| key.clone()),
            volatile_key: volatile_key.then(|| key.clone()),
            ek_ca: None,
        };
        let mut crb = TpmCrb::new(&spec(true, true)).unwrap();
        run(&mut crb, STARTUP);
        run(&mut crb, EVENT);
        let pcr = run(&mut crb, READ);
        let saved = crb.save_state().unwrap();
        assert!(saved.get("tpm").is_none() && saved.get("buffer").is_none(), "{saved}");
        drop(crb);

        // Same configuration, and after the encryption was turned off.
        for state_key in [true, false] {
            let mut crb = TpmCrb::new(&spec(state_key, true)).unwrap();
            crb.restore_state(&saved).unwrap();
            assert_eq!(run(&mut crb, READ), pcr);
        }
        let mut crb = TpmCrb::new(&spec(false, false)).unwrap();
        assert!(crb.restore_state(&saved).is_err());

        // Snapshots of plain TPMs look as before and load with a key too.
        run(&mut crb, STARTUP);
        run(&mut crb, EVENT);
        let plain = crb.save_state().unwrap();
        assert!(plain.get("tpm").is_some() && plain.get("sealed").is_none());
        let mut crb = TpmCrb::new(&spec(true, true)).unwrap();
        crb.restore_state(&plain).unwrap();
        assert_eq!(run(&mut crb, READ), pcr);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
