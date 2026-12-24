//! pvpanic: one I/O port on which the guest's kernel reports that it
//! crashed. The ISA variant (ACPI device `QEMU0001`) is the one every driver
//! knows: Linux `pvpanic`/`pvpanic-mmio` since 3.10, Windows with `pvpanic`
//! from virtio-win. It needs no PCI slot and exists for the ACPI tables of
//! any firmware.

use anyhow::Result;
use serde_json::Value;

use crate::bus::PioDevice;
use crate::state::{load_fields, save_fields};

pub const PVPANIC_PORT: u16 = 0x505;

/// The guest crashed.
const PANICKED: u8 = 1 << 0;
/// The guest crashed and its crash kernel (kdump) takes over.
const CRASH_LOADED: u8 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanicEvent {
    Panicked,
    /// The guest goes on by itself and writes a dump: it must keep running.
    CrashLoaded,
}

/// Called on the vCPU that reports the crash, once per event and boot.
pub type PanicHandler = Box<dyn Fn(PanicEvent) + Send>;

pub struct PvPanic {
    /// Events reported so far (a guest could repeat them forever).
    seen: u8,
    on_event: PanicHandler,
}

impl PvPanic {
    pub fn new(on_event: PanicHandler) -> Self {
        PvPanic { seen: 0, on_event }
    }

    fn event(&self, bit: u8) {
        match bit {
            PANICKED => (self.on_event)(PanicEvent::Panicked),
            CRASH_LOADED => (self.on_event)(PanicEvent::CrashLoaded),
            _ => {}
        }
    }
}

impl PioDevice for PvPanic {
    /// The events the device takes.
    fn pio_read(&mut self, _offset: u16, data: &mut [u8]) {
        data.fill(0);
        data[0] = PANICKED | CRASH_LOADED;
    }

    fn pio_write(&mut self, _offset: u16, data: &[u8]) {
        for bit in [CRASH_LOADED, PANICKED] {
            if data[0] & bit != 0 && self.seen & bit == 0 {
                self.seen |= bit;
                self.event(bit);
            }
        }
    }

    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; seen))
    }

    /// The machine continues with a crashed guest: it does not report again,
    /// and what was done about it then is not repeated.
    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; seen);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn events_are_reported_once_and_survive_a_snapshot() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let device = || {
            let e = events.clone();
            PvPanic::new(Box::new(move |ev| e.lock().unwrap().push(ev)))
        };
        let mut p = device();
        let mut caps = [0u8; 1];
        p.pio_read(0, &mut caps);
        assert_eq!(caps, [3]);
        p.pio_write(0, &[0xF0]); // unknown events
        p.pio_write(0, &[CRASH_LOADED]);
        p.pio_write(0, &[CRASH_LOADED]);
        assert_eq!(*events.lock().unwrap(), [PanicEvent::CrashLoaded]);
        p.pio_write(0, &[PANICKED]);
        p.pio_write(0, &[PANICKED | CRASH_LOADED]);
        assert_eq!(*events.lock().unwrap(), [PanicEvent::CrashLoaded, PanicEvent::Panicked]);
        let mut restored = device();
        restored.restore_state(&p.save_state().unwrap()).unwrap();
        restored.pio_write(0, &[PANICKED]);
        assert_eq!(events.lock().unwrap().len(), 2);
    }
}
