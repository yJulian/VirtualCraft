//! I/O port and MMIO dispatch.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde_json::Value;

use crate::devices::ioapic::IoApic;
use crate::devices::pic::DualPic;
use crate::pci::PciBus;

pub trait PioDevice: Send {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]);
    fn pio_write(&mut self, offset: u16, data: &[u8]);

    /// Register state for live snapshots (`None`: nothing to save).
    fn save_state(&self) -> Option<Value> {
        None
    }

    fn restore_state(&mut self, _state: &Value) -> Result<()> {
        Ok(())
    }
}

pub trait MmioDevice: Send {
    fn mmio_read(&mut self, offset: u64, data: &mut [u8]);
    fn mmio_write(&mut self, offset: u64, data: &[u8]);

    /// Register state for live snapshots (`None`: nothing to save).
    fn save_state(&self) -> Option<Value> {
        None
    }

    fn restore_state(&mut self, _state: &Value) -> Result<()> {
        Ok(())
    }

    /// Bulk contents (flash) saved next to the register state.
    fn save_blob(&self) -> Option<Vec<u8>> {
        None
    }

    fn restore_blob(&mut self, _data: &[u8]) -> Result<()> {
        Ok(())
    }
}

pub type PioRef = Arc<Mutex<dyn PioDevice>>;
pub type MmioRef = Arc<Mutex<dyn MmioDevice>>;

struct PioEntry {
    base: u16,
    len: u16,
    dev: Arc<Mutex<dyn PioDevice>>,
}

struct MmioEntry {
    base: u64,
    len: u64,
    dev: Arc<Mutex<dyn MmioDevice>>,
}

#[derive(Default)]
pub struct Bus {
    pio: Vec<PioEntry>,
    mmio: Vec<MmioEntry>,
    pci: Option<Arc<PciBus>>,
}

impl Bus {
    /// Accesses not claimed by fixed devices go to PCI BARs.
    pub fn set_pci(&mut self, pci: Arc<PciBus>) {
        self.pci = Some(pci);
    }

    pub fn add_pio(&mut self, base: u16, len: u16, dev: Arc<Mutex<dyn PioDevice>>) {
        self.pio.push(PioEntry { base, len, dev });
    }

    pub fn add_mmio(&mut self, base: u64, len: u64, dev: Arc<Mutex<dyn MmioDevice>>) {
        self.mmio.push(MmioEntry { base, len, dev });
    }

    /// Port devices by base port (for snapshots).
    pub fn pio_devices(&self) -> impl Iterator<Item = (u16, &PioRef)> {
        self.pio.iter().map(|e| (e.base, &e.dev))
    }

    /// Memory-mapped devices by base address (for snapshots).
    pub fn mmio_devices(&self) -> impl Iterator<Item = (u64, &MmioRef)> {
        self.mmio.iter().map(|e| (e.base, &e.dev))
    }

    pub fn pci(&self) -> Option<&Arc<PciBus>> {
        self.pci.as_ref()
    }

    /// Reads from an I/O port; unclaimed ports float high (0xFF).
    pub fn pio_read(&self, port: u16, data: &mut [u8]) {
        match self.pio.iter().find(|e| port >= e.base && port < e.base + e.len) {
            Some(e) => e.dev.lock().unwrap().pio_read(port - e.base, data),
            None => {
                if !self.pci.as_ref().is_some_and(|p| p.io_read(port, data)) {
                    data.fill(0xFF)
                }
            }
        }
    }

    pub fn pio_write(&self, port: u16, data: &[u8]) {
        match self.pio.iter().find(|e| port >= e.base && port < e.base + e.len) {
            Some(e) => e.dev.lock().unwrap().pio_write(port - e.base, data),
            None => {
                if let Some(p) = &self.pci {
                    p.io_write(port, data);
                }
            }
        }
    }

    pub fn mmio_read(&self, gpa: u64, data: &mut [u8]) {
        match self.mmio.iter().find(|e| gpa >= e.base && gpa < e.base + e.len) {
            Some(e) => e.dev.lock().unwrap().mmio_read(gpa - e.base, data),
            None => {
                if !self.pci.as_ref().is_some_and(|p| p.mmio_read(gpa, data)) {
                    data.fill(0xFF)
                }
            }
        }
    }

    pub fn mmio_write(&self, gpa: u64, data: &[u8]) {
        match self.mmio.iter().find(|e| gpa >= e.base && gpa < e.base + e.len) {
            Some(e) => e.dev.lock().unwrap().mmio_write(gpa - e.base, data),
            None => {
                if let Some(p) = &self.pci {
                    p.mmio_write(gpa, data);
                }
            }
        }
    }
}

/// An interrupt line wired to one IOAPIC pin and, for ISA interrupts of a
/// BIOS-booted VM, also to the 8259 PIC.
#[derive(Clone)]
pub struct IrqLine {
    ioapic: Arc<Mutex<IoApic>>,
    pin: u8,
    pic: Option<(Arc<Mutex<DualPic>>, u8)>,
}

impl IrqLine {
    pub fn new(ioapic: Arc<Mutex<IoApic>>, pin: u8) -> Self {
        IrqLine { ioapic, pin, pic: None }
    }

    /// ISA interrupt `irq`: IOAPIC pin `irq` (IRQ 0 is routed to pin 2, see
    /// the MADT) plus PIC input `irq` if there is a PIC.
    pub fn isa(ioapic: Arc<Mutex<IoApic>>, pic: Option<Arc<Mutex<DualPic>>>, irq: u8) -> Self {
        IrqLine {
            ioapic,
            pin: if irq == 0 { 2 } else { irq },
            pic: pic.map(|p| (p, irq)),
        }
    }

    /// Signals one edge (ISA style devices).
    pub fn trigger(&self) {
        self.ioapic.lock().unwrap().trigger(self.pin);
        if let Some((pic, irq)) = &self.pic {
            let mut pic = pic.lock().unwrap();
            pic.set_irq(*irq, true);
            pic.set_irq(*irq, false);
        }
    }

    /// Drives the line level (PCI INTx, SCI): level triggered pins are
    /// re-delivered after EOI while the line stays asserted.
    pub fn set_level(&self, high: bool) {
        self.ioapic.lock().unwrap().set_level(self.pin, high);
        if let Some((pic, irq)) = &self.pic {
            pic.lock().unwrap().set_irq(*irq, high);
        }
    }

    pub fn pin(&self) -> u8 {
        self.pin
    }
}

/// Little-endian helpers for register style devices.
pub fn read_le(data: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b[..data.len().min(8)].copy_from_slice(&data[..data.len().min(8)]);
    u64::from_le_bytes(b)
}

pub fn write_le(data: &mut [u8], value: u64) {
    let len = data.len().min(8);
    data[..len].copy_from_slice(&value.to_le_bytes()[..len]);
}
