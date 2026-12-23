//! 82093AA I/O APIC. Interrupts are delivered through the local APIC that
//! the hypervisor emulates ([`HvVm::interrupt`]).

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::bus::{read_le, write_le, MmioDevice};
use crate::state::{load_fields, save_fields};
use crate::hv::{DeliveryMode, HvVm, Interrupt};

pub const IOAPIC_BASE: u64 = 0xFEC0_0000;
pub const IOAPIC_SIZE: u64 = 0x1000;

/// The IOAPIC's ID (MADT, MP table, its ID register): the first one after
/// the CPUs' APIC IDs while that fits into 8 bits below the broadcast ID.
pub fn ioapic_id(cpus: u32) -> u8 {
    cpus.min(0xFE) as u8
}
pub const NUM_PINS: usize = 24;

const MASKED: u64 = 1 << 16;
const LEVEL: u64 = 1 << 15;
const REMOTE_IRR: u64 = 1 << 14;

pub struct IoApic {
    hv: Arc<dyn HvVm>,
    id: u8,
    select: u8,
    redirection: [u64; NUM_PINS],
    /// Edges that arrived while the pin was masked.
    pending: u32,
    /// Current level of each input line (see [`IoApic::set_level`]).
    lines: u32,
}

impl IoApic {
    pub fn new(hv: Arc<dyn HvVm>, id: u8) -> Self {
        IoApic {
            hv,
            id,
            select: 0,
            redirection: [MASKED; NUM_PINS],
            pending: 0,
            lines: 0,
        }
    }

    /// Edge on `pin`.
    pub fn trigger(&mut self, pin: u8) {
        let pin = pin as usize;
        if pin >= NUM_PINS {
            return;
        }
        if self.redirection[pin] & MASKED != 0 {
            self.pending |= 1 << pin;
            return;
        }
        self.deliver(pin);
    }

    /// Sets the level of `pin`. Level-triggered entries deliver while the
    /// line is high and no EOI is outstanding; edge-triggered entries fire
    /// on the rising edge.
    pub fn set_level(&mut self, pin: u8, high: bool) {
        let pin = pin as usize;
        if pin >= NUM_PINS {
            return;
        }
        let was_high = self.lines & (1 << pin) != 0;
        if high {
            self.lines |= 1 << pin;
        } else {
            self.lines &= !(1 << pin);
        }
        if self.redirection[pin] & LEVEL != 0 {
            self.service_level(pin);
        } else if high && !was_high {
            self.trigger(pin as u8);
        }
    }

    fn service_level(&mut self, pin: usize) {
        let entry = self.redirection[pin];
        if self.lines & (1 << pin) != 0 && entry & (MASKED | REMOTE_IRR) == 0 {
            self.redirection[pin] |= REMOTE_IRR;
            self.deliver(pin);
        }
    }

    /// End of interrupt for `vector` (local APIC EOI of a level interrupt).
    pub fn eoi(&mut self, vector: u8) {
        for pin in 0..NUM_PINS {
            let entry = self.redirection[pin];
            if entry & REMOTE_IRR != 0 && (entry & 0xFF) as u8 == vector {
                self.redirection[pin] &= !REMOTE_IRR;
                self.service_level(pin);
            }
        }
    }

    fn deliver(&mut self, pin: usize) {
        let entry = self.redirection[pin];
        let vector = (entry & 0xFF) as u8;
        if vector < 0x10 {
            self.redirection[pin] &= !REMOTE_IRR;
            return;
        }
        let delivery_mode = (entry >> 8) & 0x7;
        let logical = (entry >> 11) & 1 == 1;
        let level = (entry >> 15) & 1 == 1;
        let destination = (entry >> 56) as u32;
        // Fixed (0) and lowest priority (1) are both delivered as fixed;
        // lowest priority only picks the target CPU.
        let mode = if delivery_mode == 1 { DeliveryMode::LowestPriority } else { DeliveryMode::Fixed };
        let _ = self.hv.interrupt(&Interrupt { mode, logical, level_triggered: level, destination, vector });
    }

    fn read_register(&self) -> u32 {
        match self.select {
            0x00 => (self.id as u32) << 24,
            0x01 => ((NUM_PINS as u32 - 1) << 16) | 0x11,
            0x02 => (self.id as u32) << 24,
            r @ 0x10..=0x3F => {
                let pin = ((r - 0x10) / 2) as usize;
                let entry = self.redirection[pin];
                if r % 2 == 0 {
                    entry as u32
                } else {
                    (entry >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn write_register(&mut self, value: u32) {
        match self.select {
            0x00 => self.id = ((value >> 24) & 0x0F) as u8,
            r @ 0x10..=0x3F => {
                let pin = ((r - 0x10) / 2) as usize;
                let entry = &mut self.redirection[pin];
                if r % 2 == 0 {
                    // Delivery status (12) and remote IRR (14) are read-only.
                    let ro = *entry & ((1 << 12) | (1 << 14));
                    *entry = (*entry & !0xFFFF_FFFF) | (value as u64 & !((1 << 12) | (1 << 14))) | ro;
                } else {
                    *entry = (*entry & 0xFFFF_FFFF) | ((value as u64) << 32);
                }
                if *entry & LEVEL == 0 {
                    *entry &= !REMOTE_IRR;
                }
                if *entry & MASKED == 0 {
                    if *entry & LEVEL != 0 {
                        self.pending &= !(1 << pin);
                        self.service_level(pin);
                    } else if self.pending & (1 << pin) != 0 {
                        self.pending &= !(1 << pin);
                        self.deliver(pin);
                    }
                }
            }
            _ => {}
        }
    }
}

impl MmioDevice for IoApic {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; id, select, redirection, pending, lines))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; id, select, redirection, pending, lines);
        Ok(())
    }

    fn mmio_read(&mut self, offset: u64, data: &mut [u8]) {
        let value = match offset {
            0x00 => self.select as u64,
            0x10 => self.read_register() as u64,
            _ => 0,
        };
        write_le(data, value);
    }

    fn mmio_write(&mut self, offset: u64, data: &[u8]) {
        let value = read_le(data) as u32;
        match offset {
            0x00 => self.select = value as u8,
            0x10 => self.write_register(value),
            0x40 => self.eoi(value as u8), // EOI register (version 0x20+)
            _ => {}
        }
    }
}
