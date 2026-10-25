//! 82093AA I/O APIC. Interrupts are delivered through the local APIC that
//! WHPX emulates (`WHvRequestInterrupt`).

use std::sync::Arc;

use crate::bus::{read_le, write_le, MmioDevice};
use crate::partition::Partition;

pub const IOAPIC_BASE: u64 = 0xFEC0_0000;
pub const IOAPIC_SIZE: u64 = 0x1000;
pub const NUM_PINS: usize = 24;

const MASKED: u64 = 1 << 16;

pub struct IoApic {
    partition: Arc<Partition>,
    id: u8,
    select: u8,
    redirection: [u64; NUM_PINS],
    /// Edges that arrived while the pin was masked.
    pending: u32,
}

impl IoApic {
    pub fn new(partition: Arc<Partition>, id: u8) -> Self {
        IoApic {
            partition,
            id,
            select: 0,
            redirection: [MASKED; NUM_PINS],
            pending: 0,
        }
    }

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

    fn deliver(&mut self, pin: usize) {
        let entry = self.redirection[pin];
        let vector = (entry & 0xFF) as u8;
        if vector < 0x10 {
            return;
        }
        let delivery_mode = (entry >> 8) & 0x7;
        let logical = (entry >> 11) & 1 == 1;
        let level = (entry >> 15) & 1 == 1;
        let destination = (entry >> 56) as u32;
        // Fixed (0) and lowest priority (1) are both delivered as fixed;
        // lowest priority only picks the target CPU.
        let kind = if delivery_mode == 1 { 1 } else { 0 };
        let _ = self
            .partition
            .request_interrupt_ex(kind, logical, level, destination, vector);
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
                if *entry & MASKED == 0 && self.pending & (1 << pin) != 0 {
                    self.pending &= !(1 << pin);
                    self.deliver(pin);
                }
            }
            _ => {}
        }
    }
}

impl MmioDevice for IoApic {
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
            0x40 => {
                // EOI register (version 0x20+); edge triggered only, nothing to do.
            }
            _ => {}
        }
    }
}
