//! Small legacy/platform devices: the ACPI PM1 register block and a
//! placeholder 8259 PIC (masked by the guest, all IRQs go via the IOAPIC).

use crate::acpi::{PM1_CNT_OFFSET, PM1_EVT_OFFSET, RESET_OFFSET, RESET_VALUE, S5_SLEEP_TYPE};
use crate::bus::{read_le, write_le, PioDevice};

pub type EventHandler = Box<dyn Fn() + Send>;

const SCI_EN: u16 = 1 << 0;
const SLP_EN: u16 = 1 << 13;

/// PM1a status/enable/control and the FADT reset register.
pub struct AcpiPm {
    status: u16,
    enable: u16,
    control: u16,
    on_poweroff: EventHandler,
    on_reset: EventHandler,
}

impl AcpiPm {
    pub fn new(on_poweroff: EventHandler, on_reset: EventHandler) -> Self {
        AcpiPm {
            status: 0,
            enable: 0,
            control: SCI_EN,
            on_poweroff,
            on_reset,
        }
    }

    fn reg16(&mut self, offset: u16) -> Option<(&mut u16, u16)> {
        match offset {
            o if (PM1_EVT_OFFSET..PM1_EVT_OFFSET + 2).contains(&o) => {
                Some((&mut self.status, o - PM1_EVT_OFFSET))
            }
            o if (PM1_EVT_OFFSET + 2..PM1_EVT_OFFSET + 4).contains(&o) => {
                Some((&mut self.enable, o - PM1_EVT_OFFSET - 2))
            }
            o if (PM1_CNT_OFFSET..PM1_CNT_OFFSET + 2).contains(&o) => {
                Some((&mut self.control, o - PM1_CNT_OFFSET))
            }
            _ => None,
        }
    }
}

impl PioDevice for AcpiPm {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let value = match self.reg16(offset) {
            Some((reg, shift)) => (*reg >> (shift * 8)) as u64,
            None => 0,
        };
        write_le(data, value);
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        if offset == RESET_OFFSET {
            if data[0] == RESET_VALUE {
                (self.on_reset)();
            }
            return;
        }
        let value = read_le(data) as u16;
        let is_status = offset < PM1_EVT_OFFSET + 2;
        let is_control = (PM1_CNT_OFFSET..PM1_CNT_OFFSET + 2).contains(&offset);
        let Some((reg, shift)) = self.reg16(offset) else { return };
        let shifted = value << (shift * 8);
        let mask: u16 = if data.len() >= 2 && shift == 0 { 0xFFFF } else { 0xFF << (shift * 8) };
        if is_status {
            *reg &= !(shifted & mask); // write-1-to-clear
        } else {
            *reg = (*reg & !mask) | (shifted & mask);
        }
        if is_control {
            let control = self.control;
            self.control &= !SLP_EN;
            self.control |= SCI_EN;
            let slp_typ = (control >> 10) & 0x7;
            if control & SLP_EN != 0 && slp_typ == S5_SLEEP_TYPE {
                (self.on_poweroff)();
            }
        }
    }
}

/// 8259A stand-in: remembers the interrupt mask so Linux' probe succeeds,
/// never raises interrupts itself.
#[derive(Default)]
pub struct Pic {
    imr: u8,
}

impl PioDevice for Pic {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        if offset == 1 {
            data[0] = self.imr;
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        if offset == 1 {
            self.imr = data[0];
        }
    }
}
