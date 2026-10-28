//! Small legacy/platform devices: the ACPI PM register block (PIIX4 style)
//! and a placeholder 8259 PIC (masked by the guest, IRQs go via the IOAPIC).

use std::time::Instant;

use anyhow::Result;
use serde_json::{json, Value};

use crate::acpi::{PM1_CNT_OFFSET, PM1_EVT_OFFSET, PM_TMR_OFFSET, S5_SLEEP_TYPE};
use crate::bus::{read_le, write_le, IrqLine, PioDevice};
use crate::state::{self, load_fields, save_fields};

pub type EventHandler = Box<dyn Fn() + Send>;

const SCI_EN: u16 = 1 << 0;
const SLP_EN: u16 = 1 << 13;
const PM_TIMER_HZ: u128 = 3_579_545;

const PWRBTN: u16 = 1 << 8;

/// PM1a status/enable/control and the 32-bit ACPI PM timer.
pub struct AcpiPm {
    status: u16,
    enable: u16,
    control: u16,
    start: Instant,
    on_poweroff: EventHandler,
    sci: IrqLine,
}

impl AcpiPm {
    pub fn new(on_poweroff: EventHandler, sci: IrqLine) -> Self {
        AcpiPm {
            status: 0,
            enable: 0,
            control: SCI_EN,
            start: Instant::now(),
            on_poweroff,
            sci,
        }
    }

    /// Fixed-feature ACPI power button press.
    pub fn press_power_button(&mut self) {
        self.status |= PWRBTN;
        self.update_sci();
    }

    /// SCI is level triggered: asserted while an enabled event is pending.
    fn update_sci(&self) {
        self.sci.set_level(self.status & self.enable & PWRBTN != 0);
    }

    fn timer(&self) -> u32 {
        (self.start.elapsed().as_nanos() * PM_TIMER_HZ / 1_000_000_000) as u32
    }

    fn reg16(&mut self, offset: u16) -> Option<(&mut u16, u16)> {
        match offset {
            o if (PM1_EVT_OFFSET..PM1_EVT_OFFSET + 2).contains(&o) => Some((&mut self.status, o - PM1_EVT_OFFSET)),
            o if (PM1_EVT_OFFSET + 2..PM1_EVT_OFFSET + 4).contains(&o) => {
                Some((&mut self.enable, o - PM1_EVT_OFFSET - 2))
            }
            o if (PM1_CNT_OFFSET..PM1_CNT_OFFSET + 2).contains(&o) => Some((&mut self.control, o - PM1_CNT_OFFSET)),
            _ => None,
        }
    }
}

impl PioDevice for AcpiPm {
    fn save_state(&self) -> Option<Value> {
        let mut s = save_fields!(self; status, enable, control);
        s["timer_ns"] = json!(self.start.elapsed().as_nanos() as u64);
        Some(s)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; status, enable, control);
        self.start = state::instant_aged(state::field(state, "timer_ns")?);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        if (PM_TMR_OFFSET..PM_TMR_OFFSET + 4).contains(&offset) {
            let shift = (offset - PM_TMR_OFFSET) * 8;
            return write_le(data, (self.timer() >> shift) as u64);
        }
        let value = match self.reg16(offset) {
            Some((reg, shift)) => (*reg >> (shift * 8)) as u64,
            None => 0,
        };
        write_le(data, value);
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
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
        self.update_sci();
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

/// APM control/status ports (I/O 0xB2/0xB3). There is no SMM: the ports
/// only keep what is written, which is all firmware checks.
#[derive(Default)]
pub struct ApmPorts {
    regs: [u8; 2],
}

pub const APM_PORT: u16 = 0xB2;

impl PioDevice for ApmPorts {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; regs))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; regs);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        data[0] = self.regs[offset as usize & 1];
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        self.regs[offset as usize & 1] = data[0];
    }
}

/// QEMU's debug console (I/O 0x402) where SeaBIOS writes its log; shown on
/// stderr with `VC_BIOS_LOG` (debugging aid).
pub struct DebugCon {
    enabled: bool,
}

pub const DEBUGCON_PORT: u16 = 0x402;

impl DebugCon {
    pub fn new() -> Self {
        DebugCon { enabled: std::env::var_os("VC_BIOS_LOG").is_some() }
    }
}

impl Default for DebugCon {
    fn default() -> Self {
        Self::new()
    }
}

impl PioDevice for DebugCon {
    fn pio_read(&mut self, _offset: u16, data: &mut [u8]) {
        // The magic value tells SeaBIOS the console exists.
        data.fill(0);
        data[0] = if self.enabled { 0xE9 } else { 0xFF };
    }

    fn pio_write(&mut self, _offset: u16, data: &[u8]) {
        if self.enabled {
            use std::io::Write;
            let _ = std::io::stderr().write_all(&data[..1]);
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
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; imr))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; imr);
        Ok(())
    }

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
