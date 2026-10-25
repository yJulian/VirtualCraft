//! Minimal i8042 keyboard controller: enough for Linux' i8042 driver, the
//! keyboard-controller reset (`reboot=k`) and host-injected key presses
//! (e.g. Ctrl+Alt+Del for a graceful shutdown).

use std::collections::VecDeque;

use crate::bus::{IrqLine, PioDevice};

pub const DATA_PORT: u16 = 0x60;
pub const KBD_IRQ: u8 = 1;

const STATUS_OBF: u8 = 0x01;
const STATUS_SYS: u8 = 0x04;
const STATUS_CMD: u8 = 0x08;
const STATUS_UNLOCKED: u8 = 0x10;
const CTR_KBD_INT: u8 = 0x01;

pub type ResetHandler = Box<dyn Fn() + Send>;

pub struct I8042 {
    ctr: u8,
    status_cmd: bool,
    pending_cmd: Option<u8>,
    pending_kbd_cmd: Option<u8>,
    out: VecDeque<u8>,
    irq: IrqLine,
    on_reset: ResetHandler,
}

impl I8042 {
    pub fn new(irq: IrqLine, on_reset: ResetHandler) -> Self {
        I8042 {
            ctr: 0x45, // XLATE | SYS | KBD_INT
            status_cmd: false,
            pending_cmd: None,
            pending_kbd_cmd: None,
            out: VecDeque::new(),
            irq,
            on_reset,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let was_empty = self.out.is_empty();
        self.out.extend(bytes);
        if was_empty && self.ctr & CTR_KBD_INT != 0 {
            self.irq.trigger();
        }
    }

    /// Injects scancode set 1 bytes as if typed on the keyboard.
    pub fn inject_scancodes(&mut self, codes: &[u8]) {
        self.push(codes);
    }

    /// Ctrl+Alt+Del: Linux reacts with an orderly reboot (graceful stop).
    pub fn ctrl_alt_del(&mut self) {
        self.push(&[0x1D, 0x38, 0xE0, 0x53, 0xE0, 0xD3, 0xB8, 0x9D]);
    }

    fn keyboard_command(&mut self, value: u8) {
        if let Some(cmd) = self.pending_kbd_cmd.take() {
            // Argument of a previous command (LEDs, typematic, scancode set).
            let _ = cmd;
            self.push(&[0xFA]);
            return;
        }
        match value {
            0xFF => self.push(&[0xFA, 0xAA]),
            0xF2 => self.push(&[0xFA, 0xAB, 0x83]),
            0xED | 0xF3 | 0xF0 => {
                self.pending_kbd_cmd = Some(value);
                self.push(&[0xFA]);
            }
            0xEE => self.push(&[0xEE]),
            _ => self.push(&[0xFA]),
        }
    }

    fn controller_command(&mut self, cmd: u8) {
        match cmd {
            0x20 => {
                let ctr = self.ctr;
                self.push(&[ctr]);
            }
            0x60 | 0xD1 | 0xD2 | 0xD3 | 0xD4 => self.pending_cmd = Some(cmd),
            0xA7 | 0xA8 | 0xAD | 0xAE => {}
            0xA9 | 0xAB => self.push(&[0x00]),
            0xAA => self.push(&[0x55]),
            0xC0 => self.push(&[0x00]),
            0xD0 => self.push(&[0x01]),
            0xFE => (self.on_reset)(),
            c if c & 0xF0 == 0xF0 && c & 0x01 == 0 => (self.on_reset)(),
            _ => {}
        }
    }
}

impl PioDevice for I8042 {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        match offset {
            0 => {
                data[0] = self.out.pop_front().unwrap_or(0);
                if !self.out.is_empty() && self.ctr & CTR_KBD_INT != 0 {
                    self.irq.trigger();
                }
            }
            4 => {
                let mut s = STATUS_SYS | STATUS_UNLOCKED;
                if !self.out.is_empty() {
                    s |= STATUS_OBF;
                }
                if self.status_cmd {
                    s |= STATUS_CMD;
                }
                data[0] = s;
            }
            _ => data[0] = 0xFF,
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let value = data[0];
        match offset {
            0 => {
                self.status_cmd = false;
                match self.pending_cmd.take() {
                    Some(0x60) => self.ctr = value,
                    Some(0xD1) => {
                        if value & 0x01 == 0 {
                            (self.on_reset)();
                        }
                    }
                    Some(0xD2) => self.push(&[value]),
                    Some(0xD3 | 0xD4) => {}
                    _ => self.keyboard_command(value),
                }
            }
            4 => {
                self.status_cmd = true;
                self.controller_command(value);
            }
            _ => {}
        }
    }
}
