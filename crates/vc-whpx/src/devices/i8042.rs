//! i8042 keyboard controller with PS/2 keyboard and mouse (IntelliMouse
//! wheel protocol): enough for Linux' i8042 driver and Windows' i8042prt,
//! the keyboard-controller reset (`reboot=k`) and host-injected input.

use std::collections::VecDeque;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::{IrqLine, PioDevice};
use crate::state::{load_fields, save_fields};

pub const DATA_PORT: u16 = 0x60;
pub const KBD_IRQ: u8 = 1;
pub const MOUSE_IRQ: u8 = 12;

const STATUS_OBF: u8 = 0x01;
const STATUS_SYS: u8 = 0x04;
const STATUS_CMD: u8 = 0x08;
const STATUS_UNLOCKED: u8 = 0x10;
const STATUS_AUX: u8 = 0x20;
const CTR_KBD_INT: u8 = 0x01;
const CTR_AUX_INT: u8 = 0x02;
const CTR_KBD_DISABLED: u8 = 0x10;
const CTR_AUX_DISABLED: u8 = 0x20;

const ACK: u8 = 0xFA;
/// Keep the queue bounded when nobody reads (e.g. mouse disabled by the guest).
const MAX_QUEUE: usize = 256;

pub type ResetHandler = Box<dyn Fn() + Send>;

#[derive(Default, Serialize, Deserialize)]
struct Mouse {
    reporting: bool,
    id: u8,
    sample_rate: u8,
    resolution: u8,
    scaling_2to1: bool,
    pending_cmd: Option<u8>,
    /// Last sample rates, for the IntelliMouse wheel detection sequence.
    rates: [u8; 3],
    buttons: u8,
}

pub struct I8042 {
    ctr: u8,
    status_cmd: bool,
    pending_cmd: Option<u8>,
    pending_kbd_cmd: Option<u8>,
    /// Output buffer: (byte, from mouse).
    out: VecDeque<(u8, bool)>,
    mouse: Mouse,
    kbd_irq: IrqLine,
    mouse_irq: IrqLine,
    on_reset: ResetHandler,
}

impl I8042 {
    pub fn new(kbd_irq: IrqLine, mouse_irq: IrqLine, on_reset: ResetHandler) -> Self {
        I8042 {
            ctr: 0x45, // XLATE | SYS | KBD_INT
            status_cmd: false,
            pending_cmd: None,
            pending_kbd_cmd: None,
            out: VecDeque::new(),
            mouse: Mouse { sample_rate: 100, resolution: 2, ..Default::default() },
            kbd_irq,
            mouse_irq,
            on_reset,
        }
    }

    fn raise_for_head(&self) {
        match self.out.front() {
            Some((_, false)) if self.ctr & CTR_KBD_INT != 0 => self.kbd_irq.trigger(),
            Some((_, true)) if self.ctr & CTR_AUX_INT != 0 => self.mouse_irq.trigger(),
            _ => {}
        }
    }

    fn push_from(&mut self, bytes: &[u8], aux: bool) {
        if self.out.len() + bytes.len() > MAX_QUEUE {
            return;
        }
        let was_empty = self.out.is_empty();
        self.out.extend(bytes.iter().map(|&b| (b, aux)));
        if was_empty {
            self.raise_for_head();
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.push_from(bytes, false);
    }

    fn push_aux(&mut self, bytes: &[u8]) {
        self.push_from(bytes, true);
    }

    /// Injects scancode set 1 bytes as if typed on the keyboard.
    pub fn inject_scancodes(&mut self, codes: &[u8]) {
        if self.ctr & CTR_KBD_DISABLED == 0 {
            self.push(codes);
        }
    }

    /// Ctrl+Alt+Del: Linux reacts with an orderly reboot (graceful stop).
    pub fn ctrl_alt_del(&mut self) {
        self.push(&[0x1D, 0x38, 0xE0, 0x53, 0xE0, 0xD3, 0xB8, 0x9D]);
    }

    /// Relative mouse movement (`dy` positive = down, `dz` positive = wheel
    /// down) with the current button state (bit 0 left, 1 right, 2 middle).
    pub fn inject_mouse(&mut self, mut dx: i32, mut dy: i32, mut dz: i32, buttons: u8) {
        if !self.mouse.reporting || self.ctr & CTR_AUX_DISABLED != 0 {
            return;
        }
        let changed = buttons != self.mouse.buttons;
        self.mouse.buttons = buttons;
        let mut first = true;
        while first || dx != 0 || dy != 0 || dz != 0 {
            first = false;
            let x = dx.clamp(-255, 255);
            let y = (-dy).clamp(-255, 255);
            let z = dz.clamp(-7, 7);
            dx -= x;
            dy += y;
            dz -= z;
            if x == 0 && y == 0 && z == 0 && !changed {
                break;
            }
            let mut b0 = 0x08 | (buttons & 0x07);
            if x < 0 {
                b0 |= 0x10;
            }
            if y < 0 {
                b0 |= 0x20;
            }
            let mut packet = vec![b0, x as u8, y as u8];
            if self.mouse.id == 3 {
                packet.push(z as u8 & 0x0F);
            }
            self.push_aux(&packet);
        }
    }

    fn keyboard_command(&mut self, value: u8) {
        if let Some(cmd) = self.pending_kbd_cmd.take() {
            // Argument of a previous command (LEDs, typematic, scancode set).
            if cmd == 0xF0 && value == 0 {
                self.push(&[ACK, 0x02]);
            } else {
                self.push(&[ACK]);
            }
            return;
        }
        match value {
            0xFF => self.push(&[ACK, 0xAA]),
            0xF2 => self.push(&[ACK, 0xAB, 0x83]),
            0xED | 0xF3 | 0xF0 => {
                self.pending_kbd_cmd = Some(value);
                self.push(&[ACK]);
            }
            0xEE => self.push(&[0xEE]),
            _ => self.push(&[ACK]),
        }
    }

    fn mouse_command(&mut self, value: u8) {
        let m = &mut self.mouse;
        if let Some(cmd) = m.pending_cmd.take() {
            match cmd {
                0xF3 => {
                    m.sample_rate = value;
                    m.rates = [m.rates[1], m.rates[2], value];
                    if m.rates == [200, 100, 80] {
                        m.id = 3; // IntelliMouse: wheel in a 4th byte
                    }
                }
                0xE8 => m.resolution = value & 3,
                _ => {}
            }
            self.push_aux(&[ACK]);
            return;
        }
        match value {
            0xFF => {
                *m = Mouse { sample_rate: 100, resolution: 2, ..Default::default() };
                self.push_aux(&[ACK, 0xAA, 0x00]);
            }
            0xF6 => {
                let id = m.id;
                *m = Mouse { sample_rate: 100, resolution: 2, id, ..Default::default() };
                self.push_aux(&[ACK]);
            }
            0xF5 => {
                m.reporting = false;
                self.push_aux(&[ACK]);
            }
            0xF4 => {
                m.reporting = true;
                self.push_aux(&[ACK]);
            }
            0xF3 | 0xE8 => {
                m.pending_cmd = Some(value);
                self.push_aux(&[ACK]);
            }
            0xF2 => {
                let id = m.id;
                self.push_aux(&[ACK, id]);
            }
            0xE9 => {
                let status = (m.reporting as u8) << 5 | (m.scaling_2to1 as u8) << 4 | (m.buttons & 7);
                let (res, rate) = (m.resolution, m.sample_rate);
                self.push_aux(&[ACK, status, res, rate]);
            }
            0xEB => {
                let b = 0x08 | (m.buttons & 7);
                let mut p = vec![ACK, b, 0, 0];
                if m.id == 3 {
                    p.push(0);
                }
                self.push_aux(&p);
            }
            0xE6 | 0xE7 => {
                m.scaling_2to1 = value == 0xE7;
                self.push_aux(&[ACK]);
            }
            // stream/remote/wrap mode, resend, ...
            _ => self.push_aux(&[ACK]),
        }
    }

    fn controller_command(&mut self, cmd: u8) {
        match cmd {
            0x20 => {
                let ctr = self.ctr;
                self.push(&[ctr]);
            }
            0x60 | 0xD1 | 0xD2 | 0xD3 | 0xD4 => self.pending_cmd = Some(cmd),
            0xA7 => self.ctr |= CTR_AUX_DISABLED,
            0xA8 => self.ctr &= !CTR_AUX_DISABLED,
            0xAD => self.ctr |= CTR_KBD_DISABLED,
            0xAE => self.ctr &= !CTR_KBD_DISABLED,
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
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; ctr, status_cmd, pending_cmd, pending_kbd_cmd, out, mouse))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; ctr, status_cmd, pending_cmd, pending_kbd_cmd, out, mouse);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        match offset {
            0 => {
                data[0] = self.out.pop_front().map_or(0, |(b, _)| b);
                self.raise_for_head();
            }
            4 => {
                let mut s = STATUS_SYS | STATUS_UNLOCKED;
                if let Some(&(_, aux)) = self.out.front() {
                    s |= STATUS_OBF;
                    if aux {
                        s |= STATUS_AUX;
                    }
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
                    Some(0xD3) => self.push_aux(&[value]),
                    Some(0xD4) => self.mouse_command(value),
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
