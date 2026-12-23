//! 16550A UART (COM1).

use std::collections::VecDeque;

use anyhow::Result;
use serde_json::Value;

use crate::bus::{IrqLine, PioDevice};
use crate::state::{load_fields, save_fields};

pub const COM1_BASE: u16 = 0x3F8;
pub const COM1_IRQ: u8 = 4;

const IER_RDA: u8 = 0x01;
const IER_THRE: u8 = 0x02;
const LCR_DLAB: u8 = 0x80;
const MCR_LOOP: u8 = 0x10;
const MCR_OUT2: u8 = 0x08;
const LSR_DR: u8 = 0x01;
const LSR_THRE: u8 = 0x20;
const LSR_TEMT: u8 = 0x40;
const IIR_NONE: u8 = 0x01;
const IIR_THRE: u8 = 0x02;
const IIR_RDA: u8 = 0x04;
const RX_LIMIT: usize = 4096;

pub type SerialSink = std::sync::Arc<dyn Fn(&[u8]) + Send + Sync>;

pub struct Serial {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    fifo_enabled: bool,
    thr_pending: bool,
    rx: VecDeque<u8>,
    sink: SerialSink,
    irq: IrqLine,
}

impl Serial {
    pub fn new(irq: IrqLine, sink: SerialSink) -> Self {
        Serial {
            ier: 0,
            lcr: 0x03,
            mcr: MCR_OUT2,
            scr: 0,
            dll: 0x0C,
            dlm: 0,
            fifo_enabled: false,
            thr_pending: false,
            rx: VecDeque::new(),
            sink,
            irq,
        }
    }

    /// Feeds host keyboard input into the receive FIFO.
    pub fn push_input(&mut self, bytes: &[u8]) {
        let was_empty = self.rx.is_empty();
        for &b in bytes {
            if self.rx.len() < RX_LIMIT {
                self.rx.push_back(b);
            }
        }
        if was_empty && !self.rx.is_empty() && self.ier & IER_RDA != 0 {
            self.raise();
        }
    }

    fn iir(&self) -> u8 {
        let fifo = if self.fifo_enabled { 0xC0 } else { 0 };
        let id = if self.ier & IER_RDA != 0 && !self.rx.is_empty() {
            IIR_RDA
        } else if self.ier & IER_THRE != 0 && self.thr_pending {
            IIR_THRE
        } else {
            IIR_NONE
        };
        id | fifo
    }

    fn raise(&self) {
        if self.mcr & MCR_OUT2 != 0 || self.mcr & MCR_LOOP != 0 {
            self.irq.trigger();
        }
    }

    fn modem_status(&self) -> u8 {
        if self.mcr & MCR_LOOP != 0 {
            // Loopback: DTR->DSR, RTS->CTS, OUT1->RI, OUT2->DCD.
            let m = self.mcr;
            ((m & 0x02) << 3) | ((m & 0x01) << 5) | ((m & 0x04) << 4) | ((m & 0x08) << 4)
        } else {
            0xB0 // DCD, DSR, CTS
        }
    }
}

impl PioDevice for Serial {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; ier, lcr, mcr, scr, dll, dlm, fifo_enabled, thr_pending, rx))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; ier, lcr, mcr, scr, dll, dlm, fifo_enabled, thr_pending, rx);
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let value = match offset {
            0 if self.lcr & LCR_DLAB != 0 => self.dll,
            0 => {
                let v = self.rx.pop_front().unwrap_or(0);
                if !self.rx.is_empty() && self.ier & IER_RDA != 0 {
                    self.raise();
                }
                v
            }
            1 if self.lcr & LCR_DLAB != 0 => self.dlm,
            1 => self.ier,
            2 => {
                let iir = self.iir();
                if iir & 0x0F == IIR_THRE {
                    self.thr_pending = false;
                }
                iir
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => LSR_THRE | LSR_TEMT | if self.rx.is_empty() { 0 } else { LSR_DR },
            6 => self.modem_status(),
            7 => self.scr,
            _ => 0xFF,
        };
        data.fill(0);
        data[0] = value;
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let value = data[0];
        match offset {
            0 if self.lcr & LCR_DLAB != 0 => self.dll = value,
            0 => {
                if self.mcr & MCR_LOOP != 0 {
                    self.push_input(&[value]);
                } else {
                    (self.sink)(&[value]);
                }
                self.thr_pending = true;
                if self.ier & IER_THRE != 0 {
                    self.raise();
                }
            }
            1 if self.lcr & LCR_DLAB != 0 => self.dlm = value,
            1 => {
                let enabled_thre = value & IER_THRE != 0 && self.ier & IER_THRE == 0;
                self.ier = value & 0x0F;
                if enabled_thre {
                    // THR is always empty, so enabling the interrupt fires it.
                    self.thr_pending = true;
                    self.raise();
                }
                if self.ier & IER_RDA != 0 && !self.rx.is_empty() {
                    self.raise();
                }
            }
            2 => {
                self.fifo_enabled = value & 0x01 != 0;
                if value & 0x02 != 0 {
                    self.rx.clear();
                }
            }
            3 => self.lcr = value,
            4 => self.mcr = value & 0x1F,
            7 => self.scr = value,
            _ => {}
        }
    }
}
