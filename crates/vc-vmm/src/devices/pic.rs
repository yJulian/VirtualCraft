//! Two cascaded 8259A interrupt controllers (I/O 0x20/0xA0) plus the PIIX
//! edge/level control registers (ELCR, I/O 0x4D0/0x4D1).
//!
//! Only used for BIOS boots: the BIOS and real-mode boot loaders take their
//! timer and keyboard interrupts through the PIC. Its output is wired to
//! LINT0 of the boot CPU and injected as an ExtINT event by the vCPU loop;
//! protected mode guests mask it and use the IOAPIC instead. Follows QEMU's
//! `i8259` model.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::bus::PioDevice;
use crate::state;

pub const MASTER_PORT: u16 = 0x20;
pub const SLAVE_PORT: u16 = 0xA0;
pub const ELCR_PORT: u16 = 0x4D0;

#[derive(Default, Clone, Serialize, Deserialize)]
struct Chip {
    irr: u8,
    imr: u8,
    isr: u8,
    /// Input line levels (edge detection).
    last_irr: u8,
    elcr: u8,
    elcr_mask: u8,
    priority_add: u8,
    irq_base: u8,
    read_isr: bool,
    poll: bool,
    special_mask: bool,
    init_state: u8,
    init4: bool,
    single_mode: bool,
    auto_eoi: bool,
    rotate_on_auto_eoi: bool,
    special_fully_nested: bool,
    master: bool,
}

impl Chip {
    fn new(master: bool, elcr_mask: u8) -> Self {
        Chip { master, elcr_mask, ..Default::default() }
    }

    fn priority(&self, mask: u8) -> u8 {
        if mask == 0 {
            return 8;
        }
        let mut p = 0;
        while mask & (1 << ((p + self.priority_add) & 7)) == 0 {
            p += 1;
        }
        p
    }

    /// The input that should be signalled to the CPU, if any.
    fn pending_irq(&self) -> Option<u8> {
        let priority = self.priority(self.irr & !self.imr);
        if priority == 8 {
            return None;
        }
        let mut mask = self.isr;
        if self.special_mask {
            mask &= !self.imr;
        }
        if self.special_fully_nested && self.master {
            mask &= !(1 << 2);
        }
        (priority < self.priority(mask)).then_some((priority + self.priority_add) & 7)
    }

    fn set_irq(&mut self, irq: u8, level: bool) {
        let mask = 1 << irq;
        if self.elcr & mask != 0 {
            if level {
                self.irr |= mask;
                self.last_irr |= mask;
            } else {
                self.irr &= !mask;
                self.last_irr &= !mask;
            }
        } else if level {
            if self.last_irr & mask == 0 {
                self.irr |= mask;
            }
            self.last_irr |= mask;
        } else {
            self.last_irr &= !mask;
        }
    }

    fn intack(&mut self, irq: u8) {
        if self.auto_eoi {
            if self.rotate_on_auto_eoi {
                self.priority_add = (irq + 1) & 7;
            }
        } else {
            self.isr |= 1 << irq;
        }
        // A level-triggered input stays requested while the line is high.
        if self.elcr & (1 << irq) == 0 {
            self.irr &= !(1 << irq);
        }
    }

    fn init_reset(&mut self) {
        let (elcr, elcr_mask, master) = (self.elcr, self.elcr_mask, self.master);
        let irr = self.irr & elcr;
        *self = Chip { irr, elcr, elcr_mask, master, ..Default::default() };
    }

    fn write(&mut self, offset: u16, v: u8) {
        if offset == 0 {
            if v & 0x10 != 0 {
                // ICW1
                self.init_reset();
                self.init_state = 1;
                self.init4 = v & 1 != 0;
                self.single_mode = v & 2 != 0;
            } else if v & 0x08 != 0 {
                // OCW3
                if v & 0x04 != 0 {
                    self.poll = true;
                }
                if v & 0x02 != 0 {
                    self.read_isr = v & 1 != 0;
                }
                if v & 0x40 != 0 {
                    self.special_mask = v & 0x20 != 0;
                }
            } else {
                // OCW2
                match v >> 5 {
                    0 | 4 => self.rotate_on_auto_eoi = v >> 7 != 0,
                    cmd @ (1 | 5) => {
                        let p = self.priority(self.isr);
                        if p != 8 {
                            let irq = (p + self.priority_add) & 7;
                            self.isr &= !(1 << irq);
                            if cmd == 5 {
                                self.priority_add = (irq + 1) & 7;
                            }
                        }
                    }
                    3 => self.isr &= !(1 << (v & 7)),
                    6 => self.priority_add = (v + 1) & 7,
                    7 => {
                        let irq = v & 7;
                        self.isr &= !(1 << irq);
                        self.priority_add = (irq + 1) & 7;
                    }
                    _ => {}
                }
            }
        } else {
            match self.init_state {
                0 => self.imr = v,
                1 => {
                    self.irq_base = v & 0xF8;
                    self.init_state = match (self.single_mode, self.init4) {
                        (true, true) => 3,
                        (true, false) => 0,
                        (false, _) => 2,
                    };
                }
                2 => self.init_state = if self.init4 { 3 } else { 0 },
                _ => {
                    self.special_fully_nested = v & 0x10 != 0;
                    self.auto_eoi = v & 0x02 != 0;
                    self.init_state = 0;
                }
            }
        }
    }
}

/// Master and slave 8259A. The slave's output drives the master's IRQ 2.
pub struct DualPic {
    chips: [Chip; 2],
    /// Level of the master's INT output.
    output: bool,
    /// Called when the output rises, so the boot CPU picks the interrupt up.
    on_interrupt: Box<dyn Fn() + Send>,
}

impl DualPic {
    pub fn new(on_interrupt: Box<dyn Fn() + Send>) -> Self {
        DualPic {
            // IRQ 0-2, 8 and 13 are always edge triggered on the PIIX.
            chips: [Chip::new(true, 0xF8), Chip::new(false, 0xDE)],
            output: false,
            on_interrupt,
        }
    }

    fn update(&mut self) {
        let slave = self.chips[1].pending_irq().is_some();
        self.chips[0].set_irq(2, slave);
        let out = self.chips[0].pending_irq().is_some();
        let rising = out && !self.output;
        self.output = out;
        if rising {
            (self.on_interrupt)();
        }
    }

    /// Drives ISA interrupt line `irq` (0-15).
    pub fn set_irq(&mut self, irq: u8, level: bool) {
        if irq < 16 {
            self.chips[(irq >> 3) as usize].set_irq(irq & 7, level);
            self.update();
        }
    }

    /// Whether an interrupt waits for the CPU.
    pub fn has_interrupt(&self) -> bool {
        self.output
    }

    /// Interrupt acknowledge cycle: returns the vector to deliver.
    pub fn acknowledge(&mut self) -> u8 {
        let vector = match self.chips[0].pending_irq() {
            Some(2) => {
                let slave = &mut self.chips[1];
                let irq2 = match slave.pending_irq() {
                    Some(i) => {
                        slave.intack(i);
                        i
                    }
                    None => 7, // spurious on the slave
                };
                let v = self.chips[1].irq_base + irq2;
                self.chips[0].intack(2);
                v
            }
            Some(irq) => {
                self.chips[0].intack(irq);
                self.chips[0].irq_base + irq
            }
            None => self.chips[0].irq_base + 7, // spurious
        };
        self.update();
        vector
    }

    fn read(&mut self, chip: usize, offset: u16) -> u8 {
        let c = &mut self.chips[chip];
        if c.poll {
            c.poll = false;
            let v = match c.pending_irq() {
                Some(irq) => {
                    c.intack(irq);
                    irq | 0x80
                }
                None => 0,
            };
            self.update();
            return v;
        }
        match (offset, c.read_isr) {
            (0, true) => c.isr,
            (0, false) => c.irr,
            _ => c.imr,
        }
    }

    fn write(&mut self, chip: usize, offset: u16, v: u8) {
        self.chips[chip].write(offset, v);
        self.update();
    }

    fn save(&self) -> Value {
        json!({ "chips": self.chips.to_vec() })
    }

    fn restore(&mut self, s: &Value) -> Result<()> {
        let chips: Vec<Chip> = state::field(s, "chips")?;
        if let [m, sl] = chips.as_slice() {
            self.chips = [m.clone(), sl.clone()];
        }
        self.output = false;
        self.update();
        Ok(())
    }
}

/// Which registers of the [`DualPic`] an I/O range reaches.
#[derive(Clone, Copy)]
pub enum PicPortKind {
    Master,
    Slave,
    Elcr,
}

/// I/O port window onto the shared [`DualPic`]; the master's window
/// carries the snapshot state of the whole controller.
pub struct PicPort {
    pic: Arc<Mutex<DualPic>>,
    kind: PicPortKind,
}

impl PicPort {
    pub fn new(pic: Arc<Mutex<DualPic>>, kind: PicPortKind) -> Self {
        PicPort { pic, kind }
    }
}

impl PioDevice for PicPort {
    fn save_state(&self) -> Option<Value> {
        matches!(self.kind, PicPortKind::Master).then(|| self.pic.lock().unwrap().save())
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        self.pic.lock().unwrap().restore(state)
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let mut pic = self.pic.lock().unwrap();
        data.fill(0);
        data[0] = match self.kind {
            PicPortKind::Master => pic.read(0, offset),
            PicPortKind::Slave => pic.read(1, offset),
            PicPortKind::Elcr => pic.chips[offset as usize & 1].elcr,
        };
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let mut pic = self.pic.lock().unwrap();
        match self.kind {
            PicPortKind::Master => pic.write(0, offset, data[0]),
            PicPortKind::Slave => pic.write(1, offset, data[0]),
            PicPortKind::Elcr => {
                let c = &mut pic.chips[offset as usize & 1];
                c.elcr = data[0] & c.elcr_mask;
                pic.update();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init(pic: &mut DualPic) {
        // ICW1-4 as a PC BIOS programs them: vectors 0x08 / 0x70, cascade.
        for (chip, base, cascade) in [(0, 0x08, 0x04), (1, 0x70, 0x02)] {
            pic.write(chip, 0, 0x11);
            pic.write(chip, 1, base);
            pic.write(chip, 1, cascade);
            pic.write(chip, 1, 0x01);
            pic.write(chip, 1, 0x00);
        }
    }

    #[test]
    fn edge_irq_and_eoi() {
        let mut pic = DualPic::new(Box::new(|| {}));
        init(&mut pic);
        pic.set_irq(0, true);
        pic.set_irq(0, false);
        assert!(pic.has_interrupt());
        assert_eq!(pic.acknowledge(), 0x08);
        assert!(!pic.has_interrupt());
        // IRQ 1 has lower priority than the IRQ 0 in service.
        pic.set_irq(1, true);
        assert!(!pic.has_interrupt());
        pic.write(0, 0, 0x20); // non-specific EOI
        assert!(pic.has_interrupt());
        assert_eq!(pic.acknowledge(), 0x09);
    }

    #[test]
    fn slave_cascade_and_mask() {
        let mut pic = DualPic::new(Box::new(|| {}));
        init(&mut pic);
        pic.write(1, 1, 0xFF);
        pic.set_irq(14, true);
        assert!(!pic.has_interrupt());
        pic.write(1, 1, 0x00);
        assert!(pic.has_interrupt());
        assert_eq!(pic.acknowledge(), 0x76);
    }
}
