//! USB 1.1: UHCI host controller (Intel PIIX3, 8086:7020) with a HID
//! tablet on port 1 – an absolute pointing device, so the mouse pointer in
//! the guest follows the host pointer exactly (Windows `usbuhci`/`hidusb`,
//! Linux `uhci_hcd`/`usbhid` and OVMF all have drivers).
//!
//! The schedule (frame list, queue heads, transfer descriptors) is walked
//! frame by frame (1 ms each) from a host timer thread, in batches of
//! [FRAMES_PER_TICK] frames.

use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::{read_le, write_le, IrqLine};
use crate::devices::ioapic::IoApic;
use crate::devices::timer::Timer;
use crate::memory::GuestMemory;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};

const IO_BAR: usize = 4;
const IO_SIZE: u64 = 0x20;

const CMD_RS: u16 = 1 << 0;
const CMD_HCRESET: u16 = 1 << 1;
const CMD_GRESET: u16 = 1 << 2;
const STS_USBINT: u16 = 1 << 0;
const STS_ERROR: u16 = 1 << 1;
const STS_HALTED: u16 = 1 << 5;
const INTR_TIMEOUT_CRC: u16 = 1 << 0;
const INTR_IOC: u16 = 1 << 2;
const INTR_SHORT: u16 = 1 << 3;

const PORT_CCS: u16 = 1 << 0;
const PORT_CSC: u16 = 1 << 1;
const PORT_PE: u16 = 1 << 2;
const PORT_PEC: u16 = 1 << 3;
const PORT_LS_J: u16 = 1 << 4;
const PORT_RD: u16 = 1 << 6;
const PORT_RESERVED1: u16 = 1 << 7;
const PORT_PR: u16 = 1 << 9;
const PORT_SUSP: u16 = 1 << 12;

const LINK_TERMINATE: u32 = 1 << 0;
const LINK_QH: u32 = 1 << 1;
const LINK_DEPTH: u32 = 1 << 2;

const TD_ACTIVE: u32 = 1 << 23;
const TD_STALLED: u32 = 1 << 22;
const TD_NAK: u32 = 1 << 19;
const TD_TIMEOUT: u32 = 1 << 18;
const TD_IOC: u32 = 1 << 24;
const TD_SPD: u32 = 1 << 29;

const PID_SETUP: u8 = 0x2D;
const PID_IN: u8 = 0x69;
const PID_OUT: u8 = 0xE1;

/// Most TDs/QHs visited per frame (guards against schedule loops).
const MAX_STEPS_PER_FRAME: usize = 512;

/// Frames (ms) processed per timer wakeup: fewer host wakeups, still well
/// below the tablet's 10 ms polling interval.
const FRAMES_PER_TICK: u64 = 4;

/// Absolute coordinates use this range on both axes.
pub const TABLET_MAX: u16 = 0x7FFF;

// ---------------------------------------------------------------------
// HID tablet
// ---------------------------------------------------------------------

const REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xA1, 0x00, //   Collection (Physical)
    0x05, 0x09, //     Usage Page (Button)
    0x19, 0x01, //     Usage Minimum (1)
    0x29, 0x03, //     Usage Maximum (3)
    0x15, 0x00, //     Logical Minimum (0)
    0x25, 0x01, //     Logical Maximum (1)
    0x95, 0x03, //     Report Count (3)
    0x75, 0x01, //     Report Size (1)
    0x81, 0x02, //     Input (Data, Variable, Absolute)
    0x95, 0x01, //     Report Count (1)
    0x75, 0x05, //     Report Size (5)
    0x81, 0x01, //     Input (Constant)
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x09, 0x30, //     Usage (X)
    0x09, 0x31, //     Usage (Y)
    0x15, 0x00, //     Logical Minimum (0)
    0x26, 0xFF, 0x7F, // Logical Maximum (0x7FFF)
    0x35, 0x00, //     Physical Minimum (0)
    0x46, 0xFF, 0x7F, // Physical Maximum (0x7FFF)
    0x75, 0x10, //     Report Size (16)
    0x95, 0x02, //     Report Count (2)
    0x81, 0x02, //     Input (Data, Variable, Absolute)
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x09, 0x38, //     Usage (Wheel)
    0x15, 0x81, //     Logical Minimum (-127)
    0x25, 0x7F, //     Logical Maximum (127)
    0x35, 0x00, //     Physical Minimum (0)
    0x45, 0x00, //     Physical Maximum (0)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x01, //     Report Count (1)
    0x81, 0x06, //     Input (Data, Variable, Relative)
    0xC0, //   End Collection
    0xC0, // End Collection
];

fn device_descriptor() -> Vec<u8> {
    vec![
        18, 1, 0x10, 0x01, // USB 1.1
        0, 0, 0, 8, // class in interface, max packet 8
        0x09, 0x12, 0x01, 0x00, // vendor 0x1209, product 0x0001
        0x00, 0x01, // device 1.00
        1, 2, 3, 1, // strings, one configuration
    ]
}

fn config_descriptor() -> Vec<u8> {
    let rlen = REPORT_DESCRIPTOR.len() as u16;
    let mut d = vec![
        9, 2, 34, 0, 1, 1, 0, 0xA0, 50, // configuration: bus powered, remote wakeup, 100 mA
        9, 4, 0, 0, 1, 3, 0, 0, 0, // interface: HID, no boot protocol
        9, 0x21, 0x01, 0x01, 0, 1, 0x22, // HID 1.01, one report descriptor
    ];
    d.extend_from_slice(&rlen.to_le_bytes());
    d.extend_from_slice(&[7, 5, 0x81, 3, 8, 0, 10]); // EP1 IN interrupt, 8 bytes, 10 ms
    d
}

fn hid_descriptor() -> Vec<u8> {
    config_descriptor()[18..27].to_vec()
}

fn string_descriptor(index: u8) -> Option<Vec<u8>> {
    let s = match index {
        0 => return Some(vec![4, 3, 0x09, 0x04]), // English (US)
        1 => "VirtualCraft",
        2 => "VirtualCraft USB Tablet",
        3 => "VCTAB0001",
        _ => return None,
    };
    let mut d = vec![0, 3];
    for c in s.encode_utf16() {
        d.extend_from_slice(&c.to_le_bytes());
    }
    d[0] = d.len() as u8;
    Some(d)
}

enum Reply {
    Data(Vec<u8>),
    Nak,
    Stall,
}

#[derive(Serialize, Deserialize)]
struct ControlTransfer {
    data: Vec<u8>,
    pos: usize,
    device_to_host: bool,
    set_address: Option<u8>,
}

#[derive(Default, Serialize, Deserialize)]
struct Tablet {
    address: u8,
    configuration: u8,
    control: Option<ControlTransfer>,
    idle: u8,
    x: u16,
    y: u16,
    buttons: u8,
    wheel: i32,
    changed: bool,
}

impl Tablet {
    fn reset(&mut self) {
        let (x, y) = (self.x, self.y);
        *self = Tablet { x, y, ..Tablet::default() };
    }

    fn report(&mut self) -> Vec<u8> {
        let wheel = self.wheel.clamp(-127, 127);
        self.wheel -= wheel;
        self.changed = self.wheel != 0;
        let mut r = vec![self.buttons & 7];
        r.extend_from_slice(&self.x.to_le_bytes());
        r.extend_from_slice(&self.y.to_le_bytes());
        r.push(wheel as i8 as u8);
        r
    }

    fn setup(&mut self, s: &[u8; 8]) -> Reply {
        let (rtype, req) = (s[0], s[1]);
        let value = u16::from_le_bytes([s[2], s[3]]);
        let length = u16::from_le_bytes([s[6], s[7]]) as usize;
        let mut set_address = None;
        let data = match (rtype, req) {
            (0x80 | 0x81, 6) => {
                let d = match (value >> 8, rtype) {
                    (1, 0x80) => Some(device_descriptor()),
                    (2, 0x80) => Some(config_descriptor()),
                    (3, 0x80) => string_descriptor(value as u8),
                    (0x21, _) => Some(hid_descriptor()),
                    (0x22, _) => Some(REPORT_DESCRIPTOR.to_vec()),
                    _ => None,
                };
                match d {
                    Some(d) => d,
                    None => return Reply::Stall,
                }
            }
            (0x00, 5) => {
                set_address = Some((value & 0x7F) as u8);
                Vec::new()
            }
            (0x00, 9) => {
                self.configuration = value as u8;
                Vec::new()
            }
            (0x80, 8) => vec![self.configuration],
            (0x80 | 0x81 | 0x82, 0) => vec![0, 0],
            (0x00 | 0x01 | 0x02, 1 | 3) | (0x01, 11) => Vec::new(),
            (0x81, 10) => vec![0],
            // HID class requests
            (0x21, 0x0A) => {
                self.idle = (value >> 8) as u8;
                Vec::new()
            }
            (0x21, 0x0B) | (0x21, 0x09) => Vec::new(),
            (0xA1, 0x01) => self.report(),
            (0xA1, 0x02) => vec![self.idle],
            (0xA1, 0x03) => vec![1],
            _ => return Reply::Stall,
        };
        let mut data = data;
        data.truncate(length);
        self.control = Some(ControlTransfer { data, pos: 0, device_to_host: rtype & 0x80 != 0, set_address });
        Reply::Data(Vec::new())
    }

    fn transfer(&mut self, endpoint: u8, pid: u8, out: &[u8], max_len: usize) -> Reply {
        match (endpoint, pid) {
            (0, PID_SETUP) => match <&[u8; 8]>::try_from(out) {
                Ok(s) => {
                    let r = self.setup(s);
                    if let Reply::Stall = r {
                        self.control = None;
                    }
                    r
                }
                Err(_) => Reply::Stall,
            },
            (0, PID_IN) => {
                let Some(c) = &mut self.control else { return Reply::Stall };
                if c.device_to_host {
                    let n = max_len.min(c.data.len() - c.pos);
                    let chunk = c.data[c.pos..c.pos + n].to_vec();
                    c.pos += n;
                    Reply::Data(chunk)
                } else {
                    // status stage of a host-to-device request
                    if let Some(a) = c.set_address {
                        self.address = a;
                    }
                    self.control = None;
                    Reply::Data(Vec::new())
                }
            }
            (0, PID_OUT) => {
                if self.control.as_ref().is_some_and(|c| c.device_to_host) {
                    self.control = None; // status stage
                }
                Reply::Data(Vec::new())
            }
            (1, PID_IN) if self.configuration != 0 => {
                if self.changed {
                    Reply::Data(self.report())
                } else {
                    Reply::Nak
                }
            }
            _ => Reply::Stall,
        }
    }
}

// ---------------------------------------------------------------------
// UHCI controller
// ---------------------------------------------------------------------

pub struct Uhci {
    cfg: PciConfig,
    mem: Arc<GuestMemory>,
    irq: IrqLine,
    cmd: u16,
    sts: u16,
    intr: u16,
    frnum: u16,
    flbase: u32,
    sofmod: u8,
    /// PORTSC state; port 0 has the tablet.
    ports: [u16; 2],
    tablet: Tablet,
    last_frame: Instant,
    timer: Option<Timer>,
}

impl Uhci {
    /// `gsi`: INTD of the PIIX3 function, as routed by the DSDT.
    pub fn new(mem: Arc<GuestMemory>, ioapic: Arc<Mutex<IoApic>>, gsi: u8) -> Arc<Mutex<Self>> {
        let mut cfg = PciConfig::new(0x8086, 0x7020, 0x0C_03_00, 0x01);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.set_interrupt_pin(4);
        cfg.add_bar(IO_BAR, BarSpec { kind: BarKind::Io, size: IO_SIZE, prefetchable: false });
        cfg.set_u8(0x60, 0x10); // USB release 1.0
        cfg.set_u16(0xC0, 0x2000); // LEGSUP: PIRQ enabled
        cfg.set_writable(0xC0..0xC2);
        let uhci = Arc::new(Mutex::new(Uhci {
            cfg,
            mem,
            irq: IrqLine::new(ioapic, gsi),
            cmd: 0,
            sts: STS_HALTED,
            intr: 0,
            frnum: 0,
            flbase: 0,
            sofmod: 0x40,
            ports: [PORT_CCS | PORT_CSC, 0],
            tablet: Tablet::default(),
            last_frame: Instant::now(),
            timer: None,
        }));
        let weak: Weak<Mutex<Uhci>> = Arc::downgrade(&uhci);
        let timer = Timer::new("usb-frames", move || {
            if let Some(u) = weak.upgrade() {
                u.lock().unwrap().tick();
            }
        });
        timer.arm(Instant::now(), Some(std::time::Duration::from_millis(FRAMES_PER_TICK)));
        uhci.lock().unwrap().timer = Some(timer);
        uhci
    }

    /// The guest's USB stack has configured the tablet.
    pub fn tablet_active(&self) -> bool {
        self.tablet.configuration != 0 && self.ports[0] & PORT_PE != 0
    }

    /// Absolute pointer position (0..=[`TABLET_MAX`]), buttons (bit 0 left,
    /// 1 right, 2 middle) and wheel steps (positive = away from the user).
    pub fn tablet_input(&mut self, x: u16, y: u16, buttons: u8, wheel: i32) {
        let t = &mut self.tablet;
        if (x, y, buttons) != (t.x, t.y, t.buttons) || wheel != 0 {
            t.x = x.min(TABLET_MAX);
            t.y = y.min(TABLET_MAX);
            t.buttons = buttons;
            t.wheel += wheel;
            t.changed = true;
        }
    }

    fn update_irq(&self) {
        let mut level = self.sts & STS_USBINT != 0 && self.intr & (INTR_IOC | INTR_SHORT) != 0;
        level |= self.sts & STS_ERROR != 0 && self.intr & INTR_TIMEOUT_CRC != 0;
        level |= self.sts & 0x18 != 0; // host system / process errors
        let disabled = self.cfg.command() & (1 << 10) != 0;
        self.irq.set_level(level && !disabled);
    }

    fn reset(&mut self, global: bool) {
        self.cmd = 0;
        self.sts = STS_HALTED;
        self.intr = 0;
        self.frnum = 0;
        self.flbase = 0;
        self.sofmod = 0x40;
        if global {
            self.ports = [PORT_CCS | PORT_CSC, 0];
            self.tablet.reset();
        }
        self.update_irq();
    }

    pub(crate) fn tick(&mut self) {
        if self.cmd & CMD_RS == 0 {
            self.last_frame = Instant::now();
            return;
        }
        // One frame per elapsed millisecond (catching up with late timer
        // wakeups, but never in a long burst).
        let elapsed = self.last_frame.elapsed().as_millis().clamp(1, 4 * FRAMES_PER_TICK as u128) as usize;
        self.last_frame = Instant::now();
        for _ in 0..elapsed {
            self.run_frame();
        }
    }

    fn run_frame(&mut self) {
        let mem = self.mem.clone();
        let entry = (self.flbase & !0xFFF) as u64 + (self.frnum as u64 & 0x3FF) * 4;
        let mut link = mem.read_u32(entry).unwrap_or(LINK_TERMINATE);
        let mut visited_qhs: Vec<u32> = Vec::new();
        let (mut interrupt, mut error) = (false, false);
        let mut steps = 0;
        while link & LINK_TERMINATE == 0 && steps < MAX_STEPS_PER_FRAME {
            steps += 1;
            let addr = link & !0xF;
            if link & LINK_QH == 0 {
                // TD directly in the frame list (isochronous/interrupt)
                let next = mem.read_u32(addr as u64).unwrap_or(LINK_TERMINATE);
                let r = self.process_td(addr);
                interrupt |= r.interrupt;
                error |= r.error;
                link = next;
                continue;
            }
            if visited_qhs.contains(&addr) {
                break; // bandwidth reclamation loop: one pass per frame
            }
            visited_qhs.push(addr);
            let head = mem.read_u32(addr as u64).unwrap_or(LINK_TERMINATE);
            let mut element = mem.read_u32(addr as u64 + 4).unwrap_or(LINK_TERMINATE);
            while element & LINK_TERMINATE == 0 && element & LINK_QH == 0 && steps < MAX_STEPS_PER_FRAME {
                steps += 1;
                let td = element & !0xF;
                let r = self.process_td(td);
                interrupt |= r.interrupt;
                error |= r.error;
                if !r.completed || r.halted {
                    break;
                }
                let td_link = mem.read_u32(td as u64).unwrap_or(LINK_TERMINATE);
                element = td_link;
                let _ = mem.write_u32(addr as u64 + 4, element);
                if td_link & LINK_DEPTH == 0 {
                    break; // breadth first: next queue
                }
            }
            link = head;
        }
        self.frnum = (self.frnum + 1) & 0x7FF;
        if interrupt {
            self.sts |= STS_USBINT;
        }
        if error {
            self.sts |= STS_ERROR;
        }
        if interrupt || error {
            self.update_irq();
        }
    }

    fn process_td(&mut self, td: u32) -> TdResult {
        let mem = self.mem.clone();
        let base = td as u64;
        let Ok(ctrl) = mem.read_u32(base + 4) else { return TdResult::default() };
        if ctrl & TD_ACTIVE == 0 {
            return TdResult { completed: true, halted: true, ..Default::default() };
        }
        let token = mem.read_u32(base + 8).unwrap_or(0);
        let buffer = mem.read_u32(base + 12).unwrap_or(0) as u64;
        let pid = token as u8;
        let address = ((token >> 8) & 0x7F) as u8;
        let endpoint = ((token >> 15) & 0xF) as u8;
        let max_len = (((token >> 21) + 1) & 0x7FF) as usize;

        let reply = if self.ports[0] & PORT_PE != 0 && address == self.tablet.address {
            let mut out = vec![0u8; if pid == PID_IN { 0 } else { max_len }];
            if !out.is_empty() {
                let _ = mem.read(buffer, &mut out);
            }
            self.tablet.transfer(endpoint, pid, &out, max_len)
        } else {
            // nobody answers: timeout
            let status = (ctrl & !(TD_ACTIVE | 0x7FF | (3 << 27))) | TD_TIMEOUT | 0x7FF;
            let _ = mem.write_u32(base + 4, status);
            return TdResult { completed: true, halted: true, error: true, interrupt: ctrl & TD_IOC != 0 };
        };
        match reply {
            Reply::Nak => {
                let _ = mem.write_u32(base + 4, ctrl | TD_NAK);
                TdResult::default()
            }
            Reply::Stall => {
                let status = (ctrl & !(TD_ACTIVE | 0x7FF)) | TD_STALLED | 0x7FF;
                let _ = mem.write_u32(base + 4, status);
                TdResult { completed: true, halted: true, error: true, interrupt: ctrl & TD_IOC != 0 }
            }
            Reply::Data(data) => {
                let len = match pid {
                    PID_IN => {
                        let n = data.len().min(max_len);
                        if n > 0 {
                            let _ = mem.write(buffer, &data[..n]);
                        }
                        n
                    }
                    _ => max_len,
                };
                let actlen = if len == 0 { 0x7FF } else { (len - 1) as u32 };
                let status = (ctrl & !(TD_ACTIVE | TD_NAK | 0x7FF)) | actlen;
                let _ = mem.write_u32(base + 4, status);
                let short = pid == PID_IN && len < max_len && ctrl & TD_SPD != 0;
                TdResult {
                    completed: true,
                    halted: false,
                    error: false,
                    interrupt: ctrl & TD_IOC != 0 || short,
                }
            }
        }
    }

    fn port_write(&mut self, port: usize, v: u16) {
        let old = self.ports[port];
        let connected = old & PORT_CCS;
        let mut new = (old & !(PORT_PE | PORT_PR | PORT_SUSP | PORT_RD)) | (v & (PORT_PE | PORT_PR | PORT_SUSP | PORT_RD));
        new &= !(v & (PORT_CSC | PORT_PEC)); // write 1 to clear
        if old & PORT_PR != 0 && v & PORT_PR == 0 && port == 0 {
            self.tablet.reset();
        }
        if connected == 0 {
            new &= !PORT_PE;
        }
        self.ports[port] = new | connected;
    }

    fn reg_read(&self, off: u64, len: usize) -> u64 {
        match off {
            0x00 => self.cmd as u64,
            0x02 => self.sts as u64,
            0x04 => self.intr as u64,
            0x06 => self.frnum as u64,
            0x08 => self.flbase as u64,
            0x0C => self.sofmod as u64,
            0x10 | 0x12 => {
                let p = self.ports[((off - 0x10) / 2) as usize];
                let mut v = p | PORT_RESERVED1;
                if p & PORT_CCS != 0 {
                    v |= PORT_LS_J;
                }
                let v = v as u64;
                if len == 4 && off == 0x10 {
                    v | (self.reg_read(0x12, 2) << 16)
                } else {
                    v
                }
            }
            _ => 0,
        }
    }

    fn reg_write(&mut self, off: u64, v: u32, len: usize) {
        match off {
            0x00 => {
                let v = v as u16;
                if v & CMD_GRESET != 0 {
                    self.reset(true);
                    self.cmd = CMD_GRESET;
                    return;
                }
                if v & CMD_HCRESET != 0 {
                    self.reset(false);
                    return;
                }
                self.cmd = v;
                if v & CMD_RS != 0 {
                    self.sts &= !STS_HALTED;
                    self.last_frame = Instant::now();
                } else {
                    self.sts |= STS_HALTED;
                }
            }
            0x02 => {
                self.sts &= !(v as u16 & 0x1F);
                self.update_irq();
            }
            0x04 => {
                self.intr = v as u16 & 0xF;
                self.update_irq();
            }
            0x06 => {
                if self.cmd & CMD_RS == 0 {
                    self.frnum = v as u16 & 0x7FF;
                }
            }
            0x08 => self.flbase = v & !0xFFF,
            0x0C => self.sofmod = v as u8,
            0x10 | 0x12 => {
                self.port_write(((off - 0x10) / 2) as usize, v as u16);
                if len == 4 && off == 0x10 {
                    self.port_write(1, (v >> 16) as u16);
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct TdResult {
    completed: bool,
    /// The queue does not advance (error, stall or inactive TD).
    halted: bool,
    error: bool,
    interrupt: bool,
}

impl PciDevice for Uhci {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn config_changed(&mut self) {
        self.update_irq();
    }

    fn save_state(&self) -> Value {
        pci::with_config(save_fields!(self; cmd, sts, intr, frnum, flbase, sofmod, ports, tablet), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; cmd, sts, intr, frnum, flbase, sofmod, ports, tablet);
        self.cfg.restore(&state["config"])?;
        self.last_frame = Instant::now();
        self.update_irq();
        Ok(())
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar != IO_BAR {
            return data.fill(0xFF);
        }
        write_le(data, self.reg_read(off, data.len()));
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar == IO_BAR {
            self.reg_write(off, read_le(data) as u32, data.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_are_consistent() {
        let c = config_descriptor();
        assert_eq!(c.len(), c[2] as usize);
        assert_eq!(hid_descriptor()[1], 0x21);
        assert_eq!(REPORT_DESCRIPTOR.len(), u16::from_le_bytes([c[25], c[26]]) as usize);
        assert_eq!(string_descriptor(2).unwrap()[0] as usize, 2 + 2 * "VirtualCraft USB Tablet".len());
    }

    #[test]
    fn enumeration_and_reports() {
        let mut t = Tablet::default();
        // GET_DESCRIPTOR(device), 64 bytes requested, read in 8-byte packets
        assert!(matches!(t.transfer(0, PID_SETUP, &[0x80, 6, 0, 1, 0, 0, 64, 0], 8), Reply::Data(_)));
        let mut got = Vec::new();
        for _ in 0..3 {
            if let Reply::Data(d) = t.transfer(0, PID_IN, &[], 8) {
                got.extend(d);
            }
        }
        assert_eq!(got, device_descriptor());
        t.transfer(0, PID_OUT, &[], 0);
        // SET_ADDRESS 5 takes effect after the status stage
        t.transfer(0, PID_SETUP, &[0, 5, 5, 0, 0, 0, 0, 0], 8);
        assert_eq!(t.address, 0);
        t.transfer(0, PID_IN, &[], 0);
        assert_eq!(t.address, 5);
        // no reports before SET_CONFIGURATION
        assert!(matches!(t.transfer(1, PID_IN, &[], 8), Reply::Stall));
        t.transfer(0, PID_SETUP, &[0, 9, 1, 0, 0, 0, 0, 0], 8);
        t.transfer(0, PID_IN, &[], 0);
        assert!(matches!(t.transfer(1, PID_IN, &[], 8), Reply::Nak));
        t.x = 0x1234;
        t.buttons = 1;
        t.changed = true;
        match t.transfer(1, PID_IN, &[], 8) {
            Reply::Data(r) => assert_eq!(r, vec![1, 0x34, 0x12, 0, 0, 0]),
            _ => panic!("report expected"),
        }
    }
}
