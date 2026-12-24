//! Targets: USB controllers (xHCI, UHCI), Intel HD Audio, VGA and the
//! VMware SVGA adapter.

use std::sync::{Arc, Mutex};

use super::pci::{drive_pci, le, Rig};
use super::{ptr, Cur, Env, HEAP};
use crate::hda::{Hda, PcmSink, PcmSource};
use crate::pci::PciDevice;
use crate::xhci::{EpKind, SetupPacket, UsbDevice, UsbReply, UsbSpeed, Xhci};

/// A USB device whose answers come from a seed: stalls, naks, data of the
/// right length, too much data, no data.
struct FuzzUsb {
    seed: u32,
    speed: UsbSpeed,
}

impl FuzzUsb {
    fn next(&mut self) -> u32 {
        self.seed = self.seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.seed >> 8
    }

    fn reply(&mut self, max: usize) -> UsbReply {
        match self.next() % 8 {
            0 => UsbReply::Nak,
            1 => UsbReply::Stall,
            2 => UsbReply::Error,
            3 => UsbReply::Ok(Vec::new()),
            4 => UsbReply::Ok(vec![0xA5; max.saturating_add(1 + self.next() as usize % 64).min(1 << 17)]),
            _ => UsbReply::Ok(vec![0x5A; (self.next() as usize % (max + 1)).min(1 << 17)]),
        }
    }
}

impl UsbDevice for FuzzUsb {
    fn speed(&self) -> UsbSpeed {
        self.speed
    }
    fn control(&mut self, setup: &SetupPacket, _out: &[u8]) -> UsbReply {
        self.reply(setup.length as usize)
    }
    fn transfer_in(&mut self, _ep: u8, _kind: EpKind, max_len: usize) -> UsbReply {
        self.reply(max_len)
    }
    fn transfer_out(&mut self, _ep: u8, _kind: EpKind, _data: &[u8]) -> UsbReply {
        self.reply(0)
    }
}

const XHCI_OP: u64 = 0x40;
const XHCI_RT: u64 = 0x1000;
const XHCI_DB: u64 = 0x2000;
const CMD_RING: u64 = HEAP;
const EVENT_RING: u64 = HEAP + 0x1000;
const ERST: u64 = HEAP + 0x2000;
const DCBAA: u64 = HEAP + 0x2400;
const INPUT_CTX: u64 = HEAP + 0x3000;
const DEV_CTX: u64 = HEAP + 0x4000;

/// Where the transfer ring of endpoint `ep` of slot `slot` lies.
fn xhci_ring(slot: u64, ep: u64) -> u64 {
    HEAP + 0x8000 + slot * 0x2000 + ep * 0x100
}

pub fn xhci(data: &[u8]) {
    let env = Env::new();
    let mut cur = Cur::new(data);
    let x = Xhci::with_notifier(env.mem.clone(), Box::new(|_| {}));
    let x = Arc::new(Mutex::new(x));
    for p in 0..2 {
        let speed = if p == 0 { UsbSpeed::High } else { UsbSpeed::Super };
        let seed = cur.u32();
        let _ = x.lock().unwrap().attach(Box::new(FuzzUsb { seed, speed }), &format!("fuzz{p}"));
    }
    let w = {
        let x = x.clone();
        move |off: u64, len: usize, v: u64| x.lock().unwrap().mmio_write(off, len, v)
    };
    let mem = env.mem.clone();
    if cur.u8() % 4 != 0 {
        let _ = mem.write_u64(ERST, EVENT_RING);
        let _ = mem.write_u32(ERST + 8, 64);
        w(XHCI_OP + 0x38, 4, 8); // CONFIG: slots
        w(XHCI_OP + 0x30, 8, DCBAA);
        w(XHCI_OP + 0x18, 8, CMD_RING | 1);
        w(XHCI_RT + 0x28, 4, 1);
        w(XHCI_RT + 0x38, 8, EVENT_RING);
        w(XHCI_RT + 0x30, 8, ERST);
        w(XHCI_RT + 0x20, 4, 3);
        w(XHCI_OP, 4, 0x5); // run, interrupts
        for p in 0..8u64 {
            w(XHCI_OP + 0x400 + p * 0x10, 4, 1 << 4 | 1 << 9); // reset
        }
        for slot in 1..=8u64 {
            let _ = mem.write_u64(DCBAA + slot * 8, DEV_CTX + slot * 0x400);
        }
    }
    let mut cmd_idx = 0u64;
    let mut ring_idx = [[0u64; 32]; 9];
    let x2 = x.clone();
    let mut rig = Rig::new(vec![(0, 0x4000)]);
    rig.tick = Box::new(move || x2.lock().unwrap().poll());
    let x3 = x.clone();
    rig.host = Box::new(move |cur| {
        let slot = 1 + cur.below(8) as u64;
        match cur.u8() % 5 {
            // A command TRB, an input context for it, the command doorbell.
            0 | 1 => {
                let ty = if cur.u8() % 8 == 0 { cur.below(64) as u32 } else { cur.pick(&[9u32, 10, 11, 12, 13, 14, 15, 16, 17, 18, 23, 9, 11, 12]) };
                let bsr = (cur.u8() % 4 == 0) as u32;
                let control = ty << 10 | (cur.u8() as u32 & 1) << 9 | bsr << 9 | (slot as u32) << 24 | (cur.u8() as u32 & 0x1F) << 16 | 1;
                let param = if cur.u8() % 8 == 0 { cur.u64() } else { INPUT_CTX };
                let mut trb = Vec::new();
                trb.extend_from_slice(&param.to_le_bytes());
                trb.extend_from_slice(&cur.u32().to_le_bytes());
                trb.extend_from_slice(&control.to_le_bytes());
                // Input context: control (drop/add flags), slot, endpoints.
                let mut ctx = vec![0u8; 0x420];
                ctx[4..8].copy_from_slice(&(cur.u32() | 3).to_le_bytes()); // add A0 A1
                for b in &mut ctx[0x20..0x40] {
                    *b = if cur.u8() % 2 == 0 { cur.u8() } else { 0 };
                }
                ctx[0x20 + 8..0x20 + 12].copy_from_slice(&(cur.below(9) as u32 | 1 << 24).to_le_bytes());
                for ep in 1..32u64 {
                    let at = 0x20 + ep as usize * 0x20;
                    ctx[at + 4] = (cur.u8() % 8) << 3 | 0;
                    ctx[at + 6..at + 8].copy_from_slice(&(cur.u16() % 0x400).to_le_bytes());
                    let deq = xhci_ring(slot, ep) | 1;
                    ctx[at + 8..at + 16].copy_from_slice(&deq.to_le_bytes());
                }
                if cur.u8() % 2 == 0 {
                    ctx[4..8].copy_from_slice(&cur.u32().to_le_bytes());
                }
                let _ = mem.write(INPUT_CTX, &ctx);
                let _ = mem.write(CMD_RING + (cmd_idx % 63) * 16, &trb);
                cmd_idx += 1;
                x3.lock().unwrap().mmio_write(XHCI_DB, 4, 0);
            }
            // Transfer TRBs on an endpoint ring and its doorbell.
            _ => {
                let ep = if cur.u8() % 2 == 0 { 1 } else { 1 + cur.below(31) as u64 };
                let idx = &mut ring_idx[slot as usize][ep as usize];
                for _ in 0..1 + cur.below(4) {
                    let ty = if cur.u8() % 8 == 0 { cur.below(64) as u32 } else { cur.pick(&[1u32, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4]) };
                    let idt = if cur.u8() % 2 == 0 { 1u32 << 6 } else { 0 };
                    let control = ty << 10 | 1 | idt | (cur.u8() as u32 & 0x3C) << 0 | (cur.u8() as u32 & 1) << 16;
                    let len = if cur.u8() % 8 == 0 { cur.u32() } else { cur.below(300) as u32 };
                    let param = if idt != 0 { cur.u64() } else { ptr(cur) };
                    let mut trb = Vec::new();
                    trb.extend_from_slice(&param.to_le_bytes());
                    trb.extend_from_slice(&(len & 0x1FFFF | (cur.u8() as u32 & 0x1F) << 17).to_le_bytes());
                    trb.extend_from_slice(&control.to_le_bytes());
                    let _ = mem.write(xhci_ring(slot, ep) + (*idx % 15) * 16, &trb);
                    *idx += 1;
                }
                x3.lock().unwrap().mmio_write(XHCI_DB + slot * 4, 4, ep);
            }
        }
        x3.lock().unwrap().poll();
    });
    let dev: Arc<Mutex<dyn PciDevice>> = x;
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}

pub fn uhci(data: &[u8]) {
    let env = Env::new();
    let dev = crate::usb::Uhci::new(env.mem.clone(), env.ioapic.clone(), 19);
    let d2 = dev.clone();
    let mut rig = Rig::new(vec![(4, 0x20)]);
    rig.tick = Box::new(move || d2.lock().unwrap().tick());
    let mem = env.mem.clone();
    let d3 = dev.clone();
    rig.host = Box::new(move |cur| match cur.u8() % 3 {
        // Frame list and a chain of transfer descriptors.
        0 | 1 => {
            let fl = HEAP;
            let n = 1 + cur.below(4);
            let td = |i: usize| HEAP + 0x1000 + i as u64 * 0x20;
            for i in 0..n {
                let link = if i + 1 < n && cur.u8() % 8 != 0 { td(i + 1) as u32 | cur.pick(&[0u32, 4, 2]) } else { 1 };
                let status = (cur.u8() as u32 & 0x80) << 16 | (cur.u8() as u32 & 0x3F) << 24 | if cur.u8() % 2 == 0 { 1 << 23 } else { 0 };
                let rnd = cur.u8() as u32;
                let pid = cur.pick(&[0x2Du32, 0x69, 0xE1, rnd]);
                let maxlen = if cur.u8() % 8 == 0 { cur.u32() & 0x7FF } else { (cur.below(70) as u32).wrapping_sub(1) & 0x7FF };
                let token = pid | (cur.below(2) as u32) << 8 | (cur.below(2) as u32) << 15 | maxlen << 21;
                let buf = ptr(cur) as u32;
                let mut t = Vec::new();
                for v in [link, status, token, buf] {
                    t.extend_from_slice(&v.to_le_bytes());
                }
                let _ = mem.write(td(i), &t);
            }
            for f in 0..1024u64 {
                if f % 64 == 0 {
                    let _ = mem.write_u32(fl + f * 4, td(0) as u32 | cur.pick(&[0u32, 2]));
                }
            }
            let mut d = d3.lock().unwrap();
            d.bar_write(4, 8, &(fl as u32).to_le_bytes());
            d.bar_write(4, 0, &1u16.to_le_bytes());
        }
        _ => d3.lock().unwrap().tablet_input(cur.u16() % 0x8000, cur.u16() % 0x8000, cur.u8() & 7, cur.u8() as i8 as i32),
    });
    drive_pci(data, dev, env.mem.clone(), rig);
}

struct Null;

impl PcmSink for Null {
    fn play(&mut self, _frames: &[i16], _rate: u32) {}
}

impl PcmSource for Null {
    fn capture(&mut self, out: &mut [i16], _rate: u32) {
        out.fill(0);
    }
}

pub fn hda(data: &[u8]) {
    let env = Env::new();
    let dev = Hda::new(env.mem.clone(), Box::new(|_| {}), Some(Box::new(Null)), Some(Box::new(Null)));
    let d2 = dev.clone();
    let mut rig = Rig::new(vec![(0, 0x4000)]);
    rig.tick = Box::new(move || d2.lock().unwrap().tick());
    let mem = env.mem.clone();
    let d3 = dev.clone();
    let w = move |off: u64, len: usize, v: u64| d3.lock().unwrap().bar_write(0, off, &le(v, len));
    let mut cur = Cur::new(data);
    if cur.u8() % 4 != 0 {
        w(0x08, 4, 1); // out of reset
        w(0x40, 4, HEAP); // CORB
        w(0x4E, 1, 2);
        w(0x4C, 1, 2);
        w(0x50, 4, HEAP + 0x1000); // RIRB
        w(0x5E, 1, 2);
        w(0x5C, 1, 3);
        w(0x20, 4, 0xC000_0000);
    }
    let d4 = dev.clone();
    let mut wp = 0u64;
    rig.host = Box::new(move |cur| match cur.u8() % 3 {
        // A verb for the codec.
        0 => {
            let verb = if cur.u8() % 4 == 0 {
                cur.u32()
            } else {
                (cur.below(2) as u32) << 28 | (cur.below(8) as u32) << 20 | (cur.pick(&[0xF00u32, 0xF02, 0x706, 0x200, 0x300, 0xF07, 0x707, 0xF0A, 0xF0C, 0x70C, 0xF1C, 0x71C]) << 8) | cur.u8() as u32
            };
            wp = (wp + 1) % 256;
            let _ = mem.write_u32(HEAP + wp * 4, verb);
            d4.lock().unwrap().bar_write(0, 0x48, &(wp as u16).to_le_bytes());
        }
        // A stream: buffer descriptor list, format, run.
        _ => {
            let s = cur.below(8) as u64;
            let base = 0x80 + s * 0x20;
            let bdl = HEAP + 0x4000 + s * 0x400;
            let n = 1 + cur.below(4);
            let mut t = Vec::new();
            for _ in 0..n {
                t.extend_from_slice(&ptr(cur).to_le_bytes());
                t.extend_from_slice(&(if cur.u8() % 8 == 0 { cur.u32() } else { 64 * (1 + cur.below(64)) as u32 }).to_le_bytes());
                t.extend_from_slice(&(cur.u8() as u32 & 1).to_le_bytes());
            }
            let _ = mem.write(bdl, &t);
            let mut d = d4.lock().unwrap();
            d.bar_write(0, base + 0x18, &(bdl as u32).to_le_bytes());
            d.bar_write(0, base + 0x1C, &0u32.to_le_bytes());
            d.bar_write(0, base + 0x08, &(if cur.u8() % 8 == 0 { cur.u32() } else { 4096 * n as u32 }).to_le_bytes());
            d.bar_write(0, base + 0x0C, &(cur.below(5) as u16).to_le_bytes());
            d.bar_write(0, base + 0x12, &(cur.u16() & 0x7F7F | 0x10).to_le_bytes());
            d.bar_write(0, base, &[cur.pick(&[2u8, 3, 0, 6]), 0, (s as u8 + 1) << 4]);
            drop(d);
            d4.lock().unwrap().tick();
        }
    });
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}

pub fn vga(data: &[u8]) {
    let env = Env::new();
    let Ok(dev) = crate::vga::StdVga::new(env.hv.clone(), true) else { return };
    let dev = Arc::new(Mutex::new(dev));
    let mut rig = Rig::new(vec![(0, 0x1000), (2, 0x1000)]);
    let d2 = dev.clone();
    rig.host = Box::new(move |cur| {
        // VBE registers through the Bochs ports, then pictures out of VRAM.
        let index = cur.pick(&[0u16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let v = if cur.u8() % 4 == 0 { cur.u16() } else { cur.pick(&[0u16, 1, 640, 800, 1024, 4096, 0x41, 0x61]) };
        let mut d = d2.lock().unwrap();
        d.bar_write(2, 0x500 + 0 * 2, &index.to_le_bytes());
        d.bar_write(2, 0x500 + 1 * 2, &v.to_le_bytes());
        drop(d);
        let mut screen = crate::screen::Screen::default();
        d2.lock().unwrap().update_screen(&mut screen);
        let _ = d2.lock().unwrap().snapshot();
    });
    drive_pci(data, dev, env.mem.clone(), rig);
}

pub fn svga(data: &[u8]) {
    let env = Env::new();
    let irq = env.irq(16);
    let Ok(dev) = crate::svga::VmwareSvga::new(env.hv.clone(), env.mem.clone(), false, irq, Arc::new(Mutex::new(None)), false, 2) else { return };
    let dev = Arc::new(Mutex::new(dev));
    let mut cur = Cur::new(data);
    let d = dev.clone();
    let reg = move |index: u32, v: u32| {
        let mut d = d.lock().unwrap();
        d.bar_write(0, 0, &index.to_le_bytes());
        d.bar_write(0, 1, &v.to_le_bytes());
    };
    if cur.u8() % 4 != 0 {
        dev.lock().unwrap().config_write(0x04, &[7, 0]);
        reg(0, 0x9000_0002); // ID
        reg(1, 1); // ENABLE
        reg(2, 800);
        reg(3, 600);
        reg(7, 32);
        // FIFO: registers, then the command area.
        let mut d = dev.lock().unwrap();
        for (i, v) in [64u32, 0x10000, 64, 64].iter().enumerate() {
            d.bar_write(2, i as u64 * 4, &v.to_le_bytes());
        }
        drop(d);
        reg(20, 1); // CONFIG_DONE
    }
    let mut rig = Rig::new(vec![(0, 0x10), (1, 0x1000), (2, 0x1000)]);
    let d2 = dev.clone();
    let d3 = dev.clone();
    let reg2 = reg.clone();
    let mut next = 64u32;
    rig.host = Box::new(move |cur| match cur.u8() % 4 {
        // A FIFO command with plausible arguments.
        0..=2 => {
            let id = cur.pick(&[1u32, 3, 14, 19, 22, 25, 29, 30, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51]);
            let id = if cur.u8() % 16 == 0 { cur.u32() % 128 } else { id };
            let mut words = vec![id];
            match id {
                34 => {
                    words.extend([44, cur.below(3) as u32, 1, cur.pick(&[0u32, 3, 64, 800, 4096]), cur.pick(&[0u32, 3, 64, 600, 2400]), cur.u16() as u32, cur.u16() as u32, 0xFFFF_FFFE, cur.below(8) as u32 * 4096, 0, 0]);
                }
                22 | 19 => {
                    let (w, h) = (cur.pick(&[0u32, 1, 2, 31, 64, 256, 257, u32::MAX]), cur.pick(&[0u32, 1, 2, 31, 64, 256, 257, u32::MAX]));
                    words.extend([0, cur.u8() as u32, cur.u8() as u32, w, h]);
                    if id == 19 {
                        words.extend([cur.pick(&[0u32, 1, 8, 32, 33]), cur.pick(&[0u32, 1, 8, 32, 33])]);
                    }
                    for _ in 0..cur.below(40) {
                        words.push(cur.u32());
                    }
                }
                _ => {
                    for _ in 0..cur.below(12) {
                        words.push(if cur.u8() % 4 == 0 { cur.u32() } else { cur.below(5000) as u32 });
                    }
                }
            }
            let mut d = d2.lock().unwrap();
            let at = next;
            for (i, w) in words.iter().enumerate() {
                d.bar_write(2, (at as u64 + i as u64 * 4) % 0x10000 + 0, &w.to_le_bytes());
            }
            next = (at + words.len() as u32 * 4 - 64) % (0x10000 - 64) + 64;
            d.bar_write(2, 8, &next.to_le_bytes()); // NEXT_CMD
            drop(d);
            reg2(21, 1); // SYNC
        }
        // The host looks at the picture.
        _ => {
            let mut screens = vec![crate::screen::Screen::default(), crate::screen::Screen::default()];
            let mut d = d3.lock().unwrap();
            let _ = d.update_screens(&mut screens, false);
            let _ = d.snapshot_head(cur.below(2), cur.u8() % 2 == 0);
            let _ = d.layout();
            let _ = d.cursor_state(cur.below(2));
        }
    });
    drive_pci(&data[1.min(data.len())..], dev, env.mem.clone(), rig);
}
