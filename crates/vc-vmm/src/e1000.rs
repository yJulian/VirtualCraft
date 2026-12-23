//! Intel 82540EM gigabit ethernet controller ("e1000"), the NIC that
//! Windows, Linux and most other systems drive without extra drivers.
//!
//! Implements the legacy and extended (context/data) transmit descriptors
//! including checksum offload and TCP segmentation (TSO), the receive ring,
//! the microwire EEPROM (MAC address), the PHY behind MDIC and interrupt
//! cause/mask registers on INTx. Frames go to and come from the NAT.

use std::collections::VecDeque;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bus::{read_le, write_le, IrqLine};
use crate::devices::ioapic::IoApic;
use crate::memory::GuestMemory;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};

const MMIO_SIZE: u64 = 0x2_0000;
const IO_SIZE: u64 = 0x40;

// Register offsets
const CTRL: u64 = 0x0000;
const STATUS: u64 = 0x0008;
const EECD: u64 = 0x0010;
const EERD: u64 = 0x0014;
const MDIC: u64 = 0x0020;
const ICR: u64 = 0x00C0;
const ICS: u64 = 0x00C8;
const IMS: u64 = 0x00D0;
const IMC: u64 = 0x00D8;
const RCTL: u64 = 0x0100;
const TCTL: u64 = 0x0400;
const RDBAL: u64 = 0x2800;
const RDBAH: u64 = 0x2804;
const RDLEN: u64 = 0x2808;
const RDH: u64 = 0x2810;
const RDT: u64 = 0x2818;
const TDBAL: u64 = 0x3800;
const TDBAH: u64 = 0x3804;
const TDLEN: u64 = 0x3808;
const TDH: u64 = 0x3810;
const TDT: u64 = 0x3818;
const RAL0: u64 = 0x5400;
const RAH0: u64 = 0x5404;
const STATS: std::ops::Range<u64> = 0x4000..0x4100;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const CTRL_PHY_RST: u32 = 1 << 31;
// link up, full duplex, 1000 Mbit/s
const STATUS_VALUE: u32 = 0x01 | 0x02 | 0x80 | 0x300;

const ICR_TXDW: u32 = 0x01;
const ICR_TXQE: u32 = 0x02;
const ICR_LSC: u32 = 0x04;
const ICR_RXDMT0: u32 = 0x10;
const ICR_RXO: u32 = 0x40;
const ICR_RXT0: u32 = 0x80;

const RCTL_EN: u32 = 1 << 1;
const RCTL_BSEX: u32 = 1 << 25;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;

const EECD_SK: u32 = 1 << 0;
const EECD_CS: u32 = 1 << 1;
const EECD_DI: u32 = 1 << 2;
const EECD_DO: u32 = 1 << 3;
const EECD_REQ: u32 = 1 << 6;
const EECD_GNT: u32 = 1 << 7;
const EECD_PRES: u32 = 1 << 8;

const TX_CMD_EOP: u8 = 0x01;
const TX_CMD_IC: u8 = 0x04;
const TX_CMD_RS: u8 = 0x08;
const TX_CMD_DEXT: u8 = 0x20;
const TX_CMD_TSE: u8 = 0x04;
const POPTS_IXSM: u8 = 0x01;
const POPTS_TXSM: u8 = 0x02;

const MAX_PENDING_RX: usize = 512;

pub type RxQueue = Arc<Mutex<VecDeque<Vec<u8>>>>;

#[derive(Default, Clone, Copy, Serialize, Deserialize)]
struct TxContext {
    ipcss: usize,
    ipcso: usize,
    ipcse: usize,
    tucss: usize,
    tucso: usize,
    tucse: usize,
    hdrlen: usize,
    mss: usize,
    tse: bool,
    ipv4: bool,
    tcp: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct Eeprom {
    old: u32,
    val_in: u32,
    bits_in: u32,
    bit_out: u32,
    reading: bool,
}

pub struct E1000 {
    cfg: PciConfig,
    mem: Arc<GuestMemory>,
    irq: IrqLine,
    regs: Vec<u32>,
    eeprom: [u16; 64],
    ee: Eeprom,
    phy: [u16; 32],
    io_addr: u32,
    ctx: TxContext,
    tx_packet: Vec<u8>,
    tx_tse: bool,
    tx_popts: u8,
    to_backend: Sender<Vec<u8>>,
    rx: RxQueue,
}

impl E1000 {
    pub fn new(
        mac: [u8; 6],
        mem: Arc<GuestMemory>,
        ioapic: Arc<Mutex<IoApic>>,
        gsi: u8,
        to_backend: Sender<Vec<u8>>,
    ) -> (Self, RxQueue) {
        let mut cfg = PciConfig::new(0x8086, 0x100E, 0x02_00_00, 0x03);
        cfg.set_subsystem(0x8086, 0x001E);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: MMIO_SIZE, prefetchable: false });
        cfg.add_bar(1, BarSpec { kind: BarKind::Io, size: IO_SIZE, prefetchable: false });

        let mut eeprom = [0u16; 64];
        for i in 0..3 {
            eeprom[i] = mac[2 * i] as u16 | (mac[2 * i + 1] as u16) << 8;
        }
        eeprom[0x0A] = 0x0004 | 0x0040 | 0x4000; // init control 1: valid signature
        eeprom[0x0B] = 0x001E; // subsystem id
        eeprom[0x0C] = 0x8086; // subsystem vendor
        eeprom[0x0D] = 0x100E; // device id
        eeprom[0x0E] = 0x8086; // vendor id
        eeprom[0x0F] = 0x3040;
        let sum = eeprom[..63].iter().fold(0u16, |a, &w| a.wrapping_add(w));
        eeprom[63] = 0xBABAu16.wrapping_sub(sum);

        let rx: RxQueue = Arc::default();
        let mut dev = E1000 {
            cfg,
            mem,
            irq: IrqLine::new(ioapic, gsi),
            regs: vec![0; (MMIO_SIZE / 4) as usize],
            eeprom,
            ee: Eeprom::default(),
            phy: [0; 32],
            io_addr: 0,
            ctx: TxContext::default(),
            tx_packet: Vec::new(),
            tx_tse: false,
            tx_popts: 0,
            to_backend,
            rx: rx.clone(),
        };
        dev.reset(mac);
        (dev, rx)
    }

    /// Queues a frame for the guest (call [`E1000::poll_rx`] afterwards).
    pub fn queue_frame(rx: &RxQueue, frame: Vec<u8>) {
        let mut q = rx.lock().unwrap();
        if q.len() >= MAX_PENDING_RX {
            q.pop_front();
        }
        q.push_back(frame);
    }

    fn mac(&self) -> [u8; 6] {
        let mut m = [0u8; 6];
        for i in 0..3 {
            m[2 * i..2 * i + 2].copy_from_slice(&self.eeprom[i].to_le_bytes());
        }
        m
    }

    fn reset(&mut self, mac: [u8; 6]) {
        self.regs.fill(0);
        self.reg_set(STATUS, STATUS_VALUE);
        self.reg_set(CTRL, CTRL_SLU | 0x0000_0201);
        self.reg_set(EECD, EECD_PRES | EECD_GNT);
        self.reg_set(RAL0, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        self.reg_set(RAH0, u16::from_le_bytes([mac[4], mac[5]]) as u32 | 1 << 31);
        self.phy = [0; 32];
        self.phy[0] = 0x1140; // autoneg, full duplex, 1000 Mbit/s
        self.phy[1] = 0x796D; // link up, autoneg complete
        self.phy[2] = 0x0141; // Marvell 88E1011
        self.phy[3] = 0x0C20;
        self.phy[4] = 0x0DE1;
        self.phy[5] = 0x41E1;
        self.phy[6] = 0x0001;
        self.phy[9] = 0x0E00;
        self.phy[10] = 0x3C00;
        self.phy[15] = 0x3000;
        self.phy[16] = 0x0360;
        self.phy[17] = 0xAC00; // 1000 Mbit/s, full duplex, resolved, link up
        self.ctx = TxContext::default();
        self.tx_packet.clear();
        self.ee = Eeprom::default();
        self.rx.lock().unwrap().clear();
    }

    fn reg(&self, off: u64) -> u32 {
        self.regs.get((off / 4) as usize).copied().unwrap_or(0)
    }

    fn reg_set(&mut self, off: u64, v: u32) {
        if let Some(r) = self.regs.get_mut((off / 4) as usize) {
            *r = v;
        }
    }

    fn update_irq(&self) {
        let pending = self.reg(ICR) & self.reg(IMS) != 0;
        let disabled = self.cfg.command() & (1 << 10) != 0;
        self.irq.set_level(pending && !disabled);
    }

    fn raise(&mut self, cause: u32) {
        let v = self.reg(ICR) | cause;
        self.reg_set(ICR, v);
        self.update_irq();
    }

    // ---------------------------------------------------------------
    // EEPROM (microwire, bit-banged through EECD) and PHY (MDIC)
    // ---------------------------------------------------------------

    fn eecd_read(&self) -> u32 {
        let mut v = EECD_PRES | EECD_GNT | (self.ee.old & (EECD_SK | EECD_CS | EECD_DI | EECD_REQ));
        let bit = if self.ee.reading {
            let word = self.eeprom[((self.ee.bit_out >> 4) & 0x3F) as usize];
            (word >> ((self.ee.bit_out & 0xF) ^ 0xF)) & 1 == 1
        } else {
            true
        };
        if bit {
            v |= EECD_DO;
        }
        v
    }

    fn eecd_write(&mut self, v: u32) {
        let old = self.ee.old;
        self.ee.old = v;
        if v & EECD_CS == 0 {
            return;
        }
        if (v ^ old) & EECD_CS != 0 {
            self.ee = Eeprom { old: v, ..Eeprom::default() };
        }
        if (v ^ old) & EECD_SK == 0 {
            return;
        }
        if v & EECD_SK == 0 {
            self.ee.bit_out = self.ee.bit_out.wrapping_add(1);
            return;
        }
        self.ee.val_in = (self.ee.val_in << 1) | (v & EECD_DI != 0) as u32;
        self.ee.bits_in += 1;
        if self.ee.bits_in == 9 && !self.ee.reading {
            self.ee.bit_out = ((self.ee.val_in & 0x3F) << 4).wrapping_sub(1);
            self.ee.reading = (self.ee.val_in >> 6) & 7 == 6; // start bit + READ opcode
        }
    }

    fn mdic_write(&mut self, v: u32) {
        let reg = ((v >> 16) & 0x1F) as usize;
        let phy_addr = (v >> 21) & 0x1F;
        let op = (v >> 26) & 3;
        let mut result = v & !(1 << 30);
        if phy_addr != 1 {
            result |= 1 << 30; // error: no PHY at this address
        } else if op == 2 {
            result = (result & !0xFFFF) | self.phy[reg] as u32;
        } else if op == 1 {
            let data = v as u16;
            match reg {
                0 => self.phy[0] = data & !0x8200, // reset/restart autoneg self-clear
                1..=3 | 5 | 10 | 17 => {}
                _ => self.phy[reg] = data,
            }
        }
        result |= 1 << 28; // ready
        self.reg_set(MDIC, result);
        if v & (1 << 29) != 0 {
            self.raise(1 << 9); // MDAC
        }
    }

    // ---------------------------------------------------------------
    // Receive
    // ---------------------------------------------------------------

    fn rx_buffer_size(&self) -> usize {
        let rctl = self.reg(RCTL);
        let size = match (rctl >> 16) & 3 {
            0 => 2048,
            1 => 1024,
            2 => 512,
            _ => 256,
        };
        if rctl & RCTL_BSEX != 0 && size != 2048 {
            size * 16
        } else {
            size
        }
    }

    /// Moves queued frames into the guest's receive ring.
    pub fn poll_rx(&mut self) {
        if self.reg(RCTL) & RCTL_EN == 0 {
            return;
        }
        let ring_len = (self.reg(RDLEN) / 16) as u64;
        if ring_len == 0 {
            return;
        }
        let base = self.reg(RDBAL) as u64 | (self.reg(RDBAH) as u64) << 32;
        let buf_size = self.rx_buffer_size();
        let mut delivered = false;
        loop {
            let free = {
                let (h, t) = (self.reg(RDH) as u64, self.reg(RDT) as u64);
                (t + ring_len - h) % ring_len
            };
            let Some(mut frame) = self.rx.lock().unwrap().front().cloned() else { break };
            if frame.len() < 60 {
                frame.resize(60, 0);
            }
            if self.reg(RCTL) & RCTL_SECRC == 0 {
                let crc = crc32(&frame);
                frame.extend_from_slice(&crc.to_le_bytes());
            }
            let needed = frame.len().div_ceil(buf_size) as u64;
            if free < needed {
                if !delivered {
                    self.raise(ICR_RXO);
                }
                break;
            }
            self.rx.lock().unwrap().pop_front();
            let mut head = self.reg(RDH) as u64;
            for (i, chunk) in frame.chunks(buf_size).enumerate() {
                let desc = base + head * 16;
                let addr = self.mem.read_u64(desc).unwrap_or(0);
                let _ = self.mem.write(addr, chunk);
                let last = i as u64 + 1 == needed;
                let mut wb = [0u8; 8];
                wb[0..2].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                wb[4] = 0x01 | if last { 0x02 } else { 0 } | 0x04; // DD, EOP, ignore checksum
                let _ = self.mem.write(desc + 8, &wb);
                head = (head + 1) % ring_len;
            }
            self.reg_set(RDH, head as u32);
            delivered = true;
            let remaining = (self.reg(RDT) as u64 + ring_len - head) % ring_len;
            if remaining < ring_len / 4 {
                self.raise(ICR_RXDMT0);
            }
        }
        if delivered {
            self.raise(ICR_RXT0);
        }
    }

    // ---------------------------------------------------------------
    // Transmit
    // ---------------------------------------------------------------

    fn process_tx(&mut self) {
        if self.reg(TCTL) & TCTL_EN == 0 {
            return;
        }
        let ring_len = (self.reg(TDLEN) / 16) as u64;
        if ring_len == 0 {
            return;
        }
        let base = self.reg(TDBAL) as u64 | (self.reg(TDBAH) as u64) << 32;
        let mut any = false;
        while self.reg(TDH) != self.reg(TDT) {
            let head = self.reg(TDH) as u64 % ring_len;
            let addr = base + head * 16;
            let mut d = [0u8; 16];
            if self.mem.read(addr, &mut d).is_err() {
                break;
            }
            let cmd = d[11];
            if cmd & TX_CMD_DEXT == 0 {
                self.tx_legacy(&d);
            } else if (d[10] >> 4) & 0xF == 0 {
                self.tx_context(&d);
            } else {
                self.tx_data(&d);
            }
            if cmd & TX_CMD_RS != 0 {
                let _ = self.mem.write(addr + 12, &[d[12] | 0x01]); // DD
            }
            self.reg_set(TDH, ((head + 1) % ring_len) as u32);
            any = true;
        }
        if any {
            self.raise(ICR_TXDW | ICR_TXQE);
        }
    }

    fn read_buffer(&self, d: &[u8; 16], len: usize) -> Vec<u8> {
        let addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
        let mut buf = vec![0u8; len];
        let _ = self.mem.read(addr, &mut buf);
        buf
    }

    fn tx_legacy(&mut self, d: &[u8; 16]) {
        let len = u16::from_le_bytes([d[8], d[9]]) as usize;
        let cso = d[10] as usize;
        let cmd = d[11];
        let css = d[13] as usize;
        let data = self.read_buffer(d, len);
        self.tx_packet.extend_from_slice(&data);
        if cmd & TX_CMD_EOP != 0 {
            let mut p = std::mem::take(&mut self.tx_packet);
            if cmd & TX_CMD_IC != 0 && cso + 2 <= p.len() && css < p.len() {
                insert_checksum(&mut p, css, cso, 0);
            }
            self.send(p);
        }
    }

    fn tx_context(&mut self, d: &[u8; 16]) {
        let dw2 = u32::from_le_bytes(d[8..12].try_into().unwrap());
        let tucmd = (dw2 >> 24) as u8;
        self.ctx = TxContext {
            ipcss: d[0] as usize,
            ipcso: d[1] as usize,
            ipcse: u16::from_le_bytes([d[2], d[3]]) as usize,
            tucss: d[4] as usize,
            tucso: d[5] as usize,
            tucse: u16::from_le_bytes([d[6], d[7]]) as usize,
            hdrlen: d[13] as usize,
            mss: u16::from_le_bytes([d[14], d[15]]) as usize,
            tse: tucmd & TX_CMD_TSE != 0,
            ipv4: tucmd & 0x02 != 0,
            tcp: tucmd & 0x01 != 0,
        };
    }

    fn tx_data(&mut self, d: &[u8; 16]) {
        let dw2 = u32::from_le_bytes(d[8..12].try_into().unwrap());
        let len = (dw2 & 0xF_FFFF) as usize;
        let dcmd = (dw2 >> 24) as u8;
        if self.tx_packet.is_empty() {
            self.tx_tse = dcmd & TX_CMD_TSE != 0 && self.ctx.tse;
            self.tx_popts = d[13];
        }
        let data = self.read_buffer(d, len);
        self.tx_packet.extend_from_slice(&data);
        if dcmd & TX_CMD_EOP == 0 {
            return;
        }
        let p = std::mem::take(&mut self.tx_packet);
        let ctx = self.ctx;
        let popts = self.tx_popts;
        if self.tx_tse && ctx.mss > 0 && ctx.hdrlen < p.len() {
            self.tx_segment(&p, &ctx, popts);
        } else {
            let mut p = p;
            apply_offloads(&mut p, &ctx, popts, false);
            self.send(p);
        }
    }

    /// TCP segmentation offload: splits the payload into MSS-sized frames
    /// with fixed up IP length/id, TCP sequence numbers, flags and checksums.
    fn tx_segment(&mut self, p: &[u8], ctx: &TxContext, popts: u8) {
        let hdr = &p[..ctx.hdrlen];
        let payload = &p[ctx.hdrlen..];
        let segments = payload.len().div_ceil(ctx.mss).max(1);
        for (i, chunk) in payload.chunks(ctx.mss).enumerate() {
            let mut f = hdr.to_vec();
            f.extend_from_slice(chunk);
            let last = i + 1 == segments;
            let ip = ctx.ipcss;
            if ctx.ipv4 {
                if ip + 6 <= f.len() {
                    let total = (f.len() - ip) as u16;
                    f[ip + 2..ip + 4].copy_from_slice(&total.to_be_bytes());
                    let id = u16::from_be_bytes([f[ip + 4], f[ip + 5]]).wrapping_add(i as u16);
                    f[ip + 4..ip + 6].copy_from_slice(&id.to_be_bytes());
                }
            } else if ip + 6 <= f.len() {
                let plen = (f.len() - ip - 40) as u16;
                f[ip + 4..ip + 6].copy_from_slice(&plen.to_be_bytes());
            }
            let t = ctx.tucss;
            if ctx.tcp && t + 14 <= f.len() {
                let seq = u32::from_be_bytes(f[t + 4..t + 8].try_into().unwrap())
                    .wrapping_add((i * ctx.mss) as u32);
                f[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
                if !last {
                    f[t + 13] &= !0x09; // clear FIN and PSH
                }
            }
            apply_offloads(&mut f, ctx, popts, true);
            self.send(f);
        }
    }

    fn send(&mut self, frame: Vec<u8>) {
        if frame.len() >= 14 {
            let _ = self.to_backend.send(frame);
        }
    }

    // ---------------------------------------------------------------
    // Register access
    // ---------------------------------------------------------------

    fn read_reg(&mut self, off: u64) -> u32 {
        match off {
            EECD => self.eecd_read(),
            ICR => {
                let v = self.reg(ICR);
                self.reg_set(ICR, 0);
                self.update_irq();
                v
            }
            o if STATS.contains(&o) => {
                // statistics are clear-on-read; we count nothing
                0
            }
            o => self.reg(o),
        }
    }

    fn write_reg(&mut self, off: u64, v: u32) {
        match off {
            CTRL => {
                if v & CTRL_RST != 0 {
                    let mac = self.mac();
                    self.reset(mac);
                    self.update_irq();
                    return;
                }
                let link_up = v & CTRL_SLU != 0 && self.reg(CTRL) & CTRL_SLU == 0;
                self.reg_set(CTRL, v & !(CTRL_RST | CTRL_PHY_RST));
                if link_up {
                    self.raise(ICR_LSC);
                }
            }
            STATUS => {}
            EECD => self.eecd_write(v),
            EERD => {
                if v & 1 != 0 {
                    let addr = ((v >> 8) & 0xFF) as usize;
                    let data = self.eeprom.get(addr).copied().unwrap_or(0xFFFF);
                    self.reg_set(EERD, (data as u32) << 16 | (addr as u32) << 8 | 1 << 4);
                }
            }
            MDIC => self.mdic_write(v),
            ICR => {
                let cleared = self.reg(ICR) & !v;
                self.reg_set(ICR, cleared);
                self.update_irq();
            }
            ICS => self.raise(v),
            IMS => {
                let m = self.reg(IMS) | v;
                self.reg_set(IMS, m);
                self.update_irq();
            }
            IMC => {
                let m = self.reg(IMS) & !v;
                self.reg_set(IMS, m);
                self.update_irq();
            }
            RCTL => {
                self.reg_set(RCTL, v);
                self.poll_rx();
            }
            RDT => {
                self.reg_set(RDT, v & 0xFFFF);
                self.poll_rx();
            }
            RDH | TDH => self.reg_set(off, v & 0xFFFF),
            RDLEN | TDLEN => self.reg_set(off, v & 0xF_FF80),
            TCTL => {
                self.reg_set(TCTL, v);
                self.process_tx();
            }
            TDT => {
                self.reg_set(TDT, v & 0xFFFF);
                self.process_tx();
            }
            o if STATS.contains(&o) => {}
            o => self.reg_set(o, v),
        }
    }
}

/// Ones' complement checksum of `data` folded into 16 bits.
fn ones_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        sum += (c[0] as u32) << 8 | c.get(1).copied().unwrap_or(0) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum
}

/// Computes the checksum over `[start, end]` (end 0 = end of packet,
/// inclusive offset otherwise) and stores it at `offset`.
fn insert_checksum(p: &mut [u8], start: usize, offset: usize, end: usize) {
    let end = if end == 0 || end >= p.len() { p.len() } else { end + 1 };
    if start >= end || offset + 2 > p.len() {
        return;
    }
    let sum = ones_sum(&p[start..end]);
    let csum = !(sum as u16);
    p[offset..offset + 2].copy_from_slice(&csum.to_be_bytes());
}

fn apply_offloads(p: &mut [u8], ctx: &TxContext, popts: u8, segmented: bool) {
    if popts & POPTS_IXSM != 0 && ctx.ipcso + 2 <= p.len() {
        p[ctx.ipcso..ctx.ipcso + 2].fill(0);
        insert_checksum(p, ctx.ipcss, ctx.ipcso, ctx.ipcse);
    }
    if popts & POPTS_TXSM != 0 && ctx.tucso + 2 <= p.len() {
        if segmented {
            // TSO: the driver seeded the pseudo header without the length.
            let len = (p.len() - ctx.tucss) as u32;
            let seed = u16::from_be_bytes([p[ctx.tucso], p[ctx.tucso + 1]]) as u32 + len;
            let seed = (seed & 0xFFFF) + (seed >> 16);
            p[ctx.tucso..ctx.tucso + 2].copy_from_slice(&(seed as u16).to_be_bytes());
        }
        insert_checksum(p, ctx.tucss, ctx.tucso, ctx.tucse);
    }
}

/// IEEE 802.3 CRC-32 (frame check sequence).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

impl PciDevice for E1000 {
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
        pci::with_config(save_fields!(self; regs, ee, phy, io_addr, ctx, tx_packet, tx_tse, tx_popts), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; regs, ee, phy, io_addr, ctx, tx_packet, tx_tse, tx_popts);
        self.cfg.restore(&state["config"])?;
        Ok(())
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        let v = match bar {
            0 => {
                let v = self.read_reg(off & !3) as u64;
                v >> ((off & 3) * 8)
            }
            1 => match off {
                0 => self.io_addr as u64,
                4 => self.read_reg(self.io_addr as u64 & !3) as u64,
                _ => 0,
            },
            _ => u64::MAX,
        };
        write_le(data, v);
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        let v = read_le(data) as u32;
        match bar {
            0 => self.write_reg(off & !3, v),
            1 => match off {
                0 => self.io_addr = v,
                4 => self.write_reg(self.io_addr as u64 & !3, v),
                _ => {}
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_checksum() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // IPv4 header example (checksum 0xB861)
        let mut h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xC0, 0xA8, 0x00, 0x01,
            0xC0, 0xA8, 0x00, 0xC7,
        ];
        insert_checksum(&mut h, 0, 10, 19);
        assert_eq!(&h[10..12], &[0xB8, 0x61]);
    }
}
