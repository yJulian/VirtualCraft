//! AHCI 1.0 SATA host controller (Intel ICH9 compatible, 8086:2922).
//!
//! Windows ships `storahci.sys`, OVMF `AtaAtapiPassThruDxe` and Linux
//! `ahci`, so this is the storage path for guests without virtio drivers.
//! Setting `PxCI` hands the command (FIS, PRDT) to the drive's I/O thread
//! ([`crate::blkio`]), which executes it, moves the data through the PRDT
//! and queues the completion (a lone command on an idle port runs right on
//! the vCPU); FIS, `PxCI` and the interrupt are updated under the
//! controller's lock. No NCQ, no port multipliers.

use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::ata::{AtaCommand, AtaDrive, DriveKind, STATUS_ERR, STATUS_OK};
use crate::blkio::{self, IoQueue, Quiesce};
use crate::bus::{read_le, write_le, IrqLine};
use crate::devices::ioapic::IoApic;
use crate::memory::GuestMemory;
use crate::hv::HvVm;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{self, load_fields, save_fields};

pub const MAX_PORTS: usize = 6;
const ABAR: usize = 5;
const ABAR_SIZE: u64 = 0x1000;
const PORT_BASE: u64 = 0x100;
const PORT_SIZE: u64 = 0x80;

// HBA capabilities: 64-bit DMA, CLO, AHCI only, gen 2 speed, 32 slots.
const CAP: u32 = (1 << 31) | (1 << 24) | (1 << 18) | (2 << 20) | (31 << 8);
const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;

const CMD_ST: u32 = 1 << 0;
const CMD_CLO: u32 = 1 << 3;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const CMD_ATAPI: u32 = 1 << 24;
/// Bits the driver may write (SUD, POD, ICC, link power bits, ...).
const CMD_WRITABLE: u32 = CMD_ST | (1 << 1) | (1 << 2) | CMD_FRE | CMD_ATAPI | (0x7 << 25) | (0xF << 28);

const IS_DHRS: u32 = 1 << 0;
const IS_PSS: u32 = 1 << 1;
const IS_TFES: u32 = 1 << 30;

const FIS_REG_H2D: u8 = 0x27;
const FIS_REG_D2H: u8 = 0x34;
const FIS_PIO_SETUP: u8 = 0x5F;

/// Upper bound for one command's transfer (PRDT allows 4 MiB per entry).
const MAX_TRANSFER: usize = 32 << 20;

/// A command handed to a port's I/O thread.
struct SlotJob {
    slot: u32,
    header: u64,
    cmd: AtaCommand,
    acmd: [u8; 16],
    prdt: Vec<(u64, usize)>,
}

/// What the I/O thread reports back for a command slot.
struct SlotDone {
    slot: u32,
    status: u8,
    error: u8,
    lba: u64,
    count: u16,
    pio: bool,
    transferred: usize,
}

#[derive(Default)]
struct Port {
    drive: Option<Arc<Mutex<AtaDrive>>>,
    io: Option<IoQueue<SlotJob, SlotDone>>,
    /// Slots handed to the I/O thread and not completed yet (always 0 in
    /// a saved state: pausing drains the thread).
    busy: u32,
    clb: u64,
    fb: u64,
    is: u32,
    ie: u32,
    cmd: u32,
    tfd: u32,
    sig: u32,
    sctl: u32,
    serr: u32,
    sact: u32,
    ci: u32,
    /// Initial D2H FIS with the signature still has to be written.
    sig_fis_pending: bool,
}

impl Port {
    fn ssts(&self) -> u32 {
        if self.drive.is_some() && self.sctl & 0xF != 1 {
            0x123 // device present, gen 2, active
        } else {
            0
        }
    }

    /// Waits for the commands in flight and drops their completions (the
    /// port is being stopped or reset).
    fn abandon_commands(&mut self) {
        if let Some(io) = &self.io {
            io.wait_idle();
            io.take_done();
        }
        self.busy = 0;
    }

    /// COMRESET / power-on: device reports its signature again.
    fn reset_device(&mut self) {
        self.abandon_commands();
        match &self.drive {
            Some(d) => {
                self.sig = d.lock().unwrap().signature();
                self.tfd = STATUS_OK as u32;
                self.sig_fis_pending = true;
            }
            None => {
                self.sig = 0xFFFF_FFFF;
                self.tfd = 0x7F;
            }
        }
    }
}

pub struct Ahci {
    cfg: PciConfig,
    msi_cap: usize,
    mem: Arc<GuestMemory>,
    hv: Arc<dyn HvVm>,
    intx: IrqLine,
    ghc: u32,
    ports: Vec<Port>,
    msi_active: bool,
    intx_disabled: bool,
}

impl Ahci {
    /// `drives` are attached to ports 0, 1, ... in order.
    pub fn new(
        drives: Vec<AtaDrive>,
        mem: Arc<GuestMemory>,
        hv: Arc<dyn HvVm>,
        ioapic: Arc<Mutex<IoApic>>,
        gsi: u8,
    ) -> Self {
        assert!(drives.len() <= MAX_PORTS);
        let mut cfg = PciConfig::new(0x8086, 0x2922, 0x01_06_01, 0x02);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(ABAR, BarSpec { kind: BarKind::Mem32, size: ABAR_SIZE, prefetchable: false });
        let msi_cap = cfg.add_msi_capability();
        let mut ports: Vec<Port> = (0..MAX_PORTS).map(|_| Port::default()).collect();
        for (i, (port, drive)) in ports.iter_mut().zip(drives).enumerate() {
            if drive.kind() == DriveKind::Cdrom {
                port.cmd |= CMD_ATAPI;
            }
            let drive = Arc::new(Mutex::new(drive));
            let (d, mem) = (drive.clone(), mem.clone());
            let io = IoQueue::spawn(&format!("ahci-p{i}"), move |job: SlotJob| run_slot(&d, &mem, i, job));
            if let Some(l) = drive.lock().unwrap().limiter() {
                io.set_limiter(l.clone());
            }
            port.io = Some(io);
            port.drive = Some(drive);
        }
        for p in &mut ports {
            p.reset_device();
        }
        Ahci {
            cfg,
            msi_cap,
            mem,
            hv,
            intx: IrqLine::new(ioapic, gsi),
            ghc: GHC_AE,
            ports,
            msi_active: false,
            intx_disabled: false,
        }
    }

    fn ports_implemented(&self) -> u32 {
        (1 << MAX_PORTS) - 1
    }

    fn global_is(&self) -> u32 {
        self.ports
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is & p.ie != 0)
            .fold(0, |acc, (i, _)| acc | 1 << i)
    }

    /// Recomputes the interrupt output (INTx level or MSI edge).
    fn update_irq(&mut self) {
        let pending = if self.ghc & GHC_IE != 0 { self.global_is() } else { 0 };
        match self.cfg.msi_message(self.msi_cap) {
            Some((addr, data)) => {
                self.intx.set_level(false);
                if trace_enabled() {
                    eprintln!(
                        "[ahci] {:>9.3} irq msi {addr:#x}/{data:#x} pending {pending:#x} ghc {:#x}",
                        trace_clock(),
                        self.ghc
                    );
                }
                // Like QEMU's ICH9 model: every new event and every register
                // update that leaves interrupts pending sends a message.
                // Windows' storahci acknowledges one port per pass and
                // relies on being interrupted again for the others.
                if pending != 0 {
                    crate::virtio::deliver_msi(&*self.hv, addr, data);
                }
            }
            None => {
                let disabled = self.cfg.command() & (1 << 10) != 0;
                if trace_enabled() {
                    eprintln!("[ahci] {:>9.3} irq intx pending {pending:#x} disabled {disabled}", trace_clock());
                }
                self.intx.set_level(pending != 0 && !disabled)
            }
        }
    }

    fn raise(&mut self, port: usize, bits: u32) {
        self.ports[port].is |= bits;
        self.update_irq();
    }

    fn reset_hba(&mut self) {
        self.ghc = GHC_AE;
        for p in &mut self.ports {
            p.abandon_commands();
            let atapi = p.cmd & CMD_ATAPI;
            let (drive, io) = (p.drive.take(), p.io.take());
            *p = Port { drive, io, cmd: atapi, ..Port::default() };
            p.reset_device();
        }
        self.update_irq();
    }

    /// Lets the ports' I/O threads deliver completions into the shared
    /// controller.
    pub fn bind(dev: &Arc<Mutex<Ahci>>) {
        let ahci = dev.lock().unwrap();
        for (i, p) in ahci.ports.iter().enumerate() {
            if let Some(io) = &p.io {
                let weak = Arc::downgrade(dev);
                io.set_hook(move |block| blkio::deliver(&weak, block, |d| d.complete(i)));
            }
        }
    }

    /// Drains the drives' commands when the VM pauses.
    pub fn quiesce(&self) -> Vec<Arc<dyn Quiesce>> {
        self.ports.iter().filter_map(|p| p.io.as_ref().map(IoQueue::quiesce)).collect()
    }

    /// Reports finished commands of `port`: FIS, task file, `PxCI`, interrupt.
    fn complete(&mut self, port: usize) {
        let Some(io) = &self.ports[port].io else { return };
        let done = io.take_done();
        if done.is_empty() {
            return;
        }
        for d in done {
            let bit = 1 << d.slot;
            if self.ports[port].busy & bit == 0 {
                continue; // abandoned (port stopped or reset meanwhile)
            }
            let mut bits = IS_DHRS;
            if d.pio {
                let mut f = [0u8; 20];
                f[0] = FIS_PIO_SETUP;
                f[1] = 0x40 | 0x20; // interrupt, device to host
                f[2] = d.status;
                f[3] = d.error;
                f[15] = d.status;
                f[16..18].copy_from_slice(&(d.transferred.min(0xFFFF) as u16).to_le_bytes());
                self.write_fis(port, 0x20, &f);
                bits |= IS_PSS;
            }
            let fis = Self::d2h_fis(d.status, d.error, d.lba, d.count, true);
            self.write_fis(port, 0x40, &fis);
            let p = &mut self.ports[port];
            p.tfd = (d.error as u32) << 8 | d.status as u32;
            if d.status & STATUS_ERR != 0 {
                bits |= IS_TFES;
            }
            p.busy &= !bit;
            p.ci &= !bit;
            p.is |= bits;
        }
        self.update_irq();
    }

    /// Writes a FIS into the port's receive area (if FIS receive is on).
    fn write_fis(&self, port: usize, offset: u64, fis: &[u8]) {
        let p = &self.ports[port];
        if p.cmd & CMD_FRE != 0 && p.fb != 0 {
            let _ = self.mem.write(p.fb + offset, fis);
        }
    }

    fn d2h_fis(status: u8, error: u8, lba: u64, count: u16, interrupt: bool) -> [u8; 20] {
        let mut f = [0u8; 20];
        f[0] = FIS_REG_D2H;
        f[1] = if interrupt { 0x40 } else { 0 };
        f[2] = status;
        f[3] = error;
        f[4] = lba as u8;
        f[5] = (lba >> 8) as u8;
        f[6] = (lba >> 16) as u8;
        f[7] = 0xA0;
        f[8] = (lba >> 24) as u8;
        f[9] = (lba >> 32) as u8;
        f[10] = (lba >> 40) as u8;
        f[12] = count as u8;
        f[13] = (count >> 8) as u8;
        f
    }

    fn send_signature(&mut self, port: usize) {
        let p = &self.ports[port];
        if !p.sig_fis_pending || p.cmd & CMD_FRE == 0 || p.drive.is_none() {
            return;
        }
        let sig = p.sig;
        let fis = Self::d2h_fis(STATUS_OK, 1, (sig >> 8) as u64, (sig & 0xFF) as u16, false);
        self.write_fis(port, 0x40, &fis);
        self.ports[port].sig_fis_pending = false;
        self.raise(port, IS_DHRS);
    }

    /// Hands every newly issued slot to the I/O thread (lowest slot first).
    fn process_commands(&mut self, port: usize) {
        loop {
            let p = &self.ports[port];
            let pending = p.ci & !p.busy;
            if p.cmd & CMD_ST == 0 || pending == 0 {
                return;
            }
            let slot = pending.trailing_zeros();
            match self.prepare_slot(port, slot) {
                Some(job) => {
                    let p = &mut self.ports[port];
                    p.busy |= 1 << slot;
                    let io = p.io.as_ref().expect("port with a drive has an I/O thread");
                    // A lone command on an idle port runs right here.
                    if pending.count_ones() > 1 {
                        io.submit(job);
                    } else if io.run_or_submit(job) {
                        self.complete(port);
                    }
                }
                // Nothing to run (or done already): the slot is free again.
                None => self.ports[port].ci &= !(1 << slot),
            }
        }
    }

    /// Reads the command header, FIS and PRDT of `slot`. Returns the job for
    /// the I/O thread; `None` for malformed slots and device control FISes
    /// (handled here).
    fn prepare_slot(&mut self, port: usize, slot: u32) -> Option<SlotJob> {
        let mem = &self.mem;
        let header = self.ports[port].clb + slot as u64 * 32;
        let mut h = [0u8; 16];
        mem.read(header, &mut h).ok()?;
        let dw0 = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let prdtl = (dw0 >> 16) as usize;
        let ctba = u64::from_le_bytes(h[8..16].try_into().unwrap()) & !0x7F;
        let mut cfis = [0u8; 64];
        let mut acmd = [0u8; 16];
        if mem.read(ctba, &mut cfis).is_err() || mem.read(ctba + 0x40, &mut acmd).is_err() {
            return None;
        }
        let mut prdt = Vec::with_capacity(prdtl);
        for i in 0..prdtl {
            let mut e = [0u8; 16];
            if mem.read(ctba + 0x80 + i as u64 * 16, &mut e).is_err() {
                break;
            }
            let addr = u64::from_le_bytes(e[0..8].try_into().unwrap());
            let len = (u32::from_le_bytes(e[12..16].try_into().unwrap()) & 0x3F_FFFF) + 1;
            prdt.push((addr, len as usize));
        }

        if cfis[0] != FIS_REG_H2D {
            return None;
        }
        if cfis[1] & 0x80 == 0 {
            // Device control update: releasing SRST makes the device send
            // its signature again (software reset).
            if cfis[15] & 0x04 == 0 {
                self.ports[port].reset_device();
                self.send_signature(port);
            }
            return None;
        }
        self.ports[port].drive.as_ref()?;
        let cmd = AtaCommand {
            command: cfis[2],
            features: cfis[3] as u16 | (cfis[11] as u16) << 8,
            lba: cfis[4] as u64
                | (cfis[5] as u64) << 8
                | (cfis[6] as u64) << 16
                | (cfis[8] as u64) << 24
                | (cfis[9] as u64) << 32
                | (cfis[10] as u64) << 40,
            device: cfis[7],
            count: cfis[12] as u16 | (cfis[13] as u16) << 8,
        };
        Some(SlotJob { slot, header, cmd, acmd, prdt })
    }

    fn port_read(&self, port: usize, off: u64) -> u32 {
        let p = &self.ports[port];
        match off {
            0x00 => p.clb as u32,
            0x04 => (p.clb >> 32) as u32,
            0x08 => p.fb as u32,
            0x0C => (p.fb >> 32) as u32,
            0x10 => p.is,
            0x14 => p.ie,
            0x18 => {
                let mut c = p.cmd;
                if c & CMD_ST != 0 {
                    c |= CMD_CR;
                }
                if c & CMD_FRE != 0 {
                    c |= CMD_FR;
                }
                c
            }
            0x20 => p.tfd,
            0x24 => p.sig,
            0x28 => p.ssts(),
            0x2C => p.sctl,
            0x30 => p.serr,
            0x34 => p.sact,
            0x38 => p.ci,
            _ => 0,
        }
    }

    fn port_write(&mut self, port: usize, off: u64, v: u32) {
        if trace_enabled() && matches!(off, 0x2C) {
            eprintln!("[ahci] {:>9.3} p{port} write {off:#x} = {v:#x}", trace_clock());
        }
        let p = &mut self.ports[port];
        match off {
            0x00 => p.clb = (p.clb & !0xFFFF_FFFF) | (v & !0x3FF) as u64,
            0x04 => p.clb = (p.clb & 0xFFFF_FFFF) | (v as u64) << 32,
            0x08 => p.fb = (p.fb & !0xFFFF_FFFF) | (v & !0xFF) as u64,
            0x0C => p.fb = (p.fb & 0xFFFF_FFFF) | (v as u64) << 32,
            0x10 => {
                p.is &= !v;
                self.update_irq();
            }
            0x14 => {
                p.ie = v & 0xFDC0_00FF;
                self.update_irq();
            }
            0x18 => {
                let old = p.cmd;
                p.cmd = (p.cmd & !CMD_WRITABLE) | (v & CMD_WRITABLE);
                if v & CMD_CLO != 0 {
                    p.tfd &= !0x88; // clear BSY and DRQ
                }
                if old & CMD_ST != 0 && p.cmd & CMD_ST == 0 {
                    p.abandon_commands();
                    p.ci = 0;
                    p.sact = 0;
                }
                if old & CMD_FRE == 0 && p.cmd & CMD_FRE != 0 {
                    self.send_signature(port);
                }
                self.process_commands(port);
            }
            0x2C => {
                let old_det = p.sctl & 0xF;
                p.sctl = v;
                if old_det == 1 && v & 0xF != 1 {
                    // COMRESET finished: link up, device sends its signature.
                    p.reset_device();
                    p.serr |= 1 << 26; // DIAG.X: device presence changed
                    self.send_signature(port);
                } else if v & 0xF == 1 {
                    p.reset_device();
                }
            }
            0x30 => p.serr &= !v,
            0x34 => {
                if p.cmd & CMD_ST != 0 {
                    p.sact |= v;
                }
            }
            0x38 => {
                if p.cmd & CMD_ST != 0 {
                    p.ci |= v;
                    self.process_commands(port);
                }
            }
            _ => {}
        }
    }

    fn reg_read(&self, off: u64) -> u32 {
        match off {
            0x00 => CAP | (MAX_PORTS as u32 - 1),
            0x04 => self.ghc,
            0x08 => self.global_is(),
            0x0C => self.ports_implemented(),
            0x10 => 0x0001_0000, // AHCI 1.0
            o if o >= PORT_BASE && o < PORT_BASE + PORT_SIZE * MAX_PORTS as u64 => {
                let port = ((o - PORT_BASE) / PORT_SIZE) as usize;
                self.port_read(port, (o - PORT_BASE) % PORT_SIZE)
            }
            _ => 0,
        }
    }

    fn reg_write(&mut self, off: u64, v: u32) {
        match off {
            0x04 => {
                if v & GHC_HR != 0 {
                    self.reset_hba();
                } else {
                    self.ghc = GHC_AE | (v & GHC_IE);
                    self.update_irq();
                }
            }
            0x08 => {
                // IS mirrors the ports' pending interrupts; clearing PxIS clears it.
                self.update_irq();
            }
            o if o >= PORT_BASE && o < PORT_BASE + PORT_SIZE * MAX_PORTS as u64 => {
                let port = ((o - PORT_BASE) / PORT_SIZE) as usize;
                self.port_write(port, (o - PORT_BASE) % PORT_SIZE, v);
            }
            _ => {}
        }
    }
}

/// `VC_TRACE_AHCI` logs every command to stderr (debugging aid).
fn trace_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VC_TRACE_AHCI").is_some())
}

fn trace_clock() -> f64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_secs_f64()
}

/// Executes one command on the I/O thread of `port`: the drive does the
/// image I/O, the data moves through the PRDT, PRDBC is updated.
fn run_slot(drive: &Mutex<AtaDrive>, mem: &GuestMemory, port: usize, job: SlotJob) -> SlotDone {
    let SlotJob { slot, header, cmd, acmd, prdt } = job;
    let mut fetch = |len: usize| gather(mem, &prdt, len.min(MAX_TRANSFER));
    let result = drive.lock().unwrap().execute(&cmd, &acmd, &mut fetch);
    if trace_enabled() {
        eprintln!(
            "[ahci] {:>9.3} p{port} s{slot} cmd {:#04x} feat {:#x} lba {} cnt {} pkt {:02x?} -> st {:#x} err {:#x} len {} prd {}",
            trace_clock(),
            cmd.command,
            cmd.features,
            cmd.lba,
            cmd.count,
            &acmd[..if cmd.command == 0xA0 { 12 } else { 0 }],
            result.status,
            result.error,
            result.data.len(),
            prdt.iter().map(|e| e.1).sum::<usize>()
        );
    }
    let transferred = if result.data.is_empty() {
        // writes report the PRDT size they consumed
        if result.status & STATUS_ERR == 0 { prdt.iter().map(|e| e.1).sum::<usize>() } else { 0 }
    } else {
        scatter(mem, &prdt, &result.data)
    };
    let _ = mem.write_u32(header + 4, transferred as u32);
    SlotDone {
        slot,
        status: result.status,
        error: result.error,
        lba: result.lba,
        count: result.count,
        pio: result.pio,
        transferred,
    }
}

/// Collects `len` bytes from the PRDT buffers.
fn gather(mem: &GuestMemory, prdt: &[(u64, usize)], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut done = 0;
    for &(addr, n) in prdt {
        if done >= len {
            break;
        }
        let n = n.min(len - done);
        if mem.read(addr, &mut out[done..done + n]).is_err() {
            break;
        }
        done += n;
    }
    out
}

/// Copies `data` into the PRDT buffers; returns the bytes transferred.
fn scatter(mem: &GuestMemory, prdt: &[(u64, usize)], data: &[u8]) -> usize {
    let mut done = 0;
    for &(addr, n) in prdt {
        if done >= data.len() {
            break;
        }
        let n = n.min(data.len() - done);
        if mem.write(addr, &data[done..done + n]).is_err() {
            break;
        }
        done += n;
    }
    done
}

impl PciDevice for Ahci {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn save_state(&self) -> Value {
        let ports: Vec<Value> = self
            .ports
            .iter()
            .map(|p| {
                let mut s = save_fields!(p; clb, fb, is, ie, cmd, tfd, sig, sctl, serr, sact, ci, sig_fis_pending);
                s["drive"] = p.drive.as_ref().map_or(Value::Null, |d| d.lock().unwrap().save_state());
                s
            })
            .collect();
        let mut s = save_fields!(self; ghc, msi_active, intx_disabled);
        s["ports"] = json!(ports);
        pci::with_config(s, &self.cfg)
    }

    fn restore_state(&mut self, s: &Value) -> Result<()> {
        load_fields!(self, s; ghc, msi_active, intx_disabled);
        let ports: Vec<Value> = state::field(s, "ports")?;
        if ports.len() != self.ports.len() {
            bail!("invalid AHCI state");
        }
        for (p, ps) in self.ports.iter_mut().zip(&ports) {
            load_fields!(p, ps; clb, fb, is, ie, cmd, tfd, sig, sctl, serr, sact, ci, sig_fis_pending);
            match (&mut p.drive, &ps["drive"]) {
                (Some(d), v) if !v.is_null() => d.lock().unwrap().restore_state(v)?,
                (None, Value::Null) => {}
                _ => bail!("the VM state's SATA drives do not match the VM"),
            }
        }
        // Interrupt path as saved (no message on restore).
        self.cfg.restore(&s["config"])
    }

    fn config_changed(&mut self) {
        // MSI enable/disable or INTx disable switches the interrupt path.
        // Only a switch of the interrupt path re-evaluates the output, so
        // ordinary config accesses do not send messages.
        let msi = self.cfg.msi_message(self.msi_cap).is_some();
        let intx_disabled = self.cfg.command() & (1 << 10) != 0;
        if (msi, intx_disabled) != (self.msi_active, self.intx_disabled) {
            self.msi_active = msi;
            self.intx_disabled = intx_disabled;
            self.update_irq();
        }
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar != ABAR {
            return data.fill(0xFF);
        }
        let aligned = off & !3;
        let v = self.reg_read(aligned) as u64 | (self.reg_read(aligned + 4) as u64) << 32;
        write_le(data, v >> ((off & 3) * 8));
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar != ABAR {
            return;
        }
        let v = read_le(data);
        if data.len() == 8 {
            self.reg_write(off, v as u32);
            self.reg_write(off + 4, (v >> 32) as u32);
        } else {
            self.reg_write(off & !3, v as u32);
        }
    }
}
