//! PIIX3 IDE controller (PCI 8086:7010) in legacy mode: two channels at the
//! classic ports (0x1F0/0x3F6 on IRQ 14, 0x170/0x376 on IRQ 15) with PIO
//! and bus master DMA (BAR 4).
//!
//! This is the storage path for guests from before AHCI – Windows XP's
//! setup and `atapi.sys`/`pciide.sys`, BIOS boot loaders, old Linux. The ATA
//! and ATAPI commands themselves are shared with AHCI ([`crate::ata`]);
//! this module implements the task file protocol around them. Commands run
//! synchronously when issued (PIO) or when the bus master is started (DMA).
//!
//! A disk over its limits ([`crate::disklimit`]) has done the work, but the
//! channel stays busy (BSY, no interrupt, registers not writable) until the
//! budget covers it. A small thread ends that, so no vCPU waits; pausing the
//! VM ends it at once, so a saved state knows nothing of it.

use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ata::{AtaCommand, AtaDrive, Completion, DriveKind, STATUS_ERR};
use crate::blkio::Quiesce;
use crate::bus::{read_le, write_le, IrqLine, PioDevice};
use crate::memory::GuestMemory;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{self, load_fields, save_fields};

pub const PRIMARY_CMD: u16 = 0x1F0;
pub const PRIMARY_CTL: u16 = 0x3F6;
pub const SECONDARY_CMD: u16 = 0x170;
pub const SECONDARY_CTL: u16 = 0x376;
pub const PRIMARY_IRQ: u8 = 14;
pub const SECONDARY_IRQ: u8 = 15;

const BM_BAR: usize = 4;

const ST_BSY: u8 = 0x80;
const ST_DRDY: u8 = 0x40;
const ST_DSC: u8 = 0x10;
const ST_DRQ: u8 = 0x08;
const ST_ERR: u8 = 0x01;
const ST_READY: u8 = ST_DRDY | ST_DSC;
const ERR_ABRT: u8 = 0x04;

const CTL_NIEN: u8 = 0x02;
const CTL_SRST: u8 = 0x04;
const CTL_HOB: u8 = 0x80;

const BM_CMD_START: u8 = 0x01;
const BM_ST_ACTIVE: u8 = 0x01;
const BM_ST_ERROR: u8 = 0x02;
const BM_ST_INT: u8 = 0x04;

/// ATAPI interrupt reason (sector count register): command/data, direction.
const IREASON_COD: u8 = 0x01;
const IREASON_IO: u8 = 0x02;

const SECTOR: usize = 512;
/// Upper bound for one DMA transfer (the PRD table allows 512 × 64 KiB).
const MAX_DMA: usize = 32 << 20;

/// Data phase in progress on a channel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
enum Transfer {
    #[default]
    Idle,
    /// Device to host by PIO. `block` bytes per DRQ block (for ATAPI the
    /// byte count limit); `status`/`error` are reported after the last block.
    PioIn { data: Vec<u8>, pos: usize, block: usize, atapi: bool },
    /// Host to device by PIO (ATA writes): collects `total` bytes.
    PioOut { cmd: AtaCommand, data: Vec<u8>, total: usize, block: usize },
    /// The 12-byte ATAPI command packet is being written.
    Packet { cmd: AtaCommand, packet: Vec<u8> },
    /// A DMA command waits for the bus master to start.
    Dma { cmd: AtaCommand, packet: Vec<u8> },
}

#[derive(Default)]
struct Drive {
    ata: Option<AtaDrive>,
    status: u8,
    error: u8,
    /// Sectors per block of READ/WRITE MULTIPLE.
    multiple: u16,
}

/// Task file registers; writes reach both drives of a channel. The `hob_`
/// fields hold the previously written byte (48-bit LBA).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct TaskFile {
    feature: u8,
    nsector: u8,
    sector: u8,
    lcyl: u8,
    hcyl: u8,
    hob_feature: u8,
    hob_nsector: u8,
    hob_sector: u8,
    hob_lcyl: u8,
    hob_hcyl: u8,
    select: u8,
}

struct Channel {
    drives: [Drive; 2],
    tf: TaskFile,
    control: u8,
    irq_pending: bool,
    irq: IrqLine,
    xfer: Transfer,
    bm_cmd: u8,
    bm_status: u8,
    bm_prd: u32,
    /// The command is done, but the guest sees the channel busy until then
    /// (disk limits).
    held_until: Option<Instant>,
}

impl Channel {
    fn new(irq: IrqLine) -> Self {
        Channel {
            drives: [Drive::default(), Drive::default()],
            tf: TaskFile { select: 0xA0, ..Default::default() },
            control: 0,
            irq_pending: false,
            irq,
            xfer: Transfer::Idle,
            bm_cmd: 0,
            bm_status: 0,
            bm_prd: 0,
            held_until: None,
        }
    }

    /// Keeps the channel busy if the command that just ran put its disk over
    /// the limits. Returns whether it did.
    fn hold_if_over_limit(&mut self) -> bool {
        let cur = self.cur();
        let Some(l) = self.drives[cur].ata.as_ref().and_then(AtaDrive::limiter) else { return false };
        if !l.take_charged() {
            return false;
        }
        let debt = l.debt();
        if debt.is_zero() {
            return false;
        }
        let now = Instant::now();
        // A debt beyond what the clock can express: a year is as good.
        self.held_until = Some(now.checked_add(debt).unwrap_or(now + Duration::from_secs(365 * 86400)));
        self.update_irq();
        true
    }

    fn release(&mut self) {
        if self.held_until.take().is_some() {
            self.update_irq();
        }
    }

    fn cur(&self) -> usize {
        ((self.tf.select >> 4) & 1) as usize
    }

    fn is_empty(&self) -> bool {
        self.drives.iter().all(|d| d.ata.is_none())
    }

    fn update_irq(&self) {
        self.irq.set_level(self.irq_pending && self.control & CTL_NIEN == 0 && self.held_until.is_none());
    }

    fn raise(&mut self) {
        self.irq_pending = true;
        self.bm_status |= BM_ST_INT;
        self.update_irq();
    }

    fn lower(&mut self) {
        if self.irq_pending {
            self.irq_pending = false;
            self.update_irq();
        }
    }

    fn set_status(&mut self, status: u8, error: u8) {
        let d = &mut self.drives[self.cur()];
        d.status = status;
        d.error = error;
    }

    /// Power-on/reset register contents: the signature tells disks and
    /// ATAPI devices apart.
    fn reset(&mut self) {
        self.xfer = Transfer::Idle;
        self.tf = TaskFile { select: 0xA0, nsector: 1, sector: 1, ..Default::default() };
        for d in &mut self.drives {
            d.error = 1;
            d.multiple = 16;
            d.status = match d.ata.as_ref().map(AtaDrive::kind) {
                Some(DriveKind::Disk) => ST_READY,
                _ => 0,
            };
        }
        self.set_signature();
    }

    fn set_signature(&mut self) {
        let sig = self.drives[self.cur()].ata.as_ref().map_or(0, AtaDrive::signature);
        self.tf.nsector = sig as u8;
        self.tf.sector = (sig >> 8) as u8;
        self.tf.lcyl = (sig >> 16) as u8;
        self.tf.hcyl = (sig >> 24) as u8;
    }

    /// Command registers as an [`AtaCommand`]; CHS addresses are converted
    /// to LBA with the geometry IDENTIFY reports (16 heads, 63 sectors).
    fn command(&self, command: u8) -> AtaCommand {
        let tf = &self.tf;
        let mut cmd = AtaCommand {
            command,
            features: tf.feature as u16 | (tf.hob_feature as u16) << 8,
            count: tf.nsector as u16 | (tf.hob_nsector as u16) << 8,
            lba: tf.sector as u64
                | (tf.lcyl as u64) << 8
                | (tf.hcyl as u64) << 16
                | (tf.hob_sector as u64) << 24
                | (tf.hob_lcyl as u64) << 32
                | (tf.hob_hcyl as u64) << 40,
            device: tf.select,
        };
        if tf.select & 0x40 == 0 {
            let cyl = tf.lcyl as u64 | (tf.hcyl as u64) << 8;
            let head = (tf.select & 0x0F) as u64;
            let lba = (cyl * 16 + head) * 63 + (tf.sector as u64).saturating_sub(1);
            cmd.lba = lba & 0xFF_FFFF;
            cmd.device = 0x40 | ((lba >> 24) & 0x0F) as u8;
        }
        cmd
    }

    /// Writes register results (signatures, maximum addresses) back.
    fn store_result(&mut self, c: &Completion, ext: bool) {
        if c.lba == 0 && c.count == 0 {
            return;
        }
        self.tf.nsector = c.count as u8;
        self.tf.sector = c.lba as u8;
        self.tf.lcyl = (c.lba >> 8) as u8;
        self.tf.hcyl = (c.lba >> 16) as u8;
        if ext {
            self.tf.hob_nsector = (c.count >> 8) as u8;
            self.tf.hob_sector = (c.lba >> 24) as u8;
            self.tf.hob_lcyl = (c.lba >> 32) as u8;
            self.tf.hob_hcyl = (c.lba >> 40) as u8;
        } else if self.tf.select & 0x40 != 0 && c.lba > 0xFF_FFFF {
            self.tf.select = (self.tf.select & 0xF0) | ((c.lba >> 24) & 0x0F) as u8;
        }
    }

    fn finish(&mut self, c: &Completion, ext: bool) {
        self.store_result(c, ext);
        let status = if c.status & STATUS_ERR != 0 { ST_READY | ST_ERR } else { ST_READY };
        self.set_status(status, c.error);
        self.xfer = Transfer::Idle;
        self.raise();
    }

    fn execute(&mut self, command: u8) {
        let cur = self.cur();
        let Some(kind) = self.drives[cur].ata.as_ref().map(AtaDrive::kind) else { return };
        let cmd = self.command(command);
        let count28 = if cmd.count & 0xFF == 0 { 256 } else { (cmd.count & 0xFF) as usize };
        let count48 = if cmd.count == 0 { 65536 } else { cmd.count as usize };
        let multiple = self.drives[cur].multiple.max(1) as usize * SECTOR;
        self.xfer = Transfer::Idle;
        match (kind, command) {
            // EXECUTE DEVICE DIAGNOSTIC: both devices report their signature.
            (_, 0x90) => {
                self.reset();
                self.raise();
            }
            // DEVICE RESET (ATAPI): signature, no interrupt.
            (DriveKind::Cdrom, 0x08) => {
                self.set_signature();
                self.set_status(0, 1);
            }
            (DriveKind::Cdrom, 0xA0) => {
                self.tf.nsector = IREASON_COD;
                self.set_status(ST_READY | ST_DRQ, 0);
                self.xfer = Transfer::Packet { cmd, packet: Vec::with_capacity(12) };
            }
            // DMA reads and writes, DATA SET MANAGEMENT (TRIM ranges by DMA)
            (DriveKind::Disk, 0xC8 | 0xC9 | 0x25 | 0xCA | 0xCB | 0x35 | 0x06) => {
                // Runs once the bus master is started (see `IdePort`).
                self.set_status(ST_READY | ST_DRQ, 0);
                self.xfer = Transfer::Dma { cmd, packet: Vec::new() };
            }
            // PIO writes
            (DriveKind::Disk, 0x30 | 0x31 | 0x34 | 0xC5 | 0x39) => {
                let total = if matches!(command, 0x34 | 0x39) { count48 } else { count28 } * SECTOR;
                let block = if matches!(command, 0xC5 | 0x39) { multiple } else { SECTOR };
                self.set_status(ST_READY | ST_DRQ, 0);
                self.xfer = Transfer::PioOut { cmd, data: Vec::with_capacity(total), total, block };
            }
            (DriveKind::Disk, 0xC6) => {
                let n = cmd.count & 0xFF;
                if n == 0 || n > 16 || !n.is_power_of_two() {
                    self.set_status(ST_READY | ST_ERR, ERR_ABRT);
                } else {
                    self.drives[cur].multiple = n;
                    self.set_status(ST_READY, 0);
                }
                self.raise();
            }
            _ => {
                let Some(drive) = self.drives[cur].ata.as_mut() else { return };
                let c = drive.execute(&cmd, &[], &mut |n| vec![0; n]);
                let ext = matches!(command, 0x24 | 0x25 | 0x27 | 0x29 | 0x34 | 0x35 | 0x39);
                if c.data.is_empty() || c.status & STATUS_ERR != 0 {
                    self.finish(&c, ext);
                } else {
                    let block = if matches!(command, 0xC4 | 0x29) { multiple } else { SECTOR };
                    self.start_pio_in(c.data, block, false);
                }
            }
        }
    }

    /// Starts a PIO data-in phase with the first DRQ block.
    fn start_pio_in(&mut self, data: Vec<u8>, block: usize, atapi: bool) {
        self.xfer = Transfer::PioIn { data, pos: 0, block, atapi };
        self.next_pio_block();
    }

    /// Announces the next DRQ block (or completes the command).
    fn next_pio_block(&mut self) {
        let Transfer::PioIn { data, pos, block, atapi } = &self.xfer else { return };
        let (remaining, atapi) = (data.len() - *pos, *atapi);
        if remaining == 0 {
            self.xfer = Transfer::Idle;
            self.set_status(ST_READY, 0);
            if atapi {
                self.tf.nsector = IREASON_IO | IREASON_COD;
                self.raise();
            }
            return;
        }
        if atapi {
            let n = remaining.min(*block);
            self.tf.lcyl = n as u8;
            self.tf.hcyl = (n >> 8) as u8;
            self.tf.nsector = IREASON_IO;
        }
        self.set_status(ST_READY | ST_DRQ, 0);
        self.raise();
    }

    fn data_read(&mut self, out: &mut [u8]) {
        let Transfer::PioIn { data, pos, block, .. } = &mut self.xfer else {
            return out.fill(0);
        };
        // DRQ blocks start at multiples of `block` (for ATAPI the byte
        // count limit; the last block may be shorter).
        let block_end = ((*pos / *block + 1) * *block).min(data.len());
        let n = out.len().min(block_end - *pos);
        out[..n].copy_from_slice(&data[*pos..*pos + n]);
        out[n..].fill(0);
        *pos += n;
        if *pos == block_end {
            self.next_pio_block();
        }
    }

    fn data_write(&mut self, input: &[u8]) {
        match &mut self.xfer {
            Transfer::Packet { cmd, packet } => {
                packet.extend_from_slice(input);
                if packet.len() >= 12 {
                    let (cmd, packet) = (*cmd, packet[..12].to_vec());
                    self.run_packet(cmd, packet);
                }
            }
            Transfer::PioOut { cmd, data, total, block } => {
                let before = data.len();
                let n = input.len().min(*total - before);
                data.extend_from_slice(&input[..n]);
                let after = data.len();
                if after == *total {
                    let (cmd, data) = (*cmd, std::mem::take(data));
                    let cur = self.cur();
                    let Some(drive) = self.drives[cur].ata.as_mut() else { return };
                    let mut src = Some(data);
                    let c = drive.execute(&cmd, &[], &mut |len| {
                        let mut d = src.take().unwrap_or_default();
                        d.resize(len, 0);
                        d
                    });
                    self.finish(&c, matches!(cmd.command, 0x34 | 0x39));
                } else if before / *block != after / *block {
                    // Block written: interrupt, then DRQ for the next one.
                    self.set_status(ST_READY | ST_DRQ, 0);
                    self.raise();
                }
            }
            _ => {}
        }
    }

    fn run_packet(&mut self, cmd: AtaCommand, packet: Vec<u8>) {
        if cmd.features & 1 != 0 {
            self.set_status(ST_READY | ST_DRQ, 0);
            self.xfer = Transfer::Dma { cmd, packet };
            return;
        }
        let cur = self.cur();
        let Some(drive) = self.drives[cur].ata.as_mut() else { return };
        let c = drive.execute(&cmd, &packet, &mut |n| vec![0; n]);
        if c.status & STATUS_ERR != 0 || c.data.is_empty() {
            self.tf.nsector = IREASON_IO | IREASON_COD;
            let status = if c.status & STATUS_ERR != 0 { ST_READY | ST_ERR } else { ST_READY };
            self.set_status(status, c.error);
            self.xfer = Transfer::Idle;
            self.raise();
            return;
        }
        // Byte count limit: even, and 0 means "as much as possible".
        let mut limit = self.tf.lcyl as usize | (self.tf.hcyl as usize) << 8;
        if limit == 0 || limit == 0xFFFF {
            limit = 0xFFFE;
        }
        // A limit of 1 rounds down to 0, which would be a block size of 0.
        self.start_pio_in(c.data, (limit & !1).max(2), true);
    }

    fn write_control(&mut self, v: u8) {
        let srst_released = self.control & CTL_SRST != 0 && v & CTL_SRST == 0;
        if v & CTL_SRST != 0 {
            if self.held_until.take().is_some() {
                self.irq_pending = false; // of the command that is given up
            }
            self.xfer = Transfer::Idle;
            for d in &mut self.drives {
                if d.ata.is_some() {
                    d.status = ST_BSY;
                }
            }
        }
        self.control = v;
        if srst_released {
            self.reset();
        }
        self.update_irq();
    }

    fn read_register(&mut self, offset: u16, out: &mut [u8]) {
        if self.held_until.is_some() {
            // While BSY is set every command block register reads as status.
            out.fill(0);
            if offset != 0 {
                out[0] = self.status();
            }
            return;
        }
        if offset == 0 {
            return self.data_read(out);
        }
        out.fill(0);
        if self.is_empty() {
            return;
        }
        let hob = self.control & CTL_HOB != 0;
        let tf = &self.tf;
        out[0] = match offset {
            1 => {
                if hob {
                    tf.hob_feature
                } else {
                    self.drives[self.cur()].error
                }
            }
            2 => if hob { tf.hob_nsector } else { tf.nsector },
            3 => if hob { tf.hob_sector } else { tf.sector },
            4 => if hob { tf.hob_lcyl } else { tf.lcyl },
            5 => if hob { tf.hob_hcyl } else { tf.hcyl },
            6 => tf.select,
            _ => {
                let status = self.status();
                self.lower();
                status
            }
        };
    }

    /// What the status registers show.
    fn status(&self) -> u8 {
        let d = &self.drives[self.cur()];
        match (d.ata.is_some(), self.held_until.is_some()) {
            (_, true) => ST_BSY,
            (true, _) => d.status,
            _ => 0,
        }
    }

    fn write_register(&mut self, offset: u16, data: &[u8]) {
        if self.held_until.is_some() {
            return;
        }
        if offset == 0 {
            return self.data_write(data);
        }
        let v = data[0];
        // Writing a command block register clears HOB.
        self.control &= !CTL_HOB;
        let tf = &mut self.tf;
        match offset {
            1 => {
                tf.hob_feature = tf.feature;
                tf.feature = v;
            }
            2 => {
                tf.hob_nsector = tf.nsector;
                tf.nsector = v;
            }
            3 => {
                tf.hob_sector = tf.sector;
                tf.sector = v;
            }
            4 => {
                tf.hob_lcyl = tf.lcyl;
                tf.lcyl = v;
            }
            5 => {
                tf.hob_hcyl = tf.hcyl;
                tf.hcyl = v;
            }
            6 => tf.select = v | 0xA0,
            _ => {
                // A new command (also to an absent slave) clears the interrupt.
                self.lower();
                self.execute(v);
            }
        }
    }

    fn save(&self) -> Value {
        let drives: Vec<Value> = self
            .drives
            .iter()
            .map(|d| {
                let mut s = save_fields!(d; status, error, multiple);
                s["ata"] = d.ata.as_ref().map_or(Value::Null, AtaDrive::save_state);
                s
            })
            .collect();
        let mut s = save_fields!(self; tf, control, irq_pending, xfer, bm_cmd, bm_status, bm_prd);
        s["drives"] = json!(drives);
        s
    }

    fn restore(&mut self, s: &Value) -> Result<()> {
        load_fields!(self, s; tf, control, irq_pending, xfer, bm_cmd, bm_status, bm_prd);
        self.held_until = None;
        let drives: Vec<Value> = state::field(s, "drives")?;
        if drives.len() != 2 {
            bail!("invalid IDE state");
        }
        for (d, ds) in self.drives.iter_mut().zip(&drives) {
            load_fields!(d, ds; status, error, multiple);
            match (&mut d.ata, &ds["ata"]) {
                (Some(a), v) if !v.is_null() => a.restore_state(v)?,
                (None, Value::Null) => {}
                _ => bail!("the VM state's IDE drives do not match the VM"),
            }
        }
        self.update_irq();
        Ok(())
    }
}

pub struct Ide {
    cfg: PciConfig,
    mem: Arc<GuestMemory>,
    channels: [Channel; 2],
    /// Wakes the thread that ends held commands; only with limited disks.
    timer: Option<Arc<HoldTimer>>,
}

/// When the next held command is due.
#[derive(Default)]
struct HoldTimer {
    state: Mutex<(Option<Instant>, bool)>,
    changed: Condvar,
}

impl HoldTimer {
    fn wake_at(&self, due: Instant) {
        let mut s = self.state.lock().unwrap();
        s.0 = Some(s.0.map_or(due, |d| d.min(due)));
        self.changed.notify_one();
    }

    /// Waits for the next due time; false once the controller is gone.
    fn wait(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        loop {
            if s.1 {
                return false;
            }
            s = match s.0 {
                None => self.changed.wait(s).unwrap(),
                Some(due) => {
                    let left = due.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        s.0 = None;
                        return true;
                    }
                    self.changed.wait_timeout(s, left).unwrap().0
                }
            }
        }
    }
}

/// Ends held commands at once when the VM pauses.
struct IdeQuiesce(Weak<Mutex<Ide>>);

impl Quiesce for IdeQuiesce {
    fn drain(&self) {
        if let Some(ide) = self.0.upgrade() {
            ide.lock().unwrap().release(None);
        }
    }
}

impl Drop for Ide {
    fn drop(&mut self) {
        if let Some(t) = &self.timer {
            t.state.lock().unwrap().1 = true;
            t.changed.notify_all();
        }
    }
}

impl Ide {
    /// `drives`: primary master, primary slave, secondary master, secondary slave.
    pub fn new(drives: [Option<AtaDrive>; 4], mem: Arc<GuestMemory>, irqs: [IrqLine; 2]) -> Self {
        let mut cfg = PciConfig::new(0x8086, 0x7010, 0x01_01_80, 0x00);
        cfg.add_bar(BM_BAR, BarSpec { kind: BarKind::Io, size: 16, prefetchable: false });
        // IDETIM/SIDETIM/UDMA timing registers (decode enable, set by firmware)
        cfg.set_writable(0x40..0x50);
        let [p, s] = irqs;
        let mut channels = [Channel::new(p), Channel::new(s)];
        for (i, d) in drives.into_iter().enumerate() {
            channels[i / 2].drives[i % 2].ata = d;
        }
        for c in &mut channels {
            c.reset();
        }
        Ide { cfg, mem, channels, timer: None }
    }

    /// Starts the thread for disks with limits, if there are any. Returns
    /// what ends their waiting when the VM pauses.
    pub fn bind(dev: &Arc<Mutex<Ide>>) -> Option<Arc<dyn Quiesce>> {
        let mut ide = dev.lock().unwrap();
        let drives = ide.channels.iter().flat_map(|c| &c.drives);
        if !drives.filter_map(|d| d.ata.as_ref()).any(|a| a.limiter().is_some()) {
            return None;
        }
        let timer = Arc::new(HoldTimer::default());
        ide.timer = Some(timer.clone());
        let weak = Arc::downgrade(dev);
        std::thread::Builder::new()
            .name("ide-limit".into())
            .spawn(move || {
                while timer.wait() {
                    let Some(ide) = weak.upgrade() else { return };
                    ide.lock().unwrap().release(Some(Instant::now()));
                }
            })
            .expect("start disk limit thread");
        Some(Arc::new(IdeQuiesce(Arc::downgrade(dev))))
    }

    /// Shows the guest a busy channel while its disk is over the limits.
    fn apply_limit(&mut self, ch: usize) {
        let Some(timer) = &self.timer else { return };
        if self.channels[ch].hold_if_over_limit() {
            if let Some(due) = self.channels[ch].held_until {
                timer.wake_at(due);
            }
        }
    }

    /// Ends the holds that are due at `now`, or all of them.
    fn release(&mut self, now: Option<Instant>) {
        for c in &mut self.channels {
            match (c.held_until, now) {
                (Some(due), Some(now)) if due > now => {
                    if let Some(t) = &self.timer {
                        t.wake_at(due);
                    }
                }
                _ => c.release(),
            }
        }
    }

    /// Executes a pending DMA command once the bus master runs.
    fn run_dma(&mut self, ch: usize) {
        let c = &mut self.channels[ch];
        if c.bm_cmd & BM_CMD_START == 0 || self.cfg.command() & 0x04 == 0 {
            return;
        }
        let Transfer::Dma { cmd, packet } = std::mem::take(&mut c.xfer) else { return };
        c.bm_status |= BM_ST_ACTIVE;
        let prd = read_prd(&self.mem, c.bm_prd);
        let cur = c.cur();
        let Some(drive) = c.drives[cur].ata.as_mut() else { return };
        let mem = self.mem.clone();
        let result = drive.execute(&cmd, &packet, &mut |len| gather(&mem, &prd, len.min(MAX_DMA)));
        let capacity: usize = prd.iter().map(|e| e.1).sum();
        if !result.data.is_empty() {
            scatter(&mem, &prd, &result.data);
            if result.data.len() > capacity {
                c.bm_status |= BM_ST_ERROR;
            }
        }
        c.bm_status &= !BM_ST_ACTIVE;
        if cmd.command == 0xA0 {
            c.tf.nsector = IREASON_IO | IREASON_COD;
        }
        let ext = matches!(cmd.command, 0x25 | 0x35 | 0x06);
        c.finish(&result, ext);
    }

    fn bm_read(&self, offset: u64) -> u8 {
        let c = &self.channels[(offset >> 3) as usize & 1];
        match offset & 7 {
            0 => c.bm_cmd,
            // Held back: still running (the bits have the same place).
            2 if c.held_until.is_some() => (c.bm_status & !BM_ST_INT) | (c.bm_cmd & BM_CMD_START),
            2 => c.bm_status,
            o @ 4..=7 => (c.bm_prd >> ((o - 4) * 8)) as u8,
            _ => 0,
        }
    }

    fn bm_write(&mut self, offset: u64, v: u8) {
        let ch = (offset >> 3) as usize & 1;
        let c = &mut self.channels[ch];
        match offset & 7 {
            0 => {
                let start = v & BM_CMD_START != 0 && c.bm_cmd & BM_CMD_START == 0;
                if v & BM_CMD_START == 0 {
                    c.bm_status &= !BM_ST_ACTIVE;
                }
                c.bm_cmd = v & 0x09;
                if start {
                    self.run_dma(ch);
                    self.apply_limit(ch);
                }
            }
            2 => {
                // An interrupt the guest cannot see yet is not acknowledged.
                let v = if c.held_until.is_some() { v & !BM_ST_INT } else { v };
                c.bm_status = (c.bm_status & !(v & (BM_ST_ERROR | BM_ST_INT)) & !0x60) | (v & 0x60);
            }
            o @ 4..=7 => {
                let shift = (o - 4) * 8;
                c.bm_prd = (c.bm_prd & !(0xFF << shift)) | (v as u32) << shift;
                c.bm_prd &= !3;
            }
            _ => {}
        }
    }
}

/// Physical region descriptors: (address, byte count) until end of table.
fn read_prd(mem: &GuestMemory, table: u32) -> Vec<(u64, usize)> {
    let mut out = Vec::new();
    for i in 0..512u64 {
        let Ok(e) = mem.read_u64(table as u64 + i * 8) else { break };
        let addr = e as u32 as u64;
        let len = match (e >> 32) as u16 {
            0 => 0x1_0000,
            n => n as usize & !1,
        };
        out.push((addr, len));
        if e >> 63 != 0 {
            break;
        }
    }
    out
}

fn gather(mem: &GuestMemory, prd: &[(u64, usize)], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut done = 0;
    for &(addr, n) in prd {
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

fn scatter(mem: &GuestMemory, prd: &[(u64, usize)], data: &[u8]) {
    let mut done = 0;
    for &(addr, n) in prd {
        if done >= data.len() {
            break;
        }
        let n = n.min(data.len() - done);
        if mem.write(addr, &data[done..done + n]).is_err() {
            break;
        }
        done += n;
    }
}

impl PciDevice for Ide {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn save_state(&self) -> Value {
        let channels: Vec<Value> = self.channels.iter().map(Channel::save).collect();
        pci::with_config(json!({ "channels": channels }), &self.cfg)
    }

    fn restore_state(&mut self, s: &Value) -> Result<()> {
        let channels: Vec<Value> = state::field(s, "channels")?;
        if channels.len() != 2 {
            bail!("invalid IDE state");
        }
        for (c, cs) in self.channels.iter_mut().zip(&channels) {
            c.restore(cs)?;
        }
        self.cfg.restore(&s["config"])
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        if bar != BM_BAR {
            return data.fill(0xFF);
        }
        let mut v = 0u64;
        for i in 0..data.len() {
            v |= (self.bm_read(offset + i as u64) as u64) << (i * 8);
        }
        write_le(data, v);
    }

    fn bar_write(&mut self, bar: usize, offset: u64, data: &[u8]) {
        if bar != BM_BAR {
            return;
        }
        let v = read_le(data);
        for i in 0..data.len() {
            self.bm_write(offset + i as u64, (v >> (i * 8)) as u8);
        }
    }
}

/// The fixed legacy I/O ranges of one channel (command or control block).
pub struct IdePort {
    ide: Arc<Mutex<Ide>>,
    channel: usize,
    control: bool,
}

impl IdePort {
    pub fn new(ide: Arc<Mutex<Ide>>, channel: usize, control: bool) -> Self {
        IdePort { ide, channel, control }
    }
}

impl PioDevice for IdePort {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        let mut ide = self.ide.lock().unwrap();
        let c = &mut ide.channels[self.channel];
        if self.control {
            // Alternate status: no interrupt acknowledge.
            data.fill(0);
            if !c.is_empty() {
                data[0] = c.status();
            }
        } else {
            c.read_register(offset, data);
        }
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        let mut ide = self.ide.lock().unwrap();
        let channel = self.channel;
        let c = &mut ide.channels[channel];
        if self.control {
            c.write_control(data[0]);
        } else {
            c.write_register(offset, data);
            // A DMA command issued after the bus master was started runs now.
            if matches!(c.xfer, Transfer::Dma { .. }) && c.bm_cmd & BM_CMD_START != 0 {
                ide.run_dma(channel);
            }
            ide.apply_limit(channel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::ioapic::IoApic;

    struct Mem(Vec<u8>);
    impl vc_disk::DiskImage for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.0[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            self.0[offset as usize..offset as usize + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
        fn is_read_only(&self) -> bool {
            false
        }
    }

    fn channel(kind: DriveKind, image: Vec<u8>) -> Channel {
        let ioapic = Arc::new(Mutex::new(IoApic::new(Arc::new(crate::hv::NullVm), 1)));
        let mut c = Channel::new(IrqLine::isa(ioapic, None, PRIMARY_IRQ));
        c.drives[0].ata = Some(AtaDrive::new(kind, Box::new(Mem(image)), "T".into()));
        c.reset();
        c
    }

    fn read_words(c: &mut Channel, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..n {
            let mut w = [0u8; 2];
            c.read_register(0, &mut w);
            out.extend_from_slice(&w);
        }
        out
    }

    #[test]
    fn pio_read_write_sectors() {
        let mut c = channel(DriveKind::Disk, vec![0; 64 * 512]);
        // WRITE SECTORS, LBA 5, 2 sectors
        for (o, v) in [(2, 2), (3, 5), (4, 0), (5, 0), (6, 0xE0), (7, 0x30)] {
            c.write_register(o, &[v]);
        }
        for i in 0..256u16 {
            c.write_register(0, &i.to_le_bytes());
        }
        assert!(c.irq_pending, "interrupt after the first block");
        let mut st = [0];
        c.read_register(7, &mut st);
        assert_eq!(st[0] & ST_DRQ, ST_DRQ);
        for _ in 0..256 {
            c.write_register(0, &[0xAB, 0xCD]);
        }
        c.read_register(7, &mut st);
        assert_eq!(st[0], ST_READY);
        // READ SECTORS back
        for (o, v) in [(2, 2), (3, 5), (7, 0x20)] {
            c.write_register(o, &[v]);
        }
        let data = read_words(&mut c, 512);
        assert_eq!(&data[0..4], &[0, 0, 1, 0]);
        assert_eq!(&data[512..516], &[0xAB, 0xCD, 0xAB, 0xCD]);
        c.read_register(7, &mut st);
        assert_eq!(st[0], ST_READY);
    }

    /// An IDE controller whose disk may do 10 operations per second.
    fn limited_ide() -> (Arc<Mutex<Ide>>, IdePort, IdePort, Arc<dyn Quiesce>) {
        let limiter = crate::disklimit::Limiter::new(crate::disklimit::DiskLimits { bytes_per_sec: 0, iops: 10 });
        let disk = AtaDrive::new(DriveKind::Disk, Box::new(Mem(vec![3; 64 * 512])), "T".into()).with_limiter(limiter);
        let ioapic = Arc::new(Mutex::new(IoApic::new(Arc::new(crate::hv::NullVm), 1)));
        let irqs = [IrqLine::isa(ioapic.clone(), None, PRIMARY_IRQ), IrqLine::isa(ioapic, None, SECONDARY_IRQ)];
        let mem = Arc::new(GuestMemory::new(&[(0, 1 << 20)]).unwrap());
        let ide = Arc::new(Mutex::new(Ide::new([Some(disk), None, None, None], mem, irqs)));
        let quiesce = Ide::bind(&ide).unwrap();
        (ide.clone(), IdePort::new(ide.clone(), 0, false), IdePort::new(ide, 0, true), quiesce)
    }

    fn read_sector(cmd: &mut IdePort) {
        for (o, v) in [(2, 1), (3, 5), (4, 0), (5, 0), (6, 0xE0), (7, 0x20)] {
            cmd.pio_write(o, &[v]);
        }
    }

    #[test]
    fn a_limited_disk_shows_busy_until_its_budget_allows() {
        let (ide, mut cmd, mut ctl, quiesce) = limited_ide();
        let mut st = [0u8];
        let mut fetch = |cmd: &mut IdePort| {
            let mut w = [0u8; 2];
            for _ in 0..256 {
                cmd.pio_read(0, &mut w);
            }
            w
        };
        // Use up the burst, then every command is held back.
        for _ in 0..3 {
            read_sector(&mut cmd);
            quiesce.drain();
            assert_eq!(fetch(&mut cmd), [3, 3]);
        }
        let start = Instant::now();
        read_sector(&mut cmd);
        assert!(start.elapsed() < Duration::from_millis(50), "the vCPU does not wait");
        ctl.pio_read(0, &mut st);
        assert_eq!(st[0], ST_BSY);
        // Nothing the guest does in the meantime disturbs the command.
        cmd.pio_write(2, &[9]);
        cmd.pio_write(7, &[0xEC]);
        assert_eq!(fetch(&mut cmd), [0, 0]);
        cmd.pio_read(7, &mut st);
        assert_eq!(st[0], ST_BSY);
        // The thread ends it by itself.
        while st[0] & ST_BSY != 0 {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
            ctl.pio_read(0, &mut st);
        }
        assert!(start.elapsed() > Duration::from_millis(100));
        assert_eq!(st[0], ST_READY | ST_DRQ);
        assert!(ide.lock().unwrap().channels[0].irq_pending);
        assert_eq!(fetch(&mut cmd), [3, 3]);

        // A software reset gives a held command up.
        read_sector(&mut cmd);
        ctl.pio_read(0, &mut st);
        assert_eq!(st[0], ST_BSY);
        ctl.pio_write(0, &[CTL_SRST]);
        ctl.pio_write(0, &[0]);
        ctl.pio_read(0, &mut st);
        assert_eq!(st[0], ST_READY);
        assert!(!ide.lock().unwrap().channels[0].irq_pending);

        // A saved state holds the finished command.
        read_sector(&mut cmd);
        quiesce.drain();
        let state = ide.lock().unwrap().save_state();
        let (ide2, mut cmd2, mut ctl2, _q) = limited_ide();
        ide2.lock().unwrap().restore_state(&state).unwrap();
        ctl2.pio_read(0, &mut st);
        assert_eq!(st[0], ST_READY | ST_DRQ);
        assert_eq!(fetch(&mut cmd2), [3, 3]);
    }

    #[test]
    fn atapi_packet_pio() {
        let mut c = channel(DriveKind::Cdrom, vec![7; 4 * 2048]);
        assert_eq!((c.tf.lcyl, c.tf.hcyl), (0x14, 0xEB));
        // PACKET with byte count limit 2048: READ(10) LBA 1, 2 blocks
        for (o, v) in [(1, 0), (4, 0x00), (5, 0x08), (7, 0xA0)] {
            c.write_register(o, &[v]);
        }
        assert_eq!(c.tf.nsector, IREASON_COD);
        for w in [[0x28, 0], [0, 0], [0, 1], [0, 0], [2, 0], [0, 0]] {
            c.write_register(0, &w);
        }
        assert_eq!(c.tf.nsector, IREASON_IO);
        assert_eq!((c.tf.lcyl, c.tf.hcyl), (0x00, 0x08));
        let first = read_words(&mut c, 1024);
        assert!(first.iter().all(|&b| b == 7));
        assert_eq!(c.tf.nsector, IREASON_IO, "second block announced");
        read_words(&mut c, 1024);
        assert_eq!(c.tf.nsector, IREASON_IO | IREASON_COD);
        let mut st = [0];
        c.read_register(7, &mut st);
        assert_eq!(st[0], ST_READY);
    }

    /// A byte count limit of 1 (odd: rounded down to 0) must not divide by zero.
    #[test]
    fn atapi_byte_count_limit_of_one() {
        let mut c = channel(DriveKind::Cdrom, vec![7; 4 * 2048]);
        for (o, v) in [(1, 0), (4, 0x01), (5, 0x00), (7, 0xA0)] {
            c.write_register(o, &[v]);
        }
        for w in [[0x28, 0], [0, 0], [0, 1], [0, 0], [1, 0], [0, 0]] {
            c.write_register(0, &w);
        }
        let mut word = [0u8; 2];
        for _ in 0..8 {
            c.read_register(0, &mut word);
        }
        assert_eq!(word, [7, 7]);
    }
}
