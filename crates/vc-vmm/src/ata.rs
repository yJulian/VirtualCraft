//! ATA disks and ATAPI CD/DVD drives, independent of the transport (AHCI).
//!
//! Disks implement the 28/48-bit LBA read/write, flush, identify and DATA
//! SET MANAGEMENT (TRIM; trimmed sectors read as zeros) commands (no NCQ). CD/DVD drives speak MMC over `PACKET` with
//! the commands OVMF, Linux and Windows' `cdrom.sys` issue for a read-only
//! data disc (ISO image, 2048-byte sectors).

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vc_disk::DiskImage;

use crate::disklimit::{LimitedDisk, Limiter};
use crate::state::{load_fields, save_fields};

pub const STATUS_ERR: u8 = 0x01;
pub const STATUS_DSC: u8 = 0x10;
pub const STATUS_DRDY: u8 = 0x40;
pub const STATUS_OK: u8 = STATUS_DRDY | STATUS_DSC;
const ERROR_ABRT: u8 = 0x04;

const SECTOR: u64 = 512;
const CD_SECTOR: u64 = 2048;
/// DATA SET MANAGEMENT: 512-byte blocks of range entries per command.
const TRIM_MAX_BLOCKS: usize = 8;

/// ATA signatures (LBA high/mid/low, count) after reset.
pub const SIG_ATA: u32 = 0x0000_0101;
pub const SIG_ATAPI: u32 = 0xEB14_0101;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveKind {
    Disk,
    Cdrom,
}

/// Register contents of a host-to-device command.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct AtaCommand {
    pub command: u8,
    pub features: u16,
    pub count: u16,
    pub lba: u64,
    pub device: u8,
}

/// Outcome of a command, reported back through the D2H register FIS.
#[derive(Debug, Default)]
pub struct Completion {
    pub status: u8,
    pub error: u8,
    /// Data for the host (device-to-host transfer).
    pub data: Vec<u8>,
    /// PIO protocol (as opposed to DMA) – the transport reports a PIO setup FIS.
    pub pio: bool,
    /// Register values to return (LBA, count), e.g. a signature.
    pub lba: u64,
    pub count: u16,
}

impl Completion {
    fn ok() -> Self {
        Completion { status: STATUS_OK, ..Default::default() }
    }

    fn data(data: Vec<u8>, pio: bool) -> Self {
        Completion { status: STATUS_OK, data, pio, ..Default::default() }
    }

    fn abort() -> Self {
        Completion { status: STATUS_OK | STATUS_ERR, error: ERROR_ABRT, ..Default::default() }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Sense {
    key: u8,
    asc: u8,
    ascq: u8,
}

const SENSE_ILLEGAL_REQUEST: u8 = 0x05;
const ASC_INVALID_OPCODE: u8 = 0x20;
const ASC_LBA_OUT_OF_RANGE: u8 = 0x21;
const ASC_INVALID_FIELD: u8 = 0x24;
const SENSE_MEDIUM_ERROR: u8 = 0x03;
const ASC_READ_ERROR: u8 = 0x11;

const SENSE_NOT_READY: u8 = 0x02;
const SENSE_UNIT_ATTENTION: u8 = 0x06;
const ASC_NO_MEDIUM: u8 = 0x3A;
const ASC_MEDIA_CHANGED: u8 = 0x28;

/// What the host wants the drive to hold next: `Some(None)` is "eject".
/// The drive applies it before its next command, so the swap never races
/// with a transfer in flight.
pub type MediaSlot = Arc<Mutex<Option<Option<Box<dyn DiskImage>>>>>;

/// Stands in for the medium while the tray is empty.
struct NoMedia;

impl DiskImage for NoMedia {
    fn size(&self) -> u64 {
        0
    }
    fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<()> {
        anyhow::bail!("no medium")
    }
    fn write_at(&mut self, _: u64, _: &[u8]) -> Result<()> {
        anyhow::bail!("no medium")
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        true
    }
}

pub struct AtaDrive {
    kind: DriveKind,
    image: Box<dyn DiskImage>,
    serial: String,
    model: String,
    sense: Sense,
    /// "New media" is reported once via GET EVENT STATUS NOTIFICATION.
    media_event_pending: bool,
    /// ATAPI: a medium is in the drive.
    present: bool,
    /// "Medium removed" is reported once via GET EVENT STATUS NOTIFICATION.
    removal_pending: bool,
    /// The next command (other than INQUIRY/REQUEST SENSE/GESN) fails with
    /// UNIT ATTENTION "medium may have changed".
    unit_attention: bool,
    media: MediaSlot,
    limiter: Option<Arc<Limiter>>,
}

/// Reads `len` bytes the host transfers for a write command.
pub type FetchData<'a> = &'a mut dyn FnMut(usize) -> Vec<u8>;

impl AtaDrive {
    pub fn new(kind: DriveKind, image: Box<dyn DiskImage>, serial: String) -> Self {
        let model = match kind {
            DriveKind::Disk => "VirtualCraft SATA Disk",
            DriveKind::Cdrom => "VirtualCraft DVD-ROM",
        };
        AtaDrive {
            kind,
            image,
            serial,
            model: model.into(),
            sense: Sense::default(),
            media_event_pending: true,
            present: true,
            removal_pending: false,
            unit_attention: false,
            media: Arc::new(Mutex::new(None)),
            limiter: None,
        }
    }

    /// Limits of a hard disk; the controller holds its completions back.
    pub fn with_limiter(mut self, limiter: Option<Arc<Limiter>>) -> Self {
        if let Some(l) = &limiter {
            self.image = LimitedDisk::wrap(self.image, l.clone());
        }
        self.limiter = limiter;
        self
    }

    pub fn limiter(&self) -> Option<&Arc<Limiter>> {
        self.limiter.as_ref()
    }

    /// Where the host hands in a new medium (or an eject) at runtime.
    pub fn media_slot(&self) -> MediaSlot {
        self.media.clone()
    }

    fn apply_media_change(&mut self) {
        let Some(new) = self.media.lock().unwrap().take() else { return };
        match new {
            Some(image) => {
                self.image = image;
                self.present = true;
                self.media_event_pending = true;
                self.removal_pending = false;
                self.unit_attention = true;
            }
            None => self.eject(),
        }
    }

    fn eject(&mut self) {
        if self.present {
            self.image = Box::new(NoMedia);
            self.present = false;
            self.removal_pending = true;
            self.media_event_pending = false;
        }
    }

    /// Drive state for snapshots (the medium itself is the disk image).
    pub fn save_state(&self) -> Value {
        save_fields!(self; sense, media_event_pending)
    }

    pub fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; sense, media_event_pending);
        Ok(())
    }

    pub fn kind(&self) -> DriveKind {
        self.kind
    }

    pub fn signature(&self) -> u32 {
        match self.kind {
            DriveKind::Disk => SIG_ATA,
            DriveKind::Cdrom => SIG_ATAPI,
        }
    }

    fn sectors(&self) -> u64 {
        self.image.size() / SECTOR
    }

    fn cd_sectors(&self) -> u64 {
        self.image.size().div_ceil(CD_SECTOR)
    }

    /// Executes an ATA command. `packet` is the ATAPI command block.
    pub fn execute(&mut self, cmd: &AtaCommand, packet: &[u8], fetch: FetchData) -> Completion {
        match self.kind {
            DriveKind::Disk => self.disk_command(cmd, fetch),
            DriveKind::Cdrom => self.atapi_command(cmd, packet, fetch),
        }
    }

    // -----------------------------------------------------------------
    // ATA disk
    // -----------------------------------------------------------------

    fn disk_command(&mut self, cmd: &AtaCommand, fetch: FetchData) -> Completion {
        let lba28 = || (cmd.lba & 0xFF_FFFF) | ((cmd.device as u64 & 0x0F) << 24);
        let count28 = || if cmd.count & 0xFF == 0 { 256 } else { (cmd.count & 0xFF) as u64 };
        let count48 = || if cmd.count == 0 { 65536 } else { cmd.count as u64 };
        match cmd.command {
            0xEC => Completion::data(self.identify_disk(), true),
            // READ DMA EXT, READ SECTORS EXT, READ MULTIPLE EXT
            0x25 | 0x24 | 0x29 => self.disk_read(cmd.lba & 0xFFFF_FFFF_FFFF, count48(), cmd.command != 0x25),
            // READ DMA, READ SECTORS (with/without retry), READ MULTIPLE
            0xC8 | 0xC9 | 0x20 | 0x21 | 0xC4 => self.disk_read(lba28(), count28(), !matches!(cmd.command, 0xC8 | 0xC9)),
            0x35 | 0x34 | 0x39 => self.disk_write(cmd.lba & 0xFFFF_FFFF_FFFF, count48(), cmd.command != 0x35, fetch),
            0xCA | 0xCB | 0x30 | 0x31 | 0xC5 => {
                self.disk_write(lba28(), count28(), !matches!(cmd.command, 0xCA | 0xCB), fetch)
            }
            0x06 => self.disk_trim(cmd, fetch),
            0xE7 | 0xEA => {
                if self.image.is_read_only() || self.image.flush().is_ok() {
                    Completion::ok()
                } else {
                    Completion::abort()
                }
            }
            // READ NATIVE MAX ADDRESS (EXT)
            0x27 | 0xF8 => {
                let max = self.sectors().saturating_sub(1);
                Completion {
                    lba: if cmd.command == 0xF8 { max.min(0x0FFF_FFFF) } else { max },
                    ..Completion::ok()
                }
            }
            // CHECK POWER MODE: active/idle
            0xE5 => Completion { count: 0xFF, ..Completion::ok() },
            // READ VERIFY, SET FEATURES, SET MULTIPLE, INITIALIZE DEVICE
            // PARAMETERS, power management, SECURITY FREEZE LOCK, NOP-ish
            0x40 | 0x41 | 0x42 | 0xEF | 0xC6 | 0x91 | 0xE0..=0xE3 | 0xE6 | 0xF5 | 0x10..=0x1F => Completion::ok(),
            // DEVICE RESET (ATAPI only), PACKET, IDENTIFY PACKET, NCQ, SMART, logs
            _ => Completion::abort(),
        }
    }

    fn disk_read(&mut self, lba: u64, count: u64, pio: bool) -> Completion {
        if lba + count > self.sectors() {
            return Completion::abort();
        }
        let mut buf = vec![0u8; (count * SECTOR) as usize];
        match self.image.read_at(lba * SECTOR, &mut buf) {
            Ok(()) => Completion::data(buf, pio),
            Err(_) => Completion::abort(),
        }
    }

    fn disk_write(&mut self, lba: u64, count: u64, pio: bool, fetch: FetchData) -> Completion {
        if lba + count > self.sectors() || self.image.is_read_only() {
            return Completion::abort();
        }
        let data = fetch((count * SECTOR) as usize);
        let res = self.image.write_at(lba * SECTOR, &data);
        Completion {
            pio,
            ..if res.is_ok() { Completion::ok() } else { Completion::abort() }
        }
    }

    /// DATA SET MANAGEMENT with TRIM: `count` 512-byte blocks of 8-byte
    /// range entries (48-bit LBA, 16-bit length; length 0 = unused entry).
    fn disk_trim(&mut self, cmd: &AtaCommand, fetch: FetchData) -> Completion {
        let blocks = cmd.count as usize;
        if cmd.features & 1 == 0 || blocks == 0 || blocks > TRIM_MAX_BLOCKS || self.image.is_read_only() {
            return Completion::abort();
        }
        let list = fetch(blocks * SECTOR as usize);
        let mut ranges = Vec::new();
        for e in list.chunks_exact(8) {
            let e = u64::from_le_bytes(e.try_into().unwrap());
            let (lba, len) = (e & 0xFFFF_FFFF_FFFF, e >> 48);
            if len == 0 {
                continue;
            }
            if lba + len > self.sectors() {
                return Completion::abort();
            }
            ranges.push((lba, len));
        }
        // Neighbouring entries (Linux sends 64 KiB-sector pieces) in one go.
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (lba, len) in ranges {
            match merged.last_mut() {
                Some((l, n)) if *l + *n >= lba => *n = (*n).max(lba + len - *l),
                _ => merged.push((lba, len)),
            }
        }
        for (lba, len) in merged {
            if self.image.discard(lba * SECTOR, len * SECTOR).is_err() {
                return Completion::abort();
            }
        }
        Completion::ok()
    }

    fn identify_disk(&self) -> Vec<u8> {
        let mut w = [0u16; 256];
        let sectors = self.sectors();
        let cyls = (sectors / (16 * 63)).clamp(1, 16383) as u16;
        w[0] = 0x0040; // fixed device
        w[1] = cyls;
        w[3] = 16;
        w[6] = 63;
        ata_string(&mut w[10..20], &self.serial);
        ata_string(&mut w[23..27], "1.0");
        ata_string(&mut w[27..47], &self.model);
        w[47] = 0x8010; // READ/WRITE MULTIPLE: up to 16 sectors
        w[49] = 0x0300; // LBA + DMA
        w[50] = 0x4000;
        w[53] = 0x0006; // words 64-70 and 88 valid
        w[54] = cyls;
        w[55] = 16;
        w[56] = 63;
        let chs = cyls as u32 * 16 * 63;
        w[57] = chs as u16;
        w[58] = (chs >> 16) as u16;
        w[59] = 0x0110; // multiple setting valid, 16 sectors
        let lba28 = sectors.min(0x0FFF_FFFF) as u32;
        w[60] = lba28 as u16;
        w[61] = (lba28 >> 16) as u16;
        w[63] = 0x0407; // multiword DMA 0-2 supported, mode 2 selected
        w[64] = 0x0003; // PIO 3 and 4
        w[65..69].fill(120);
        w[76] = 0x0006; // SATA gen 1 and 2
        w[80] = 0x01F0; // ATA/ATAPI-4 .. ATA8-ACS
        w[81] = 0x0028;
        w[82] = 0x4020; // NOP, write cache
        w[83] = 0x7400; // FLUSH CACHE (EXT), 48-bit LBA
        w[84] = 0x4000;
        w[85] = 0x4020;
        w[86] = 0x3400;
        w[87] = 0x4000;
        w[88] = 0x203F; // UDMA 0-5 supported, UDMA 5 selected
        for (i, word) in w[100..104].iter_mut().enumerate() {
            *word = (sectors >> (16 * i)) as u16;
        }
        w[106] = 0x4000; // one logical sector per physical sector
        if !self.image.is_read_only() {
            w[69] = (1 << 14) | (1 << 5); // deterministic read after TRIM: zeros
            w[105] = TRIM_MAX_BLOCKS as u16; // range list blocks per command
            w[169] = 0x0001; // DATA SET MANAGEMENT / TRIM
        }
        w[217] = 0x0001; // non-rotating medium
        finish_identify(&mut w)
    }

    // -----------------------------------------------------------------
    // ATAPI CD/DVD
    // -----------------------------------------------------------------

    fn atapi_command(&mut self, cmd: &AtaCommand, packet: &[u8], fetch: FetchData) -> Completion {
        self.apply_media_change();
        match cmd.command {
            0xA1 => Completion::data(self.identify_packet(), true),
            0xA0 => {
                let dma = cmd.features & 1 != 0;
                let mut c = self.scsi_command(packet, fetch);
                c.pio = !dma;
                c
            }
            // DEVICE RESET
            0x08 => Completion {
                lba: (SIG_ATAPI >> 8) as u64,
                count: 1,
                status: 0,
                ..Completion::ok()
            },
            0xEF | 0xE0..=0xE3 | 0xE6 | 0x00 => Completion::ok(),
            0xE5 => Completion { count: 0xFF, ..Completion::ok() },
            // IDENTIFY DEVICE and everything else: abort with the ATAPI
            // signature in the registers, so drivers know what we are.
            _ => Completion {
                lba: (SIG_ATAPI >> 8) as u64,
                count: 1,
                ..Completion::abort()
            },
        }
    }

    fn identify_packet(&self) -> Vec<u8> {
        let mut w = [0u16; 256];
        w[0] = (2 << 14) | (5 << 8) | (1 << 7) | (2 << 5); // ATAPI CD/DVD, removable, 12-byte packets
        ata_string(&mut w[10..20], &self.serial);
        ata_string(&mut w[23..27], "1.0");
        ata_string(&mut w[27..47], &self.model);
        w[48] = 1;
        w[49] = 0x0300; // LBA + DMA
        w[53] = 0x0007;
        w[62] = 0x0007;
        w[63] = 0x0407;
        w[64] = 0x0003;
        w[65..69].fill(120);
        w[71] = 30;
        w[72] = 30;
        w[76] = 0x0006;
        w[80] = 0x001E;
        w[82] = 0x4010; // NOP, PACKET
        w[83] = 0x4000;
        w[84] = 0x4000;
        w[85] = 0x4010;
        w[87] = 0x4000;
        w[88] = 0x203F;
        finish_identify(&mut w)
    }

    fn is_dvd(&self) -> bool {
        self.image.size() > 800 << 20
    }

    fn check(&mut self, key: u8, asc: u8) -> Completion {
        self.sense = Sense { key, asc, ascq: 0 };
        Completion {
            status: STATUS_OK | STATUS_ERR,
            error: (key << 4) | if key == SENSE_ILLEGAL_REQUEST { ERROR_ABRT } else { 0 },
            ..Default::default()
        }
    }

    fn good(&mut self, data: Vec<u8>, alloc: usize) -> Completion {
        self.sense = Sense::default();
        let mut data = data;
        data.truncate(alloc);
        Completion::data(data, false)
    }

    fn scsi_command(&mut self, cdb: &[u8], fetch: FetchData) -> Completion {
        let mut c = [0u8; 16];
        c[..cdb.len().min(16)].copy_from_slice(&cdb[..cdb.len().min(16)]);
        let be16 = |o: usize| u16::from_be_bytes([c[o], c[o + 1]]) as usize;
        let be32 = |o: usize| u32::from_be_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]]) as u64;
        if self.unit_attention && !matches!(c[0], 0x03 | 0x12 | 0x4A) {
            self.unit_attention = false;
            return self.check(SENSE_UNIT_ATTENTION, ASC_MEDIA_CHANGED);
        }
        // Commands that read the medium (TEST UNIT READY, READ CAPACITY, READ,
        // READ CD, sub-channel, TOC, disc/track information, DVD structure).
        if !self.present && matches!(c[0], 0x00 | 0x25 | 0x28 | 0xA8 | 0xBE | 0x42 | 0x43 | 0x51 | 0x52 | 0xAD) {
            return self.check(SENSE_NOT_READY, ASC_NO_MEDIUM);
        }
        match c[0] {
            // START STOP UNIT: "eject" (LoEj set, Start clear) opens the tray
            0x1B if c[4] & 3 == 2 => {
                self.eject();
                self.good(Vec::new(), 0)
            }
            // TEST UNIT READY, PREVENT/ALLOW MEDIUM REMOVAL, START STOP UNIT,
            // SEEK, SET CD SPEED, VERIFY
            0x00 | 0x1E | 0x1B | 0x2B | 0xBB | 0x2F => self.good(Vec::new(), 0),
            // REQUEST SENSE (keeps the sense data of the previous command)
            0x03 => {
                let s = self.sense;
                let mut d = vec![0u8; 18];
                d[0] = 0x70;
                d[2] = s.key;
                d[7] = 10;
                d[12] = s.asc;
                d[13] = s.ascq;
                self.sense = Sense::default();
                let mut d = d;
                d.truncate(c[4] as usize);
                Completion::data(d, false)
            }
            0x12 => self.inquiry(&c),
            // MODE SELECT (6/10): accept and ignore the parameter list
            0x15 | 0x55 => {
                let len = if c[0] == 0x15 { c[4] as usize } else { be16(7) };
                let _ = fetch(len);
                self.good(Vec::new(), 0)
            }
            0x1A | 0x5A => self.mode_sense(&c),
            0x23 => {
                // READ FORMAT CAPACITIES
                let mut d = vec![0, 0, 0, 8];
                d.extend_from_slice(&(self.cd_sectors() as u32).to_be_bytes());
                d.push(0x02); // formatted media
                d.extend_from_slice(&(CD_SECTOR as u32).to_be_bytes()[1..]);
                self.good(d, be16(7))
            }
            0x25 => {
                // READ CAPACITY
                let mut d = (self.cd_sectors().saturating_sub(1) as u32).to_be_bytes().to_vec();
                d.extend_from_slice(&(CD_SECTOR as u32).to_be_bytes());
                self.good(d, 8)
            }
            0x28 => self.cd_read(be32(2), be16(7) as u64),
            0xA8 => self.cd_read(be32(2), be32(6)),
            0xBE => {
                // READ CD: user data only
                let count = u32::from_be_bytes([0, c[6], c[7], c[8]]) as u64;
                match c[9] & 0xF8 {
                    0x00 => self.good(Vec::new(), 0),
                    0x10 => self.cd_read(be32(2), count),
                    _ => self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD),
                }
            }
            0x42 => {
                // READ SUB-CHANNEL: no audio playing
                self.good(vec![0, 0x15, 0, 0], be16(7))
            }
            0x43 => self.read_toc(&c),
            0x46 => self.get_configuration(&c),
            0x4A => self.event_status(&c),
            0x51 => {
                // READ DISC INFORMATION: one complete session with one track
                let mut d = vec![0u8; 34];
                d[1] = 32;
                d[2] = 0x0E; // last session complete, disc complete
                d[3] = 1;
                d[4] = 1;
                d[5] = 1;
                d[6] = 1;
                d[7] = 0x20; // unrestricted use
                self.good(d, be16(7))
            }
            0x52 => {
                // READ TRACK INFORMATION (track 1 or the lead-in)
                let mut d = vec![0u8; 36];
                d[1] = 34;
                d[2] = 1;
                d[3] = 1;
                d[5] = 0x04; // data track, uninterrupted
                d[6] = 0x01; // mode 1
                d[24..28].copy_from_slice(&(self.cd_sectors() as u32).to_be_bytes());
                self.good(d, be16(7))
            }
            0xAD => self.read_dvd_structure(&c),
            0xBD => {
                // MECHANISM STATUS: no changer
                self.good(vec![0u8; 8], be16(8))
            }
            _ => self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_OPCODE),
        }
    }

    fn cd_read(&mut self, lba: u64, count: u64) -> Completion {
        if lba + count > self.cd_sectors() {
            return self.check(SENSE_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE);
        }
        let mut buf = vec![0u8; (count * CD_SECTOR) as usize];
        let size = self.image.size();
        let offset = lba * CD_SECTOR;
        // The image may end inside the last sector.
        let n = (size - offset).min(buf.len() as u64) as usize;
        match self.image.read_at(offset, &mut buf[..n]) {
            Ok(()) => {
                self.sense = Sense::default();
                Completion::data(buf, false)
            }
            Err(_) => self.check(SENSE_MEDIUM_ERROR, ASC_READ_ERROR),
        }
    }

    fn inquiry(&mut self, c: &[u8; 16]) -> Completion {
        let alloc = u16::from_be_bytes([c[3], c[4]]) as usize;
        if c[1] & 1 != 0 {
            let d = match c[2] {
                0x00 => vec![0x05, 0x00, 0x00, 0x03, 0x00, 0x80, 0x83],
                0x80 => {
                    let s = self.serial.as_bytes();
                    let mut d = vec![0x05, 0x80, 0x00, s.len() as u8];
                    d.extend_from_slice(s);
                    d
                }
                0x83 => {
                    // T10 vendor id designator
                    let mut id = b"VCRAFT  ".to_vec();
                    id.extend_from_slice(self.serial.as_bytes());
                    let mut d = vec![0x05, 0x83, 0x00, (id.len() + 4) as u8, 0x02, 0x01, 0x00, id.len() as u8];
                    d.extend_from_slice(&id);
                    d
                }
                _ => return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD),
            };
            return self.good(d, alloc);
        }
        let mut d = vec![0u8; 36];
        d[0] = 0x05; // CD/DVD
        d[1] = 0x80; // removable
        d[2] = 0x00;
        d[3] = 0x21; // ATAPI, response data format 1
        d[4] = 31;
        d[8..16].copy_from_slice(b"VCRAFT  ");
        d[16..32].copy_from_slice(b"VirtualCraft DVD");
        d[32..36].copy_from_slice(b"1.0 ");
        self.good(d, alloc)
    }

    fn mode_sense(&mut self, c: &[u8; 16]) -> Completion {
        let ten = c[0] == 0x5A;
        let page = c[2] & 0x3F;
        let control = c[2] >> 6;
        let alloc = if ten { u16::from_be_bytes([c[7], c[8]]) as usize } else { c[4] as usize };
        let error_recovery = vec![0x01, 0x06, 0x00, 0x05, 0, 0, 0, 0];
        let mut caps = vec![0u8; 22];
        caps[0] = 0x2A;
        caps[1] = 0x14;
        if control != 1 {
            caps[2] = 0x3B; // reads CD-R/RW, DVD-ROM/R/RAM
            caps[4] = 0x71;
            caps[5] = 3 << 5;
            caps[6] = (1 << 0) | (1 << 3) | (1 << 5); // lock, eject, tray loader
            caps[8..10].copy_from_slice(&704u16.to_be_bytes());
            caps[11] = 2;
            caps[12..14].copy_from_slice(&512u16.to_be_bytes());
            caps[14..16].copy_from_slice(&704u16.to_be_bytes());
        }
        let pages = match page {
            0x01 => error_recovery,
            0x2A => caps,
            0x3F => [error_recovery, caps].concat(),
            _ => return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD),
        };
        let mut d = if ten {
            let len = (pages.len() + 6) as u16;
            let mut h = len.to_be_bytes().to_vec();
            h.extend_from_slice(&[0x70, 0, 0, 0, 0, 0]);
            h
        } else {
            vec![(pages.len() + 3) as u8, 0x70, 0, 0]
        };
        d.extend(pages);
        self.good(d, alloc)
    }

    fn read_toc(&mut self, c: &[u8; 16]) -> Completion {
        let msf = c[1] & 2 != 0;
        let mut format = c[2] & 0x0F;
        if format == 0 {
            format = c[9] >> 6; // obsolete location used by old drivers
        }
        let alloc = u16::from_be_bytes([c[7], c[8]]) as usize;
        let addr = |lba: u64| -> [u8; 4] {
            if msf {
                let l = lba + 150;
                [0, (l / 4500) as u8, (l / 75 % 60) as u8, (l % 75) as u8]
            } else {
                (lba as u32).to_be_bytes()
            }
        };
        let mut d = match format {
            0 => {
                let start = c[6];
                let mut d = vec![0, 0, 1, 1];
                if start <= 1 {
                    d.extend_from_slice(&[0, 0x14, 1, 0]);
                    d.extend_from_slice(&addr(0));
                }
                d.extend_from_slice(&[0, 0x14, 0xAA, 0]);
                d.extend_from_slice(&addr(self.cd_sectors()));
                d
            }
            1 => {
                let mut d = vec![0, 0, 1, 1, 0, 0x14, 1, 0];
                d.extend_from_slice(&addr(0));
                d
            }
            _ => return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD),
        };
        let len = (d.len() - 2) as u16;
        d[0..2].copy_from_slice(&len.to_be_bytes());
        self.good(d, alloc)
    }

    fn get_configuration(&mut self, c: &[u8; 16]) -> Completion {
        let rt = c[1] & 3;
        let start = u16::from_be_bytes([c[2], c[3]]);
        let alloc = u16::from_be_bytes([c[7], c[8]]) as usize;
        let dvd = self.is_dvd();
        let profile: u16 = match (self.present, dvd) {
            (false, _) => 0,
            (true, true) => 0x0010,
            (true, false) => 0x0008,
        };
        // (feature code, current, payload)
        let features: Vec<(u16, bool, Vec<u8>)> = vec![
            (0x0000, true, vec![0x00, 0x10, dvd as u8, 0, 0x00, 0x08, !dvd as u8, 0]),
            (0x0001, true, vec![0, 0, 0, 2, 1, 0, 0, 0]), // core: ATAPI
            (0x0002, true, vec![0, 0, 0, 0]),             // morphing
            (0x0003, true, vec![0x29, 0, 0, 0]),          // removable medium (tray)
            (0x0010, true, vec![0, 0, 0x08, 0, 0, 0x10, 0, 0]), // random readable
            (0x001E, true, vec![0, 0, 0, 0]),             // CD read
            (0x001F, dvd, vec![0, 0, 0, 0]),              // DVD read
            (0x0100, true, vec![]),                       // power management
            (0x0105, true, vec![]),                       // timeout
        ];
        let mut d = vec![0u8; 8];
        d[6..8].copy_from_slice(&profile.to_be_bytes());
        for (code, current, payload) in features {
            let wanted = match rt {
                0 => code >= start,
                1 => code >= start && current,
                2 => code == start,
                _ => false,
            };
            if !wanted {
                continue;
            }
            d.extend_from_slice(&code.to_be_bytes());
            let version = match code {
                0x0001 => 2,
                0x0003 => 0,
                _ => 0,
            };
            d.push((version << 2) | 0x02 | current as u8); // persistent
            d.push(payload.len() as u8);
            d.extend(payload);
        }
        let len = (d.len() - 4) as u32;
        d[0..4].copy_from_slice(&len.to_be_bytes());
        self.good(d, alloc)
    }

    fn event_status(&mut self, c: &[u8; 16]) -> Completion {
        let alloc = u16::from_be_bytes([c[7], c[8]]) as usize;
        if c[1] & 1 == 0 {
            // only polled operation is supported
            return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
        }
        let d = if c[4] & 0x10 != 0 {
            let event = if std::mem::take(&mut self.media_event_pending) {
                2 // new media
            } else if std::mem::take(&mut self.removal_pending) {
                3 // media removal
            } else {
                0
            };
            // Byte 5: bit 1 = medium present, bit 0 = tray open.
            vec![0, 6, 0x04, 0x10, event, if self.present { 0x02 } else { 0x01 }, 0, 0]
        } else {
            vec![0, 2, 0x80, 0x10]
        };
        self.good(d, alloc)
    }

    fn read_dvd_structure(&mut self, c: &[u8; 16]) -> Completion {
        let alloc = u16::from_be_bytes([c[8], c[9]]) as usize;
        if !self.is_dvd() {
            return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
        }
        let d = match c[7] {
            0x00 => {
                // physical format information: DVD-ROM, 120 mm, single layer
                let mut d = vec![0u8; 4 + 2048];
                d[0..2].copy_from_slice(&2050u16.to_be_bytes());
                d[4] = 0x01; // DVD-ROM, version 1
                d[5] = 0x0F; // 120 mm, max rate not specified
                d[6] = 0x01; // single layer, read-only
                d[7] = 0x00;
                let start = 0x30000u32;
                let end = start + self.cd_sectors() as u32 - 1;
                d[8..12].copy_from_slice(&start.to_be_bytes());
                d[12..16].copy_from_slice(&end.to_be_bytes());
                d
            }
            // copyright information: no protection, all regions
            0x01 => vec![0, 6, 0, 0, 0, 0, 0, 0],
            _ => return self.check(SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD),
        };
        self.good(d, alloc)
    }
}

/// ATA strings: space padded, two characters per word, big-endian in the word.
fn ata_string(words: &mut [u16], s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.resize(words.len() * 2, b' ');
    for (i, w) in words.iter_mut().enumerate() {
        *w = (bytes[2 * i] as u16) << 8 | bytes[2 * i + 1] as u16;
    }
}

/// Adds the integrity word and serializes IDENTIFY data.
fn finish_identify(w: &mut [u16; 256]) -> Vec<u8> {
    w[255] = 0x00A5;
    let mut out: Vec<u8> = w.iter().flat_map(|v| v.to_le_bytes()).collect();
    let sum = out[..511].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    out[511] = 0u8.wrapping_sub(sum);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl DiskImage for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
            buf.copy_from_slice(&self.0[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()> {
            self.0[offset as usize..offset as usize + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
        fn is_read_only(&self) -> bool {
            false
        }
    }

    #[test]
    fn identify_checksum_and_strings() {
        let d = AtaDrive::new(DriveKind::Disk, Box::new(Mem(vec![0; 1 << 20])), "SN1".into());
        let id = d.identify_disk();
        assert_eq!(id.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert_eq!(&id[54..58], b"iVtr"); // "Virt" byte swapped
        assert_eq!(u32::from_le_bytes(id[200..204].try_into().unwrap()), 2048);
    }

    #[test]
    fn disk_read_write() {
        let mut d = AtaDrive::new(DriveKind::Disk, Box::new(Mem(vec![0; 1 << 20])), "SN".into());
        let cmd = AtaCommand { command: 0x35, lba: 3, count: 1, ..Default::default() };
        let c = d.execute(&cmd, &[], &mut |n| vec![0xAB; n]);
        assert_eq!(c.status, STATUS_OK);
        let cmd = AtaCommand { command: 0x25, lba: 3, count: 2, ..Default::default() };
        let c = d.execute(&cmd, &[], &mut |_| unreachable!());
        assert_eq!(c.data.len(), 1024);
        assert!(c.data[..512].iter().all(|&b| b == 0xAB) && c.data[512..].iter().all(|&b| b == 0));
    }

    #[test]
    fn trim_zeroes_ranges() {
        let mut d = AtaDrive::new(DriveKind::Disk, Box::new(Mem(vec![0xAA; 64 * 512])), "SN".into());
        let id = d.identify_disk();
        let word = |i: usize| u16::from_le_bytes([id[i * 2], id[i * 2 + 1]]);
        assert_eq!(word(169) & 1, 1);
        assert_eq!(word(69) & (1 << 14 | 1 << 5), 1 << 14 | 1 << 5);
        let entry = |lba: u64, n: u64| (lba | n << 48).to_le_bytes();
        let mut list = vec![0u8; 512];
        list[0..8].copy_from_slice(&entry(4, 2));
        list[8..16].copy_from_slice(&entry(6, 1)); // adjacent: merged
        list[16..24].copy_from_slice(&entry(40, 3));
        let cmd = AtaCommand { command: 0x06, features: 1, count: 1, ..Default::default() };
        let c = d.execute(&cmd, &[], &mut |n| {
            let mut l = list.clone();
            l.resize(n, 0);
            l
        });
        assert_eq!(c.status, STATUS_OK);
        let read = AtaCommand { command: 0x25, lba: 0, count: 64, ..Default::default() };
        let data = d.execute(&read, &[], &mut |_| unreachable!()).data;
        for s in 0..64 {
            let zero = matches!(s, 4..=6 | 40..=42);
            assert!(data[s * 512..(s + 1) * 512].iter().all(|&b| b == if zero { 0 } else { 0xAA }), "sector {s}");
        }
        // Out of range and missing TRIM bit abort.
        list[0..8].copy_from_slice(&entry(63, 2));
        let c = d.execute(&cmd, &[], &mut |_| list.clone());
        assert_eq!(c.status & STATUS_ERR, STATUS_ERR);
        let c = d.execute(&AtaCommand { features: 0, ..cmd }, &[], &mut |_| list.clone());
        assert_eq!(c.status & STATUS_ERR, STATUS_ERR);
    }

    #[test]
    fn atapi_media_change() {
        let mut d = AtaDrive::new(DriveKind::Cdrom, Box::new(Mem(vec![0; 10 * 2048])), "CD".into());
        let slot = d.media_slot();
        let pkt = AtaCommand { command: 0xA0, features: 1, ..Default::default() };
        let run = |d: &mut AtaDrive, cdb: [u8; 12]| d.execute(&pkt, &cdb, &mut |_| Vec::new());
        let sense = |d: &mut AtaDrive| {
            let c = d.execute(&pkt, &[0x03, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0], &mut |_| Vec::new());
            (c.data[2], c.data[12])
        };
        let mut tur = [0u8; 12];
        let gesn = [0x4A, 1, 0, 0, 0x10, 0, 0, 0, 8, 0, 0, 0];

        // Eject: not ready, medium not present; the removal is reported once.
        *slot.lock().unwrap() = Some(None);
        assert_eq!(run(&mut d, tur).status & STATUS_ERR, STATUS_ERR);
        assert_eq!(sense(&mut d), (SENSE_NOT_READY, ASC_NO_MEDIUM));
        assert_eq!(run(&mut d, gesn).data[4..6], [3, 0x01]);
        assert_eq!(run(&mut d, gesn).data[4..6], [0, 0x01]);

        // Insert: new media event, one UNIT ATTENTION, then it works.
        *slot.lock().unwrap() = Some(Some(Box::new(Mem(vec![0; 4 * 2048]))));
        assert_eq!(run(&mut d, gesn).data[4..6], [2, 0x02]);
        assert_eq!(run(&mut d, tur).status & STATUS_ERR, STATUS_ERR);
        assert_eq!(sense(&mut d), (SENSE_UNIT_ATTENTION, ASC_MEDIA_CHANGED));
        assert_eq!(run(&mut d, tur).status & STATUS_ERR, 0);
        tur[0] = 0x25;
        assert_eq!(run(&mut d, tur).data, vec![0, 0, 0, 3, 0, 0, 8, 0]);
    }

    #[test]
    fn atapi_capacity_and_unknown() {
        let mut d = AtaDrive::new(DriveKind::Cdrom, Box::new(Mem(vec![0; 10 * 2048])), "CD".into());
        let pkt = AtaCommand { command: 0xA0, features: 1, ..Default::default() };
        let c = d.execute(&pkt, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &mut |_| Vec::new());
        assert_eq!(c.data, vec![0, 0, 0, 9, 0, 0, 8, 0]);
        let c = d.execute(&pkt, &[0xFF; 12], &mut |_| Vec::new());
        assert_eq!(c.status & STATUS_ERR, STATUS_ERR);
        let c = d.execute(&pkt, &[0x03, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0], &mut |_| Vec::new());
        assert_eq!((c.data[2], c.data[12]), (SENSE_ILLEGAL_REQUEST, ASC_INVALID_OPCODE));
    }
}
