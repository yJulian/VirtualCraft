//! Hyper-V VHDX images ([MS-VHDX] v1): read, write and create.
//!
//! Supported: fixed and dynamic disks. Not supported: differencing disks and
//! images with a pending (non-empty) log – Windows replays those when the
//! disk is next attached in Hyper-V.
//!
//! Metadata updates (BAT entries for newly allocated blocks) are written in
//! place; the headers' write GUIDs are refreshed on the first write so that
//! other tools notice the modification.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use uuid::Uuid;

use crate::crc32c::crc32c;
use crate::DiskImage;

const KB: u64 = 1 << 10;
const MB: u64 = 1 << 20;
pub const DEFAULT_BLOCK_SIZE: u32 = 32 * MB as u32;

const FILE_SIGNATURE: &[u8; 8] = b"vhdxfile";
const HEADER_OFFSETS: [u64; 2] = [64 * KB, 128 * KB];
const HEADER_SIZE: usize = 4096;
const REGION_OFFSETS: [u64; 2] = [192 * KB, 256 * KB];
const REGION_SIZE: usize = 64 * KB as usize;

const BAT_GUID: &str = "2DC27766-F623-4200-9D64-115E9BFD4A08";
const METADATA_GUID: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const FILE_PARAMETERS_GUID: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const VIRTUAL_DISK_SIZE_GUID: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const PAGE83_GUID: &str = "BECA12AB-B2E6-4523-93EF-C309E000C746";
const LOGICAL_SECTOR_GUID: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PHYSICAL_SECTOR_GUID: &str = "CDA348C7-445D-4471-9CC9-E9885251C556";
const PARENT_LOCATOR_GUID: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";

const PAYLOAD_FULLY_PRESENT: u64 = 6;
const PAYLOAD_PARTIALLY_PRESENT: u64 = 7;

fn guid(s: &str) -> [u8; 16] {
    Uuid::parse_str(s).expect("valid guid").to_bytes_le()
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn align_up(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

/// Validates the CRC-32C at offset 4 of a header/region structure.
fn checksum_ok(buf: &[u8]) -> bool {
    let stored = le32(buf, 4);
    let mut copy = buf.to_vec();
    copy[4..8].fill(0);
    crc32c(&copy) == stored
}

fn set_checksum(buf: &mut [u8]) {
    buf[4..8].fill(0);
    let c = crc32c(buf);
    buf[4..8].copy_from_slice(&c.to_le_bytes());
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

fn write_all_at(file: &mut File, offset: u64, data: &[u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    Ok(())
}

pub struct VhdxDisk {
    file: File,
    read_only: bool,
    virtual_size: u64,
    block_size: u64,
    logical_sector_size: u32,
    chunk_ratio: u64,
    bat_offset: u64,
    bat: Vec<u64>,
    /// Current header bytes and the slot (0/1) they were read from.
    header: Vec<u8>,
    header_slot: usize,
    headers_refreshed: bool,
    file_end: u64,
}

/// Information about a VHDX file (for `info` style output).
#[derive(Debug, Clone)]
pub struct VhdxInfo {
    pub virtual_size: u64,
    pub block_size: u64,
    pub logical_sector_size: u32,
    pub allocated_blocks: usize,
}

impl VhdxDisk {
    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(path)
            .with_context(|| format!("{} öffnen", path.display()))?;

        let mut sig = [0u8; 8];
        read_exact_at(&mut file, 0, &mut sig)?;
        if &sig != FILE_SIGNATURE {
            bail!("{} ist keine VHDX-Datei", path.display());
        }

        // Headers: pick the valid one with the highest sequence number.
        let mut best: Option<(u64, usize, Vec<u8>)> = None;
        for (slot, &off) in HEADER_OFFSETS.iter().enumerate() {
            let mut h = vec![0u8; HEADER_SIZE];
            if read_exact_at(&mut file, off, &mut h).is_err() {
                continue;
            }
            if &h[0..4] != b"head" || !checksum_ok(&h) {
                continue;
            }
            let seq = le64(&h, 8);
            if best.as_ref().map_or(true, |b| seq > b.0) {
                best = Some((seq, slot, h));
            }
        }
        let Some((_, header_slot, header)) = best else {
            bail!("VHDX-Header beschädigt");
        };
        if le16(&header, 66) != 1 {
            bail!("nicht unterstützte VHDX-Version {}", le16(&header, 66));
        }
        if header[48..64].iter().any(|&b| b != 0) {
            bail!(
                "VHDX enthält ein nicht abgeschlossenes Log (unsauber getrennt). \
                 Bitte einmal in Hyper-V/Windows einbinden und wieder trennen."
            );
        }

        // Region table
        let mut regions = None;
        for &off in &REGION_OFFSETS {
            let mut r = vec![0u8; REGION_SIZE];
            read_exact_at(&mut file, off, &mut r)?;
            if &r[0..4] == b"regi" && checksum_ok(&r) {
                regions = Some(r);
                break;
            }
        }
        let Some(regions) = regions else { bail!("VHDX-Regionstabelle beschädigt") };
        let (bat_guid, md_guid) = (guid(BAT_GUID), guid(METADATA_GUID));
        let mut bat_region = None;
        let mut md_region = None;
        for i in 0..le32(&regions, 8) as usize {
            let e = &regions[16 + i * 32..16 + (i + 1) * 32];
            let region = (le64(e, 16), le32(e, 24) as u64);
            if e[0..16] == bat_guid {
                bat_region = Some(region);
            } else if e[0..16] == md_guid {
                md_region = Some(region);
            } else if le32(e, 28) & 1 != 0 {
                bail!("VHDX enthält eine unbekannte erforderliche Region");
            }
        }
        let (Some((bat_offset, bat_len)), Some((md_offset, md_len))) = (bat_region, md_region) else {
            bail!("VHDX ohne BAT- oder Metadatenregion");
        };

        // Metadata
        let mut md = vec![0u8; md_len as usize];
        read_exact_at(&mut file, md_offset, &mut md)?;
        if &md[0..8] != b"metadata" {
            bail!("VHDX-Metadaten beschädigt");
        }
        let item = |id: &str| -> Option<&[u8]> {
            let g = guid(id);
            (0..le16(&md, 10) as usize).find_map(|i| {
                let e = &md[32 + i * 32..32 + (i + 1) * 32];
                (e[0..16] == g).then(|| {
                    let off = le32(e, 16) as usize;
                    let len = le32(e, 20) as usize;
                    &md[off..off + len]
                })
            })
        };
        let params = item(FILE_PARAMETERS_GUID).context("VHDX: FileParameters fehlen")?;
        let block_size = le32(params, 0) as u64;
        let has_parent = le32(params, 4) & 0x2 != 0;
        if has_parent || item(PARENT_LOCATOR_GUID).is_some() {
            bail!("Differenzierende VHDX-Disks werden (noch) nicht unterstützt");
        }
        let virtual_size = le64(item(VIRTUAL_DISK_SIZE_GUID).context("VHDX: Größe fehlt")?, 0);
        let logical_sector_size =
            le32(item(LOGICAL_SECTOR_GUID).context("VHDX: Sektorgröße fehlt")?, 0);
        if !(MB..=256 * MB).contains(&block_size) || !block_size.is_power_of_two() {
            bail!("ungültige VHDX-Blockgröße {block_size}");
        }
        let chunk_ratio = ((1u64 << 23) * logical_sector_size as u64) / block_size;
        let data_blocks = virtual_size.div_ceil(block_size);
        let total_entries = if data_blocks == 0 {
            0
        } else {
            data_blocks + (data_blocks - 1) / chunk_ratio
        };
        if total_entries * 8 > bat_len {
            bail!("VHDX-BAT zu klein");
        }

        let mut raw_bat = vec![0u8; (total_entries * 8) as usize];
        read_exact_at(&mut file, bat_offset, &mut raw_bat)?;
        let bat = raw_bat
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();

        let file_end = align_up(file.metadata()?.len(), MB);
        Ok(VhdxDisk {
            file,
            read_only,
            virtual_size,
            block_size,
            logical_sector_size,
            chunk_ratio,
            bat_offset,
            bat,
            header,
            header_slot,
            headers_refreshed: false,
            file_end,
        })
    }

    pub fn info(&self) -> VhdxInfo {
        VhdxInfo {
            virtual_size: self.virtual_size,
            block_size: self.block_size,
            logical_sector_size: self.logical_sector_size,
            allocated_blocks: (0..self.virtual_size.div_ceil(self.block_size))
                .filter(|&b| self.payload_state(b).0 == PAYLOAD_FULLY_PRESENT)
                .count(),
        }
    }

    fn bat_index(&self, block: u64) -> usize {
        (block + block / self.chunk_ratio) as usize
    }

    /// (state, file offset of the block)
    fn payload_state(&self, block: u64) -> (u64, u64) {
        let e = self.bat[self.bat_index(block)];
        (e & 0x7, (e >> 20) * MB)
    }

    /// Bumps the header sequence and write GUIDs before the first change.
    fn refresh_headers(&mut self) -> Result<()> {
        if self.headers_refreshed {
            return Ok(());
        }
        let mut h = self.header.clone();
        let mut seq = le64(&h, 8);
        h[16..32].copy_from_slice(&Uuid::new_v4().to_bytes_le()); // FileWriteGuid
        h[32..48].copy_from_slice(&Uuid::new_v4().to_bytes_le()); // DataWriteGuid
        // Write both headers so each slot is valid and current.
        for slot in [1 - self.header_slot, self.header_slot] {
            seq += 1;
            h[8..16].copy_from_slice(&seq.to_le_bytes());
            set_checksum(&mut h);
            write_all_at(&mut self.file, HEADER_OFFSETS[slot], &h)?;
            self.file.sync_data()?;
        }
        self.header = h;
        self.headers_refreshed = true;
        Ok(())
    }

    fn allocate_block(&mut self, block: u64) -> Result<u64> {
        let offset = self.file_end;
        self.file.set_len(offset + self.block_size)?;
        self.file_end = offset + self.block_size;
        let entry = ((offset / MB) << 20) | PAYLOAD_FULLY_PRESENT;
        let idx = self.bat_index(block);
        write_all_at(&mut self.file, self.bat_offset + idx as u64 * 8, &entry.to_le_bytes())?;
        self.bat[idx] = entry;
        Ok(offset)
    }

    fn check_range(&self, offset: u64, len: usize) -> Result<()> {
        if offset.checked_add(len as u64).map_or(true, |end| end > self.virtual_size) {
            bail!("Zugriff außerhalb der Disk ({offset:#x}+{len})");
        }
        Ok(())
    }
}

impl DiskImage for VhdxDisk {
    fn size(&self) -> u64 {
        self.virtual_size
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        self.check_range(offset, buf.len())?;
        while !buf.is_empty() {
            let block = offset / self.block_size;
            let in_block = offset % self.block_size;
            let n = ((self.block_size - in_block) as usize).min(buf.len());
            let (chunk, rest) = buf.split_at_mut(n);
            match self.payload_state(block) {
                (PAYLOAD_FULLY_PRESENT | PAYLOAD_PARTIALLY_PRESENT, file_off) => {
                    read_exact_at(&mut self.file, file_off + in_block, chunk)?
                }
                _ => chunk.fill(0),
            }
            buf = rest;
            offset += n as u64;
        }
        Ok(())
    }

    fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> Result<()> {
        if self.read_only {
            bail!("Disk ist schreibgeschützt");
        }
        self.check_range(offset, data.len())?;
        self.refresh_headers()?;
        while !data.is_empty() {
            let block = offset / self.block_size;
            let in_block = offset % self.block_size;
            let n = ((self.block_size - in_block) as usize).min(data.len());
            let file_off = match self.payload_state(block) {
                (PAYLOAD_FULLY_PRESENT, off) => off,
                _ => {
                    if data[..n].iter().all(|&b| b == 0) {
                        // Writing zeros into an unallocated block: nothing to do.
                        data = &data[n..];
                        offset += n as u64;
                        continue;
                    }
                    self.allocate_block(block)?
                }
            };
            write_all_at(&mut self.file, file_off + in_block, &data[..n])?;
            data = &data[n..];
            offset += n as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_data()?;
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// Creates an empty dynamically expanding VHDX.
pub fn create_dynamic(path: &Path, size: u64, block_size: u32) -> Result<()> {
    const LOG_OFFSET: u64 = MB;
    const LOG_LENGTH: u64 = MB;
    const METADATA_OFFSET: u64 = 2 * MB;
    const METADATA_LENGTH: u64 = MB;
    const BAT_OFFSET: u64 = 3 * MB;
    const LOGICAL_SECTOR: u32 = 512;
    const PHYSICAL_SECTOR: u32 = 4096;

    if size == 0 {
        bail!("Disk-Größe muss größer als 0 sein");
    }
    let size = align_up(size, MB);
    let block_size = block_size as u64;
    let chunk_ratio = ((1u64 << 23) * LOGICAL_SECTOR as u64) / block_size;
    let data_blocks = size.div_ceil(block_size);
    let total_entries = data_blocks + (data_blocks - 1) / chunk_ratio;
    let bat_length = align_up(total_entries * 8, MB);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("{} anlegen", path.display()))?;

    // File type identifier
    let mut ident = vec![0u8; 64 * KB as usize];
    ident[0..8].copy_from_slice(FILE_SIGNATURE);
    for (i, unit) in "VirtualCraft".encode_utf16().enumerate() {
        ident[8 + i * 2..10 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    write_all_at(&mut file, 0, &ident)?;

    // Headers
    let file_write = Uuid::new_v4().to_bytes_le();
    let data_write = Uuid::new_v4().to_bytes_le();
    for (slot, &off) in HEADER_OFFSETS.iter().enumerate() {
        let mut h = vec![0u8; HEADER_SIZE];
        h[0..4].copy_from_slice(b"head");
        h[8..16].copy_from_slice(&(slot as u64).to_le_bytes());
        h[16..32].copy_from_slice(&file_write);
        h[32..48].copy_from_slice(&data_write);
        h[66..68].copy_from_slice(&1u16.to_le_bytes());
        h[68..72].copy_from_slice(&(LOG_LENGTH as u32).to_le_bytes());
        h[72..80].copy_from_slice(&LOG_OFFSET.to_le_bytes());
        set_checksum(&mut h);
        write_all_at(&mut file, off, &h)?;
    }

    // Region tables
    let mut r = vec![0u8; REGION_SIZE];
    r[0..4].copy_from_slice(b"regi");
    r[8..12].copy_from_slice(&2u32.to_le_bytes());
    let entries = [
        (guid(BAT_GUID), BAT_OFFSET, bat_length),
        (guid(METADATA_GUID), METADATA_OFFSET, METADATA_LENGTH),
    ];
    for (i, (g, off, len)) in entries.iter().enumerate() {
        let e = &mut r[16 + i * 32..16 + (i + 1) * 32];
        e[0..16].copy_from_slice(g);
        e[16..24].copy_from_slice(&off.to_le_bytes());
        e[24..28].copy_from_slice(&(*len as u32).to_le_bytes());
        e[28..32].copy_from_slice(&1u32.to_le_bytes()); // required
    }
    set_checksum(&mut r);
    for &off in &REGION_OFFSETS {
        write_all_at(&mut file, off, &r)?;
    }

    // Metadata region: table + items starting at 64 KiB.
    let mut md = vec![0u8; METADATA_LENGTH as usize];
    md[0..8].copy_from_slice(b"metadata");
    const IS_VIRTUAL_DISK: u32 = 0x2;
    const IS_REQUIRED: u32 = 0x4;
    let mut params = [0u8; 8];
    params[0..4].copy_from_slice(&(block_size as u32).to_le_bytes());
    let items: [(&str, Vec<u8>, u32); 5] = [
        (FILE_PARAMETERS_GUID, params.to_vec(), IS_REQUIRED),
        (VIRTUAL_DISK_SIZE_GUID, size.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (PAGE83_GUID, Uuid::new_v4().to_bytes_le().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (LOGICAL_SECTOR_GUID, LOGICAL_SECTOR.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (PHYSICAL_SECTOR_GUID, PHYSICAL_SECTOR.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
    ];
    md[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut data_off = 64 * KB as usize;
    for (i, (id, data, flags)) in items.iter().enumerate() {
        let e = &mut md[32 + i * 32..32 + (i + 1) * 32];
        e[0..16].copy_from_slice(&guid(id));
        e[16..20].copy_from_slice(&(data_off as u32).to_le_bytes());
        e[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        e[24..28].copy_from_slice(&flags.to_le_bytes());
        md[data_off..data_off + data.len()].copy_from_slice(data);
        data_off += align_up(data.len() as u64, 8) as usize;
    }
    write_all_at(&mut file, METADATA_OFFSET, &md)?;

    // Empty log and BAT (all blocks NOT_PRESENT).
    file.set_len(BAT_OFFSET + bat_length)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_write_read() {
        let path = std::env::temp_dir().join(format!("vc-vhdx-{}.vhdx", Uuid::new_v4()));
        create_dynamic(&path, 100 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        {
            let mut d = VhdxDisk::open(&path, false).unwrap();
            assert_eq!(d.size(), 100 * MB);
            let mut buf = vec![0xAAu8; 4096];
            d.read_at(50 * MB, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0));
            let pattern: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
            // Crosses the 32 MiB block boundary.
            d.write_at(32 * MB - 1000, &pattern).unwrap();
            d.flush().unwrap();
        }
        let mut d = VhdxDisk::open(&path, true).unwrap();
        let mut back = vec![0u8; 70_000];
        d.read_at(32 * MB - 1000, &mut back).unwrap();
        assert!(back.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        assert_eq!(d.info().allocated_blocks, 2);
        drop(d);
        std::fs::remove_file(path).unwrap();
    }
}
