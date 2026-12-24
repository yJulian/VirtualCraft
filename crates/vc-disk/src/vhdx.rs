//! Hyper-V VHDX images ([MS-VHDX] v1): read, write and create.
//!
//! Supported: fixed, dynamic and differencing disks (parent chains). Not
//! supported: images with a pending (non-empty) log – Windows replays those
//! when the disk is next attached in Hyper-V.
//!
//! Metadata updates (BAT entries for newly allocated blocks) are written in
//! place; the headers' write GUIDs are refreshed on the first write so that
//! other tools notice the modification.
//!
//! Differencing disks copy a whole block from the parent chain on the first
//! write to it (copy-on-write), so this implementation never creates
//! partially present blocks; it reads those (written by Windows) through the
//! sector bitmap.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use uuid::Uuid;

use crate::crc32c::crc32c;
use crate::DiskImage;

const KB: u64 = 1 << 10;
const MB: u64 = 1 << 20;
pub const DEFAULT_BLOCK_SIZE: u32 = 32 * MB as u32;
/// Block size of new differencing disks (like Hyper-V).
pub const DIFFERENCING_BLOCK_SIZE: u32 = 2 * MB as u32;

const FILE_SIGNATURE: &[u8; 8] = b"vhdxfile";
const HEADER_OFFSETS: [u64; 2] = [64 * KB, 128 * KB];
const HEADER_SIZE: usize = 4096;
const REGION_OFFSETS: [u64; 2] = [192 * KB, 256 * KB];
const REGION_SIZE: usize = 64 * KB as usize;
/// Metadata items start after the 64 KiB table.
const METADATA_ITEMS_OFFSET: usize = 64 * KB as usize;

const BAT_GUID: &str = "2DC27766-F623-4200-9D64-115E9BFD4A08";
const METADATA_GUID: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const FILE_PARAMETERS_GUID: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const VIRTUAL_DISK_SIZE_GUID: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const PAGE83_GUID: &str = "BECA12AB-B2E6-4523-93EF-C309E000C746";
const LOGICAL_SECTOR_GUID: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PHYSICAL_SECTOR_GUID: &str = "CDA348C7-445D-4471-9CC9-E9885251C556";
const PARENT_LOCATOR_GUID: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";
const VHDX_LOCATOR_TYPE_GUID: &str = "B04AEFB7-D19E-4A81-B789-25B8E9445913";

const IS_VIRTUAL_DISK: u32 = 0x2;
const IS_REQUIRED: u32 = 0x4;
const HAS_PARENT: u32 = 0x2;

const PAYLOAD_ZERO: u64 = 2;
const PAYLOAD_FULLY_PRESENT: u64 = 6;
const PAYLOAD_PARTIALLY_PRESENT: u64 = 7;
const SB_BLOCK_PRESENT: u64 = 6;

/// Longest parent chain that is followed (protects against loops).
const MAX_CHAIN_DEPTH: usize = 64;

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

/// Number of BAT entries (payload blocks interleaved with sector bitmap
/// entries, one per chunk).
fn bat_entries(data_blocks: u64, chunk_ratio: u64, has_parent: bool) -> u64 {
    if data_blocks == 0 {
        0
    } else if has_parent {
        data_blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
    } else {
        data_blocks + (data_blocks - 1) / chunk_ratio
    }
}

/// One metadata item: GUID, data and flags.
type MetadataItem = ([u8; 16], Vec<u8>, u32);

fn parse_metadata_items(md: &[u8]) -> Result<Vec<MetadataItem>> {
    if &md[0..8] != b"metadata" {
        bail!("VHDX metadata corrupted");
    }
    (0..le16(md, 10) as usize)
        .map(|i| {
            let e = &md[32 + i * 32..32 + (i + 1) * 32];
            let off = le32(e, 16) as usize;
            let len = le32(e, 20) as usize;
            let data = md.get(off..off + len).context("VHDX metadata item out of range")?;
            Ok((e[0..16].try_into().unwrap(), data.to_vec(), le32(e, 24)))
        })
        .collect()
}

/// Serializes a metadata region of `region_len` bytes.
fn build_metadata(items: &[MetadataItem], region_len: usize) -> Result<Vec<u8>> {
    let mut md = vec![0u8; region_len];
    md[0..8].copy_from_slice(b"metadata");
    md[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut data_off = METADATA_ITEMS_OFFSET;
    for (i, (id, data, flags)) in items.iter().enumerate() {
        if data_off + data.len() > region_len {
            bail!("VHDX metadata does not fit into its region");
        }
        let e = &mut md[32 + i * 32..32 + (i + 1) * 32];
        e[0..16].copy_from_slice(id);
        e[16..20].copy_from_slice(&(data_off as u32).to_le_bytes());
        e[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        e[24..28].copy_from_slice(&flags.to_le_bytes());
        md[data_off..data_off + data.len()].copy_from_slice(data);
        data_off += align_up(data.len() as u64, 8) as usize;
    }
    Ok(md)
}

fn item<'a>(items: &'a [MetadataItem], id: &str) -> Option<&'a [u8]> {
    let g = guid(id);
    items.iter().find(|(i, _, _)| *i == g).map(|(_, d, _)| d.as_slice())
}

/// Parses a parent locator into its key/value pairs.
fn parse_locator(data: &[u8]) -> Result<HashMap<String, String>> {
    if data.len() < 20 || data[0..16] != guid(VHDX_LOCATOR_TYPE_GUID) {
        bail!("unsupported VHDX parent locator");
    }
    let utf16 = |off: usize, len: usize| -> Result<String> {
        let bytes = data.get(off..off + len).context("VHDX parent locator entry out of range")?;
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Ok(String::from_utf16_lossy(&units))
    };
    (0..le16(data, 18) as usize)
        .map(|i| {
            let e = data.get(20 + i * 12..32 + i * 12).context("VHDX parent locator truncated")?;
            let key = utf16(le32(e, 0) as usize, le16(e, 8) as usize)?;
            let value = utf16(le32(e, 4) as usize, le16(e, 10) as usize)?;
            Ok((key, value))
        })
        .collect()
}

fn build_locator(entries: &[(&str, String)]) -> Vec<u8> {
    let mut head = guid(VHDX_LOCATOR_TYPE_GUID).to_vec();
    head.extend_from_slice(&0u16.to_le_bytes());
    head.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut strings = Vec::new();
    let base = 20 + entries.len() * 12;
    let mut table = Vec::new();
    for (key, value) in entries {
        let k: Vec<u8> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let v: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let (ko, vo) = (base + strings.len(), base + strings.len() + k.len());
        table.extend_from_slice(&(ko as u32).to_le_bytes());
        table.extend_from_slice(&(vo as u32).to_le_bytes());
        table.extend_from_slice(&(k.len() as u16).to_le_bytes());
        table.extend_from_slice(&(v.len() as u16).to_le_bytes());
        strings.extend_from_slice(&k);
        strings.extend_from_slice(&v);
    }
    head.extend_from_slice(&table);
    head.extend_from_slice(&strings);
    head
}

/// `{xxxxxxxx-...}` as Windows writes it into `parent_linkage`.
fn linkage_string(g: &[u8; 16]) -> String {
    format!("{{{}}}", Uuid::from_bytes_le(*g).hyphenated())
}

fn linkage_matches(value: &str, g: &[u8; 16]) -> bool {
    Uuid::parse_str(value.trim().trim_start_matches('{').trim_end_matches('}'))
        .is_ok_and(|u| u.to_bytes_le() == *g)
}

/// Locator entries pointing at `parent` from a child stored at `child`.
fn locator_entries(child: &Path, parent: &Path, linkage: &[u8; 16]) -> Result<Vec<(&'static str, String)>> {
    let parent_abs = std::path::absolute(parent)?;
    let child_abs = std::path::absolute(child)?;
    let mut entries = vec![("parent_linkage", linkage_string(linkage))];
    if parent_abs.parent() == child_abs.parent() {
        let name = parent_abs.file_name().context("parent disk has no file name")?;
        entries.push(("relative_path", format!(".\\{}", name.to_string_lossy())));
    }
    entries.push(("absolute_win32_path", parent_abs.to_string_lossy().into_owned()));
    Ok(entries)
}

/// Finds the parent file named by a locator, relative to the child first.
fn resolve_parent(child: &Path, locator: &HashMap<String, String>) -> Option<PathBuf> {
    let dir = child.parent().unwrap_or(Path::new("."));
    let native = |s: &str| s.replace('\\', std::path::MAIN_SEPARATOR_STR);
    let relative = locator.get("relative_path").map(|r| dir.join(native(r)));
    let absolute = ["absolute_win32_path", "volume_path"]
        .into_iter()
        .filter_map(|k| locator.get(k))
        .map(|p| PathBuf::from(native(p)));
    relative.into_iter().chain(absolute).find(|p| p.is_file())
}

pub struct VhdxDisk {
    path: PathBuf,
    file: File,
    read_only: bool,
    virtual_size: u64,
    block_size: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    chunk_ratio: u64,
    bat_offset: u64,
    bat_len: u64,
    bat: Vec<u64>,
    metadata_offset: u64,
    metadata_len: u64,
    items: Vec<MetadataItem>,
    has_parent: bool,
    parent: Option<Box<VhdxDisk>>,
    /// Current header bytes and the slot (0/1) they were read from.
    header: Vec<u8>,
    header_slot: usize,
    file_guid_refreshed: bool,
    data_guid_refreshed: bool,
    file_end: u64,
    /// Fixed disk (`LeaveBlocksAllocated`): discards only write zeros.
    leave_allocated: bool,
    /// Payload space of discarded blocks. It becomes reusable once the BAT
    /// change that released it is on disk (next flush): before that, a crash
    /// could leave the old entry pointing at another block's new data.
    freed: Vec<u64>,
    reusable: Vec<u64>,
}

/// Information about a VHDX file (for `info` style output).
#[derive(Debug, Clone)]
pub struct VhdxInfo {
    pub virtual_size: u64,
    pub block_size: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub allocated_blocks: usize,
    pub parent: Option<PathBuf>,
}

impl VhdxDisk {
    /// Opens a VHDX file; differencing disks open their parent chain
    /// (read-only) as well.
    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        Self::open_inner(path, read_only, 0, true)
    }

    fn open_inner(path: &Path, read_only: bool, depth: usize, resolve: bool) -> Result<Self> {
        if depth > MAX_CHAIN_DEPTH {
            bail!("VHDX parent chain too long (loop?)");
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;

        let mut sig = [0u8; 8];
        read_exact_at(&mut file, 0, &mut sig)?;
        if &sig != FILE_SIGNATURE {
            bail!("{} is not a VHDX file", path.display());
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
            if best.as_ref().is_none_or(|b| seq > b.0) {
                best = Some((seq, slot, h));
            }
        }
        let Some((_, header_slot, header)) = best else {
            bail!("VHDX header corrupted");
        };
        if le16(&header, 66) != 1 {
            bail!("unsupported VHDX version {}", le16(&header, 66));
        }
        if header[48..64].iter().any(|&b| b != 0) {
            bail!(
                "VHDX contains an unfinished log (not detached cleanly). \
                 Please attach it once in Hyper-V/Windows and detach it again."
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
        let Some(regions) = regions else { bail!("VHDX region table corrupted") };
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
                bail!("VHDX contains an unknown required region");
            }
        }
        let (Some((bat_offset, bat_len)), Some((metadata_offset, metadata_len))) = (bat_region, md_region) else {
            bail!("VHDX without BAT or metadata region");
        };

        // Metadata
        let mut md = vec![0u8; metadata_len as usize];
        read_exact_at(&mut file, metadata_offset, &mut md)?;
        let items = parse_metadata_items(&md)?;
        let params = item(&items, FILE_PARAMETERS_GUID).context("VHDX: FileParameters missing")?;
        let block_size = le32(params, 0) as u64;
        let has_parent = le32(params, 4) & HAS_PARENT != 0;
        let leave_allocated = le32(params, 4) & 1 != 0;
        let virtual_size = le64(item(&items, VIRTUAL_DISK_SIZE_GUID).context("VHDX: size missing")?, 0);
        let logical_sector_size = le32(item(&items, LOGICAL_SECTOR_GUID).context("VHDX: sector size missing")?, 0);
        let physical_sector_size = item(&items, PHYSICAL_SECTOR_GUID).map_or(4096, |d| le32(d, 0));
        if !(MB..=256 * MB).contains(&block_size) || !block_size.is_power_of_two() {
            bail!("invalid VHDX block size {block_size}");
        }
        if ![512, 4096].contains(&logical_sector_size) {
            bail!("invalid VHDX sector size {logical_sector_size}");
        }
        let chunk_ratio = ((1u64 << 23) * logical_sector_size as u64) / block_size;
        let total_entries = bat_entries(virtual_size.div_ceil(block_size), chunk_ratio, has_parent);
        if total_entries * 8 > bat_len {
            bail!("VHDX BAT too small");
        }

        let mut raw_bat = vec![0u8; (total_entries * 8) as usize];
        read_exact_at(&mut file, bat_offset, &mut raw_bat)?;
        let bat = raw_bat
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();

        let parent = if has_parent && resolve {
            let locator = parse_locator(item(&items, PARENT_LOCATOR_GUID).context("VHDX: parent locator missing")?)?;
            let parent_path = resolve_parent(path, &locator).with_context(|| {
                format!(
                    "parent disk of {} not found ({})",
                    path.display(),
                    locator.get("relative_path").or(locator.get("absolute_win32_path")).map_or("?", |s| s.as_str())
                )
            })?;
            let parent = Self::open_inner(&parent_path, true, depth + 1, true)?;
            let linked = ["parent_linkage", "parent_linkage2"]
                .iter()
                .filter_map(|k| locator.get(*k))
                .any(|v| linkage_matches(v, &parent.data_write_guid()));
            if !linked {
                bail!(
                    "{} no longer matches its parent {} (the parent was modified)",
                    path.display(),
                    parent_path.display()
                );
            }
            if parent.virtual_size != virtual_size || parent.logical_sector_size != logical_sector_size {
                bail!("{} and its parent {} differ in size", path.display(), parent_path.display());
            }
            Some(Box::new(parent))
        } else {
            None
        };

        let file_end = align_up(file.metadata()?.len(), MB);
        Ok(VhdxDisk {
            path: path.to_path_buf(),
            file,
            read_only,
            virtual_size,
            block_size,
            logical_sector_size,
            physical_sector_size,
            chunk_ratio,
            bat_offset,
            bat_len,
            bat,
            metadata_offset,
            metadata_len,
            items,
            has_parent,
            parent,
            header,
            header_slot,
            file_guid_refreshed: false,
            data_guid_refreshed: false,
            file_end,
            leave_allocated,
            freed: Vec::new(),
            reusable: Vec::new(),
        })
    }

    pub fn info(&self) -> VhdxInfo {
        VhdxInfo {
            virtual_size: self.virtual_size,
            block_size: self.block_size,
            logical_sector_size: self.logical_sector_size,
            physical_sector_size: self.physical_sector_size,
            allocated_blocks: (0..self.data_blocks())
                .filter(|&b| self.payload_state(b).0 == PAYLOAD_FULLY_PRESENT)
                .count(),
            parent: self.parent.as_ref().map(|p| p.path.clone()),
        }
    }

    /// The header's DataWriteGuid (children reference it as `parent_linkage`).
    pub fn data_write_guid(&self) -> [u8; 16] {
        self.header[32..48].try_into().unwrap()
    }

    fn data_blocks(&self) -> u64 {
        self.virtual_size.div_ceil(self.block_size)
    }

    fn bat_index(&self, block: u64) -> usize {
        (block + block / self.chunk_ratio) as usize
    }

    /// (state, file offset of the block)
    fn payload_state(&self, block: u64) -> (u64, u64) {
        let e = self.bat[self.bat_index(block)];
        (e & 0x7, (e >> 20) * MB)
    }

    /// Virtual byte range of `block` (the last block may be shorter).
    fn block_range(&self, block: u64) -> (u64, u64) {
        let start = block * self.block_size;
        (start, self.block_size.min(self.virtual_size - start))
    }

    /// Writes both headers (each slot valid and current) after `mutate`.
    fn write_headers(&mut self, mutate: impl FnOnce(&mut [u8])) -> Result<()> {
        let mut h = self.header.clone();
        mutate(&mut h);
        let mut seq = le64(&h, 8);
        for slot in [1 - self.header_slot, self.header_slot] {
            seq += 1;
            h[8..16].copy_from_slice(&seq.to_le_bytes());
            set_checksum(&mut h);
            write_all_at(&mut self.file, HEADER_OFFSETS[slot], &h)?;
            self.file.sync_data()?;
        }
        self.header = h;
        Ok(())
    }

    /// New FileWriteGuid before the first change of the file; new
    /// DataWriteGuid before the first change of the virtual contents.
    fn refresh_headers(&mut self, data_changed: bool) -> Result<()> {
        let new_file = !self.file_guid_refreshed;
        let new_data = data_changed && !self.data_guid_refreshed;
        if !new_file && !new_data {
            return Ok(());
        }
        self.write_headers(|h| {
            if new_file {
                h[16..32].copy_from_slice(&Uuid::new_v4().to_bytes_le());
            }
            if new_data {
                h[32..48].copy_from_slice(&Uuid::new_v4().to_bytes_le());
            }
        })?;
        self.file_guid_refreshed = true;
        self.data_guid_refreshed |= data_changed;
        Ok(())
    }

    /// Reserves space for one payload block: released space of discarded
    /// blocks first, else at the end of the file. Returns the offset and
    /// whether the space is fresh (reads as zeros); reused space still holds
    /// old data that the caller must overwrite.
    fn allocate_space(&mut self) -> Result<(u64, bool)> {
        if let Some(offset) = self.reusable.pop() {
            return Ok((offset, false));
        }
        let offset = self.file_end;
        self.file.set_len(offset + self.block_size)?;
        self.file_end = offset + self.block_size;
        Ok((offset, true))
    }

    /// Writes zeros into the file (filling reused payload space).
    fn zero_file_range(&mut self, offset: u64, len: u64) -> Result<()> {
        let zeros = vec![0u8; len.min(MB) as usize];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(MB) as usize;
            write_all_at(&mut self.file, offset + done, &zeros[..n])?;
            done += n as u64;
        }
        Ok(())
    }

    /// Releases the payload of a whole block: it reads as zeros from now on
    /// (`PAYLOAD_BLOCK_ZERO`, which also hides the parent's data in a
    /// differencing disk); its file space is reused after the next flush.
    fn release_block(&mut self, block: u64) -> Result<()> {
        let (state, file_off) = self.payload_state(block);
        let idx = self.bat_index(block);
        write_all_at(&mut self.file, self.bat_offset + idx as u64 * 8, &PAYLOAD_ZERO.to_le_bytes())?;
        self.bat[idx] = PAYLOAD_ZERO;
        if matches!(state, PAYLOAD_FULLY_PRESENT | PAYLOAD_PARTIALLY_PRESENT) && file_off != 0 {
            self.freed.push(file_off);
        }
        Ok(())
    }

    /// The block reads as zeros without consulting anything below.
    fn block_reads_zero(&self, block: u64) -> bool {
        match self.payload_state(block).0 {
            PAYLOAD_ZERO => true,
            PAYLOAD_FULLY_PRESENT | PAYLOAD_PARTIALLY_PRESENT => false,
            // Not present / undefined / unmapped: whatever is below.
            _ => self.parent.is_none(),
        }
    }

    /// Marks `block` as fully present at `offset` (after its data is written).
    fn commit_block(&mut self, block: u64, offset: u64) -> Result<()> {
        let entry = ((offset / MB) << 20) | PAYLOAD_FULLY_PRESENT;
        let idx = self.bat_index(block);
        write_all_at(&mut self.file, self.bat_offset + idx as u64 * 8, &entry.to_le_bytes())?;
        self.bat[idx] = entry;
        Ok(())
    }

    /// Copies the current contents of `block` (from the parent chain or the
    /// sector bitmap) into a newly allocated, fully present block.
    fn materialize(&mut self, block: u64) -> Result<u64> {
        let (start, len) = self.block_range(block);
        let mut view = vec![0u8; len as usize];
        self.read_at(start, &mut view)?;
        let (offset, fresh) = self.allocate_space()?;
        if !fresh || view.iter().any(|&b| b != 0) {
            write_all_at(&mut self.file, offset, &view)?;
        }
        self.commit_block(block, offset)?;
        Ok(offset)
    }

    /// Reads `buf` at virtual `offset` from below this layer (parent or zeros).
    fn read_lower(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        match &mut self.parent {
            Some(p) => p.read_at(offset, buf),
            None => {
                buf.fill(0);
                Ok(())
            }
        }
    }

    /// Reads part of a partially present block using the sector bitmap.
    fn read_partial(&mut self, block: u64, in_block: u64, file_off: u64, buf: &mut [u8]) -> Result<()> {
        let ss = self.logical_sector_size as u64;
        let chunk = block / self.chunk_ratio;
        let sb = self.bat[((chunk + 1) * self.chunk_ratio + chunk) as usize];
        let sectors_per_block = self.block_size / ss;
        let first = in_block / ss;
        let last = (in_block + buf.len() as u64).div_ceil(ss);
        let base_bit = (block % self.chunk_ratio) * sectors_per_block;
        let bits = if sb & 0x7 == SB_BLOCK_PRESENT {
            let (b0, b1) = ((base_bit + first) / 8, (base_bit + last).div_ceil(8));
            let mut raw = vec![0u8; (b1 - b0) as usize];
            read_exact_at(&mut self.file, (sb >> 20) * MB + b0, &mut raw)?;
            Some((b0, raw))
        } else {
            None
        };
        let present = |s: u64| {
            bits.as_ref().is_some_and(|(b0, raw)| {
                let bit = base_bit + s;
                raw[(bit / 8 - b0) as usize] & (1 << (bit % 8)) != 0
            })
        };
        let block_start = block * self.block_size;
        let mut pos = 0usize;
        while pos < buf.len() {
            let at = in_block + pos as u64;
            let s = at / ss;
            // Extend the run while the presence stays the same.
            let here = present(s);
            let mut end_sector = s + 1;
            while end_sector < last && present(end_sector) == here {
                end_sector += 1;
            }
            let run_end = ((end_sector * ss).min(in_block + buf.len() as u64) - in_block) as usize;
            let part = &mut buf[pos..run_end];
            if here {
                read_exact_at(&mut self.file, file_off + at, part)?;
            } else {
                self.read_lower(block_start + at, part)?;
            }
            pos = run_end;
        }
        Ok(())
    }

    /// Whether this layer itself (not its parents) defines any data in the
    /// virtual range.
    fn layer_has_data(&self, start: u64, len: u64) -> bool {
        let first = start / self.block_size;
        let last = (start + len).div_ceil(self.block_size);
        (first..last.min(self.data_blocks()))
            .any(|b| matches!(self.payload_state(b).0, PAYLOAD_FULLY_PRESENT | PAYLOAD_PARTIALLY_PRESENT | PAYLOAD_ZERO))
    }

    fn check_range(&self, offset: u64, len: usize) -> Result<()> {
        if offset.checked_add(len as u64).is_none_or(|end| end > self.virtual_size) {
            bail!("access outside the disk ({offset:#x}+{len})");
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
                (PAYLOAD_FULLY_PRESENT, file_off) => read_exact_at(&mut self.file, file_off + in_block, chunk)?,
                (PAYLOAD_PARTIALLY_PRESENT, file_off) if self.has_parent => {
                    self.read_partial(block, in_block, file_off, chunk)?
                }
                (PAYLOAD_PARTIALLY_PRESENT, file_off) => read_exact_at(&mut self.file, file_off + in_block, chunk)?,
                (PAYLOAD_ZERO, _) => chunk.fill(0),
                _ => self.read_lower(offset, chunk)?,
            }
            buf = rest;
            offset += n as u64;
        }
        Ok(())
    }

    fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> Result<()> {
        if self.read_only {
            bail!("disk is read-only");
        }
        self.check_range(offset, data.len())?;
        self.refresh_headers(true)?;
        while !data.is_empty() {
            let block = offset / self.block_size;
            let in_block = offset % self.block_size;
            let n = ((self.block_size - in_block) as usize).min(data.len());
            let file_off = match self.payload_state(block) {
                (PAYLOAD_FULLY_PRESENT, off) => off,
                (state, _) => {
                    let below_is_zero = self.parent.is_none() && state != PAYLOAD_PARTIALLY_PRESENT;
                    if self.block_reads_zero(block) && data[..n].iter().all(|&b| b == 0) {
                        // Writing zeros into a block that reads as zeros: nothing to do.
                        data = &data[n..];
                        offset += n as u64;
                        continue;
                    }
                    let whole_block = in_block == 0 && n as u64 == self.block_range(block).1;
                    if below_is_zero || whole_block || state == PAYLOAD_ZERO {
                        // New space reads as zeros; the write fills in the rest.
                        let (off, fresh) = self.allocate_space()?;
                        if !fresh {
                            let len = self.block_range(block).1;
                            self.zero_file_range(off, in_block)?;
                            self.zero_file_range(off + in_block + n as u64, len - in_block - n as u64)?;
                        }
                        write_all_at(&mut self.file, off + in_block, &data[..n])?;
                        self.commit_block(block, off)?;
                        data = &data[n..];
                        offset += n as u64;
                        continue;
                    }
                    // Copy-on-write: take over the block's current contents first.
                    self.materialize(block)?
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
        // The BAT entries that released this space are durable now.
        self.reusable.append(&mut self.freed);
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Whole blocks become `PAYLOAD_BLOCK_ZERO` (their space is reused for
    /// later allocations); parts of blocks are zeroed, unless they read as
    /// zeros already. Fixed disks keep every block and are zeroed.
    fn discard(&mut self, mut offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            bail!("disk is read-only");
        }
        self.check_range(offset, len.try_into().unwrap_or(usize::MAX))?;
        let end = offset + len;
        while offset < end {
            let block = offset / self.block_size;
            let (start, block_len) = self.block_range(block);
            let n = (start + block_len).min(end) - offset;
            if self.block_reads_zero(block) {
                // nothing to do
            } else if self.leave_allocated || n < block_len {
                self.write_zeroes(offset, n)?;
            } else {
                self.refresh_headers(true)?;
                self.release_block(block)?;
            }
            offset += n;
        }
        Ok(())
    }

    fn discard_granularity(&self) -> u64 {
        if self.leave_allocated {
            4096
        } else {
            self.block_size
        }
    }

    fn discard_writes_zeros(&self) -> bool {
        self.leave_allocated
    }

    /// False only when the range certainly reads as zeros (not allocated in
    /// this layer or any parent), so copy tools can skip it without reading.
    fn may_have_data(&self, offset: u64, len: u64) -> bool {
        let first = offset / self.block_size;
        let last = (offset + len).div_ceil(self.block_size).min(self.data_blocks());
        (first..last).any(|b| match self.payload_state(b).0 {
            PAYLOAD_FULLY_PRESENT | PAYLOAD_PARTIALLY_PRESENT => true,
            PAYLOAD_ZERO => false,
            _ => self.parent.as_ref().is_some_and(|p| {
                let (start, blen) = self.block_range(b);
                p.may_have_data(start, blen)
            }),
        })
    }
}

/// Size parameters of a new VHDX file.
struct Layout {
    size: u64,
    block_size: u64,
    logical_sector: u32,
    physical_sector: u32,
    /// Parent locator and DataWriteGuid for differencing disks.
    parent: Option<(Vec<u8>, [u8; 16])>,
}

fn create_file(path: &Path, layout: &Layout) -> Result<()> {
    const LOG_OFFSET: u64 = MB;
    const LOG_LENGTH: u64 = MB;
    const METADATA_OFFSET: u64 = 2 * MB;
    const METADATA_LENGTH: u64 = MB;
    const BAT_OFFSET: u64 = 3 * MB;

    let chunk_ratio = ((1u64 << 23) * layout.logical_sector as u64) / layout.block_size;
    let data_blocks = layout.size.div_ceil(layout.block_size);
    let total_entries = bat_entries(data_blocks, chunk_ratio, layout.parent.is_some());
    let bat_length = align_up(total_entries * 8, MB);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;

    // File type identifier
    let mut ident = vec![0u8; 64 * KB as usize];
    ident[0..8].copy_from_slice(FILE_SIGNATURE);
    for (i, unit) in "VirtualCraft".encode_utf16().enumerate() {
        ident[8 + i * 2..10 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    write_all_at(&mut file, 0, &ident)?;

    // Headers (a differencing disk starts with its parent's DataWriteGuid,
    // like disks created by Windows).
    let file_write = Uuid::new_v4().to_bytes_le();
    let data_write = layout.parent.as_ref().map_or_else(|| Uuid::new_v4().to_bytes_le(), |(_, g)| *g);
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

    // Metadata region
    let mut params = [0u8; 8];
    params[0..4].copy_from_slice(&(layout.block_size as u32).to_le_bytes());
    if layout.parent.is_some() {
        params[4..8].copy_from_slice(&HAS_PARENT.to_le_bytes());
    }
    let mut items: Vec<MetadataItem> = vec![
        (guid(FILE_PARAMETERS_GUID), params.to_vec(), IS_REQUIRED),
        (guid(VIRTUAL_DISK_SIZE_GUID), layout.size.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (guid(PAGE83_GUID), Uuid::new_v4().to_bytes_le().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (guid(LOGICAL_SECTOR_GUID), layout.logical_sector.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
        (guid(PHYSICAL_SECTOR_GUID), layout.physical_sector.to_le_bytes().to_vec(), IS_VIRTUAL_DISK | IS_REQUIRED),
    ];
    if let Some((locator, _)) = &layout.parent {
        items.push((guid(PARENT_LOCATOR_GUID), locator.clone(), IS_REQUIRED));
    }
    write_all_at(&mut file, METADATA_OFFSET, &build_metadata(&items, METADATA_LENGTH as usize)?)?;

    // Empty log and BAT (all blocks NOT_PRESENT).
    file.set_len(BAT_OFFSET + bat_length)?;
    file.sync_all()?;
    Ok(())
}

/// Creates an empty dynamically expanding VHDX.
pub fn create_dynamic(path: &Path, size: u64, block_size: u32) -> Result<()> {
    if size == 0 {
        bail!("disk size must be greater than 0");
    }
    create_file(
        path,
        &Layout {
            size: align_up(size, MB),
            block_size: block_size as u64,
            logical_sector: 512,
            physical_sector: 4096,
            parent: None,
        },
    )
}

/// Creates an empty dynamic VHDX with the geometry of an existing disk.
pub fn create_dynamic_like(path: &Path, size: u64, block_size: u32, logical_sector: u32, physical_sector: u32) -> Result<()> {
    if size == 0 {
        bail!("disk size must be greater than 0");
    }
    create_file(
        path,
        &Layout {
            size: align_up(size, MB),
            block_size: block_size as u64,
            logical_sector,
            physical_sector,
            parent: None,
        },
    )
}

/// Grows the virtual size of a dynamic VHDX to `new_size` (rounded up to
/// 1 MiB) and returns the resulting size. Shrinking and differencing or
/// fixed disks are refused. The BAT grows in place when its region has room,
/// otherwise it is moved to the end of the file (region tables updated in
/// both copies); only then is the size metadata switched, so an interrupted
/// resize leaves a valid disk of the old size.
pub fn grow(path: &Path, new_size: u64) -> Result<u64> {
    let mut d = VhdxDisk::open(path, false)?;
    if d.has_parent {
        bail!("{} is a differencing disk and cannot be resized", path.display());
    }
    let params = item(&d.items, FILE_PARAMETERS_GUID).context("VHDX: FileParameters missing")?;
    if le32(params, 4) & 1 != 0 {
        bail!("{} is a fixed disk and cannot be resized", path.display());
    }
    let new_size = align_up(new_size, MB);
    if new_size < d.virtual_size {
        bail!("shrinking a disk is not supported ({} -> {} bytes)", d.virtual_size, new_size);
    }
    if new_size == d.virtual_size {
        return Ok(new_size);
    }
    d.refresh_headers(true)?;

    let old_entries = d.bat.len();
    let new_entries = bat_entries(new_size.div_ceil(d.block_size), d.chunk_ratio, false) as usize;
    let mut raw_bat: Vec<u8> = d.bat.iter().flat_map(|e| e.to_le_bytes()).collect();
    raw_bat.resize(new_entries * 8, 0);
    if raw_bat.len() as u64 <= d.bat_len {
        write_all_at(&mut d.file, d.bat_offset + old_entries as u64 * 8, &raw_bat[old_entries * 8..])?;
    } else {
        // Move the BAT behind the current end of the file.
        let new_len = align_up(raw_bat.len() as u64, MB);
        let new_off = d.file_end;
        d.file.set_len(new_off + new_len)?;
        d.file_end = new_off + new_len;
        write_all_at(&mut d.file, new_off, &raw_bat)?;
        d.file.sync_data()?;
        let mut region = vec![0u8; REGION_SIZE];
        let mut found = false;
        for &off in &REGION_OFFSETS {
            read_exact_at(&mut d.file, off, &mut region)?;
            if &region[0..4] == b"regi" && checksum_ok(&region) {
                found = true;
                break;
            }
        }
        if !found {
            bail!("VHDX region table corrupted");
        }
        for i in 0..le32(&region, 8) as usize {
            let e = &mut region[16 + i * 32..16 + (i + 1) * 32];
            if e[0..16] == guid(BAT_GUID) {
                e[16..24].copy_from_slice(&new_off.to_le_bytes());
                e[24..28].copy_from_slice(&(new_len as u32).to_le_bytes());
            }
        }
        set_checksum(&mut region);
        for &off in &REGION_OFFSETS {
            write_all_at(&mut d.file, off, &region)?;
        }
    }
    d.file.sync_data()?;

    let mut items = d.items.clone();
    let size_item = items
        .iter_mut()
        .find(|(g, _, _)| *g == guid(VIRTUAL_DISK_SIZE_GUID))
        .context("VHDX: size missing")?;
    size_item.1 = new_size.to_le_bytes().to_vec();
    let md = build_metadata(&items, d.metadata_len as usize)?;
    write_all_at(&mut d.file, d.metadata_offset, &md)?;
    d.file.sync_all()?;
    Ok(new_size)
}

/// Creates an empty differencing VHDX on top of `parent` (which must not
/// change afterwards).
pub fn create_differencing(path: &Path, parent: &Path) -> Result<()> {
    let p = VhdxDisk::open(parent, true)?;
    let linkage = p.data_write_guid();
    let locator = build_locator(&locator_entries(path, parent, &linkage)?);
    create_file(
        path,
        &Layout {
            size: p.virtual_size,
            block_size: DIFFERENCING_BLOCK_SIZE as u64,
            logical_sector: p.logical_sector_size,
            physical_sector: p.physical_sector_size,
            parent: Some((locator, linkage)),
        },
    )
}

/// Parent file of a differencing VHDX (`None` for fixed/dynamic disks).
pub fn parent_of(path: &Path) -> Result<Option<PathBuf>> {
    Ok(VhdxDisk::open(path, true)?.parent.map(|p| p.path))
}

/// Identity of a disk's current contents (its DataWriteGuid as Windows writes
/// it into `parent_linkage`); differencing children refer to it, so a change
/// shows up as a different value.
pub fn data_write_id(path: &Path) -> Result<String> {
    Ok(linkage_string(&VhdxDisk::open(path, true)?.data_write_guid()))
}

/// Merges the parent of the differencing disk at `path` into it and links it
/// to the grandparent instead (or makes it a standalone dynamic disk). The
/// parent itself is not modified; afterwards nothing on this chain needs it.
///
/// Every step leaves a valid disk: blocks are copied before the parent
/// locator is switched, and the disk's DataWriteGuid is kept (its virtual
/// contents never change), so differencing disks on top of it stay valid.
pub fn merge_parent_into(path: &Path) -> Result<()> {
    let mut child = VhdxDisk::open(path, false)?;
    let parent = child.parent.as_ref().context("disk has no parent")?;
    let grandparent = parent.parent.as_ref().map(|g| g.path.clone());
    for block in 0..child.data_blocks() {
        let (state, _) = child.payload_state(block);
        if matches!(state, PAYLOAD_FULLY_PRESENT | PAYLOAD_ZERO) {
            continue;
        }
        let (start, len) = child.block_range(block);
        let needed = state == PAYLOAD_PARTIALLY_PRESENT || child.parent.as_ref().is_some_and(|p| p.layer_has_data(start, len));
        if needed {
            child.refresh_headers(false)?;
            child.materialize(block)?;
        }
    }
    child.flush()?;
    drop(child);
    relink(path, grandparent.as_deref())
}

/// Rewrites the parent locator of `path` to point at `parent`, or turns the
/// disk into a standalone dynamic disk. Its blocks must already contain
/// everything the old parent provided beyond `parent`.
fn relink(path: &Path, parent: Option<&Path>) -> Result<()> {
    let mut disk = VhdxDisk::open_inner(path, false, 0, false)?;
    let locator_guid = guid(PARENT_LOCATOR_GUID);
    let mut items: Vec<MetadataItem> = disk.items.iter().filter(|(g, _, _)| *g != locator_guid).cloned().collect();
    let params = items
        .iter_mut()
        .find(|(g, _, _)| *g == guid(FILE_PARAMETERS_GUID))
        .context("VHDX: FileParameters missing")?;
    let mut flags = le32(&params.1, 4);
    let locator = match parent {
        Some(parent_path) => {
            let p = VhdxDisk::open(parent_path, true)?;
            if p.virtual_size != disk.virtual_size || p.logical_sector_size != disk.logical_sector_size {
                bail!("{} and {} differ in size", path.display(), parent_path.display());
            }
            flags |= HAS_PARENT;
            Some(build_locator(&locator_entries(path, parent_path, &p.data_write_guid())?))
        }
        None => {
            // A dynamic disk: no partially present blocks, no sector bitmaps.
            if (0..disk.data_blocks()).any(|b| disk.payload_state(b).0 == PAYLOAD_PARTIALLY_PRESENT) {
                bail!("{} still has partially present blocks", path.display());
            }
            for chunk in 0..disk.data_blocks().div_ceil(disk.chunk_ratio) {
                let idx = ((chunk + 1) * disk.chunk_ratio + chunk) as usize;
                if idx < disk.bat.len() && disk.bat[idx] != 0 {
                    write_all_at(&mut disk.file, disk.bat_offset + idx as u64 * 8, &0u64.to_le_bytes())?;
                    disk.bat[idx] = 0;
                }
            }
            flags &= !HAS_PARENT;
            None
        }
    };
    params.1[4..8].copy_from_slice(&flags.to_le_bytes());
    if let Some(locator) = locator {
        items.push((locator_guid, locator, IS_REQUIRED));
    }
    disk.refresh_headers(false)?;
    let md = build_metadata(&items, disk.metadata_len as usize)?;
    write_all_at(&mut disk.file, disk.metadata_offset, &md)?;
    disk.file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vc-vhdx-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
    }

    fn read(path: &Path, offset: u64, len: usize) -> Vec<u8> {
        let mut d = VhdxDisk::open(path, true).unwrap();
        let mut buf = vec![0u8; len];
        d.read_at(offset, &mut buf).unwrap();
        buf
    }

    fn write(path: &Path, offset: u64, data: &[u8]) {
        let mut d = VhdxDisk::open(path, false).unwrap();
        d.write_at(offset, data).unwrap();
        d.flush().unwrap();
    }

    #[test]
    fn create_write_read() {
        let dir = temp_dir();
        let path = dir.join("d.vhdx");
        create_dynamic(&path, 100 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        {
            let mut d = VhdxDisk::open(&path, false).unwrap();
            assert_eq!(d.size(), 100 * MB);
            let mut buf = vec![0xAAu8; 4096];
            d.read_at(50 * MB, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0));
            // Crosses the 32 MiB block boundary.
            d.write_at(32 * MB - 1000, &pattern(70_000, 0)).unwrap();
            d.flush().unwrap();
        }
        assert_eq!(read(&path, 32 * MB - 1000, 70_000), pattern(70_000, 0));
        assert_eq!(VhdxDisk::open(&path, true).unwrap().info().allocated_blocks, 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn differencing_chain_copy_on_write() {
        let dir = temp_dir();
        let (base, child, grandchild) = (dir.join("base.vhdx"), dir.join("child.vhdx"), dir.join("gc.vhdx"));
        create_dynamic(&base, 40 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        write(&base, 0, &pattern(3 * MB as usize, 1));
        write(&base, 33 * MB, &pattern(4096, 2));

        create_differencing(&child, &base).unwrap();
        assert_eq!(parent_of(&child).unwrap().as_deref(), Some(base.as_path()));
        assert_eq!(read(&child, 0, 3 * MB as usize), pattern(3 * MB as usize, 1));
        // A small write inside the first 2 MiB block keeps the rest of it.
        write(&child, 1000, &pattern(512, 9));
        let mut expected = pattern(3 * MB as usize, 1);
        expected[1000..1512].copy_from_slice(&pattern(512, 9));
        assert_eq!(read(&child, 0, 3 * MB as usize), expected);
        assert_eq!(read(&base, 0, 3 * MB as usize), pattern(3 * MB as usize, 1), "parent unchanged");
        // Zeros written into the child must hide the parent's data.
        write(&child, 33 * MB, &[0u8; 4096]);
        assert!(read(&child, 33 * MB, 4096).iter().all(|&b| b == 0));

        create_differencing(&grandchild, &child).unwrap();
        write(&grandchild, 2 * MB, &pattern(4096, 5));
        let mut gc_expected = expected.clone();
        gc_expected[2 * MB as usize..2 * MB as usize + 4096].copy_from_slice(&pattern(4096, 5));
        assert_eq!(read(&grandchild, 0, 3 * MB as usize), gc_expected);

        // Merge child into grandchild: same view, now directly on base.
        merge_parent_into(&grandchild).unwrap();
        assert_eq!(parent_of(&grandchild).unwrap().as_deref(), Some(base.as_path()));
        std::fs::remove_file(&child).unwrap();
        assert_eq!(read(&grandchild, 0, 3 * MB as usize), gc_expected);
        assert!(read(&grandchild, 33 * MB, 4096).iter().all(|&b| b == 0));

        // Merge base too: standalone dynamic disk with the same view.
        merge_parent_into(&grandchild).unwrap();
        assert_eq!(parent_of(&grandchild).unwrap(), None);
        std::fs::remove_file(&base).unwrap();
        assert_eq!(read(&grandchild, 0, 3 * MB as usize), gc_expected);
        assert!(read(&grandchild, 33 * MB, 4096).iter().all(|&b| b == 0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn merge_keeps_children_valid() {
        // a <- b <- c: merging a into b must not invalidate c.
        let dir = temp_dir();
        let (a, b, c) = (dir.join("a.vhdx"), dir.join("b.vhdx"), dir.join("c.vhdx"));
        create_dynamic(&a, 8 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        write(&a, 0, &pattern(4096, 3));
        create_differencing(&b, &a).unwrap();
        write(&b, 4096, &pattern(4096, 4));
        create_differencing(&c, &b).unwrap();
        merge_parent_into(&b).unwrap();
        std::fs::remove_file(&a).unwrap();
        let mut expected = pattern(4096, 3);
        expected.extend(pattern(4096, 4));
        assert_eq!(read(&c, 0, 8192), expected);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn modified_parent_is_detected() {
        let dir = temp_dir();
        let (base, child) = (dir.join("base.vhdx"), dir.join("child.vhdx"));
        create_dynamic(&base, 8 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        create_differencing(&child, &base).unwrap();
        write(&base, 0, b"changed");
        assert!(VhdxDisk::open(&child, true).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn discard_releases_blocks_and_reuses_space() {
        let dir = temp_dir();
        let path = dir.join("d.vhdx");
        create_dynamic(&path, 100 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        let file_len = |p: &Path| std::fs::metadata(p).unwrap().len();
        {
            let mut d = VhdxDisk::open(&path, false).unwrap();
            d.write_at(0, &pattern(70 * MB as usize, 7)).unwrap(); // blocks 0, 1, 2
            d.flush().unwrap();
            assert_eq!(d.info().allocated_blocks, 3);
            // Block 1 whole, plus a piece of block 2.
            d.discard(32 * MB, 33 * MB).unwrap();
            assert_eq!(d.info().allocated_blocks, 2);
            let mut buf = vec![0xFFu8; 34 * MB as usize];
            d.read_at(32 * MB, &mut buf).unwrap();
            assert!(buf[..33 * MB as usize].iter().all(|&b| b == 0));
            assert_eq!(&buf[33 * MB as usize..], &pattern(70 * MB as usize, 7)[65 * MB as usize..66 * MB as usize]);
            // Discarding what reads as zeros already changes nothing.
            d.discard(90 * MB, 10 * MB).unwrap();
            assert_eq!(d.info().allocated_blocks, 2);
            d.flush().unwrap();
        }
        // Persistent; the freed space is reused (the file does not grow) and
        // a partial write into it does not expose the old data.
        assert!(read(&path, 32 * MB, 32 * MB as usize).iter().all(|&b| b == 0));
        let before = file_len(&path);
        {
            let mut d = VhdxDisk::open(&path, false).unwrap();
            d.discard(0, 32 * MB).unwrap();
            d.flush().unwrap();
            d.write_at(96 * MB + 512, &pattern(512, 3)).unwrap();
            d.flush().unwrap();
        }
        assert_eq!(file_len(&path), before);
        let got = read(&path, 96 * MB, 4 * MB as usize);
        let mut expected = vec![0u8; 4 * MB as usize];
        expected[512..1024].copy_from_slice(&pattern(512, 3));
        assert_eq!(got, expected);
        assert!(read(&path, 0, 32 * MB as usize).iter().all(|&b| b == 0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn discard_in_child_hides_parent() {
        let dir = temp_dir();
        let (base, child) = (dir.join("base.vhdx"), dir.join("child.vhdx"));
        create_dynamic(&base, 16 * MB, DEFAULT_BLOCK_SIZE).unwrap();
        let data = pattern(16 * MB as usize, 1);
        write(&base, 0, &data);
        create_differencing(&child, &base).unwrap();
        {
            let mut d = VhdxDisk::open(&child, false).unwrap();
            // Whole 2 MiB blocks 1 and 2 (never written in the child), a piece
            // of block 5 and an already copied block 6.
            d.write_at(12 * MB, &pattern(4096, 2)).unwrap();
            d.discard(2 * MB, 4 * MB).unwrap();
            d.discard(10 * MB + 4096, 8192).unwrap();
            d.discard(12 * MB, 2 * MB).unwrap();
            d.flush().unwrap();
        }
        let mut expected = data.clone();
        expected[2 * MB as usize..6 * MB as usize].fill(0);
        expected[10 * MB as usize + 4096..10 * MB as usize + 12288].fill(0);
        expected[12 * MB as usize..14 * MB as usize].fill(0);
        assert_eq!(read(&child, 0, 16 * MB as usize), expected);
        assert_eq!(read(&base, 0, 16 * MB as usize), data, "parent unchanged");
        // Merging the parent in keeps the discarded ranges zero.
        merge_parent_into(&child).unwrap();
        std::fs::remove_file(&base).unwrap();
        assert_eq!(read(&child, 0, 16 * MB as usize), expected);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locator_roundtrip() {
        let g = Uuid::new_v4().to_bytes_le();
        let data = build_locator(&[("parent_linkage", linkage_string(&g)), ("relative_path", ".\\a.vhdx".into())]);
        let map = parse_locator(&data).unwrap();
        assert!(linkage_matches(&map["parent_linkage"], &g));
        assert_eq!(map["relative_path"], ".\\a.vhdx");
    }
}
