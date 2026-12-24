//! Live snapshots of the native VM: the state file (named sections of
//! JSON, raw bytes or sparse guest memory) and the helpers devices use to
//! save and restore their registers.
//!
//! ```text
//! "VCRAFT-VMSTATE\0\0" version:u32
//! section*: name_len:u16 name kind:u8 len:u64 data
//! ```
//!
//! Sparse memory sections hold `(page index: u64, 4 KiB page)` pairs for
//! every page that is not all zeros.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::Value;

const MAGIC: &[u8; 16] = b"VCRAFT-VMSTATE\0\0";
const VERSION: u32 = 1;
const KIND_JSON: u8 = 0;
const KIND_BYTES: u8 = 1;
const KIND_PAGES: u8 = 2;
pub const PAGE: usize = 4096;

/// Saves the listed fields of `$s` into a JSON object.
macro_rules! save_fields {
    ($s:expr; $($f:ident),* $(,)?) => {{
        let mut m = serde_json::Map::new();
        $( m.insert(stringify!($f).to_string(), serde_json::to_value(&$s.$f).expect("device state is serializable")); )*
        serde_json::Value::Object(m)
    }};
}

/// Restores fields saved with `save_fields!`.
macro_rules! load_fields {
    ($s:expr, $v:expr; $($f:ident),* $(,)?) => {
        $( $s.$f = $crate::state::field($v, stringify!($f))?; )*
    };
}

pub(crate) use {load_fields, save_fields};

/// Reads one field of a saved device state.
pub fn field<T: DeserializeOwned>(state: &Value, name: &str) -> Result<T> {
    let v = state.get(name).with_context(|| format!("state field {name} missing"))?;
    serde_json::from_value(v.clone()).with_context(|| format!("state field {name}"))
}

/// serde for `Option<Instant>` fields: stored as their age in nanoseconds,
/// so that the restored instant lies just as far in the past.
pub mod age_opt {
    use std::time::Instant;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(i: &Option<Instant>, s: S) -> Result<S::Ok, S::Error> {
        match i {
            Some(i) => s.serialize_some(&(i.elapsed().as_nanos() as u64)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Instant>, D::Error> {
        Ok(Option::<u64>::deserialize(d)?.map(super::instant_aged))
    }
}

/// The instant `nanos` nanoseconds ago.
pub fn instant_aged(nanos: u64) -> Instant {
    let now = Instant::now();
    now.checked_sub(Duration::from_nanos(nanos)).unwrap_or(now)
}

/// Writes a state file section by section.
pub struct StateWriter {
    w: BufWriter<File>,
}

impl StateWriter {
    pub fn create(path: &Path) -> Result<Self> {
        let f = File::create(path).with_context(|| format!("create {}", path.display()))?;
        let mut w = BufWriter::with_capacity(1 << 20, f);
        w.write_all(MAGIC)?;
        w.write_all(&VERSION.to_le_bytes())?;
        Ok(StateWriter { w })
    }

    fn header(&mut self, name: &str, kind: u8, len: u64) -> Result<()> {
        self.w.write_all(&(name.len() as u16).to_le_bytes())?;
        self.w.write_all(name.as_bytes())?;
        self.w.write_all(&[kind])?;
        self.w.write_all(&len.to_le_bytes())?;
        Ok(())
    }

    pub fn json(&mut self, name: &str, value: &Value) -> Result<()> {
        let data = serde_json::to_vec(value)?;
        self.header(name, KIND_JSON, data.len() as u64)?;
        self.w.write_all(&data)?;
        Ok(())
    }

    pub fn bytes(&mut self, name: &str, data: &[u8]) -> Result<()> {
        self.header(name, KIND_BYTES, data.len() as u64)?;
        self.w.write_all(data)?;
        Ok(())
    }

    /// Writes the non-zero pages of a memory range; `read` copies one page
    /// at the given byte offset.
    pub fn pages(&mut self, name: &str, size: u64, mut read: impl FnMut(u64, &mut [u8]) -> Result<()>) -> Result<()> {
        // The length is only known afterwards: write a placeholder.
        self.header(name, KIND_PAGES, 0)?;
        self.w.flush()?;
        let len_pos = self.w.get_mut().stream_position()? - 8;
        let mut page = vec![0u8; PAGE];
        let mut len = 0u64;
        for index in 0..size / PAGE as u64 {
            read(index * PAGE as u64, &mut page)?;
            if page.iter().all(|&b| b == 0) {
                continue;
            }
            self.w.write_all(&index.to_le_bytes())?;
            self.w.write_all(&page)?;
            len += 8 + PAGE as u64;
        }
        self.w.flush()?;
        let f = self.w.get_mut();
        let end = f.stream_position()?;
        f.seek(SeekFrom::Start(len_pos))?;
        f.write_all(&len.to_le_bytes())?;
        f.seek(SeekFrom::Start(end))?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        self.w.flush()?;
        self.w.get_ref().sync_all()?;
        Ok(())
    }
}

/// A state file opened for reading: section headers are indexed, data is
/// read on demand.
pub struct StateReader {
    f: BufReader<File>,
    sections: HashMap<String, (u8, u64, u64)>,
}

impl StateReader {
    pub fn open(path: &Path) -> Result<Self> {
        let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let total = f.metadata()?.len();
        let mut f = BufReader::with_capacity(1 << 20, f);
        let mut magic = [0u8; 16];
        f.read_exact(&mut magic)?;
        let mut version = [0u8; 4];
        f.read_exact(&mut version)?;
        if &magic != MAGIC {
            bail!("{} is not a VirtualCraft VM state", path.display());
        }
        if u32::from_le_bytes(version) != VERSION {
            bail!("{}: unsupported VM state version", path.display());
        }
        let mut sections = HashMap::new();
        let mut pos = 20u64;
        while pos < total {
            let mut n = [0u8; 2];
            f.read_exact(&mut n)?;
            let mut name = vec![0u8; u16::from_le_bytes(n) as usize];
            f.read_exact(&mut name)?;
            let mut kind = [0u8; 1];
            f.read_exact(&mut kind)?;
            let mut len = [0u8; 8];
            f.read_exact(&mut len)?;
            let len = u64::from_le_bytes(len);
            let data = pos + 2 + name.len() as u64 + 1 + 8;
            if data.checked_add(len).is_none_or(|end| end > total) {
                bail!("{} is truncated", path.display());
            }
            sections.insert(String::from_utf8_lossy(&name).into_owned(), (kind[0], data, len));
            f.seek(SeekFrom::Start(data + len))?;
            pos = data + len;
        }
        Ok(StateReader { f, sections })
    }

    fn raw(&mut self, name: &str, kind: u8) -> Result<Vec<u8>> {
        let &(k, pos, len) = self.sections.get(name).with_context(|| format!("VM state has no section {name}"))?;
        if k != kind {
            bail!("VM state section {name} has the wrong type");
        }
        self.f.seek(SeekFrom::Start(pos))?;
        let mut data = vec![0u8; len as usize];
        self.f.read_exact(&mut data)?;
        Ok(data)
    }

    pub fn json(&mut self, name: &str) -> Result<Value> {
        Ok(serde_json::from_slice(&self.raw(name, KIND_JSON)?)?)
    }

    pub fn bytes(&mut self, name: &str) -> Result<Vec<u8>> {
        self.raw(name, KIND_BYTES)
    }

    pub fn has(&self, name: &str) -> bool {
        self.sections.contains_key(name)
    }

    /// Restores a memory range: saved pages are written, every other page
    /// of `size` bytes is zeroed if it is not zero already.
    pub fn pages(
        &mut self,
        name: &str,
        size: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
        mut write: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let &(k, pos, len) = self.sections.get(name).with_context(|| format!("VM state has no section {name}"))?;
        if k != KIND_PAGES || len % (8 + PAGE as u64) != 0 {
            bail!("VM state section {name} is invalid");
        }
        self.f.seek(SeekFrom::Start(pos))?;
        let pages = size / PAGE as u64;
        let zero = vec![0u8; PAGE];
        let mut current = vec![0u8; PAGE];
        let mut page = vec![0u8; PAGE];
        let mut next = 0u64;
        let count = len / (8 + PAGE as u64);
        for n in 0..=count {
            // The page after the last saved one is `pages` (clears the rest).
            let idx = if n < count {
                let mut idx = [0u8; 8];
                self.f.read_exact(&mut idx)?;
                self.f.read_exact(&mut page)?;
                u64::from_le_bytes(idx)
            } else {
                pages
            };
            if idx > pages || idx < next || (n < count && idx == pages) {
                bail!("VM state section {name} is invalid");
            }
            for i in next..idx {
                read(i * PAGE as u64, &mut current)?;
                if current.iter().any(|&b| b != 0) {
                    write(i * PAGE as u64, &zero)?;
                }
            }
            if n < count {
                write(idx * PAGE as u64, &page)?;
            }
            next = idx + 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_roundtrip_with_sparse_pages() {
        let path = std::env::temp_dir().join(format!("vc-state-{}.vmstate", std::process::id()));
        let mut mem = vec![0u8; 8 * PAGE];
        mem[PAGE + 7] = 1;
        mem[6 * PAGE] = 2;
        let mut w = StateWriter::create(&path).unwrap();
        w.json("dev", &serde_json::json!({ "a": 5 })).unwrap();
        w.pages("ram", mem.len() as u64, |off, buf| {
            buf.copy_from_slice(&mem[off as usize..off as usize + PAGE]);
            Ok(())
        })
        .unwrap();
        w.bytes("blob", b"xyz").unwrap();
        w.finish().unwrap();
        // Two non-zero pages: 2 * (index + page) bytes of memory data.
        assert!(std::fs::metadata(&path).unwrap().len() < 3 * PAGE as u64);

        let mut r = StateReader::open(&path).unwrap();
        assert_eq!(r.json("dev").unwrap()["a"], 5);
        assert_eq!(r.bytes("blob").unwrap(), b"xyz");
        // The target holds stale data in a page that was zero when saved.
        let mut target = vec![0u8; 8 * PAGE];
        target[3 * PAGE] = 9;
        let cell = std::cell::RefCell::new(&mut target);
        r.pages(
            "ram",
            mem.len() as u64,
            |off, buf| {
                buf.copy_from_slice(&cell.borrow()[off as usize..off as usize + PAGE]);
                Ok(())
            },
            |off, data| {
                cell.borrow_mut()[off as usize..off as usize + PAGE].copy_from_slice(data);
                Ok(())
            },
        )
        .unwrap();
        assert!(target == mem, "saved pages written, stale page zeroed");
        assert!(r.json("missing").is_err());
        std::fs::remove_file(path).unwrap();
    }
}

#[cfg(test)]
mod hostile_file_tests {
    use super::*;

    #[test]
    fn a_section_longer_than_the_address_space_is_truncated_not_an_overflow() {
        let path = std::env::temp_dir().join(format!("vc-state-huge-{}.vmstate", std::process::id()));
        let mut f = MAGIC.to_vec();
        f.extend_from_slice(&VERSION.to_le_bytes());
        f.extend_from_slice(&1u16.to_le_bytes());
        f.push(b'x');
        f.push(KIND_BYTES);
        f.extend_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&path, f).unwrap();
        let err = StateReader::open(&path).err().expect("must be refused");
        std::fs::remove_file(&path).unwrap();
        assert!(err.to_string().contains("truncated"));
    }
}
