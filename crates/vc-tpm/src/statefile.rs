//! Encryption of machine states: the files of live snapshots, which hold the
//! guest's memory. A VM with an encrypted TPM state has these encrypted too,
//! because the memory holds what the TPM gave out (BitLocker's volume key).
//!
//! ```text
//! "VCRAFT-VMSTATE\0\0" version:u32 = 2
//! salt:[32] key_id:[16] vm:[16] snapshot:[16]
//! info_len:u32 info            JSON, readable without the key
//! chunk*                       up to 1 MiB of data, encrypted, + 16 bytes tag
//! ```
//!
//! What is encrypted are the bytes of a plain state file (version 1), then
//! `(offset: u64, value: u64)` for each patch ([`SealedWriter::patch`]), the
//! length of the data and the number of patches; zeros before them keep all
//! of that in the last chunk.
//!
//! * The file has a key of its own: HMAC-SHA256 with the VM's data key over
//!   a label and the whole header. The random salt makes it unique; a changed
//!   header, another VM, key or snapshot gives another key, so that no chunk
//!   opens.
//! * Each chunk is one ChaCha20-Poly1305 box. Its nonce is the chunk's index
//!   and whether it is the last one, so chunks cannot be moved, repeated or
//!   left out, and a file cut between two chunks has no valid last one.
//! * No byte is handed out before the tag of its chunk was checked. Opening
//!   checks the first and the last chunk.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::Mutex;
use std::thread::JoinHandle;

use anyhow::{bail, ensure, Context, Result};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::StateKey;

pub const MAGIC: &[u8; 16] = b"VCRAFT-VMSTATE\0\0";
/// Version of plain state files.
pub const PLAIN: u32 = 1;
/// Version of encrypted state files.
pub const SEALED: u32 = 2;

const KEY_LABEL: &[u8] = b"virtualcraft machine state, file key\0";
/// Magic, version, salt, three IDs, length of the info.
const HEAD: usize = 16 + 4 + 32 + 3 * 16 + 4;
/// More would be no CPU description.
const MAX_INFO: usize = 1 << 20;
const TAG: usize = 16;
/// End of the plain text: length of the data, number of patches.
const TRAILER: usize = 8 + 4;
pub const CHUNK: usize = 1 << 20;
const SLOT: usize = CHUNK + TAG;
/// Chunks worked on at once, each by a thread.
const BATCH: usize = 8;

/// An encrypted state that must not be used: damaged, cut off, replaced, or
/// for another key. Starting without it would lose it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusable(pub String);

impl std::fmt::Display for Unusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unusable {}

impl Unusable {
    /// Whether `e` comes from one (also through `io::Error`).
    pub fn caused(e: &anyhow::Error) -> bool {
        e.is::<Unusable>()
            || e.chain().any(|c| {
                c.is::<Unusable>()
                    || c.downcast_ref::<io::Error>().and_then(|e| e.get_ref()).is_some_and(|inner| inner.is::<Unusable>())
            })
    }
}

fn damaged(what: &str) -> Unusable {
    Unusable(format!("the encrypted machine state is damaged or was modified ({what})"))
}

fn as_io(e: Unusable) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// What an encrypted state says about itself without the key. Only opening
/// it proves any of this.
#[derive(Debug, Clone)]
pub struct Header {
    pub key_id: [u8; 16],
    pub vm: [u8; 16],
    pub snapshot: [u8; 16],
    /// The processor the state needs (`cpu` of its `machine` section).
    pub info: Value,
    raw: Vec<u8>,
}

impl Header {
    fn new(key: &StateKey, snapshot: [u8; 16], info: &Value) -> Result<Header> {
        let text = serde_json::to_vec(info)?;
        ensure!(text.len() <= MAX_INFO, "description of the machine too long");
        let mut raw = Vec::with_capacity(HEAD + text.len());
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&SEALED.to_le_bytes());
        raw.extend_from_slice(&crate::random(32));
        raw.extend_from_slice(key.id());
        raw.extend_from_slice(key.vm());
        raw.extend_from_slice(&snapshot);
        raw.extend_from_slice(&(text.len() as u32).to_le_bytes());
        raw.extend_from_slice(&text);
        Ok(Header { key_id: *key.id(), vm: *key.vm(), snapshot, info: info.clone(), raw })
    }

    /// The header of the state in `f`, or `None` for a plain state.
    fn read(f: &mut impl Read) -> Result<Option<Header>> {
        let mut raw = vec![0u8; 20];
        f.read_exact(&mut raw).map_err(|_| Unusable("the file is no machine state, or it is cut off".into()))?;
        if raw[..16] != MAGIC[..] {
            return Err(Unusable("the file is no machine state".into()).into());
        }
        match u32::from_le_bytes(raw[16..20].try_into().unwrap()) {
            PLAIN => return Ok(None),
            SEALED => {}
            v => return Err(Unusable(format!("the machine state needs a newer VirtualCraft version (format {v})")).into()),
        }
        let cut = |_| damaged("cut off");
        raw.resize(HEAD, 0);
        f.read_exact(&mut raw[20..]).map_err(cut)?;
        let id = |at: usize| -> [u8; 16] { raw[at..at + 16].try_into().unwrap() };
        let (key_id, vm, snapshot) = (id(52), id(68), id(84));
        let len = u32::from_le_bytes(raw[HEAD - 4..].try_into().unwrap()) as usize;
        if len > MAX_INFO {
            return Err(damaged("header").into());
        }
        raw.resize(HEAD + len, 0);
        f.read_exact(&mut raw[HEAD..]).map_err(cut)?;
        let info = serde_json::from_slice(&raw[HEAD..]).map_err(|_| damaged("header"))?;
        Ok(Some(Header { key_id, vm, snapshot, info, raw }))
    }

    fn cipher(&self, key: &StateKey) -> ChaCha20Poly1305 {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key.secret()[..]).expect("any key length");
        mac.update(KEY_LABEL);
        mac.update(&self.raw);
        let mut derived = mac.finalize().into_bytes();
        let file_key = Zeroizing::new(<[u8; 32]>::from(derived));
        zeroize::Zeroize::zeroize(derived.as_mut_slice());
        ChaCha20Poly1305::new((&*file_key).into())
    }

    /// Whether this state was made with `key` for `snapshot`, in words.
    pub fn check(&self, key_id: &[u8; 16], vm: &[u8; 16], snapshot: &[u8; 16]) -> Result<(), Unusable> {
        let why = if self.vm != *vm {
            "the machine state belongs to another VM"
        } else if self.key_id != *key_id {
            "the machine state was encrypted with another key"
        } else if self.snapshot != *snapshot {
            "the machine state belongs to another snapshot"
        } else {
            return Ok(());
        };
        Err(Unusable(why.into()))
    }
}

/// Reads the start of the state file at `path`: its header if it is
/// encrypted, `None` if it is plain. Anything else is an error.
pub fn probe(path: &Path) -> Result<Option<Header>> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    Header::read(&mut f).with_context(|| path.display().to_string())
}

fn nonce(index: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&index.to_le_bytes());
    n[8] = last as u8;
    n.into()
}

/// Runs `f` on every chunk of a batch, on several threads. `slots` holds the
/// chunks one after the other; only the last one may be shorter than
/// [`SLOT`]. False if any `f` says so.
fn each_chunk(slots: &mut [u8], first: u64, f: impl Fn(u64, &mut [u8]) -> bool + Sync) -> bool {
    let helpers = slots.len().div_ceil(SLOT).saturating_sub(1);
    let work = Mutex::new((first..).zip(slots.chunks_mut(SLOT)));
    let ok = AtomicBool::new(true);
    let run = || loop {
        let next = work.lock().unwrap().next();
        let Some((index, slot)) = next else { break };
        if !f(index, slot) {
            ok.store(false, Ordering::Relaxed);
        }
    };
    std::thread::scope(|s| {
        for _ in 0..helpers {
            // Without a thread the others do its share.
            let _ = std::thread::Builder::new().spawn_scoped(s, run);
        }
        run();
    });
    ok.into_inner()
}

/// Creates a file only its owner can read (on Windows the folder decides).
fn create_private(path: &Path) -> Result<File> {
    // A leftover may have other permissions; it is worthless anyway.
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).with_context(|| format!("create {}", path.display()))
}

type Buffer = Zeroizing<Vec<u8>>;

/// Memory for this many slots.
fn buffer(slots: usize) -> Buffer {
    Zeroizing::new(vec![0; slots * SLOT])
}

/// Chunks of plain text on their way to the file.
struct Batch {
    /// In slots; the tags are still missing.
    slots: Buffer,
    /// Bytes of plain text.
    fill: usize,
    /// Index of the first chunk.
    first: u64,
    last: bool,
}

impl Batch {
    fn write(&mut self, cipher: &ChaCha20Poly1305, file: &mut File) -> io::Result<()> {
        let chunks = self.fill.div_ceil(CHUNK);
        let slots = &mut self.slots[..self.fill + chunks * TAG];
        let last = self.last.then(|| self.first + chunks as u64 - 1);
        let ok = each_chunk(slots, self.first, |i, slot| {
            let (data, tag) = slot.split_at_mut(slot.len() - TAG);
            match cipher.encrypt_in_place_detached(&nonce(i, last == Some(i)), &[], data) {
                Ok(t) => tag.copy_from_slice(&t),
                Err(_) => return false,
            }
            true
        });
        if !ok {
            return Err(io::Error::other("encryption failed"));
        }
        file.write_all(slots)
    }
}

/// Writes an encrypted state file. Without [`SealedWriter::finish`] the file
/// has no last chunk and never opens.
///
/// A thread encrypts and writes, while the caller fills the next buffer: the
/// guest is paused for that long.
pub struct SealedWriter {
    /// Taken when the last batch is sent.
    batches: Option<SyncSender<Batch>>,
    /// Buffers that were written.
    empty: Receiver<Buffer>,
    /// More buffers that may be made: one waits, one is written.
    spare: usize,
    thread: Option<JoinHandle<io::Result<File>>>,
    /// The plain text not handed over yet.
    buf: Buffer,
    /// Bytes of plain text in `buf`.
    fill: usize,
    /// Index of the first chunk in `buf`.
    first: u64,
    patches: Vec<(u64, u64)>,
}

impl SealedWriter {
    /// `info` stays readable without the key.
    pub fn create(path: &Path, key: &StateKey, snapshot: [u8; 16], info: &Value) -> Result<SealedWriter> {
        let header = Header::new(key, snapshot, info)?;
        let mut file = create_private(path)?;
        file.write_all(&header.raw).with_context(|| format!("write {}", path.display()))?;
        let cipher = header.cipher(key);
        let (batches, work) = sync_channel::<Batch>(1);
        let (back, empty) = channel();
        let run = move || {
            for mut batch in work {
                batch.write(&cipher, &mut file)?;
                let _ = back.send(batch.slots);
            }
            Ok(file)
        };
        let thread = std::thread::Builder::new().name("state-writer".into()).spawn(run).context("start a thread")?;
        Ok(SealedWriter {
            batches: Some(batches),
            empty,
            spare: 2,
            thread: Some(thread),
            buf: buffer(BATCH),
            fill: 0,
            first: 0,
            patches: Vec::new(),
        })
    }

    /// Bytes written so far.
    pub fn position(&self) -> u64 {
        self.first * CHUNK as u64 + self.fill as u64
    }

    /// Sets the eight bytes at `offset`, which were written before, to
    /// `value`. Their chunk is on disk already, and writing it again would
    /// use its nonce twice: readers apply this change instead.
    pub fn patch(&mut self, offset: u64, value: u64) {
        self.patches.push((offset, value));
    }

    /// Hands the buffer to the thread and takes an empty one.
    fn send(&mut self, last: bool) -> io::Result<()> {
        let empty = if last {
            Ok(Buffer::default())
        } else if self.spare > 0 {
            self.spare -= 1;
            Ok(buffer(BATCH))
        } else {
            self.empty.recv()
        };
        let (Ok(empty), Some(batches)) = (empty, &self.batches) else { return Err(self.failure()) };
        let slots = std::mem::replace(&mut self.buf, empty);
        let batch = Batch { slots, fill: self.fill, first: self.first, last };
        if batches.send(batch).is_err() {
            return Err(self.failure());
        }
        self.first += self.fill.div_ceil(CHUNK) as u64;
        self.fill = 0;
        Ok(())
    }

    /// Waits for the thread and returns the file with all batches in it.
    fn join(&mut self) -> io::Result<File> {
        self.batches = None;
        let gone = || io::Error::other("the state was not written");
        self.thread.take().ok_or_else(gone)?.join().map_err(|_| gone())?
    }

    /// Why the thread takes no more.
    fn failure(&mut self) -> io::Error {
        self.join().err().unwrap_or_else(|| io::Error::other("the state was not written"))
    }

    /// Writes the last chunk and flushes the file to the device.
    pub fn finish(mut self) -> Result<()> {
        let mut trailer = Vec::with_capacity(self.patches.len() * 16 + TRAILER);
        for (offset, value) in &self.patches {
            trailer.extend_from_slice(&offset.to_le_bytes());
            trailer.extend_from_slice(&value.to_le_bytes());
        }
        trailer.extend_from_slice(&self.position().to_le_bytes());
        trailer.extend_from_slice(&(self.patches.len() as u32).to_le_bytes());
        ensure!(trailer.len() <= CHUNK, "too many patches in a machine state");
        // Readers find it whole in the last chunk.
        let room = CHUNK - self.fill % CHUNK;
        if trailer.len() > room {
            self.write_all(&vec![0; room])?;
        }
        self.write_all(&trailer)?;
        self.send(true)?;
        self.join()?.sync_all()?;
        Ok(())
    }
}

impl Drop for SealedWriter {
    /// The file is closed afterwards, so that it can be deleted.
    fn drop(&mut self) {
        let _ = self.join();
    }
}

impl Write for SealedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Only now, as the last chunk is sent by `finish`.
        if self.fill == BATCH * CHUNK {
            self.send(false)?;
        }
        let (slot, at) = (self.fill / CHUNK, self.fill % CHUNK);
        let n = data.len().min(CHUNK - at);
        self.buf[slot * SLOT + at..][..n].copy_from_slice(&data[..n]);
        self.fill += n;
        Ok(n)
    }

    /// Chunks are only written complete.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The chunks of an open file.
struct Chunks {
    file: File,
    cipher: ChaCha20Poly1305,
    /// Where they start.
    start: u64,
    /// How many there are, and the bytes they take in the file.
    count: u64,
    size: u64,
    patches: Vec<(u64, u64)>,
}

impl Chunks {
    /// Length of chunk `i` with its tag.
    fn slot_len(&self, i: u64) -> usize {
        (self.size - i * SLOT as u64).min(SLOT as u64) as usize
    }

    /// Reads and decrypts up to `count` chunks from `first` on into the
    /// slots of `buf`. After an error nothing in there may be used.
    fn load(&mut self, buf: &mut [u8], first: u64, count: usize) -> Result<Range<u64>, Unusable> {
        let end = (first + count as u64).min(self.count);
        let len = (first..end).map(|i| self.slot_len(i)).sum();
        let slots = &mut buf[..len];
        self.file
            .seek(SeekFrom::Start(self.start + first * SLOT as u64))
            .and_then(|_| self.file.read_exact(slots))
            .map_err(|e| Unusable(format!("the encrypted machine state cannot be read: {e}")))?;
        let ok = each_chunk(slots, first, |i, slot| {
            let Some(at) = slot.len().checked_sub(TAG) else { return false };
            let (data, tag) = slot.split_at_mut(at);
            let nonce = nonce(i, i + 1 == self.count);
            self.cipher.decrypt_in_place_detached(&nonce, &[], data, Tag::from_slice(tag)).is_ok()
        });
        if !ok {
            return Err(damaged("wrong checksum"));
        }
        for &(offset, value) in &self.patches {
            for (at, byte) in (offset..).zip(value.to_le_bytes()) {
                let chunk = at / CHUNK as u64;
                if (first..end).contains(&chunk) {
                    slots[(chunk - first) as usize * SLOT + (at % CHUNK as u64) as usize] = byte;
                }
            }
        }
        Ok(first..end)
    }
}

/// What a thread that reads ahead brings back.
struct Ahead {
    chunks: Chunks,
    buf: Buffer,
    first: u64,
    loaded: Result<Range<u64>, Unusable>,
}

/// Reads the plain bytes of an encrypted state file, at any position.
pub struct SealedReader {
    /// Taken while a thread reads ahead with it.
    chunks: Option<Chunks>,
    ahead: Option<JoinHandle<Ahead>>,
    /// Number of chunks.
    count: u64,
    /// Bytes of plain text (without the trailer).
    len: u64,
    pos: u64,
    /// The decrypted chunks `cached`, in slots like in the file.
    buf: Buffer,
    cached: Range<u64>,
    /// For the thread.
    spare: Option<Buffer>,
}

impl SealedReader {
    /// Opens the state of `snapshot` and checks its header and that it is
    /// complete. The chunks in between are checked when they are read.
    pub fn open(path: &Path, key: &StateKey, snapshot: [u8; 16]) -> Result<SealedReader> {
        Self::open_file(path, key, snapshot).with_context(|| path.display().to_string())
    }

    fn open_file(path: &Path, key: &StateKey, snapshot: [u8; 16]) -> Result<SealedReader> {
        let mut file = File::open(path)?;
        let header = Header::read(&mut file)?.context("the machine state is not encrypted")?;
        header.check(key.id(), key.vm(), &snapshot)?;
        let start = header.raw.len() as u64;
        let size = file.metadata()?.len().saturating_sub(start);
        let count = size.div_ceil(SLOT as u64);
        if count == 0 {
            return Err(damaged("cut off").into());
        }
        let mut chunks = Chunks { cipher: header.cipher(key), file, start, count, size, patches: Vec::new() };
        let slots = count.min(BATCH as u64) as usize;
        let mut buf = buffer(slots);
        // The first chunk tells a wrong key or header from a file that is cut off.
        chunks.load(&mut buf, 0, 1).map_err(|_| damaged("its beginning does not fit the key"))?;
        let last = count - 1;
        chunks.load(&mut buf, last, 1).map_err(|_| damaged("its end is missing or changed"))?;
        let trailer = &buf[..chunks.slot_len(last) - TAG];
        let (len, patches) = read_trailer(trailer, last).ok_or_else(|| damaged("trailer"))?;
        chunks.patches = patches;
        let spare = Some(buffer(slots));
        Ok(SealedReader { chunks: Some(chunks), ahead: None, count, len, pos: 0, buf, cached: 0..0, spare })
    }

    /// Brings chunk `first` into the buffer, and up to `count` with it.
    fn load(&mut self, first: u64, count: usize) -> Result<(), Unusable> {
        self.cached = 0..0;
        if let Some(thread) = self.ahead.take() {
            let mut a = thread.join().map_err(|_| Unusable("reading the encrypted machine state failed".into()))?;
            self.chunks = Some(a.chunks);
            if a.first == first {
                std::mem::swap(&mut self.buf, &mut a.buf);
                self.spare = Some(a.buf);
                self.cached = a.loaded?;
                return Ok(());
            }
            self.spare = Some(a.buf);
        }
        let chunks = self.chunks.as_mut().ok_or_else(|| Unusable("the encrypted machine state is closed".into()))?;
        self.cached = chunks.load(&mut self.buf, first, count)?;
        Ok(())
    }

    /// Loads the batch from `first` on and lets a thread go on with the next
    /// one, up to chunk `end`.
    fn load_on(&mut self, first: u64, end: u64) -> Result<(), Unusable> {
        self.load(first, BATCH.min((end - first) as usize))?;
        let next = self.cached.end;
        if next >= end {
            return Ok(());
        }
        let (Some(mut chunks), Some(mut buf)) = (self.chunks.take(), self.spare.take()) else { return Ok(()) };
        let count = BATCH.min((end - next) as usize);
        let run = move || {
            let loaded = chunks.load(&mut buf, next, count);
            Ahead { chunks, buf, first: next, loaded }
        };
        let thread = std::thread::Builder::new().name("state-reader".into()).spawn(run);
        self.ahead = Some(thread.map_err(|e| Unusable(format!("the encrypted machine state cannot be read: {e}")))?);
        Ok(())
    }

    /// Bytes of plain text.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Checks the chunks that hold `range` of the plain text without keeping
    /// anything. The whole file: `0..len()`.
    pub fn verify(&mut self, range: Range<u64>) -> Result<()> {
        let mut chunk = range.start / CHUNK as u64;
        let end = range.end.div_ceil(CHUNK as u64).min(self.count);
        while chunk < end {
            self.load_on(chunk, end)?;
            chunk = self.cached.end;
        }
        Ok(())
    }
}

impl Drop for SealedReader {
    /// The file is closed afterwards, so that it can be replaced.
    fn drop(&mut self) {
        if let Some(thread) = self.ahead.take() {
            let _ = thread.join();
        }
    }
}

/// Length of the data and the patches, from the last chunk (number `last`).
fn read_trailer(data: &[u8], last: u64) -> Option<(u64, Vec<(u64, u64)>)> {
    let u64_at = |at: usize| Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().unwrap()));
    let count = u32::from_le_bytes(data.last_chunk::<4>().copied()?) as usize;
    let from = data.len().checked_sub(count.checked_mul(16)?.checked_add(TRAILER)?)?;
    let len = u64_at(data.len() - TRAILER)?;
    let patches: Option<Vec<_>> = (0..count).map(|n| Some((u64_at(from + n * 16)?, u64_at(from + n * 16 + 8)?))).collect();
    let patches = patches?;
    let in_data = |&(at, _): &(u64, u64)| at.checked_add(8).is_some_and(|end| end <= len);
    (len <= last * CHUNK as u64 + from as u64 && patches.iter().all(in_data)).then_some((len, patches))
}

impl Read for SealedReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        if left == 0 || out.is_empty() {
            return Ok(0);
        }
        let (chunk, at) = (self.pos / CHUNK as u64, (self.pos % CHUNK as u64) as usize);
        if !self.cached.contains(&chunk) {
            // Reading on: more at once. After a seek often little is needed.
            if chunk > 0 && chunk == self.cached.end {
                self.load_on(chunk, self.count).map_err(as_io)?;
            } else {
                self.load(chunk, 1).map_err(as_io)?;
            }
        }
        let n = out.len().min(CHUNK - at).min(left.min(CHUNK as u64) as usize);
        let from = (chunk - self.cached.start) as usize * SLOT + at;
        out[..n].copy_from_slice(&self.buf[from..from + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SealedReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
        };
        self.pos = pos.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

/// The processor in the plain state read from `f` (its first section).
fn plain_info(f: &mut impl Read) -> Result<Value> {
    let not = || anyhow::anyhow!("the machine state is damaged");
    let mut head = [0u8; 22];
    f.read_exact(&mut head)?;
    let mut rest = vec![0u8; u16::from_le_bytes([head[20], head[21]]) as usize + 9];
    f.read_exact(&mut rest)?;
    let (name, tail) = rest.split_at(rest.len() - 9);
    let len = u64::from_le_bytes(tail[1..].try_into().unwrap());
    ensure!(head[..16] == MAGIC[..] && name == b"machine" && tail[0] == 0 && len <= MAX_INFO as u64, not());
    let mut machine = vec![0u8; len as usize];
    f.read_exact(&mut machine)?;
    let machine: Value = serde_json::from_slice(&machine).map_err(|_| not())?;
    Ok(info_of(&machine))
}

/// The readable part of an encrypted state's header: what a host has to
/// know before it can start the VM. `vm.toml` tells more.
pub fn info_of(machine: &Value) -> Value {
    json!({ "cpu": machine["cpu"] })
}

/// Fails unless both give the same bytes.
fn compare(mut a: impl Read, mut b: impl Read, name: &Path) -> Result<()> {
    let mut one = Zeroizing::new(vec![0u8; CHUNK]);
    let mut two = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        let n = a.read(&mut one)?;
        if n == 0 {
            if b.read(&mut two[..1])? == 0 {
                return Ok(());
            }
        } else if b.read_exact(&mut two[..n]).is_ok() && one[..n] == two[..n] {
            continue;
        }
        bail!("{} was not written correctly", name.display());
    }
}

/// Copies through a buffer that is wiped.
fn copy(mut from: impl Read, to: &mut impl Write) -> Result<()> {
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        match from.read(&mut buf)? {
            0 => return Ok(()),
            n => to.write_all(&buf[..n])?,
        }
    }
}

/// Encrypts the plain state `from` into the new file `to` and compares what
/// was written. `from` stays; after an error `to` is worthless.
pub fn seal_file(from: &Path, to: &Path, key: &StateKey, snapshot: [u8; 16]) -> Result<()> {
    let mut plain = File::open(from).with_context(|| format!("open {}", from.display()))?;
    let info = plain_info(&mut plain).with_context(|| from.display().to_string())?;
    plain.seek(SeekFrom::Start(0))?;
    let mut w = SealedWriter::create(to, key, snapshot, &info)?;
    copy(&plain, &mut w).with_context(|| format!("write {}", to.display()))?;
    w.finish().with_context(|| format!("write {}", to.display()))?;
    plain.seek(SeekFrom::Start(0))?;
    compare(&plain, SealedReader::open(to, key, snapshot)?, to)
}

/// The way back: decrypts `from` into the new file `to`, as [`seal_file`].
pub fn unseal_file(from: &Path, to: &Path, key: &StateKey, snapshot: [u8; 16]) -> Result<()> {
    let mut sealed = SealedReader::open(from, key, snapshot)?;
    let mut plain = create_private(to)?;
    copy(&mut sealed, &mut plain).with_context(|| format!("decrypt {}", from.display()))?;
    plain.sync_all().with_context(|| format!("write {}", to.display()))?;
    drop(plain);
    sealed.seek(SeekFrom::Start(0))?;
    compare(sealed, File::open(to)?, to)
}

#[cfg(test)]
#[path = "statefile_tests.rs"]
mod tests;
