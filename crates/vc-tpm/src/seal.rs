//! Encryption at rest of TPM state: authenticated encryption
//! (XChaCha20-Poly1305) of a whole state under a random key per VM, with a
//! fresh random nonce for every write. The VM ID, the key ID, the format
//! version and what the data is (state file or the volatile part inside a
//! live snapshot) are authenticated, so a box from another VM or another
//! place does not open. How the key itself is protected (user account,
//! passphrase) is up to `vc_core::tpmkey`.

use std::path::Path;

use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const FORMAT: &str = "virtualcraft-tpm-sealed";
const VERSION: u32 = 1;
const NONCE_LEN: usize = 24;

/// What a sealed box holds; part of the authenticated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The persistent state (`tpm2.json` and its snapshot copies).
    State,
    /// The volatile state inside a live snapshot.
    Volatile,
}

impl Purpose {
    fn tag(self) -> u8 {
        match self {
            Purpose::State => 1,
            Purpose::Volatile => 2,
        }
    }
}

/// The data key of one VM's TPM state (wiped from memory when dropped).
#[derive(Clone)]
pub struct StateKey {
    id: [u8; 16],
    vm: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StateKey({}, …)", to_hex(&self.id))
    }
}

/// `n` bytes from the operating system's generator.
pub fn random_bytes(n: usize) -> Vec<u8> {
    crate::random(n)
}

/// Encrypts with a fresh random nonce, which is returned with the ciphertext.
pub fn aead_seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let nonce = crate::random(NONCE_LEN);
    let data = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .expect("in-memory encryption");
    (nonce, data)
}

/// Decrypts what [`aead_seal`] made; `None`: wrong key, or not genuine.
pub fn aead_open(key: &[u8; 32], aad: &[u8], nonce: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: data, aad }).ok().map(Zeroizing::new)
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex<const N: usize>(s: &str) -> Option<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    if s.len() != 2 * N || !s.is_ascii() {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    format: String,
    version: u32,
    #[serde(with = "crate::hex")]
    key_id: Vec<u8>,
    #[serde(with = "crate::hex")]
    vm: Vec<u8>,
    #[serde(with = "crate::hex")]
    nonce: Vec<u8>,
    #[serde(with = "crate::hex")]
    data: Vec<u8>,
}

/// Whether `data` is a sealed box (readable by this version or not).
/// Damaged JSON is an error: such a file is neither plain nor sealed.
pub fn is_sealed(data: &[u8]) -> Result<bool> {
    #[derive(Deserialize)]
    struct Head {
        #[serde(default)]
        format: String,
    }
    let head: Head = serde_json::from_slice(data).context("the file is damaged or incomplete")?;
    Ok(head.format == FORMAT)
}

impl StateKey {
    /// A new random key for the state of VM `vm`.
    pub fn generate(vm: [u8; 16]) -> StateKey {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *key).expect("system random generator");
        StateKey { id: crate::random(16).try_into().expect("16 bytes"), vm, key }
    }

    pub fn from_parts(id: [u8; 16], vm: [u8; 16], key: Zeroizing<[u8; 32]>) -> StateKey {
        StateKey { id, vm, key }
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// ID of the VM the state was encrypted for.
    pub fn vm(&self) -> &[u8; 16] {
        &self.vm
    }

    /// The key itself (to wrap it with a protector).
    pub fn secret(&self) -> &Zeroizing<[u8; 32]> {
        &self.key
    }

    /// One line for the pipe to the VM process, see [`StateKey::from_line`].
    pub fn to_line(&self) -> Zeroizing<String> {
        let mut line = Zeroizing::new(String::with_capacity(160));
        for (i, part) in [&self.id[..], &self.vm[..], &self.key[..]].into_iter().enumerate() {
            if i > 0 {
                line.push(' ');
            }
            for b in part {
                line.push(char::from_digit((b >> 4) as u32, 16).expect("nibble"));
                line.push(char::from_digit((b & 15) as u32, 16).expect("nibble"));
            }
        }
        line.push('\n');
        line
    }

    pub fn from_line(line: &str) -> Result<StateKey> {
        let mut parts = line.split_ascii_whitespace();
        let mut next = || parts.next().unwrap_or_default();
        let parsed = (from_hex::<16>(next()), from_hex::<16>(next()), from_hex::<32>(next()));
        match parsed {
            (Some(id), Some(vm), Some(key)) => Ok(StateKey { id: *id, vm: *vm, key }),
            _ => bail!("the TPM key was not passed on correctly"),
        }
    }

    fn aad(&self, purpose: Purpose) -> Vec<u8> {
        let mut aad = FORMAT.as_bytes().to_vec();
        aad.extend_from_slice(&VERSION.to_le_bytes());
        aad.push(purpose.tag());
        aad.extend_from_slice(&self.vm);
        aad.extend_from_slice(&self.id);
        aad
    }

    /// Encrypts `plain` into a self-describing JSON box.
    pub fn seal(&self, purpose: Purpose, plain: &[u8]) -> Vec<u8> {
        let (nonce, data) = aead_seal(&self.key, &self.aad(purpose), plain);
        let sealed =
            Sealed { format: FORMAT.into(), version: VERSION, key_id: self.id.to_vec(), vm: self.vm.to_vec(), nonce, data };
        serde_json::to_vec_pretty(&sealed).expect("serializable box")
    }

    /// Decrypts a box made by [`StateKey::seal`] for the same VM and purpose.
    pub fn open(&self, purpose: Purpose, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !is_sealed(data)? {
            bail!("the data is not encrypted");
        }
        // The version comes first: a newer format may have other fields.
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let Version { version } = serde_json::from_slice(data).context("the encrypted TPM state is damaged")?;
        if version != VERSION {
            bail!("the TPM state was encrypted by a newer VirtualCraft version (format {version})");
        }
        let sealed: Sealed = serde_json::from_slice(data).context("the encrypted TPM state is damaged")?;
        if sealed.vm != self.vm {
            bail!("the TPM state belongs to another VM");
        }
        if sealed.key_id != self.id {
            bail!("the TPM state was encrypted with another key");
        }
        aead_open(&self.key, &self.aad(purpose), &sealed.nonce, &sealed.data)
            .context("the encrypted TPM state is damaged or was modified (authentication failed)")
    }
}

/// Writes a file with secrets so that at any moment either the old or the
/// new content is on disk, complete: a temporary file next to it, flushed
/// to the device, then renamed over it. Only the owner can read it on Unix.
/// `verify` sees what was read back before anything is replaced.
pub fn write_atomic_verified(path: &Path, data: &[u8], verify: impl FnOnce(&[u8]) -> Result<()>) -> Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    // A leftover may have other permissions; it is worthless anyway.
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(data).with_context(|| format!("write {}", tmp.display()))?;
        f.sync_all().with_context(|| format!("flush {}", tmp.display()))?;
        drop(f);
        verify(&Zeroizing::new(std::fs::read(&tmp).with_context(|| format!("read back {}", tmp.display()))?))?;
        rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// [`write_atomic_verified`] that compares what was read back.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic_verified(path, data, |read| {
        if read != data {
            bail!("{} was not written correctly", path.display());
        }
        Ok(())
    })
}

/// Renames `from` over `to`, durably where the file system can.
pub fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    // Virus scanners and indexers on Windows open fresh files for a moment.
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(e),
            Ok(()) => break,
        }
    }
    #[cfg(unix)]
    if let Some(dir) = to.parent() {
        // Makes the rename itself durable (not every file system can).
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}
