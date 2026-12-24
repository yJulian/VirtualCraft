//! Optional encryption at rest of a VM's TPM state and of the machine
//! states in its live snapshots, and the protectors of their key. The boxes
//! themselves are in [`vc_tpm::seal`] and [`vc_tpm::statefile`]; the threat
//! model is in `docs/technical.md`.
//!
//! Every encrypted VM has a random data key. It lies in
//! `nvram/tpm-key.json`, wrapped by one or more protectors:
//!
//! * a **passphrase** (Argon2id): moves with the bundle, and is the way back
//!   in when the user account's store is gone (new PC, reinstalled Windows).
//!   Always there on VMs encrypted through [`encrypt`];
//! * the **user account** on this computer (Windows DPAPI; on Linux a key in
//!   the Secret Service, through `secret-tool`): starts without a prompt.
//!
//! A TPM state must never get lost, so:
//!
//! * a conversion happens only on request, holds [`TpmLock`], writes every
//!   file next to the old one, reads it back and compares it before it
//!   replaces the old one;
//! * the key file is written (and unwrapped again) before the first state is
//!   encrypted, and removed after the last one is decrypted. While a
//!   conversion runs it is marked [`Mode::Converting`]; after an
//!   interruption the VM does not start until `encrypt` or `decrypt` is
//!   run again, which both accept a mix of plain and encrypted files;
//! * nothing here or in the VM process replaces a state it cannot read.
//!
//! The same goes for the machine states. A key file of version 2 also says
//! that none of them is plain: a plain one is refused, because whoever puts
//! it there could give the guest any memory and the TPM any PCR values. The
//! version is authenticated with every wrapped key, so it cannot be turned
//! back without the key.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use vc_tpm::seal::{aead_open, aead_seal, is_sealed, random_bytes, write_atomic, write_atomic_verified};
use vc_tpm::statefile::{self, SealedReader, Unusable};
pub use vc_tpm::{Purpose, StateKey};

use crate::bundle::VmBundle;
use crate::snapshot::{self, ResumeState};
use crate::{disktools, runtime};

pub const KEY_FILE: &str = "tpm-key.json";
const LOCK_FILE: &str = "tpm.lock";
const FORMAT: &str = "virtualcraft-tpm-key";
/// 1: from before machine states were encrypted, there may be plain ones.
const VERSION: u32 = 2;
/// Shortest passphrase accepted for new protectors.
pub const MIN_PASSPHRASE: usize = 8;

/// A passphrase that is wiped from memory when dropped.
pub type Passphrase = Zeroizing<String>;

/// Why a key could not be unwrapped although nothing is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockError {
    /// Only the passphrase helps; the text says why.
    NeedsPassphrase(String),
    WrongPassphrase,
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnlockError::NeedsPassphrase(why) => {
                write!(f, "The TPM state of this VM is encrypted and needs its passphrase")?;
                if why.is_empty() { Ok(()) } else { write!(f, " ({why})") }
            }
            UnlockError::WrongPassphrase => f.write_str("Wrong passphrase for the TPM state"),
        }
    }
}

impl std::error::Error for UnlockError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    /// All states are encrypted.
    Encrypted,
    /// A conversion runs or was interrupted: plain and encrypted files.
    Converting,
    /// All states are plain again; the key only remains (unprotected) for
    /// the volatile TPM state in live snapshots, which is a box of its own.
    Decrypted,
}

/// Bytes as Base64 in the key file.
#[derive(Clone, PartialEq)]
struct Bytes(Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::base64::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        crate::base64::decode(&s).map(Bytes).ok_or_else(|| serde::de::Error::custom("invalid Base64"))
    }
}

/// Argon2id costs, stored with the passphrase protector.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
struct KdfCost {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

/// The second recommended option of RFC 9106 (64 MiB).
const KDF_COST: KdfCost = KdfCost { memory_kib: 64 << 10, passes: 3, lanes: 4 };

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum Protector {
    /// Argon2id(passphrase, salt) wraps the data key.
    Passphrase { cost: KdfCost, salt: Bytes, nonce: Bytes, wrapped: Bytes },
    /// Windows DPAPI in user scope.
    Dpapi { blob: Bytes },
    /// A random key in the Linux Secret Service (attribute `item`) wraps the
    /// data key.
    SecretService { item: Uuid, nonce: Bytes, wrapped: Bytes },
}

impl Protector {
    fn is_os(&self) -> bool {
        !matches!(self, Protector::Passphrase { .. })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct KeyFile {
    format: String,
    version: u32,
    key_id: Uuid,
    /// VM the state was encrypted for (see [`bound_vm`]).
    vm: Uuid,
    mode: Mode,
    #[serde(default)]
    protectors: Vec<Protector>,
    /// The bare key, only in [`Mode::Decrypted`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clear_key: Option<Bytes>,
}

/// What the user sees about a VM's TPM state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The state is (or will be) a plain file.
    Plain,
    /// `os_store`: the user account opens it on this computer.
    Encrypted { passphrase: bool, os_store: bool },
    /// A conversion did not finish.
    Interrupted,
}

impl Status {
    pub fn label(&self) -> String {
        match self {
            Status::Plain => "state not encrypted".into(),
            Status::Encrypted { passphrase, os_store } => match (passphrase, os_store) {
                (true, true) => format!("state encrypted (passphrase, {OS_STORE})"),
                (true, false) => "state encrypted (passphrase)".into(),
                (false, true) => format!("state encrypted ({OS_STORE} only, no recovery passphrase)"),
                (false, false) => "state encrypted for another user account or computer, no recovery passphrase".into(),
            },
            Status::Interrupted => "encryption or decryption was interrupted – run it again".into(),
        }
    }
}

#[cfg(windows)]
pub const OS_STORE: &str = "this Windows account";
#[cfg(not(windows))]
pub const OS_STORE: &str = "the keyring of this account";

/// Holds off everyone else who would write the TPM state: the VM process
/// for as long as it runs, conversions while they work. The operating
/// system releases it with the process.
pub struct TpmLock {
    _file: File,
}

impl TpmLock {
    pub fn acquire(vm: &VmBundle) -> Result<TpmLock> {
        fs::create_dir_all(vm.runtime_dir())?;
        let path = vm.runtime_dir().join(LOCK_FILE);
        let mut tries = 0;
        loop {
            match crate::lock::try_lock(&path) {
                Ok(Some(file)) => return Ok(TpmLock { _file: file }),
                // A VM process that is just ending still holds it.
                Ok(None) if tries < 30 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Ok(None) => bail!("the TPM state of “{}” is in use by another process", vm.config.name),
                Err(e) => return Err(e).with_context(|| format!("lock {}", path.display())),
            }
        }
    }
}

/// The VM ID the TPM state is encrypted for: the VM's own, unless it was
/// imported as a copy (a new ID, but the state and its key came along).
fn bound_vm(vm: &VmBundle) -> Uuid {
    vm.config.hardware.tpm_key_vm.unwrap_or(vm.config.id)
}

fn key_path(vm: &VmBundle) -> PathBuf {
    vm.nvram_dir().join(KEY_FILE)
}

/// Between any two of these a conversion may be interrupted; the tests do.
fn checkpoint() -> Result<()> {
    #[cfg(test)]
    tests::checkpoint()?;
    Ok(())
}

fn load(vm: &VmBundle) -> Result<Option<KeyFile>> {
    let path = key_path(vm);
    // Holds the bare key in `Mode::Decrypted`.
    let data = match fs::read(&path) {
        Ok(d) => Zeroizing::new(d),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    KeyFile::parse(&data).with_context(|| format!("TPM key file {}", path.display())).map(Some)
}

fn derive(passphrase: &str, salt: &[u8], cost: KdfCost) -> Result<Zeroizing<[u8; 32]>> {
    // The file is not trustworthy yet: no absurd memory or time demands.
    if cost.memory_kib > 1 << 20 || cost.passes > 64 || cost.lanes > 64 {
        bail!("the TPM key file is damaged (KDF parameters)");
    }
    let params = argon2::Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|e| anyhow::anyhow!("the TPM key file is damaged (KDF parameters: {e})"))?;
    let kdf = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    kdf.hash_password_into(passphrase.as_bytes(), salt, &mut *key).map_err(|e| anyhow::anyhow!("KDF: {e}"))?;
    Ok(key)
}

fn key32(key: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    (key.len() == 32).then(|| {
        out.copy_from_slice(key);
        out
    })
}

impl KeyFile {
    fn new(key: &StateKey) -> KeyFile {
        KeyFile {
            format: FORMAT.into(),
            version: VERSION,
            key_id: Uuid::from_bytes(*key.id()),
            vm: Uuid::from_bytes(*key.vm()),
            mode: Mode::Converting,
            protectors: Vec::new(),
            clear_key: None,
        }
    }

    fn parse(data: &[u8]) -> Result<KeyFile> {
        #[derive(Deserialize)]
        struct Head {
            format: String,
            version: u32,
        }
        let head: Head = serde_json::from_slice(data).context("the file is damaged or incomplete")?;
        if head.format != FORMAT {
            bail!("not a TPM key file");
        }
        if !(1..=VERSION).contains(&head.version) {
            bail!("needs a newer VirtualCraft version (format {})", head.version);
        }
        serde_json::from_slice(data).context("the file is damaged or incomplete")
    }

    fn save(&self, vm: &VmBundle) -> Result<()> {
        let data = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        checkpoint()?;
        write_atomic(&key_path(vm), &data).context("save the TPM key file")
    }

    /// Authenticated with every wrapped key.
    fn aad(&self, label: &str, extra: &[u8]) -> Vec<u8> {
        let mut aad = FORMAT.as_bytes().to_vec();
        aad.extend_from_slice(&self.version.to_le_bytes());
        aad.extend_from_slice(self.vm.as_bytes());
        aad.extend_from_slice(self.key_id.as_bytes());
        aad.push(label.len() as u8);
        aad.extend_from_slice(label.as_bytes());
        aad.extend_from_slice(extra);
        aad
    }

    fn passphrase_aad(&self, cost: KdfCost, salt: &[u8]) -> Vec<u8> {
        let mut extra = Vec::new();
        for v in [cost.memory_kib, cost.passes, cost.lanes] {
            extra.extend_from_slice(&v.to_le_bytes());
        }
        extra.extend_from_slice(salt);
        self.aad("passphrase", &extra)
    }

    fn state_key(&self, key: &[u8]) -> Result<StateKey> {
        let key = key32(key).context("the TPM key file is damaged")?;
        Ok(StateKey::from_parts(self.key_id.into_bytes(), self.vm.into_bytes(), key))
    }

    fn has_passphrase(&self) -> bool {
        self.protectors.iter().any(|p| !p.is_os())
    }

    fn has_os_store(&self) -> bool {
        self.protectors.iter().any(Protector::is_os)
    }

    /// Adds or replaces the passphrase protector.
    fn set_passphrase(&mut self, key: &StateKey, passphrase: &str) -> Result<()> {
        let salt = random_bytes(16);
        let kek = derive(passphrase, &salt, KDF_COST)?;
        let (nonce, wrapped) = aead_seal(&kek, &self.passphrase_aad(KDF_COST, &salt), &key.secret()[..]);
        self.protectors.retain(Protector::is_os);
        self.protectors.push(Protector::Passphrase {
            cost: KDF_COST,
            salt: Bytes(salt),
            nonce: Bytes(nonce),
            wrapped: Bytes(wrapped),
        });
        Ok(())
    }

    /// Adds or replaces the protector of the user account.
    fn set_os_store(&mut self, key: &StateKey, vm_name: &str) -> Result<()> {
        let p = os_store::protect(self, key, vm_name)?;
        // Trust the store only with what it gives back.
        if os_store::unprotect(self, &p)?[..] != key.secret()[..] {
            bail!("{OS_STORE} returned another key");
        }
        self.protectors.retain(|p| !p.is_os());
        self.protectors.push(p);
        Ok(())
    }

    fn open_passphrase(&self, passphrase: &str) -> Result<StateKey> {
        for p in &self.protectors {
            if let Protector::Passphrase { cost, salt, nonce, wrapped } = p {
                let kek = derive(passphrase, &salt.0, *cost)?;
                return match aead_open(&kek, &self.passphrase_aad(*cost, &salt.0), &nonce.0, &wrapped.0) {
                    Some(key) => self.state_key(&key),
                    None => Err(UnlockError::WrongPassphrase.into()),
                };
            }
        }
        bail!("this TPM state has no passphrase; it only opens with the user account that encrypted it")
    }

    fn unlock(&self, passphrase: Option<&str>) -> Result<StateKey> {
        if let Some(clear) = &self.clear_key {
            return self.state_key(&clear.0);
        }
        if let Some(p) = passphrase {
            return self.open_passphrase(p);
        }
        let Some(store) = self.protectors.iter().find(|p| p.is_os()) else {
            return Err(UnlockError::NeedsPassphrase(String::new()).into());
        };
        os_store::unprotect(self, store).and_then(|k| self.state_key(&k)).map_err(|e| {
            if self.has_passphrase() {
                UnlockError::NeedsPassphrase(format!("{OS_STORE} cannot open it: {e:#}")).into()
            } else {
                e.context(
                    "The TPM state of this VM only opens with the user account and computer that encrypted it, \
                     and it has no recovery passphrase",
                )
            }
        })
    }
}

fn check_binding(vm: &VmBundle, file: &KeyFile) -> Result<()> {
    if file.vm != bound_vm(vm) {
        bail!("the TPM key file in this bundle belongs to another VM (ID {})", file.vm);
    }
    Ok(())
}

pub fn status(vm: &VmBundle) -> Result<Status> {
    Ok(match load(vm)? {
        Some(f) => match f.mode {
            Mode::Encrypted => Status::Encrypted {
                passphrase: f.has_passphrase(),
                os_store: f.protectors.iter().any(|p| os_store::usable(&f, p)),
            },
            Mode::Converting => Status::Interrupted,
            Mode::Decrypted => Status::Plain,
        },
        None => Status::Plain,
    })
}

/// Unwraps the data key and proves it on the state file. Without
/// `passphrase` only the user account's store is tried; an [`UnlockError`]
/// in the result means asking the user (again) helps.
pub fn unlock(vm: &VmBundle, passphrase: Option<&str>) -> Result<StateKey> {
    let file = load(vm)?.context("The TPM state of this VM is not encrypted")?;
    check_binding(vm, &file)?;
    let key = file.unlock(passphrase)?;
    if file.mode == Mode::Encrypted {
        let path = vm.tpm_state_path();
        let data = fs::read(&path).with_context(|| {
            format!(
                "The encrypted TPM state {} cannot be read. The VM is not started with a new TPM, because the guest's \
                 keys (BitLocker, ...) would be lost: bring the file back from a copy or restore a snapshot",
                path.display()
            )
        })?;
        let open = || -> Result<()> {
            if !is_sealed(&data)? {
                bail!("it is not encrypted although encryption is on for this VM (run “tpm encrypt” again to encrypt it)");
            }
            vc_tpm::check_state(&key.open(Purpose::State, &data)?)
        };
        open().with_context(|| format!("The TPM state {} cannot be used", path.display()))?;
    }
    Ok(key)
}

/// The key the VM process needs for the start, if any. Fails when the TPM
/// state is not usable, so that no VM starts without its TPM's keys.
pub fn key_for_start(vm: &VmBundle, passphrase: Option<&str>) -> Result<Option<StateKey>> {
    if !vm.config.hardware.tpm {
        return Ok(None);
    }
    match load(vm)?.map(|f| f.mode) {
        Some(Mode::Encrypted) => unlock(vm, passphrase).map(Some),
        other => check_plain_start(vm, other).map(|()| None),
    }
}

fn check_plain_start(vm: &VmBundle, mode: Option<Mode>) -> Result<()> {
    if mode == Some(Mode::Converting) {
        bail!(
            "Encrypting or decrypting the TPM state was interrupted. Nothing is lost: run it again \
             (Settings > TPM, or virtualcraft-cli tpm encrypt|decrypt) before starting the VM"
        );
    }
    // Damaged plain files are reported by the TPM itself.
    let sealed = fs::read(vm.tpm_state_path()).is_ok_and(|d| is_sealed(&d).unwrap_or(false));
    if sealed {
        bail!(
            "The TPM state is encrypted, but its key file {} is missing. Bring it back from a copy of the bundle; \
             the VM is not started with a new TPM, because the guest's keys (BitLocker, ...) would be lost",
            key_path(vm).display()
        );
    }
    Ok(())
}

/// The keys the VM process uses.
pub struct ProcessKeys {
    /// For the state file (`None`: plain).
    pub state: Option<StateKey>,
    /// For reading the volatile state in live snapshots.
    pub volatile: Option<StateKey>,
}

/// Called in the VM process with the key it got from its launcher.
pub fn keys_in_process(vm: &VmBundle, given: Option<&StateKey>) -> Result<ProcessKeys> {
    let Some(file) = load(vm)? else {
        check_plain_start(vm, None)?;
        return Ok(ProcessKeys { state: None, volatile: None });
    };
    if file.mode != Mode::Encrypted {
        check_plain_start(vm, Some(file.mode))?;
        return Ok(ProcessKeys { state: None, volatile: file.unlock(None).ok() });
    }
    check_binding(vm, &file)?;
    let key = given.context("The TPM state is encrypted, but the VM process was started without its key")?;
    if key.id() != file.key_id.as_bytes() || key.vm() != file.vm.as_bytes() {
        bail!("The VM process got the key of another TPM state");
    }
    Ok(ProcessKeys { state: Some(key.clone()), volatile: Some(key.clone()) })
}

/// What opens the machine state of a live snapshot, and what is accepted.
pub struct StateAccess {
    key: Option<StateKey>,
    snapshot: Uuid,
    refuse_plain: bool,
}

/// How to open the machine state of `snapshot` with the key the VM starts
/// with (`given`, from [`key_for_start`]).
pub fn state_access(vm: &VmBundle, snapshot: Uuid, given: Option<&StateKey>) -> Result<StateAccess> {
    Ok(match load(vm)? {
        Some(f) if f.mode == Mode::Decrypted => StateAccess { key: f.unlock(None).ok(), snapshot, refuse_plain: false },
        Some(f) => StateAccess { key: given.cloned(), snapshot, refuse_plain: given.is_some() && f.version >= 2 },
        None => StateAccess { key: None, snapshot, refuse_plain: false },
    })
}

impl StateAccess {
    /// For plain states (tests).
    pub fn plain() -> StateAccess {
        StateAccess { key: None, snapshot: Uuid::nil(), refuse_plain: false }
    }

    /// For states of `snapshot` encrypted with `key` (tests).
    pub fn sealed(key: StateKey, snapshot: Uuid) -> StateAccess {
        StateAccess { key: Some(key), snapshot, refuse_plain: true }
    }

    /// Opens the state at `path` if it is encrypted; `None` is a plain one
    /// that may be used.
    pub fn open(&self, path: &Path) -> Result<Option<SealedReader>> {
        match statefile::probe(path) {
            Ok(None) if self.refuse_plain => Err(plain_refused().context(path.display().to_string())),
            Ok(None) => Ok(None),
            Ok(Some(_)) => {
                let key = self.key.as_ref().ok_or_else(|| {
                    Unusable("the machine state is encrypted, but the VM has no key for it (was its TPM turned off?)".into())
                })?;
                SealedReader::open(path, key, *self.snapshot.as_bytes()).map(Some)
            }
            Err(e) if self.key.is_some() => Err(Unusable(format!("{e:#}")).into()),
            // VMs without encryption boot without a damaged state.
            Err(e) => Err(anyhow::anyhow!("{e:#}")),
        }
    }

    /// Whether the VM has a key for its machine states.
    pub fn encrypted(&self) -> bool {
        self.key.is_some()
    }
}

fn plain_refused() -> anyhow::Error {
    let why = "the machine state is not encrypted, but all states of this VM should be: the file was replaced, or \
               saved while the TPM was turned off. Delete the snapshot, or, if you know where it comes from, run \
               “virtualcraft-cli tpm encrypt” again, which accepts and encrypts it";
    Unusable(why.into()).into()
}

/// Whether the state of a live snapshot can belong to this VM, as far as
/// that shows without the key: before anything is given up for it.
pub fn check_machine_state(vm: &VmBundle, state: &ResumeState) -> Result<()> {
    let Some(file) = load(vm)?.filter(|f| f.mode == Mode::Encrypted && vm.config.hardware.tpm) else { return Ok(()) };
    match statefile::probe(&state.path)? {
        None if file.version >= 2 => Err(plain_refused()),
        None => Ok(()),
        Some(h) => Ok(h.check(file.key_id.as_bytes(), file.vm.as_bytes(), state.id.as_bytes())?),
    }
}

/// The machine state of a live snapshot.
struct MachineState {
    /// Name of the snapshot.
    name: String,
    id: Uuid,
    path: PathBuf,
    len: u64,
    sealed: bool,
}

/// The machine states that exist (a missing one cannot be converted, and
/// must not keep the others from it).
fn machine_states(vm: &VmBundle) -> Result<Vec<MachineState>> {
    let mut states = Vec::new();
    for s in snapshot::load(vm)?.snapshots {
        let Some(path) = s.state.as_ref().map(|p| vm.resolve(p)).filter(|p| p.is_file()) else { continue };
        let sealed = statefile::probe(&path)
            .with_context(|| format!("Snapshot “{}” is damaged; delete it to go on without it", s.name))?
            .is_some();
        states.push(MachineState { name: s.name, id: s.id, len: fs::metadata(&path)?.len(), path, sealed });
    }
    Ok(states)
}

/// What still holds guest memory in plain although the VM is encrypted:
/// live snapshots by name, and state files that belong to no snapshot.
pub fn plain_machine_states(vm: &VmBundle) -> Result<Vec<String>> {
    if !matches!(status(vm)?, Status::Encrypted { .. }) {
        return Ok(Vec::new());
    }
    let states = machine_states(vm)?;
    let mut plain: Vec<String> = states.iter().filter(|s| !s.sealed).map(|s| format!("snapshot “{}”", s.name)).collect();
    let Ok(dir) = fs::read_dir(vm.snapshots_dir()) else { return Ok(plain) };
    for path in dir.flatten().map(|e| e.path()) {
        let known = states.iter().any(|s| s.path.file_name() == path.file_name());
        let state = path.extension().is_some_and(|e| e == "vmstate");
        if state && !known && !matches!(statefile::probe(&path), Ok(Some(_))) {
            plain.push(format!("{} (belongs to no snapshot, can be deleted)", path.display()));
        }
    }
    Ok(plain)
}

/// Room for the largest state a second time, and a reserve.
fn check_space(vm: &VmBundle, states: &[&MachineState]) -> Result<()> {
    let Some(largest) = states.iter().map(|s| s.len).max() else { return Ok(()) };
    // Encrypted files are a little longer (16 bytes per MiB).
    let grown: u64 = states.iter().map(|s| (s.len >> 16) + 4096).sum();
    let need = largest + grown + (64 << 20);
    let mib = |n: u64| n.div_ceil(1 << 20);
    #[cfg(not(test))]
    let free = disktools::free_space(&vm.snapshots_dir());
    #[cfg(test)]
    let free = tests::FREE_SPACE.with(|f| f.get()).or_else(|| disktools::free_space(&vm.snapshots_dir()));
    match free {
        Some(free) if free < need => bail!(
            "Not enough free disk space to convert the live snapshots: {} MiB are needed, {} MiB are free. Nothing was changed",
            mib(need),
            mib(free)
        ),
        // Unknown: running out of space only stops the conversion.
        _ => Ok(()),
    }
}

/// Replaces each state with what `convert` (from, to, snapshot) makes of it
/// and has verified. The old file is there until the new one is complete.
fn convert_machine_states(
    states: &[&MachineState],
    convert: impl Fn(&Path, &Path, [u8; 16]) -> Result<()>,
) -> Result<()> {
    for s in states {
        let tmp = snapshot::state_tmp(&s.path);
        checkpoint()?;
        if let Err(e) = convert(&s.path, &tmp, s.id.into_bytes()) {
            let _ = fs::remove_file(&tmp);
            return Err(e.context(format!("convert the machine state of snapshot “{}”", s.name)));
        }
        checkpoint()?;
        vc_tpm::seal::rename(&tmp, &s.path).with_context(|| format!("replace {}", s.path.display()))?;
    }
    Ok(())
}

/// The state file and its snapshot copies.
fn state_files(vm: &VmBundle) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let dir = match fs::read_dir(vm.nvram_dir()) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(e) => return Err(e).with_context(|| format!("read {}", vm.nvram_dir().display())),
    };
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("tpm2.") && name.ends_with(".json") && entry.file_type()?.is_file() {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

fn has_live_snapshots(vm: &VmBundle) -> Result<bool> {
    Ok(snapshot::load(vm)?.snapshots.iter().any(|s| s.is_live()))
}

struct StateFile {
    path: PathBuf,
    sealed: bool,
    data: Zeroizing<Vec<u8>>,
}

fn read_states(vm: &VmBundle) -> Result<Vec<StateFile>> {
    let read = |path: PathBuf| -> Result<StateFile> {
        let data = Zeroizing::new(fs::read(&path).with_context(|| format!("read {}", path.display()))?);
        let sealed = is_sealed(&data)
            .and_then(|sealed| if sealed { Ok(()) } else { vc_tpm::check_state(&data) }.map(|()| sealed))
            .with_context(|| path.display().to_string())?;
        Ok(StateFile { path, sealed, data })
    };
    state_files(vm)?.into_iter().map(read).collect()
}

/// Removes what interrupted writes left behind (plain states among it).
fn remove_leftovers(vm: &VmBundle) -> Result<()> {
    snapshot::remove_state_leftovers(vm)?;
    for entry in fs::read_dir(vm.nvram_dir())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if (name.starts_with("tpm2.") || name.starts_with("tpm-key.")) && name.ends_with(".tmp") {
            fs::remove_file(entry.path()).with_context(|| format!("remove {}", entry.path().display()))?;
        }
    }
    Ok(())
}

fn ensure_stopped(vm: &VmBundle) -> Result<()> {
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – shut it down first", vm.config.name);
    }
    Ok(())
}

pub fn check_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        bail!("The passphrase needs at least {MIN_PASSPHRASE} characters");
    }
    Ok(())
}

/// Encrypts the TPM state of a powered-off VM, its snapshot copies and the
/// machine states of its live snapshots. The passphrase is mandatory
/// (recovery and moving to other computers); `os_store` also lets this user
/// account start the VM without it. Returns why the account's store could
/// not be used, if it was asked for.
///
/// Also finishes an interrupted conversion, and what was encrypted before
/// machine states were (both with the passphrase it has).
pub fn encrypt(vm: &VmBundle, passphrase: &str, os_store: bool) -> Result<Option<String>> {
    crate::template::refuse_if_template(vm, "change the TPM state of")?;
    ensure_stopped(vm)?;
    let _lock = TpmLock::acquire(vm)?;
    let existing = load(vm)?;
    let mut states = read_states(vm)?;
    let machine = machine_states(vm)?;
    let main_missing = !states.iter().any(|s| s.path == vm.tpm_state_path());
    if !vm.config.hardware.tpm && states.is_empty() {
        bail!("“{}” has no TPM", vm.config.name);
    }

    let (mut file, key) = match existing {
        Some(file) if file.mode != Mode::Decrypted => {
            check_binding(vm, &file)?;
            if file.mode == Mode::Encrypted {
                if main_missing {
                    bail!("The encrypted TPM state {} is missing", vm.tpm_state_path().display());
                }
                if file.version == VERSION && states.iter().all(|s| s.sealed) && machine.iter().all(|s| s.sealed) {
                    bail!("The TPM state of “{}” is already encrypted", vm.config.name);
                }
            }
            // Something is still plain: finish with the existing key.
            let key = file.open_passphrase(passphrase)?;
            (file, key)
        }
        other => {
            check_new_passphrase(passphrase)?;
            if let Some(s) = states.iter().find(|s| s.sealed) {
                bail!("{} is already encrypted, but its key file is missing", s.path.display());
            }
            let key = match other {
                // The live snapshots still need the old key.
                Some(old) if has_live_snapshots(vm)? => {
                    check_binding(vm, &old)?;
                    old.unlock(None)?
                }
                _ => StateKey::generate(bound_vm(vm).into_bytes()),
            };
            (KeyFile::new(&key), key)
        }
    };
    // Before anything changes: does the key fit what is already encrypted?
    for s in states.iter().filter(|s| s.sealed) {
        key.open(Purpose::State, &s.data).with_context(|| s.path.display().to_string())?;
    }
    for s in machine.iter().filter(|s| s.sealed) {
        SealedReader::open(&s.path, &key, s.id.into_bytes()).with_context(|| format!("snapshot “{}”", s.name))?;
    }
    let plain: Vec<&MachineState> = machine.iter().filter(|s| !s.sealed).collect();
    // What interrupted conversions left takes the room they need.
    snapshot::remove_state_leftovers(vm)?;
    check_space(vm, &plain)?;

    file.mode = Mode::Converting;
    let mut store_error = None;
    if file.version < VERSION {
        // The version is authenticated with the wrapped keys: new ones.
        let account = file.protectors.iter().any(|p| os_store::usable(&file, p));
        file.version = VERSION;
        file.protectors.clear();
        if account {
            store_error = file.set_os_store(&key, &vm.config.name).err().map(|e| format!("{e:#}"));
        }
    }
    if !file.has_passphrase() {
        file.set_passphrase(&key, passphrase)?;
    }
    if os_store && !file.has_os_store() && store_error.is_none() {
        store_error = file.set_os_store(&key, &vm.config.name).err().map(|e| format!("{e:#}"));
    }
    file.save(vm)?;
    // The passphrase must open what is on disk, not what is in memory.
    let written = load(vm)?.context("the TPM key file disappeared")?;
    if written.open_passphrase(passphrase)?.secret() != key.secret() {
        bail!("the TPM key file was not written correctly");
    }

    // A VM that never ran has no state yet. It gets one now: from here on a
    // missing file is an error and not a new TPM.
    if main_missing {
        states.push(StateFile { path: vm.tpm_state_path(), sealed: false, data: vc_tpm::new_state() });
    }
    for s in states.iter().filter(|s| !s.sealed) {
        checkpoint()?;
        write_atomic_verified(&s.path, &key.seal(Purpose::State, &s.data), |read| {
            if *key.open(Purpose::State, read)? != *s.data {
                bail!("{} was not encrypted correctly", s.path.display());
            }
            Ok(())
        })?;
    }
    convert_machine_states(&plain, |from, to, id| statefile::seal_file(from, to, &key, id))?;
    checkpoint()?;
    remove_leftovers(vm)?;
    file.mode = Mode::Encrypted;
    file.save(vm)?;
    Ok(store_error)
}

/// Turns the encryption off again (state file, snapshot copies and machine
/// states).
pub fn decrypt(vm: &VmBundle, passphrase: Option<&str>) -> Result<()> {
    crate::template::refuse_if_template(vm, "change the TPM state of")?;
    ensure_stopped(vm)?;
    let _lock = TpmLock::acquire(vm)?;
    let mut file = match load(vm)? {
        Some(f) if f.mode != Mode::Decrypted => f,
        _ => bail!("The TPM state of “{}” is not encrypted", vm.config.name),
    };
    check_binding(vm, &file)?;
    let live = has_live_snapshots(vm)?;
    let states = read_states(vm)?;
    if file.mode == Mode::Encrypted && !states.iter().any(|s| s.path == vm.tpm_state_path()) {
        bail!("The encrypted TPM state {} is missing", vm.tpm_state_path().display());
    }
    if !states.iter().any(|s| s.sealed) && !live {
        // Interrupted before the first or after the last file: no key needed.
        fs::remove_file(key_path(vm)).context("remove the TPM key file")?;
        return remove_leftovers(vm);
    }
    let key = file.unlock(passphrase)?;
    // Everything must open before anything changes.
    let mut plain = Vec::new();
    for s in states.iter().filter(|s| s.sealed) {
        let data = key
            .open(Purpose::State, &s.data)
            .and_then(|d| vc_tpm::check_state(&d).map(|()| d))
            .with_context(|| s.path.display().to_string())?;
        plain.push((&s.path, data));
    }
    let machine = machine_states(vm)?;
    let sealed: Vec<&MachineState> = machine.iter().filter(|s| s.sealed).collect();
    for s in &sealed {
        SealedReader::open(&s.path, &key, s.id.into_bytes())
            .and_then(|mut r| r.verify(0..r.len()))
            .with_context(|| format!("Snapshot “{}” cannot be decrypted; delete it to go on without it", s.name))?;
    }
    snapshot::remove_state_leftovers(vm)?;
    check_space(vm, &sealed)?;

    file.mode = Mode::Converting;
    file.save(vm)?;
    for (path, data) in &plain {
        checkpoint()?;
        write_atomic(path, data)?;
    }
    convert_machine_states(&sealed, |from, to, id| statefile::unseal_file(from, to, &key, id))?;
    if live {
        file.mode = Mode::Decrypted;
        file.protectors.clear();
        file.clear_key = Some(Bytes(key.secret().to_vec()));
        file.save(vm)?;
    } else {
        checkpoint()?;
        fs::remove_file(key_path(vm)).context("remove the TPM key file")?;
    }
    checkpoint()?;
    remove_leftovers(vm)
}

/// Changes the key file of an encrypted, powered-off VM.
fn update(vm: &VmBundle, passphrase: Option<&str>, change: impl FnOnce(&mut KeyFile, &StateKey) -> Result<()>) -> Result<()> {
    ensure_stopped(vm)?;
    let _lock = TpmLock::acquire(vm)?;
    let mut file = match load(vm)? {
        Some(f) if f.mode == Mode::Encrypted => f,
        other => {
            check_plain_start(vm, other.map(|f| f.mode))?;
            bail!("The TPM state of “{}” is not encrypted", vm.config.name);
        }
    };
    let key = unlock(vm, passphrase)?;
    change(&mut file, &key)?;
    file.save(vm)
}

/// Sets a new passphrase; `old` may be omitted where the user account opens
/// the state (a forgotten passphrase can be replaced there).
pub fn change_passphrase(vm: &VmBundle, old: Option<&str>, new: &str) -> Result<()> {
    check_new_passphrase(new)?;
    update(vm, old, |file, key| {
        file.set_passphrase(key, new)?;
        if file.open_passphrase(new)?.secret() != key.secret() {
            bail!("the new passphrase does not open the key");
        }
        Ok(())
    })
}

/// Lets this user account on this computer start the VM without the
/// passphrase (replaces the account the bundle came from).
pub fn remember(vm: &VmBundle, passphrase: Option<&str>) -> Result<()> {
    update(vm, passphrase, |file, key| {
        file.set_os_store(key, &vm.config.name).with_context(|| format!("store the key in {OS_STORE}"))
    })
}

/// Removes the protector of the user account: every start needs the
/// passphrase.
pub fn forget(vm: &VmBundle) -> Result<()> {
    ensure_stopped(vm)?;
    let _lock = TpmLock::acquire(vm)?;
    let mut file = load(vm)?.context("The TPM state of this VM is not encrypted")?;
    if !file.has_os_store() {
        bail!("{OS_STORE} holds no key for this VM");
    }
    if !file.has_passphrase() {
        bail!("Set a passphrase first: without one the TPM state could never be decrypted again");
    }
    file.protectors.retain(|p| !p.is_os());
    file.save(vm)
}

/// Removes what a VM's key file has put into the user account's store (the
/// Secret Service item), for a VM whose creation failed and that is deleted.
/// Best effort; nothing to do where the key lies in the key file (DPAPI).
pub fn discard_os_entries(vm: &VmBundle) {
    if let Ok(Some(file)) = load(vm) {
        file.protectors.iter().for_each(os_store::discard);
    }
}

/// Whether the bundle can be opened elsewhere (before packing it).
pub fn check_portable(vm: &VmBundle) -> Result<()> {
    match status(vm)? {
        Status::Encrypted { passphrase: false, .. } => bail!(
            "The TPM state of “{}” only opens with this user account on this computer; in a package it would be \
             useless elsewhere. Set a passphrase first (virtualcraft-cli tpm passphrase, or Settings > TPM)",
            vm.config.name
        ),
        Status::Interrupted => bail!(
            "Encrypting or decrypting the TPM state of “{}” was interrupted – run it again before packing",
            vm.config.name
        ),
        _ => Ok(()),
    }
}

/// The VM ID a copy with a new ID has to remember for its TPM state.
pub(crate) fn origin_for_copy(vm: &VmBundle) -> Result<Option<Uuid>> {
    Ok(load(vm)?.map(|f| f.vm))
}

#[cfg(windows)]
mod os_store {
    use super::*;
    use std::ffi::c_void;
    use zeroize::Zeroize;

    #[repr(C)]
    struct Blob {
        len: u32,
        data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            description: *const u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            description: *mut *mut u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(p: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;

    /// DPAPI does not write to its input structures.
    fn blob(data: &[u8]) -> Blob {
        Blob { len: data.len() as u32, data: data.as_ptr() as *mut u8 }
    }

    fn call(protect: bool, input: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (input, entropy) = (blob(input), blob(entropy));
        let mut out = Blob { len: 0, data: std::ptr::null_mut() };
        let null = std::ptr::null_mut();
        // SAFETY: the blobs point to live buffers of the given lengths; the
        // output is a LocalAlloc buffer that is copied, wiped and freed.
        unsafe {
            let ok = if protect {
                CryptProtectData(&input, std::ptr::null(), &entropy, null, null, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, null, null, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            };
            if ok == 0 || out.data.is_null() {
                return Err(std::io::Error::last_os_error()).context("Windows data protection (DPAPI)");
            }
            let bytes = std::slice::from_raw_parts_mut(out.data, out.len as usize);
            let copy = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            LocalFree(out.data.cast());
            Ok(copy)
        }
    }

    pub(super) fn protect(file: &KeyFile, key: &StateKey, _vm_name: &str) -> Result<Protector> {
        // The entropy binds the blob to this VM and key.
        let blob = call(true, &key.secret()[..], &file.aad("dpapi", &[]))?;
        Ok(Protector::Dpapi { blob: Bytes(blob.to_vec()) })
    }

    pub(super) fn unprotect(file: &KeyFile, p: &Protector) -> Result<Zeroizing<Vec<u8>>> {
        match p {
            Protector::Dpapi { blob } => call(false, &blob.0, &file.aad("dpapi", &[])),
            _ => bail!("the key was stored on a Linux computer"),
        }
    }

    pub(super) fn usable(file: &KeyFile, p: &Protector) -> bool {
        p.is_os() && unprotect(file, p).is_ok()
    }

    /// The blob lies in the key file: nothing is kept in the account.
    pub(super) fn discard(_p: &Protector) {}
}

/// The Secret Service through libsecret's `secret-tool`; secrets only go
/// through its stdin and stdout.
#[cfg(not(windows))]
mod os_store {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// Overridden by the tests (no Secret Service there).
    fn tool() -> std::ffi::OsString {
        #[cfg(test)]
        if let Some(t) = super::tests::SECRET_TOOL.with(|t| t.borrow().clone()) {
            return t.into();
        }
        "secret-tool".into()
    }

    fn run(args: &[&str], input: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        let mut child = Command::new(tool())
            .args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("no Secret Service access (secret-tool from libsecret is not installed)")?;
        if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
            // A tool that ends early reports why through its status.
            let _ = stdin.write_all(data);
        }
        let out = child.wait_with_output().context("secret-tool")?;
        let stdout = Zeroizing::new(out.stdout);
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!("Secret Service: {}", if why.is_empty() { "no such key".to_string() } else { why });
        }
        Ok(stdout)
    }

    pub(super) fn protect(file: &KeyFile, key: &StateKey, vm_name: &str) -> Result<Protector> {
        let item = Uuid::new_v4();
        let kek = Zeroizing::new(random_bytes(32));
        let text = Zeroizing::new(crate::base64::encode(&kek));
        let label = format!("--label=VirtualCraft TPM key of “{vm_name}”");
        run(&["store", &label, "application", "virtualcraft", "item", &item.to_string()], Some(text.as_bytes()))?;
        let kek = key32(&kek).expect("32 bytes");
        let (nonce, wrapped) = aead_seal(&kek, &file.aad("secret-service", item.as_bytes()), &key.secret()[..]);
        Ok(Protector::SecretService { item, nonce: Bytes(nonce), wrapped: Bytes(wrapped) })
    }

    pub(super) fn unprotect(file: &KeyFile, p: &Protector) -> Result<Zeroizing<Vec<u8>>> {
        let Protector::SecretService { item, nonce, wrapped } = p else {
            bail!("the key was stored on a Windows computer");
        };
        let text = run(&["lookup", "application", "virtualcraft", "item", &item.to_string()], None)?;
        let kek = std::str::from_utf8(&text)
            .ok()
            .and_then(|t| crate::base64::decode(t.trim()).map(Zeroizing::new))
            .and_then(|k| key32(&k))
            .context("Secret Service: unexpected answer")?;
        aead_open(&kek, &file.aad("secret-service", item.as_bytes()), &nonce.0, &wrapped.0)
            .context("the stored key does not fit")
    }

    /// Not really tried: the keyring might ask the user to unlock it.
    pub(super) fn usable(_file: &KeyFile, p: &Protector) -> bool {
        matches!(p, Protector::SecretService { .. })
    }

    pub(super) fn discard(p: &Protector) {
        if let Protector::SecretService { item, .. } = p {
            let _ = run(&["clear", "application", "virtualcraft", "item", &item.to_string()], None);
        }
    }
}

#[cfg(test)]
#[path = "tpmkey_tests.rs"]
mod tests;
