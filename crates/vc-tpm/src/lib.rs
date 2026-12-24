//! TPM 2.0 emulation for VirtualCraft VMs, independent of the hypervisor:
//! [`Tpm::execute`] takes a command buffer and returns the response. The
//! native VMM exposes it through a CRB interface (`vc-vmm`), a KVM backend
//! can reuse it unchanged.
//!
//! Implemented:
//! * startup, self tests, capability queries, random numbers, clock
//! * PCR banks (SHA-1, SHA-256): extend, event, read, reset, allocate
//! * hashing, `TestParms`, hierarchy control, authorization values and
//!   policies, `Clear`, dictionary-attack settings
//! * RSA (1024–3072) and ECC P-256 keys, keyed-hash (HMAC keys, sealed
//!   data) and AES objects: primaries derived from the hierarchy seeds,
//!   `Create`/`Load`/`LoadExternal`, `EvictControl` (persistent objects),
//!   `ObjectChangeAuth`, `Unseal`, `Duplicate`/`Import` (inner and outer
//!   wrapper, also for duplicates built outside the TPM)
//! * `Sign`/`VerifySignature` (RSASSA, RSAPSS, ECDSA), `RSA_Encrypt`/
//!   `RSA_Decrypt`, `HMAC`, `Quote`, `Certify`, `MakeCredential`/
//!   `ActivateCredential`
//! * password, HMAC and policy sessions (salted via RSA-OAEP or ECDH,
//!   bound), command/response HMACs, AES-CFB parameter encryption, saving
//!   and loading of object and session contexts
//! * policy assertions: PCR, AuthValue, Password, CommandCode, OR, Secret,
//!   Signed, Authorize, Locality, CpHash, NameHash, NvWritten,
//!   DuplicationSelect
//! * NV indices (ordinary, counter, bit field, extend) with read/write
//!   locks
//!
//! Persistent state (seeds, authorization values and policies, PCR bank
//! allocation, clock, persistent objects, NV indices) is a JSON file next
//! to the VM's UEFI variables, encrypted if the TPM is opened with a
//! [`StateKey`] (see [`seal`]).

mod crypto;
mod der;
mod ekcert;
mod keys;
mod nv;
mod object;
mod policy;
mod rc;
pub mod seal;
pub mod statefile;
mod wire;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crypto::{digest_size, ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512};
use object::{
    Object, ALG_AES, ALG_CFB, ALG_ECC, ALG_HMAC, ALG_KEYEDHASH, ALG_NULL, ALG_RSA, ALG_SYMCIPHER, ALG_XOR,
    ATTR_ADMIN_WITH_POLICY, ATTR_DECRYPT, ATTR_USER_WITH_AUTH, ECC_NIST_P256,
};
use policy::PolicyState;
pub use ekcert::{EkCa, CA_CERT_FILE, CA_FILE, EK_CERT_ECC_INDEX, EK_CERT_RSA_INDEX};
pub use rc::Rc;
pub use seal::{Purpose, StateKey};
use wire::{Reader, Writer};
use zeroize::{Zeroize, Zeroizing};

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const ST_ATTEST_CERTIFY: u16 = 0x8017;
const ST_ATTEST_QUOTE: u16 = 0x8018;
const ST_CREATION: u16 = 0x8021;
const ST_VERIFIED: u16 = 0x8022;
const ST_AUTH_SECRET: u16 = 0x8023;
const ST_AUTH_SIGNED: u16 = 0x8025;
const ST_HASHCHECK: u16 = 0x8024;

/// Magic value at the start of every structure the TPM signs.
const TPM_GENERATED: u32 = 0xFF54_4347;
/// TPM_PT_FIRMWARE_VERSION_1 and _2.
const FIRMWARE_VERSION: u64 = 0x0002_0000_0000_0000;

const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;
const RH_LOCKOUT: u32 = 0x4000_000A;
const RH_ENDORSEMENT: u32 = 0x4000_000B;
const RH_PLATFORM: u32 = 0x4000_000C;
const RH_PLATFORM_NV: u32 = 0x4000_000D;

const HT_HMAC_SESSION: u32 = 0x0200_0000;
const HT_POLICY_SESSION: u32 = 0x0300_0000;
const HT_TRANSIENT: u32 = 0x8000_0000;

const SA_CONTINUE: u8 = 0x01;
const SA_DECRYPT: u8 = 0x20;
const SA_ENCRYPT: u8 = 0x40;

const PCR_COUNT: usize = 24;
const MAX_DIGESTS_PER_READ: usize = 8;
const MAX_BUFFER: usize = 1024;
const MAX_COMMAND: usize = 4096;
const MAX_OBJECTS: usize = 3;
const MAX_PERSISTENT: usize = 7;
/// Sessions in TPM memory, and sessions in memory or saved.
const MAX_LOADED_SESSIONS: usize = 16;
const MAX_SESSIONS: usize = 64;
/// Banks the TPM can allocate (in capability order).
const PCR_BANKS: [u16; 2] = [ALG_SHA1, ALG_SHA256];

/// Commands: code, handles in the request, of which need authorization,
/// handle in the response.
const COMMANDS: &[(u32, usize, usize, bool)] = &[
    (0x120, 2, 1, false), // EvictControl
    (0x121, 1, 1, false), // HierarchyControl
    (0x122, 2, 1, false), // NV_UndefineSpace
    (0x126, 1, 1, false), // Clear
    (0x127, 1, 1, false), // ClearControl
    (0x129, 1, 1, false), // HierarchyChangeAuth
    (0x12A, 1, 1, false), // NV_DefineSpace
    (0x12B, 1, 1, false), // PCR_Allocate
    (0x12E, 1, 1, false), // SetPrimaryPolicy
    (0x131, 1, 1, true),  // CreatePrimary
    (0x134, 2, 1, false), // NV_Increment
    (0x135, 2, 1, false), // NV_SetBits
    (0x136, 2, 1, false), // NV_Extend
    (0x137, 2, 1, false), // NV_Write
    (0x138, 2, 1, false), // NV_WriteLock
    (0x139, 1, 1, false), // DictionaryAttackLockReset
    (0x13A, 1, 1, false), // DictionaryAttackParameters
    (0x13B, 1, 1, false), // NV_ChangeAuth
    (0x13C, 1, 1, false), // PCR_Event
    (0x13D, 1, 1, false), // PCR_Reset
    (0x142, 0, 0, false), // IncrementalSelfTest
    (0x143, 0, 0, false), // SelfTest
    (0x144, 0, 0, false), // Startup
    (0x145, 0, 0, false), // Shutdown
    (0x146, 0, 0, false), // StirRandom
    (0x147, 2, 2, false), // ActivateCredential
    (0x148, 2, 2, false), // Certify
    (0x14B, 2, 1, false), // Duplicate
    (0x14E, 2, 1, false), // NV_Read
    (0x14F, 2, 1, false), // NV_ReadLock
    (0x150, 2, 1, false), // ObjectChangeAuth
    (0x151, 2, 1, false), // PolicySecret
    (0x153, 1, 1, false), // Create
    (0x155, 1, 1, false), // HMAC
    (0x156, 1, 1, false), // Import
    (0x157, 1, 1, true),  // Load
    (0x158, 1, 1, false), // Quote
    (0x159, 1, 1, false), // RSA_Decrypt
    (0x15D, 1, 1, false), // Sign
    (0x15E, 1, 1, false), // Unseal
    (0x160, 2, 0, false), // PolicySigned
    (0x161, 0, 0, true),  // ContextLoad
    (0x162, 1, 0, false), // ContextSave
    (0x163, 1, 0, false), // PolicyCpHash
    (0x165, 0, 0, false), // FlushContext
    (0x167, 0, 0, true),  // LoadExternal
    (0x168, 1, 0, false), // MakeCredential
    (0x169, 1, 0, false), // NV_ReadPublic
    (0x16A, 1, 0, false), // PolicyAuthorize
    (0x16B, 1, 0, false), // PolicyAuthValue
    (0x16C, 1, 0, false), // PolicyCommandCode
    (0x16F, 1, 0, false), // PolicyLocality
    (0x170, 1, 0, false), // PolicyNameHash
    (0x171, 1, 0, false), // PolicyOR
    (0x173, 1, 0, false), // ReadPublic
    (0x174, 1, 0, false), // RSA_Encrypt
    (0x176, 2, 0, true),  // StartAuthSession
    (0x177, 1, 0, false), // VerifySignature
    (0x17A, 0, 0, false), // GetCapability
    (0x17B, 0, 0, false), // GetRandom
    (0x17C, 0, 0, false), // GetTestResult
    (0x17D, 0, 0, false), // Hash
    (0x17E, 0, 0, false), // PCR_Read
    (0x17F, 1, 0, false), // PolicyPCR
    (0x180, 1, 0, false), // PolicyRestart
    (0x181, 0, 0, false), // ReadClock
    (0x182, 1, 1, false), // PCR_Extend
    (0x188, 1, 0, false), // PolicyDuplicationSelect
    (0x189, 1, 0, false), // PolicyGetDigest
    (0x18A, 0, 0, false), // TestParms
    (0x18C, 1, 0, false), // PolicyPassword
    (0x18F, 1, 0, false), // PolicyNvWritten
];

/// Commands whose first handle is authorized in the ADMIN role.
const ADMIN_COMMANDS: &[u32] = &[0x13B, 0x147, 0x148, 0x150];
/// TPM2_Duplicate, whose object handle is authorized in the DUP role.
const CC_DUPLICATE: u32 = 0x14B;

/// Algorithms reported by `TPM_CAP_ALGS` with their TPMA_ALGORITHM bits.
const ALGORITHMS: &[(u16, u32)] = &[
    (ALG_RSA, 0x009),
    (ALG_SHA1, 0x004),
    (ALG_HMAC, 0x104),
    (ALG_AES, 0x002),
    (0x0007, 0x404), // MGF1
    (ALG_KEYEDHASH, 0x00C),
    (ALG_XOR, 0x006),
    (ALG_SHA256, 0x004),
    (ALG_SHA384, 0x004),
    (ALG_SHA512, 0x004),
    (ALG_NULL, 0x000),
    (0x0014, 0x101), // RSASSA
    (0x0015, 0x201), // RSAES
    (0x0016, 0x101), // RSAPSS
    (0x0017, 0x201), // OAEP
    (0x0018, 0x501), // ECDSA
    (0x0019, 0x401), // ECDH
    (0x0020, 0x404), // KDF1_SP800_56A
    (0x0022, 0x404), // KDF1_SP800_108
    (ALG_ECC, 0x009),
    (ALG_SYMCIPHER, 0x008),
    (ALG_CFB, 0x202),
];

fn digest(alg: u16, data: &[u8]) -> Option<Vec<u8>> {
    crypto::hash(alg, &[data])
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("system random generator");
    b
}

/// An authorization value without trailing zero bytes (Part 1, 19.6.5).
fn trim_auth(a: &[u8]) -> &[u8] {
    let end = a.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &a[..end]
}

/// TPML_PCR_SELECTION
fn write_selection(w: &mut Writer, selection: &[(u16, Vec<u8>)]) {
    w.u32(selection.len() as u32);
    for (alg, select) in selection {
        w.u16(*alg).u8(select.len() as u8).bytes(select);
    }
}

mod hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        (0..s.len())
            .step_by(2)
            .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| serde::de::Error::custom("invalid hex"))
    }
}

/// Binary data stored as hex in the state file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
struct Blob(#[serde(with = "hex")] Vec<u8>);

/// State that survives power cycles.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Persistent {
    /// Primary seeds of the endorsement, storage and platform hierarchies.
    #[serde(with = "hex")]
    eps: Vec<u8>,
    #[serde(with = "hex")]
    sps: Vec<u8>,
    #[serde(with = "hex")]
    pps: Vec<u8>,
    #[serde(with = "hex", default)]
    owner_auth: Vec<u8>,
    #[serde(with = "hex", default)]
    endorsement_auth: Vec<u8>,
    #[serde(with = "hex", default)]
    lockout_auth: Vec<u8>,
    #[serde(with = "hex", default)]
    owner_policy: Vec<u8>,
    #[serde(with = "hex", default)]
    endorsement_policy: Vec<u8>,
    #[serde(with = "hex", default)]
    lockout_policy: Vec<u8>,
    #[serde(default)]
    disable_clear: bool,
    /// Active PCR banks, applied at the next `TPM2_Startup(CLEAR)`.
    pcr_banks: Vec<u16>,
    #[serde(default)]
    reset_count: u32,
    #[serde(default)]
    restart_count: u32,
    /// Milliseconds the TPM has been powered (TPMS_CLOCK_INFO.clock).
    #[serde(default)]
    clock_ms: u64,
    #[serde(default = "default_max_tries")]
    max_tries: u32,
    #[serde(default = "default_recovery_time")]
    recovery_time: u32,
    #[serde(default = "default_lockout_recovery")]
    lockout_recovery: u32,
    /// Persistent objects (`EvictControl`) by handle.
    #[serde(default)]
    persistent: BTreeMap<u32, Blob>,
    #[serde(default)]
    nv: BTreeMap<u32, nv::NvIndex>,
    /// Highest value any NV counter ever had.
    #[serde(default)]
    nv_counter_max: u64,
    /// Generated RSA primary keys (public, sensitive) by hash of seed and
    /// template: deriving them again would take a while.
    #[serde(default)]
    primaries: BTreeMap<String, (Blob, Blob)>,
}

fn default_max_tries() -> u32 {
    32
}
fn default_recovery_time() -> u32 {
    7200
}
fn default_lockout_recovery() -> u32 {
    86400
}

impl Persistent {
    fn new() -> Self {
        Persistent {
            eps: random(64),
            sps: random(64),
            pps: random(64),
            owner_auth: Vec::new(),
            endorsement_auth: Vec::new(),
            lockout_auth: Vec::new(),
            owner_policy: Vec::new(),
            endorsement_policy: Vec::new(),
            lockout_policy: Vec::new(),
            disable_clear: false,
            pcr_banks: PCR_BANKS.to_vec(),
            reset_count: 0,
            restart_count: 0,
            clock_ms: 0,
            max_tries: default_max_tries(),
            recovery_time: default_recovery_time(),
            lockout_recovery: default_lockout_recovery(),
            persistent: BTreeMap::new(),
            nv: BTreeMap::new(),
            nv_counter_max: 0,
            primaries: BTreeMap::new(),
        }
    }
}

impl Drop for Persistent {
    fn drop(&mut self) {
        for secret in [
            &mut self.eps,
            &mut self.sps,
            &mut self.pps,
            &mut self.owner_auth,
            &mut self.endorsement_auth,
            &mut self.lockout_auth,
        ] {
            secret.zeroize();
        }
        self.persistent.values_mut().for_each(|b| b.0.zeroize());
        self.primaries.values_mut().for_each(|(_, sensitive)| sensitive.0.zeroize());
        self.nv.values_mut().for_each(nv::NvIndex::wipe);
    }
}

fn parse_state(data: &[u8]) -> Result<Persistent> {
    serde_json::from_slice(data).context("the TPM state is invalid")
}

fn serialize_state(state: &Persistent) -> Result<Zeroizing<Vec<u8>>> {
    // Large enough for nearly every state, so that no copies stay behind
    // in memory when the buffer grows.
    let mut data = Zeroizing::new(Vec::with_capacity(256 << 10));
    serde_json::to_writer_pretty(&mut *data, state)?;
    Ok(data)
}

/// The (plain) state of a new TPM.
pub fn new_state() -> Zeroizing<Vec<u8>> {
    serialize_state(&Persistent::new()).expect("serializable TPM state")
}

/// Checks that `data` is a complete plain TPM state.
pub fn check_state(data: &[u8]) -> Result<()> {
    parse_state(data).map(drop)
}

struct Bank {
    alg: u16,
    pcrs: Vec<Vec<u8>>,
}

/// See [`Tpm::save_volatile`].
#[derive(Serialize, Deserialize)]
struct Volatile {
    started: bool,
    banks: Vec<(u16, Vec<Blob>)>,
    pcr_update_counter: u32,
    platform_auth: Blob,
    platform_policy: Blob,
    enables: [bool; 4],
    null_seed: Blob,
    objects: Vec<Option<Blob>>,
    sessions: Vec<(u32, Blob)>,
    saved_sessions: Vec<(u32, u64)>,
    context_sequence: u64,
    /// Milliseconds since power-on (TPMS_TIME_INFO.time).
    time_ms: u64,
}

/// An HMAC or policy session.
struct Session {
    auth_hash: u16,
    session_key: Vec<u8>,
    nonce_tpm: Vec<u8>,
    /// AES key length in bytes for parameter encryption (`None`: no cipher).
    cipher: Option<usize>,
    /// Name of the entity the session is bound to.
    bind: Option<Vec<u8>>,
    policy: Option<PolicyState>,
}

impl Session {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(self.auth_hash).tpm2b(&self.session_key).tpm2b(&self.nonce_tpm).u16(self.cipher.unwrap_or(0) as u16);
        match &self.bind {
            Some(b) => w.u8(1).tpm2b(b),
            None => w.u8(0),
        };
        match &self.policy {
            Some(ps) => {
                w.u8(1);
                ps.write(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        w.buf
    }

    fn from_bytes(data: &[u8]) -> Option<Session> {
        let mut r = Reader::new(data);
        let auth_hash = r.u16().ok()?;
        digest_size(auth_hash)?;
        let session_key = r.tpm2b(64).ok()?.to_vec();
        let nonce_tpm = r.tpm2b(64).ok()?.to_vec();
        let cipher = match r.u16().ok()? {
            0 => None,
            n => Some(n as usize),
        };
        let bind = match r.u8().ok()? {
            0 => None,
            _ => Some(r.tpm2b(66).ok()?.to_vec()),
        };
        let policy = match r.u8().ok()? {
            0 => None,
            _ => Some(PolicyState::read(&mut r)?),
        };
        (r.remaining() == 0).then_some(Session { auth_hash, session_key, nonce_tpm, cipher, bind, policy })
    }
}

/// One entry of the command's authorization area.
struct AuthIn {
    handle: u32,
    nonce: Vec<u8>,
    attributes: u8,
    hmac: Vec<u8>,
}

/// One TPM 2.0 device.
pub struct Tpm {
    path: Option<PathBuf>,
    /// Encrypts the state file (`None`: plain).
    key: Option<StateKey>,
    state: Persistent,
    started: bool,
    banks: Vec<Bank>,
    pcr_update_counter: u32,
    platform_auth: Vec<u8>,
    platform_policy: Vec<u8>,
    ph_enable: bool,
    sh_enable: bool,
    eh_enable: bool,
    ph_enable_nv: bool,
    /// Seed of the NULL hierarchy (new at every TPM reset).
    null_seed: Vec<u8>,
    objects: [Option<Object>; MAX_OBJECTS],
    /// Decoded persistent objects (the bytes live in `state.persistent`).
    persistent: BTreeMap<u32, Object>,
    /// RSA primaries of the NULL hierarchy (see `Persistent::primaries`).
    null_primaries: BTreeMap<String, (Vec<u8>, Vec<u8>)>,
    sessions: BTreeMap<u32, Session>,
    /// Saved session contexts: handle and sequence number of the context.
    saved_sessions: BTreeMap<u32, u64>,
    /// Per authorization of the current command: whether it is a policy session.
    policy_auth: [bool; 3],
    context_sequence: u64,
    power_on: Instant,
    clock_base: u64,
}

impl Tpm {
    /// Opens the TPM whose persistent state lives in the plain file `path`
    /// (created on first use); `None` gives a TPM that forgets everything
    /// when dropped.
    pub fn open(path: Option<&Path>) -> Result<Tpm> {
        Self::open_with(path, None)
    }

    /// [`Tpm::open`] with a state file encrypted with `key`. A state that
    /// does not fit (missing, plain, other key, damaged) is an error and
    /// stays untouched: a new TPM in its place would lose the guest's keys.
    pub fn open_with(path: Option<&Path>, key: Option<&StateKey>) -> Result<Tpm> {
        let state = match path {
            Some(p) => Self::read_state(p, key).with_context(|| p.display().to_string())?,
            None => Persistent::new(),
        };
        let persistent = state.persistent.iter().filter_map(|(&h, b)| Some((h, Object::from_bytes(&b.0)?))).collect();
        let mut tpm = Tpm {
            path: path.map(Path::to_path_buf),
            key: key.cloned(),
            clock_base: state.clock_ms,
            state,
            started: false,
            banks: Vec::new(),
            pcr_update_counter: 0,
            platform_auth: Vec::new(),
            platform_policy: Vec::new(),
            ph_enable: true,
            sh_enable: true,
            eh_enable: true,
            ph_enable_nv: true,
            null_seed: random(64),
            objects: Default::default(),
            persistent,
            null_primaries: BTreeMap::new(),
            sessions: BTreeMap::new(),
            saved_sessions: BTreeMap::new(),
            policy_auth: [false; 3],
            context_sequence: 0,
            power_on: Instant::now(),
        };
        tpm.save()?;
        Ok(tpm)
    }

    fn read_state(path: &Path, key: Option<&StateKey>) -> Result<Persistent> {
        let data = match std::fs::read(path) {
            Ok(d) => Zeroizing::new(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && key.is_none() => return Ok(Persistent::new()),
            Err(e) => return Err(e).context("read the TPM state"),
        };
        match (seal::is_sealed(&data)?, key) {
            (true, Some(key)) => parse_state(&key.open(Purpose::State, &data)?),
            (true, None) => bail!("the TPM state is encrypted, but there is no key for it"),
            (false, Some(_)) => bail!("the TPM state is not encrypted although encryption is on for this VM"),
            (false, None) => parse_state(&data),
        }
    }

    fn save(&mut self) -> Result<()> {
        self.state.clock_ms = self.clock();
        let Some(path) = &self.path else { return Ok(()) };
        let plain = serialize_state(&self.state)?;
        match &self.key {
            Some(key) => seal::write_atomic(path, &key.seal(Purpose::State, &plain)),
            None => seal::write_atomic(path, &plain),
        }
    }

    /// Persists the state and reports (but does not fail on) I/O errors.
    fn commit(&mut self) {
        if let Err(e) = self.save() {
            eprintln!("TPM: saving state failed: {e:#}");
        }
    }

    fn clock(&self) -> u64 {
        self.clock_base + self.power_on.elapsed().as_millis() as u64
    }

    /// Executes one command (from `locality`) and returns the response.
    pub fn execute(&mut self, command: &[u8], locality: u8) -> Vec<u8> {
        match self.dispatch(command, locality) {
            Ok(response) => response,
            Err(rc) => {
                let mut w = Writer::default();
                w.u16(ST_NO_SESSIONS).u32(10).u32(rc);
                w.buf
            }
        }
    }

    // ------------------------------------------------------- entity lookup

    /// A transient or persistent object.
    fn object(&self, handle: u32) -> Option<&Object> {
        match handle >> 24 {
            0x80 => self.objects.get((handle - HT_TRANSIENT) as usize)?.as_ref(),
            0x81 => self.persistent.get(&handle),
            _ => None,
        }
    }

    fn hierarchy_enabled(&self, handle: u32) -> bool {
        match handle {
            RH_OWNER => self.sh_enable,
            RH_ENDORSEMENT => self.eh_enable,
            RH_PLATFORM => self.ph_enable,
            _ => true,
        }
    }

    /// Checks that a handle in the handle area refers to something that exists.
    fn check_handle(&self, handle: u32, n: u32) -> Result<(), Rc> {
        let ok = match handle >> 24 {
            0x00 => (handle as usize) < PCR_COUNT,
            0x01 => self.state.nv.get(&handle).is_some_and(|nv| self.nv_enabled(nv)),
            0x40 => {
                if !self.hierarchy_enabled(handle) {
                    return Err(rc::handle(rc::HIERARCHY, n));
                }
                matches!(handle, RH_OWNER | RH_NULL | RH_LOCKOUT | RH_ENDORSEMENT | RH_PLATFORM | RH_PLATFORM_NV)
            }
            0x80 | 0x81 => match self.object(handle) {
                Some(o) if !self.hierarchy_enabled(o.hierarchy) => return Err(rc::handle(rc::HIERARCHY, n)),
                o => o.is_some(),
            },
            0x02 | 0x03 => self.sessions.contains_key(&handle),
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(rc::handle(rc::HANDLE, n))
        }
    }

    fn entity_auth(&self, handle: u32) -> Vec<u8> {
        match handle {
            RH_OWNER => self.state.owner_auth.clone(),
            RH_ENDORSEMENT => self.state.endorsement_auth.clone(),
            RH_LOCKOUT => self.state.lockout_auth.clone(),
            RH_PLATFORM | RH_PLATFORM_NV => self.platform_auth.clone(),
            h if h >> 24 == 0x01 => self.state.nv.get(&h).map(|nv| nv.auth.clone()).unwrap_or_default(),
            h => self.object(h).map(|o| o.auth().to_vec()).unwrap_or_default(),
        }
    }

    fn entity_policy(&self, handle: u32) -> Vec<u8> {
        match handle {
            RH_OWNER => self.state.owner_policy.clone(),
            RH_ENDORSEMENT => self.state.endorsement_policy.clone(),
            RH_LOCKOUT => self.state.lockout_policy.clone(),
            RH_PLATFORM | RH_PLATFORM_NV => self.platform_policy.clone(),
            h if h >> 24 == 0x01 => self.state.nv.get(&h).map(|nv| nv.auth_policy().to_vec()).unwrap_or_default(),
            h => self.object(h).map(|o| o.public.auth_policy.clone()).unwrap_or_default(),
        }
    }

    fn entity_name(&self, handle: u32) -> Vec<u8> {
        if let Some(nv) = self.state.nv.get(&handle) {
            return nv.name(handle);
        }
        match self.object(handle) {
            Some(o) => o.name.clone(),
            None => handle.to_be_bytes().to_vec(),
        }
    }

    // ------------------------------------------------------------ dispatch

    fn dispatch(&mut self, command: &[u8], locality: u8) -> Result<Vec<u8>, Rc> {
        let mut r = Reader::new(command);
        let tag = r.u16().map_err(|_| rc::BAD_TAG)?;
        let size = r.u32().map_err(|_| rc::COMMAND_SIZE)? as usize;
        let code = r.u32().map_err(|_| rc::COMMAND_SIZE)?;
        if size != command.len() || size > MAX_COMMAND {
            return Err(rc::COMMAND_SIZE);
        }
        if tag != ST_NO_SESSIONS && tag != ST_SESSIONS {
            return Err(rc::BAD_TAG);
        }
        let &(_, n_handles, n_auth, _) =
            COMMANDS.iter().find(|c| c.0 == code).ok_or(rc::COMMAND_CODE)?;
        if !self.started && code != 0x144 {
            return Err(rc::INITIALIZE);
        }

        let mut handles = Vec::with_capacity(n_handles);
        for i in 0..n_handles {
            let h = r.u32().map_err(|_| rc::COMMAND_SIZE)?;
            self.check_handle(h, i as u32 + 1)?;
            handles.push(h);
        }
        let mut auths = Vec::new();
        if tag == ST_SESSIONS {
            let auth_size = r.u32().map_err(|_| rc::AUTHSIZE)? as usize;
            let mut a = Reader::new(r.bytes(auth_size).map_err(|_| rc::AUTHSIZE)?);
            while a.remaining() > 0 && auths.len() < 3 {
                let n = auths.len() as u32 + 1;
                let handle = a.u32().map_err(|_| rc::AUTHSIZE)?;
                let nonce = a.tpm2b(64).map_err(|_| rc::session(rc::SIZE, n))?.to_vec();
                let attributes = a.u8().map_err(|_| rc::AUTHSIZE)?;
                let hmac = a.tpm2b(64).map_err(|_| rc::session(rc::SIZE, n))?.to_vec();
                if handle != RS_PW && !self.sessions.contains_key(&handle) {
                    return Err(rc::session(rc::HANDLE, n));
                }
                auths.push(AuthIn { handle, nonce, attributes, hmac });
            }
            if a.remaining() > 0 {
                return Err(rc::AUTHSIZE);
            }
        }
        if auths.len() < n_auth {
            return Err(rc::AUTH_MISSING);
        }
        let mut params = command[r.position()..].to_vec();

        self.check_authorizations(code, &handles, n_auth, &auths, &params, locality)?;
        self.policy_auth = [false; 3];
        for (i, a) in auths.iter().enumerate() {
            self.policy_auth[i] = self.sessions.get(&a.handle).is_some_and(|s| s.policy.is_some());
        }

        // Parameter decryption (first parameter, a TPM2B).
        if let Some(i) = auths.iter().position(|a| a.attributes & SA_DECRYPT != 0) {
            let (key, iv) = self.cfb_key(&auths[i], handles.get(i).filter(|_| i < n_auth), true)?;
            Self::crypt_first_param(&mut params, &key, &iv, false).map_err(|_| rc::session(rc::SIZE, i as u32 + 1))?;
        }

        let mut out = Writer::default();
        let mut p = Reader::new(&params);
        let out_handle = self.run(code, &handles, &mut p, locality, &mut out)?;
        let mut out_params = out.buf;

        // New TPM nonces, then response encryption and HMACs.
        for a in &auths {
            if let Some(s) = self.sessions.get_mut(&a.handle) {
                s.nonce_tpm = random(digest_size(s.auth_hash).unwrap_or(32));
            }
        }
        if let Some(i) = auths.iter().position(|a| a.attributes & SA_ENCRYPT != 0) {
            let (key, iv) = self.cfb_key(&auths[i], handles.get(i).filter(|_| i < n_auth), false)?;
            if !out_params.is_empty() {
                Self::crypt_first_param(&mut out_params, &key, &iv, true).map_err(|_| rc::session(rc::ATTRIBUTES, i as u32 + 1))?;
            }
        }

        let mut w = Writer::default();
        let resp_tag = if auths.is_empty() { ST_NO_SESSIONS } else { ST_SESSIONS };
        w.u16(resp_tag).u32(0).u32(rc::SUCCESS);
        if let Some(h) = out_handle {
            w.u32(h);
        }
        if resp_tag == ST_SESSIONS {
            w.u32(out_params.len() as u32);
        }
        w.bytes(&out_params);
        for (i, a) in auths.iter().enumerate() {
            match self.sessions.get(&a.handle) {
                None => {
                    // Password session: empty nonce and HMAC.
                    w.u16(0).u8(a.attributes & SA_CONTINUE).u16(0);
                }
                Some(s) if s.policy.as_ref().is_some_and(|ps| ps.password_needed) && i < n_auth => {
                    // PolicyPassword: the password went in the clear, no HMAC back.
                    w.tpm2b(&s.nonce_tpm).u8(a.attributes).u16(0);
                }
                Some(s) => {
                    let rp_hash = crypto::hash(s.auth_hash, &[&0u32.to_be_bytes(), &code.to_be_bytes(), &out_params])
                        .expect("session hash");
                    let key = self.hmac_key(a.handle, handles.get(i).filter(|_| i < n_auth));
                    let hmac = crypto::hmac(s.auth_hash, &key, &[&rp_hash, &s.nonce_tpm, &a.nonce, &[a.attributes]])
                        .expect("session hash");
                    w.tpm2b(&s.nonce_tpm).u8(a.attributes).tpm2b(&hmac);
                }
            }
        }
        for (i, a) in auths.iter().enumerate() {
            if a.attributes & SA_CONTINUE == 0 {
                self.sessions.remove(&a.handle);
            } else if i < n_auth {
                // A policy session starts over once it authorized a command.
                if let Some(ps) = self.sessions.get_mut(&a.handle).and_then(|s| s.policy.as_mut()) {
                    ps.reset();
                }
            }
        }
        let len = w.buf.len() as u32;
        w.buf[2..6].copy_from_slice(&len.to_be_bytes());
        Ok(w.buf)
    }

    /// The authValue of `authorized` that goes into a session's keys: for
    /// policy sessions only after `PolicyAuthValue`; for HMAC sessions not
    /// in the HMAC key when the session is bound to that entity.
    fn session_auth(&self, s: &Session, authorized: Option<&u32>, for_hmac: bool) -> Vec<u8> {
        let Some(&h) = authorized else { return Vec::new() };
        let include = match &s.policy {
            Some(ps) => ps.auth_value_needed,
            None => !(for_hmac && s.bind.as_deref() == Some(self.entity_name(h).as_slice())),
        };
        if include {
            trim_auth(&self.entity_auth(h)).to_vec()
        } else {
            Vec::new()
        }
    }

    /// HMAC key of a session: sessionKey || authValue (see [`Tpm::session_auth`]).
    fn hmac_key(&self, session: u32, authorized: Option<&u32>) -> Vec<u8> {
        let Some(s) = self.sessions.get(&session) else { return Vec::new() };
        let mut key = s.session_key.clone();
        key.extend(self.session_auth(s, authorized, true));
        key
    }

    /// Whether `handle` may be authorized by a password/HMAC session in the
    /// role the command needs (USER, ADMIN or DUP); policy sessions always
    /// may, and the DUP role (`Duplicate`) needs one.
    fn check_role(&self, code: u32, i: usize, handle: u32, policy: bool) -> Result<(), Rc> {
        if policy {
            return Ok(());
        }
        if i == 0 && code == CC_DUPLICATE {
            return Err(rc::AUTH_UNAVAILABLE);
        }
        let admin = i == 0 && ADMIN_COMMANDS.contains(&code);
        let ok = match handle >> 24 {
            0x80 | 0x81 => {
                let attributes = self.object(handle).map_or(0, Object::attributes);
                if admin {
                    attributes & ATTR_ADMIN_WITH_POLICY == 0
                } else {
                    attributes & ATTR_USER_WITH_AUTH != 0
                }
            }
            // The ADMIN role of an NV index always needs a policy.
            0x01 => !admin,
            _ => true,
        };
        if ok {
            Ok(())
        } else {
            Err(rc::AUTH_UNAVAILABLE)
        }
    }

    fn check_authorizations(
        &self,
        code: u32,
        handles: &[u32],
        n_auth: usize,
        auths: &[AuthIn],
        params: &[u8],
        locality: u8,
    ) -> Result<(), Rc> {
        for (i, a) in auths.iter().enumerate() {
            let n = i as u32 + 1;
            let authorized = handles.get(i).filter(|_| i < n_auth);
            let session = self.sessions.get(&a.handle);
            if let Some(&h) = authorized {
                self.check_role(code, i, h, session.is_some_and(|s| s.policy.is_some()))?;
            }
            let Some(s) = session else {
                // Password session
                let Some(&h) = authorized else { return Err(rc::session(rc::VALUE, n)) };
                if trim_auth(&a.hmac) != trim_auth(&self.entity_auth(h)) {
                    return Err(rc::session(rc::AUTH_FAIL, n));
                }
                continue;
            };
            let names: Vec<Vec<u8>> = handles.iter().map(|&h| self.entity_name(h)).collect();
            let mut cp = vec![code.to_be_bytes().to_vec()];
            cp.extend(names.iter().cloned());
            cp.push(params.to_vec());
            let parts: Vec<&[u8]> = cp.iter().map(Vec::as_slice).collect();
            let cp_hash = crypto::hash(s.auth_hash, &parts).expect("session hash");

            if let Some(ps) = &s.policy {
                // Policy sessions only authorize; they cannot just encrypt or audit.
                let Some(&h) = authorized else { return Err(rc::session(rc::ATTRIBUTES, n)) };
                let name_parts: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
                let name_hash = crypto::hash(s.auth_hash, &name_parts).expect("session hash");
                // ADMIN and DUP role policies must name the command.
                let admin = i == 0 && (ADMIN_COMMANDS.contains(&code) || code == CC_DUPLICATE);
                self.check_policy(ps, code, h, admin, &cp_hash, &name_hash, locality, n)?;
                if ps.password_needed {
                    if trim_auth(&a.hmac) != trim_auth(&self.entity_auth(h)) {
                        return Err(rc::session(rc::AUTH_FAIL, n));
                    }
                    continue;
                }
            }

            // The first session also covers the nonces of separate
            // decrypt/encrypt sessions.
            let mut extra = Vec::new();
            if i == 0 {
                let d = auths.iter().position(|x| x.attributes & SA_DECRYPT != 0);
                let e = auths.iter().position(|x| x.attributes & SA_ENCRYPT != 0);
                for idx in [d, e.filter(|&e| Some(e) != d)].into_iter().flatten() {
                    if idx != 0 {
                        if let Some(s2) = self.sessions.get(&auths[idx].handle) {
                            extra.extend_from_slice(&s2.nonce_tpm);
                        }
                    }
                }
            }
            let key = self.hmac_key(a.handle, authorized);
            let expected = crypto::hmac(s.auth_hash, &key, &[&cp_hash, &a.nonce, &s.nonce_tpm, &extra, &[a.attributes]])
                .expect("session hash");
            if expected != a.hmac {
                return Err(rc::session(rc::AUTH_FAIL, n));
            }
        }
        Ok(())
    }

    /// AES key and IV for parameter encryption with `auth`'s session.
    fn cfb_key(&self, auth: &AuthIn, authorized: Option<&u32>, command: bool) -> Result<(Vec<u8>, Vec<u8>), Rc> {
        let s = self.sessions.get(&auth.handle).ok_or(rc::session(rc::ATTRIBUTES, 1))?;
        let key_len = s.cipher.ok_or(rc::session(rc::SYMMETRIC, 1))?;
        let mut session_value = s.session_key.clone();
        session_value.extend(self.session_auth(s, authorized, false));
        let (newer, older) = if command { (&auth.nonce, &s.nonce_tpm) } else { (&s.nonce_tpm, &auth.nonce) };
        let k = crypto::kdfa(s.auth_hash, &session_value, "CFB", newer, older, (key_len as u32 + 16) * 8);
        Ok((k[..key_len].to_vec(), k[key_len..].to_vec()))
    }

    fn crypt_first_param(params: &mut [u8], key: &[u8], iv: &[u8], encrypt: bool) -> Result<(), ()> {
        if params.len() < 2 {
            return Err(());
        }
        let n = u16::from_be_bytes([params[0], params[1]]) as usize;
        let data = params.get_mut(2..2 + n).ok_or(())?;
        crypto::aes_cfb(key, iv, data, encrypt);
        Ok(())
    }

    // -------------------------------------------------------------- commands

    fn run(&mut self, code: u32, handles: &[u32], p: &mut Reader, locality: u8, out: &mut Writer) -> Result<Option<u32>, Rc> {
        match code {
            0x144 => self.startup(p.u16()?)?,
            0x145 => {
                p.u16()?;
                self.commit();
            }
            0x143 => {
                p.u8()?;
            }
            0x142 => {
                out.u32(0); // toDoList: nothing left to test
            }
            0x17C => {
                out.u16(0).u32(rc::SUCCESS);
            }
            0x17A => self.get_capability(p, out)?,
            0x17B => {
                let n = (p.u16()? as usize).min(64);
                out.tpm2b(&random(n));
            }
            0x146 => {
                p.tpm2b(MAX_BUFFER)?;
            }
            0x182 => self.pcr_extend(handles[0], p, locality)?,
            0x13C => self.pcr_event(handles[0], p, out, locality)?,
            0x17E => self.pcr_read(p, out)?,
            0x13D => self.pcr_reset(handles[0], locality)?,
            0x12B => self.pcr_allocate(handles[0], p, out)?,
            0x17D => self.hash(p, out)?,
            0x181 => {
                let time = self.power_on.elapsed().as_millis() as u64;
                out.u64(time)
                    .u64(self.clock())
                    .u32(self.state.reset_count)
                    .u32(self.state.restart_count)
                    .u8(1);
            }
            0x121 => self.hierarchy_control(handles[0], p)?,
            0x129 => self.hierarchy_change_auth(handles[0], p)?,
            0x12E => self.set_primary_policy(handles[0], p)?,
            0x126 => self.clear(handles[0])?,
            0x127 => {
                let disable = p.u8()? != 0;
                if !disable && handles[0] != RH_PLATFORM {
                    return Err(rc::handle(rc::HANDLE, 1));
                }
                self.state.disable_clear = disable;
                self.commit();
            }
            0x139 => {}
            0x13A => {
                self.state.max_tries = p.u32()?;
                self.state.recovery_time = p.u32()?;
                self.state.lockout_recovery = p.u32()?;
                self.commit();
            }
            0x18A => self.test_parms(p)?,
            0x131 => return self.create_primary(handles[0], p, locality, out).map(Some),
            0x153 => self.create(handles[0], p, locality, out)?,
            0x157 => return self.load(handles[0], p, out).map(Some),
            0x167 => return self.load_external(p, out).map(Some),
            0x173 => {
                let o = self.object(handles[0]).ok_or(rc::handle(rc::HANDLE, 1))?;
                out.tpm2b(&o.public.bytes).tpm2b(&o.name).tpm2b(&o.qualified_name);
            }
            0x120 => self.evict_control(handles[0], handles[1], p)?,
            0x150 => self.object_change_auth(handles[0], handles[1], p, out)?,
            0x15E => self.unseal(handles[0], out)?,
            0x15D => self.sign(handles[0], p, out)?,
            0x177 => self.verify_signature(handles[0], p, out)?,
            0x174 => self.rsa_encrypt(handles[0], p, out)?,
            0x159 => self.rsa_decrypt(handles[0], p, out)?,
            0x155 => self.hmac(handles[0], p, out)?,
            0x158 => self.quote(handles[0], p, out)?,
            0x148 => self.certify(handles[0], handles[1], p, out)?,
            0x147 => self.activate_credential(handles[0], handles[1], p, out)?,
            0x168 => self.make_credential(handles[0], p, out)?,
            0x14B => self.duplicate(handles[0], handles[1], p, out)?,
            0x156 => self.import(handles[0], p, out)?,
            0x162 => self.context_save(handles[0], out)?,
            0x161 => return self.context_load(p).map(Some),
            0x165 => self.flush_context(p.u32()?)?,
            0x176 => return self.start_auth_session(handles[0], handles[1], p, out).map(Some),
            0x151 | 0x160 | 0x163 | 0x16A | 0x16B | 0x16C | 0x16F | 0x170 | 0x171 | 0x17F | 0x180 | 0x188 | 0x189 | 0x18C
            | 0x18F => {
                self.run_policy(code, handles, p, out)?
            }
            0x122 | 0x12A | 0x134 | 0x135 | 0x136 | 0x137 | 0x138 | 0x13B | 0x14E | 0x14F | 0x169 => {
                self.run_nv(code, handles, p, out)?
            }
            _ => return Err(rc::COMMAND_CODE),
        }
        Ok(None)
    }

    // ---------------------------------------------------------- lifecycle

    fn startup(&mut self, kind: u16) -> Result<(), Rc> {
        if self.started {
            return Err(rc::INITIALIZE);
        }
        if kind > 1 {
            return Err(rc::param(rc::VALUE, 1));
        }
        if kind == 0 {
            self.state.reset_count += 1;
            self.null_seed = random(64);
            self.null_primaries.clear();
            self.nv_startup();
        } else {
            self.state.restart_count += 1;
        }
        self.banks = self
            .state
            .pcr_banks
            .iter()
            .filter_map(|&alg| Some(Bank { alg, pcrs: vec![vec![0u8; digest_size(alg)?]; PCR_COUNT] }))
            .collect();
        self.pcr_update_counter = 0;
        self.platform_auth.clear();
        self.platform_policy.clear();
        self.ph_enable = true;
        self.sh_enable = true;
        self.eh_enable = true;
        self.ph_enable_nv = true;
        self.objects = Default::default();
        self.sessions.clear();
        self.saved_sessions.clear();
        self.started = true;
        self.commit();
        Ok(())
    }

    // -------------------------------------------------------- capabilities

    fn get_capability(&mut self, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let capability = p.u32()?;
        p.next_param();
        let property = p.u32()?;
        p.next_param();
        let count = p.u32()? as usize;
        match capability {
            0 => {
                // TPM_CAP_ALGS
                let items: Vec<_> = ALGORITHMS.iter().filter(|(a, _)| *a as u32 >= property).collect();
                let n = items.len().min(count);
                out.u8((items.len() > n) as u8).u32(capability).u32(n as u32);
                for (alg, attr) in &items[..n] {
                    out.u16(*alg).u32(*attr);
                }
            }
            1 => {
                // TPM_CAP_HANDLES
                let handles: Vec<u32> = match property >> 24 {
                    0x00 => (0..PCR_COUNT as u32).collect(),
                    0x01 => self.state.nv.keys().copied().collect(),
                    0x40 => vec![RH_OWNER, RH_NULL, RS_PW, RH_LOCKOUT, RH_ENDORSEMENT, RH_PLATFORM, RH_PLATFORM_NV],
                    0x80 => (0..MAX_OBJECTS as u32)
                        .filter(|&i| self.objects[i as usize].is_some())
                        .map(|i| HT_TRANSIENT + i)
                        .collect(),
                    0x81 => self.persistent.keys().copied().collect(),
                    // TPM_HT_LOADED_SESSION and TPM_HT_SAVED_SESSION
                    0x02 => self.sessions.keys().copied().collect(),
                    0x03 => self.saved_sessions.keys().copied().collect(),
                    _ => return Err(rc::param(rc::VALUE, 2)),
                };
                let mut items: Vec<u32> = handles.into_iter().filter(|&h| h >= property).collect();
                items.sort_unstable();
                let n = items.len().min(count);
                out.u8((items.len() > n) as u8).u32(capability).u32(n as u32);
                for h in &items[..n] {
                    out.u32(*h);
                }
            }
            2 => {
                // TPM_CAP_COMMANDS: TPMA_CC with cHandles and rHandle
                let items: Vec<_> = COMMANDS.iter().filter(|c| c.0 >= property).collect();
                let n = items.len().min(count);
                out.u8((items.len() > n) as u8).u32(capability).u32(n as u32);
                for (code, handles, _, rhandle) in &items[..n] {
                    out.u32(code | (*handles as u32) << 25 | (*rhandle as u32) << 28);
                }
            }
            3 | 4 | 9 | 0xA => {
                // PP/audit commands, auth policies, ACT: none
                out.u8(0).u32(capability).u32(0);
            }
            5 => {
                // TPM_CAP_PCRS: every bank the TPM can allocate
                out.u8(0).u32(capability).u32(PCR_BANKS.len() as u32);
                for alg in PCR_BANKS {
                    let active = self.banks.iter().any(|b| b.alg == alg);
                    let sel = if active { 0xFF } else { 0 };
                    out.u16(alg).u8(3).bytes(&[sel; 3]);
                }
            }
            6 => {
                let props = self.properties();
                let items: Vec<_> = props.iter().filter(|(p, _)| *p >= property).collect();
                let n = items.len().min(count);
                out.u8((items.len() > n) as u8).u32(capability).u32(n as u32);
                for (prop, value) in &items[..n] {
                    out.u32(*prop).u32(*value);
                }
            }
            7 => {
                out.u8(0).u32(capability).u32(0);
            }
            8 => {
                let curves: Vec<u16> = [ECC_NIST_P256].into_iter().filter(|&c| c as u32 >= property).collect();
                let n = curves.len().min(count);
                out.u8((curves.len() > n) as u8).u32(capability).u32(n as u32);
                for c in &curves[..n] {
                    out.u16(*c);
                }
            }
            _ => return Err(rc::param(rc::VALUE, 1)),
        }
        Ok(())
    }

    /// TPM_PT_* properties in ascending order.
    fn properties(&self) -> Vec<(u32, u32)> {
        let ascii = |s: &[u8; 4]| u32::from_be_bytes(*s);
        let permanent = (!self.state.owner_auth.is_empty() as u32)
            | (!self.state.endorsement_auth.is_empty() as u32) << 1
            | (!self.state.lockout_auth.is_empty() as u32) << 2
            | (self.state.disable_clear as u32) << 8
            | 1 << 10; // tpmGeneratedEPS
        let startup_clear = self.ph_enable as u32
            | (self.sh_enable as u32) << 1
            | (self.eh_enable as u32) << 2
            | (self.ph_enable_nv as u32) << 3;
        let free_objects = self.objects.iter().filter(|o| o.is_none()).count() as u32;
        let loaded = self.sessions.len() as u32;
        let active = loaded + self.saved_sessions.len() as u32;
        let persistent = self.persistent.len() as u32;
        let counters = self.state.nv.values().filter(|nv| nv.is_counter()).count() as u32;
        vec![
            (0x100, ascii(b"2.0\0")), // FAMILY_INDICATOR
            (0x101, 0),               // LEVEL
            (0x102, 159),             // REVISION 1.59
            (0x103, 1),               // DAY_OF_YEAR
            (0x104, 2026),            // YEAR
            (0x105, ascii(b"VCRF")),  // MANUFACTURER
            (0x106, ascii(b"Virt")),  // VENDOR_STRING_1..4
            (0x107, ascii(b"ualC")),
            (0x108, ascii(b"raft")),
            (0x109, 0),
            (0x10A, 1),                     // VENDOR_TPM_TYPE
            (0x10B, (FIRMWARE_VERSION >> 32) as u32), // FIRMWARE_VERSION_1
            (0x10C, FIRMWARE_VERSION as u32),
            (0x10D, MAX_BUFFER as u32),     // INPUT_BUFFER
            (0x10E, MAX_OBJECTS as u32),    // HR_TRANSIENT_MIN
            (0x10F, MAX_PERSISTENT as u32), // HR_PERSISTENT_MIN
            (0x110, MAX_LOADED_SESSIONS as u32), // HR_LOADED_MIN
            (0x111, MAX_SESSIONS as u32),   // ACTIVE_SESSIONS_MAX
            (0x112, PCR_COUNT as u32),
            (0x113, 3),                     // PCR_SELECT_MIN
            (0x114, 0xFFFF),                // CONTEXT_GAP_MAX
            (0x116, 0),                     // NV_COUNTERS_MAX (no limit)
            (0x117, 2048),                  // NV_INDEX_MAX
            (0x118, 0),                     // MEMORY
            (0x119, 1000),                  // CLOCK_UPDATE
            (0x11A, ALG_SHA256 as u32),     // CONTEXT_HASH
            (0x11B, ALG_AES as u32),        // CONTEXT_SYM
            (0x11C, 128),                   // CONTEXT_SYM_SIZE
            (0x11D, 0xFF),                  // ORDERLY_COUNT
            (0x11E, MAX_COMMAND as u32),
            (0x11F, MAX_COMMAND as u32),
            (0x120, 64),                    // MAX_DIGEST
            (0x121, 2048),                  // MAX_OBJECT_CONTEXT
            (0x122, 512),                   // MAX_SESSION_CONTEXT
            (0x123, 1),                     // PS_FAMILY_INDICATOR (PC client)
            (0x124, 0),
            (0x125, 0x105),                 // PS_REVISION
            (0x126, 0),
            (0x127, 0),
            (0x128, 128),                   // SPLIT_MAX
            (0x129, COMMANDS.len() as u32), // TOTAL_COMMANDS
            (0x12A, COMMANDS.len() as u32), // LIBRARY_COMMANDS
            (0x12B, 0),                     // VENDOR_COMMANDS
            (0x12C, MAX_BUFFER as u32),     // NV_BUFFER_MAX
            (0x12D, 0),                     // MODES
            (0x200, permanent),
            (0x201, startup_clear),
            (0x202, self.state.nv.len() as u32),          // HR_NV_INDEX
            (0x203, loaded),                              // HR_LOADED
            (0x204, MAX_LOADED_SESSIONS as u32 - loaded), // HR_LOADED_AVAIL
            (0x205, active),                              // HR_ACTIVE
            (0x206, MAX_SESSIONS as u32 - active),        // HR_ACTIVE_AVAIL
            (0x207, free_objects),                        // HR_TRANSIENT_AVAIL
            (0x208, persistent),                          // HR_PERSISTENT
            (0x209, MAX_PERSISTENT as u32 - persistent),  // HR_PERSISTENT_AVAIL
            (0x20A, counters),                            // NV_COUNTERS
            (0x20B, 64 - counters),                       // NV_COUNTERS_AVAIL
            (0x20C, 0),                                   // ALGORITHM_SET
            (0x20D, 1),                                   // LOADED_CURVES
            (0x20E, 0),                                   // LOCKOUT_COUNTER
            (0x20F, self.state.max_tries),
            (0x210, self.state.recovery_time),
            (0x211, self.state.lockout_recovery),
            (0x212, 0),                                   // NV_WRITE_RECOVERY
            (0x213, 0),                                   // AUDIT_COUNTER_0
            (0x214, 0),                                   // AUDIT_COUNTER_1
        ]
    }

    // ---------------------------------------------------------------- PCRs

    fn pcr_index(handle: u32) -> Result<usize, Rc> {
        if (handle as usize) < PCR_COUNT {
            Ok(handle as usize)
        } else {
            Err(rc::handle(rc::VALUE, 1))
        }
    }

    /// PC Client rule: PCRs 17–22 belong to the dynamic root of trust
    /// (localities 2–4); PCR 23 is the application PCR.
    fn check_extend_locality(pcr: usize, locality: u8) -> Result<(), Rc> {
        if (17..=22).contains(&pcr) && locality < 2 {
            return Err(rc::LOCALITY);
        }
        Ok(())
    }

    fn extend(&mut self, pcr: usize, alg: u16, data: &[u8]) {
        if let Some(bank) = self.banks.iter_mut().find(|b| b.alg == alg) {
            let mut buf = bank.pcrs[pcr].clone();
            buf.extend_from_slice(data);
            bank.pcrs[pcr] = digest(alg, &buf).expect("bank algorithm");
        }
    }

    fn pcr_extend(&mut self, handle: u32, p: &mut Reader, locality: u8) -> Result<(), Rc> {
        if handle == RH_NULL {
            return Ok(());
        }
        let pcr = Self::pcr_index(handle)?;
        Self::check_extend_locality(pcr, locality)?;
        let count = p.u32()?;
        let mut values = Vec::new();
        for _ in 0..count {
            let alg = p.u16()?;
            let size = digest_size(alg).ok_or(rc::param(rc::HASH, 1))?;
            values.push((alg, p.bytes(size)?.to_vec()));
        }
        for (alg, value) in values {
            self.extend(pcr, alg, &value);
        }
        self.pcr_update_counter = self.pcr_update_counter.wrapping_add(1);
        Ok(())
    }

    fn pcr_event(&mut self, handle: u32, p: &mut Reader, out: &mut Writer, locality: u8) -> Result<(), Rc> {
        let data = p.tpm2b(MAX_BUFFER)?.to_vec();
        let algs: Vec<u16> = self.banks.iter().map(|b| b.alg).collect();
        out.u32(algs.len() as u32);
        let digests: Vec<(u16, Vec<u8>)> = algs.iter().map(|&a| (a, digest(a, &data).unwrap())).collect();
        for (alg, d) in &digests {
            out.u16(*alg).bytes(d);
        }
        if handle != RH_NULL {
            let pcr = Self::pcr_index(handle)?;
            Self::check_extend_locality(pcr, locality)?;
            for (alg, d) in digests {
                self.extend(pcr, alg, &d);
            }
            self.pcr_update_counter = self.pcr_update_counter.wrapping_add(1);
        }
        Ok(())
    }

    fn read_selection(p: &mut Reader) -> Result<Vec<(u16, Vec<u8>)>, Rc> {
        let count = p.u32()?;
        if count > 16 {
            return Err(rc::param(rc::SIZE, p.param));
        }
        (0..count)
            .map(|_| {
                let alg = p.u16()?;
                let n = p.u8()? as usize;
                if n > 4 {
                    return Err(rc::param(rc::VALUE, p.param));
                }
                Ok((alg, p.bytes(n)?.to_vec()))
            })
            .collect()
    }

    /// The selected PCR values, banks in selection order and PCRs in
    /// ascending order.
    fn selected_pcrs<'a>(&'a self, selection: &'a [(u16, Vec<u8>)]) -> impl Iterator<Item = &'a [u8]> + 'a {
        selection.iter().flat_map(move |(alg, select)| {
            let bank = self.banks.iter().find(|b| b.alg == *alg);
            (0..PCR_COUNT)
                .filter(move |&pcr| select.get(pcr / 8).is_some_and(|b| b & (1 << (pcr % 8)) != 0))
                .filter_map(move |pcr| bank.map(|b| b.pcrs[pcr].as_slice()))
        })
    }

    /// Digest (with `alg`) over the selected PCR values, as used by
    /// `PolicyPCR`, `Quote` and creation data.
    fn pcr_composite(&self, alg: u16, selection: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let values: Vec<&[u8]> = self.selected_pcrs(selection).collect();
        crypto::hash(alg, &values).expect("digest algorithm")
    }

    fn pcr_read(&mut self, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let selection = Self::read_selection(p)?;
        let mut returned = Vec::new();
        let mut values: Vec<Vec<u8>> = Vec::new();
        for (alg, select) in &selection {
            let mut out_select = vec![0u8; select.len()];
            if let Some(bank) = self.banks.iter().find(|b| b.alg == *alg) {
                for (byte, bits) in select.iter().enumerate() {
                    for bit in 0..8 {
                        let pcr = byte * 8 + bit;
                        if bits & (1 << bit) != 0 && pcr < PCR_COUNT && values.len() < MAX_DIGESTS_PER_READ {
                            out_select[byte] |= 1 << bit;
                            values.push(bank.pcrs[pcr].clone());
                        }
                    }
                }
            }
            returned.push((*alg, out_select));
        }
        out.u32(self.pcr_update_counter);
        write_selection(out, &returned);
        out.u32(values.len() as u32);
        for v in &values {
            out.tpm2b(v);
        }
        Ok(())
    }

    fn pcr_reset(&mut self, handle: u32, locality: u8) -> Result<(), Rc> {
        let pcr = Self::pcr_index(handle)?;
        // PCR 16 (debug) and 23 (application) are resettable from any locality.
        if !(pcr == 16 || pcr == 23 || ((17..=22).contains(&pcr) && locality >= 2)) {
            return Err(rc::LOCALITY);
        }
        for bank in &mut self.banks {
            bank.pcrs[pcr].fill(0);
        }
        self.pcr_update_counter = self.pcr_update_counter.wrapping_add(1);
        Ok(())
    }

    fn pcr_allocate(&mut self, auth: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        if auth != RH_PLATFORM {
            return Err(rc::handle(rc::HANDLE, 1));
        }
        let selection = Self::read_selection(p)?;
        let mut banks = self.state.pcr_banks.clone();
        for (alg, select) in selection {
            if !PCR_BANKS.contains(&alg) {
                if select.iter().any(|&b| b != 0) {
                    return Err(rc::param(rc::HASH, 1));
                }
                continue;
            }
            banks.retain(|&a| a != alg);
            if select.iter().any(|&b| b != 0) {
                banks.push(alg);
            }
        }
        banks.sort_by_key(|a| PCR_BANKS.iter().position(|b| b == a));
        let success = !banks.is_empty();
        if success {
            self.state.pcr_banks = banks;
            self.commit();
        }
        out.u8(success as u8).u32(PCR_COUNT as u32).u32(0).u32(0);
        Ok(())
    }

    fn hash(&mut self, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let data = p.tpm2b(MAX_BUFFER)?.to_vec();
        p.next_param();
        let alg = p.u16()?;
        p.next_param();
        let hierarchy = p.u32()?;
        let d = digest(alg, &data).ok_or(rc::param(rc::HASH, 2))?;
        if !matches!(hierarchy, RH_OWNER | RH_ENDORSEMENT | RH_PLATFORM | RH_NULL) {
            return Err(rc::param(rc::VALUE, 3));
        }
        // The ticket lets restricted keys sign the digest, unless the data
        // could pass for a TPM-generated structure.
        let generated = data.starts_with(&TPM_GENERATED.to_be_bytes());
        let ticket = if generated { Vec::new() } else { self.ticket_hmac(hierarchy, &[&ST_HASHCHECK.to_be_bytes(), &d]) };
        out.tpm2b(&d).u16(ST_HASHCHECK).u32(if ticket.is_empty() { RH_NULL } else { hierarchy }).tpm2b(&ticket);
        Ok(())
    }

    // --------------------------------------------------------- hierarchies

    fn hierarchy_control(&mut self, auth: u32, p: &mut Reader) -> Result<(), Rc> {
        let target = p.u32()?;
        p.next_param();
        let state = p.u8()? != 0;
        // Only the platform may enable; a hierarchy may disable itself.
        if state && auth != RH_PLATFORM {
            return Err(rc::handle(rc::HANDLE, 1));
        }
        match target {
            RH_PLATFORM => self.ph_enable = state,
            RH_OWNER => self.sh_enable = state,
            RH_ENDORSEMENT => self.eh_enable = state,
            RH_PLATFORM_NV => self.ph_enable_nv = state,
            _ => return Err(rc::param(rc::VALUE, 1)),
        }
        Ok(())
    }

    fn hierarchy_change_auth(&mut self, auth: u32, p: &mut Reader) -> Result<(), Rc> {
        let new_auth = p.tpm2b(64)?.to_vec();
        match auth {
            RH_PLATFORM => self.platform_auth = new_auth,
            RH_OWNER => self.state.owner_auth = new_auth,
            RH_ENDORSEMENT => self.state.endorsement_auth = new_auth,
            RH_LOCKOUT => self.state.lockout_auth = new_auth,
            _ => return Err(rc::handle(rc::HANDLE, 1)),
        }
        self.commit();
        Ok(())
    }

    fn set_primary_policy(&mut self, auth: u32, p: &mut Reader) -> Result<(), Rc> {
        let policy = p.tpm2b(64)?.to_vec();
        p.next_param();
        let alg = p.u16()?;
        if !policy.is_empty() && digest_size(alg) != Some(policy.len()) {
            return Err(rc::param(rc::SIZE, 1));
        }
        match auth {
            RH_PLATFORM => self.platform_policy = policy,
            RH_OWNER => self.state.owner_policy = policy,
            RH_ENDORSEMENT => self.state.endorsement_policy = policy,
            RH_LOCKOUT => self.state.lockout_policy = policy,
            _ => return Err(rc::handle(rc::HANDLE, 1)),
        }
        self.commit();
        Ok(())
    }

    /// TPM2_Clear: new storage seed; owner and endorsement objects, owner
    /// NV indices and the owner/endorsement/lockout authorizations go.
    fn clear(&mut self, auth: u32) -> Result<(), Rc> {
        if auth != RH_PLATFORM && auth != RH_LOCKOUT {
            return Err(rc::handle(rc::HANDLE, 1));
        }
        if self.state.disable_clear {
            return Err(rc::DISABLED);
        }
        self.state.sps = random(64);
        self.state.owner_auth.clear();
        self.state.endorsement_auth.clear();
        self.state.lockout_auth.clear();
        self.state.owner_policy.clear();
        self.state.endorsement_policy.clear();
        self.state.lockout_policy.clear();
        self.state.primaries.clear();
        self.sh_enable = true;
        self.eh_enable = true;
        for o in &mut self.objects {
            if o.as_ref().is_some_and(|o| matches!(o.hierarchy, RH_OWNER | RH_ENDORSEMENT)) {
                *o = None;
            }
        }
        self.persistent.retain(|h, _| !keys::PERSISTENT_OWNER.contains(h));
        self.state.persistent.retain(|h, _| !keys::PERSISTENT_OWNER.contains(h));
        self.state.nv.retain(|_, nv| nv.platform());
        self.commit();
        Ok(())
    }

    // ------------------------------------------------------------- objects

    fn seed(&self, hierarchy: u32) -> Result<&[u8], Rc> {
        Ok(match hierarchy {
            RH_OWNER => &self.state.sps,
            RH_ENDORSEMENT => &self.state.eps,
            RH_PLATFORM => &self.state.pps,
            RH_NULL => &self.null_seed,
            _ => return Err(rc::handle(rc::HIERARCHY, 1)),
        })
    }

    /// HMAC key for tickets of a hierarchy (its "proof" value).
    fn proof(&self, hierarchy: u32) -> Vec<u8> {
        let seed = self.seed(hierarchy).unwrap_or(&self.null_seed);
        crypto::kdfa(ALG_SHA256, seed, "PROOF", &[], &[], 256)
    }

    fn free_object_slot(&self) -> Result<usize, Rc> {
        self.objects.iter().position(Option::is_none).ok_or(rc::OBJECT_MEMORY)
    }

    // ------------------------------------------------------------ contexts

    /// Keys protecting context blobs: (integrity, encryption).
    fn context_keys(&self) -> (Vec<u8>, Vec<u8>) {
        let mut seeds = self.state.eps.clone();
        seeds.extend_from_slice(&self.state.sps);
        seeds.extend_from_slice(&self.state.pps);
        let k = crypto::kdfa(ALG_SHA256, &seeds, "CONTEXT", &[], &[], (32 + 16) * 8);
        (k[..32].to_vec(), k[32..].to_vec())
    }

    fn context_save(&mut self, handle: u32, out: &mut Writer) -> Result<(), Rc> {
        let (mut plain, saved, hierarchy) = match handle >> 24 {
            0x80 => {
                let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
                (obj.to_bytes(), HT_TRANSIENT, obj.hierarchy)
            }
            // A saved session keeps its handle; it is no longer loaded.
            0x02 | 0x03 => (self.sessions.remove(&handle).expect("checked handle").to_bytes(), handle, RH_NULL),
            _ => return Err(rc::handle(rc::HANDLE, 1)),
        };
        plain.extend_from_slice(&self.state.reset_count.to_be_bytes());
        self.context_sequence += 1;
        let seq = self.context_sequence;
        if saved != HT_TRANSIENT {
            self.saved_sessions.insert(saved, seq);
        }
        let (mac_key, enc_key) = self.context_keys();
        let iv = random(16);
        crypto::aes_cfb(&enc_key, &iv, &mut plain, true);
        let integrity = crypto::hmac(
            ALG_SHA256,
            &mac_key,
            &[&seq.to_be_bytes(), &saved.to_be_bytes(), &hierarchy.to_be_bytes(), &iv, &plain],
        )
        .expect("sha256");
        let mut blob = integrity;
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&plain);
        out.u64(seq).u32(saved).u32(hierarchy).tpm2b(&blob);
        Ok(())
    }

    fn context_load(&mut self, p: &mut Reader) -> Result<u32, Rc> {
        let seq = p.u64()?;
        let saved = p.u32()?;
        let hierarchy = p.u32()?;
        let blob = p.tpm2b(MAX_COMMAND)?;
        let session = matches!(saved >> 24, 0x02 | 0x03);
        if !(saved == HT_TRANSIENT || session) || blob.len() < 48 {
            return Err(rc::param(rc::HANDLE, 1));
        }
        // Each session context can be loaded once, and only the latest one.
        if session && self.saved_sessions.get(&saved) != Some(&seq) {
            return Err(rc::param(rc::HANDLE, 1));
        }
        let (mac_key, enc_key) = self.context_keys();
        let (integrity, rest) = blob.split_at(32);
        let (iv, ct) = rest.split_at(16);
        let expected = crypto::hmac(
            ALG_SHA256,
            &mac_key,
            &[&seq.to_be_bytes(), &saved.to_be_bytes(), &hierarchy.to_be_bytes(), iv, ct],
        )
        .expect("sha256");
        if expected != integrity {
            return Err(rc::param(rc::INTEGRITY, 1));
        }
        let mut plain = ct.to_vec();
        crypto::aes_cfb(&enc_key, iv, &mut plain, false);
        let (body, reset) = plain.split_at(plain.len().saturating_sub(4));
        let reset_count = u32::from_be_bytes(reset.try_into().map_err(|_| rc::param(rc::INTEGRITY, 1))?);
        if session {
            let s = Session::from_bytes(body).ok_or(rc::param(rc::INTEGRITY, 1))?;
            if self.sessions.len() >= MAX_LOADED_SESSIONS {
                return Err(rc::SESSION_MEMORY);
            }
            self.saved_sessions.remove(&saved);
            self.sessions.insert(saved, s);
            return Ok(saved);
        }
        // NULL-hierarchy objects do not survive a TPM reset.
        if hierarchy == RH_NULL && reset_count != self.state.reset_count {
            return Err(rc::param(rc::INTEGRITY, 1));
        }
        if !self.hierarchy_enabled(hierarchy) {
            return Err(rc::param(rc::HIERARCHY, 1));
        }
        let obj = Object::from_bytes(body).ok_or(rc::param(rc::INTEGRITY, 1))?;
        let slot = self.free_object_slot()?;
        self.objects[slot] = Some(obj);
        Ok(HT_TRANSIENT + slot as u32)
    }

    fn flush_context(&mut self, h: u32) -> Result<(), Rc> {
        let removed = match h >> 24 {
            0x80 => self.objects.get_mut((h - HT_TRANSIENT) as usize).and_then(Option::take).is_some(),
            0x02 | 0x03 => {
                // Sessions share their number across both handle types.
                let low = h & 0x00FF_FFFF;
                let mut removed = false;
                for t in [HT_HMAC_SESSION, HT_POLICY_SESSION] {
                    removed |= self.sessions.remove(&(t | low)).is_some();
                    removed |= self.saved_sessions.remove(&(t | low)).is_some();
                }
                removed
            }
            _ => false,
        };
        if !removed {
            return Err(rc::param(rc::HANDLE, 1));
        }
        Ok(())
    }

    // ------------------------------------------------------------ sessions

    fn start_auth_session(&mut self, tpm_key: u32, bind: u32, p: &mut Reader, out: &mut Writer) -> Result<u32, Rc> {
        let nonce_caller = p.tpm2b(64)?.to_vec();
        if nonce_caller.len() < 16 {
            return Err(rc::param(rc::SIZE, 1));
        }
        p.next_param();
        let encrypted_salt = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let kind = p.u8()?;
        p.next_param();
        let cipher = match p.u16()? {
            ALG_NULL => None,
            ALG_AES => {
                let bits = p.u16()?;
                let mode = p.u16()?;
                if !(bits == 128 || bits == 256) || mode != ALG_CFB {
                    return Err(rc::param(rc::SYMMETRIC, 4));
                }
                Some(bits as usize / 8)
            }
            _ => return Err(rc::param(rc::SYMMETRIC, 4)),
        };
        p.next_param();
        let auth_hash = p.u16()?;
        let ds = digest_size(auth_hash).ok_or(rc::param(rc::HASH, 5))?;
        let policy = match kind {
            0x00 => None,
            0x01 => Some(PolicyState::new(auth_hash, false)),
            0x03 => Some(PolicyState::new(auth_hash, true)),
            _ => return Err(rc::param(rc::VALUE, 3)),
        };
        if self.sessions.len() >= MAX_LOADED_SESSIONS || self.sessions.len() + self.saved_sessions.len() >= MAX_SESSIONS {
            return Err(rc::SESSION_MEMORY);
        }

        let salt = if tpm_key == RH_NULL {
            if !encrypted_salt.is_empty() {
                return Err(rc::param(rc::VALUE, 2));
            }
            Vec::new()
        } else {
            let key = self.object(tpm_key).ok_or(rc::handle(rc::HANDLE, 1))?;
            if key.attributes() & ATTR_DECRYPT == 0 {
                return Err(rc::handle(rc::ATTRIBUTES, 1));
            }
            key.decrypt_secret("SECRET", &encrypted_salt).ok_or(rc::param(rc::VALUE, 2))?
        };
        let (bind_auth, bind_name) = if bind == RH_NULL {
            (Vec::new(), None)
        } else {
            (trim_auth(&self.entity_auth(bind)).to_vec(), Some(self.entity_name(bind)))
        };

        let nonce_tpm = random(ds);
        let mut key_material = bind_auth;
        key_material.extend_from_slice(&salt);
        let session_key = if key_material.is_empty() {
            Vec::new()
        } else {
            crypto::kdfa(auth_hash, &key_material, "ATH", &nonce_tpm, &nonce_caller, ds as u32 * 8)
        };

        let base = if policy.is_some() { HT_POLICY_SESSION } else { HT_HMAC_SESSION };
        let in_use = |low: u32| {
            [HT_HMAC_SESSION, HT_POLICY_SESSION]
                .iter()
                .any(|t| self.sessions.contains_key(&(t | low)) || self.saved_sessions.contains_key(&(t | low)))
        };
        let low = (0..MAX_SESSIONS as u32 * 2).find(|&l| !in_use(l)).ok_or(rc::SESSION_MEMORY)?;
        let handle = base | low;
        out.tpm2b(&nonce_tpm);
        self.sessions.insert(handle, Session { auth_hash, session_key, nonce_tpm, cipher, bind: bind_name, policy });
        Ok(handle)
    }

    // ------------------------------------------------------ live snapshots

    /// The state a power cycle would lose (PCRs, loaded objects, sessions,
    /// hierarchy switches), for live snapshots of the VM. The persistent
    /// part is the state file.
    pub fn save_volatile(&self) -> Vec<u8> {
        let v = Volatile {
            started: self.started,
            banks: self.banks.iter().map(|b| (b.alg, b.pcrs.iter().cloned().map(Blob).collect())).collect(),
            pcr_update_counter: self.pcr_update_counter,
            platform_auth: Blob(self.platform_auth.clone()),
            platform_policy: Blob(self.platform_policy.clone()),
            enables: [self.ph_enable, self.sh_enable, self.eh_enable, self.ph_enable_nv],
            null_seed: Blob(self.null_seed.clone()),
            objects: self.objects.iter().map(|o| o.as_ref().map(|o| Blob(o.to_bytes()))).collect(),
            sessions: self.sessions.iter().map(|(&h, s)| (h, Blob(s.to_bytes()))).collect(),
            saved_sessions: self.saved_sessions.iter().map(|(&h, &seq)| (h, seq)).collect(),
            context_sequence: self.context_sequence,
            time_ms: self.power_on.elapsed().as_millis() as u64,
        };
        serde_json::to_vec(&v).expect("serializable TPM state")
    }

    /// Restores what [`Tpm::save_volatile`] saved (the TPM must have been
    /// opened from the snapshot's state file).
    pub fn restore_volatile(&mut self, data: &[u8]) -> Result<()> {
        let v: Volatile = serde_json::from_slice(data).context("TPM snapshot state is invalid")?;
        let invalid = || anyhow::anyhow!("TPM snapshot state is invalid");
        self.started = v.started;
        self.banks = v.banks.into_iter().map(|(alg, pcrs)| Bank { alg, pcrs: pcrs.into_iter().map(|b| b.0).collect() }).collect();
        self.pcr_update_counter = v.pcr_update_counter;
        self.platform_auth = v.platform_auth.0;
        self.platform_policy = v.platform_policy.0;
        [self.ph_enable, self.sh_enable, self.eh_enable, self.ph_enable_nv] = v.enables;
        self.null_seed = v.null_seed.0;
        self.objects = Default::default();
        for (slot, o) in self.objects.iter_mut().zip(v.objects) {
            *slot = match o {
                Some(b) => Some(Object::from_bytes(&b.0).ok_or_else(invalid)?),
                None => None,
            };
        }
        self.sessions = v
            .sessions
            .into_iter()
            .map(|(h, b)| Session::from_bytes(&b.0).map(|s| (h, s)).ok_or_else(invalid))
            .collect::<Result<_>>()?;
        self.saved_sessions = v.saved_sessions.into_iter().collect();
        self.context_sequence = v.context_sequence;
        self.power_on = Instant::now().checked_sub(std::time::Duration::from_millis(v.time_ms)).unwrap_or_else(Instant::now);
        Ok(())
    }

    // ----------------------------------------------------------- TestParms

    fn test_parms(&mut self, p: &mut Reader) -> Result<(), Rc> {
        let kind = p.u16()?;
        match kind {
            ALG_RSA => {
                object::read_sym(p)?;
                object::Scheme::read(p)?;
                let bits = p.u16()?;
                p.u32()?; // exponent
                if ![1024, 2048, 3072].contains(&bits) {
                    return Err(rc::param(rc::VALUE, 1));
                }
            }
            ALG_ECC => {
                object::read_sym(p)?;
                object::Scheme::read(p)?;
                let curve = p.u16()?;
                object::Scheme::read(p)?; // KDF
                if curve != ECC_NIST_P256 {
                    return Err(rc::param(rc::CURVE, 1));
                }
            }
            ALG_KEYEDHASH => match p.u16()? {
                ALG_NULL => {}
                ALG_HMAC => {
                    p.u16()?;
                }
                ALG_XOR => {
                    p.u16()?;
                    p.u16()?;
                }
                _ => return Err(rc::param(rc::VALUE, 1)),
            },
            ALG_SYMCIPHER => {
                object::read_sym(p)?;
            }
            _ => return Err(rc::param(rc::VALUE, 1)),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
