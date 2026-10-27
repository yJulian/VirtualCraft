//! TPM 2.0 emulation for VirtualCraft VMs, independent of the hypervisor:
//! [`Tpm::execute`] takes a command buffer and returns the response. The
//! native VMM exposes it through a CRB interface (`vc-whpx`), a KVM backend
//! can reuse it unchanged.
//!
//! Implemented so far:
//! * startup, self tests, capability queries, random numbers, clock
//! * PCR banks (SHA-1, SHA-256): extend, event, read, reset, allocate
//! * hashing, `TestParms`, hierarchy control and authorization values,
//!   `Clear`, dictionary-attack settings
//! * ECC P-256 primary keys (derived from the hierarchy seeds), `ReadPublic`,
//!   context save/load and flush
//! * password and HMAC sessions (salted via ECDH, bound), command/response
//!   HMACs and AES-CFB parameter encryption
//!
//! Still missing: RSA keys, child objects (`Create`/`Load`), policy
//! sessions, NV indices, persistent objects and sealing.
//!
//! Persistent state (seeds, authorization values, PCR bank allocation,
//! clock) is a JSON file next to the VM's UEFI variables.

mod crypto;
mod object;
mod rc;
mod wire;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crypto::{digest_size, ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512};
use object::{Object, ALG_AES, ALG_CFB, ALG_ECC, ALG_NULL, ALG_RSA, ATTR_DECRYPT, ECC_NIST_P256};
pub use rc::Rc;
use wire::{Reader, Writer};

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const ST_CREATION: u16 = 0x8021;
const ST_HASHCHECK: u16 = 0x8024;

const ALG_HMAC: u16 = 0x0005;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_XOR: u16 = 0x000A;
const ALG_SYMCIPHER: u16 = 0x0025;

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
const MAX_SESSIONS: usize = 64;
/// Banks the TPM can allocate (in capability order).
const PCR_BANKS: [u16; 2] = [ALG_SHA1, ALG_SHA256];

/// Commands: code, handles in the request, of which need authorization,
/// handle in the response.
const COMMANDS: &[(u32, usize, usize, bool)] = &[
    (0x121, 1, 1, false), // HierarchyControl
    (0x126, 1, 1, false), // Clear
    (0x127, 1, 1, false), // ClearControl
    (0x129, 1, 1, false), // HierarchyChangeAuth
    (0x12B, 1, 1, false), // PCR_Allocate
    (0x131, 1, 1, true),  // CreatePrimary
    (0x139, 1, 1, false), // DictionaryAttackLockReset
    (0x13A, 1, 1, false), // DictionaryAttackParameters
    (0x13C, 1, 1, false), // PCR_Event
    (0x13D, 1, 1, false), // PCR_Reset
    (0x142, 0, 0, false), // IncrementalSelfTest
    (0x143, 0, 0, false), // SelfTest
    (0x144, 0, 0, false), // Startup
    (0x145, 0, 0, false), // Shutdown
    (0x146, 0, 0, false), // StirRandom
    (0x161, 0, 0, true),  // ContextLoad
    (0x162, 1, 0, false), // ContextSave
    (0x165, 0, 0, false), // FlushContext
    (0x169, 1, 0, false), // NV_ReadPublic
    (0x173, 1, 0, false), // ReadPublic
    (0x176, 2, 0, true),  // StartAuthSession
    (0x17A, 0, 0, false), // GetCapability
    (0x17B, 0, 0, false), // GetRandom
    (0x17C, 0, 0, false), // GetTestResult
    (0x17D, 0, 0, false), // Hash
    (0x17E, 0, 0, false), // PCR_Read
    (0x181, 0, 0, false), // ReadClock
    (0x182, 1, 1, false), // PCR_Extend
    (0x18A, 0, 0, false), // TestParms
];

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
            disable_clear: false,
            pcr_banks: PCR_BANKS.to_vec(),
            reset_count: 0,
            restart_count: 0,
            clock_ms: 0,
            max_tries: default_max_tries(),
            recovery_time: default_recovery_time(),
            lockout_recovery: default_lockout_recovery(),
        }
    }
}

struct Bank {
    alg: u16,
    pcrs: Vec<Vec<u8>>,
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
    policy: bool,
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
    state: Persistent,
    started: bool,
    banks: Vec<Bank>,
    pcr_update_counter: u32,
    platform_auth: Vec<u8>,
    ph_enable: bool,
    sh_enable: bool,
    eh_enable: bool,
    ph_enable_nv: bool,
    /// Seed of the NULL hierarchy (new at every TPM reset).
    null_seed: Vec<u8>,
    objects: [Option<Object>; MAX_OBJECTS],
    sessions: BTreeMap<u32, Session>,
    context_sequence: u64,
    power_on: Instant,
    clock_base: u64,
}

impl Tpm {
    /// Opens the TPM whose persistent state lives at `path` (created on
    /// first use); `None` gives a TPM that forgets everything when dropped.
    pub fn open(path: Option<&Path>) -> Result<Tpm> {
        let state = match path {
            Some(p) if p.exists() => {
                let text = std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
                serde_json::from_str(&text).with_context(|| format!("{} is invalid", p.display()))?
            }
            _ => Persistent::new(),
        };
        let mut tpm = Tpm {
            path: path.map(Path::to_path_buf),
            clock_base: state.clock_ms,
            state,
            started: false,
            banks: Vec::new(),
            pcr_update_counter: 0,
            platform_auth: Vec::new(),
            ph_enable: true,
            sh_enable: true,
            eh_enable: true,
            ph_enable_nv: true,
            null_seed: random(64),
            objects: Default::default(),
            sessions: BTreeMap::new(),
            context_sequence: 0,
            power_on: Instant::now(),
        };
        tpm.save()?;
        Ok(tpm)
    }

    fn save(&mut self) -> Result<()> {
        self.state.clock_ms = self.clock();
        let Some(path) = &self.path else { return Ok(()) };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.state)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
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

    fn object(&self, handle: u32) -> Option<&Object> {
        let i = handle.checked_sub(HT_TRANSIENT)? as usize;
        self.objects.get(i)?.as_ref()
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
            0x40 => {
                if !self.hierarchy_enabled(handle) {
                    return Err(rc::handle(rc::HIERARCHY, n));
                }
                matches!(handle, RH_OWNER | RH_NULL | RH_LOCKOUT | RH_ENDORSEMENT | RH_PLATFORM | RH_PLATFORM_NV)
            }
            0x80 => self.object(handle).is_some(),
            0x02 | 0x03 => self.sessions.contains_key(&handle),
            _ => true, // NV and persistent handles are checked by the command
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
            h if h >> 24 == 0x80 => self.object(h).map(|o| o.auth.clone()).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn entity_name(&self, handle: u32) -> Vec<u8> {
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

        self.check_authorizations(code, &handles, n_auth, &auths, &params)?;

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
        for a in &auths {
            if a.attributes & SA_CONTINUE == 0 {
                self.sessions.remove(&a.handle);
            }
        }
        let len = w.buf.len() as u32;
        w.buf[2..6].copy_from_slice(&len.to_be_bytes());
        Ok(w.buf)
    }

    /// HMAC key of a session: sessionKey, plus the authorized entity's
    /// authValue unless the session is bound to that entity.
    fn hmac_key(&self, session: u32, authorized: Option<&u32>) -> Vec<u8> {
        let Some(s) = self.sessions.get(&session) else { return Vec::new() };
        let mut key = s.session_key.clone();
        if let Some(&h) = authorized {
            let bound_here = s.bind.as_deref() == Some(self.entity_name(h).as_slice());
            if !bound_here {
                key.extend_from_slice(trim_auth(&self.entity_auth(h)));
            }
        }
        key
    }

    fn check_authorizations(&self, code: u32, handles: &[u32], n_auth: usize, auths: &[AuthIn], params: &[u8]) -> Result<(), Rc> {
        for (i, a) in auths.iter().enumerate() {
            let n = i as u32 + 1;
            let authorized = handles.get(i).filter(|_| i < n_auth);
            if a.handle == RS_PW {
                let Some(&h) = authorized else { return Err(rc::session(rc::VALUE, n)) };
                if trim_auth(&a.hmac) != trim_auth(&self.entity_auth(h)) {
                    return Err(rc::session(rc::AUTH_FAIL, n));
                }
                continue;
            }
            let s = &self.sessions[&a.handle];
            if s.policy {
                // Policy assertions come with a later phase.
                return Err(rc::AUTH_UNAVAILABLE);
            }
            let mut cp = vec![code.to_be_bytes().to_vec()];
            cp.extend(handles.iter().map(|&h| self.entity_name(h)));
            cp.push(params.to_vec());
            let parts: Vec<&[u8]> = cp.iter().map(Vec::as_slice).collect();
            let cp_hash = crypto::hash(s.auth_hash, &parts).expect("session hash");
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
        if let Some(&h) = authorized {
            session_value.extend_from_slice(trim_auth(&self.entity_auth(h)));
        }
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
            0x17D => {
                let data = p.tpm2b(MAX_BUFFER)?;
                p.next_param();
                let alg = p.u16()?;
                let d = digest(alg, data).ok_or(rc::param(rc::HASH, 2))?;
                out.tpm2b(&d).u16(ST_HASHCHECK).u32(RH_NULL).u16(0);
            }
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
            0x131 => return self.create_primary(handles[0], p, out).map(Some),
            0x173 => {
                let o = self.object(handles[0]).ok_or(rc::handle(rc::HANDLE, 1))?;
                out.tpm2b(&o.public).tpm2b(&o.name).tpm2b(&o.qualified_name());
            }
            0x162 => self.context_save(handles[0], out)?,
            0x161 => return self.context_load(p).map(Some),
            0x165 => {
                let h = p.u32()?;
                let removed = match h >> 24 {
                    0x80 => self
                        .objects
                        .get_mut((h - HT_TRANSIENT) as usize)
                        .and_then(Option::take)
                        .is_some(),
                    0x02 | 0x03 => self.sessions.remove(&h).is_some(),
                    _ => false,
                };
                if !removed {
                    return Err(rc::param(rc::HANDLE, 1));
                }
            }
            0x176 => return self.start_auth_session(handles[0], handles[1], p, out).map(Some),
            // No NV indices exist yet.
            0x169 => return Err(rc::handle(rc::HANDLE, 1)),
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
        self.ph_enable = true;
        self.sh_enable = true;
        self.eh_enable = true;
        self.ph_enable_nv = true;
        self.objects = Default::default();
        self.sessions.clear();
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
                    0x40 => vec![RH_OWNER, RH_NULL, RS_PW, RH_LOCKOUT, RH_ENDORSEMENT, RH_PLATFORM, RH_PLATFORM_NV],
                    0x80 => (0..MAX_OBJECTS as u32)
                        .filter(|&i| self.objects[i as usize].is_some())
                        .map(|i| HT_TRANSIENT + i)
                        .collect(),
                    0x02 | 0x03 => self.sessions.keys().copied().filter(|h| h >> 24 == property >> 24).collect(),
                    0x01 | 0x81 => Vec::new(),
                    _ => return Err(rc::param(rc::VALUE, 2)),
                };
                let items: Vec<u32> = handles.into_iter().filter(|&h| h >= property).collect();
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
        let loaded = self.objects.iter().filter(|o| o.is_some()).count() as u32;
        let active = self.sessions.len() as u32;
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
            (0x10B, 0x0002_0000),           // FIRMWARE_VERSION_1
            (0x10C, 0),
            (0x10D, MAX_BUFFER as u32),     // INPUT_BUFFER
            (0x10E, MAX_OBJECTS as u32),    // HR_TRANSIENT_MIN
            (0x10F, 7),                     // HR_PERSISTENT_MIN
            (0x110, MAX_OBJECTS as u32),    // HR_LOADED_MIN
            (0x111, MAX_SESSIONS as u32),   // ACTIVE_SESSIONS_MAX
            (0x112, PCR_COUNT as u32),
            (0x113, 3),                     // PCR_SELECT_MIN
            (0x114, 0xFFFF),                // CONTEXT_GAP_MAX
            (0x116, 0),                     // NV_COUNTERS_MAX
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
            (0x121, 1024),                  // MAX_OBJECT_CONTEXT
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
            (0x202, 0),                                   // HR_NV_INDEX
            (0x203, loaded),                              // HR_LOADED
            (0x204, MAX_OBJECTS as u32 - loaded),         // HR_LOADED_AVAIL
            (0x205, active),                              // HR_ACTIVE
            (0x206, MAX_SESSIONS as u32 - active),        // HR_ACTIVE_AVAIL
            (0x207, MAX_OBJECTS as u32 - loaded),         // HR_TRANSIENT_AVAIL
            (0x208, 0),                                   // HR_PERSISTENT
            (0x209, 7),                                   // HR_PERSISTENT_AVAIL
            (0x20A, 0),                                   // NV_COUNTERS
            (0x20B, 0),                                   // NV_COUNTERS_AVAIL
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
        out.u32(self.pcr_update_counter).u32(returned.len() as u32);
        for (alg, select) in &returned {
            out.u16(*alg).u8(select.len() as u8).bytes(select);
        }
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

    /// TPM2_Clear: new storage seed, owner/endorsement/lockout auth reset.
    fn clear(&mut self, auth: u32) -> Result<(), Rc> {
        if auth != RH_PLATFORM && auth != RH_LOCKOUT {
            return Err(rc::handle(rc::HANDLE, 1));
        }
        if self.state.disable_clear {
            return Err(rc::handle(rc::VALUE, 1)); // TPM_RC_DISABLED would be exact
        }
        self.state.sps = random(64);
        self.state.owner_auth.clear();
        self.state.endorsement_auth.clear();
        self.state.lockout_auth.clear();
        self.sh_enable = true;
        self.eh_enable = true;
        for o in &mut self.objects {
            if o.as_ref().is_some_and(|o| o.hierarchy == RH_OWNER) {
                *o = None;
            }
        }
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

    fn create_primary(&mut self, hierarchy: u32, p: &mut Reader, out: &mut Writer) -> Result<u32, Rc> {
        // inSensitive: TPM2B_SENSITIVE_CREATE { userAuth, data }
        let sensitive = p.tpm2b(MAX_COMMAND)?;
        let mut s = Reader::new(sensitive);
        let user_auth = s.tpm2b(64).map_err(|_| rc::param(rc::SIZE, 1))?.to_vec();
        if !s.tpm2b(MAX_BUFFER).map_err(|_| rc::param(rc::SIZE, 1))?.is_empty() {
            return Err(rc::param(rc::VALUE, 1)); // no sensitive data for ECC keys
        }
        p.next_param();
        let template = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let outside_info = p.tpm2b(64)?.to_vec();
        p.next_param();
        Self::read_selection(p)?; // creationPCR: not reflected in creationData

        let slot = self.free_object_slot()?;
        let obj = object::create_primary(self.seed(hierarchy)?, hierarchy, &template, &user_auth)?;

        let mut cd = Writer::default();
        cd.u32(0) // pcrSelect
            .u16(0) // pcrDigest
            .u8(1) // locality 0
            .u16(ALG_NULL) // parentNameAlg
            .tpm2b(&hierarchy.to_be_bytes())
            .tpm2b(&hierarchy.to_be_bytes())
            .tpm2b(&outside_info);
        let creation_hash = digest(obj.name_alg, &cd.buf).expect("name alg");
        let ticket = crypto::hmac(ALG_SHA256, &self.proof(hierarchy), &[&ST_CREATION.to_be_bytes(), &obj.name, &creation_hash])
            .expect("sha256");
        out.tpm2b(&obj.public)
            .tpm2b(&cd.buf)
            .tpm2b(&creation_hash)
            .u16(ST_CREATION)
            .u32(hierarchy)
            .tpm2b(&ticket)
            .tpm2b(&obj.name);
        self.objects[slot] = Some(obj);
        Ok(HT_TRANSIENT + slot as u32)
    }

    /// Keys protecting context blobs: (integrity, encryption).
    fn context_keys(&self) -> (Vec<u8>, Vec<u8>) {
        let mut seeds = self.state.eps.clone();
        seeds.extend_from_slice(&self.state.sps);
        seeds.extend_from_slice(&self.state.pps);
        let k = crypto::kdfa(ALG_SHA256, &seeds, "CONTEXT", &[], &[], (32 + 16) * 8);
        (k[..32].to_vec(), k[32..].to_vec())
    }

    fn context_save(&mut self, handle: u32, out: &mut Writer) -> Result<(), Rc> {
        let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        // Saved sessions come with a later phase.
        let mut plain = obj.to_bytes();
        plain.extend_from_slice(&self.state.reset_count.to_be_bytes());
        let hierarchy = obj.hierarchy;
        self.context_sequence += 1;
        let seq = self.context_sequence;
        let saved = HT_TRANSIENT;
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
        if saved != HT_TRANSIENT || blob.len() < 48 {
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
            0x00 => false,
            0x01 | 0x03 => true,
            _ => return Err(rc::param(rc::VALUE, 3)),
        };
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(rc::SESSION_MEMORY);
        }

        let salt = if tpm_key == RH_NULL {
            if !encrypted_salt.is_empty() {
                return Err(rc::param(rc::VALUE, 2));
            }
            Vec::new()
        } else {
            let key = self.object(tpm_key).ok_or(rc::handle(rc::HANDLE, 1))?;
            if key.attributes & ATTR_DECRYPT == 0 {
                return Err(rc::handle(rc::ATTRIBUTES, 1));
            }
            let mut s = Reader::new(&encrypted_salt);
            let qx = s.tpm2b(66).map_err(|_| rc::param(rc::SIZE, 2))?;
            let qy = s.tpm2b(66).map_err(|_| rc::param(rc::SIZE, 2))?;
            let z = key.ecdh(qx, qy)?;
            let (tpm_x, _) = key.ecc_point().expect("ECC key");
            let bits = digest_size(key.name_alg).expect("name alg") as u32 * 8;
            crypto::kdfe(key.name_alg, &z, "SECRET", qx, &tpm_x, bits)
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

        let base = if policy { HT_POLICY_SESSION } else { HT_HMAC_SESSION };
        let handle = (0..MAX_SESSIONS as u32 * 2)
            .map(|i| base | i)
            .find(|h| !self.sessions.contains_key(h) && !self.sessions.contains_key(&(h ^ (HT_HMAC_SESSION ^ HT_POLICY_SESSION))))
            .ok_or(rc::SESSION_MEMORY)?;
        out.tpm2b(&nonce_tpm);
        self.sessions.insert(handle, Session { auth_hash, session_key, nonce_tpm, cipher, bind: bind_name, policy });
        Ok(handle)
    }

    // ----------------------------------------------------------- TestParms

    fn test_parms(&mut self, p: &mut Reader) -> Result<(), Rc> {
        let kind = p.u16()?;
        let sym_def = |p: &mut Reader| -> Result<(), Rc> {
            match p.u16()? {
                ALG_NULL => Ok(()),
                ALG_AES => {
                    let bits = p.u16()?;
                    let _mode = p.u16()?;
                    if bits == 128 || bits == 256 {
                        Ok(())
                    } else {
                        Err(rc::param(rc::VALUE, 1))
                    }
                }
                _ => Err(rc::param(rc::VALUE, 1)),
            }
        };
        let scheme = |p: &mut Reader| -> Result<(), Rc> {
            if p.u16()? != ALG_NULL {
                let hash = p.u16()?;
                if digest_size(hash).is_none() {
                    return Err(rc::param(rc::HASH, 1));
                }
            }
            Ok(())
        };
        match kind {
            ALG_RSA => {
                sym_def(p)?;
                scheme(p)?;
                let bits = p.u16()?;
                p.u32()?; // exponent
                if ![1024, 2048, 3072].contains(&bits) {
                    return Err(rc::param(rc::VALUE, 1));
                }
            }
            ALG_ECC => {
                sym_def(p)?;
                scheme(p)?;
                let curve = p.u16()?;
                scheme(p)?; // KDF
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
            ALG_SYMCIPHER => sym_def(p)?,
            _ => return Err(rc::param(rc::VALUE, 1)),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
