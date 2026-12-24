use sha2::{Digest, Sha256};

use super::*;

/// Builds a command; `auth` adds one empty password session.
fn cmd(code: u32, handles: &[u32], auth: bool, params: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(if auth { ST_SESSIONS } else { ST_NO_SESSIONS }).u32(0).u32(code);
    for h in handles {
        w.u32(*h);
    }
    if auth {
        w.u32(9).u32(RS_PW).u16(0).u8(0x01).u16(0);
    }
    w.bytes(params);
    let len = w.buf.len() as u32;
    w.buf[2..6].copy_from_slice(&len.to_be_bytes());
    w.buf
}

fn rc_of(resp: &[u8]) -> u32 {
    u32::from_be_bytes(resp[6..10].try_into().unwrap())
}

fn started() -> Tpm {
    let mut t = Tpm::open(None).unwrap();
    assert_eq!(rc_of(&t.execute(&cmd(0x144, &[], false, &[0, 0]), 0)), 0);
    t
}

fn pcr_read(t: &mut Tpm, alg: u16, pcr: usize) -> Vec<u8> {
    let mut sel = [0u8; 3];
    sel[pcr / 8] = 1 << (pcr % 8);
    let mut p = Writer::default();
    p.u32(1).u16(alg).u8(3).bytes(&sel);
    let resp = t.execute(&cmd(0x17E, &[], false, &p.buf), 0);
    assert_eq!(rc_of(&resp), 0);
    // header, update counter, selection (4 + 2 + 1 + 3), digest count
    let mut r = Reader::new(&resp[10..]);
    r.u32().unwrap();
    assert_eq!(r.u32().unwrap(), 1);
    r.bytes(6).unwrap();
    assert_eq!(r.u32().unwrap(), 1);
    r.tpm2b(64).unwrap().to_vec()
}

#[test]
fn requires_startup_once() {
    let mut t = Tpm::open(None).unwrap();
    assert_eq!(rc_of(&t.execute(&cmd(0x17B, &[], false, &[0, 8]), 0)), rc::INITIALIZE);
    assert_eq!(rc_of(&t.execute(&cmd(0x144, &[], false, &[0, 0]), 0)), 0);
    assert_eq!(rc_of(&t.execute(&cmd(0x144, &[], false, &[0, 0]), 0)), rc::INITIALIZE);
    let resp = t.execute(&cmd(0x17B, &[], false, &[0, 8]), 0);
    assert_eq!(rc_of(&resp), 0);
    assert_eq!(&resp[10..12], &[0, 8]);
    assert_eq!(resp.len(), 20);
}

#[test]
fn unknown_command_and_bad_size() {
    let mut t = started();
    assert_eq!(rc_of(&t.execute(&cmd(0x1FF, &[], false, &[]), 0)), rc::COMMAND_CODE);
    let mut c = cmd(0x17B, &[], false, &[0, 8]);
    c[5] += 1;
    assert_eq!(rc_of(&t.execute(&c, 0)), rc::COMMAND_SIZE);
}

#[test]
fn family_indicator_is_2_0() {
    let mut t = started();
    let mut p = Writer::default();
    p.u32(6).u32(0x100).u32(1);
    let resp = t.execute(&cmd(0x17A, &[], false, &p.buf), 0);
    assert_eq!(rc_of(&resp), 0);
    // moreData, capability, count, property, value
    assert_eq!(resp[10], 1);
    assert_eq!(&resp[11..15], &6u32.to_be_bytes());
    assert_eq!(&resp[15..19], &1u32.to_be_bytes());
    assert_eq!(&resp[19..23], &0x100u32.to_be_bytes());
    assert_eq!(&resp[23..27], b"2.0\0");
}

#[test]
fn pcr_extend_matches_reference() {
    let mut t = started();
    let value = Sha256::digest(b"measurement").to_vec();
    let mut p = Writer::default();
    p.u32(1).u16(ALG_SHA256).bytes(&value);
    let resp = t.execute(&cmd(0x182, &[0], true, &p.buf), 0);
    assert_eq!(rc_of(&resp), 0);
    // Session response: parameterSize 0, then nonce, attributes, hmac.
    assert_eq!(resp.len(), 10 + 4 + 5);
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), ST_SESSIONS);

    let mut expected = vec![0u8; 32];
    expected.extend_from_slice(&value);
    assert_eq!(pcr_read(&mut t, ALG_SHA256, 0), Sha256::digest(&expected).to_vec());
    assert_eq!(pcr_read(&mut t, ALG_SHA1, 0), vec![0u8; 20], "other bank untouched");
}

#[test]
fn pcr_extend_needs_authorization() {
    let mut t = started();
    let mut p = Writer::default();
    p.u32(0);
    assert_eq!(rc_of(&t.execute(&cmd(0x182, &[0], false, &p.buf), 0)), rc::AUTH_MISSING);
}

#[test]
fn pcr_event_extends_all_banks() {
    let mut t = started();
    let mut p = Writer::default();
    p.tpm2b(b"event");
    let resp = t.execute(&cmd(0x13C, &[7], true, &p.buf), 0);
    assert_eq!(rc_of(&resp), 0);
    for alg in [ALG_SHA1, ALG_SHA256] {
        let d = digest(alg, b"event").unwrap();
        let mut buf = vec![0u8; d.len()];
        buf.extend_from_slice(&d);
        assert_eq!(pcr_read(&mut t, alg, 7), digest(alg, &buf).unwrap());
    }
}

#[test]
fn pcr_reset_rules() {
    let mut t = started();
    assert_eq!(rc_of(&t.execute(&cmd(0x13D, &[0], true, &[]), 0)), rc::LOCALITY);
    assert_eq!(rc_of(&t.execute(&cmd(0x13D, &[23], true, &[]), 0)), 0);
}

#[test]
fn state_persists_and_allocation_applies_after_startup() {
    let dir = std::env::temp_dir().join(format!("vc-tpm-{}", std::process::id()));
    let path = dir.join("tpm2.json");
    let _ = std::fs::remove_dir_all(&dir);
    let eps = {
        let mut t = Tpm::open(Some(&path)).unwrap();
        t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
        // Deactivate the SHA-1 bank.
        let mut p = Writer::default();
        p.u32(1).u16(ALG_SHA1).u8(3).bytes(&[0, 0, 0]);
        let resp = t.execute(&cmd(0x12B, &[RH_PLATFORM], true, &p.buf), 0);
        assert_eq!(rc_of(&resp), 0);
        assert_eq!(t.banks.len(), 2, "takes effect only after the next startup");
        t.state.eps.clone()
    };
    let mut t = Tpm::open(Some(&path)).unwrap();
    assert_eq!(t.state.eps, eps, "seeds survive a power cycle");
    t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
    assert_eq!(t.banks.iter().map(|b| b.alg).collect::<Vec<_>>(), vec![ALG_SHA256]);
    assert_eq!(t.state.reset_count, 2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hash_command() {
    let mut t = started();
    let mut p = Writer::default();
    p.tpm2b(b"abc").u16(ALG_SHA256).u32(RH_OWNER);
    let resp = t.execute(&cmd(0x17D, &[], false, &p.buf), 0);
    assert_eq!(rc_of(&resp), 0);
    let mut r = Reader::new(&resp[10..]);
    assert_eq!(r.tpm2b(64).unwrap(), Sha256::digest(b"abc").as_slice());
}

#[test]
fn test_parms_accepts_common_keys() {
    let mut t = started();
    // RSA 2048, no symmetric, no scheme
    let mut p = Writer::default();
    p.u16(ALG_RSA).u16(ALG_NULL).u16(ALG_NULL).u16(2048).u32(0);
    assert_eq!(rc_of(&t.execute(&cmd(0x18A, &[], false, &p.buf), 0)), 0);
    // ECC P-256 with AES-128-CFB (storage key template)
    let mut p = Writer::default();
    p.u16(ALG_ECC).u16(ALG_AES).u16(128).u16(0x0043).u16(ALG_NULL).u16(ECC_NIST_P256).u16(ALG_NULL);
    assert_eq!(rc_of(&t.execute(&cmd(0x18A, &[], false, &p.buf), 0)), 0);
    // RSA 512 is refused
    let mut p = Writer::default();
    p.u16(ALG_RSA).u16(ALG_NULL).u16(ALG_NULL).u16(512).u32(0);
    assert_ne!(rc_of(&t.execute(&cmd(0x18A, &[], false, &p.buf), 0)), 0);
}

// ------------------------------------------------- objects, policies, NV

use object::{ATTR_FIXED_PARENT, ATTR_FIXED_TPM, ATTR_RESTRICTED, ATTR_SENSITIVE_DATA_ORIGIN, ATTR_SIGN};

const FIXED: u32 = ATTR_FIXED_TPM | ATTR_FIXED_PARENT;
const SIGN_KEY: u32 = FIXED | ATTR_SIGN | ATTR_USER_WITH_AUTH | ATTR_SENSITIVE_DATA_ORIGIN;
/// TCG EK template "L-1" (RSA 2048): attributes and PolicySecret(TPM_RH_ENDORSEMENT).
const EK_ATTRIBUTES: u32 = 0x0003_00B2;
const EK_POLICY: &str = "837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa";
const SRK_ATTRIBUTES: u32 = 0x0003_0072;
const ALG_RSASSA: u16 = 0x0014;
const ALG_OAEP: u16 = 0x0017;
const ALG_ECDSA: u16 = 0x0018;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

enum Auth<'a> {
    Pw(&'a [u8]),
    /// A policy or HMAC session; the slice is the authValue in its HMAC key.
    Session(u32, &'a [u8]),
}

/// Sends a command and returns the response handle and parameters, or the
/// response code.
fn call(t: &mut Tpm, code: u32, handles: &[u32], auths: &[Auth], params: &[u8]) -> Result<(Option<u32>, Vec<u8>), u32> {
    let mut w = Writer::default();
    w.u16(if auths.is_empty() { ST_NO_SESSIONS } else { ST_SESSIONS }).u32(0).u32(code);
    for h in handles {
        w.u32(*h);
    }
    if !auths.is_empty() {
        let mut a = Writer::default();
        for auth in auths {
            match auth {
                Auth::Pw(pw) => {
                    a.u32(RS_PW).u16(0).u8(SA_CONTINUE).tpm2b(pw);
                }
                Auth::Session(h, value) => {
                    let s = &t.sessions[h];
                    let nonce = [0x5A; 16];
                    let mut cp = vec![code.to_be_bytes().to_vec()];
                    cp.extend(handles.iter().map(|&h| t.entity_name(h)));
                    cp.push(params.to_vec());
                    let parts: Vec<&[u8]> = cp.iter().map(Vec::as_slice).collect();
                    let cp_hash = crypto::hash(s.auth_hash, &parts).unwrap();
                    let mut key = s.session_key.clone();
                    key.extend_from_slice(value);
                    let hmac = crypto::hmac(s.auth_hash, &key, &[&cp_hash, &nonce, &s.nonce_tpm, &[SA_CONTINUE]]).unwrap();
                    a.u32(*h).tpm2b(&nonce).u8(SA_CONTINUE).tpm2b(&hmac);
                }
            }
        }
        w.u32(a.buf.len() as u32).bytes(&a.buf);
    }
    w.bytes(params);
    let len = w.buf.len() as u32;
    w.buf[2..6].copy_from_slice(&len.to_be_bytes());
    let resp = t.execute(&w.buf, 0);
    let rc = rc_of(&resp);
    if rc != 0 {
        return Err(rc);
    }
    let mut r = Reader::new(&resp[10..]);
    let handle = COMMANDS.iter().find(|c| c.0 == code).unwrap().3.then(|| r.u32().unwrap());
    let size = if auths.is_empty() { r.remaining() } else { r.u32().unwrap() as usize };
    Ok((handle, r.bytes(size).unwrap().to_vec()))
}

fn rsa_template(attributes: u32, policy: &[u8], sym: bool, scheme: &[u16], unique: usize) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(ALG_RSA).u16(ALG_SHA256).u32(attributes).tpm2b(policy);
    if sym {
        w.u16(ALG_AES).u16(128).u16(ALG_CFB);
    } else {
        w.u16(ALG_NULL);
    }
    for s in scheme {
        w.u16(*s);
    }
    w.u16(2048).u32(0).tpm2b(&vec![0; unique]);
    w.buf
}

fn ecc_template(attributes: u32, scheme: &[u16]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(ALG_ECC).u16(ALG_SHA256).u32(attributes).u16(0).u16(ALG_NULL);
    for s in scheme {
        w.u16(*s);
    }
    w.u16(ECC_NIST_P256).u16(ALG_NULL).u16(0).u16(0);
    w.buf
}

fn sealed_template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(attributes).tpm2b(policy).u16(ALG_NULL).u16(0);
    w.buf
}

fn sensitive_create(auth: &[u8], data: &[u8]) -> Vec<u8> {
    let mut inner = Writer::default();
    inner.tpm2b(auth).tpm2b(data);
    let mut w = Writer::default();
    w.tpm2b(&inner.buf);
    w.buf
}

/// CreatePrimary; returns the handle and the name.
fn create_primary(t: &mut Tpm, hierarchy: u32, template: &[u8]) -> (u32, Vec<u8>) {
    let mut p = Writer::default();
    p.bytes(&sensitive_create(b"", b"")).tpm2b(template).u16(0).u32(0);
    let (h, out) = call(t, 0x131, &[hierarchy], &[Auth::Pw(b"")], &p.buf).unwrap();
    let mut r = Reader::new(&out);
    r.tpm2b(4096).unwrap(); // outPublic
    r.tpm2b(4096).unwrap(); // creationData
    r.tpm2b(64).unwrap(); // creationHash
    r.bytes(6).unwrap();
    r.tpm2b(64).unwrap(); // creationTicket
    (h.unwrap(), r.tpm2b(66).unwrap().to_vec())
}

fn srk(t: &mut Tpm) -> u32 {
    create_primary(t, RH_OWNER, &rsa_template(SRK_ATTRIBUTES, &[], true, &[ALG_NULL], 0)).0
}

/// Create below `parent`; returns (outPrivate, outPublic).
fn create(t: &mut Tpm, parent: u32, template: &[u8], auth: &[u8], data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), u32> {
    let mut p = Writer::default();
    p.bytes(&sensitive_create(auth, data)).tpm2b(template).u16(0).u32(0);
    let (_, out) = call(t, 0x153, &[parent], &[Auth::Pw(b"")], &p.buf)?;
    let mut r = Reader::new(&out);
    Ok((r.tpm2b(4096).unwrap().to_vec(), r.tpm2b(4096).unwrap().to_vec()))
}

fn load(t: &mut Tpm, parent: u32, private: &[u8], public: &[u8]) -> u32 {
    let mut p = Writer::default();
    p.tpm2b(private).tpm2b(public);
    call(t, 0x157, &[parent], &[Auth::Pw(b"")], &p.buf).unwrap().0.unwrap()
}

/// StartAuthSession, unsalted and unbound (0: HMAC, 1: policy, 3: trial).
fn start_session(t: &mut Tpm, kind: u8) -> u32 {
    let mut p = Writer::default();
    p.tpm2b(&[0x11; 16]).u16(0).u8(kind).u16(ALG_NULL).u16(ALG_SHA256);
    call(t, 0x176, &[RH_NULL, RH_NULL], &[], &p.buf).unwrap().0.unwrap()
}

fn policy_pcr(t: &mut Tpm, session: u32, pcr: usize) -> Result<(), u32> {
    let mut sel = [0u8; 3];
    sel[pcr / 8] = 1 << (pcr % 8);
    let mut p = Writer::default();
    p.u16(0).u32(1).u16(ALG_SHA256).u8(3).bytes(&sel);
    call(t, 0x17F, &[session], &[], &p.buf).map(|_| ())
}

fn policy_digest(t: &mut Tpm, session: u32) -> Vec<u8> {
    let (_, out) = call(t, 0x189, &[session], &[], &[]).unwrap();
    Reader::new(&out).tpm2b(64).unwrap().to_vec()
}

fn unseal(t: &mut Tpm, item: u32, auth: Auth) -> Result<Vec<u8>, u32> {
    let (_, out) = call(t, 0x15E, &[item], &[auth], &[])?;
    Ok(Reader::new(&out).tpm2b(1024).unwrap().to_vec())
}

#[test]
fn rsa_primaries_are_deterministic_and_persist() {
    let dir = std::env::temp_dir().join(format!("vc-tpm-ek-{}", std::process::id()));
    let path = dir.join("tpm2.json");
    let _ = std::fs::remove_dir_all(&dir);
    let ek_template = rsa_template(EK_ATTRIBUTES, &unhex(EK_POLICY), true, &[ALG_NULL], 256);
    let name = {
        let mut t = Tpm::open(Some(&path)).unwrap();
        t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
        let (ek, name) = create_primary(&mut t, RH_ENDORSEMENT, &ek_template);
        let (ek2, name2) = create_primary(&mut t, RH_ENDORSEMENT, &ek_template);
        assert_eq!(name, name2, "same seed and template, same key");
        call(&mut t, 0x165, &[], &[], &ek2.to_be_bytes()).unwrap();
        // Persist the EK where Windows keeps it.
        call(&mut t, 0x120, &[RH_OWNER, ek], &[Auth::Pw(b"")], &0x8101_0001u32.to_be_bytes()).unwrap();
        name
    };
    let mut t = Tpm::open(Some(&path)).unwrap();
    t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
    let (_, out) = call(&mut t, 0x173, &[0x8101_0001], &[], &[]).unwrap();
    let mut r = Reader::new(&out);
    r.tpm2b(4096).unwrap();
    assert_eq!(r.tpm2b(66).unwrap(), name.as_slice(), "persistent EK survives a power cycle");
    // TPM2_Clear evicts it.
    call(&mut t, 0x126, &[RH_PLATFORM], &[Auth::Pw(b"")], &[]).unwrap();
    assert_eq!(call(&mut t, 0x173, &[0x8101_0001], &[], &[]).unwrap_err(), rc::handle(rc::HANDLE, 1));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn seal_and_unseal_with_password() {
    let mut t = started();
    let srk = srk(&mut t);
    let template = sealed_template(FIXED | ATTR_USER_WITH_AUTH, &[]);
    let (private, public) = create(&mut t, srk, &template, b"pw", b"disk key").unwrap();
    let item = load(&mut t, srk, &private, &public);
    assert_eq!(unseal(&mut t, item, Auth::Pw(b"pw")).unwrap(), b"disk key");
    assert_eq!(unseal(&mut t, item, Auth::Pw(b"wrong")).unwrap_err(), rc::session(rc::AUTH_FAIL, 1));
    // A tampered private blob does not load.
    let mut bad = private.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut p = Writer::default();
    p.tpm2b(&bad).tpm2b(&public);
    assert_eq!(call(&mut t, 0x157, &[srk], &[Auth::Pw(b"")], &p.buf).unwrap_err(), rc::param(rc::INTEGRITY, 1));
    // ObjectChangeAuth gives a new private blob with the new password.
    let mut p = Writer::default();
    p.tpm2b(b"new");
    let (_, out) = call(&mut t, 0x150, &[item, srk], &[Auth::Pw(b"pw")], &p.buf).unwrap();
    call(&mut t, 0x165, &[], &[], &item.to_be_bytes()).unwrap();
    let item = load(&mut t, srk, Reader::new(&out).tpm2b(4096).unwrap(), &public);
    assert_eq!(unseal(&mut t, item, Auth::Pw(b"new")).unwrap(), b"disk key");
}

#[test]
fn seal_to_pcr_policy() {
    let mut t = started();
    let srk = srk(&mut t);
    let trial = start_session(&mut t, 3);
    policy_pcr(&mut t, trial, 7).unwrap();
    let policy = policy_digest(&mut t, trial);

    let (private, public) = create(&mut t, srk, &sealed_template(FIXED, &policy), b"", b"secret").unwrap();
    let item = load(&mut t, srk, &private, &public);
    assert_eq!(unseal(&mut t, item, Auth::Pw(b"")).unwrap_err(), rc::AUTH_UNAVAILABLE, "no userWithAuth");
    assert_eq!(unseal(&mut t, item, Auth::Session(trial, b"")).unwrap_err(), rc::AUTH_TYPE);

    let session = start_session(&mut t, 1);
    policy_pcr(&mut t, session, 7).unwrap();
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"")).unwrap(), b"secret");

    // A PCR change after the assertion invalidates it ...
    policy_pcr(&mut t, session, 7).unwrap();
    let mut p = Writer::default();
    p.u32(1).u16(ALG_SHA256).bytes(&[1; 32]);
    assert_eq!(rc_of(&t.execute(&cmd(0x182, &[7], true, &p.buf), 0)), 0);
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"")).unwrap_err(), rc::PCR_CHANGED);
    // ... and the new PCR value gives a different policy.
    t.sessions.get_mut(&session).unwrap().policy.as_mut().unwrap().reset();
    policy_pcr(&mut t, session, 7).unwrap();
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"")).unwrap_err(), rc::session(rc::POLICY_FAIL, 1));
}

#[test]
fn policy_or_with_auth_value() {
    let mut t = started();
    let srk = srk(&mut t);
    // Policy: PCR 0 unchanged OR the password (in the HMAC key).
    let trial = start_session(&mut t, 3);
    policy_pcr(&mut t, trial, 0).unwrap();
    let by_pcr = policy_digest(&mut t, trial);
    call(&mut t, 0x180, &[trial], &[], &[]).unwrap();
    call(&mut t, 0x16B, &[trial], &[], &[]).unwrap();
    let by_auth = policy_digest(&mut t, trial);
    let mut or = Writer::default();
    or.u32(2).tpm2b(&by_pcr).tpm2b(&by_auth);
    call(&mut t, 0x171, &[trial], &[], &or.buf).unwrap();
    let policy = policy_digest(&mut t, trial);

    let (private, public) = create(&mut t, srk, &sealed_template(FIXED, &policy), b"pin", b"data").unwrap();
    let item = load(&mut t, srk, &private, &public);
    let session = start_session(&mut t, 1);
    call(&mut t, 0x16B, &[session], &[], &[]).unwrap();
    call(&mut t, 0x171, &[session], &[], &or.buf).unwrap();
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"wrong")).unwrap_err(), rc::session(rc::AUTH_FAIL, 1));
    // The failed attempt left the session as it was.
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"pin")).unwrap(), b"data");
    // An OR over digests that do not include the current one fails.
    let mut other = Writer::default();
    other.u32(2).tpm2b(&[1; 32]).tpm2b(&[2; 32]);
    assert_eq!(call(&mut t, 0x171, &[session], &[], &other.buf).unwrap_err(), rc::param(rc::VALUE, 1));
}

#[test]
fn ek_policy_secret_and_credentials() {
    let mut t = started();
    // PolicySecret(TPM_RH_ENDORSEMENT) gives the policy of the TCG EK template.
    let trial = start_session(&mut t, 3);
    let mut secret = Writer::default();
    secret.u16(0).u16(0).u16(0).u32(0);
    call(&mut t, 0x151, &[RH_ENDORSEMENT, trial], &[Auth::Pw(b"")], &secret.buf).unwrap();
    assert_eq!(policy_digest(&mut t, trial), unhex(EK_POLICY));
    call(&mut t, 0x165, &[], &[], &trial.to_be_bytes()).unwrap();

    let ek_template = rsa_template(EK_ATTRIBUTES, &unhex(EK_POLICY), true, &[ALG_NULL], 256);
    let (ek, _) = create_primary(&mut t, RH_ENDORSEMENT, &ek_template);
    let ak_template = rsa_template(SIGN_KEY | ATTR_RESTRICTED, &[], false, &[ALG_RSASSA, ALG_SHA256], 0);
    let (ak, ak_name) = create_primary(&mut t, RH_OWNER, &ak_template);

    let mut p = Writer::default();
    p.tpm2b(b"credential").tpm2b(&ak_name);
    let (_, out) = call(&mut t, 0x168, &[ek], &[], &p.buf).unwrap();
    let mut r = Reader::new(&out);
    let blob = r.tpm2b(1024).unwrap().to_vec();
    let enc_secret = r.tpm2b(1024).unwrap().to_vec();
    let mut p = Writer::default();
    p.tpm2b(&blob).tpm2b(&enc_secret);

    // The EK has no userWithAuth: a password does not do, PolicySecret does.
    assert_eq!(call(&mut t, 0x147, &[ak, ek], &[Auth::Pw(b""), Auth::Pw(b"")], &p.buf).unwrap_err(), rc::AUTH_UNAVAILABLE);
    let session = start_session(&mut t, 1);
    call(&mut t, 0x151, &[RH_ENDORSEMENT, session], &[Auth::Pw(b"")], &secret.buf).unwrap();
    let (_, out) = call(&mut t, 0x147, &[ak, ek], &[Auth::Pw(b""), Auth::Session(session, b"")], &p.buf).unwrap();
    assert_eq!(Reader::new(&out).tpm2b(64).unwrap(), b"credential");
}

#[test]
fn salted_session_with_rsa_key() {
    let mut t = started();
    let srk = srk(&mut t);
    let (salt, encrypted) = t.object(srk).unwrap().encrypt_secret("SECRET").unwrap();
    let mut p = Writer::default();
    p.tpm2b(&[0x22; 16]).tpm2b(&encrypted).u8(0).u16(ALG_AES).u16(128).u16(ALG_CFB).u16(ALG_SHA256);
    let (h, out) = call(&mut t, 0x176, &[srk, RH_NULL], &[], &p.buf).unwrap();
    let nonce_tpm = Reader::new(&out).tpm2b(64).unwrap().to_vec();
    let s = &t.sessions[&h.unwrap()];
    assert_eq!(s.session_key, crypto::kdfa(ALG_SHA256, &salt, "ATH", &nonce_tpm, &[0x22; 16], 256));

    // The salted HMAC session authorizes an unseal.
    let (private, public) = create(&mut t, srk, &sealed_template(FIXED | ATTR_USER_WITH_AUTH, &[]), b"pw", b"x").unwrap();
    let item = load(&mut t, srk, &private, &public);
    assert_eq!(unseal(&mut t, item, Auth::Session(h.unwrap(), b"pw")).unwrap(), b"x");
}

#[test]
fn sign_and_verify() {
    let mut t = started();
    let srk = srk(&mut t);
    let digest = Sha256::digest(b"message").to_vec();
    for template in
        [rsa_template(SIGN_KEY, &[], false, &[ALG_RSASSA, ALG_SHA256], 0), ecc_template(SIGN_KEY, &[ALG_ECDSA, ALG_SHA256])]
    {
        let (private, public) = create(&mut t, srk, &template, b"", b"").unwrap();
        let key = load(&mut t, srk, &private, &public);
        let mut p = Writer::default();
        p.tpm2b(&digest).u16(ALG_NULL).u16(ST_HASHCHECK).u32(RH_NULL).u16(0);
        let (_, signature) = call(&mut t, 0x15D, &[key], &[Auth::Pw(b"")], &p.buf).unwrap();
        let mut v = Writer::default();
        v.tpm2b(&digest).bytes(&signature);
        let (_, ticket) = call(&mut t, 0x177, &[key], &[], &v.buf).unwrap();
        assert_eq!(&ticket[..2], &ST_VERIFIED.to_be_bytes());
        let mut v = Writer::default();
        v.tpm2b(&Sha256::digest(b"other")).bytes(&signature);
        assert_eq!(call(&mut t, 0x177, &[key], &[], &v.buf).unwrap_err(), rc::param(rc::SIGNATURE, 2));
        call(&mut t, 0x165, &[], &[], &key.to_be_bytes()).unwrap();
    }
}

#[test]
fn restricted_key_signs_only_with_ticket_and_quotes() {
    let mut t = started();
    let template = rsa_template(SIGN_KEY | ATTR_RESTRICTED, &[], false, &[ALG_RSASSA, ALG_SHA256], 0);
    let (ak, _) = create_primary(&mut t, RH_OWNER, &template);
    let digest = Sha256::digest(b"data").to_vec();
    let mut p = Writer::default();
    p.tpm2b(&digest).u16(ALG_NULL).u16(ST_HASHCHECK).u32(RH_NULL).u16(0);
    assert_eq!(call(&mut t, 0x15D, &[ak], &[Auth::Pw(b"")], &p.buf).unwrap_err(), rc::param(rc::TICKET, 3));
    // TPM2_Hash vouches for the digest.
    let mut h = Writer::default();
    h.tpm2b(b"data").u16(ALG_SHA256).u32(RH_OWNER);
    let (_, out) = call(&mut t, 0x17D, &[], &[], &h.buf).unwrap();
    let mut p = Writer::default();
    p.tpm2b(&digest).u16(ALG_NULL).bytes(&out[2 + 32..]);
    call(&mut t, 0x15D, &[ak], &[Auth::Pw(b"")], &p.buf).unwrap();

    // Quote PCR 0 and check the signature over the attestation structure.
    let mut q = Writer::default();
    q.tpm2b(b"nonce").u16(ALG_NULL).u32(1).u16(ALG_SHA256).u8(3).bytes(&[1, 0, 0]);
    let (_, out) = call(&mut t, 0x158, &[ak], &[Auth::Pw(b"")], &q.buf).unwrap();
    let mut r = Reader::new(&out);
    let attest = r.tpm2b(1024).unwrap().to_vec();
    assert_eq!(&attest[..6], &[0xFF, 0x54, 0x43, 0x47, 0x80, 0x18]);
    let mut v = Writer::default();
    v.tpm2b(&Sha256::digest(&attest)).bytes(&out[2 + attest.len()..]);
    call(&mut t, 0x177, &[ak], &[], &v.buf).unwrap();
}

#[test]
fn rsa_oaep_roundtrip() {
    let mut t = started();
    let srk = srk(&mut t);
    let template =
        rsa_template(FIXED | ATTR_DECRYPT | ATTR_USER_WITH_AUTH | ATTR_SENSITIVE_DATA_ORIGIN, &[], false, &[ALG_NULL], 0);
    let (private, public) = create(&mut t, srk, &template, b"", b"").unwrap();
    let key = load(&mut t, srk, &private, &public);
    let mut p = Writer::default();
    p.tpm2b(b"plaintext").u16(ALG_OAEP).u16(ALG_SHA256).tpm2b(b"label\0");
    let (_, out) = call(&mut t, 0x174, &[key], &[], &p.buf).unwrap();
    let ct = Reader::new(&out).tpm2b(512).unwrap().to_vec();
    assert_eq!(ct.len(), 256);
    let mut p = Writer::default();
    p.tpm2b(&ct).u16(ALG_OAEP).u16(ALG_SHA256).tpm2b(b"label\0");
    let (_, out) = call(&mut t, 0x159, &[key], &[Auth::Pw(b"")], &p.buf).unwrap();
    assert_eq!(Reader::new(&out).tpm2b(512).unwrap(), b"plaintext");
    // The SRK is restricted: no RSA_Decrypt with it.
    assert_eq!(call(&mut t, 0x159, &[srk], &[Auth::Pw(b"")], &p.buf).unwrap_err(), rc::handle(rc::ATTRIBUTES, 1));
}

#[test]
fn nv_indices() {
    let dir = std::env::temp_dir().join(format!("vc-tpm-nv-{}", std::process::id()));
    let path = dir.join("tpm2.json");
    let _ = std::fs::remove_dir_all(&dir);
    const INDEX: u32 = 0x0150_0000;
    const COUNTER: u32 = 0x0150_0001;
    let define = |t: &mut Tpm, index: u32, attributes: u32, size: u16| {
        let mut public = Writer::default();
        public.u32(index).u16(ALG_SHA256).u32(attributes).u16(0).u16(size);
        let mut p = Writer::default();
        p.tpm2b(b"pw").tpm2b(&public.buf);
        call(t, 0x12A, &[RH_OWNER], &[Auth::Pw(b"")], &p.buf)
    };
    let read = |t: &mut Tpm, auth: u32, index: u32, size: u16, pw: &[u8]| {
        call(t, 0x14E, &[auth, index], &[Auth::Pw(pw)], &[(size >> 8) as u8, size as u8, 0, 0])
            .map(|(_, out)| Reader::new(&out).tpm2b(1024).unwrap().to_vec())
    };
    {
        let mut t = Tpm::open(Some(&path)).unwrap();
        t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
        // OWNERWRITE | AUTHWRITE | WRITEDEFINE | OWNERREAD | AUTHREAD
        define(&mut t, INDEX, 0x0006_2006, 32).unwrap();
        assert_eq!(define(&mut t, INDEX, 0x0006_2006, 32).unwrap_err(), rc::NV_DEFINED);
        assert_eq!(read(&mut t, RH_OWNER, INDEX, 5, b"").unwrap_err(), rc::NV_UNINITIALIZED);
        let mut p = Writer::default();
        p.tpm2b(b"hello").u16(0);
        assert_eq!(call(&mut t, 0x137, &[INDEX, INDEX], &[Auth::Pw(b"bad")], &p.buf).unwrap_err(), rc::session(rc::AUTH_FAIL, 1));
        call(&mut t, 0x137, &[INDEX, INDEX], &[Auth::Pw(b"pw")], &p.buf).unwrap();
        assert_eq!(read(&mut t, RH_OWNER, INDEX, 5, b"").unwrap(), b"hello");
        assert_eq!(read(&mut t, RH_OWNER, INDEX, 33, b"").unwrap_err(), rc::NV_RANGE);
        // Counter: OWNERWRITE | OWNERREAD, type counter
        define(&mut t, COUNTER, 0x0002_0012, 8).unwrap();
        for _ in 0..2 {
            call(&mut t, 0x134, &[RH_OWNER, COUNTER], &[Auth::Pw(b"")], &[]).unwrap();
        }
        assert_eq!(read(&mut t, RH_OWNER, COUNTER, 8, b"").unwrap(), 2u64.to_be_bytes());
        // A write lock on a WRITEDEFINE index survives the power cycle.
        call(&mut t, 0x138, &[RH_OWNER, INDEX], &[Auth::Pw(b"")], &[]).unwrap();
    }
    let mut t = Tpm::open(Some(&path)).unwrap();
    t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
    assert_eq!(read(&mut t, INDEX, INDEX, 5, b"pw").unwrap(), b"hello");
    let mut p = Writer::default();
    p.tpm2b(b"x").u16(0);
    assert_eq!(call(&mut t, 0x137, &[INDEX, INDEX], &[Auth::Pw(b"pw")], &p.buf).unwrap_err(), rc::NV_LOCKED);
    call(&mut t, 0x122, &[RH_OWNER, INDEX], &[Auth::Pw(b"")], &[]).unwrap();
    assert_eq!(call(&mut t, 0x169, &[INDEX], &[], &[]).unwrap_err(), rc::handle(rc::HANDLE, 1));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn session_context_save_and_load() {
    let mut t = started();
    let s = start_session(&mut t, 1);
    call(&mut t, 0x16B, &[s], &[], &[]).unwrap();
    let digest = policy_digest(&mut t, s);
    let (_, blob) = call(&mut t, 0x162, &[s], &[], &[]).unwrap();
    assert_eq!(call(&mut t, 0x189, &[s], &[], &[]).unwrap_err(), rc::handle(rc::HANDLE, 1), "saved, not loaded");
    assert_eq!(call(&mut t, 0x161, &[], &[], &blob).unwrap().0, Some(s));
    assert_eq!(policy_digest(&mut t, s), digest);
    assert_ne!(call(&mut t, 0x161, &[], &[], &blob).unwrap_err(), 0, "a session context loads only once");
}

#[test]
fn duplicate_and_import() {
    let mut t = started();
    let srk = srk(&mut t);
    // A second storage key (other hierarchy, so another key) as new parent.
    let (new_parent, _) = create_primary(&mut t, RH_ENDORSEMENT, &rsa_template(SRK_ATTRIBUTES, &[], true, &[ALG_NULL], 0));

    // Duplication needs a policy that names TPM2_Duplicate.
    let trial = start_session(&mut t, 3);
    call(&mut t, 0x16C, &[trial], &[], &0x14Bu32.to_be_bytes()).unwrap();
    let policy = policy_digest(&mut t, trial);
    call(&mut t, 0x165, &[], &[], &trial.to_be_bytes()).unwrap();
    let (private, public) = create(&mut t, srk, &sealed_template(ATTR_USER_WITH_AUTH, &policy), b"pw", b"movable").unwrap();
    let item = load(&mut t, srk, &private, &public);

    let mut no_inner = Writer::default();
    no_inner.u16(0).u16(ALG_NULL);
    let mut inner = Writer::default();
    inner.u16(0).u16(ALG_AES).u16(128).u16(ALG_CFB);
    assert_eq!(
        call(&mut t, 0x14B, &[item, new_parent], &[Auth::Pw(b"pw")], &no_inner.buf).unwrap_err(),
        rc::AUTH_UNAVAILABLE,
        "the DUP role needs a policy"
    );
    let mut duplicates = Vec::new();
    for sym in [&no_inner, &inner] {
        let session = start_session(&mut t, 1);
        call(&mut t, 0x16C, &[session], &[], &0x14Bu32.to_be_bytes()).unwrap();
        let (_, out) = call(&mut t, 0x14B, &[item, new_parent], &[Auth::Session(session, b"")], &sym.buf).unwrap();
        let mut r = Reader::new(&out);
        let key = r.tpm2b(32).unwrap().to_vec();
        let dup = r.tpm2b(4096).unwrap().to_vec();
        let seed = r.tpm2b(512).unwrap().to_vec();
        assert_eq!(key.len(), if sym.buf.len() > 4 { 16 } else { 0 });
        duplicates.push((key, dup, seed, &sym.buf[2..]));
    }
    call(&mut t, 0x165, &[], &[], &item.to_be_bytes()).unwrap();

    let import = |t: &mut Tpm, key: &[u8], dup: &[u8], seed: &[u8], sym: &[u8]| {
        let mut p = Writer::default();
        p.tpm2b(key).tpm2b(&public).tpm2b(dup).tpm2b(seed).bytes(sym);
        call(t, 0x156, &[new_parent], &[Auth::Pw(b"")], &p.buf).map(|(_, out)| Reader::new(&out).tpm2b(4096).unwrap().to_vec())
    };
    for (key, dup, seed, sym) in &duplicates {
        let private = import(&mut t, key, dup, seed, sym).unwrap();
        let item = load(&mut t, new_parent, &private, &public);
        assert_eq!(unseal(&mut t, item, Auth::Pw(b"pw")).unwrap(), b"movable");
        call(&mut t, 0x165, &[], &[], &item.to_be_bytes()).unwrap();
    }
    let (key, dup, seed, sym) = &duplicates[1];
    let mut bad = dup.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(import(&mut t, key, &bad, seed, sym).unwrap_err(), rc::param(rc::INTEGRITY, 3));
    assert_eq!(import(&mut t, &[0; 16], dup, seed, sym).unwrap_err(), rc::param(rc::INTEGRITY, 3), "wrong inner key");
    // The duplicate is bound to the new parent.
    let mut p = Writer::default();
    p.tpm2b(key).tpm2b(&public).tpm2b(dup).tpm2b(seed).bytes(sym);
    assert_ne!(call(&mut t, 0x156, &[srk], &[Auth::Pw(b"")], &p.buf).unwrap_err(), 0);
}

#[test]
fn policy_signed() {
    let mut t = started();
    let srk = srk(&mut t);
    let (signer, signer_name) = create_primary(&mut t, RH_OWNER, &ecc_template(SIGN_KEY, &[ALG_ECDSA, ALG_SHA256]));
    let policy_signed = |t: &mut Tpm, session: u32, signature: &[u8]| {
        let nonce = t.sessions[&session].nonce_tpm.clone();
        let mut p = Writer::default();
        p.tpm2b(&nonce).u16(0).u16(0).u32(0).bytes(signature);
        call(t, 0x160, &[signer, session], &[], &p.buf).map(|_| ())
    };
    let sign = |t: &mut Tpm, digest: &[u8]| {
        let mut p = Writer::default();
        p.tpm2b(digest).u16(ALG_NULL).u16(ST_HASHCHECK).u32(RH_NULL).u16(0);
        call(t, 0x15D, &[signer], &[Auth::Pw(b"")], &p.buf).unwrap().1
    };

    // The policy only depends on the signer's name (and policyRef).
    let trial = start_session(&mut t, 3);
    policy_signed(&mut t, trial, &[0x00, 0x10]).unwrap();
    let policy = policy_digest(&mut t, trial);
    let step = Sha256::new().chain_update([0u8; 32]).chain_update(0x160u32.to_be_bytes()).chain_update(&signer_name).finalize();
    assert_eq!(policy, Sha256::digest(step).to_vec());
    call(&mut t, 0x165, &[], &[], &trial.to_be_bytes()).unwrap();

    let (private, public) = create(&mut t, srk, &sealed_template(FIXED, &policy), b"", b"signed").unwrap();
    let item = load(&mut t, srk, &private, &public);
    let session = start_session(&mut t, 1);
    // aHash = H(nonceTPM || expiration || cpHashA || policyRef)
    let nonce = t.sessions[&session].nonce_tpm.clone();
    let a_hash = Sha256::new().chain_update(&nonce).chain_update([0u8; 4]).finalize().to_vec();
    let wrong = sign(&mut t, &Sha256::digest(b"something else"));
    assert_eq!(policy_signed(&mut t, session, &wrong).unwrap_err(), rc::param(rc::SIGNATURE, 5));
    let signature = sign(&mut t, &a_hash);
    policy_signed(&mut t, session, &signature).unwrap();
    assert_eq!(unseal(&mut t, item, Auth::Session(session, b"")).unwrap(), b"signed");
}

/// Splits a DER TLV into (tag, content, rest).
fn der_next(b: &[u8]) -> (u8, &[u8], &[u8]) {
    let (len, hdr) = match b[1] {
        n if n < 0x80 => (n as usize, 2),
        n => {
            let k = (n & 0x7F) as usize;
            (b[2..2 + k].iter().fold(0usize, |a, &x| a << 8 | x as usize), 2 + k)
        }
    };
    (b[0], &b[hdr..hdr + len], &b[hdr + len..])
}

#[test]
fn ek_certificates() {
    use p256::ecdsa::signature::Verifier;
    let mut t = Tpm::open(None).unwrap();
    let ca = EkCa::create();
    t.provision_ek_certificates(&ca).unwrap();
    t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);

    let read_nv = |t: &mut Tpm, index: u32| {
        let (_, public) = call(t, 0x169, &[index], &[], &[]).unwrap();
        let nv_public = Reader::new(&public).tpm2b(1024).unwrap().to_vec();
        let size = u16::from_be_bytes(nv_public[nv_public.len() - 2..].try_into().unwrap());
        let mut data = Vec::new();
        while data.len() < size as usize {
            let n = (size as usize - data.len()).min(1024) as u16;
            let mut p = Writer::default();
            p.u16(n).u16(data.len() as u16);
            let (_, out) = call(t, 0x14E, &[RH_OWNER, index], &[Auth::Pw(b"")], &p.buf).unwrap();
            data.extend_from_slice(Reader::new(&out).tpm2b(1024).unwrap());
        }
        data
    };
    let rsa_cert = read_nv(&mut t, EK_CERT_RSA_INDEX);
    let ecc_cert = read_nv(&mut t, EK_CERT_ECC_INDEX);

    // The certificates hold the EKs that CreatePrimary gives for the default templates.
    let ek_template = rsa_template(EK_ATTRIBUTES, &unhex(EK_POLICY), true, &[ALG_NULL], 256);
    let (ek, _) = create_primary(&mut t, RH_ENDORSEMENT, &ek_template);
    let modulus = t.object(ek).unwrap().public.unique.clone();
    assert!(rsa_cert.windows(256).any(|w| w == modulus.as_slice()));

    // Both are signed by the CA, and the CA certificate by itself.
    let verifier = p256::ecdsa::VerifyingKey::from(ca.public_key());
    for cert in [&rsa_cert, &ecc_cert, &ca.certificate_der().to_vec()] {
        let (tag, body, rest) = der_next(cert);
        assert_eq!((tag, rest.len()), (0x30, 0));
        let (_, _, after_tbs) = der_next(body);
        let tbs = &body[..body.len() - after_tbs.len()];
        let (_, _, sig) = der_next(after_tbs);
        let (_, bits, _) = der_next(sig);
        let sig = p256::ecdsa::Signature::from_der(&bits[1..]).unwrap();
        verifier.verify(tbs, &sig).unwrap();
    }

    // Provisioning again keeps the certificates.
    t.provision_ek_certificates(&ca).unwrap();
    assert_eq!(t.state.nv[&EK_CERT_RSA_INDEX].data(), rsa_cert.as_slice());
    // A new CA replaces them.
    t.provision_ek_certificates(&EkCa::create()).unwrap();
    assert_ne!(t.state.nv[&EK_CERT_RSA_INDEX].data(), rsa_cert.as_slice());
    // They cannot be overwritten from the guest.
    let mut p = Writer::default();
    p.tpm2b(b"x").u16(0);
    assert_eq!(call(&mut t, 0x137, &[RH_PLATFORM, EK_CERT_RSA_INDEX], &[Auth::Pw(b"")], &p.buf).unwrap_err(), rc::NV_LOCKED);
}

#[test]
fn volatile_state_survives_save_and_restore() {
    let dir = std::env::temp_dir().join(format!("vc-tpm-vol-{}", std::process::id()));
    let path = dir.join("tpm2.json");
    let _ = std::fs::remove_dir_all(&dir);
    let mut t = Tpm::open(Some(&path)).unwrap();
    t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
    let mut p = Writer::default();
    p.tpm2b(b"measured");
    assert_eq!(rc_of(&t.execute(&cmd(0x13C, &[7], true, &p.buf), 0)), 0);
    let pcr7 = pcr_read(&mut t, ALG_SHA256, 7);
    let srk = srk(&mut t);
    let s = start_session(&mut t, 1);
    call(&mut t, 0x16B, &[s], &[], &[]).unwrap();
    let digest = policy_digest(&mut t, s);
    let saved = t.save_volatile();
    drop(t);

    // A new TPM process on the same state file, as after loading a VM snapshot.
    let mut t = Tpm::open(Some(&path)).unwrap();
    t.restore_volatile(&saved).unwrap();
    assert_eq!(pcr_read(&mut t, ALG_SHA256, 7), pcr7);
    assert_eq!(policy_digest(&mut t, s), digest);
    assert!(call(&mut t, 0x173, &[srk], &[], &[]).is_ok(), "loaded objects are back");
    assert_eq!(rc_of(&t.execute(&cmd(0x144, &[], false, &[0, 0]), 0)), rc::INITIALIZE, "still started");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn encrypted_state_file() {
    let dir = std::env::temp_dir().join(format!("vc-tpm-sealed-{}", std::process::id()));
    let path = dir.join("tpm2.json");
    let _ = std::fs::remove_dir_all(&dir);
    let key = StateKey::generate([7; 16]);
    // No state yet: that is not a reason to make up a new TPM.
    assert!(Tpm::open_with(Some(&path), Some(&key)).is_err());
    assert!(!path.exists());
    seal::write_atomic(&path, &key.seal(Purpose::State, &new_state())).unwrap();

    let (srk_name, sps) = {
        let mut t = Tpm::open_with(Some(&path), Some(&key)).unwrap();
        t.execute(&cmd(0x144, &[], false, &[0, 0]), 0);
        let srk = srk(&mut t);
        // EvictControl: the storage key becomes persistent.
        call(&mut t, 0x120, &[RH_OWNER, srk], &[Auth::Pw(b"")], &0x8100_0001u32.to_be_bytes()).unwrap();
        (t.entity_name(0x8100_0001), t.state.sps.clone())
    };
    let data = std::fs::read(&path).unwrap();
    assert!(seal::is_sealed(&data).unwrap());
    let text = String::from_utf8(data.clone()).unwrap();
    assert!(!text.contains(&hex_text(&sps)), "seed in the encrypted file");

    // A write that was cut off left its temporary file: the state is intact.
    std::fs::write(path.with_extension("tmp"), &data[..data.len() / 3]).unwrap();
    let t = Tpm::open_with(Some(&path), Some(&key)).unwrap();
    assert_eq!(t.entity_name(0x8100_0001), srk_name);
    assert_eq!(t.state.sps, sps);
    drop(t);

    // Without the key, or with another one, nothing opens and nothing changes.
    let data = std::fs::read(&path).unwrap();
    assert!(Tpm::open(Some(&path)).is_err());
    assert!(Tpm::open_with(Some(&path), Some(&StateKey::generate([7; 16]))).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), data);
    std::fs::remove_dir_all(dir).unwrap();
}

fn hex_text(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sealed_boxes() {
    let key = StateKey::generate([1; 16]);
    let a = key.seal(Purpose::State, b"secret");
    assert_ne!(a, key.seal(Purpose::State, b"secret"), "a fresh nonce every time");
    assert_eq!(&key.open(Purpose::State, &a).unwrap()[..], b"secret");
    assert!(key.open(Purpose::Volatile, &a).is_err(), "the purpose is authenticated");
    for i in 0..a.len() {
        // Every byte matters (or, in the white space, changes nothing).
        let mut t = a.clone();
        t[i] ^= 1;
        if let Ok(p) = key.open(Purpose::State, &t) {
            assert_eq!(&p[..], b"secret");
        }
        assert!(key.open(Purpose::State, &a[..i]).is_err());
    }
    let line = key.to_line();
    assert_eq!(StateKey::from_line(&line).unwrap().secret(), key.secret());
    assert!(StateKey::from_line(&line[..line.len() - 2]).is_err());
    assert!(!format!("{key:?}").contains(&hex_text(&key.secret()[..])));
    let newer = String::from_utf8(a).unwrap().replace("\"version\": 1", "\"version\": 2");
    assert!(format!("{:#}", key.open(Purpose::State, newer.as_bytes()).unwrap_err()).contains("newer"));
}

/// Commands on NV indices accept any handle that exists in the handle area
/// (a PCR, a hierarchy); only a defined index may reach the NV code.
#[test]
fn nv_commands_refuse_handles_that_are_not_indices() {
    let mut t = started();
    // 0x00000006 is a PCR handle: it exists, but is no NV index.
    for (code, handles, auth) in [
        (0x169u32, vec![6], false),
        (0x122, vec![RH_OWNER, 6], true),
        (0x13B, vec![6], true),
        (0x14E, vec![RH_OWNER, 6], true),
        (0x137, vec![RH_OWNER, 6], true),
        (0x138, vec![RH_OWNER, 6], true),
    ] {
        let resp = t.execute(&cmd(code, &handles, auth, &[0, 0, 0, 0]), 0);
        assert_ne!(rc_of(&resp), 0, "command {code:#x}");
    }
}
