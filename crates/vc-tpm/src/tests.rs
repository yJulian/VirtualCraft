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
