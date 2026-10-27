//! Cryptographic building blocks of TPM 2.0 (Part 1, 11.4): hashes, HMAC,
//! the key derivation functions KDFa/KDFe and AES-CFB parameter encryption.

use aes::cipher::{AsyncStreamCipher, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const ALG_SHA1: u16 = 0x0004;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_SHA384: u16 = 0x000C;
pub const ALG_SHA512: u16 = 0x000D;

pub fn digest_size(alg: u16) -> Option<usize> {
    Some(match alg {
        ALG_SHA1 => 20,
        ALG_SHA256 => 32,
        ALG_SHA384 => 48,
        ALG_SHA512 => 64,
        _ => return None,
    })
}

/// Hash of the concatenation of `parts`.
pub fn hash(alg: u16, parts: &[&[u8]]) -> Option<Vec<u8>> {
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = D::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().to_vec()
    }
    Some(match alg {
        ALG_SHA1 => run::<Sha1>(parts),
        ALG_SHA256 => run::<Sha256>(parts),
        ALG_SHA384 => run::<Sha384>(parts),
        ALG_SHA512 => run::<Sha512>(parts),
        _ => return None,
    })
}

/// HMAC over the concatenation of `parts`.
pub fn hmac(alg: u16, key: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
    macro_rules! run {
        ($d:ty) => {{
            let mut m = <Hmac<$d> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }};
    }
    Some(match alg {
        ALG_SHA1 => run!(Sha1),
        ALG_SHA256 => run!(Sha256),
        ALG_SHA384 => run!(Sha384),
        ALG_SHA512 => run!(Sha512),
        _ => return None,
    })
}

/// Label with its terminating zero byte.
fn label_bytes(label: &str) -> Vec<u8> {
    let mut l = label.as_bytes().to_vec();
    l.push(0);
    l
}

/// KDFa (SP800-108 counter mode with HMAC), `bits` output bits.
pub fn kdfa(alg: u16, key: &[u8], label: &str, context_u: &[u8], context_v: &[u8], bits: u32) -> Vec<u8> {
    let label = label_bytes(label);
    let len = bits.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(len + 64);
    let mut counter = 1u32;
    while out.len() < len {
        out.extend(
            hmac(alg, key, &[&counter.to_be_bytes(), &label, context_u, context_v, &bits.to_be_bytes()])
                .expect("supported hash"),
        );
        counter += 1;
    }
    out.truncate(len);
    out
}

/// KDFe (SP800-56A concatenation KDF) for ECDH-derived secrets.
pub fn kdfe(alg: u16, z: &[u8], label: &str, party_u: &[u8], party_v: &[u8], bits: u32) -> Vec<u8> {
    let label = label_bytes(label);
    let len = bits.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(len + 64);
    let mut counter = 1u32;
    while out.len() < len {
        out.extend(hash(alg, &[&counter.to_be_bytes(), z, &label, party_u, party_v]).expect("supported hash"));
        counter += 1;
    }
    out.truncate(len);
    out
}

type Aes128CfbEnc = cfb_mode::Encryptor<aes::Aes128>;
type Aes128CfbDec = cfb_mode::Decryptor<aes::Aes128>;
type Aes256CfbEnc = cfb_mode::Encryptor<aes::Aes256>;
type Aes256CfbDec = cfb_mode::Decryptor<aes::Aes256>;

/// AES-CFB with a 128- or 256-bit key.
pub fn aes_cfb(key: &[u8], iv: &[u8], data: &mut [u8], encrypt: bool) {
    match (key.len(), encrypt) {
        (16, true) => Aes128CfbEnc::new(key.into(), iv.into()).encrypt(data),
        (16, false) => Aes128CfbDec::new(key.into(), iv.into()).decrypt(data),
        (32, true) => Aes256CfbEnc::new(key.into(), iv.into()).encrypt(data),
        (32, false) => Aes256CfbDec::new(key.into(), iv.into()).decrypt(data),
        _ => panic!("AES key of {} bytes", key.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdfa_length_and_determinism() {
        let a = kdfa(ALG_SHA256, b"key", "ATH", b"u", b"v", 256 + 128);
        assert_eq!(a.len(), 48);
        assert_eq!(a, kdfa(ALG_SHA256, b"key", "ATH", b"u", b"v", 384));
        // First block: HMAC(key, 00000001 || "ATH\0" || u || v || 00000180)
        let first = hmac(ALG_SHA256, b"key", &[&[0, 0, 0, 1], b"ATH\0", b"u", b"v", &[0, 0, 1, 0x80]]).unwrap();
        assert_eq!(&a[..32], &first[..]);
    }

    #[test]
    fn cfb_roundtrip() {
        let mut data = b"parameter encryption, 37 bytes long".to_vec();
        let orig = data.clone();
        aes_cfb(&[7; 16], &[9; 16], &mut data, true);
        assert_ne!(data, orig);
        aes_cfb(&[7; 16], &[9; 16], &mut data, false);
        assert_eq!(data, orig);
    }
}
