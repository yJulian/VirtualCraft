//! Objects: public areas (TPMT_PUBLIC), sensitive areas, key generation,
//! names, the storage wrapping of child objects and the asymmetric
//! operations (signatures, RSA encryption, secret exchange).

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, Pss, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use crate::crypto::{self, digest_size, kdfa, ALG_SHA1, ALG_SHA256, ALG_SHA384, ALG_SHA512};
use crate::rc::{self, Rc};
use crate::wire::{Reader, Writer};

pub const ALG_RSA: u16 = 0x0001;
pub const ALG_HMAC: u16 = 0x0005;
pub const ALG_AES: u16 = 0x0006;
pub const ALG_KEYEDHASH: u16 = 0x0008;
pub const ALG_XOR: u16 = 0x000A;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_RSASSA: u16 = 0x0014;
pub const ALG_RSAES: u16 = 0x0015;
pub const ALG_RSAPSS: u16 = 0x0016;
pub const ALG_OAEP: u16 = 0x0017;
pub const ALG_ECDSA: u16 = 0x0018;
pub const ALG_ECDH: u16 = 0x0019;
pub const ALG_ECDAA: u16 = 0x001A;
pub const ALG_ECC: u16 = 0x0023;
pub const ALG_SYMCIPHER: u16 = 0x0025;
pub const ALG_CFB: u16 = 0x0043;
pub const ECC_NIST_P256: u16 = 0x0003;

/// TPMA_OBJECT bits.
pub const ATTR_FIXED_TPM: u32 = 1 << 1;
pub const ATTR_ST_CLEAR: u32 = 1 << 2;
pub const ATTR_FIXED_PARENT: u32 = 1 << 4;
pub const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
pub const ATTR_USER_WITH_AUTH: u32 = 1 << 6;
pub const ATTR_ADMIN_WITH_POLICY: u32 = 1 << 7;
pub const ATTR_ENCRYPTED_DUPLICATION: u32 = 1 << 11;
pub const ATTR_RESTRICTED: u32 = 1 << 16;
pub const ATTR_DECRYPT: u32 = 1 << 17;
pub const ATTR_SIGN: u32 = 1 << 18;
const ATTR_RESERVED: u32 = 0xFFF0_F309;

/// A signing, encryption or keyed-hash scheme.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Scheme {
    pub alg: u16,
    pub hash: u16,
}

impl Scheme {
    pub const NULL: Scheme = Scheme { alg: ALG_NULL, hash: ALG_NULL };

    /// TPMT_*_SCHEME: the algorithm and, except for NULL and RSAES, a hash.
    pub fn read(r: &mut Reader) -> Result<Scheme, Rc> {
        let alg = r.u16()?;
        if alg == ALG_NULL || alg == ALG_RSAES {
            return Ok(Scheme { alg, hash: ALG_NULL });
        }
        let hash = r.u16()?;
        if digest_size(hash).is_none() {
            return Err(rc::param(rc::HASH, r.param));
        }
        if alg == ALG_ECDAA {
            r.u16()?; // count
        }
        Ok(Scheme { alg, hash })
    }

    /// The scheme of an operation: the key's, unless that is NULL; a scheme
    /// passed with the command must then match it.
    pub fn resolve(key: Scheme, given: Scheme, n: u32) -> Result<Scheme, Rc> {
        if key.alg == ALG_NULL {
            Ok(given)
        } else if given.alg == ALG_NULL || given == key {
            Ok(key)
        } else {
            Err(rc::param(rc::SCHEME, n))
        }
    }
}

/// A symmetric algorithm definition (AES only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SymDef {
    pub bits: u16,
    pub mode: u16,
}

/// TPMT_SYM_DEF_OBJECT.
pub fn read_sym(r: &mut Reader) -> Result<Option<SymDef>, Rc> {
    match r.u16()? {
        ALG_NULL => Ok(None),
        ALG_AES => {
            let bits = r.u16()?;
            let mode = r.u16()?;
            if bits != 128 && bits != 256 {
                return Err(rc::param(rc::KEY_SIZE, r.param));
            }
            if !(0x0040..=0x0044).contains(&mode) {
                return Err(rc::param(rc::MODE, r.param));
            }
            Ok(Some(SymDef { bits, mode }))
        }
        _ => Err(rc::param(rc::SYMMETRIC, r.param)),
    }
}

/// A parsed TPMT_PUBLIC.
#[derive(Clone)]
pub struct Public {
    pub kind: u16,
    pub name_alg: u16,
    pub attributes: u32,
    pub auth_policy: Vec<u8>,
    pub sym: Option<SymDef>,
    pub scheme: Scheme,
    pub rsa_bits: u16,
    pub exponent: u32,
    /// RSA modulus, ECC x coordinate, or the digest of keyed-hash and
    /// symmetric objects.
    pub unique: Vec<u8>,
    /// ECC y coordinate.
    pub unique_y: Vec<u8>,
    unique_offset: usize,
    /// The marshaled structure.
    pub bytes: Vec<u8>,
}

/// Parses a TPMT_PUBLIC (errors refer to parameter 2, where it sits in
/// `Create`, `CreatePrimary`, `Load` and `LoadExternal`).
pub fn parse_public(data: &[u8]) -> Result<Public, Rc> {
    let mut r = Reader::new(data);
    r.param = 2;
    let kind = r.u16()?;
    let name_alg = r.u16()?;
    if digest_size(name_alg).is_none() {
        return Err(rc::param(rc::HASH, 2));
    }
    let attributes = r.u32()?;
    let auth_policy = r.tpm2b(64)?.to_vec();
    let mut p = Public {
        kind,
        name_alg,
        attributes,
        auth_policy,
        sym: None,
        scheme: Scheme::NULL,
        rsa_bits: 0,
        exponent: 0,
        unique: Vec::new(),
        unique_y: Vec::new(),
        unique_offset: 0,
        bytes: Vec::new(),
    };
    match kind {
        ALG_RSA => {
            p.sym = read_sym(&mut r)?;
            p.scheme = Scheme::read(&mut r)?;
            p.rsa_bits = r.u16()?;
            p.exponent = r.u32()?;
            if ![1024, 2048, 3072].contains(&p.rsa_bits) {
                return Err(rc::param(rc::KEY_SIZE, 2));
            }
            p.unique_offset = r.position();
            p.unique = r.tpm2b(512)?.to_vec();
        }
        ALG_ECC => {
            p.sym = read_sym(&mut r)?;
            p.scheme = Scheme::read(&mut r)?;
            if r.u16()? != ECC_NIST_P256 {
                return Err(rc::param(rc::CURVE, 2));
            }
            if Scheme::read(&mut r)?.alg != ALG_NULL {
                return Err(rc::param(rc::KDF, 2));
            }
            p.unique_offset = r.position();
            p.unique = r.tpm2b(66)?.to_vec();
            p.unique_y = r.tpm2b(66)?.to_vec();
        }
        ALG_KEYEDHASH => {
            p.scheme = match r.u16()? {
                ALG_NULL => Scheme::NULL,
                alg @ (ALG_HMAC | ALG_XOR) => {
                    let hash = r.u16()?;
                    if digest_size(hash).is_none() {
                        return Err(rc::param(rc::HASH, 2));
                    }
                    if alg == ALG_XOR {
                        r.u16()?; // KDF
                    }
                    Scheme { alg, hash }
                }
                _ => return Err(rc::param(rc::SCHEME, 2)),
            };
            p.unique_offset = r.position();
            p.unique = r.tpm2b(64)?.to_vec();
        }
        ALG_SYMCIPHER => {
            p.sym = Some(read_sym(&mut r)?.ok_or(rc::param(rc::SYMMETRIC, 2))?);
            p.unique_offset = r.position();
            p.unique = r.tpm2b(64)?.to_vec();
        }
        _ => return Err(rc::param(rc::TYPE, 2)),
    }
    if r.remaining() != 0 {
        return Err(rc::param(rc::SIZE, 2));
    }
    p.bytes = data.to_vec();
    Ok(p)
}

impl Public {
    pub fn has(&self, attr: u32) -> bool {
        self.attributes & attr != 0
    }

    /// A parent for `Create`/`Load`: a restricted asymmetric decryption key
    /// with a symmetric algorithm for wrapping its children.
    pub fn is_storage_parent(&self) -> bool {
        matches!(self.kind, ALG_RSA | ALG_ECC)
            && self.has(ATTR_RESTRICTED)
            && self.has(ATTR_DECRYPT)
            && !self.has(ATTR_SIGN)
            && self.sym.is_some()
    }

    /// Sealed data: a keyed-hash object that neither signs nor decrypts.
    pub fn is_sealed_data(&self) -> bool {
        self.kind == ALG_KEYEDHASH && !self.has(ATTR_SIGN) && !self.has(ATTR_DECRYPT)
    }

    fn set_unique(&mut self, unique: Vec<u8>, unique_y: Vec<u8>) {
        let mut w = Writer::default();
        w.bytes(&self.bytes[..self.unique_offset]).tpm2b(&unique);
        if self.kind == ALG_ECC {
            w.tpm2b(&unique_y);
        }
        self.bytes = w.buf;
        self.unique = unique;
        self.unique_y = unique_y;
    }

    fn rsa_exponent(&self) -> BigUint {
        BigUint::from(if self.exponent == 0 { 65537 } else { self.exponent })
    }

    /// The consistency rules (Part 1, 27–28) for the template of a new
    /// object; `data` is the sensitive data supplied by the caller.
    pub fn check_template(&self, data: &[u8]) -> Result<(), Rc> {
        let attributes = Err(rc::param(rc::ATTRIBUTES, 2));
        let (sign, decrypt, restricted) = (self.has(ATTR_SIGN), self.has(ATTR_DECRYPT), self.has(ATTR_RESTRICTED));
        if self.attributes & ATTR_RESERVED != 0
            || (self.has(ATTR_FIXED_TPM) && !self.has(ATTR_FIXED_PARENT))
            || (restricted && sign && decrypt)
        {
            return attributes;
        }
        let ds = digest_size(self.name_alg).expect("checked name alg");
        if !self.auth_policy.is_empty() && self.auth_policy.len() != ds {
            return Err(rc::param(rc::SIZE, 2));
        }
        let scheme_err = Err(rc::param(rc::SCHEME, 2));
        match self.kind {
            ALG_RSA | ALG_ECC => {
                if !data.is_empty() {
                    return Err(rc::param(rc::VALUE, 1));
                }
                if !self.has(ATTR_SENSITIVE_DATA_ORIGIN) {
                    return attributes;
                }
                if restricted && decrypt {
                    if !matches!(self.sym, Some(SymDef { mode: ALG_CFB, .. })) {
                        return Err(rc::param(rc::SYMMETRIC, 2));
                    }
                } else if self.sym.is_some() {
                    return Err(rc::param(rc::SYMMETRIC, 2));
                }
                let fits = match (self.kind, self.scheme.alg) {
                    (_, ALG_NULL) => !(restricted && sign),
                    (ALG_RSA, ALG_RSASSA | ALG_RSAPSS) | (ALG_ECC, ALG_ECDSA) => sign && !decrypt,
                    (ALG_RSA, ALG_RSAES | ALG_OAEP) | (ALG_ECC, ALG_ECDH) => decrypt && !sign && !restricted,
                    _ => false,
                };
                if !fits {
                    return scheme_err;
                }
            }
            ALG_KEYEDHASH => {
                if decrypt || restricted {
                    return attributes; // derivation and XOR keys are not supported
                }
                if sign {
                    if self.scheme.alg == ALG_XOR {
                        return scheme_err;
                    }
                } else if self.scheme.alg != ALG_NULL {
                    return scheme_err;
                }
                // Sealed data always comes from the caller; an HMAC key
                // either from the caller or from the TPM.
                if self.has(ATTR_SENSITIVE_DATA_ORIGIN) && (!sign || !data.is_empty()) {
                    return attributes;
                }
                if data.len() > 128 {
                    return Err(rc::param(rc::SIZE, 1));
                }
            }
            ALG_SYMCIPHER => {
                if sign || restricted {
                    return attributes;
                }
                let len = self.sym.expect("symcipher has a sym def").bits as usize / 8;
                if self.has(ATTR_SENSITIVE_DATA_ORIGIN) {
                    if !data.is_empty() {
                        return attributes;
                    }
                } else if data.len() != len {
                    return Err(rc::param(rc::SIZE, 1));
                }
            }
            _ => return Err(rc::param(rc::TYPE, 2)),
        }
        Ok(())
    }
}

/// A TPMT_SENSITIVE: authorization value, seed (for parents and the
/// obfuscation of keyed-hash/symmetric objects) and the secret itself
/// (RSA prime p, ECC private scalar, sealed data or symmetric key).
#[derive(Clone)]
pub struct Sensitive {
    pub auth: Vec<u8>,
    pub seed: Vec<u8>,
    pub secret: Vec<u8>,
}

impl Sensitive {
    pub fn marshal(&self, kind: u16) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(kind).tpm2b(&self.auth).tpm2b(&self.seed).tpm2b(&self.secret);
        w.buf
    }

    pub fn parse(data: &[u8], kind: u16) -> Option<Sensitive> {
        let mut r = Reader::new(data);
        if r.u16().ok()? != kind {
            return None;
        }
        let s =
            Sensitive { auth: r.tpm2b(64).ok()?.to_vec(), seed: r.tpm2b(64).ok()?.to_vec(), secret: r.tpm2b(512).ok()?.to_vec() };
        (r.remaining() == 0).then_some(s)
    }
}

/// A random generator seeded from the system (for ordinary objects).
pub fn system_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("system random generator");
    ChaCha20Rng::from_seed(seed)
}

/// A random generator whose output depends only on `seed` (for primary
/// objects, which must come out the same every time).
pub fn seeded_rng(seed: &[u8]) -> ChaCha20Rng {
    let mut s = [0u8; 32];
    s.copy_from_slice(&seed[..32]);
    ChaCha20Rng::from_seed(s)
}

fn fill(rng: &mut ChaCha20Rng, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rng.fill_bytes(&mut b);
    b
}

/// Generates the secret parts of a new object (with an empty authValue)
/// and fills in the unique field of its public area.
pub fn generate(public: &mut Public, data: &[u8], rng: &mut ChaCha20Rng) -> Result<Sensitive, Rc> {
    let ds = digest_size(public.name_alg).expect("checked name alg");
    let seed = if public.is_storage_parent() || matches!(public.kind, ALG_KEYEDHASH | ALG_SYMCIPHER) {
        fill(rng, ds)
    } else {
        Vec::new()
    };
    let secret = match public.kind {
        ALG_RSA => {
            let key = RsaPrivateKey::new_with_exp(rng, public.rsa_bits as usize, &public.rsa_exponent())
                .map_err(|_| rc::param(rc::KEY_SIZE, 2))?;
            public.set_unique(key.n().to_bytes_be(), Vec::new());
            key.primes()[0].to_bytes_be()
        }
        ALG_ECC => {
            let sk = SecretKey::random(rng);
            let (x, y) = point(&sk.public_key());
            public.set_unique(x, y);
            sk.to_bytes().to_vec()
        }
        _ => {
            let secret = if !public.has(ATTR_SENSITIVE_DATA_ORIGIN) {
                data.to_vec()
            } else if let Some(sym) = public.sym {
                fill(rng, sym.bits as usize / 8)
            } else {
                fill(rng, digest_size(public.scheme.hash).unwrap_or(ds))
            };
            public.set_unique(crypto::hash(public.name_alg, &[&seed, &secret]).expect("name alg"), Vec::new());
            secret
        }
    };
    Ok(Sensitive { auth: Vec::new(), seed, secret })
}

/// Name of an object: nameAlg || H_nameAlg(TPMT_PUBLIC).
pub fn name(name_alg: u16, public: &[u8]) -> Vec<u8> {
    let mut n = name_alg.to_be_bytes().to_vec();
    n.extend(crypto::hash(name_alg, &[public]).expect("name alg"));
    n
}

/// Qualified name of an object with `name` below a parent with qualified
/// name `parent` (a hierarchy's is its handle).
pub fn qualified_name(name_alg: u16, parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut q = name_alg.to_be_bytes().to_vec();
    q.extend(crypto::hash(name_alg, &[parent, name]).expect("name alg"));
    q
}

/// Integrity-protected, encrypted blob (Part 1, 22–24): `data` as a
/// TPM2B, AES-CFB encrypted with a key derived from `seed` and `name`,
/// preceded by an HMAC over the ciphertext and `name`. Used for the
/// private area of objects below a parent and for credentials.
pub fn protect(name_alg: u16, seed: &[u8], sym_bits: u16, name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut enc = Writer::default();
    enc.tpm2b(data);
    outer_wrap(name_alg, seed, sym_bits, name, enc.buf)
}

/// Reverses [`protect`]; `None` if the integrity check fails.
pub fn unprotect(name_alg: u16, seed: &[u8], sym_bits: u16, name: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let plain = outer_unwrap(name_alg, seed, sym_bits, name, blob)?;
    let mut d = Reader::new(&plain);
    let data = d.tpm2b(plain.len()).ok()?.to_vec();
    (d.remaining() == 0).then_some(data)
}

/// The outer wrapper of [`protect`] around already marshaled bytes (for
/// duplicates, whose contents may be an inner-wrapped blob).
pub fn outer_wrap(name_alg: u16, seed: &[u8], sym_bits: u16, name: &[u8], mut enc: Vec<u8>) -> Vec<u8> {
    let key = kdfa(name_alg, seed, "STORAGE", name, &[], sym_bits as u32);
    crypto::aes_cfb(&key, &[0; 16], &mut enc, true);
    let ds = digest_size(name_alg).expect("name alg") as u32;
    let hmac_key = kdfa(name_alg, seed, "INTEGRITY", &[], &[], ds * 8);
    let integrity = crypto::hmac(name_alg, &hmac_key, &[&enc, name]).expect("name alg");
    let mut w = Writer::default();
    w.tpm2b(&integrity).bytes(&enc);
    w.buf
}

pub fn outer_unwrap(name_alg: u16, seed: &[u8], sym_bits: u16, name: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(blob);
    let integrity = r.tpm2b(64).ok()?;
    let enc = &blob[r.position()..];
    let ds = digest_size(name_alg)? as u32;
    let hmac_key = kdfa(name_alg, seed, "INTEGRITY", &[], &[], ds * 8);
    if crypto::hmac(name_alg, &hmac_key, &[enc, name])? != integrity {
        return None;
    }
    let mut plain = enc.to_vec();
    let key = kdfa(name_alg, seed, "STORAGE", name, &[], sym_bits as u32);
    crypto::aes_cfb(&key, &[0; 16], &mut plain, false);
    Some(plain)
}

/// Inner wrapper of a duplicate (Part 1, 23.3.2.3): H_nameAlg(sensitive ||
/// name) as a TPM2B, then the TPM2B_SENSITIVE, all AES-CFB encrypted with
/// `key` (zero IV).
pub fn inner_wrap(name_alg: u16, key: &[u8], name: &[u8], sensitive: &[u8]) -> Vec<u8> {
    let integrity = crypto::hash(name_alg, &[sensitive, name]).expect("name alg");
    let mut w = Writer::default();
    w.tpm2b(&integrity).bytes(sensitive);
    crypto::aes_cfb(key, &[0; 16], &mut w.buf, true);
    w.buf
}

/// Reverses [`inner_wrap`]: the TPM2B_SENSITIVE, or `None` if the
/// integrity check fails.
pub fn inner_unwrap(name_alg: u16, key: &[u8], name: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    let mut plain = blob.to_vec();
    crypto::aes_cfb(key, &[0; 16], &mut plain, false);
    let mut r = Reader::new(&plain);
    let integrity = r.tpm2b(64).ok()?.to_vec();
    let sensitive = &plain[r.position()..];
    (crypto::hash(name_alg, &[sensitive, name])? == integrity).then(|| sensitive.to_vec())
}

#[derive(Clone)]
pub enum Key {
    Rsa(RsaPublicKey, Option<Box<RsaPrivateKey>>),
    Ecc(PublicKey, Option<SecretKey>),
    /// Keyed-hash and symmetric objects (the secret is in the sensitive area).
    Bits,
}

/// A loaded object.
#[derive(Clone)]
pub struct Object {
    pub public: Public,
    pub name: Vec<u8>,
    pub qualified_name: Vec<u8>,
    pub hierarchy: u32,
    /// `None` for public-only objects (`LoadExternal`).
    pub sensitive: Option<Sensitive>,
    pub key: Key,
}

fn pad32(v: &[u8]) -> Option<[u8; 32]> {
    if v.len() > 32 {
        return None;
    }
    let mut b = [0u8; 32];
    b[32 - v.len()..].copy_from_slice(v);
    Some(b)
}

fn point(pk: &PublicKey) -> (Vec<u8>, Vec<u8>) {
    let p = pk.to_encoded_point(false);
    (p.x().expect("affine").to_vec(), p.y().expect("affine").to_vec())
}

fn ecc_public(x: &[u8], y: &[u8]) -> Option<PublicKey> {
    let p = EncodedPoint::from_affine_coordinates(&pad32(x)?.into(), &pad32(y)?.into(), false);
    Option::from(PublicKey::from_encoded_point(&p))
}

fn ecdh(sk: &SecretKey, peer: &PublicKey) -> Vec<u8> {
    p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine()).raw_secret_bytes().to_vec()
}

fn oaep(hash: u16, label: &str) -> Option<Oaep> {
    Some(match hash {
        ALG_SHA1 => Oaep::new_with_label::<Sha1, _>(label),
        ALG_SHA256 => Oaep::new_with_label::<Sha256, _>(label),
        ALG_SHA384 => Oaep::new_with_label::<Sha384, _>(label),
        ALG_SHA512 => Oaep::new_with_label::<Sha512, _>(label),
        _ => return None,
    })
}

fn pkcs1v15_sign(hash: u16) -> Option<Pkcs1v15Sign> {
    Some(match hash {
        ALG_SHA1 => Pkcs1v15Sign::new::<Sha1>(),
        ALG_SHA256 => Pkcs1v15Sign::new::<Sha256>(),
        ALG_SHA384 => Pkcs1v15Sign::new::<Sha384>(),
        ALG_SHA512 => Pkcs1v15Sign::new::<Sha512>(),
        _ => return None,
    })
}

fn pss(hash: u16, salt: usize) -> Option<Pss> {
    Some(match hash {
        ALG_SHA1 => Pss::new_with_salt::<Sha1>(salt),
        ALG_SHA256 => Pss::new_with_salt::<Sha256>(salt),
        ALG_SHA384 => Pss::new_with_salt::<Sha384>(salt),
        ALG_SHA512 => Pss::new_with_salt::<Sha512>(salt),
        _ => return None,
    })
}

/// Left-pads `v` with zeros to `len` bytes.
fn pad_to(v: Vec<u8>, len: usize) -> Vec<u8> {
    if v.len() >= len {
        return v;
    }
    let mut out = vec![0u8; len - v.len()];
    out.extend(v);
    out
}

impl Object {
    /// Builds an object from its public area and (unless public-only) its
    /// sensitive area, checking that the two belong together.
    pub fn new(public: Public, sensitive: Option<Sensitive>, hierarchy: u32, parent_qn: &[u8]) -> Result<Object, Rc> {
        let binding = rc::param(rc::BINDING, 1);
        let ds = digest_size(public.name_alg).expect("checked name alg");
        if sensitive.as_ref().is_some_and(|s| s.auth.len() > ds) {
            return Err(rc::param(rc::SIZE, 1));
        }
        let key = match public.kind {
            ALG_RSA => {
                let n = BigUint::from_bytes_be(&public.unique);
                if n.bits() != public.rsa_bits as usize {
                    return Err(rc::param(rc::KEY, 2));
                }
                let e = public.rsa_exponent();
                let pk = RsaPublicKey::new(n.clone(), e.clone()).map_err(|_| rc::param(rc::KEY, 2))?;
                let sk = match &sensitive {
                    None => None,
                    Some(s) => {
                        let p = BigUint::from_bytes_be(&s.secret);
                        if p.bits() < 2 || (&n % &p).bits() != 0 {
                            return Err(binding);
                        }
                        let q = &n / &p;
                        Some(Box::new(RsaPrivateKey::from_p_q(p, q, e).map_err(|_| binding)?))
                    }
                };
                Key::Rsa(pk, sk)
            }
            ALG_ECC => {
                let pk = ecc_public(&public.unique, &public.unique_y).ok_or(rc::param(rc::ECC_POINT, 2))?;
                let sk = match &sensitive {
                    None => None,
                    Some(s) => {
                        let sk = SecretKey::from_slice(&pad32(&s.secret).ok_or(binding)?).map_err(|_| binding)?;
                        if sk.public_key() != pk {
                            return Err(binding);
                        }
                        Some(sk)
                    }
                };
                Key::Ecc(pk, sk)
            }
            _ => {
                if let Some(s) = &sensitive {
                    let expected = crypto::hash(public.name_alg, &[&s.seed, &s.secret]).expect("name alg");
                    if expected != public.unique || public.sym.is_some_and(|sym| s.secret.len() != sym.bits as usize / 8) {
                        return Err(binding);
                    }
                }
                Key::Bits
            }
        };
        let name = name(public.name_alg, &public.bytes);
        Ok(Object { qualified_name: qualified_name(public.name_alg, parent_qn, &name), name, public, hierarchy, sensitive, key })
    }

    pub fn attributes(&self) -> u32 {
        self.public.attributes
    }

    pub fn name_alg(&self) -> u16 {
        self.public.name_alg
    }

    pub fn auth(&self) -> &[u8] {
        self.sensitive.as_ref().map_or(&[], |s| &s.auth)
    }

    /// Serialization for context blobs and persistent objects.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.tpm2b(&self.public.bytes).u32(self.hierarchy).tpm2b(&self.qualified_name);
        match &self.sensitive {
            Some(s) => w.u8(1).tpm2b(&s.marshal(self.public.kind)),
            None => w.u8(0),
        };
        w.buf
    }

    pub fn from_bytes(data: &[u8]) -> Option<Object> {
        let mut r = Reader::new(data);
        let public = parse_public(r.tpm2b(4096).ok()?).ok()?;
        let hierarchy = r.u32().ok()?;
        let qualified_name = r.tpm2b(66).ok()?.to_vec();
        let sensitive = match r.u8().ok()? {
            0 => None,
            _ => Some(Sensitive::parse(r.tpm2b(4096).ok()?, public.kind)?),
        };
        let mut obj = Object::new(public, sensitive, hierarchy, &[]).ok()?;
        obj.qualified_name = qualified_name;
        Some(obj)
    }

    /// Wraps the sensitive area of a child (with `name`) for storage
    /// outside the TPM; `self` must be a storage parent.
    pub fn wrap(&self, name: &[u8], sensitive: &[u8]) -> Vec<u8> {
        let seed = &self.sensitive.as_ref().expect("parent has a sensitive area").seed;
        protect(self.name_alg(), seed, self.public.sym.expect("storage parent").bits, name, sensitive)
    }

    pub fn unwrap(&self, name: &[u8], private: &[u8]) -> Option<Vec<u8>> {
        let seed = &self.sensitive.as_ref()?.seed;
        unprotect(self.name_alg(), seed, self.public.sym?.bits, name, private)
    }

    /// Recovers a seed sent to this key (Part 1, B.10.4 / C.6.4): RSA-OAEP
    /// with `label`, or an ephemeral ECC point combined via ECDH and KDFe.
    pub fn decrypt_secret(&self, label: &str, secret: &[u8]) -> Option<Vec<u8>> {
        let bits = digest_size(self.name_alg())? as u32 * 8;
        match &self.key {
            Key::Rsa(_, Some(sk)) => sk.decrypt(oaep(self.name_alg(), &format!("{label}\0"))?, secret).ok(),
            Key::Ecc(pk, Some(sk)) => {
                let mut r = Reader::new(secret);
                let x = r.tpm2b(66).ok()?;
                let y = r.tpm2b(66).ok()?;
                let z = ecdh(sk, &ecc_public(x, y)?);
                Some(crypto::kdfe(self.name_alg(), &z, label, x, &point(pk).0, bits))
            }
            _ => None,
        }
    }

    /// Creates a seed for this key and its encrypted form (the inverse of
    /// [`Object::decrypt_secret`]).
    pub fn encrypt_secret(&self, label: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let ds = digest_size(self.name_alg())?;
        let mut rng = system_rng();
        match &self.key {
            Key::Rsa(pk, _) => {
                let seed = fill(&mut rng, ds);
                let enc = pk.encrypt(&mut rng, oaep(self.name_alg(), &format!("{label}\0"))?, &seed).ok()?;
                Some((seed, enc))
            }
            Key::Ecc(pk, _) => {
                let eph = SecretKey::random(&mut rng);
                let z = ecdh(&eph, pk);
                let (ex, ey) = point(&eph.public_key());
                let seed = crypto::kdfe(self.name_alg(), &z, label, &ex, &point(pk).0, ds as u32 * 8);
                let mut w = Writer::default();
                w.tpm2b(&ex).tpm2b(&ey);
                Some((seed, w.buf))
            }
            Key::Bits => None,
        }
    }

    /// Signs `digest` and returns the marshaled TPMT_SIGNATURE.
    pub fn sign(&self, scheme: Scheme, digest: &[u8]) -> Result<Vec<u8>, Rc> {
        let ds = digest_size(scheme.hash).ok_or(rc::param(rc::SCHEME, 2))?;
        if digest.len() != ds {
            return Err(rc::param(rc::SIZE, 1));
        }
        let mut w = Writer::default();
        w.u16(scheme.alg).u16(scheme.hash);
        match (&self.key, scheme.alg) {
            (Key::Rsa(_, Some(sk)), ALG_RSASSA) => {
                let sig = sk.sign(pkcs1v15_sign(scheme.hash).expect("hash"), digest).map_err(|_| rc::param(rc::VALUE, 1))?;
                w.tpm2b(&sig);
            }
            (Key::Rsa(_, Some(sk)), ALG_RSAPSS) => {
                let salt = ds.min(sk.size() - ds - 2);
                let sig = sk
                    .sign_with_rng(&mut system_rng(), pss(scheme.hash, salt).expect("hash"), digest)
                    .map_err(|_| rc::param(rc::VALUE, 1))?;
                w.tpm2b(&sig);
            }
            (Key::Ecc(_, Some(sk)), ALG_ECDSA) => {
                let signer = p256::ecdsa::SigningKey::from(sk.clone());
                let sig: p256::ecdsa::Signature = signer.sign_prehash(digest).map_err(|_| rc::param(rc::VALUE, 1))?;
                let (r, s) = sig.split_bytes();
                w.tpm2b(&r).tpm2b(&s);
            }
            (_, ALG_RSASSA | ALG_RSAPSS | ALG_ECDSA) if self.sensitive.is_none() => return Err(rc::handle(rc::KEY, 1)),
            _ => return Err(rc::param(rc::SCHEME, 2)),
        }
        Ok(w.buf)
    }

    /// Checks a TPMT_SIGNATURE (read from `r`) over `digest`.
    pub fn verify(&self, digest: &[u8], r: &mut Reader) -> Result<(), Rc> {
        let bad = rc::param(rc::SIGNATURE, 2);
        let alg = r.u16()?;
        if alg == ALG_NULL {
            return Err(rc::param(rc::SCHEME, 2));
        }
        let hash = r.u16()?;
        if digest_size(hash) != Some(digest.len()) {
            return Err(rc::param(rc::SCHEME, 2));
        }
        match (&self.key, alg) {
            (Key::Rsa(pk, _), ALG_RSASSA | ALG_RSAPSS) => {
                let sig = r.tpm2b(512)?;
                let ok = if alg == ALG_RSASSA {
                    pk.verify(pkcs1v15_sign(hash).expect("hash"), digest, sig).is_ok()
                } else {
                    let salt = digest.len().min(pk.size() - digest.len() - 2);
                    pk.verify(pss(hash, salt).expect("hash"), digest, sig).is_ok()
                };
                ok.then_some(()).ok_or(bad)
            }
            (Key::Ecc(pk, _), ALG_ECDSA) => {
                let sr = pad32(r.tpm2b(66)?).ok_or(bad)?;
                let ss = pad32(r.tpm2b(66)?).ok_or(bad)?;
                let sig = p256::ecdsa::Signature::from_scalars(sr, ss).map_err(|_| bad)?;
                p256::ecdsa::VerifyingKey::from(pk).verify_prehash(digest, &sig).map_err(|_| bad)
            }
            _ => Err(rc::param(rc::SCHEME, 2)),
        }
    }

    /// RSA encryption with the RSAES, OAEP or NULL (raw) scheme.
    pub fn rsa_encrypt(&self, scheme: Scheme, label: &str, msg: &[u8]) -> Result<Vec<u8>, Rc> {
        let Key::Rsa(pk, _) = &self.key else { return Err(rc::handle(rc::KEY, 1)) };
        let value = rc::param(rc::VALUE, 1);
        match scheme.alg {
            ALG_NULL => {
                let m = BigUint::from_bytes_be(msg);
                if msg.len() > pk.size() || &m >= pk.n() {
                    return Err(value);
                }
                Ok(pad_to(m.modpow(pk.e(), pk.n()).to_bytes_be(), pk.size()))
            }
            ALG_RSAES => pk.encrypt(&mut system_rng(), Pkcs1v15Encrypt, msg).map_err(|_| value),
            ALG_OAEP => {
                pk.encrypt(&mut system_rng(), oaep(scheme.hash, label).ok_or(rc::param(rc::HASH, 2))?, msg).map_err(|_| value)
            }
            _ => Err(rc::param(rc::SCHEME, 2)),
        }
    }

    pub fn rsa_decrypt(&self, scheme: Scheme, label: &str, ct: &[u8]) -> Result<Vec<u8>, Rc> {
        let Key::Rsa(_, Some(sk)) = &self.key else { return Err(rc::handle(rc::KEY, 1)) };
        let value = rc::param(rc::VALUE, 1);
        if ct.len() != sk.size() {
            return Err(rc::param(rc::SIZE, 1));
        }
        match scheme.alg {
            ALG_NULL => {
                let c = BigUint::from_bytes_be(ct);
                if &c >= sk.n() {
                    return Err(value);
                }
                Ok(pad_to(c.modpow(sk.d(), sk.n()).to_bytes_be(), sk.size()))
            }
            ALG_RSAES => sk.decrypt(Pkcs1v15Encrypt, ct).map_err(|_| value),
            ALG_OAEP => sk.decrypt(oaep(scheme.hash, label).ok_or(rc::param(rc::HASH, 2))?, ct).map_err(|_| value),
            _ => Err(rc::param(rc::SCHEME, 2)),
        }
    }
}
