//! Loaded objects: public area handling, name computation and primary key
//! derivation.

use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};

use crate::crypto::{self, kdfa};
use crate::rc::{self, Rc};
use crate::wire::{Reader, Writer};

pub const ALG_ECC: u16 = 0x0023;
pub const ALG_RSA: u16 = 0x0001;
pub const ALG_AES: u16 = 0x0006;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_CFB: u16 = 0x0043;
pub const ECC_NIST_P256: u16 = 0x0003;

/// TPMA_OBJECT bits used here.
pub const ATTR_DECRYPT: u32 = 1 << 17;

#[derive(Clone)]
pub enum Key {
    EccP256(SecretKey),
}

#[derive(Clone)]
pub struct Object {
    /// Marshaled TPMT_PUBLIC.
    pub public: Vec<u8>,
    pub name_alg: u16,
    pub attributes: u32,
    pub name: Vec<u8>,
    pub hierarchy: u32,
    pub auth: Vec<u8>,
    pub key: Key,
}

impl Object {
    /// The public point of an ECC key as (x, y).
    pub fn ecc_point(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        match &self.key {
            Key::EccP256(sk) => {
                let p = sk.public_key().to_encoded_point(false);
                Some((p.x()?.to_vec(), p.y()?.to_vec()))
            }
        }
    }

    /// ECDH with the object's private key; returns the shared x coordinate.
    pub fn ecdh(&self, x: &[u8], y: &[u8]) -> Result<Vec<u8>, Rc> {
        let Key::EccP256(sk) = &self.key;
        let pad = |v: &[u8]| -> Result<[u8; 32], Rc> {
            if v.len() > 32 {
                return Err(rc::param(rc::ECC_POINT, 2));
            }
            let mut b = [0u8; 32];
            b[32 - v.len()..].copy_from_slice(v);
            Ok(b)
        };
        let point = EncodedPoint::from_affine_coordinates(&pad(x)?.into(), &pad(y)?.into(), false);
        let peer = Option::<PublicKey>::from(PublicKey::from_encoded_point(&point))
            .ok_or(rc::param(rc::ECC_POINT, 2))?;
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
        Ok(shared.raw_secret_bytes().to_vec())
    }

    /// Qualified name of an object whose parent is the hierarchy `parent`.
    pub fn qualified_name(&self) -> Vec<u8> {
        let mut q = self.name_alg.to_be_bytes().to_vec();
        q.extend(crypto::hash(self.name_alg, &[&self.hierarchy.to_be_bytes(), &self.name]).expect("name alg"));
        q
    }

    /// Serialization for context blobs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.tpm2b(&self.public).u32(self.hierarchy).tpm2b(&self.auth);
        match &self.key {
            Key::EccP256(sk) => {
                w.u8(1).tpm2b(&sk.to_bytes());
            }
        }
        w.buf
    }

    pub fn from_bytes(data: &[u8]) -> Option<Object> {
        let mut r = Reader::new(data);
        let public = r.tpm2b(4096).ok()?.to_vec();
        let hierarchy = r.u32().ok()?;
        let auth = r.tpm2b(64).ok()?.to_vec();
        let key = match r.u8().ok()? {
            1 => Key::EccP256(SecretKey::from_slice(r.tpm2b(32).ok()?).ok()?),
            _ => return None,
        };
        let template = parse_public(&public).ok()?;
        Some(Object {
            name: name(template.name_alg, &public),
            public,
            name_alg: template.name_alg,
            attributes: template.attributes,
            hierarchy,
            auth,
            key,
        })
    }
}

/// Name of an object: nameAlg || H_nameAlg(TPMT_PUBLIC).
pub fn name(name_alg: u16, public: &[u8]) -> Vec<u8> {
    let mut n = name_alg.to_be_bytes().to_vec();
    n.extend(crypto::hash(name_alg, &[public]).expect("name alg"));
    n
}

/// The parts of a TPMT_PUBLIC template this TPM needs.
pub struct Template {
    pub name_alg: u16,
    pub attributes: u32,
    /// Length of the template up to (not including) the `unique` field.
    pub unique_offset: usize,
}

fn sym_def_object(r: &mut Reader) -> Result<(), Rc> {
    match r.u16()? {
        ALG_NULL => Ok(()),
        ALG_AES => {
            let bits = r.u16()?;
            let mode = r.u16()?;
            if (bits == 128 || bits == 256) && mode == ALG_CFB {
                Ok(())
            } else {
                Err(rc::param(rc::SYMMETRIC, 2))
            }
        }
        _ => Err(rc::param(rc::SYMMETRIC, 2)),
    }
}

fn scheme(r: &mut Reader) -> Result<(), Rc> {
    if r.u16()? != ALG_NULL && crypto::digest_size(r.u16()?).is_none() {
        return Err(rc::param(rc::HASH, 2));
    }
    Ok(())
}

/// Parses a TPMT_PUBLIC (ECC templates only so far).
pub fn parse_public(data: &[u8]) -> Result<Template, Rc> {
    let mut r = Reader::new(data);
    r.param = 2;
    let kind = r.u16()?;
    let name_alg = r.u16()?;
    if crypto::digest_size(name_alg).is_none() {
        return Err(rc::param(rc::HASH, 2));
    }
    let attributes = r.u32()?;
    r.tpm2b(64)?; // authPolicy
    match kind {
        ALG_ECC => {
            sym_def_object(&mut r)?;
            scheme(&mut r)?;
            let curve = r.u16()?;
            scheme(&mut r)?; // KDF
            if curve != ECC_NIST_P256 {
                return Err(rc::param(rc::CURVE, 2));
            }
            let unique_offset = r.position();
            r.tpm2b(66)?;
            r.tpm2b(66)?;
            Ok(Template { name_alg, attributes, unique_offset })
        }
        // RSA and symmetric/keyed-hash objects follow in a later phase.
        _ => Err(rc::param(rc::VALUE, 2)),
    }
}

/// Derives a primary key from a hierarchy seed: the same seed and template
/// always give the same key (like a hardware TPM's primary keys).
pub fn create_primary(seed: &[u8], hierarchy: u32, template: &[u8], auth: &[u8]) -> Result<Object, Rc> {
    let t = parse_public(template)?;
    let context = crypto::hash(crypto::ALG_SHA256, &[template]).expect("sha256");
    let mut counter = 1u32;
    let sk = loop {
        let d = kdfa(crypto::ALG_SHA256, seed, "ECC", &context, &counter.to_be_bytes(), 256);
        if let Ok(sk) = SecretKey::from_slice(&d) {
            break sk;
        }
        counter += 1;
    };
    let mut obj = Object {
        public: Vec::new(),
        name_alg: t.name_alg,
        attributes: t.attributes,
        name: Vec::new(),
        hierarchy,
        auth: auth.to_vec(),
        key: Key::EccP256(sk),
    };
    let (x, y) = obj.ecc_point().expect("ECC key");
    let mut public = template[..t.unique_offset].to_vec();
    let mut w = Writer::default();
    w.tpm2b(&x).tpm2b(&y);
    public.extend(w.buf);
    obj.name = name(t.name_alg, &public);
    obj.public = public;
    Ok(obj)
}
