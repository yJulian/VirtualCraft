//! EK certificates (TCG EK Credential Profile 2.x): a VirtualCraft CA, one
//! per installation, plays the TPM manufacturer and certifies the
//! endorsement keys of the TCG default templates; the certificates go into
//! the NV indices where Windows and Linux tools look for them.

use std::path::Path;

use anyhow::{Context, Result};
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use crate::der::{self, bit_string, boolean, explicit, octets, oid, seq, set, uint, utf8};
use crate::crypto::ALG_SHA256;
use crate::nv::NvIndex;
use crate::wire::Writer;
use crate::{crypto, object, Tpm, RH_ENDORSEMENT};

const OID_ECDSA_SHA256: &[u32] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_EC_PUBLIC_KEY: &[u32] = &[1, 2, 840, 10045, 2, 1];
const OID_P256: &[u32] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_RSA: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_CN: &[u32] = &[2, 5, 4, 3];
const OID_O: &[u32] = &[2, 5, 4, 10];
const OID_SUBJECT_DIRECTORY_ATTRIBUTES: &[u32] = &[2, 5, 29, 9];
const OID_SUBJECT_KEY_ID: &[u32] = &[2, 5, 29, 14];
const OID_KEY_USAGE: &[u32] = &[2, 5, 29, 15];
const OID_SUBJECT_ALT_NAME: &[u32] = &[2, 5, 29, 17];
const OID_BASIC_CONSTRAINTS: &[u32] = &[2, 5, 29, 19];
const OID_AUTHORITY_KEY_ID: &[u32] = &[2, 5, 29, 35];
const OID_EXT_KEY_USAGE: &[u32] = &[2, 5, 29, 37];
const OID_TPM_MANUFACTURER: &[u32] = &[2, 23, 133, 2, 1];
const OID_TPM_MODEL: &[u32] = &[2, 23, 133, 2, 2];
const OID_TPM_VERSION: &[u32] = &[2, 23, 133, 2, 3];
const OID_TPM_SPECIFICATION: &[u32] = &[2, 23, 133, 2, 16];
const OID_EK_CERTIFICATE: &[u32] = &[2, 23, 133, 8, 1];

/// keyUsage bits as (byte, unused bits) of the BIT STRING.
pub const KU_KEY_ENCIPHERMENT: (u8, u8) = (0x20, 5);
pub const KU_KEY_AGREEMENT: (u8, u8) = (0x08, 3);
const KU_CERT_SIGN: (u8, u8) = (0x06, 1);

const CA_FILE: &str = "tpm-ca.json";
/// The CA certificate for verifiers (PEM).
pub const CA_CERT_FILE: &str = "tpm-ca.crt";

fn extension(id: &[u32], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(boolean(true));
    }
    parts.push(octets(&value));
    seq(&parts)
}

fn key_usage((bits, unused): (u8, u8)) -> Vec<u8> {
    der::tlv(0x03, &[unused, bits])
}

/// SubjectPublicKeyInfo of an ECC P-256 key from its coordinates.
pub fn ec_spki(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = vec![4u8];
    for c in [x, y] {
        point.extend(vec![0; 32usize.saturating_sub(c.len())]);
        point.extend_from_slice(c);
    }
    seq(&[seq(&[oid(OID_EC_PUBLIC_KEY), oid(OID_P256)]), bit_string(&point)])
}

/// SubjectPublicKeyInfo of an RSA key.
pub fn rsa_spki(n: &[u8], e: u32) -> Vec<u8> {
    let key = seq(&[uint(n), uint(&e.to_be_bytes())]);
    seq(&[seq(&[oid(OID_RSA), der::null()]), bit_string(&key)])
}

fn random_serial() -> Vec<u8> {
    let mut s = crate::random(16);
    s[0] = (s[0] & 0x7F) | 0x40; // positive, 16 significant bytes
    uint(&s)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(with = "crate::hex")]
    key: Vec<u8>,
    #[serde(with = "crate::hex")]
    certificate: Vec<u8>,
}

/// The certification authority that signs EK certificates (ECDSA P-256).
pub struct EkCa {
    key: SecretKey,
    certificate: Vec<u8>,
}

impl EkCa {
    fn subject() -> Vec<u8> {
        seq(&[
            set(&[seq(&[oid(OID_O), utf8("VirtualCraft")])]),
            set(&[seq(&[oid(OID_CN), utf8("VirtualCraft vTPM EK CA")])]),
        ])
    }

    /// A new CA with a self-signed certificate.
    pub fn create() -> EkCa {
        let key = SecretKey::random(&mut object::system_rng());
        let mut ca = EkCa { key, certificate: Vec::new() };
        let spki = ca.spki();
        let extensions = seq(&[
            extension(OID_BASIC_CONSTRAINTS, true, seq(&[boolean(true)])),
            extension(OID_KEY_USAGE, true, key_usage(KU_CERT_SIGN)),
            extension(OID_SUBJECT_KEY_ID, false, octets(&ca.key_id())),
        ]);
        let tbs = seq(&[
            explicit(0, &der::small_int(2)),
            random_serial(),
            seq(&[oid(OID_ECDSA_SHA256)]),
            Self::subject(),
            seq(&[der::time(now()), der::no_expiry()]),
            Self::subject(),
            spki,
            explicit(3, &extensions),
        ]);
        ca.certificate = ca.sign(tbs);
        ca
    }

    /// Loads the CA from `dir` or creates it there (also writes the
    /// certificate as PEM for verifiers).
    pub fn load_or_create(dir: &Path) -> Result<EkCa> {
        let path = dir.join(CA_FILE);
        if path.exists() {
            let stored: Stored = serde_json::from_str(&std::fs::read_to_string(&path)?)
                .with_context(|| format!("{} is invalid", path.display()))?;
            let key = SecretKey::from_slice(&stored.key).with_context(|| format!("{}: invalid key", path.display()))?;
            return Ok(EkCa { key, certificate: stored.certificate });
        }
        std::fs::create_dir_all(dir)?;
        let ca = EkCa::create();
        let stored = Stored { key: ca.key.to_bytes().to_vec(), certificate: ca.certificate.clone() };
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&stored)?)?;
        std::fs::write(dir.join(CA_CERT_FILE), ca.certificate_pem())?;
        std::fs::rename(&tmp, &path)?;
        Ok(ca)
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    pub fn certificate_pem(&self) -> String {
        der::pem("CERTIFICATE", &self.certificate)
    }

    fn spki(&self) -> Vec<u8> {
        let p = self.key.public_key().to_encoded_point(false);
        ec_spki(p.x().expect("affine"), p.y().expect("affine"))
    }

    /// Key identifier: SHA-1 of the public key (RFC 5280, 4.2.1.2).
    pub fn key_id(&self) -> Vec<u8> {
        let p = self.key.public_key().to_encoded_point(false);
        crypto::hash(crypto::ALG_SHA1, &[p.as_bytes()]).expect("sha1")
    }

    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// Signs a TBSCertificate and returns the certificate.
    fn sign(&self, tbs: Vec<u8>) -> Vec<u8> {
        let signer = p256::ecdsa::SigningKey::from(self.key.clone());
        let sig: p256::ecdsa::Signature = signer.sign(&tbs);
        let (r, s) = sig.split_bytes();
        let value = seq(&[uint(&r), uint(&s)]);
        seq(&[tbs, seq(&[oid(OID_ECDSA_SHA256)]), bit_string(&value)])
    }

    /// An EK certificate for the key `spki` (empty subject, the TPM described
    /// in the subject alternative name, as the EK Credential Profile wants).
    pub fn issue_ek(&self, spki: Vec<u8>, usage: (u8, u8)) -> Vec<u8> {
        let attribute = |id: &[u32], value: &str| set(&[seq(&[oid(id), utf8(value)])]);
        let tpm_name = seq(&[
            attribute(OID_TPM_MANUFACTURER, "id:56435246"), // "VCRF"
            attribute(OID_TPM_MODEL, "VirtualCraft vTPM"),
            attribute(OID_TPM_VERSION, &format!("id:{:08X}", crate::FIRMWARE_VERSION >> 32)),
        ]);
        // TPMSpecification: family "2.0", level 0, revision 159
        let specification = seq(&[seq(&[
            oid(OID_TPM_SPECIFICATION),
            set(&[seq(&[utf8("2.0"), der::small_int(0), der::small_int(159)])]),
        ])]);
        let extensions = seq(&[
            extension(OID_AUTHORITY_KEY_ID, false, seq(&[der::tlv(0x80, &self.key_id())])),
            extension(OID_BASIC_CONSTRAINTS, true, seq(&[])),
            extension(OID_KEY_USAGE, true, key_usage(usage)),
            extension(OID_SUBJECT_ALT_NAME, true, seq(&[explicit(4, &tpm_name)])),
            extension(OID_EXT_KEY_USAGE, false, seq(&[oid(OID_EK_CERTIFICATE)])),
            extension(OID_SUBJECT_DIRECTORY_ATTRIBUTES, false, specification),
        ]);
        let tbs = seq(&[
            explicit(0, &der::small_int(2)),
            random_serial(),
            seq(&[oid(OID_ECDSA_SHA256)]),
            Self::subject(),
            seq(&[der::time(now()), der::no_expiry()]),
            seq(&[]),
            spki,
            explicit(3, &extensions),
        ]);
        self.sign(tbs)
    }
}

/// NV indices of the EK certificates (TCG PC Client: RSA 2048 and ECC P-256).
pub const EK_CERT_RSA_INDEX: u32 = 0x01C0_0002;
pub const EK_CERT_ECC_INDEX: u32 = 0x01C0_000A;
/// PolicySecret(TPM_RH_ENDORSEMENT), the policy of the default EK templates.
const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24, 0xFD, 0x52, 0xD7, 0x6E,
    0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

/// TCG default EK template L-1 (RSA 2048) or L-2 (ECC P-256).
fn ek_template(kind: u16) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(kind).u16(ALG_SHA256).u32(0x0003_00B2).tpm2b(&EK_POLICY).u16(object::ALG_AES).u16(128).u16(object::ALG_CFB);
    w.u16(object::ALG_NULL);
    if kind == object::ALG_RSA {
        w.u16(2048).u32(0).tpm2b(&[0; 256]);
    } else {
        w.u16(object::ECC_NIST_P256).u16(object::ALG_NULL).tpm2b(&[0; 32]).tpm2b(&[0; 32]);
    }
    w.buf
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

impl Tpm {
    /// Puts EK certificates signed by `ca` into the NV indices, unless
    /// certificates for the current EKs from this CA are already there.
    pub fn provision_ek_certificates(&mut self, ca: &EkCa) -> Result<()> {
        let key_id = ca.key_id();
        for (index, kind) in [(EK_CERT_RSA_INDEX, object::ALG_RSA), (EK_CERT_ECC_INDEX, object::ALG_ECC)] {
            let template = object::parse_public(&ek_template(kind)).expect("EK template");
            let (public, _) = self
                .derive_primary(RH_ENDORSEMENT, template, &[])
                .map_err(|rc| anyhow::anyhow!("deriving the EK failed (TPM error 0x{rc:03X})"))?;
            let (spki, usage) = if kind == object::ALG_RSA {
                (rsa_spki(&public.unique, 65537), KU_KEY_ENCIPHERMENT)
            } else {
                (ec_spki(&public.unique, &public.unique_y), KU_KEY_AGREEMENT)
            };
            let current = self.state.nv.get(&index).is_some_and(|nv| contains(nv.data(), &spki) && contains(nv.data(), &key_id));
            if !current {
                self.state.nv.insert(index, NvIndex::certificate(ca.issue_ek(spki, usage)));
            }
        }
        self.commit();
        Ok(())
    }
}
