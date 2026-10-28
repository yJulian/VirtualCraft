//! Object commands: primary and child keys, loading, persistence, sealing,
//! signatures, RSA encryption, attestation and credentials.

use super::*;
use object::{
    Key, Public, Scheme, Sensitive, ATTR_ENCRYPTED_DUPLICATION, ATTR_FIXED_PARENT, ATTR_FIXED_TPM, ATTR_RESTRICTED, ATTR_SIGN,
    ATTR_ST_CLEAR,
};

/// Persistent handles of the owner (evicted by `Clear`) and of the platform.
pub(crate) const PERSISTENT_OWNER: std::ops::RangeInclusive<u32> = 0x8100_0000..=0x817F_FFFF;
const PERSISTENT_PLATFORM: std::ops::RangeInclusive<u32> = 0x8180_0000..=0x81FF_FFFF;

/// TPM2B_SENSITIVE_CREATE: (userAuth, data)
fn read_sensitive_create(p: &mut Reader) -> Result<(Vec<u8>, Vec<u8>), Rc> {
    let sensitive = p.tpm2b(MAX_COMMAND)?;
    let mut s = Reader::new(sensitive);
    let auth = s.tpm2b(64).map_err(|_| rc::param(rc::SIZE, 1))?.to_vec();
    let data = s.tpm2b(MAX_BUFFER).map_err(|_| rc::param(rc::SIZE, 1))?.to_vec();
    if s.remaining() != 0 {
        return Err(rc::param(rc::SIZE, 1));
    }
    Ok((auth, data))
}

/// An RSA decryption label: empty, or ending with a zero byte.
fn read_label(p: &mut Reader, n: u32) -> Result<String, Rc> {
    let label = p.tpm2b(MAX_BUFFER)?;
    if label.last().is_some_and(|&b| b != 0) {
        return Err(rc::param(rc::VALUE, n));
    }
    String::from_utf8(label.to_vec()).map_err(|_| rc::param(rc::VALUE, n))
}

impl Tpm {
    fn load_object(&mut self, obj: Object) -> Result<u32, Rc> {
        let slot = self.free_object_slot()?;
        self.objects[slot] = Some(obj);
        Ok(HT_TRANSIENT + slot as u32)
    }

    /// A loaded storage key (with its private part) to create or load children under.
    fn storage_parent(&self, handle: u32) -> Result<&Object, Rc> {
        let parent = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if !parent.public.is_storage_parent() || parent.sensitive.is_none() {
            return Err(rc::handle(rc::TYPE, 1));
        }
        Ok(parent)
    }

    /// A key that can sign, with the scheme to use.
    fn signing_key(&self, handle: u32, n: u32, scheme: Scheme) -> Result<(&Object, Scheme), Rc> {
        let key = self.object(handle).ok_or(rc::handle(rc::HANDLE, n))?;
        if key.attributes() & ATTR_SIGN == 0 || key.sensitive.is_none() {
            return Err(rc::handle(rc::KEY, n));
        }
        let scheme = Scheme::resolve(key.public.scheme, scheme, 2)?;
        if scheme.alg == object::ALG_NULL {
            return Err(rc::param(rc::SCHEME, 2));
        }
        Ok((key, scheme))
    }

    /// HMAC for a ticket of `hierarchy` (empty for the NULL hierarchy).
    pub(crate) fn ticket_hmac(&self, hierarchy: u32, parts: &[&[u8]]) -> Vec<u8> {
        if hierarchy == RH_NULL || self.seed(hierarchy).is_err() {
            return Vec::new();
        }
        crypto::hmac(ALG_SHA256, &self.proof(hierarchy), parts).expect("sha256")
    }

    /// Writes creationData, creationHash and creationTicket of a new object.
    #[allow(clippy::too_many_arguments)]
    fn write_creation(
        &self,
        obj: &Object,
        parent_alg: u16,
        parent_name: &[u8],
        parent_qn: &[u8],
        outside_info: &[u8],
        selection: &[(u16, Vec<u8>)],
        locality: u8,
        out: &mut Writer,
    ) {
        let mut cd = Writer::default();
        write_selection(&mut cd, selection);
        let pcr_digest = if selection.is_empty() { Vec::new() } else { self.pcr_composite(obj.name_alg(), selection) };
        cd.tpm2b(&pcr_digest).u8(1 << locality.min(4)).u16(parent_alg).tpm2b(parent_name).tpm2b(parent_qn).tpm2b(outside_info);
        let creation_hash = digest(obj.name_alg(), &cd.buf).expect("name alg");
        let ticket = self.ticket_hmac(obj.hierarchy, &[&ST_CREATION.to_be_bytes(), &obj.name, &creation_hash]);
        out.tpm2b(&cd.buf)
            .tpm2b(&creation_hash)
            .u16(ST_CREATION)
            .u32(if ticket.is_empty() { RH_NULL } else { obj.hierarchy })
            .tpm2b(&ticket);
    }

    pub(crate) fn create_primary(&mut self, hierarchy: u32, p: &mut Reader, locality: u8, out: &mut Writer) -> Result<u32, Rc> {
        let (auth, data) = read_sensitive_create(p)?;
        p.next_param();
        let public = object::parse_public(p.tpm2b(MAX_COMMAND)?)?;
        p.next_param();
        let outside_info = p.tpm2b(66)?.to_vec();
        p.next_param();
        let selection = Self::read_selection(p)?;
        public.check_template(&data)?;
        if auth.len() > digest_size(public.name_alg).expect("name alg") {
            return Err(rc::param(rc::SIZE, 1));
        }
        self.free_object_slot()?;
        let (public, mut sensitive) = self.derive_primary(hierarchy, public, &data)?;
        sensitive.auth = auth;
        let obj = Object::new(public, Some(sensitive), hierarchy, &hierarchy.to_be_bytes())?;
        out.tpm2b(&obj.public.bytes);
        self.write_creation(
            &obj,
            object::ALG_NULL,
            &hierarchy.to_be_bytes(),
            &hierarchy.to_be_bytes(),
            &outside_info,
            &selection,
            locality,
            out,
        );
        out.tpm2b(&obj.name);
        self.load_object(obj)
    }

    /// The key of a primary object: derived from the hierarchy seed and the
    /// template, so the same template always gives the same key (with an
    /// empty authValue). RSA key generation is slow, so its results are
    /// cached (keyed by seed and template).
    pub(crate) fn derive_primary(&mut self, hierarchy: u32, mut public: Public, data: &[u8]) -> Result<(Public, Sensitive), Rc> {
        let seed = self.seed(hierarchy)?.to_vec();
        let template_hash = crypto::hash(ALG_SHA256, &[&public.bytes]).expect("sha256");
        let data_hash = crypto::hash(ALG_SHA256, &[data]).expect("sha256");
        let cache_key: String = crypto::hash(ALG_SHA256, &[&seed, &template_hash, &data_hash])
            .expect("sha256")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let cached = if hierarchy == RH_NULL {
            self.null_primaries.get(&cache_key).cloned()
        } else {
            self.state.primaries.get(&cache_key).map(|(p, s)| (p.0.clone(), s.0.clone()))
        };
        Ok(match cached.and_then(|(p, s)| {
            let p = object::parse_public(&p).ok()?;
            let s = Sensitive::parse(&s, p.kind)?;
            Some((p, s))
        }) {
            Some(hit) => hit,
            None => {
                let mut rng = object::seeded_rng(&crypto::kdfa(ALG_SHA256, &seed, "PRIMARY", &template_hash, &data_hash, 256));
                let sensitive = object::generate(&mut public, data, &mut rng)?;
                if public.kind == object::ALG_RSA {
                    let entry = (public.bytes.clone(), sensitive.marshal(public.kind));
                    if hierarchy == RH_NULL {
                        self.null_primaries.insert(cache_key, entry);
                    } else {
                        if self.state.primaries.len() >= 16 {
                            self.state.primaries.clear();
                        }
                        self.state.primaries.insert(cache_key, (Blob(entry.0), Blob(entry.1)));
                        self.commit();
                    }
                }
                (public, sensitive)
            }
        })
    }

    pub(crate) fn create(&mut self, parent: u32, p: &mut Reader, locality: u8, out: &mut Writer) -> Result<(), Rc> {
        let (auth, data) = read_sensitive_create(p)?;
        p.next_param();
        let mut public = object::parse_public(p.tpm2b(MAX_COMMAND)?)?;
        p.next_param();
        let outside_info = p.tpm2b(66)?.to_vec();
        p.next_param();
        let selection = Self::read_selection(p)?;
        let parent = self.storage_parent(parent)?;
        public.check_template(&data)?;
        if public.has(ATTR_FIXED_TPM) && parent.attributes() & ATTR_FIXED_TPM == 0 {
            return Err(rc::param(rc::ATTRIBUTES, 2));
        }
        if auth.len() > digest_size(public.name_alg).expect("name alg") {
            return Err(rc::param(rc::SIZE, 1));
        }
        let mut sensitive = object::generate(&mut public, &data, &mut object::system_rng())?;
        sensitive.auth = auth;
        let obj = Object::new(public, Some(sensitive.clone()), parent.hierarchy, &parent.qualified_name)?;
        let private = parent.wrap(&obj.name, &sensitive.marshal(obj.public.kind));
        out.tpm2b(&private).tpm2b(&obj.public.bytes);
        self.write_creation(
            &obj,
            parent.name_alg(),
            &parent.name,
            &parent.qualified_name,
            &outside_info,
            &selection,
            locality,
            out,
        );
        Ok(())
    }

    pub(crate) fn load(&mut self, parent: u32, p: &mut Reader, out: &mut Writer) -> Result<u32, Rc> {
        let private = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let public = object::parse_public(p.tpm2b(MAX_COMMAND)?)?;
        let parent = self.storage_parent(parent)?;
        if public.has(ATTR_FIXED_TPM) && parent.attributes() & ATTR_FIXED_TPM == 0 {
            return Err(rc::param(rc::ATTRIBUTES, 2));
        }
        let name = object::name(public.name_alg, &public.bytes);
        let sensitive = parent.unwrap(&name, &private).ok_or(rc::param(rc::INTEGRITY, 1))?;
        let sensitive = Sensitive::parse(&sensitive, public.kind).ok_or(rc::param(rc::TYPE, 1))?;
        let obj = Object::new(public, Some(sensitive), parent.hierarchy, &parent.qualified_name)?;
        out.tpm2b(&obj.name);
        self.load_object(obj)
    }

    pub(crate) fn load_external(&mut self, p: &mut Reader, out: &mut Writer) -> Result<u32, Rc> {
        let private = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let public = object::parse_public(p.tpm2b(MAX_COMMAND)?)?;
        p.next_param();
        let hierarchy = p.u32()?;
        if !matches!(hierarchy, RH_OWNER | RH_ENDORSEMENT | RH_PLATFORM | RH_NULL) {
            return Err(rc::param(rc::VALUE, 3));
        }
        if !self.hierarchy_enabled(hierarchy) {
            return Err(rc::param(rc::HIERARCHY, 3));
        }
        let sensitive = if private.is_empty() {
            None
        } else {
            // Keys with a private part from outside cannot claim to be bound to this TPM.
            if hierarchy != RH_NULL {
                return Err(rc::param(rc::HIERARCHY, 3));
            }
            if public.has(ATTR_FIXED_TPM | ATTR_FIXED_PARENT) {
                return Err(rc::param(rc::ATTRIBUTES, 2));
            }
            Some(Sensitive::parse(&private, public.kind).ok_or(rc::param(rc::TYPE, 1))?)
        };
        let obj = Object::new(public, sensitive, hierarchy, &hierarchy.to_be_bytes())?;
        out.tpm2b(&obj.name);
        self.load_object(obj)
    }

    pub(crate) fn evict_control(&mut self, auth: u32, handle: u32, p: &mut Reader) -> Result<(), Rc> {
        let persistent = p.u32()?;
        let in_range = match auth {
            RH_OWNER => PERSISTENT_OWNER.contains(&persistent),
            RH_PLATFORM => PERSISTENT_PLATFORM.contains(&persistent) || handle >> 24 == 0x81,
            _ => return Err(rc::handle(rc::HIERARCHY, 1)),
        };
        if !in_range {
            return Err(rc::param(rc::RANGE, 1));
        }
        if handle >> 24 == 0x81 {
            // Evict a persistent object.
            if handle != persistent {
                return Err(rc::param(rc::HANDLE, 1));
            }
            self.persistent.remove(&handle);
            self.state.persistent.remove(&handle);
        } else {
            let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 2))?;
            let allowed = match auth {
                RH_OWNER => matches!(obj.hierarchy, RH_OWNER | RH_ENDORSEMENT),
                _ => obj.hierarchy == RH_PLATFORM,
            };
            if !allowed {
                return Err(rc::handle(rc::HIERARCHY, 2));
            }
            if obj.attributes() & ATTR_ST_CLEAR != 0 || obj.sensitive.is_none() {
                return Err(rc::handle(rc::ATTRIBUTES, 2));
            }
            if self.persistent.contains_key(&persistent) {
                return Err(rc::NV_DEFINED);
            }
            if self.persistent.len() >= MAX_PERSISTENT {
                return Err(rc::NV_SPACE);
            }
            let obj = obj.clone();
            self.state.persistent.insert(persistent, Blob(obj.to_bytes()));
            self.persistent.insert(persistent, obj);
        }
        self.commit();
        Ok(())
    }

    pub(crate) fn object_change_auth(&mut self, handle: u32, parent: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let new_auth = p.tpm2b(64)?.to_vec();
        let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        let parent = self.object(parent).ok_or(rc::handle(rc::HANDLE, 2))?;
        if !parent.public.is_storage_parent()
            || object::qualified_name(obj.name_alg(), &parent.qualified_name, &obj.name) != obj.qualified_name
        {
            return Err(rc::handle(rc::TYPE, 2));
        }
        if new_auth.len() > digest_size(obj.name_alg()).expect("name alg") {
            return Err(rc::param(rc::SIZE, 1));
        }
        let mut sensitive = obj.sensitive.clone().ok_or(rc::handle(rc::TYPE, 1))?;
        sensitive.auth = new_auth;
        out.tpm2b(&parent.wrap(&obj.name, &sensitive.marshal(obj.public.kind)));
        Ok(())
    }

    pub(crate) fn unseal(&self, handle: u32, out: &mut Writer) -> Result<(), Rc> {
        let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if obj.public.kind != object::ALG_KEYEDHASH {
            return Err(rc::handle(rc::TYPE, 1));
        }
        if !obj.public.is_sealed_data() {
            return Err(rc::handle(rc::ATTRIBUTES, 1));
        }
        out.tpm2b(&obj.sensitive.as_ref().ok_or(rc::handle(rc::TYPE, 1))?.secret);
        Ok(())
    }

    pub(crate) fn sign(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let digest = p.tpm2b(64)?.to_vec();
        p.next_param();
        let scheme = Scheme::read(p)?;
        p.next_param();
        let tag = p.u16()?;
        let hierarchy = p.u32()?;
        let ticket = p.tpm2b(64)?.to_vec();
        let (key, scheme) = self.signing_key(handle, 1, scheme)?;
        if key.attributes() & ATTR_RESTRICTED != 0 {
            // A restricted key only signs digests the TPM computed itself
            // (proven by a TPM2_Hash ticket), never TPM-generated structures.
            let expected = self.ticket_hmac(hierarchy, &[&ST_HASHCHECK.to_be_bytes(), &digest]);
            if tag != ST_HASHCHECK || expected.is_empty() || ticket != expected {
                return Err(rc::param(rc::TICKET, 3));
            }
        }
        out.bytes(&key.sign(scheme, &digest)?);
        Ok(())
    }

    pub(crate) fn verify_signature(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let digest = p.tpm2b(64)?.to_vec();
        p.next_param();
        let key = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if key.attributes() & ATTR_SIGN == 0 {
            return Err(rc::handle(rc::ATTRIBUTES, 1));
        }
        key.verify(&digest, p)?;
        let ticket = self.ticket_hmac(key.hierarchy, &[&ST_VERIFIED.to_be_bytes(), &digest, &key.name]);
        out.u16(ST_VERIFIED).u32(if ticket.is_empty() { RH_NULL } else { key.hierarchy }).tpm2b(&ticket);
        Ok(())
    }

    /// The RSA key and scheme for `RSA_Encrypt`/`RSA_Decrypt`.
    fn rsa_key(&self, handle: u32, scheme: Scheme, private: bool) -> Result<(&Object, Scheme), Rc> {
        let key = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if !matches!(key.key, Key::Rsa(..)) {
            return Err(rc::handle(rc::KEY, 1));
        }
        if key.attributes() & object::ATTR_DECRYPT == 0 || (private && key.attributes() & ATTR_RESTRICTED != 0) {
            return Err(rc::handle(rc::ATTRIBUTES, 1));
        }
        Ok((key, Scheme::resolve(key.public.scheme, scheme, 2)?))
    }

    pub(crate) fn rsa_encrypt(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let msg = p.tpm2b(512)?.to_vec();
        p.next_param();
        let scheme = Scheme::read(p)?;
        p.next_param();
        let label = read_label(p, 3)?;
        let (key, scheme) = self.rsa_key(handle, scheme, false)?;
        out.tpm2b(&key.rsa_encrypt(scheme, &label, &msg)?);
        Ok(())
    }

    pub(crate) fn rsa_decrypt(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let ct = p.tpm2b(512)?.to_vec();
        p.next_param();
        let scheme = Scheme::read(p)?;
        p.next_param();
        let label = read_label(p, 3)?;
        let (key, scheme) = self.rsa_key(handle, scheme, true)?;
        out.tpm2b(&key.rsa_decrypt(scheme, &label, &ct)?);
        Ok(())
    }

    pub(crate) fn hmac(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let data = p.tpm2b(MAX_BUFFER)?.to_vec();
        p.next_param();
        let hash = p.u16()?;
        let key = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if key.public.kind != object::ALG_KEYEDHASH || key.attributes() & ATTR_SIGN == 0 {
            return Err(rc::handle(rc::TYPE, 1));
        }
        if key.attributes() & ATTR_RESTRICTED != 0 {
            return Err(rc::handle(rc::ATTRIBUTES, 1));
        }
        let hash = match (key.public.scheme.alg, hash) {
            (object::ALG_NULL, h) => h,
            (_, object::ALG_NULL) => key.public.scheme.hash,
            (_, h) if h == key.public.scheme.hash => h,
            _ => return Err(rc::param(rc::VALUE, 2)),
        };
        let secret = &key.sensitive.as_ref().ok_or(rc::handle(rc::KEY, 1))?.secret;
        out.tpm2b(&crypto::hmac(hash, secret, &[&data]).ok_or(rc::param(rc::HASH, 2))?);
        Ok(())
    }

    /// A TPMS_ATTEST structure.
    fn attest(&self, signer: &[u8], tag: u16, extra: &[u8], attested: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u32(TPM_GENERATED)
            .u16(tag)
            .tpm2b(signer)
            .tpm2b(extra)
            .u64(self.clock())
            .u32(self.state.reset_count)
            .u32(self.state.restart_count)
            .u8(1)
            .u64(FIRMWARE_VERSION)
            .bytes(attested);
        w.buf
    }

    pub(crate) fn quote(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let extra = p.tpm2b(66)?.to_vec();
        p.next_param();
        let scheme = Scheme::read(p)?;
        p.next_param();
        let selection = Self::read_selection(p)?;
        let (key, scheme) = self.signing_key(handle, 1, scheme)?;
        let mut attested = Writer::default();
        write_selection(&mut attested, &selection);
        attested.tpm2b(&self.pcr_composite(scheme.hash, &selection));
        let attest = self.attest(&key.qualified_name, ST_ATTEST_QUOTE, &extra, &attested.buf);
        let signature = key.sign(scheme, &digest(scheme.hash, &attest).expect("scheme hash"))?;
        out.tpm2b(&attest).bytes(&signature);
        Ok(())
    }

    pub(crate) fn certify(&self, handle: u32, signer: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let extra = p.tpm2b(66)?.to_vec();
        p.next_param();
        let scheme = Scheme::read(p)?;
        let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        let mut attested = Writer::default();
        attested.tpm2b(&obj.name).tpm2b(&obj.qualified_name);
        if signer == RH_NULL {
            out.tpm2b(&self.attest(&[], ST_ATTEST_CERTIFY, &extra, &attested.buf)).u16(object::ALG_NULL);
            return Ok(());
        }
        let (key, scheme) = self.signing_key(signer, 2, scheme)?;
        let attest = self.attest(&key.qualified_name, ST_ATTEST_CERTIFY, &extra, &attested.buf);
        let signature = key.sign(scheme, &digest(scheme.hash, &attest).expect("scheme hash"))?;
        out.tpm2b(&attest).bytes(&signature);
        Ok(())
    }

    /// The key that protects credentials: a storage key such as the EK.
    fn credential_key(&self, handle: u32, n: u32) -> Result<&Object, Rc> {
        let key = self.object(handle).ok_or(rc::handle(rc::HANDLE, n))?;
        if !key.public.is_storage_parent() {
            return Err(rc::handle(rc::TYPE, n));
        }
        Ok(key)
    }

    pub(crate) fn activate_credential(&self, activate: u32, key: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let blob = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let secret = p.tpm2b(MAX_COMMAND)?.to_vec();
        let key = self.credential_key(key, 2)?;
        let name = self.entity_name(activate);
        let seed = key.decrypt_secret("IDENTITY", &secret).ok_or(rc::param(rc::VALUE, 2))?;
        let bits = key.public.sym.expect("storage key").bits;
        let credential = object::unprotect(key.name_alg(), &seed, bits, &name, &blob).ok_or(rc::param(rc::INTEGRITY, 1))?;
        out.tpm2b(&credential);
        Ok(())
    }

    pub(crate) fn make_credential(&self, handle: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let credential = p.tpm2b(64)?.to_vec();
        p.next_param();
        let name = p.tpm2b(66)?.to_vec();
        let key = self.credential_key(handle, 1)?;
        let (seed, secret) = key.encrypt_secret("IDENTITY").ok_or(rc::handle(rc::KEY, 1))?;
        let bits = key.public.sym.expect("storage key").bits;
        out.tpm2b(&object::protect(key.name_alg(), &seed, bits, &name, &credential)).tpm2b(&secret);
        Ok(())
    }

    /// TPM2_Duplicate: the sensitive area of an object for another parent,
    /// optionally under an inner (symmetric) and an outer (new parent's
    /// seed) wrapper.
    pub(crate) fn duplicate(&self, handle: u32, new_parent: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let key_in = p.tpm2b(32)?.to_vec();
        p.next_param();
        let sym = object::read_sym(p)?;
        let obj = self.object(handle).ok_or(rc::handle(rc::HANDLE, 1))?;
        if obj.attributes() & ATTR_FIXED_PARENT != 0 {
            return Err(rc::handle(rc::ATTRIBUTES, 1));
        }
        let sensitive = obj.sensitive.as_ref().ok_or(rc::handle(rc::TYPE, 1))?;
        if obj.attributes() & ATTR_ENCRYPTED_DUPLICATION != 0 {
            if sym.is_none() {
                return Err(rc::param(rc::SYMMETRIC, 2));
            }
            if new_parent == RH_NULL {
                return Err(rc::handle(rc::HIERARCHY, 2));
            }
        }
        let mut data = Writer::default();
        data.tpm2b(&sensitive.marshal(obj.public.kind));
        let mut data = data.buf;
        let mut key_out = Vec::new();
        if let Some(sym) = sym {
            if sym.mode != ALG_CFB {
                return Err(rc::param(rc::MODE, 2));
            }
            let len = sym.bits as usize / 8;
            // Without a caller-supplied key the TPM picks one and returns it.
            let key = if key_in.is_empty() {
                key_out = random(len);
                key_out.clone()
            } else if key_in.len() == len {
                key_in
            } else {
                return Err(rc::param(rc::SIZE, 1));
            };
            data = object::inner_wrap(obj.name_alg(), &key, &obj.name, &data);
        }
        let (duplicate, secret) = if new_parent == RH_NULL {
            (data, Vec::new())
        } else {
            let parent = self.object(new_parent).ok_or(rc::handle(rc::HANDLE, 2))?;
            if !parent.public.is_storage_parent() {
                return Err(rc::handle(rc::TYPE, 2));
            }
            let (seed, secret) = parent.encrypt_secret("DUPLICATE").ok_or(rc::handle(rc::KEY, 2))?;
            let bits = parent.public.sym.expect("storage parent").bits;
            (object::outer_wrap(parent.name_alg(), &seed, bits, &obj.name, data), secret)
        };
        out.tpm2b(&key_out).tpm2b(&duplicate).tpm2b(&secret);
        Ok(())
    }

    /// TPM2_Import: takes a duplicate (from `Duplicate` or built outside the
    /// TPM) and returns its private area wrapped for `parent`.
    pub(crate) fn import(&self, parent: u32, p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let key = p.tpm2b(32)?.to_vec();
        p.next_param();
        let public = object::parse_public(p.tpm2b(MAX_COMMAND)?)?;
        p.next_param();
        let duplicate = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let in_seed = p.tpm2b(MAX_COMMAND)?.to_vec();
        p.next_param();
        let sym = object::read_sym(p)?;
        let parent = self.storage_parent(parent)?;
        if public.has(ATTR_FIXED_TPM | ATTR_FIXED_PARENT)
            || (public.has(ATTR_ENCRYPTED_DUPLICATION) && (sym.is_none() || in_seed.is_empty()))
        {
            return Err(rc::param(rc::ATTRIBUTES, 2));
        }
        let name = object::name(public.name_alg, &public.bytes);
        let data = if in_seed.is_empty() {
            duplicate
        } else {
            let seed = parent.decrypt_secret("DUPLICATE", &in_seed).ok_or(rc::param(rc::VALUE, 4))?;
            let bits = parent.public.sym.expect("storage parent").bits;
            object::outer_unwrap(parent.name_alg(), &seed, bits, &name, &duplicate).ok_or(rc::param(rc::INTEGRITY, 3))?
        };
        let data = match sym {
            Some(sym) => {
                if key.len() != sym.bits as usize / 8 {
                    return Err(rc::param(rc::SIZE, 1));
                }
                object::inner_unwrap(public.name_alg, &key, &name, &data).ok_or(rc::param(rc::INTEGRITY, 3))?
            }
            None => data,
        };
        let mut r = Reader::new(&data);
        let sensitive = r.tpm2b(data.len()).map_err(|_| rc::param(rc::INTEGRITY, 3))?;
        if r.remaining() != 0 {
            return Err(rc::param(rc::INTEGRITY, 3));
        }
        let sensitive = Sensitive::parse(sensitive, public.kind).ok_or(rc::param(rc::TYPE, 3))?;
        // Object::new checks that the sensitive area belongs to the public one.
        let obj = Object::new(public, Some(sensitive.clone()), parent.hierarchy, &parent.qualified_name)?;
        out.tpm2b(&parent.wrap(&obj.name, &sensitive.marshal(obj.public.kind)));
        Ok(())
    }
}
