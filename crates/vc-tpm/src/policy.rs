//! Policy sessions: the TPM2_Policy* assertions that build up a session's
//! policyDigest, and the checks when such a session authorizes a command.

use super::*;
use object::ATTR_SIGN;

/// State of a policy (or trial) session.
#[derive(Clone, Default)]
pub(crate) struct PolicyState {
    pub trial: bool,
    pub digest: Vec<u8>,
    pub command_code: Option<u32>,
    /// pcrUpdateCounter when `PolicyPCR` was asserted.
    pub pcr_counter: Option<u32>,
    /// TPMA_LOCALITY from `PolicyLocality`.
    pub locality: Option<u8>,
    pub cp_hash: Option<Vec<u8>>,
    pub name_hash: Option<Vec<u8>>,
    pub nv_written: Option<bool>,
    pub auth_value_needed: bool,
    pub password_needed: bool,
}

fn write_opt(w: &mut Writer, v: Option<&[u8]>) {
    match v {
        Some(b) => w.u8(1).tpm2b(b),
        None => w.u8(0),
    };
}

fn read_opt(r: &mut Reader) -> Option<Option<Vec<u8>>> {
    Some(match r.u8().ok()? {
        0 => None,
        _ => Some(r.tpm2b(64).ok()?.to_vec()),
    })
}

impl PolicyState {
    pub fn new(hash: u16, trial: bool) -> Self {
        PolicyState { trial, digest: vec![0; digest_size(hash).expect("session hash")], ..Default::default() }
    }

    /// Back to the initial state (`PolicyRestart`, and after the session
    /// authorized a command).
    pub fn reset(&mut self) {
        *self = PolicyState { trial: self.trial, digest: vec![0; self.digest.len()], ..Default::default() };
    }

    pub fn write(&self, w: &mut Writer) {
        w.u8(self.trial as u8).tpm2b(&self.digest);
        write_opt(w, self.command_code.map(u32::to_be_bytes).as_ref().map(|b| &b[..]));
        write_opt(w, self.pcr_counter.map(u32::to_be_bytes).as_ref().map(|b| &b[..]));
        write_opt(w, self.locality.map(|l| [l]).as_ref().map(|b| &b[..]));
        write_opt(w, self.cp_hash.as_deref());
        write_opt(w, self.name_hash.as_deref());
        write_opt(w, self.nv_written.map(|b| [b as u8]).as_ref().map(|b| &b[..]));
        w.u8(self.auth_value_needed as u8).u8(self.password_needed as u8);
    }

    pub fn read(r: &mut Reader) -> Option<Self> {
        let u32_of = |v: Vec<u8>| v.try_into().ok().map(u32::from_be_bytes);
        Some(PolicyState {
            trial: r.u8().ok()? != 0,
            digest: r.tpm2b(64).ok()?.to_vec(),
            command_code: read_opt(r)?.and_then(u32_of),
            pcr_counter: read_opt(r)?.and_then(u32_of),
            locality: read_opt(r)?.and_then(|v| v.first().copied()),
            cp_hash: read_opt(r)?,
            name_hash: read_opt(r)?,
            nv_written: read_opt(r)?.and_then(|v| v.first().map(|&b| b != 0)),
            auth_value_needed: r.u8().ok()? != 0,
            password_needed: r.u8().ok()? != 0,
        })
    }
}

/// policyDigest := H(policyDigest || parts...)
fn extend(s: &mut Session, parts: &[&[u8]]) {
    let ps = s.policy.as_mut().expect("policy session");
    let mut all: Vec<&[u8]> = vec![&ps.digest];
    all.extend_from_slice(parts);
    ps.digest = crypto::hash(s.auth_hash, &all).expect("session hash");
}

impl Tpm {
    fn policy_session(&mut self, handle: u32, n: u32) -> Result<&mut Session, Rc> {
        match self.sessions.get_mut(&handle) {
            Some(s) if s.policy.is_some() => Ok(s),
            _ => Err(rc::handle(rc::HANDLE, n)),
        }
    }

    /// Executes a TPM2_Policy* command.
    pub(crate) fn run_policy(&mut self, code: u32, handles: &[u32], p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        let cc = code.to_be_bytes();
        // PolicySecret names the authorizing entity first.
        let (h, n) = if code == 0x151 || code == 0x160 { (handles[1], 2) } else { (handles[0], 1) };
        let hash = self.policy_session(h, n)?.auth_hash;
        match code {
            0x16B => {
                // PolicyAuthValue
                let s = self.policy_session(h, n)?;
                extend(s, &[&cc]);
                let ps = s.policy.as_mut().unwrap();
                ps.auth_value_needed = true;
                ps.password_needed = false;
            }
            0x18C => {
                // PolicyPassword: same digest as PolicyAuthValue
                let s = self.policy_session(h, n)?;
                extend(s, &[&0x16Bu32.to_be_bytes()]);
                let ps = s.policy.as_mut().unwrap();
                ps.password_needed = true;
                ps.auth_value_needed = false;
            }
            0x16C => {
                // PolicyCommandCode
                let target = p.u32()?;
                if !COMMANDS.iter().any(|c| c.0 == target) {
                    return Err(rc::param(rc::POLICY_CC, 1));
                }
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if ps.command_code.is_some_and(|c| c != target) {
                    return Err(rc::param(rc::VALUE, 1));
                }
                ps.command_code = Some(target);
                extend(s, &[&cc, &target.to_be_bytes()]);
            }
            0x16F => {
                // PolicyLocality
                let l = p.u8()?;
                if l == 0 {
                    return Err(rc::param(rc::RANGE, 1));
                }
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if ps.locality.is_some_and(|x| x != l) {
                    return Err(rc::param(rc::RANGE, 1));
                }
                ps.locality = Some(l);
                extend(s, &[&cc, &[l]]);
            }
            0x17F => {
                // PolicyPCR
                let given = p.tpm2b(64)?.to_vec();
                p.next_param();
                let selection = Self::read_selection(p)?;
                let current = self.pcr_composite(hash, &selection);
                let counter = self.pcr_update_counter;
                let s = self.policy_session(h, n)?;
                let trial = s.policy.as_ref().unwrap().trial;
                let digest = if trial && !given.is_empty() {
                    given
                } else if !given.is_empty() && given != current {
                    return Err(rc::param(rc::VALUE, 1));
                } else {
                    current
                };
                let mut sel = Writer::default();
                write_selection(&mut sel, &selection);
                extend(s, &[&cc, &sel.buf, &digest]);
                if !trial {
                    s.policy.as_mut().unwrap().pcr_counter = Some(counter);
                }
            }
            0x171 => {
                // PolicyOR
                let count = p.u32()?;
                if !(2..=8).contains(&count) {
                    return Err(rc::param(rc::SIZE, 1));
                }
                let digests = (0..count).map(|_| p.tpm2b(64).map(<[u8]>::to_vec)).collect::<Result<Vec<_>, _>>()?;
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if !ps.trial && !digests.contains(&ps.digest) {
                    return Err(rc::param(rc::VALUE, 1));
                }
                ps.digest.fill(0);
                let mut parts: Vec<&[u8]> = vec![&cc];
                parts.extend(digests.iter().map(Vec::as_slice));
                extend(s, &parts);
            }
            0x163 | 0x170 => {
                // PolicyCpHash, PolicyNameHash
                let value = p.tpm2b(64)?.to_vec();
                if Some(value.len()) != digest_size(hash) {
                    return Err(rc::param(rc::SIZE, 1));
                }
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                let slot = if code == 0x163 { &mut ps.cp_hash } else { &mut ps.name_hash };
                if slot.is_some() {
                    return Err(rc::CPHASH);
                }
                *slot = Some(value.clone());
                extend(s, &[&cc, &value]);
            }
            0x18F => {
                // PolicyNvWritten
                let written = p.u8()? != 0;
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if ps.nv_written.is_some_and(|w| w != written) {
                    return Err(rc::param(rc::VALUE, 1));
                }
                ps.nv_written = Some(written);
                extend(s, &[&cc, &[written as u8]]);
            }
            0x151 => {
                // PolicySecret: the caller proved knowledge of the entity's authorization.
                let nonce = p.tpm2b(64)?.to_vec();
                p.next_param();
                let cp_hash = p.tpm2b(64)?.to_vec();
                p.next_param();
                let policy_ref = p.tpm2b(64)?.to_vec();
                p.next_param();
                let _expiration = p.u32()? as i32;
                let auth_name = self.entity_name(handles[0]);
                let s = self.policy_session(h, n)?;
                if !nonce.is_empty() && nonce != s.nonce_tpm {
                    return Err(rc::param(rc::NONCE, 1));
                }
                if !cp_hash.is_empty() {
                    let ps = s.policy.as_mut().unwrap();
                    if ps.cp_hash.as_ref().is_some_and(|c| *c != cp_hash) {
                        return Err(rc::CPHASH);
                    }
                    ps.cp_hash = Some(cp_hash);
                }
                extend(s, &[&cc, &auth_name]);
                extend(s, &[&policy_ref]);
                // No timeout, NULL ticket.
                out.u16(0).u16(ST_AUTH_SECRET).u32(RH_NULL).u16(0);
            }
            0x160 => {
                // PolicySigned: the holder of a signing key approved this session
                // by signing H(nonceTPM || expiration || cpHashA || policyRef).
                let nonce = p.tpm2b(64)?.to_vec();
                p.next_param();
                let cp_hash = p.tpm2b(64)?.to_vec();
                p.next_param();
                let policy_ref = p.tpm2b(64)?.to_vec();
                p.next_param();
                let expiration = p.u32()?;
                p.next_param();
                let signature = p.bytes(p.remaining())?.to_vec();
                let key = self.object(handles[0]).ok_or(rc::handle(rc::HANDLE, 1))?;
                if key.attributes() & ATTR_SIGN == 0 {
                    return Err(rc::handle(rc::ATTRIBUTES, 1));
                }
                let key_name = key.name.clone();
                let s = &self.sessions[&h];
                if !nonce.is_empty() && nonce != s.nonce_tpm {
                    return Err(rc::param(rc::NONCE, 1));
                }
                // Trial sessions only compute the digest.
                if !s.policy.as_ref().unwrap().trial {
                    let sig_hash = signature.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or(rc::param(rc::SIZE, 5))?;
                    let a_hash = crypto::hash(sig_hash, &[&nonce, &expiration.to_be_bytes(), &cp_hash, &policy_ref])
                        .ok_or(rc::param(rc::HASH, 5))?;
                    key.verify(&a_hash, &mut Reader::new(&signature)).map_err(|_| rc::param(rc::SIGNATURE, 5))?;
                }
                let s = self.policy_session(h, n)?;
                if !cp_hash.is_empty() {
                    let ps = s.policy.as_mut().unwrap();
                    if ps.cp_hash.as_ref().is_some_and(|c| *c != cp_hash) {
                        return Err(rc::CPHASH);
                    }
                    ps.cp_hash = Some(cp_hash);
                }
                extend(s, &[&cc, &key_name]);
                extend(s, &[&policy_ref]);
                // No timeout, NULL ticket.
                out.u16(0).u16(ST_AUTH_SIGNED).u32(RH_NULL).u16(0);
            }
            0x188 => {
                // PolicyDuplicationSelect: allow Duplicate of an object to a new parent.
                let object_name = p.tpm2b(66)?.to_vec();
                p.next_param();
                let parent_name = p.tpm2b(66)?.to_vec();
                p.next_param();
                let include_object = p.u8()?;
                let name_hash = crypto::hash(hash, &[&object_name, &parent_name]).expect("session hash");
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if ps.command_code.is_some_and(|c| c != 0x14B) {
                    return Err(rc::COMMAND_CODE);
                }
                if ps.name_hash.is_some() {
                    return Err(rc::CPHASH);
                }
                ps.name_hash = Some(name_hash);
                ps.command_code = Some(0x14B);
                if include_object != 0 {
                    extend(s, &[&cc, &object_name, &parent_name, &[1]]);
                } else {
                    extend(s, &[&cc, &parent_name, &[0]]);
                }
            }
            0x16A => {
                // PolicyAuthorize: replace an approved policy by the signer's name.
                let approved = p.tpm2b(64)?.to_vec();
                p.next_param();
                let policy_ref = p.tpm2b(64)?.to_vec();
                p.next_param();
                let key_sign = p.tpm2b(66)?.to_vec();
                p.next_param();
                let tag = p.u16()?;
                let hierarchy = p.u32()?;
                let ticket = p.tpm2b(64)?.to_vec();
                let key_alg = key_sign.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or(rc::param(rc::SIZE, 3))?;
                let a_hash = crypto::hash(key_alg, &[&approved, &policy_ref]).ok_or(rc::param(rc::HASH, 3))?;
                let expected = self.ticket_hmac(hierarchy, &[&ST_VERIFIED.to_be_bytes(), &a_hash, &key_sign]);
                let s = self.policy_session(h, n)?;
                let ps = s.policy.as_mut().unwrap();
                if !ps.trial {
                    if approved != ps.digest {
                        return Err(rc::param(rc::VALUE, 1));
                    }
                    if tag != ST_VERIFIED || hierarchy == RH_NULL || ticket != expected {
                        return Err(rc::param(rc::TICKET, 4));
                    }
                }
                ps.digest.fill(0);
                extend(s, &[&cc, &key_sign]);
                extend(s, &[&policy_ref]);
            }
            0x189 => {
                // PolicyGetDigest
                out.tpm2b(&self.policy_session(h, n)?.policy.as_ref().unwrap().digest);
            }
            0x180 => {
                // PolicyRestart
                self.policy_session(h, n)?.policy.as_mut().unwrap().reset();
            }
            _ => return Err(rc::COMMAND_CODE),
        }
        Ok(())
    }

    /// Checks the assertions of policy session `ps` (session `n`) that
    /// authorizes `handle` for command `code`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_policy(
        &self,
        ps: &PolicyState,
        code: u32,
        handle: u32,
        admin: bool,
        cp_hash: &[u8],
        name_hash: &[u8],
        locality: u8,
        n: u32,
    ) -> Result<(), Rc> {
        if ps.trial {
            return Err(rc::AUTH_TYPE);
        }
        let fail = rc::session(rc::POLICY_FAIL, n);
        if ps.digest != self.entity_policy(handle) {
            return Err(fail);
        }
        match ps.command_code {
            Some(c) if c != code => return Err(rc::session(rc::POLICY_CC, n)),
            // The ADMIN role always needs PolicyCommandCode.
            None if admin => return Err(fail),
            _ => {}
        }
        if ps.pcr_counter.is_some_and(|c| c != self.pcr_update_counter) {
            return Err(rc::PCR_CHANGED);
        }
        if let Some(l) = ps.locality {
            let allowed = if l < 32 { l & (1 << locality) != 0 } else { l == locality };
            if !allowed {
                return Err(rc::LOCALITY);
            }
        }
        if ps.cp_hash.as_deref().is_some_and(|h| h != cp_hash) || ps.name_hash.as_deref().is_some_and(|h| h != name_hash) {
            return Err(fail);
        }
        if let (Some(w), Some(nv)) = (ps.nv_written, self.state.nv.get(&handle)) {
            if nv.written() != w {
                return Err(fail);
            }
        }
        Ok(())
    }
}
