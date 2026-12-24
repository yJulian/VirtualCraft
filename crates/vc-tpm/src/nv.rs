//! NV indices: definition, the ordinary, counter, bit-field and extend
//! types, locks and their access rules.

use super::*;

const NV_PPWRITE: u32 = 1 << 0;
const NV_OWNERWRITE: u32 = 1 << 1;
const NV_AUTHWRITE: u32 = 1 << 2;
const NV_POLICYWRITE: u32 = 1 << 3;
const NV_POLICY_DELETE: u32 = 1 << 10;
const NV_WRITELOCKED: u32 = 1 << 11;
const NV_WRITEALL: u32 = 1 << 12;
const NV_WRITEDEFINE: u32 = 1 << 13;
const NV_WRITE_STCLEAR: u32 = 1 << 14;
const NV_PPREAD: u32 = 1 << 16;
const NV_OWNERREAD: u32 = 1 << 17;
const NV_AUTHREAD: u32 = 1 << 18;
const NV_POLICYREAD: u32 = 1 << 19;
const NV_NO_DA: u32 = 1 << 25;
const NV_CLEAR_STCLEAR: u32 = 1 << 27;
const NV_READLOCKED: u32 = 1 << 28;
const NV_WRITTEN: u32 = 1 << 29;
const NV_PLATFORMCREATE: u32 = 1 << 30;
const NV_READ_STCLEAR: u32 = 1 << 31;
const NV_RESERVED: u32 = 0x01F0_0300;

const NT_ORDINARY: u32 = 0;
const NT_COUNTER: u32 = 1;
const NT_BITS: u32 = 2;
const NT_EXTEND: u32 = 4;

const MAX_NV_INDICES: usize = 64;
const MAX_NV_INDEX_SIZE: u16 = 2048;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NvIndex {
    name_alg: u16,
    attributes: u32,
    #[serde(with = "crate::hex")]
    auth_policy: Vec<u8>,
    #[serde(with = "crate::hex")]
    pub auth: Vec<u8>,
    data_size: u16,
    #[serde(with = "crate::hex")]
    data: Vec<u8>,
}

impl NvIndex {
    /// Overwrites the secret parts in memory.
    pub fn wipe(&mut self) {
        self.auth.zeroize();
        self.data.zeroize();
    }

    /// A platform index holding a certificate, written and locked like a
    /// manufacturer-provisioned EK certificate (readable with owner or
    /// empty index authorization).
    pub fn certificate(data: Vec<u8>) -> NvIndex {
        NvIndex {
            name_alg: ALG_SHA256,
            attributes: NV_PPWRITE
                | NV_WRITEDEFINE
                | NV_WRITELOCKED
                | NV_PPREAD
                | NV_OWNERREAD
                | NV_AUTHREAD
                | NV_NO_DA
                | NV_WRITTEN
                | NV_PLATFORMCREATE,
            auth_policy: Vec::new(),
            auth: Vec::new(),
            data_size: data.len() as u16,
            data,
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    fn kind(&self) -> u32 {
        (self.attributes >> 4) & 0xF
    }

    fn has(&self, attr: u32) -> bool {
        self.attributes & attr != 0
    }

    pub fn written(&self) -> bool {
        self.has(NV_WRITTEN)
    }

    pub fn platform(&self) -> bool {
        self.has(NV_PLATFORMCREATE)
    }

    pub fn is_counter(&self) -> bool {
        self.kind() == NT_COUNTER
    }

    pub fn auth_policy(&self) -> &[u8] {
        &self.auth_policy
    }

    /// TPMS_NV_PUBLIC
    fn public(&self, index: u32) -> Vec<u8> {
        let mut w = Writer::default();
        w.u32(index).u16(self.name_alg).u32(self.attributes).tpm2b(&self.auth_policy).u16(self.data_size);
        w.buf
    }

    pub fn name(&self, index: u32) -> Vec<u8> {
        object::name(self.name_alg, &self.public(index))
    }
}

impl Tpm {
    /// Whether the hierarchy owning an index is enabled for NV access.
    pub(crate) fn nv_enabled(&self, nv: &NvIndex) -> bool {
        if nv.platform() {
            self.ph_enable_nv
        } else {
            self.sh_enable
        }
    }

    /// TPM Reset/Restart: release the STCLEAR locks and clear indices with
    /// CLEAR_STCLEAR.
    pub(crate) fn nv_startup(&mut self) {
        for nv in self.state.nv.values_mut() {
            if nv.has(NV_READ_STCLEAR) {
                nv.attributes &= !NV_READLOCKED;
            }
            if nv.has(NV_WRITE_STCLEAR) && !(nv.has(NV_WRITEDEFINE) && nv.written()) {
                nv.attributes &= !NV_WRITELOCKED;
            }
            if nv.has(NV_CLEAR_STCLEAR) {
                nv.attributes &= !NV_WRITTEN;
            }
        }
    }

    /// Checks that `auth` may write (or read) index `index` with the kind of
    /// session that authorized the command.
    fn nv_access(&self, auth: u32, index: u32, write: bool) -> Result<&NvIndex, Rc> {
        let nv = &self.state.nv[&index];
        let needed = match auth {
            _ if auth == index && self.policy_auth[0] => {
                if write {
                    NV_POLICYWRITE
                } else {
                    NV_POLICYREAD
                }
            }
            _ if auth == index => {
                if write {
                    NV_AUTHWRITE
                } else {
                    NV_AUTHREAD
                }
            }
            RH_OWNER => {
                if write {
                    NV_OWNERWRITE
                } else {
                    NV_OWNERREAD
                }
            }
            RH_PLATFORM => {
                if write {
                    NV_PPWRITE
                } else {
                    NV_PPREAD
                }
            }
            _ => return Err(rc::NV_AUTHORIZATION),
        };
        if !nv.has(needed) {
            return Err(rc::NV_AUTHORIZATION);
        }
        let locked = if write { NV_WRITELOCKED } else { NV_READLOCKED };
        if nv.has(locked) {
            return Err(rc::NV_LOCKED);
        }
        Ok(nv)
    }

    /// Stores new contents of an index (marking it written).
    fn nv_store(&mut self, index: u32, data: Vec<u8>) {
        let nv = self.state.nv.get_mut(&index).expect("checked index");
        nv.data = data;
        nv.attributes |= NV_WRITTEN;
        self.commit();
    }

    /// Executes an NV command.
    pub(crate) fn run_nv(&mut self, code: u32, handles: &[u32], p: &mut Reader, out: &mut Writer) -> Result<(), Rc> {
        // The handle area only says that a handle exists as something (a PCR, a
        // session ...); the slot that names the index must be a defined index.
        let slot = match code {
            0x169 | 0x13B => Some(0),
            0x12A => None,
            _ => Some(1),
        };
        if let Some(slot) = slot {
            if !self.state.nv.contains_key(&handles[slot]) {
                return Err(rc::handle(rc::HANDLE, slot as u32 + 1));
            }
        }
        match code {
            0x12A => self.nv_define_space(handles[0], p)?,
            0x122 => {
                // NV_UndefineSpace
                let (auth, index) = (handles[0], handles[1]);
                let nv = &self.state.nv[&index];
                if nv.platform() != (auth == RH_PLATFORM) || nv.has(NV_POLICY_DELETE) {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                self.state.nv.remove(&index);
                self.commit();
            }
            0x169 => {
                // NV_ReadPublic
                let nv = &self.state.nv[&handles[0]];
                out.tpm2b(&nv.public(handles[0])).tpm2b(&nv.name(handles[0]));
            }
            0x137 => {
                // NV_Write
                let data = p.tpm2b(MAX_BUFFER)?.to_vec();
                p.next_param();
                let offset = p.u16()? as usize;
                let nv = self.nv_access(handles[0], handles[1], true)?;
                if nv.kind() != NT_ORDINARY {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                let size = nv.data_size as usize;
                if offset + data.len() > size || (nv.has(NV_WRITEALL) && data.len() != size) {
                    return Err(rc::NV_RANGE);
                }
                let mut contents = nv.data.clone();
                contents.resize(size, 0);
                contents[offset..offset + data.len()].copy_from_slice(&data);
                self.nv_store(handles[1], contents);
            }
            0x134 => {
                // NV_Increment
                let nv = self.nv_access(handles[0], handles[1], true)?;
                if nv.kind() != NT_COUNTER {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                // A new counter starts above every value any counter ever had.
                let value = if nv.written() {
                    u64::from_be_bytes(nv.data[..8].try_into().expect("counter is 8 bytes")) + 1
                } else {
                    self.state.nv_counter_max + 1
                };
                self.state.nv_counter_max = self.state.nv_counter_max.max(value);
                self.nv_store(handles[1], value.to_be_bytes().to_vec());
            }
            0x135 => {
                // NV_SetBits
                let bits = p.u64()?;
                let nv = self.nv_access(handles[0], handles[1], true)?;
                if nv.kind() != NT_BITS {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                let old = if nv.written() { u64::from_be_bytes(nv.data[..8].try_into().expect("8 bytes")) } else { 0 };
                self.nv_store(handles[1], (old | bits).to_be_bytes().to_vec());
            }
            0x136 => {
                // NV_Extend
                let data = p.tpm2b(MAX_BUFFER)?.to_vec();
                let nv = self.nv_access(handles[0], handles[1], true)?;
                if nv.kind() != NT_EXTEND {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                let mut old = nv.data.clone();
                old.resize(nv.data_size as usize, 0);
                let new = crypto::hash(nv.name_alg, &[&old, &data]).expect("name alg");
                self.nv_store(handles[1], new);
            }
            0x14E => {
                // NV_Read
                let size = p.u16()? as usize;
                p.next_param();
                let offset = p.u16()? as usize;
                let nv = self.nv_access(handles[0], handles[1], false)?;
                if !nv.written() {
                    return Err(rc::NV_UNINITIALIZED);
                }
                if size > MAX_BUFFER {
                    return Err(rc::param(rc::VALUE, 1));
                }
                if offset + size > nv.data_size as usize {
                    return Err(rc::NV_RANGE);
                }
                let mut contents = nv.data.clone();
                contents.resize(nv.data_size as usize, 0);
                out.tpm2b(&contents[offset..offset + size]);
            }
            0x138 => {
                // NV_WriteLock
                let nv = self.nv_access(handles[0], handles[1], true)?;
                if !nv.has(NV_WRITEDEFINE) && !nv.has(NV_WRITE_STCLEAR) {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                self.state.nv.get_mut(&handles[1]).unwrap().attributes |= NV_WRITELOCKED;
                self.commit();
            }
            0x14F => {
                // NV_ReadLock
                let nv = self.nv_access(handles[0], handles[1], false)?;
                if !nv.has(NV_READ_STCLEAR) {
                    return Err(rc::handle(rc::ATTRIBUTES, 2));
                }
                self.state.nv.get_mut(&handles[1]).unwrap().attributes |= NV_READLOCKED;
                self.commit();
            }
            0x13B => {
                // NV_ChangeAuth (ADMIN role: only with a policy session)
                let new_auth = p.tpm2b(64)?.to_vec();
                let nv = self.state.nv.get_mut(&handles[0]).unwrap();
                if new_auth.len() > digest_size(nv.name_alg).expect("name alg") {
                    return Err(rc::param(rc::SIZE, 1));
                }
                nv.auth = new_auth;
                self.commit();
            }
            _ => return Err(rc::COMMAND_CODE),
        }
        Ok(())
    }

    fn nv_define_space(&mut self, auth: u32, p: &mut Reader) -> Result<(), Rc> {
        let new_auth = p.tpm2b(64)?.to_vec();
        p.next_param();
        let public = p.tpm2b(MAX_COMMAND)?;
        let mut r = Reader::new(public);
        r.param = 2;
        let index = r.u32()?;
        let name_alg = r.u16()?;
        let attributes = r.u32()?;
        let auth_policy = r.tpm2b(64)?.to_vec();
        let data_size = r.u16()?;
        if r.remaining() != 0 {
            return Err(rc::param(rc::SIZE, 2));
        }
        let ds = digest_size(name_alg).ok_or(rc::param(rc::HASH, 2))?;
        if index >> 24 != 0x01 {
            return Err(rc::param(rc::VALUE, 2));
        }
        if new_auth.len() > ds {
            return Err(rc::param(rc::SIZE, 1));
        }
        if !auth_policy.is_empty() && auth_policy.len() != ds {
            return Err(rc::param(rc::SIZE, 2));
        }
        let nv = NvIndex { name_alg, attributes, auth_policy, auth: new_auth, data_size, data: Vec::new() };
        let attr_err = Err(rc::param(rc::ATTRIBUTES, 2));
        let any_write = NV_PPWRITE | NV_OWNERWRITE | NV_AUTHWRITE | NV_POLICYWRITE;
        let any_read = NV_PPREAD | NV_OWNERREAD | NV_AUTHREAD | NV_POLICYREAD;
        if attributes & NV_RESERVED != 0
            || attributes & any_write == 0
            || attributes & any_read == 0
            || attributes & (NV_WRITTEN | NV_WRITELOCKED | NV_READLOCKED) != 0
            || nv.platform() != (auth == RH_PLATFORM)
        {
            return attr_err;
        }
        let size_ok = match nv.kind() {
            NT_ORDINARY => data_size <= MAX_NV_INDEX_SIZE,
            NT_COUNTER | NT_BITS => data_size == 8,
            NT_EXTEND => data_size as usize == ds,
            _ => return attr_err, // PIN indices are not supported
        };
        if !size_ok {
            return Err(rc::param(rc::SIZE, 2));
        }
        if self.state.nv.contains_key(&index) {
            return Err(rc::NV_DEFINED);
        }
        if self.state.nv.len() >= MAX_NV_INDICES {
            return Err(rc::NV_SPACE);
        }
        self.state.nv.insert(index, nv);
        self.commit();
        Ok(())
    }
}
