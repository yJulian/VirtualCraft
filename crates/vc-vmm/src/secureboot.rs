//! Secure Boot key enrollment: writes the authenticated variables PK, KEK
//! and db straight into an OVMF variable store (`OVMF_VARS.fd`), so a new
//! VM starts with Secure Boot enabled and the usual Microsoft keys without
//! running `EnrollDefaultKeys.efi` in the guest.
//!
//! The store is an EDK2 firmware volume holding a variable store in the
//! "authenticated" format (`gEfiAuthenticatedVariableGuid`, format 0x5a).
//! Variables enrolled this way are stored exactly as the firmware stores
//! them after a successful signed `SetVariable()`: attributes with
//! `TIME_BASED_AUTHENTICATED_WRITE_ACCESS`, the payload (an EFI signature
//! list) without the authentication descriptor. With a PK present the
//! firmware starts in User Mode, and `SecureBootEnable` = 1 turns the
//! enforcement on.
//!
//! The certificates (`firmware/secureboot/*.der`) are public: the Microsoft
//! ones come from <https://github.com/microsoft/secureboot_objects>
//! (`PreSignedObjects`), see `firmware/README.md`.

use anyhow::{bail, ensure, Context, Result};

const PK_DER: &[u8] = include_bytes!("../../../firmware/secureboot/VirtualCraftPK.der");

/// Key exchange keys: Microsoft KEK CA 2011 and KEK 2K CA 2023.
const KEK_DER: [&[u8]; 2] = [
    include_bytes!("../../../firmware/secureboot/MicCorKEKCA2011.der"),
    include_bytes!("../../../firmware/secureboot/MicCorKEK2KCA2023.der"),
];

/// Signature database: Windows Production PCA 2011, UEFI CA 2011 and the
/// 2023 successors (Windows UEFI CA, UEFI CA, Option ROM UEFI CA).
const DB_DER: [&[u8]; 5] = [
    include_bytes!("../../../firmware/secureboot/MicWinProPCA2011.der"),
    include_bytes!("../../../firmware/secureboot/MicCorUEFCA2011.der"),
    include_bytes!("../../../firmware/secureboot/WindowsUEFICA2023.der"),
    include_bytes!("../../../firmware/secureboot/MicrosoftUEFICA2023.der"),
    include_bytes!("../../../firmware/secureboot/MicrosoftOptionROMUEFICA2023.der"),
];

type Guid = [u8; 16];

/// Builds a GUID in the mixed-endian EFI byte order.
const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]]
}

const EFI_GLOBAL_VARIABLE: Guid = guid(0x8be4df61, 0x93ca, 0x11d2, [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);
const EFI_IMAGE_SECURITY_DATABASE: Guid =
    guid(0xd719b2cb, 0x3d3a, 0x4596, [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f]);
const SECURE_BOOT_ENABLE_GUID: Guid =
    guid(0xf0a30bc7, 0xaf08, 0x4556, [0x99, 0xc4, 0x00, 0x10, 0x09, 0xc9, 0x3a, 0x44]);
const EFI_CERT_X509_GUID: Guid = guid(0xa5c059a1, 0x94e4, 0x4aa7, [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72]);
const AUTHENTICATED_VARIABLE_GUID: Guid =
    guid(0xaaf32c78, 0x947b, 0x439a, [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92]);

/// Signature owner of the Microsoft certificates (Microsoft's own GUID).
const OWNER_MICROSOFT: Guid = guid(0x77fa9abd, 0x0359, 0x4d32, [0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b]);
/// Signature owner of the VirtualCraft platform key.
const OWNER_VIRTUALCRAFT: Guid = guid(0x5e1c0f6a, 0x7b34, 0x4c1e, [0x9a, 0x2d, 0x56, 0x69, 0x72, 0x74, 0x43, 0x72]);

const ATTR_NV: u32 = 0x01;
const ATTR_BS: u32 = 0x02;
const ATTR_RT: u32 = 0x04;
const ATTR_TIME_BASED_AUTH: u32 = 0x20;

const VARIABLE_START_ID: u16 = 0x55AA;
const VAR_ADDED: u8 = 0x3f;
const VAR_DELETED_BIT: u8 = !0x02; // clearing this bit marks a variable deleted
const VAR_HEADER_SIZE: usize = 60;
const STORE_HEADER_SIZE: usize = 28;
const STORE_FORMATTED: u8 = 0x5a;
const STORE_HEALTHY: u8 = 0xfe;

/// Timestamp of the enrolled variables (any valid time; signed updates
/// from Microsoft must be newer).
const ENROLL_TIME: [u8; 16] = [0xDA, 0x07, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // 2010-01-01 00:00:00

/// One entry of a variable store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub vendor: Guid,
    pub attributes: u32,
    pub data: Vec<u8>,
    /// Only variables in state "added" are live.
    pub live: bool,
}

/// `EFI_SIGNATURE_LIST` with one X.509 certificate.
fn x509_signature_list(owner: &Guid, cert: &[u8]) -> Vec<u8> {
    let sig_size = 16 + cert.len();
    let mut v = Vec::with_capacity(28 + sig_size);
    v.extend_from_slice(&EFI_CERT_X509_GUID);
    v.extend_from_slice(&((28 + sig_size) as u32).to_le_bytes()); // SignatureListSize
    v.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize
    v.extend_from_slice(&(sig_size as u32).to_le_bytes()); // SignatureSize
    v.extend_from_slice(owner);
    v.extend_from_slice(cert);
    v
}

fn signature_lists(owner: &Guid, certs: &[&[u8]]) -> Vec<u8> {
    certs.iter().flat_map(|c| x509_signature_list(owner, c)).collect()
}

/// Location of the variable area inside a firmware volume image.
struct Store {
    /// Offset of the first variable.
    first: usize,
    /// End of the variable area.
    end: usize,
}

fn locate_store(img: &[u8]) -> Result<Store> {
    ensure!(img.len() > 64 && &img[40..44] == b"_FVH", "not a firmware volume (no _FVH signature)");
    let header_len = u16::from_le_bytes([img[48], img[49]]) as usize;
    ensure!(header_len + STORE_HEADER_SIZE <= img.len(), "firmware volume header is truncated");
    let sh = &img[header_len..header_len + STORE_HEADER_SIZE];
    ensure!(
        sh[..16] == AUTHENTICATED_VARIABLE_GUID,
        "variable store is not in the authenticated format (OVMF without Secure Boot support?)"
    );
    let size = u32::from_le_bytes(sh[16..20].try_into().unwrap()) as usize;
    ensure!(sh[20] == STORE_FORMATTED && sh[21] == STORE_HEALTHY, "variable store is not formatted");
    ensure!(header_len + size <= img.len() && size > STORE_HEADER_SIZE, "variable store size is invalid");
    Ok(Store { first: header_len + STORE_HEADER_SIZE, end: header_len + size })
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Parses all variables of a store image (live and deleted ones). Returns
/// them together with the offset where the free space starts.
fn parse_store(img: &[u8]) -> Result<(Vec<(usize, Variable)>, usize)> {
    let store = locate_store(img)?;
    let mut vars = Vec::new();
    let mut pos = store.first;
    while pos + VAR_HEADER_SIZE <= store.end {
        if u16::from_le_bytes([img[pos], img[pos + 1]]) != VARIABLE_START_ID {
            break;
        }
        let state = img[pos + 2];
        let attributes = u32::from_le_bytes(img[pos + 4..pos + 8].try_into().unwrap());
        let name_size = u32::from_le_bytes(img[pos + 36..pos + 40].try_into().unwrap()) as usize;
        let data_size = u32::from_le_bytes(img[pos + 40..pos + 44].try_into().unwrap()) as usize;
        let vendor: Guid = img[pos + 44..pos + 60].try_into().unwrap();
        let body = pos + VAR_HEADER_SIZE;
        let total = name_size.checked_add(data_size).context("variable size overflows")?;
        ensure!(body + total <= store.end, "variable at {pos:#x} exceeds the store");
        ensure!(name_size % 2 == 0, "variable name has an odd size");
        let units: Vec<u16> = img[body..body + name_size]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        vars.push((
            pos,
            Variable {
                name: String::from_utf16_lossy(&units),
                vendor,
                attributes,
                data: img[body + name_size..body + total].to_vec(),
                live: state == VAR_ADDED,
            },
        ));
        pos = align4(body + total);
    }
    Ok((vars, pos))
}

/// All variables of a store image.
pub fn read_variables(img: &[u8]) -> Result<Vec<Variable>> {
    Ok(parse_store(img)?.0.into_iter().map(|(_, v)| v).collect())
}

/// Appends a variable; an existing live one with the same name and vendor
/// is marked deleted first.
fn put_variable(img: &mut [u8], name: &str, vendor: &Guid, attributes: u32, data: &[u8]) -> Result<()> {
    let store = locate_store(img)?;
    let (vars, free) = parse_store(img)?;
    for (pos, v) in &vars {
        if v.live && v.name == name && v.vendor == *vendor {
            img[pos + 2] &= VAR_DELETED_BIT;
        }
    }
    let name_utf16: Vec<u8> = name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    let total = VAR_HEADER_SIZE + name_utf16.len() + data.len();
    if free + total > store.end {
        bail!("the variable store is full (cannot enroll {name})");
    }
    let mut h = Vec::with_capacity(total);
    h.extend_from_slice(&VARIABLE_START_ID.to_le_bytes());
    h.push(VAR_ADDED);
    h.push(0);
    h.extend_from_slice(&attributes.to_le_bytes());
    h.extend_from_slice(&0u64.to_le_bytes()); // MonotonicCount
    h.extend_from_slice(&ENROLL_TIME);
    h.extend_from_slice(&0u32.to_le_bytes()); // PubKeyIndex
    h.extend_from_slice(&(name_utf16.len() as u32).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.extend_from_slice(vendor);
    h.extend_from_slice(&name_utf16);
    h.extend_from_slice(data);
    img[free..free + total].copy_from_slice(&h);
    // Padding between variables stays erased flash (0xff), as the firmware leaves it.
    Ok(())
}

/// Takes an empty OVMF variable store and enrolls the default keys:
/// PK = VirtualCraft platform key, KEK = Microsoft KEK CA 2011 + 2023,
/// db = Microsoft Windows/UEFI CAs (2011 and 2023); Secure Boot is on.
pub fn enroll_default_keys(mut vars: Vec<u8>) -> Result<Vec<u8>> {
    let auth = ATTR_NV | ATTR_BS | ATTR_RT | ATTR_TIME_BASED_AUTH;
    let kek = signature_lists(&OWNER_MICROSOFT, &KEK_DER);
    let db = signature_lists(&OWNER_MICROSOFT, &DB_DER);
    let pk = x509_signature_list(&OWNER_VIRTUALCRAFT, PK_DER);
    // Order as in the keys' hierarchy; PK last so a half-written store would stay in Setup Mode.
    put_variable(&mut vars, "db", &EFI_IMAGE_SECURITY_DATABASE, auth, &db).context("enroll db")?;
    put_variable(&mut vars, "KEK", &EFI_GLOBAL_VARIABLE, auth, &kek).context("enroll KEK")?;
    put_variable(&mut vars, "PK", &EFI_GLOBAL_VARIABLE, auth, &pk).context("enroll PK")?;
    put_variable(&mut vars, "SecureBootEnable", &SECURE_BOOT_ENABLE_GUID, ATTR_NV | ATTR_BS, &[1])
        .context("enable Secure Boot")?;
    Ok(vars)
}

/// Decides whether an existing variable store has to be recreated for the
/// configured Secure Boot state, and returns the new store if so (`template`
/// is the plain OVMF_VARS). Stores with foreign keys (enrolled by the guest
/// or by hand) are left alone when Secure Boot is wanted; when it is not,
/// only a store with the VirtualCraft platform key is reset. Boot entries
/// of the guest are lost with the reset.
pub fn reconcile(existing: Option<&[u8]>, template: &[u8], want: bool) -> Result<Option<Vec<u8>>> {
    let pk_data = match existing {
        None => None,
        Some(img) => read_variables(img)
            .context("read the UEFI variable store")?
            .into_iter()
            .find(|v| v.live && v.name == "PK" && v.vendor == EFI_GLOBAL_VARIABLE)
            .map(|v| v.data),
    };
    let has_pk = pk_data.as_ref().is_some_and(|d| !d.is_empty());
    let ours = pk_data.is_some_and(|d| d == x509_signature_list(&OWNER_VIRTUALCRAFT, PK_DER));
    Ok(match (existing, want) {
        (None, true) => Some(enroll_default_keys(template.to_vec())?),
        (None, false) => Some(template.to_vec()),
        (Some(_), true) if !has_pk => Some(enroll_default_keys(template.to_vec())?),
        (Some(_), false) if ours => Some(template.to_vec()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal empty store: FV header (72 bytes) + store header + free space.
    fn empty_store(size: usize) -> Vec<u8> {
        let mut img = vec![0xffu8; size];
        img[..40].fill(0);
        img[40..44].copy_from_slice(b"_FVH");
        img[48..50].copy_from_slice(&72u16.to_le_bytes());
        img[72..88].copy_from_slice(&AUTHENTICATED_VARIABLE_GUID);
        img[88..92].copy_from_slice(&((size - 72) as u32).to_le_bytes());
        img[92] = STORE_FORMATTED;
        img[93] = STORE_HEALTHY;
        img[94..100].fill(0);
        img
    }

    #[test]
    fn enrolled_keys_parse_back() {
        let img = enroll_default_keys(empty_store(0x20000)).unwrap();
        let vars = read_variables(&img).unwrap();
        let find = |n: &str| vars.iter().find(|v| v.name == n).unwrap();
        assert_eq!(vars.len(), 4);
        assert_eq!(find("PK").vendor, EFI_GLOBAL_VARIABLE);
        assert_eq!(find("PK").attributes, 0x27);
        assert_eq!(find("PK").data, x509_signature_list(&OWNER_VIRTUALCRAFT, PK_DER));
        assert_eq!(find("KEK").data.len(), KEK_DER.iter().map(|c| 44 + c.len()).sum::<usize>());
        assert_eq!(find("db").vendor, EFI_IMAGE_SECURITY_DATABASE);
        assert_eq!(find("db").data.len(), DB_DER.iter().map(|c| 44 + c.len()).sum::<usize>());
        assert_eq!(find("SecureBootEnable").data, [1]);
        assert!(vars.iter().all(|v| v.live));
    }

    #[test]
    fn re_enrolling_replaces() {
        let img = enroll_default_keys(enroll_default_keys(empty_store(0x20000)).unwrap()).unwrap();
        let vars = read_variables(&img).unwrap();
        assert_eq!(vars.iter().filter(|v| v.live).count(), 4);
        assert_eq!(vars.iter().filter(|v| !v.live).count(), 4);
    }

    #[test]
    fn reconcile_follows_the_setting() {
        let tpl = empty_store(0x20000);
        let on = reconcile(None, &tpl, true).unwrap().unwrap();
        assert!(read_variables(&on).unwrap().iter().any(|v| v.name == "PK"));
        assert!(reconcile(Some(&on), &tpl, true).unwrap().is_none());
        assert_eq!(reconcile(Some(&on), &tpl, false).unwrap().unwrap(), tpl);
        assert!(reconcile(Some(&tpl), &tpl, false).unwrap().is_none());
        assert!(reconcile(Some(&tpl), &tpl, true).unwrap().is_some());
    }

    #[test]
    fn rejects_wrong_store_and_full_store() {
        assert!(enroll_default_keys(vec![0xff; 4096]).is_err());
        assert!(enroll_default_keys(empty_store(0x1000)).is_err());
    }

    #[test]
    fn bundled_template_if_present() {
        let vars = include_bytes!("../../../firmware/OVMF_VARS.fd").to_vec();
        assert!(read_variables(&vars).unwrap().is_empty());
        let img = enroll_default_keys(vars).unwrap();
        assert!(read_variables(&img).unwrap().iter().any(|v| v.name == "PK"));
    }
}
