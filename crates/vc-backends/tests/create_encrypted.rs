//! New VMs with an encrypted TPM state: decided before anything is made,
//! encrypted before the guest first starts, and removed again if it fails.
//! The tests never use the user account's store (`account_store: false`).

use std::fs;
use std::path::{Path, PathBuf};

use vc_backends::ops::{self, tpm_encryption_default, CreateSpec, TpmEncryption, TpmEncryptionDefault as D};
use vc_backends::Backends;
use vc_core::tpmkey::{self, Status, UnlockError};
use vc_core::{BackendKind, GpuMode, Library, OsType};

const PASS: &str = "fake-create-passphrase";

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!("vc-create-enc-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Always inside the test's own folder: `dir` is where VMs go, not the library's own default.
fn windows(tmp: &Temp, name: &str) -> CreateSpec {
    CreateSpec { name: name.into(), os: OsType::Windows, disk_size: Some(0), dir: Some(vms(tmp)), ..Default::default() }
}

fn vms(tmp: &Temp) -> PathBuf {
    tmp.0.join("vms")
}

fn encryption(passphrase: &str) -> TpmEncryption {
    TpmEncryption { passphrase: passphrase.to_string().into(), account_store: false }
}

fn vm_dirs(tmp: &Temp) -> Vec<PathBuf> {
    fs::read_dir(vms(tmp)).map(|d| d.map(|e| e.unwrap().path()).collect()).unwrap_or_default()
}

fn contains(data: &[u8], text: &str) -> bool {
    data.windows(text.len()).any(|w| w == text.as_bytes())
}

#[test]
fn preselected_for_windows_with_a_tpm_on_the_native_backend() {
    let (auto, none) = (BackendKind::Auto, GpuMode::None);
    // Windows 11 (or, where only "Windows" is known, Windows).
    assert_eq!(tpm_encryption_default(true, auto, none, true), D::Preselected);
    assert_eq!(tpm_encryption_default(true, BackendKind::Native, none, true), D::Preselected);
    // Other systems: possible, but off.
    assert_eq!(tpm_encryption_default(true, auto, none, false), D::Offered);
    // Without a TPM, or where the Hyper-V backend keeps its own: nothing to encrypt.
    for windows11 in [true, false] {
        assert_eq!(tpm_encryption_default(false, auto, none, windows11), D::Unavailable);
        assert_eq!(tpm_encryption_default(true, BackendKind::HyperV, none, windows11), D::Unavailable);
        assert_eq!(tpm_encryption_default(true, auto, GpuMode::Partition, windows11), D::Unavailable);
    }
}

#[test]
fn the_note_for_a_plain_state_only_for_windows_with_a_tpm() {
    let note = |os, tpm: bool, gpu| {
        let mut cfg = vc_core::VmConfig::new("Win", os);
        cfg.hardware.tpm = tpm;
        cfg.hardware.gpu = gpu;
        ops::tpm_plain_note(&cfg)
    };
    let text = note(OsType::Windows, true, GpuMode::None).unwrap();
    assert!(text.contains("tpm encrypt") && text.contains("“Win”"), "{text}");
    assert!(note(OsType::Windows, false, GpuMode::None).is_none());
    assert!(note(OsType::Windows, true, GpuMode::Partition).is_none());
    assert!(note(OsType::Linux, true, GpuMode::None).is_none());
}

#[test]
fn created_encrypted_and_the_state_is_never_plain() {
    let tmp = Temp::new("ok");
    let mut lib = Library::open_at(tmp.0.clone(), false).unwrap();
    let enc = encryption(PASS);
    let (b, notes) = ops::create_vm_encrypted(&mut lib, &Backends::new(), &windows(&tmp, "Win"), Some(&enc)).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert!(b.config.hardware.tpm);
    assert_eq!(lib.bundles().len(), 1);
    assert_eq!(tpmkey::status(&b).unwrap(), Status::Encrypted { passphrase: true, os_store: false });

    // A state exists before any start, and it opens with the passphrase only.
    let state = fs::read(b.tpm_state_path()).unwrap();
    assert!(!contains(&state, "\"sps\""), "the state is readable");
    tpmkey::unlock(&b, Some(PASS)).unwrap();
    for file in fs::read_dir(b.nvram_dir()).unwrap() {
        let path = file.unwrap().path();
        assert!(path.extension().is_some_and(|e| e == "json"), "left over: {}", path.display());
        assert!(!contains(&fs::read(&path).unwrap(), PASS), "the passphrase is in {}", path.display());
    }
    let e = tpmkey::key_for_start(&b, None).map(|_| ()).unwrap_err();
    assert!(matches!(e.downcast_ref::<UnlockError>(), Some(UnlockError::NeedsPassphrase(_))), "{e:#}");
    let e = tpmkey::key_for_start(&b, Some("another-fake-passphrase")).map(|_| ()).unwrap_err();
    assert_eq!(e.downcast_ref::<UnlockError>(), Some(&UnlockError::WrongPassphrase));

    // The VM process gets the key, opens the state with it and a new TPM would never replace it.
    let key = tpmkey::key_for_start(&b, Some(PASS)).unwrap().unwrap();
    assert!(tpmkey::keys_in_process(&b, Some(&key)).unwrap().state.is_some());
    key.open(tpmkey::Purpose::State, &state).unwrap();
}

#[test]
fn without_a_passphrase_everything_stays_as_before() {
    let tmp = Temp::new("plain");
    let mut lib = Library::open_at(tmp.0.clone(), false).unwrap();
    let (b, notes) = ops::create_vm(&mut lib, &Backends::new(), &windows(&tmp, "Plain")).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(tpmkey::status(&b).unwrap(), Status::Plain);
    assert!(!b.tpm_state_path().exists() && !b.nvram_dir().join(tpmkey::KEY_FILE).exists());
}

#[test]
fn rejected_before_anything_is_made() {
    let tmp = Temp::new("rejected");
    let mut lib = Library::open_at(tmp.0.clone(), false).unwrap();
    let backends = Backends::new();
    let short = ops::create_vm_encrypted(&mut lib, &backends, &windows(&tmp, "Short"), Some(&encryption("short")));
    assert!(format!("{:#}", short.unwrap_err()).contains("at least"));
    let no_tpm = CreateSpec { tpm: Some(false), ..windows(&tmp, "NoTpm") };
    assert!(ops::create_vm_encrypted(&mut lib, &backends, &no_tpm, Some(&encryption(PASS))).is_err());
    let hyperv = CreateSpec { backend: BackendKind::HyperV, ..windows(&tmp, "HyperV") };
    assert!(ops::create_vm_encrypted(&mut lib, &backends, &hyperv, Some(&encryption(PASS))).is_err());
    assert!(vm_dirs(&tmp).is_empty(), "{:?}", vm_dirs(&tmp));
    assert!(lib.bundles().is_empty());
}

#[test]
fn a_failure_removes_the_vm_again() {
    let tmp = Temp::new("failure");
    let mut lib = Library::open_at(tmp.0.clone(), false).unwrap();
    let backends = Backends::new();
    let enc = encryption(PASS);

    // Before the encryption: the disk image to attach is missing.
    let spec = CreateSpec { attach: Some(tmp.0.join("missing.vhdx")), copy: true, ..windows(&tmp, "NoDisk") };
    assert!(ops::create_vm_encrypted(&mut lib, &backends, &spec, Some(&enc)).is_err());
    assert!(vm_dirs(&tmp).is_empty(), "{:?}", vm_dirs(&tmp));

    // After it: the library cannot be saved (a folder is where its temporary file goes).
    fs::create_dir(tmp.0.join("library.toml.tmp")).unwrap();
    let e = ops::create_vm_encrypted(&mut lib, &backends, &windows(&tmp, "NoLibrary"), Some(&enc)).unwrap_err();
    assert!(!format!("{e:#}").contains(PASS));
    assert!(vm_dirs(&tmp).is_empty(), "the VM and its TPM state are removed: {:?}", vm_dirs(&tmp));
    assert!(lib.bundles().is_empty());
}

#[test]
fn no_secret_in_debug_output() {
    let enc = encryption(PASS);
    assert!(!format!("{enc:?}").contains(PASS), "{enc:?}");
    assert!(!format!("{:?}", Some(&enc)).contains(PASS));
    let cloned = enc.clone();
    assert!(!format!("{cloned:?}").contains(PASS));
    // Neither does the key file, the VM's settings or an error.
    let tmp = Temp::new("debug");
    let mut lib = Library::open_at(tmp.0.clone(), false).unwrap();
    let (b, _) = ops::create_vm_encrypted(&mut lib, &Backends::new(), &windows(&tmp, "Debug"), Some(&enc)).unwrap();
    let files: Vec<&Path> = vec![&b.root];
    for root in files {
        for entry in walk(root) {
            assert!(!contains(&fs::read(&entry).unwrap(), PASS), "the passphrase is in {}", entry.display());
        }
    }
    let wrong = tpmkey::unlock(&b, Some("another-fake-passphrase")).map(|_| ()).unwrap_err();
    assert!(!format!("{wrong:?} {wrong:#}").contains(PASS));
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}
