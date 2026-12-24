use std::cell::Cell;
#[cfg(not(windows))]
use std::cell::RefCell;

use super::*;
use crate::config::{Disk, DiskFormat, DiskInterface, OsType, VmConfig};
use crate::package::{pack, unpack, PackOptions};

const PASS: &str = "fake-test-passphrase";
const OTHER: &str = "another-fake-passphrase";

thread_local! {
    /// Checkpoints left until the simulated crash (`None`: never).
    static CRASH_IN: Cell<Option<u32>> = const { Cell::new(None) };
    /// Free disk space that conversions see (`None`: the real one).
    pub(super) static FREE_SPACE: Cell<Option<u64>> = const { Cell::new(None) };
    #[cfg(not(windows))]
    pub(super) static SECRET_TOOL: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub(super) fn checkpoint() -> Result<()> {
    CRASH_IN.with(|c| match c.get() {
        Some(0) => bail!("simulated crash"),
        Some(n) => {
            c.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    })
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A VM with a TPM, one snapshot (of state A) and a current state B.
fn vm(name: &str) -> (Temp, VmBundle, Vec<u8>, Vec<u8>) {
    let tmp = Temp(std::env::temp_dir().join(format!("vc-tpmkey-{name}-{}", Uuid::new_v4())));
    let mut cfg = VmConfig::new(name, OsType::Linux);
    cfg.hardware.tpm = true;
    cfg.disks.push(Disk {
        file: "disks/disk0.vhdx".into(),
        format: DiskFormat::Vhdx,
        interface: DiskInterface::Sata,
        readonly: false,
        cdrom: false,
        limit: Default::default(),
    });
    let vm = VmBundle::create(&tmp.0, cfg).unwrap();
    vc_disk::vhdx::create_dynamic(&vm.root.join("disks/disk0.vhdx"), 16 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
    fs::create_dir_all(vm.nvram_dir()).unwrap();
    let (a, b) = (vc_tpm::new_state().to_vec(), vc_tpm::new_state().to_vec());
    fs::write(vm.tpm_state_path(), &a).unwrap();
    snapshot::create(&vm, "A").unwrap();
    fs::write(vm.tpm_state_path(), &b).unwrap();
    (tmp, vm, a, b)
}

/// A plain machine state with `memory` in it.
fn machine_state(memory: &str) -> Vec<u8> {
    let machine = br#"{"cpus":2,"cpu":{"model":"host"}}"#;
    let mut f = [&statefile::MAGIC[..], &statefile::PLAIN.to_le_bytes(), &7u16.to_le_bytes(), b"machine", &[0]].concat();
    f.extend_from_slice(&(machine.len() as u64).to_le_bytes());
    f.extend_from_slice(machine);
    f.extend_from_slice(memory.repeat(60_000).as_bytes());
    f
}

const MEMORY: &str = "volume key in the guest's memory";

/// Makes the VM's snapshot `name` a live one with this machine state.
fn make_live(vm: &VmBundle, name: &str, state: &[u8]) -> ResumeState {
    let mut tree = snapshot::load(vm).unwrap();
    let s = tree.snapshots.iter_mut().find(|s| s.name == name).unwrap();
    let rel = PathBuf::from(format!("snapshots/{}.vmstate", name.to_lowercase()));
    s.state = Some(rel.clone());
    let state_of = ResumeState { id: s.id, path: vm.resolve(&rel) };
    fs::create_dir_all(vm.snapshots_dir()).unwrap();
    fs::write(&state_of.path, state).unwrap();
    snapshot::save(vm, &tree).unwrap();
    state_of
}

fn opened_state(vm: &VmBundle, s: &ResumeState, passphrase: &str) -> Vec<u8> {
    use std::io::Read;
    let key = unlock(vm, Some(passphrase)).unwrap();
    let mut data = Vec::new();
    let access = state_access(vm, s.id, Some(&key)).unwrap();
    access.open(&s.path).unwrap().expect("encrypted").read_to_end(&mut data).unwrap();
    data
}

/// A key file as made before machine states were encrypted.
fn turn_into_version_1(vm: &VmBundle, passphrase: &str) {
    let mut file = load(vm).unwrap().unwrap();
    let key = file.open_passphrase(passphrase).unwrap();
    file.version = 1;
    file.protectors.clear();
    file.set_passphrase(&key, passphrase).unwrap();
    file.save(vm).unwrap();
}

fn opened(vm: &VmBundle, passphrase: &str) -> Vec<u8> {
    let key = unlock(vm, Some(passphrase)).unwrap();
    key.open(Purpose::State, &fs::read(vm.tpm_state_path()).unwrap()).unwrap().to_vec()
}

fn unlock_error(r: Result<impl Sized>) -> UnlockError {
    r.map(|_| ()).unwrap_err().downcast::<UnlockError>().expect("unlock error")
}

/// All files of the bundle, for "nothing changed" and "no plain text left".
fn files(vm: &VmBundle) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out: Vec<_> =
        fs::read_dir(vm.nvram_dir()).unwrap().map(|e| e.unwrap().path()).map(|p| (p.clone(), fs::read(p).unwrap())).collect();
    out.sort();
    out
}

fn seed(state: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(state).unwrap();
    v["sps"].as_str().unwrap().to_string()
}

fn contains(data: &[u8], text: &str) -> bool {
    data.windows(text.len()).any(|w| w == text.as_bytes())
}

#[test]
fn encrypt_and_decrypt_with_snapshots() {
    let (_t, vm, a, b) = vm("round");
    // What an interrupted write of a plain state leaves behind.
    fs::write(vm.nvram_dir().join("tpm2.tmp"), &a[..100]).unwrap();
    assert_eq!(status(&vm).unwrap(), Status::Plain);
    assert!(key_for_start(&vm, None).unwrap().is_none());
    assert!(encrypt(&vm, "short", false).is_err());

    assert_eq!(encrypt(&vm, PASS, false).unwrap(), None);
    assert_eq!(status(&vm).unwrap(), Status::Encrypted { passphrase: true, os_store: false });
    for (path, data) in files(&vm) {
        assert!(path.extension().is_some_and(|e| e == "json"), "{}", path.display());
        for state in [&a, &b] {
            assert!(!contains(&data, &seed(state)), "seed in {}", path.display());
        }
    }
    assert_eq!(opened(&vm, PASS), b);
    assert!(matches!(unlock_error(key_for_start(&vm, None)), UnlockError::NeedsPassphrase(_)));
    assert_eq!(unlock_error(key_for_start(&vm, Some(OTHER))), UnlockError::WrongPassphrase);
    assert!(format!("{:#}", encrypt(&vm, PASS, false).unwrap_err()).contains("already encrypted"));

    // The VM process seals with a fresh nonce each time and reads it back.
    let key = key_for_start(&vm, Some(PASS)).unwrap().unwrap();
    let passed = StateKey::from_line(&key.to_line()).unwrap();
    let keys = keys_in_process(&vm, Some(&passed)).unwrap();
    assert!(keys_in_process(&vm, None).is_err());
    let before = fs::read(vm.tpm_state_path()).unwrap();
    drop(vc_tpm::Tpm::open_with(Some(&vm.tpm_state_path()), keys.state.as_ref()).unwrap());
    assert_ne!(fs::read(vm.tpm_state_path()).unwrap(), before);
    assert_eq!(seed(&opened(&vm, PASS)), seed(&b));

    // Restoring the snapshot brings its (now encrypted) state back.
    let snap = snapshot::load(&vm).unwrap().snapshots[0].id;
    snapshot::restore(&vm, snap).unwrap();
    assert_eq!(opened(&vm, PASS), a);

    assert_eq!(unlock_error(decrypt(&vm, Some(OTHER))), UnlockError::WrongPassphrase);
    decrypt(&vm, Some(PASS)).unwrap();
    assert_eq!(status(&vm).unwrap(), Status::Plain);
    assert!(files(&vm).iter().all(|(_, data)| *data == a), "both the state and the snapshot are plain A");
    assert!(!key_path(&vm).exists());
}

#[test]
fn passphrase_changes() {
    let (_t, vm, _, b) = vm("change");
    encrypt(&vm, PASS, false).unwrap();
    assert_eq!(unlock_error(change_passphrase(&vm, Some(OTHER), OTHER)), UnlockError::WrongPassphrase);
    change_passphrase(&vm, Some(PASS), OTHER).unwrap();
    assert_eq!(unlock_error(unlock(&vm, Some(PASS))), UnlockError::WrongPassphrase);
    assert_eq!(opened(&vm, OTHER), b);
    // Snapshots follow, as the data key stays the same.
    snapshot::restore(&vm, snapshot::load(&vm).unwrap().snapshots[0].id).unwrap();
    unlock(&vm, Some(OTHER)).unwrap();
    assert!(forget(&vm).is_err(), "there is no account protector");
}

#[test]
fn a_new_vm_gets_its_state_when_encrypted() {
    let (_t, vm, ..) = vm("new");
    fs::remove_dir_all(vm.nvram_dir()).unwrap();
    encrypt(&vm, PASS, false).unwrap();
    unlock(&vm, Some(PASS)).unwrap();
}

#[test]
fn unusable_states_refuse_the_start_and_stay() {
    let (_t, vm, _, _) = vm("broken");
    encrypt(&vm, PASS, false).unwrap();
    let path = vm.tpm_state_path();
    let good = fs::read(&path).unwrap();
    let key = unlock(&vm, Some(PASS)).unwrap();

    let refuse = |what: &str, data: Option<&[u8]>| {
        match data {
            Some(d) => fs::write(&path, d).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let before = files(&vm);
        let e = key_for_start(&vm, Some(PASS)).map(|_| ()).unwrap_err();
        assert!(e.downcast_ref::<UnlockError>().is_none(), "{what}: a passphrase does not help: {e:#}");
        assert!(vc_tpm::Tpm::open_with(Some(&path), Some(&key)).is_err(), "{what}: TPM opened");
        assert!(encrypt(&vm, PASS, false).is_err() || what == "plain", "{what}: encrypted again");
        if what != "plain" {
            assert!(decrypt(&vm, Some(PASS)).is_err(), "{what}: decrypted");
            assert_eq!(files(&vm), before, "{what}: files were touched");
        }
    };
    let mut flipped = good.clone();
    let pos = flipped.len() - 40;
    flipped[pos] = if flipped[pos] == b'0' { b'1' } else { b'0' };
    refuse("tampered", Some(&flipped));
    refuse("truncated", Some(&good[..good.len() / 2]));
    refuse("empty", Some(b""));
    refuse("missing", None);
    refuse("volatile box as state", Some(&key.seal(Purpose::Volatile, &vc_tpm::new_state())));
    refuse("plain", Some(&vc_tpm::new_state()));
    fs::write(&path, &good).unwrap();

    // The key file: damaged, then missing.
    let key_file = fs::read(key_path(&vm)).unwrap();
    fs::write(key_path(&vm), &key_file[..key_file.len() / 2]).unwrap();
    assert!(key_for_start(&vm, Some(PASS)).is_err());
    fs::remove_file(key_path(&vm)).unwrap();
    let e = format!("{:#}", key_for_start(&vm, None).unwrap_err());
    assert!(e.contains("key file"), "{e}");
    assert!(keys_in_process(&vm, None).is_err());
    assert!(vc_tpm::Tpm::open(Some(&path)).is_err());
    assert!(encrypt(&vm, PASS, false).is_err());
    fs::write(key_path(&vm), &key_file).unwrap();
    unlock(&vm, Some(PASS)).unwrap();

    // Weakened KDF costs do not go unnoticed, absurd ones are not tried.
    for passes in [1, 1_000_000] {
        let mut v: serde_json::Value = serde_json::from_slice(&key_file).unwrap();
        v["protectors"][0]["cost"]["passes"] = passes.into();
        fs::write(key_path(&vm), v.to_string()).unwrap();
        assert!(unlock(&vm, Some(PASS)).is_err());
    }
}

#[test]
fn files_of_another_vm_do_not_open() {
    let (_t1, one, ..) = vm("one");
    let (_t2, two, ..) = vm("two");
    encrypt(&one, PASS, false).unwrap();
    encrypt(&two, PASS, false).unwrap();
    // Only the state.
    fs::copy(one.tpm_state_path(), two.tpm_state_path()).unwrap();
    let e = format!("{:#}", unlock(&two, Some(PASS)).unwrap_err());
    assert!(e.contains("another VM"), "{e}");
    // The state relabelled: the ID is authenticated.
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(one.tpm_state_path()).unwrap()).unwrap();
    v["vm"] = two.config.id.simple().to_string().into();
    let key = unlock(&one, Some(PASS)).unwrap();
    let relabelled = StateKey::from_parts(*key.id(), *two.config.id.as_bytes(), key.secret().clone());
    let e = format!("{:#}", relabelled.open(Purpose::State, v.to_string().as_bytes()).unwrap_err());
    assert!(e.contains("authentication"), "{e}");
    // Both files.
    fs::copy(key_path(&one), key_path(&two)).unwrap();
    let e = format!("{:#}", unlock(&two, Some(PASS)).unwrap_err());
    assert!(e.contains("another VM"), "{e}");
}

/// A crash between any two steps of a conversion loses nothing, does not
/// start the VM on a mix, and either direction finishes it.
#[test]
fn interrupted_conversions() {
    for (from_encrypted, finish_encrypt) in [(false, true), (false, false), (true, true), (true, false)] {
        for crash in 0.. {
            let (_t, vm, a, b) = vm("crash");
            let memory = machine_state(MEMORY);
            let live = make_live(&vm, "A", &memory);
            if from_encrypted {
                encrypt(&vm, PASS, false).unwrap();
            }
            CRASH_IN.with(|c| c.set(Some(crash)));
            let r = if from_encrypted { decrypt(&vm, Some(PASS)) } else { encrypt(&vm, PASS, false).map(drop) };
            CRASH_IN.with(|c| c.set(None));
            let done = r.is_ok();

            match status(&vm).unwrap() {
                Status::Interrupted => {
                    assert!(key_for_start(&vm, Some(PASS)).is_err());
                    assert!(keys_in_process(&vm, None).is_err());
                    assert!(check_portable(&vm).is_err());
                }
                Status::Plain => assert_eq!(fs::read(vm.tpm_state_path()).unwrap(), b),
                Status::Encrypted { .. } => assert_eq!(opened(&vm, PASS), b),
            }
            // At any time the state is there, whole, in one of the two forms.
            match statefile::probe(&live.path).unwrap() {
                None => assert!(fs::read(&live.path).unwrap() == memory),
                Some(_) => {
                    let key = load(&vm).unwrap().unwrap().unlock(Some(PASS)).unwrap();
                    SealedReader::open(&live.path, &key, live.id.into_bytes()).unwrap().verify(0..u64::MAX).unwrap();
                }
            }
            let encrypted = matches!(status(&vm).unwrap(), Status::Encrypted { .. });
            let plain = status(&vm).unwrap() == Status::Plain;
            if finish_encrypt {
                if !encrypted {
                    encrypt(&vm, PASS, false).unwrap();
                }
                assert_eq!(opened(&vm, PASS), b);
                assert!(opened_state(&vm, &live, PASS) == memory);
            } else {
                if !plain {
                    decrypt(&vm, Some(PASS)).unwrap();
                }
                assert_eq!(fs::read(vm.tpm_state_path()).unwrap(), b);
                assert!(fs::read(&live.path).unwrap() == memory);
            }
            assert_eq!(fs::read_dir(vm.snapshots_dir()).unwrap().count(), 1, "leftovers");
            snapshot::restore(&vm, snapshot::load(&vm).unwrap().snapshots[0].id).unwrap();
            let restored = if finish_encrypt { opened(&vm, PASS) } else { fs::read(vm.tpm_state_path()).unwrap() };
            assert_eq!(restored, a);
            if done {
                assert!(crash >= 4, "only {crash} steps");
                break;
            }
        }
    }
}

#[test]
fn live_snapshots_keep_their_key() {
    let (_t, vm, _, b) = vm("live");
    encrypt(&vm, PASS, false).unwrap();
    let volatile = unlock(&vm, Some(PASS)).unwrap().seal(Purpose::Volatile, b"volatile");
    // Make the snapshot a live one.
    let tree = fs::read_to_string(vm.root.join(snapshot::SNAPSHOTS_FILE)).unwrap();
    let tree = tree.replacen("name = \"A\"", "name = \"A\"\nstate = \"snapshots/a.vmstate\"", 1);
    fs::write(vm.root.join(snapshot::SNAPSHOTS_FILE), tree).unwrap();
    assert!(snapshot::load(&vm).unwrap().snapshots[0].is_live());

    decrypt(&vm, Some(PASS)).unwrap();
    assert_eq!(status(&vm).unwrap(), Status::Plain);
    assert_eq!(fs::read(vm.tpm_state_path()).unwrap(), b);
    assert!(key_for_start(&vm, None).unwrap().is_none());
    let keys = keys_in_process(&vm, None).unwrap();
    assert!(keys.state.is_none());
    assert_eq!(&keys.volatile.unwrap().open(Purpose::Volatile, &volatile).unwrap()[..], b"volatile");
    assert!(decrypt(&vm, Some(PASS)).is_err());

    // Encrypting again keeps that key, now protected again.
    encrypt(&vm, OTHER, false).unwrap();
    assert!(!contains(&fs::read(key_path(&vm)).unwrap(), "clear_key"));
    let key = unlock(&vm, Some(OTHER)).unwrap();
    assert_eq!(&key.open(Purpose::Volatile, &volatile).unwrap()[..], b"volatile");
}

#[test]
fn machine_states_are_converted_too() {
    let (_t, vm, ..) = vm("memory");
    let memory = machine_state(MEMORY);
    let live = make_live(&vm, "A", &memory);
    // What a killed conversion or snapshot leaves.
    fs::write(vm.snapshots_dir().join("0.vmstate.tmp"), MEMORY).unwrap();
    assert!(plain_machine_states(&vm).unwrap().is_empty(), "nothing to report without encryption");

    FREE_SPACE.with(|f| f.set(Some(65 << 20)));
    let e = format!("{:#}", encrypt(&vm, PASS, false).unwrap_err());
    assert!(e.contains("disk space"), "{e}");
    assert_eq!(status(&vm).unwrap(), Status::Plain);
    assert!(fs::read(&live.path).unwrap() == memory);
    FREE_SPACE.with(|f| f.set(None));

    encrypt(&vm, PASS, false).unwrap();
    assert!(plain_machine_states(&vm).unwrap().is_empty());
    for file in fs::read_dir(vm.snapshots_dir()).unwrap() {
        assert!(!contains(&fs::read(file.unwrap().path()).unwrap(), MEMORY));
    }
    assert!(opened_state(&vm, &live, PASS) == memory);
    assert!(format!("{:#}", encrypt(&vm, PASS, false).unwrap_err()).contains("already encrypted"));
    // The data key stays: nothing to rewrite.
    let before = fs::read(&live.path).unwrap();
    change_passphrase(&vm, Some(PASS), OTHER).unwrap();
    assert!(fs::read(&live.path).unwrap() == before);
    assert!(opened_state(&vm, &live, OTHER) == memory);

    // A state that does not open stops the decryption before it starts.
    let mut broken = before.clone();
    broken[300_000] ^= 1;
    fs::write(&live.path, &broken).unwrap();
    let e = format!("{:#}", decrypt(&vm, Some(OTHER)).unwrap_err());
    assert!(e.contains("“A”") && e.contains("damaged"), "{e}");
    assert!(matches!(status(&vm).unwrap(), Status::Encrypted { .. }));
    assert!(fs::read(&live.path).unwrap() == broken);
    fs::write(&live.path, &before).unwrap();

    decrypt(&vm, Some(OTHER)).unwrap();
    assert!(fs::read(&live.path).unwrap() == memory, "the same bytes as before");
    let access = state_access(&vm, live.id, None).unwrap();
    assert!(access.open(&live.path).unwrap().is_none());

    encrypt(&vm, PASS, false).unwrap();
    snapshot::delete(&vm, live.id).unwrap();
    assert!(!live.path.exists());
}

#[test]
fn a_replaced_machine_state_is_refused() {
    let (_t, vm, _, b) = vm("replaced");
    snapshot::create(&vm, "B").unwrap();
    let (one, two) = (make_live(&vm, "A", &machine_state("one")), make_live(&vm, "B", &machine_state("two")));
    encrypt(&vm, PASS, false).unwrap();
    let key = unlock(&vm, Some(PASS)).unwrap();
    let good = fs::read(&one.path).unwrap();
    let refuse = |what: &str| {
        let (tree, disk) = (fs::read(vm.root.join(snapshot::SNAPSHOTS_FILE)).unwrap(), vm.root.join("disks/disk0.vhdx"));
        let (states, disk_before) = (files(&vm), fs::read(&disk).unwrap());
        let e = snapshot::restore(&vm, one.id).unwrap_err();
        assert!(Unusable::caused(&e) && format!("{e:#}").contains("nothing was changed"), "{what}: {e:#}");
        assert_eq!(fs::read(vm.root.join(snapshot::SNAPSHOTS_FILE)).unwrap(), tree, "{what}");
        assert!(files(&vm) == states && fs::read(&disk).unwrap() == disk_before, "{what}");
        assert_eq!(opened(&vm, PASS), b);
        let access = state_access(&vm, one.id, Some(&key)).unwrap();
        assert!(Unusable::caused(&access.open(&one.path).map(|_| ()).unwrap_err()), "{what}");
        format!("{e:#}")
    };
    fs::write(&one.path, machine_state("forged")).unwrap();
    assert!(refuse("plain").contains("not encrypted"));
    assert_eq!(plain_machine_states(&vm).unwrap(), ["snapshot “A”"]);
    fs::copy(&two.path, &one.path).unwrap();
    assert!(refuse("of another snapshot").contains("another snapshot"));
    fs::write(&one.path, b"").unwrap();
    refuse("empty");
    fs::remove_file(&one.path).unwrap();
    let access = state_access(&vm, one.id, Some(&key)).unwrap();
    assert!(Unusable::caused(&access.open(&one.path).map(|_| ()).unwrap_err()));
    fs::write(&one.path, &good).unwrap();
    snapshot::restore(&vm, one.id).unwrap();
    assert_eq!(snapshot::pending_resume_state(&vm).unwrap(), Some(one.clone()));

    // Without the VM's key (its TPM is off) it does not open, and says so.
    let e = state_access(&vm, one.id, None).unwrap().open(&one.path).map(|_| ()).unwrap_err();
    assert!(Unusable::caused(&e) && format!("{e:#}").contains("no key"), "{e:#}");

    // Pretending that the VM is from before the states were encrypted needs
    // the key: the version is authenticated with it.
    let text = fs::read_to_string(key_path(&vm)).unwrap();
    fs::write(key_path(&vm), text.replacen("\"version\": 2", "\"version\": 1", 1)).unwrap();
    assert_eq!(unlock_error(key_for_start(&vm, Some(PASS))), UnlockError::WrongPassphrase);
}

#[test]
fn vms_encrypted_before_machine_states_were() {
    let (_t, vm, ..) = vm("version1");
    encrypt(&vm, PASS, false).unwrap();
    turn_into_version_1(&vm, PASS);
    let memory = machine_state(MEMORY);
    let live = make_live(&vm, "A", &memory);
    let stray = vm.snapshots_dir().join("stray.vmstate");
    fs::write(&stray, &memory).unwrap();
    // Such snapshots still work, and show.
    let key = key_for_start(&vm, Some(PASS)).unwrap();
    assert!(state_access(&vm, live.id, key.as_ref()).unwrap().open(&live.path).unwrap().is_none());
    snapshot::restore(&vm, live.id).unwrap();
    let plain = plain_machine_states(&vm).unwrap();
    assert!(plain.len() == 2 && plain[0].contains("“A”") && plain[1].contains("stray.vmstate"), "{plain:?}");

    // Encrypting again takes the passphrase the VM has, for all of it.
    assert_eq!(unlock_error(encrypt(&vm, OTHER, false)), UnlockError::WrongPassphrase);
    encrypt(&vm, PASS, false).unwrap();
    assert!(opened_state(&vm, &live, PASS) == memory);
    assert_eq!(load(&vm).unwrap().unwrap().version, 2);
    assert_eq!(plain_machine_states(&vm).unwrap().len(), 1, "files of no snapshot are only reported");
    fs::write(&live.path, &memory).unwrap();
    assert!(snapshot::restore(&vm, live.id).is_err());
}

#[test]
fn packages_and_clones_with_a_machine_state() {
    let (t, vm, ..) = vm("packlive");
    let memory = machine_state(MEMORY);
    make_live(&vm, "A", &memory);
    encrypt(&vm, PASS, false).unwrap();
    let pkg = t.0.join("x.vcraft");
    pack(&vm, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap();
    assert!(!contains(&fs::read(&pkg).unwrap(), MEMORY));
    for new_id in [false, true] {
        let c = unpack(&pkg, &t.0.join(format!("copy{new_id}")), new_id, &mut |_, _| {}).unwrap().bundle;
        let c = VmBundle::open(&c.root).unwrap();
        let id = snapshot::load(&c).unwrap().snapshots[0].id;
        snapshot::restore(&c, id).unwrap();
        let state = snapshot::pending_resume_state(&c).unwrap().unwrap();
        assert!(opened_state(&c, &state, PASS) == memory);
        decrypt(&c, Some(PASS)).unwrap();
        assert!(fs::read(&state.path).unwrap() == memory);
    }
    // Clones take disks, not machine states.
    let id = snapshot::load(&vm).unwrap().snapshots[0].id;
    for (n, mode) in [crate::clone::CloneMode::Full, crate::clone::CloneMode::Linked { snapshot: Some(id) }].into_iter().enumerate() {
        let c = crate::clone::clone_vm(&vm, &format!("C{n}"), mode, &t.0.join("clones"), &mut |_, _| {}).unwrap();
        assert!(snapshot::load(&c).unwrap().is_empty());
        assert!(fs::read_dir(c.snapshots_dir()).map_or(0, |d| d.count()) == 0);
        assert_eq!(status(&c).unwrap(), Status::Plain);
    }
}

#[test]
fn packages_and_clones() {
    let (t, vm, _, b) = vm("pack");
    encrypt(&vm, PASS, false).unwrap();
    let pkg = t.0.join("x.vcraft");
    pack(&vm, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap();
    let mv = unpack(&pkg, &t.0.join("moved"), false, &mut |_, _| {}).unwrap().bundle;
    assert_eq!(opened(&mv, PASS), b);
    // Imported as a copy: new VM ID, same TPM state and key.
    let copy = unpack(&pkg, &t.0.join("copy"), true, &mut |_, _| {}).unwrap().bundle;
    assert_ne!(copy.config.id, vm.config.id);
    let copy = VmBundle::open(&copy.root).unwrap();
    assert_eq!(opened(&copy, PASS), b);
    // Also after moving on, and with new protectors.
    pack(&copy, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap();
    let again = unpack(&pkg, &t.0.join("again"), true, &mut |_, _| {}).unwrap().bundle;
    change_passphrase(&again, Some(PASS), OTHER).unwrap();
    assert_eq!(opened(&again, OTHER), b);
    decrypt(&again, Some(OTHER)).unwrap();
    encrypt(&again, PASS, false).unwrap();
    assert_eq!(opened(&again, PASS), b);

    // A clone starts with a TPM of its own.
    let c = crate::clone::clone_vm(&copy, "Clone", crate::clone::CloneMode::Full, &t.0.join("clone"), &mut |_, _| {}).unwrap();
    assert_eq!(status(&c).unwrap(), Status::Plain);
    assert!(!c.tpm_state_path().exists() && !key_path(&c).exists());
    assert_eq!(c.config.hardware.tpm_key_vm, None);
    encrypt(&c, OTHER, false).unwrap();
    unlock(&c, Some(OTHER)).unwrap();

    // Bound to one account only: useless elsewhere, not packed.
    let mut file = load(&vm).unwrap().unwrap();
    file.protectors = vec![Protector::Dpapi { blob: Bytes(vec![1; 16]) }];
    file.save(&vm).unwrap();
    let e = format!("{:#}", pack(&vm, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap_err());
    assert!(e.contains("passphrase"), "{e}");
    let e = unlock(&vm, None).map(|_| ()).unwrap_err();
    assert!(format!("{e:#}").contains("no recovery passphrase"), "{e:#}");
}

#[test]
fn old_plain_packages_and_configs_stay_as_they_are() {
    let (t, vm, _, b) = vm("old");
    assert!(!fs::read_to_string(vm.config_path()).unwrap().contains("tpm_key_vm"));
    let pkg = t.0.join("x.vcraft");
    pack(&vm, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap();
    let copy = unpack(&pkg, &t.0.join("copy"), true, &mut |_, _| {}).unwrap().bundle;
    assert_eq!(copy.config.hardware.tpm_key_vm, None);
    assert_eq!(fs::read(copy.tpm_state_path()).unwrap(), b);
    assert!(key_for_start(&copy, None).unwrap().is_none());
    assert!(!key_path(&copy).exists());
}

#[test]
fn the_lock_keeps_others_out() {
    let (_t, vm, ..) = vm("lock");
    let lock = TpmLock::acquire(&vm).unwrap();
    let before = files(&vm);
    assert!(format!("{:#}", encrypt(&vm, PASS, false).unwrap_err()).contains("in use"));
    assert_eq!(files(&vm), before);
    drop(lock);
    encrypt(&vm, PASS, false).unwrap();
}

/// Uses the real DPAPI (it writes nothing) or a stand-in for `secret-tool`.
#[test]
fn user_account_protector() {
    let (_t, vm, _, b) = vm("account");
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let tool = _t.0.join("secret-tool");
        let script = format!(
            "#!/bin/sh\ncmd=$1; for last; do :; done\ncase $cmd in store) cat > {0}/$last;; lookup) cat {0}/$last 2>/dev/null;; esac\n",
            _t.0.display()
        );
        fs::write(&tool, script).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        SECRET_TOOL.with(|t| *t.borrow_mut() = Some(tool.display().to_string()));
    }
    assert_eq!(encrypt(&vm, PASS, true).unwrap(), None);
    assert_eq!(status(&vm).unwrap(), Status::Encrypted { passphrase: true, os_store: true });
    let key = key_for_start(&vm, None).unwrap().unwrap();
    assert_eq!(&key.open(Purpose::State, &fs::read(vm.tpm_state_path()).unwrap()).unwrap()[..], b);
    assert_eq!(opened(&vm, PASS), b, "the passphrase works beside it");
    // A forgotten passphrase can be replaced by the account's owner.
    change_passphrase(&vm, None, OTHER).unwrap();
    assert_eq!(opened(&vm, OTHER), b);

    forget(&vm).unwrap();
    assert!(matches!(unlock_error(unlock(&vm, None)), UnlockError::NeedsPassphrase(_)));
    assert!(remember(&vm, None).is_err());
    remember(&vm, Some(OTHER)).unwrap();
    unlock(&vm, None).unwrap();

    // A key the account cannot open (another PC) leads to the passphrase.
    let mut file = load(&vm).unwrap().unwrap();
    for p in &mut file.protectors {
        match p {
            Protector::Dpapi { blob } => blob.0[20] ^= 1,
            Protector::SecretService { item, .. } => *item = Uuid::new_v4(),
            _ => {}
        }
    }
    file.save(&vm).unwrap();
    assert!(matches!(unlock_error(unlock(&vm, None)), UnlockError::NeedsPassphrase(_)));
    assert_eq!(status(&vm).unwrap(), Status::Encrypted { passphrase: true, os_store: cfg!(not(windows)) });
    assert_eq!(opened(&vm, OTHER), b);
    remember(&vm, Some(OTHER)).unwrap();
    decrypt(&vm, None).unwrap();
    assert_eq!(fs::read(vm.tpm_state_path()).unwrap(), b);
}

#[cfg(not(windows))]
#[test]
fn without_a_secret_service_the_passphrase_remains() {
    let (_t, vm, ..) = vm("nostore");
    SECRET_TOOL.with(|t| *t.borrow_mut() = Some("/nonexistent/secret-tool".into()));
    assert!(encrypt(&vm, PASS, true).unwrap().unwrap().contains("secret-tool"));
    assert_eq!(status(&vm).unwrap(), Status::Encrypted { passphrase: true, os_store: false });
    unlock(&vm, Some(PASS)).unwrap();
}

#[test]
fn linked_clones_of_a_template_get_a_tpm_of_their_own() {
    let (t, vm, _, _) = vm("tpl");
    encrypt(&vm, PASS, false).unwrap();
    // A template that arrived as a copy: its TPM key belongs to another VM ID.
    let pkg = t.0.join("x.vcraft");
    for s in snapshot::load(&vm).unwrap().snapshots {
        snapshot::delete(&vm, s.id).unwrap();
    }
    pack(&vm, &pkg, &PackOptions::default(), &mut |_, _| {}).unwrap();
    let mut tpl = unpack(&pkg, &t.0.join("copy"), true, &mut |_, _| {}).unwrap().bundle;
    assert!(tpl.config.hardware.tpm_key_vm.is_some());
    crate::template::mark(&mut tpl).unwrap();
    // Encrypting or decrypting would change a template's TPM state.
    assert!(decrypt(&tpl, Some(PASS)).is_err());

    let c = crate::template::create_linked(&tpl, "Clone", &t.0.join("clones"), &mut |_, _| {}).unwrap();
    assert_eq!(c.config.hardware.tpm_key_vm, None, "the clone must not claim the template's key");
    assert!(!c.tpm_state_path().exists() && !key_path(&c).exists());
    assert_eq!(status(&c).unwrap(), Status::Plain);
    // Its start works: no key is needed for a plain, new TPM; it can be encrypted on its own.
    assert!(key_for_start(&c, None).unwrap().is_none());
    crate::template::check_startable(&c).unwrap();
    encrypt(&c, OTHER, false).unwrap();
    unlock(&c, Some(OTHER)).unwrap();
    // The template's own state is untouched and still opens with its passphrase.
    unlock(&tpl, Some(PASS)).unwrap();
}

/// A VM whose creation failed must not leave its key in the account's store.
#[cfg(not(windows))]
#[test]
fn discarding_removes_the_account_entry() {
    use std::os::unix::fs::PermissionsExt;
    let (t, vm, ..) = vm("discard");
    let tool = t.0.join("secret-tool");
    let script = format!(
        "#!/bin/sh\ncmd=$1; for last; do :; done\ncase $cmd in store) cat > {0}/$last;; lookup) cat {0}/$last 2>/dev/null;; clear) rm {0}/$last;; esac\n",
        t.0.display()
    );
    fs::write(&tool, script).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    SECRET_TOOL.with(|t| *t.borrow_mut() = Some(tool.display().to_string()));
    assert_eq!(encrypt(&vm, PASS, true).unwrap(), None);
    let Some(Protector::SecretService { item, .. }) = load(&vm).unwrap().unwrap().protectors.into_iter().find(Protector::is_os) else {
        panic!("no Secret Service protector")
    };
    let entry = t.0.join(item.to_string());
    assert!(entry.exists());
    discard_os_entries(&vm);
    assert!(!entry.exists());
    // The key file is only read: the passphrase still opens the state.
    unlock(&vm, Some(PASS)).unwrap();
}
