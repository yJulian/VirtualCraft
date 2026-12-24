use std::path::PathBuf;

use super::*;

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!("vc-statefile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const VM: [u8; 16] = [1; 16];
const SNAPSHOT: [u8; 16] = [2; 16];

/// `len` bytes that differ from chunk to chunk.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ (i >> 20) as u8).collect()
}

fn write(path: &Path, key: &StateKey, snapshot: [u8; 16], data: &[u8]) {
    let mut w = SealedWriter::create(path, key, snapshot, &json!({ "cpu": null })).unwrap();
    w.write_all(data).unwrap();
    w.finish().unwrap();
}

fn read(path: &Path, key: &StateKey, snapshot: [u8; 16]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    SealedReader::open(path, key, snapshot)?.read_to_end(&mut data)?;
    Ok(data)
}

fn refused(path: &Path, key: &StateKey, snapshot: [u8; 16], what: &str) -> String {
    let e = read(path, key, snapshot).map(|_| ()).expect_err(what);
    assert!(Unusable::caused(&e), "{what}: {e:#}");
    format!("{e:#}")
}

#[test]
fn roundtrip_at_every_size_that_matters() {
    let t = Temp::new("sizes");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    let sizes = [0, 1, CHUNK - TRAILER - 1, CHUNK - TRAILER, CHUNK - TRAILER + 1, CHUNK - 1, CHUNK, CHUNK + 1];
    let full = BATCH * CHUNK;
    for len in sizes.into_iter().chain([full - 1, full, full + 1, 2 * full + 7]) {
        let data = pattern(len);
        write(&path, &key, SNAPSHOT, &data);
        assert!(read(&path, &key, SNAPSHOT).unwrap() == data, "{len} bytes");
        let mut r = SealedReader::open(&path, &key, SNAPSHOT).unwrap();
        assert_eq!((r.len(), r.is_empty()), (len as u64, len == 0));
        r.verify(0..r.len()).unwrap();
        // Somewhere in between, and past the end.
        for at in [len / 2, len.saturating_sub(5), len, len + 9] {
            r.seek(SeekFrom::Start(at as u64)).unwrap();
            let mut rest = Vec::new();
            (&mut r).take(100).read_to_end(&mut rest).unwrap();
            assert!(rest == data[at.min(len)..(at + 100).min(len)], "{len} bytes from {at}");
        }
    }
}

#[test]
fn patches_change_what_was_written_long_ago() {
    let t = Temp::new("patches");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    let mut data = pattern(3 * BATCH * CHUNK);
    let mut w = SealedWriter::create(&path, &key, SNAPSHOT, &Value::Null).unwrap();
    w.write_all(&data).unwrap();
    assert_eq!(w.position(), data.len() as u64);
    // The second one crosses from one chunk into the next.
    for (at, value) in [(5usize, 77u64), (BATCH * CHUNK - 3, u64::MAX - 1), (data.len() - 8, 1)] {
        w.patch(at as u64, value);
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    w.finish().unwrap();
    assert!(read(&path, &key, SNAPSHOT).unwrap() == data);
    // A patch outside of the data is not accepted.
    for at in [data.len() as u64 - 7, u64::MAX - 3] {
        let mut w = SealedWriter::create(&path, &key, SNAPSHOT, &Value::Null).unwrap();
        w.write_all(&data).unwrap();
        w.patch(at, 1);
        w.finish().unwrap();
        refused(&path, &key, SNAPSHOT, "patch outside");
    }
}

#[test]
fn other_keys_vms_and_snapshots_do_not_open_it() {
    let t = Temp::new("identity");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    write(&path, &key, SNAPSHOT, b"secret memory of the guest");
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"secret"));

    let other_key = StateKey::from_parts(*key.id(), VM, StateKey::generate(VM).secret().clone());
    let e = refused(&path, &other_key, SNAPSHOT, "wrong key");
    assert!(e.contains("does not fit the key"), "{e}");
    let e = refused(&path, &StateKey::generate(VM), SNAPSHOT, "other key ID");
    assert!(e.contains("another key"), "{e}");
    let other_vm = StateKey::from_parts(*key.id(), [9; 16], key.secret().clone());
    assert!(refused(&path, &other_vm, SNAPSHOT, "other VM").contains("another VM"));
    assert!(refused(&path, &key, [3; 16], "other snapshot").contains("another snapshot"));

    // Relabelled for the other VM or snapshot: the header is authenticated.
    for (at, id, key, snapshot) in [(68, [9; 16], &other_vm, SNAPSHOT), (84, [3; 16], &key, [3; 16])] {
        let mut forged = raw.clone();
        forged[at..at + 16].copy_from_slice(&id);
        std::fs::write(&path, forged).unwrap();
        assert!(refused(&path, key, snapshot, "relabelled").contains("does not fit the key"));
    }
}

#[test]
fn the_readable_part_is_authenticated() {
    let t = Temp::new("info");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    let info = json!({ "cpu": { "model": "host" } });
    SealedWriter::create(&path, &key, SNAPSHOT, &info).unwrap().finish().unwrap();
    let h = probe(&path).unwrap().unwrap();
    assert_eq!((h.info, h.vm, h.snapshot), (info, VM, SNAPSHOT));
    let raw = std::fs::read(&path).unwrap();
    let head = raw.len() - TRAILER - TAG;
    // Every byte of the header, on its own.
    for at in 0..head {
        let mut forged = raw.clone();
        forged[at] ^= 1;
        std::fs::write(&path, forged).unwrap();
        assert!(read(&path, &key, SNAPSHOT).is_err(), "header byte {at}");
    }
    // Absurd lengths are not tried.
    let mut forged = raw;
    forged[HEAD - 4..HEAD].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&path, forged).unwrap();
    assert!(probe(&path).is_err());
}

#[test]
fn moved_missing_repeated_and_changed_chunks_are_noticed() {
    let t = Temp::new("chunks");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    let data = pattern(10 * CHUNK + 100);
    write(&path, &key, SNAPSHOT, &data);
    let raw = std::fs::read(&path).unwrap();
    let head = probe(&path).unwrap().unwrap().raw.len();
    let slot = |n: usize| head + n * SLOT..(head + (n + 1) * SLOT).min(raw.len());
    let slots: Vec<&[u8]> = (0..11).map(|n| &raw[slot(n)]).collect();
    let build = |order: &[usize]| {
        let mut file = raw[..head].to_vec();
        order.iter().for_each(|&n| file.extend_from_slice(slots[n]));
        file
    };
    assert!(build(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) == raw);
    let mut cases = vec![
        ("swapped", build(&[0, 1, 3, 2, 4, 5, 6, 7, 8, 9, 10])),
        ("dropped", build(&[0, 1, 2, 4, 5, 6, 7, 8, 9, 10])),
        ("repeated", build(&[0, 1, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10])),
        ("replaced by another", build(&[0, 1, 2, 2, 4, 5, 6, 7, 8, 9, 10])),
        ("first dropped", build(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10])),
        ("last repeated", build(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 10])),
        ("last too early", build(&[0, 1, 10])),
        ("bytes behind the end", [&raw[..], b"x"].concat()),
        ("a chunk behind the end", [&raw[..], &vec![0; SLOT][..]].concat()),
    ];
    // Cut off between chunks and around the borders.
    for n in 0..11 {
        for at in [slot(n).start, slot(n).start + 1, slot(n).start + TAG, slot(n).end - 1] {
            cases.push(("cut off", raw[..at].to_vec()));
        }
    }
    // One bit in the data and in the tag of each chunk.
    for n in 0..11 {
        for at in [slot(n).start, slot(n).end - TAG - 1, slot(n).end - 1] {
            let mut file = raw.clone();
            file[at] ^= 0x10;
            cases.push(("changed", file));
        }
    }
    // A chunk of another state of the same snapshot.
    let other = t.file("b");
    write(&other, &key, SNAPSHOT, &data);
    let from = std::fs::read(&other).unwrap();
    let mut file = raw.clone();
    file[slot(4)].copy_from_slice(&from[slot(4)]);
    cases.push(("chunk of another file", file));
    for (what, file) in cases {
        std::fs::write(&path, &file).unwrap();
        refused(&path, &key, SNAPSHOT, what);
    }
}

#[test]
fn nothing_of_a_bad_chunk_is_handed_out() {
    let t = Temp::new("early");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    let data = pattern(4 * CHUNK);
    write(&path, &key, SNAPSHOT, &data);
    let mut raw = std::fs::read(&path).unwrap();
    let at = raw.len() - 2 * SLOT;
    raw[at] ^= 1;
    std::fs::write(&path, raw).unwrap();
    let mut r = SealedReader::open(&path, &key, SNAPSHOT).unwrap();
    let mut got = Vec::new();
    assert!(r.read_to_end(&mut got).is_err());
    assert!(got.len() <= 2 * CHUNK + CHUNK && got[..] == data[..got.len()]);
    assert!(r.verify(0..data.len() as u64).is_err());
    r.verify(0..CHUNK as u64).unwrap();
}

#[test]
fn an_unfinished_file_does_not_open() {
    let t = Temp::new("unfinished");
    let key = StateKey::generate(VM);
    let path = t.file("a");
    for chunks in [0, 1, BATCH, BATCH + 1, 3 * BATCH] {
        let mut w = SealedWriter::create(&path, &key, SNAPSHOT, &Value::Null).unwrap();
        w.write_all(&pattern(chunks * CHUNK)).unwrap();
        drop(w);
        refused(&path, &key, SNAPSHOT, "unfinished");
    }
}

#[test]
fn files_have_keys_of_their_own() {
    let t = Temp::new("fresh");
    let key = StateKey::generate(VM);
    let (a, b) = (t.file("a"), t.file("b"));
    write(&a, &key, SNAPSHOT, &[0; 1000]);
    write(&b, &key, SNAPSHOT, &[0; 1000]);
    let head = probe(&a).unwrap().unwrap().raw.len();
    let (a, b) = (std::fs::read(a).unwrap(), std::fs::read(b).unwrap());
    assert_ne!(a[head..head + 64], b[head..head + 64]);
    assert_ne!(a[head..head + 64], [0; 64]);
}

/// A plain state with a `machine` section.
fn plain_state(more: &[u8]) -> Vec<u8> {
    let machine = br#"{"cpus":2,"cpu":{"model":"host"}}"#;
    let mut f = [&MAGIC[..], &PLAIN.to_le_bytes(), &7u16.to_le_bytes(), b"machine", &[0]].concat();
    f.extend_from_slice(&(machine.len() as u64).to_le_bytes());
    f.extend_from_slice(machine);
    f.extend_from_slice(more);
    f
}

#[test]
fn conversion_there_and_back() {
    let t = Temp::new("convert");
    let key = StateKey::generate(VM);
    let (plain, sealed, back) = (t.file("plain"), t.file("sealed"), t.file("back"));
    for len in [0, 100, 9 * CHUNK] {
        let state = plain_state(&pattern(len));
        std::fs::write(&plain, &state).unwrap();
        assert!(probe(&plain).unwrap().is_none());
        seal_file(&plain, &sealed, &key, SNAPSHOT).unwrap();
        assert_eq!(probe(&sealed).unwrap().unwrap().info, json!({ "cpu": { "model": "host" } }));
        unseal_file(&sealed, &back, &key, SNAPSHOT).unwrap();
        assert!(std::fs::read(&back).unwrap() == state);
    }
    assert!(unseal_file(&sealed, &back, &StateKey::generate(VM), SNAPSHOT).is_err());
    assert!(seal_file(&sealed, &back, &key, SNAPSHOT).is_err(), "encrypted twice");
    std::fs::write(&plain, b"something else entirely").unwrap();
    assert!(seal_file(&plain, &sealed, &key, SNAPSHOT).is_err());
}

#[test]
fn comparing_sees_every_difference() {
    let name = Path::new("x");
    assert!(compare(&b"abc"[..], &b"abc"[..], name).is_ok());
    for other in [&b"abd"[..], b"ab", b"abcd", b""] {
        assert!(compare(&b"abc"[..], other, name).is_err());
    }
}

/// `cargo test --release -p vc-tpm speed -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn speed() {
    let mut buf = vec![1u8; BATCH * SLOT];
    let cipher = ChaCha20Poly1305::new(&[7; 32].into());
    for (what, len) in [("one thread", SLOT), ("all threads", BATCH * SLOT)] {
        let t = std::time::Instant::now();
        let rounds = 256;
        for _ in 0..rounds {
            each_chunk(&mut buf[..len], 0, |i, c| cipher.encrypt_in_place_detached(&nonce(i, false), &[], c).is_ok());
        }
        println!("{what}: {:.2} GiB/s", (rounds * len) as f64 / t.elapsed().as_secs_f64() / f64::from(1 << 30));
    }
    let t = Temp::new("speed");
    let (path, key) = (t.file("a"), StateKey::generate(VM));
    let block = pattern(8 * CHUNK);
    let (total, rounds) = (2u64 << 30, 256);
    let rate = |t: std::time::Instant| (total >> 20) as f64 / 1024.0 / t.elapsed().as_secs_f64();
    for _ in 0..3 {
        let mut w = SealedWriter::create(&path, &key, SNAPSHOT, &Value::Null).unwrap();
        let t = std::time::Instant::now();
        (0..rounds).for_each(|_| w.write_all(&block).unwrap());
        w.finish().unwrap();
        let write = rate(t);
        let t = std::time::Instant::now();
        let (mut f, mut buf) = (File::open(&path).unwrap(), vec![0; 8 * CHUNK]);
        while f.read(&mut buf).unwrap() > 0 {}
        let raw = rate(t);
        let mut r = SealedReader::open(&path, &key, SNAPSHOT).unwrap();
        let t = std::time::Instant::now();
        r.verify(0..total).unwrap();
        println!("write {write:.2}, only read {raw:.2}, verify {:.2} GiB/s", rate(t));
    }
}
