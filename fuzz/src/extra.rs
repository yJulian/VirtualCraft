//! Targets of the crates besides `vc-vmm`: disk image parsers and the TPM.

use std::io::Cursor;
use std::sync::Mutex;

use vc_disk::DiskImage;

pub const TARGETS: &[(&str, fn(&[u8]))] = &[
    ("qcow2", qcow2),
    ("vhdx", vhdx),
    ("tpm", tpm),
    ("tpm-state", tpm_state),
];

/// Valid inputs to start from (formats a mutator cannot invent).
pub fn seeds(target: &str) -> Vec<Vec<u8>> {
    match target {
        "qcow2" => vec![qcow2_image(16, 3), qcow2_image(12, 3), qcow2_image(9, 2)],
        "vhdx" => vec![vhdx_image()],
        "tpm" => vec![tpm_commands()],
        "tpm-state" => vec![vc_tpm::new_state().to_vec()],
        _ => Vec::new(),
    }
}

fn be32(v: &mut [u8], at: usize, x: u32) {
    v[at..at + 4].copy_from_slice(&x.to_be_bytes());
}

fn be64(v: &mut [u8], at: usize, x: u64) {
    v[at..at + 8].copy_from_slice(&x.to_be_bytes());
}

/// A small qcow2 image: one L2 table, a data cluster, a zero cluster and a
/// "compressed" one.
fn qcow2_image(bits: u32, version: u32) -> Vec<u8> {
    let cs = 1usize << bits;
    let mut v = vec![0u8; cs.max(512) * 5];
    v[..4].copy_from_slice(b"QFI\xfb");
    be32(&mut v, 4, version);
    be32(&mut v, 20, bits);
    be64(&mut v, 24, (cs as u64) * 8);
    be32(&mut v, 36, 1);
    be64(&mut v, 40, cs as u64);
    if version == 3 {
        be32(&mut v, 100, 104);
    }
    be64(&mut v, cs, 2 * cs as u64 | 1 << 63); // L1 -> L2
    be64(&mut v, 2 * cs, 3 * cs as u64 | 1 << 63); // cluster 0: plain
    be64(&mut v, 2 * cs + 8, 1); // cluster 1: zero
    be64(&mut v, 2 * cs + 16, 1 << 62 | 4 * cs as u64 | 3 << (62 - (bits as u64 - 8))); // compressed
    for (i, b) in v[3 * cs..4 * cs].iter_mut().enumerate() {
        *b = i as u8;
    }
    v
}

/// Reads, writes and discards derived from the file itself.
fn exercise(disk: &mut dyn DiskImage, data: &[u8]) {
    let size = disk.size();
    let mut cur = vc_vmm::fuzz::Cur::new(data);
    let _ = (disk.is_read_only(), disk.discard_granularity());
    for _ in 0..24 {
        let off = match cur.u8() % 4 {
            0 => cur.u64(),
            1 => size.saturating_sub(cur.below(4096) as u64),
            _ => cur.u64() % size.max(1),
        };
        let len = cur.below(70_000) as u64;
        match cur.u8() % 6 {
            0 | 1 | 2 => {
                let mut b = vec![0u8; len as usize];
                let _ = disk.read_at(off, &mut b);
            }
            3 => {
                let _ = disk.write_at(off, &vec![cur.u8(); len as usize]);
            }
            4 => {
                let _ = disk.discard(off, cur.u64() % (1 << 24));
            }
            _ => {
                let _ = disk.may_have_data(off, cur.u64());
                let _ = disk.flush();
            }
        }
    }
}

pub fn qcow2(data: &[u8]) {
    if let Ok(mut d) = vc_disk::qcow2::Qcow2Disk::from_reader(Cursor::new(data.to_vec())) {
        exercise(&mut d, data);
    }
}

fn vhdx_image() -> Vec<u8> {
    let dir = scratch("vhdx-seed");
    let path = dir.join("seed.vhdx");
    let _ = std::fs::remove_file(&path);
    vc_disk::vhdx::create_dynamic(&path, 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
    {
        let mut d = vc_disk::open(&path, vc_disk::NativeFormat::Vhdx, false).unwrap();
        d.write_at(0, &[0xAB; 4096]).unwrap();
        d.write_at(5 << 20, &[0xCD; 70_000]).unwrap();
        d.flush().unwrap();
    }
    std::fs::read(&path).unwrap()
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vc-fuzz-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn vhdx(data: &[u8]) {
    static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| scratch("vhdx"));
    let path = dir.join("input.vhdx");
    if std::fs::write(&path, data).is_err() {
        return;
    }
    // Reading the headers and the log may already fail; so be it.
    if let Ok(mut d) = vc_disk::open(&path, vc_disk::NativeFormat::Vhdx, false) {
        exercise(&mut *d, data);
    }
    let _ = std::fs::remove_file(&path);
}

/// A few commands of the TPM 2.0 command set, back to back.
fn tpm_commands() -> Vec<u8> {
    let mut v = vec![0u8]; // locality
    let cmds: [&[u8]; 4] = [
        &[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0],          // Startup(CLEAR)
        &[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x7B, 0, 16],         // GetRandom
        &[0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 8], // GetCapability
        &[0x80, 0x01, 0, 0, 0, 20, 0, 0, 0x01, 0x7E, 0, 0, 0, 1, 0, 4, 3, 0, 0, 0],       // PCR_Read
    ];
    for c in cmds {
        v.extend_from_slice(c);
    }
    v
}

pub fn tpm(data: &[u8]) {
    // One TPM per process: key generation is far too slow per input. State
    // carries over between inputs, which is what a long-running guest sees.
    static TPM: Mutex<Option<vc_tpm::Tpm>> = Mutex::new(None);
    let mut guard = TPM.lock().unwrap_or_else(|e| e.into_inner());
    let tpm = guard.get_or_insert_with(|| vc_tpm::Tpm::open(None).expect("TPM"));
    let (locality, mut rest) = match data.split_first() {
        Some((l, r)) => (*l % 6, r),
        None => return,
    };
    while !rest.is_empty() {
        // Split the input by the size field of each command.
        let size = if rest.len() >= 6 { u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize } else { rest.len() };
        let n = if (10..=rest.len()).contains(&size) { size } else { rest.len() };
        let _ = tpm.execute(&rest[..n], locality);
        rest = &rest[n..];
    }
}

pub fn tpm_state(data: &[u8]) {
    let _ = vc_tpm::check_state(data);
    static TPM: Mutex<Option<vc_tpm::Tpm>> = Mutex::new(None);
    let mut guard = TPM.lock().unwrap_or_else(|e| e.into_inner());
    let tpm = guard.get_or_insert_with(|| vc_tpm::Tpm::open(None).expect("TPM"));
    let _ = tpm.restore_volatile(data);
    let _ = tpm.save_volatile();
}
