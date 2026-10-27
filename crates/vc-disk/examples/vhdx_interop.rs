//! Interop helper: `create <file> <MiB>`, `diff <child> <parent>`
//! (differencing disk), `merge <child>` (merge its parent into it),
//! `write <file>` (pattern at 5 MiB and 70 MiB), `verify <file>` (checks that
//! pattern).

use std::path::Path;

use vc_disk::NativeFormat;

const OFFSETS: [u64; 2] = [5 << 20, 70 << 20];

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 253) as u8 ^ 0x5A).collect()
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let path = Path::new(&args[2]);
    match args[1].as_str() {
        "create" => {
            let mib: u64 = args[3].parse()?;
            vc_disk::create(path, NativeFormat::Vhdx, mib << 20)?;
        }
        "diff" => vc_disk::vhdx::create_differencing(path, Path::new(&args[3]))?,
        "merge" => vc_disk::vhdx::merge_parent_into(path)?,
        "write" => {
            let mut d = vc_disk::open(path, NativeFormat::Vhdx, false)?;
            for off in OFFSETS {
                d.write_at(off, &pattern(65536))?;
            }
            d.flush()?;
        }
        "verify" => {
            let mut d = vc_disk::open(path, NativeFormat::Vhdx, true)?;
            for off in OFFSETS {
                let mut buf = vec![0u8; 65536];
                d.read_at(off, &mut buf)?;
                anyhow::ensure!(buf == pattern(65536), "pattern at {off:#x} is wrong");
            }
            println!("verify ok, size={}", d.size());
        }
        _ => anyhow::bail!("unknown mode"),
    }
    Ok(())
}
