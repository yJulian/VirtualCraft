//! Boots OVMF on the native WHPX VMM. Serial console goes to stdout, a
//! screenshot is written at the end.
//! Usage: boot_uefi <OVMF_CODE.fd> <vars.fd (will be modified)> <seconds> <screenshot.png> [disk|iso ...]
//!
//! Environment: `VC_NET` (NAT network), `VC_INPUT` ("cmd1;cmd2" typed after
//! `VC_INPUT_DELAY` seconds on the serial console).

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::Arc;
    use vc_whpx::vm::{BootSpec, DiskSpec, NetSpec, StopReason, Vm, VmSpec};

    let args: Vec<String> = std::env::args().collect();
    let code = std::fs::read(&args[1])?;
    let vars_path = std::path::PathBuf::from(&args[2]);
    let seconds: u64 = args[3].parse()?;
    let shot = args[4].clone();
    let env = |k: &str| std::env::var(k).ok();
    let disks = args[5..]
        .iter()
        .map(|p| DiskSpec {
            format: if p.ends_with(".vhdx") { vc_disk::NativeFormat::Vhdx } else { vc_disk::NativeFormat::Raw },
            read_only: p.ends_with(".iso"),
            path: p.into(),
        })
        .collect();

    let vm = Vm::new(&VmSpec {
        uuid: [9; 16],
        cpus: 2,
        memory_mib: 1024,
        boot: BootSpec::Uefi { code, vars: std::fs::read(&vars_path)?, vars_path },
        graphics: true,
        serial_sink: Arc::new(|b: &[u8]| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(b);
            let _ = out.flush();
        }),
        disks,
        network: env("VC_NET").map(|_| NetSpec { mac: [0x52, 0x54, 0, 0x12, 0x34, 0x57], tcp_forwards: vec![] }),
    })?;
    vm.start()?;
    if let Some(script) = env("VC_INPUT") {
        let delay: u64 = env("VC_INPUT_DELAY").and_then(|v| v.parse().ok()).unwrap_or(10);
        let vm = vm.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(delay));
            for cmd in script.split(';') {
                vm.serial_input(format!("{cmd}\r").as_bytes());
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
        });
    }
    let watchdog = vm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        if let Some((w, h, rgba)) = watchdog.framebuffer_rgba() {
            let _ = std::fs::write(&shot, vc_whpx::png::encode_rgb(w, h, &rgba));
            eprintln!("\n[Screenshot {w}x{h} gespeichert]");
        } else {
            eprintln!("\n[keine Grafikausgabe aktiv]");
        }
        watchdog.stop(StopReason::HostQuit);
    });
    let reason = vm.wait();
    println!("\n[VM beendet: {reason:?}]");
    Ok(())
}

#[cfg(not(windows))]
fn main() {}
