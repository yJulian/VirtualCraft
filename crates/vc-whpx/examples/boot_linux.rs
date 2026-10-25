//! Boots a Linux kernel on the native WHPX VMM with the serial console on
//! stdout. Usage: boot_linux <bzImage> [initrd] [seconds] [extra cmdline]
//!
//! Environment: `VC_CPUS` (vCPU count), `VC_DISK` (attach .vhdx/.img),
//! `VC_FB` (enable framebuffer), `VC_INPUT` ("cmd1;cmd2" typed after 3 s).

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::Arc;
    use vc_whpx::vm::{StopReason, Vm, VmSpec};

    let args: Vec<String> = std::env::args().collect();
    let kernel = std::fs::read(&args[1])?;
    let initrd = args.get(2).filter(|s| !s.is_empty()).map(std::fs::read).transpose()?;
    let seconds: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
    let extra = args.get(4).cloned().unwrap_or_default();

    let vm = Vm::new(&VmSpec {
        cpus: std::env::var("VC_CPUS").ok().and_then(|v| v.parse().ok()).unwrap_or(1),
        memory_mib: 512,
        kernel,
        initrd,
        cmdline: extra,
        framebuffer: std::env::var("VC_FB").ok().map(|_| (1024, 768)),
        disks: std::env::var("VC_DISK")
            .ok()
            .map(|p| vc_whpx::vm::DiskSpec {
                format: if p.ends_with(".vhdx") { vc_disk::NativeFormat::Vhdx } else { vc_disk::NativeFormat::Raw },
                path: p.into(),
                read_only: false,
            })
            .into_iter()
            .collect(),
        serial_sink: Arc::new(|b: &[u8]| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(b);
            let _ = out.flush();
        }),
    })?;
    vm.start()?;
    // Optional scripted console input: VC_INPUT="cmd1;cmd2", sent after 3 s.
    if let Ok(script) = std::env::var("VC_INPUT") {
        let vm = vm.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            for cmd in script.split(';') {
                vm.serial_input(format!("{cmd}\r").as_bytes());
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
        });
    }
    let watchdog = vm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        watchdog.stop(StopReason::HostQuit);
    });
    let reason = vm.wait();
    println!("\n[VM beendet: {reason:?}]");
    Ok(())
}

#[cfg(not(windows))]
fn main() {}
