//! Boots a Linux kernel on the native VMM with the serial console on
//! stdout. Usage: boot_linux <bzImage> [initrd] [seconds] [extra cmdline]
//!
//! Environment: `VC_CPUS` (vCPU count), `VC_MEM` (MiB, default 512), `VC_DISK` (attach .vhdx/.img),
//! `VC_FB` (enable framebuffer), `VC_NET` (NAT network), `VC_NIC=e1000`, `VC_SATA` (disk on AHCI), `VC_NVME` (disk on NVMe), `VC_TPM` (TPM 2.0: `1` or a state file),
//! `VC_CPU_LIMIT` (percent), `VC_LARGE_PAGES` (auto|require), `VC_CPU_MODEL`, `VC_NESTED` (VT-x/AMD-V for the guest),
//! `VC_INPUT` ("cmd1;cmd2" typed after `VC_INPUT_DELAY` s, default 3),
//! `VC_SAVE=<seconds>:<file>` (save the VM state then and continue), `VC_RESTORE=<file>` (start from a saved state).

#[cfg(any(windows, all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::Arc;
    use vc_vmm::vm::{BootSpec, DiskBus, DiskSpec, NetBackend, NetSpec, NicModel, StopReason, TpmSpec, Vm, VmSpec};

    let args: Vec<String> = std::env::args().collect();
    let kernel = std::fs::read(&args[1])?;
    let initrd = args.get(2).filter(|s| !s.is_empty()).map(std::fs::read).transpose()?;
    let seconds: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
    let cmdline = args.get(4).cloned().unwrap_or_default();
    let env = |k: &str| std::env::var(k).ok();

    let vm = Vm::new(&VmSpec {
        uuid: [7; 16],
        cpus: env("VC_CPUS").and_then(|v| v.parse().ok()).unwrap_or(1),
        memory_mib: env("VC_MEM").and_then(|v| v.parse().ok()).unwrap_or(512),
        boot: BootSpec::Linux { kernel, initrd, cmdline },
        graphics: env("VC_FB").is_some(),
        video: Default::default(),
        accel3d: false,
        monitors: 1,
        serial_sink: Arc::new(|b: &[u8]| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(b);
            let _ = out.flush();
        }),
        disks: env("VC_DISK")
            .map(|p| DiskSpec {
                format: if p.ends_with(".vhdx") { vc_disk::NativeFormat::Vhdx } else { vc_disk::NativeFormat::Raw },
                path: p.into(),
                read_only: false,
                bus: if env("VC_NVME").is_some() {
                    DiskBus::Nvme
                } else if env("VC_SATA").is_some() {
                    DiskBus::Sata
                } else {
                    DiskBus::Virtio
                },
                cdrom: false,
                limits: Default::default(),
            })
            .into_iter()
            .collect(),
        network: env("VC_NET").map(|net| NetSpec {
            mac: [0x52, 0x54, 0, 0x12, 0x34, env("VC_MAC").and_then(|v| v.parse().ok()).unwrap_or(0x56)],
            // NAT: SSH on 18022; named networks: VC_FWD=<host>:<guest>
            tcp_forwards: match env("VC_FWD").and_then(|f| f.split_once(':').map(|(h, g)| (h.parse(), g.parse()))) {
                Some((Ok(h), Ok(g))) => vec![(h, g)],
                _ if net == "1" => vec![(18022, 22)],
                _ => vec![],
            },
            udp_forwards: vec![],
            backend: match net.split_once(':') {
                Some((kind @ ("internal" | "host-only"), name)) => {
                    NetBackend::Switch { name: name.into(), host_only: kind == "host-only" }
                }
                _ => NetBackend::Nat,
            },
            model: if env("VC_NIC").as_deref() == Some("e1000") { NicModel::E1000 } else { NicModel::VirtioNet },
        }),
        rtc_local_time: false,
            shutdown_ctrl_alt_del: true,
            usb_tablet: env("VC_NO_USB").is_none(),
            audio: env("VC_AUDIO").is_some(),
            audio_input: env("VC_AUDIO_INPUT").is_some(),
            vsock: None,
            guest_crash: None,
            rng: env("VC_NO_RNG").is_none(),
            enlightenments: env("VC_ENLIGHTENMENTS").is_some(),
            cpu_model: env("VC_CPU_MODEL").map_or(Ok(Default::default()), |m| m.parse()).map_err(anyhow::Error::msg)?,
            nested: env("VC_NESTED").is_some(),
            cpu_pinning: None,
            cpu_limit: env("VC_CPU_LIMIT").and_then(|v| v.parse().ok()),
            large_pages: env("VC_LARGE_PAGES").and_then(|v| v.parse().ok()).unwrap_or_default(),
            usb_xhci: false,
            // VC_BALLOON=1: virtio-balloon with free page reporting, 0: balloon only
            balloon: env("VC_BALLOON").map(|v| v != "0"),
            windows_guest: false,
            // VC_TPM=1: volatile TPM, VC_TPM=<file>: TPM state kept in that file
            shares: Vec::new(),
            tpm: env("VC_TPM").map(|v| TpmSpec { state: (v != "1").then(|| v.into()), ek_ca: env("VC_TPM_CA").map(Into::into), ..Default::default() }),
    })?;
    if let Some(path) = env("VC_RESTORE") {
        let t = std::time::Instant::now();
        vm.restore_state(&mut vc_vmm::StateReader::open(path.as_ref())?)?;
        eprintln!("[state restored in {:?}]", t.elapsed());
    }
    vm.start()?;
    if let Some((secs, path)) = env("VC_SAVE").as_deref().and_then(|v| v.split_once(':')) {
        let (secs, path): (u64, String) = (secs.parse()?, path.into());
        let vm = vm.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            let t = std::time::Instant::now();
            let result = vm.pause_sync().and_then(|_| vm.save_state(path.as_ref(), vc_core::Uuid::nil()));
            eprintln!("\n[state saved in {:?}: {result:?}]", t.elapsed());
            vm.resume();
        });
    }
    if let Some(secs) = env("VC_PEEK").and_then(|v| v.parse::<u64>().ok()) {
        let vm = vm.clone();
        std::thread::spawn(move || {
            for _ in 0..3 {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                eprint!("\n[peek]\n{}", vm.debug_cpus());
            }
        });
    }
    if let Some(script) = env("VC_INPUT") {
        let delay: u64 = env("VC_INPUT_DELAY").and_then(|v| v.parse().ok()).unwrap_or(3);
        let vm = vm.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(delay));
            for cmd in script.split(';') {
                vm.serial_input(format!("{cmd}\r").as_bytes());
                std::thread::sleep(std::time::Duration::from_millis(900));
            }
        });
    }
    let watchdog = vm.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        watchdog.stop(StopReason::HostQuit);
    });
    let reason = vm.wait();
    println!("\n[VM stopped: {reason:?}]");
    Ok(())
}

#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
fn main() {}
