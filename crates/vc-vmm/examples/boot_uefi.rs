//! Boots OVMF on the native WHPX VMM. Serial console goes to stdout, a
//! screenshot is written at the end. Guest reboots restart the VM (like
//! `virtualcraft-vmm`), so whole OS installations can run through.
//! Usage: boot_uefi <OVMF_CODE.fd> <vars.fd (will be modified)> <seconds> <screenshot.png> [disk|iso ...]
//!        boot_uefi bios - <seconds> <screenshot.png> [disk|iso ...]   (bundled SeaBIOS)
//!
//! `.iso` files become ATAPI DVD drives (IDE with the BIOS), other images disks (virtio, or
//! SATA with `VC_SATA`, NVMe with `VC_NVME`, IDE with `VC_IDE`). Environment: `VC_CPUS`, `VC_MEM` (MiB), `VC_NET`
//! (NAT network), `VC_NIC=e1000`, `VC_TPM` (TPM 2.0: `1` or a state file), `VC_INPUT` ("cmd1;cmd2" typed after
//! `VC_INPUT_DELAY` seconds on the serial console), `VC_KEYS`
//! ("5:spc;30:ret,tab" – at second 5 press space, at 30 Enter then Tab),
//! `VC_SHOTS=<n>` (additional screenshot every n seconds, numbered), `VC_KEYS_AFTER=<text>`
//! (`VC_KEYS` times count from the first serial output containing the text),
//! `VC_SAVE=<seconds>:<file>` (save the VM state then and continue), `VC_RESTORE=<file>` (start from a saved state).

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use vc_vmm::vm::{BootSpec, DiskBus, DiskSpec, NetBackend, NetSpec, NicModel, StopReason, TpmSpec, VideoModel, Vm, VmSpec};

    let args: Vec<String> = std::env::args().collect();
    // "bios" instead of the OVMF code: boot the bundled SeaBIOS (IDE for
    // CD/DVD drives, and for disks with VC_IDE).
    let bios = args[1] == "bios";
    let code = if bios { Vec::new() } else { std::fs::read(&args[1])? };
    let bios_fw = vc_vmm::firmware::locate_bios().context("no BIOS")?;
    let vars_path = std::path::PathBuf::from(&args[2]);
    let seconds: u64 = args[3].parse()?;
    let shot = args[4].clone();
    let env = |k: &str| std::env::var(k).ok();
    let sata = env("VC_SATA").is_some();
    let nvme = env("VC_NVME").is_some();
    let ide = env("VC_IDE").is_some();
    let disks: Vec<DiskSpec> = args[5..]
        .iter()
        .map(|p| {
            let iso = p.to_ascii_lowercase().ends_with(".iso");
            DiskSpec {
                format: if p.ends_with(".vhdx") { vc_disk::NativeFormat::Vhdx } else { vc_disk::NativeFormat::Raw },
                read_only: iso,
                path: p.into(),
                bus: if (iso && bios) || ide {
                    DiskBus::Ide
                } else if iso {
                    DiskBus::Sata
                } else if nvme {
                    DiskBus::Nvme
                } else if sata {
                    DiskBus::Sata
                } else {
                    DiskBus::Virtio
                },
                cdrom: iso,
                limits: Default::default(),
            }
        })
        .collect();

    let current: Arc<Mutex<Option<Arc<Vm>>>> = Arc::default();
    let with_vm = {
        let current = current.clone();
        move |f: &dyn Fn(&Vm)| {
            if let Some(vm) = current.lock().unwrap().clone() {
                f(&vm);
            }
        }
    };
    let start = Instant::now();
    let keys_start: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(env("VC_KEYS_AFTER").is_none().then_some(start)));
    let trigger = env("VC_KEYS_AFTER").unwrap_or_default();
    let serial_text = Arc::new(Mutex::new(String::new()));
    let quit = Arc::new(std::sync::atomic::AtomicBool::new(false));

    if let Some(script) = env("VC_INPUT") {
        let delay: u64 = env("VC_INPUT_DELAY").and_then(|v| v.parse().ok()).unwrap_or(10);
        let with_vm = with_vm.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(delay));
            for cmd in script.split(';') {
                with_vm(&|vm| vm.serial_input(format!("{cmd}\r").as_bytes()));
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
    }
    if let Some(script) = env("VC_KEYS") {
        let with_vm = with_vm.clone();
        let keys_start = keys_start.clone();
        std::thread::spawn(move || {
            let start = loop {
                if let Some(t) = *keys_start.lock().unwrap() {
                    break t;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            for entry in script.split(';') {
                let Some((at, keys)) = entry.split_once(':') else { continue };
                let at = Duration::from_secs(at.trim().parse().unwrap_or(0));
                if let Some(wait) = at.checked_sub(start.elapsed()) {
                    std::thread::sleep(wait);
                }
                for key in keys.split(',') {
                    // "shift+tab": hold modifiers while pressing the key
                    let parts: Vec<&str> = key.trim().split('+').collect();
                    with_vm(&|vm| {
                        for p in &parts {
                            if let Some(b) = vc_vmm::keymap::encode(p, true) {
                                vm.send_scancodes(&b);
                            }
                        }
                        for p in parts.iter().rev() {
                            if let Some(b) = vc_vmm::keymap::encode(p, false) {
                                vm.send_scancodes(&b);
                            }
                        }
                    });
                    eprintln!("[Key {key} at {:?}]", start.elapsed());
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });
    }
    let save = move |vm: &Vm, path: &str| {
        if let Some((w, h, rgba)) = vm.framebuffer_rgba() {
            let _ = std::fs::write(path, vc_vmm::png::encode_rgb(w, h, &rgba));
            eprintln!("[Screenshot {w}x{h}: {path} after {:?}]", start.elapsed());
        }
    };
    if let Some(every) = env("VC_SHOTS").and_then(|v| v.parse::<u64>().ok()).filter(|&n| n > 0) {
        let with_vm = with_vm.clone();
        let base = shot.trim_end_matches(".png").to_string();
        std::thread::spawn(move || {
            for i in 1.. {
                std::thread::sleep(Duration::from_secs(every));
                with_vm(&|vm| save(vm, &format!("{base}-{:05}.png", i * every)));
            }
        });
    }
    // VC_BALLOON_LOG=<n>: every n seconds the working set and balloon figures;
    // VC_BALLOON_TARGET="60:512;200:1024": at second 60 ask the guest to shrink to 512 MiB, ...
    if let Some(every) = env("VC_BALLOON_LOG").and_then(|v| v.parse::<u64>().ok()).filter(|&n| n > 0) {
        let with_vm = with_vm.clone();
        std::thread::spawn(move || {
            for i in 1.. {
                std::thread::sleep(Duration::from_secs(every));
                let ws = vc_core::stats::process_metrics(std::process::id()).map_or(0, |m| m.working_set >> 20);
                with_vm(&|vm| {
                    if let Some(b) = vm.balloon() {
                        b.refresh_stats();
                    }
                    let b = vm.balloon().map(|b| b.shared().to_json());
                    eprintln!("\n[balloon t={}s working set {ws} MiB: {}]", i * every, b.map_or("no device".into(), |b| b.to_string()));
                });
            }
        });
    }
    if let Some(script) = env("VC_BALLOON_TARGET") {
        let with_vm = with_vm.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            for entry in script.split(';') {
                let Some((at, mib)) = entry.split_once(':') else { continue };
                let (at, mib): (u64, u64) = (at.trim().parse().unwrap_or(0), mib.trim().parse().unwrap_or(0));
                if let Some(wait) = Duration::from_secs(at).checked_sub(start.elapsed()) {
                    std::thread::sleep(wait);
                }
                with_vm(&|vm| {
                    if let Some(b) = vm.balloon() {
                        eprintln!("\n[balloon target {mib} MiB]");
                        b.set_target(mib << 20);
                    }
                });
            }
        });
    }
    {
        let current = current.clone();
        let quit = quit.clone();
        let shot = shot.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            quit.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(vm) = current.lock().unwrap().clone() {
                save(&vm, &shot);
                vm.stop(StopReason::HostQuit);
            }
        });
    }

    // VC_DROP=<seconds>:<path>[|<path>...]: drop host files into the guest then
    if let Some(spec) = env("VC_DROP") {
        let (secs, paths) = spec.split_once(':').unwrap_or(("0", ""));
        let secs: u64 = secs.parse()?;
        let paths: Vec<std::path::PathBuf> = paths.split('|').map(Into::into).collect();
        let current = current.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            let Some(vm) = current.lock().unwrap().clone() else { return };
            // VC_DROP_TWICE=1: again after 15 s (GNOME may ignore the first clipboard after boot)
            for round in 0..if std::env::var_os("VC_DROP_TWICE").is_some() { 2 } else { 1 } {
                if round > 0 {
                    std::thread::sleep(Duration::from_secs(15));
                }
                eprintln!("[Drop {paths:?}: {:?}]", vm.drop_files(&paths).map(|s| s.state));
                for _ in 0..600 {
                    std::thread::sleep(Duration::from_millis(500));
                    let status = vm.drop_status();
                    eprintln!("[Drop status {status:?}]");
                    if format!("{:?}", status.state) != "Running" {
                        break;
                    }
                }
            }
        });
    }
    // VC_CLIP_IMAGE=<seconds>:<png path>: put an image on the guest clipboard then
    // (and report every 5 s what image the guest has copied, if any).
    if let Some((secs, path)) = env("VC_CLIP_IMAGE").as_deref().and_then(|v| v.split_once(':')) {
        let (secs, path): (u64, String) = (secs.parse()?, path.into());
        let current = current.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            let Some(vm) = current.lock().unwrap().clone() else { return };
            let png = std::fs::read(&path).unwrap_or_default();
            eprintln!("[Clipboard image {path} ({} bytes): taken {}]", png.len(), vm.clipboard_set_image(&png));
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let (latest, png) = vm.clipboard_image_get();
                eprintln!("[Guest clipboard image: {} bytes, latest {latest}, serial {}]", png.len(), vm.clipboard_get().0);
            }
        });
    }
    if let Some((secs, path)) = env("VC_SAVE").as_deref().and_then(|v| v.split_once(':')) {
        let (secs, path): (u64, String) = (secs.parse()?, path.into());
        let current = current.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            if let Some(vm) = current.lock().unwrap().clone() {
                let t = Instant::now();
                let result = vm.pause_sync().and_then(|_| vm.save_state(path.as_ref(), vc_core::Uuid::nil()));
                eprintln!("\n[state saved in {:?}: {result:?}]", t.elapsed());
                vm.resume();
            }
        });
    }
    let mut restore = env("VC_RESTORE");
    loop {
        let vm = Vm::new(&VmSpec {
            uuid: [9; 16],
            cpus: env("VC_CPUS").and_then(|v| v.parse().ok()).unwrap_or(2),
            memory_mib: env("VC_MEM").and_then(|v| v.parse().ok()).unwrap_or(1024),
            boot: if bios {
                BootSpec::Bios { bios: bios_fw.bios()?, vga_rom: bios_fw.vga_rom()? }
            } else {
                BootSpec::Uefi { code: code.clone(), vars: std::fs::read(&vars_path)?, vars_path: vars_path.clone() }
            },
            graphics: true,
            // VC_VIDEO=vmware: VMware SVGA; VC_ACCEL3D=1: with SVGA3D on the host GPU
            video: if env("VC_VIDEO").as_deref() == Some("vmware") { VideoModel::Svga } else { VideoModel::Std },
            accel3d: env("VC_ACCEL3D").is_some(),
            monitors: env("VC_MONITORS").and_then(|v| v.parse().ok()).unwrap_or(1),
            serial_sink: {
                let (keys_start, trigger, serial_text) = (keys_start.clone(), trigger.clone(), serial_text.clone());
                Arc::new(move |b: &[u8]| {
                if keys_start.lock().unwrap().is_none() {
                    let mut t = serial_text.lock().unwrap();
                    t.push_str(&String::from_utf8_lossy(b));
                    if t.contains(&trigger) {
                        *keys_start.lock().unwrap() = Some(Instant::now());
                    }
                }
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(b);
                let _ = out.flush();
            })
            },
            disks: disks.clone(),
            network: env("VC_NET").map(|_| NetSpec {
                mac: [0x52, 0x54, 0, 0x12, 0x34, 0x57],
                tcp_forwards: vec![],
                udp_forwards: vec![],
                backend: NetBackend::Nat,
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
            // VC_SHARE=<tag>=<dir>[,ro]
            shares: env("VC_SHARE")
                .and_then(|v| {
                    let (tag, rest) = v.split_once('=')?;
                    let (dir, ro) = rest.strip_suffix(",ro").map_or((rest, false), |d| (d, true));
                    Some(vc_vmm::vm::ShareSpec { tag: tag.into(), path: dir.into(), read_only: ro })
                })
                .into_iter()
                .collect(),
            tpm: env("VC_TPM").map(|v| TpmSpec { state: (v != "1").then(|| v.into()), ek_ca: env("VC_TPM_CA").map(Into::into), ..Default::default() }),
        })?;
        if let Some(path) = restore.take() {
            let t = Instant::now();
            vm.restore_state(&mut vc_vmm::StateReader::open(path.as_ref())?)?;
            eprintln!("[state restored in {:?}]", t.elapsed());
        }
        *current.lock().unwrap() = Some(vm.clone());
        vm.start()?;
        let reason = vm.wait();
        *current.lock().unwrap() = None;
        println!("\n[VM stopped: {reason:?} after {:?}]", start.elapsed());
        if reason != StopReason::Reboot || quit.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {}
