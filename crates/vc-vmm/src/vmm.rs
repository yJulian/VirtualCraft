//! The native VMM process (`virtualcraft-vmm`): runs one VM from a bundle
//! and serves the VirtualCraft JSON monitor (see `vc_core::monitor`) plus the
//! serial console over TCP on 127.0.0.1.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use vc_core::config::{BootOrder, DiskInterface, DisplayMode, Firmware, GuestCrashAction, NetworkMode, OsType, Protocol, VideoAdapter};
use vc_core::control::{self, Access, Channel, ControlKey};
use vc_core::framebuffer::{CursorState, FramebufferWriter, GpuFrame};
use vc_core::tpmkey::{self, StateKey, TpmLock};
use vc_core::{guestcrash, runtime, Library, VmBundle};
use vc_tpm::statefile::Unusable;

use crate::screen::Screen;
use crate::state::StateReader;
use crate::virtio::vsock::Hub;
use crate::vm::{BootSpec, DiskBus, DiskLimits, DiskSpec, GuestCrashSpec, NetBackend, NetSpec, NicModel, RunState, ShareSpec, StopReason, TpmSpec, VideoModel, Vm, VmSpec};
use crate::{firmware, keymap, native_disk_format, png, secureboot, usb_host};

pub struct VmmArgs {
    pub bundle: PathBuf,
    pub monitor_port: u16,
    pub session_port: u16,
    pub serial_port: u16,
    /// Port of the built-in VNC server ([vnc] enabled in the VM config).
    pub vnc_port: Option<u16>,
    /// What clients of the monitor, session and serial ports have to know.
    pub control: ControlKey,
    /// The serial port takes everybody (`--serial-open`, from vm.toml).
    pub serial_open: bool,
    /// Key of the encrypted TPM state, from the launcher.
    pub tpm_key: Option<StateKey>,
}

pub(crate) type CurrentVm = Arc<Mutex<Option<Arc<Vm>>>>;

/// Last absolute pointer position (normalized and in guest pixels for the
/// PS/2 fallback) and button state.
struct Pointer {
    nx: f64,
    ny: f64,
    x: f64,
    y: f64,
    buttons: u8,
}

static POINTER: Mutex<Pointer> = Mutex::new(Pointer { nx: 0.0, ny: 0.0, x: 0.0, y: 0.0, buttons: 0 });

/// The shared framebuffer sections, one per monitor, created on request.
static DISPLAYS: Mutex<Vec<Option<Arc<FramebufferWriter>>>> = Mutex::new(Vec::new());
/// The thread that fills them, started with the first section.
static DISPLAY_THREAD: OnceLock<Result<(), String>> = OnceLock::new();

const FRAME_INTERVAL: Duration = Duration::from_millis(16);
/// Without reader pings for this long, rendering pauses.
const VIEWER_TIMEOUT: Duration = Duration::from_secs(3);

/// Name of the shared framebuffer section of monitor `screen` (created on
/// the first request, with the thread that publishes the pictures).
fn display_section(current: &CurrentVm, screen: usize) -> Result<String, String> {
    DISPLAY_THREAD.get_or_init(|| start_display(current.clone())).clone()?;
    let mut list = DISPLAYS.lock().unwrap();
    if list.len() <= screen {
        list.resize(screen + 1, None);
    }
    if let Some(w) = &list[screen] {
        return Ok(w.name().to_string());
    }
    let writer = Arc::new(FramebufferWriter::create().map_err(|e| format!("{e:#}"))?);
    let name = writer.name().to_string();
    list[screen] = Some(writer);
    Ok(name)
}

/// What the display thread keeps per monitor.
#[derive(Default)]
struct Published {
    screen: Screen,
    ping: u64,
    seen: Option<Instant>,
    cursor_sent: Option<CursorState>,
}

/// A thread that publishes the guest's monitors into their sections (about
/// 60 times a second while a window watches).
fn start_display(current: CurrentVm) -> Result<(), String> {
    std::thread::Builder::new()
        .name("display".into())
        .spawn(move || {
            let mut published: Vec<Published> = Vec::new();
            let mut shown = std::sync::Weak::<Vm>::new();
            let mut gpu_mode = false;
            loop {
                std::thread::sleep(FRAME_INTERVAL);
                let writers = DISPLAYS.lock().unwrap().clone();
                published.resize_with(writers.len(), Published::default);
                // Only monitors whose window still watches are rendered.
                let mut watched = vec![false; writers.len()];
                for (i, w) in writers.iter().enumerate() {
                    let (Some(w), p) = (w, &mut published[i]) else { continue };
                    let now = w.reader_ping();
                    if now != p.ping || p.seen.is_none() {
                        (p.ping, p.seen) = (now, Some(Instant::now()));
                    }
                    watched[i] = p.seen.is_some_and(|t| t.elapsed() <= VIEWER_TIMEOUT);
                }
                if !watched.contains(&true) {
                    continue;
                }
                let Some(vm) = current.lock().unwrap().clone() else { continue };
                // A new machine after a reboot starts from blank pictures.
                if !shown.upgrade().is_some_and(|s| Arc::ptr_eq(&s, &vm)) {
                    shown = Arc::downgrade(&vm);
                    published.iter_mut().for_each(|p| (p.screen, p.cursor_sent) = (Screen::default(), None));
                }
                // With 3D and a viewer that can open it, monitor 0's frames go
                // through a shared GPU texture and the viewer draws the cursor.
                let first = writers.first().cloned().flatten();
                let gpu = watched[0] && first.as_ref().is_some_and(|w| w.reader_gpu_capable()) && vm.gpu_presentable();
                if gpu != gpu_mode {
                    eprintln!("display: frames {}", if gpu { "via shared GPU texture" } else { "via shared memory" });
                    gpu_mode = gpu;
                    (published[0].screen, published[0].cursor_sent) = (Screen::default(), None);
                }
                // A viewer that draws the cursor itself (at its own pointer
                // position) gets it separately; GPU frames never contain it.
                // (All windows of one VM come from the same viewer.)
                let draws_cursor = |i: usize| writers[i].as_ref().is_some_and(|w| w.reader_draws_cursor()) || (i == 0 && gpu);
                let viewer_cursor = (0..writers.len()).any(|i| watched[i] && draws_cursor(i));
                let mut screens: Vec<Screen> = published.iter_mut().map(|p| std::mem::take(&mut p.screen)).collect();
                let (frame, dirty) = vm.update_screens(&mut screens, !viewer_cursor, gpu);
                for (p, s) in published.iter_mut().zip(screens) {
                    p.screen = s;
                }
                if let (Some(p), Some(w)) = (frame, &first) {
                    let frame = GpuFrame { name: p.texture.name, generation: p.texture.generation };
                    w.publish_gpu(&frame, p.width, p.height, p.dirty);
                }
                for (i, w) in writers.iter().enumerate() {
                    let Some(w) = w else { continue };
                    let p = &mut published[i];
                    if let Some(Some(d)) = dirty.get(i) {
                        w.publish(p.screen.width, p.screen.height, &p.screen.rgba, *d);
                    }
                    if !viewer_cursor {
                        continue;
                    }
                    if let Some(mut c) = vm.cursor_state(i) {
                        let image_known = p.cursor_sent.as_ref().is_some_and(|s| s.serial == c.serial);
                        let moved = p.cursor_sent.as_ref().map_or(true, |s| (s.visible, s.x, s.y) != (c.visible, c.x, c.y));
                        if !image_known || moved {
                            let rgba = std::mem::take(&mut c.rgba);
                            let sent = CursorState { rgba: Vec::new(), ..c.clone() };
                            if !image_known {
                                c.rgba = rgba;
                            }
                            w.publish_cursor(&c);
                            p.cursor_sent = Some(sent);
                        }
                    }
                }
            }
        })
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Locally administered MAC derived from the VM id (stable across starts).
pub fn mac_for(id: &[u8; 16]) -> [u8; 6] {
    [0x52, 0x54, 0x00, id[0], id[1], id[2]]
}

fn build_spec(bundle: &VmBundle, sink: crate::devices::serial::SerialSink, tpm_key: Option<&StateKey>) -> Result<VmSpec> {
    let cfg = &bundle.config;
    let boot = match &cfg.boot.kernel {
        Some(kernel_path) => {
            let kernel = std::fs::read(bundle.resolve(kernel_path))
                .with_context(|| format!("read kernel {}", kernel_path.display()))?;
            let initrd = match &cfg.boot.initrd {
                Some(p) => Some(std::fs::read(bundle.resolve(p)).with_context(|| format!("read initrd {}", p.display()))?),
                None => None,
            };
            let mut cmdline = cfg.boot.cmdline.clone();
            if cmdline.trim().is_empty() && !cfg.disks.is_empty() {
                cmdline = "root=/dev/vda rw".into();
            }
            BootSpec::Linux { kernel, initrd, cmdline }
        }
        None if cfg.hardware.firmware == Firmware::Bios => {
            let fw = firmware::locate_bios().with_context(firmware::missing_bios_hint)?;
            eprintln!("BIOS: {}", fw.describe());
            BootSpec::Bios {
                bios: fw.bios().context("read BIOS")?,
                vga_rom: fw.vga_rom().context("read VGA BIOS")?,
            }
        }
        None => {
            let fw = firmware::locate().with_context(firmware::missing_hint)?;
            let vars_path = bundle.nvram_dir().join("efivars.fd");
            let secure_boot = cfg.hardware.secure_boot;
            // Create the variable store; it is recreated when Secure Boot was switched
            // (boot entries of the guest are lost).
            let existing = vars_path.exists().then(|| std::fs::read(&vars_path)).transpose().context("read UEFI variable store")?;
            if let Some(vars) = secureboot::reconcile(existing.as_deref(), &fw.vars_template()?, secure_boot)? {
                if existing.is_some() {
                    eprintln!("Secure Boot setting changed: UEFI variable store recreated (boot entries reset)");
                }
                std::fs::create_dir_all(bundle.nvram_dir())?;
                std::fs::write(&vars_path, vars).context("create UEFI variable store")?;
            }
            eprintln!("UEFI-Firmware: {}{}", fw.describe(), if secure_boot { " (Secure Boot)" } else { "" });
            let code = if secure_boot {
                fw.secure_boot_code()?.context("this UEFI firmware has no Secure Boot build (OVMF_CODE.secboot.fd)")?
            } else {
                fw.code().context("read UEFI firmware")?
            };
            BootSpec::Uefi {
                code,
                vars: std::fs::read(&vars_path).context("read UEFI variable store")?,
                vars_path,
            }
        }
    };

    // BIOS guests get their CD/DVD drives on IDE, where every BIOS-era
    // system finds them.
    let bios = matches!(boot, BootSpec::Bios { .. });
    let cdrom_bus = if bios { DiskBus::Ide } else { DiskBus::Sata };
    let mut disks = cfg
        .disks
        .iter()
        .map(|d| {
            Ok(DiskSpec {
                path: bundle.resolve(&d.file),
                format: native_disk_format(d.format)
                    .with_context(|| format!("disk format {} is not supported natively", d.format.id()))?,
                read_only: d.readonly,
                bus: match d.interface {
                    _ if d.cdrom => cdrom_bus,
                    DiskInterface::Virtio => DiskBus::Virtio,
                    DiskInterface::Nvme => DiskBus::Nvme,
                    DiskInterface::Ide => DiskBus::Ide,
                    DiskInterface::Sata => DiskBus::Sata,
                },
                cdrom: d.cdrom,
                limits: disk_limits(d),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Installation media: the ISO is a DVD in an ATAPI drive (AHCI, or IDE
    // for BIOS guests); the firmware boots it via El Torito.
    if let (Some(iso), false) = (&cfg.boot.iso, matches!(boot, BootSpec::Linux { .. })) {
        let iso = DiskSpec {
            path: bundle.resolve(iso),
            format: vc_disk::NativeFormat::Raw,
            read_only: true,
            bus: cdrom_bus,
            cdrom: true,
            limits: Default::default(),
        };
        if cfg.boot.order == BootOrder::CdromFirst || disks.is_empty() {
            disks.insert(0, iso);
        } else {
            disks.push(iso);
        }
    }

    let bridged = cfg.network.mode == NetworkMode::Bridged;
    if bridged && cfg.network.bridge_adapter.is_none() {
        anyhow::bail!("Bridged networking needs a host adapter (Settings > Network)");
    }
    let forwards = |p: Protocol| -> Vec<(u16, u16)> {
        cfg.network.forwards.iter().filter(|f| f.protocol == p).map(|f| (f.host_port, f.guest_port)).collect()
    };
    let backend = match cfg.network.mode {
        NetworkMode::None => None,
        NetworkMode::User => Some(NetBackend::Nat),
        NetworkMode::Bridged => {
            cfg.network.bridge_adapter.clone().map(|a| NetBackend::Bridged(a, cfg.network.bridge_mac_translation))
        }
        mode @ (NetworkMode::Internal | NetworkMode::HostOnly) => {
            if let Some(problem) = cfg.network.name_problem() {
                anyhow::bail!("{problem} (Settings > Network)");
            }
            Some(NetBackend::Switch {
                name: cfg.network.name.clone().unwrap_or_default().trim().to_string(),
                host_only: mode == NetworkMode::HostOnly,
            })
        }
    };
    let network = backend.map(|backend| NetSpec {
        mac: mac_for(cfg.id.as_bytes()),
        tcp_forwards: forwards(Protocol::Tcp),
        udp_forwards: forwards(Protocol::Udp),
        backend,
        model: match cfg.network.model {
            vc_core::NicModel::VirtioNet => NicModel::VirtioNet,
            vc_core::NicModel::E1000 => NicModel::E1000,
        },
    });

    Ok(VmSpec {
        // Windows keeps the hardware clock in local time, everything else in UTC.
        rtc_local_time: cfg.os == OsType::Windows,
        shutdown_ctrl_alt_del: cfg.os != OsType::Windows,
        usb_tablet: cfg.display.mode == DisplayMode::Graphical,
        audio: cfg.hardware.audio,
        audio_input: cfg.hardware.audio_input,
        enlightenments: cfg.hardware.enlightenments,
        cpu_model: cfg.hardware.cpu_model,
        nested: cfg.hardware.nested,
        cpu_pinning: crate::pinning::plan(&cfg.hardware.cpu_pinning, cfg.hardware.cpus.max(1))?,
        cpu_limit: cfg.hardware.effective_cpu_limit(),
        large_pages: cfg.hardware.large_pages,
        usb_xhci: cfg.hardware.usb_xhci || !cfg.usb.is_empty(),
        balloon: cfg.hardware.balloon.then_some(cfg.hardware.free_page_reporting),
        rng: cfg.hardware.rng,
        guest_crash: (cfg.hardware.guest_crash != GuestCrashAction::Off).then(|| {
            let bundle = bundle.clone();
            GuestCrashSpec {
                action: cfg.hardware.guest_crash,
                report: Arc::new(move |crash| {
                    if let Err(e) = guestcrash::save(&bundle, crash) {
                        eprintln!("guest crash record: {e:#}");
                    }
                }),
            }
        }),
        vsock: None, // see `VsockHost`
        windows_guest: cfg.os == OsType::Windows,
        uuid: *cfg.id.as_bytes(),
        cpus: cfg.hardware.cpus.max(1),
        memory_mib: cfg.hardware.memory_mib,
        boot,
        graphics: cfg.display.mode == DisplayMode::Graphical,
        video: match cfg.display.adapter {
            VideoAdapter::Vmware => VideoModel::Svga,
            VideoAdapter::Std => VideoModel::Std,
        },
        accel3d: cfg.display.accel3d && cfg.display.adapter == VideoAdapter::Vmware,
        monitors: cfg.display.effective_monitors() as usize,
        serial_sink: sink,
        disks,
        network,
        shares: cfg
            .shares
            .iter()
            .map(|s| ShareSpec { tag: s.tag.clone(), path: s.path.clone(), read_only: s.readonly })
            .collect(),
        tpm: if cfg.hardware.tpm {
            let keys = tpmkey::keys_in_process(bundle, tpm_key)?;
            Some(TpmSpec {
                state: Some(bundle.tpm_state_path()),
                key: keys.state,
                volatile_key: keys.volatile,
                // The installation's CA certifies the EKs of all its VMs.
                ek_ca: crate::sandbox::ek_ca()
                    .or_else(|| Library::open_default().ok().map(|lib| lib.base_dir().to_path_buf())),
            })
        } else {
            None
        },
    })
}

/// virtio-vsock's side of the host. Opened by the first boot that has the
/// device and kept over reboots.
#[derive(Default)]
struct VsockHost(Option<(Arc<Hub>, Option<crate::vsock_host::Endpoint>)>);

impl VsockHost {
    fn hub(&mut self, bundle: &VmBundle) -> Option<Arc<Hub>> {
        if !bundle.config.hardware.vsock {
            return None;
        }
        let (hub, _) = self.0.get_or_insert_with(|| {
            let hub = Arc::new(Hub::default());
            let path = runtime::vsock_endpoint(bundle);
            // Without the endpoint the guest finds no listener on the host.
            let endpoint = match crate::vsock_host::listen(&path, hub.clone()) {
                Ok(e) => {
                    eprintln!("vsock: {}", path.display());
                    Some(e)
                }
                Err(e) => {
                    eprintln!("vsock: no connections from the host: {e:#}");
                    None
                }
            };
            (hub, endpoint)
        });
        Some(hub.clone())
    }
}

pub fn run(args: VmmArgs) -> Result<()> {
    let bundle = VmBundle::open(&args.bundle)?;
    eprintln!(
        "VirtualCraft VMM {} – VM “{}” ({} vCPU, {} MiB)",
        vc_core::VERSION,
        bundle.config.name,
        bundle.config.hardware.cpus,
        bundle.config.hardware.memory_mib
    );
    std::fs::create_dir_all(bundle.runtime_dir())?;
    // Nobody converts the TPM state while this process writes it.
    let _tpm_lock = if bundle.config.hardware.tpm { Some(TpmLock::acquire(&bundle)?) } else { None };

    // Serial console: log file + any number of TCP clients.
    let log = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(runtime::serial_log_path(&bundle))?,
    ));
    let clients: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let log = log.clone();
        let clients = clients.clone();
        Arc::new(move |bytes: &[u8]| {
            let _ = log.lock().unwrap().write_all(bytes);
            clients.lock().unwrap().retain_mut(|c| c.write_all(bytes).is_ok());
        })
    };
    let current: CurrentVm = Arc::new(Mutex::new(None));
    let quit = Arc::new(AtomicBool::new(false));

    crate::hostshutdown::spawn(current.clone(), quit.clone(), bundle.root.clone());
    crate::autosnap::spawn(current.clone(), bundle.root.clone());
    crate::balloon_auto::spawn(current.clone(), bundle.root.clone());
    // The guest has no business there; what is on them is protected by the key.
    crate::nat::protect_ports([args.monitor_port, args.session_port, args.serial_port].into_iter().chain(args.vnc_port).collect());
    let serial = control::listen(args.serial_port).context("bind serial port")?;
    let access = Access::Key(args.control);
    if args.serial_open {
        eprintln!("Control: the serial console on port {} is open to every program (serial_open in vm.toml)", args.serial_port);
    }
    let serial_access = if args.serial_open { Access::Open } else { access.clone() };
    {
        let current = current.clone();
        control::serve(serial, Channel::Serial, serial_access, move |s| handle_serial_client(s, &clients, &current));
    }
    for (channel, port) in [(Channel::Session, args.session_port), (Channel::Monitor, args.monitor_port)] {
        let listener = control::listen(port).context("bind monitor port")?;
        let (current, quit, bundle) = (current.clone(), quit.clone(), bundle.root.clone());
        control::serve(listener, channel, access.clone(), move |s| {
            let _ = handle_monitor_client(s, &current, &quit, &bundle);
        });
    }

    if let Some(port) = args.vnc_port {
        crate::vnc_host::start(current.clone(), &bundle, port)?;
    }

    // A restored live snapshot: continue where it was taken. The marker is
    // cleared once the state is loaded (or found unusable), but stays when
    // this host's processor cannot continue it, or when it is encrypted and
    // damaged or replaced: a cold boot would lose it.
    let mut resume = vc_core::snapshot::pending_resume_state(&bundle).unwrap_or_else(|e| {
        eprintln!("Snapshot state unreadable, cold boot: {e:#}");
        None
    });
    let mut reboots: Vec<Instant> = Vec::new();
    let mut vsock = VsockHost::default();
    loop {
        // The config may have changed meanwhile (e.g. the setup disc is gone).
        let bundle = VmBundle::open(&args.bundle).unwrap_or(bundle.clone());
        let mut spec = build_spec(&bundle, sink.clone(), args.tpm_key.as_ref())?;
        spec.vsock = vsock.hub(&bundle);
        let mut saved = match resume.take() {
            Some(r) => {
                let access = tpmkey::state_access(&bundle, r.id, args.tpm_key.as_ref())?;
                let state = StateReader::open_with(&r.path, &access);
                if let Err(e) = &state {
                    // Also a damaged plain one, from before states were encrypted.
                    if access.encrypted() || Unusable::caused(e) {
                        bail!("{}", refused(e));
                    }
                }
                Some(state)
            }
            None => None,
        };
        if let Some(Ok(state)) = &mut saved {
            // The guest continues on the processor it was saved with.
            if let Ok(cpu) = crate::vmstate::SavedCpu::from_state(state) {
                if cpu.model != spec.cpu_model {
                    eprintln!(
                        "CPU model {} of the saved state (the VM is set to {} for its next boot)",
                        cpu.model.id(),
                        spec.cpu_model.id()
                    );
                    spec.cpu_model = cpu.model;
                }
                if cpu.nested != spec.nested {
                    let state = |on| if on { "on" } else { "off" };
                    eprintln!(
                        "Nested virtualization {} as in the saved state (the VM is set to {} for its next boot)",
                        state(cpu.nested),
                        state(spec.nested)
                    );
                    spec.nested = cpu.nested;
                }
            }
        }
        let mut vm = Vm::new(&spec)?;
        if let Some(state) = saved {
            let t = Instant::now();
            let result = state.and_then(|mut state| vm.restore_state(&mut state));
            if let Err(e) = &result {
                if e.downcast_ref::<crate::vmstate::CpuMismatch>().is_some() {
                    bail!("the live snapshot cannot continue on this host: {e:#}");
                }
                if Unusable::caused(e) {
                    bail!("{}", refused(e));
                }
            }
            let _ = vc_core::snapshot::take_resume_state(&bundle);
            match result {
                Ok(()) => eprintln!("Resumed from snapshot state in {:.1} s", t.elapsed().as_secs_f64()),
                Err(e) => {
                    eprintln!("Snapshot state could not be loaded, cold boot instead: {e:#}");
                    drop(vm);
                    vm = Vm::new(&VmSpec { vsock: vsock.hub(&bundle), ..build_spec(&bundle, sink.clone(), args.tpm_key.as_ref())? })?;
                }
            }
        }
        // A restored guest may have crashed before its state was saved.
        if let Some(crash) = vm.guest_crash() {
            eprintln!("{}", crash.describe());
            let _ = guestcrash::save(&bundle, &crash);
        }
        *current.lock().unwrap() = Some(vm.clone());
        vm.start()?;
        spawn_usb_auto_attach(&vm, bundle.root.clone());
        spawn_setup_watcher(&vm, bundle.root.clone());
        let reason = vm.wait();
        *current.lock().unwrap() = None;
        eprintln!("VM stopped: {reason:?}");
        if reason == StopReason::Reboot {
            guestcrash::mark_rebooted(&bundle);
        }
        match reason {
            StopReason::Reboot if !quit.load(Ordering::SeqCst) => {
                reboots.retain(|t| t.elapsed() < Duration::from_secs(30));
                reboots.push(Instant::now());
                if reboots.len() > 5 {
                    bail!("Guest keeps rebooting (kernel panic?) – aborted");
                }
                let _ = log.lock().unwrap().write_all(b"\r\n[VirtualCraft: restart]\r\n");
            }
            StopReason::Crash(e) => bail!("VM crashed: {e}"),
            _ => break,
        }
    }
    let _ = log.lock().unwrap().flush();
    Ok(())
}

/// Why the VM does not start from its encrypted live snapshot.
pub(crate) fn refused(e: &anyhow::Error) -> String {
    format!(
        "The machine state of the restored live snapshot cannot be used: {e:#}. The VM is not started, because it \
         would lose that state; nothing was changed. Bring the file back from a copy, restore another snapshot, or \
         delete this one to boot from the disks"
    )
}

/// Waits for the guest's "installation done" signal and then removes the
/// Easy-install disc (it holds the password), also when no GUI is open.
fn spawn_setup_watcher(vm: &Arc<Vm>, bundle: PathBuf) {
    let weak = Arc::downgrade(vm);
    std::thread::spawn(move || {
        while let Some(vm) = weak.upgrade() {
            if vm.take_setup_done() {
                if let Err(e) = remove_setup_disc(&vm, &bundle) {
                    eprintln!("Setup disc: {e:#}");
                }
            }
            drop(vm);
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

/// Ejects the setup disc, removes it from vm.toml and deletes the file.
fn remove_setup_disc(vm: &Vm, root: &Path) -> Result<()> {
    let mut bundle = VmBundle::open(root)?;
    let Some(removal) = vc_core::unattend::take_setup_disc(&mut bundle.config) else { return Ok(()) };
    vm.change_media(removal.drive, None)?;
    if crate::sandbox::setup_done()? {
        eprintln!("Installation done: setup disc ejected and deleted");
        return Ok(());
    }
    bundle.save()?;
    let file = bundle.resolve(&removal.file);
    match std::fs::remove_file(&file) {
        Ok(()) => eprintln!("Installation done: setup disc ejected and deleted"),
        Err(e) => eprintln!("Installation done: setup disc ejected, but {} could not be deleted: {e}", file.display()),
    }
    Ok(())
}

/// Plugs host devices that match the `[[usb]]` auto-attach filters into the
/// guest (and unplugs them again when they leave); polls every two seconds
/// and re-reads the filters, so the GUI's changes apply to a running VM.
fn spawn_usb_auto_attach(vm: &Arc<Vm>, bundle: PathBuf) {
    if !vm.has_xhci() {
        return;
    }
    let weak = Arc::downgrade(vm);
    std::thread::spawn(move || {
        let mut failed = std::collections::HashSet::new();
        let mut warned = false;
        while let Some(vm) = weak.upgrade() {
            let filters = VmBundle::open(&bundle).map(|b| b.config.usb).unwrap_or_default();
            if filters.iter().any(|f| f.auto_attach) || !vm.usb_attached().is_empty() {
                match usb_host::auto_attach_pass(&vm, &filters, &mut failed) {
                    Ok(()) => warned = false,
                    Err(e) if !warned => {
                        eprintln!("USB auto-attach: {e:#}");
                        warned = true;
                    }
                    Err(_) => {}
                }
            }
            drop(vm);
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

fn handle_serial_client(stream: TcpStream, clients: &Mutex<Vec<TcpStream>>, current: &CurrentVm) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let Ok(mut reader) = stream.try_clone() else { return };
    clients.lock().unwrap().push(stream);
    let mut buf = [0u8; 1024];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if let Some(vm) = current.lock().unwrap().clone() {
            vm.serial_input(&buf[..n]);
        }
    }
}

/// The optional `screen` argument (monitor index, default 0).
fn screen_arg(args: &Value, vm: &Vm) -> Result<usize> {
    let Some(v) = args.get("screen") else { return Ok(0) };
    let screen = v.as_u64().context("screen must be a number")? as usize;
    if screen >= vm.monitors() {
        bail!("the VM has {} monitor(s), there is no monitor {}", vm.monitors(), screen + 1);
    }
    Ok(screen)
}

fn handle_monitor_client(stream: TcpStream, current: &CurrentVm, quit: &AtomicBool, bundle: &Path) -> Result<()> {
    let mut writer = stream.try_clone()?;
    let greeting = vc_core::monitor::greeting(&format!("VirtualCraft VMM {}", vc_core::VERSION));
    writer.write_all(format!("{greeting}\n").as_bytes())?;
    for line in BufReader::new(stream).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                writeln!(writer, "{}", json!({"error": {"class": "GenericError", "desc": e.to_string()}}))?;
                continue;
            }
        };
        let cmd = msg.get("execute").and_then(Value::as_str).unwrap_or("");
        let args = msg.get("arguments").cloned().unwrap_or(Value::Null);
        let mut reply = match execute(cmd, &args, current, bundle) {
            Ok(v) => json!({ "return": v }),
            Err(e) => json!({ "error": { "class": "GenericError", "desc": format!("{e:#}{}", crate::sandbox::hint(&e)) } }),
        };
        if let Some(id) = msg.get("id") {
            reply["id"] = id.clone();
        }
        writer.write_all(format!("{reply}\n").as_bytes())?;
        if cmd == "quit" {
            quit.store(true, Ordering::SeqCst);
            if let Some(vm) = current.lock().unwrap().clone() {
                vm.stop(StopReason::HostQuit);
            }
        }
    }
    Ok(())
}

/// The running VM's side of a live snapshot.
pub(crate) struct LiveVm<'a>(pub(crate) &'a Vm);

impl vc_core::snapshot::LiveVm for LiveVm<'_> {
    fn save_state(&mut self, path: &Path, id: vc_core::Uuid) -> Result<()> {
        self.0.save_state(path, id)
    }

    fn release_disks(&mut self) -> Result<()> {
        self.0.release_disks()
    }

    fn reopen_disks(&mut self) -> Result<()> {
        self.0.reopen_disks()
    }
}

/// Live snapshot: pause, save machine state and freeze the disks, continue.
pub(crate) fn live_snapshot(vm: &Vm, bundle: &Path, name: &str, auto: bool) -> Result<Value> {
    let bundle = VmBundle::open(bundle)?;
    let t = Instant::now();
    let was_running = vm.pause_sync()?;
    let result = vc_core::snapshot::create_live(&bundle, name, &mut LiveVm(vm));
    if was_running {
        vm.resume();
    }
    let snapshot = result?;
    if auto {
        vc_core::snapshot::mark_auto(&bundle, snapshot.id)?;
    }
    eprintln!("Live snapshot “{}” taken in {:.1} s", snapshot.name, t.elapsed().as_secs_f64());
    Ok(json!({ "id": snapshot.id.to_string() }))
}

/// `vc-drop-files` / `vc-drop-status`: how the latest file drop stands.
fn drop_status_json(s: &crate::guest_rpc::DropStatus) -> Value {
    use crate::guest_rpc::DropState;
    let state = match s.state {
        DropState::Idle => "idle",
        DropState::Running => "running",
        DropState::Done => "done",
        DropState::Failed => "failed",
    };
    json!({ "state": state, "sent": s.sent, "total": s.total, "files": s.files, "message": s.message })
}

/// The limits of a disk; CD/DVD drives have none.
fn disk_limits(d: &vc_core::Disk) -> DiskLimits {
    let l = if d.cdrom { Default::default() } else { d.limit.effective() };
    DiskLimits { bytes_per_sec: l.bytes_per_sec, iops: l.iops }
}

fn execute(cmd: &str, args: &Value, current: &CurrentVm, bundle: &Path) -> Result<Value> {
    let vm = current.lock().unwrap().clone();
    let need_vm = || vm.clone().context("VM is restarting");
    match cmd {
        "quit" => Ok(json!({})),
        // `guest-crash`: the crash the guest reported since it booted.
        "query-status" => {
            let mut status = match vm.as_ref().map(|v| v.state()) {
                Some(RunState::Running) => json!({"status": "running", "running": true}),
                Some(RunState::Paused) => json!({"status": "paused", "running": false}),
                Some(RunState::Stopping) => json!({"status": "shutdown", "running": false}),
                None => json!({"status": "prelaunch", "running": false}),
            };
            if let Some(crash) = vm.and_then(|v| v.guest_crash()) {
                status["guest-crash"] = serde_json::to_value(crash)?;
            }
            if let Some(s) = crate::sandbox::status() {
                status["sandbox"] = serde_json::to_value(s)?;
            }
            if let Some(vm) = current.lock().unwrap().as_ref() {
                status["large-pages"] = serde_json::to_value(&vm.shared.large_pages)?;
                status["cpu-limit"] = json!(vm.cpu_limit());
            }
            Ok(status)
        }
        "stop" => {
            need_vm()?.pause();
            Ok(json!({}))
        }
        "cont" => {
            need_vm()?.resume();
            Ok(json!({}))
        }
        "system_powerdown" => {
            need_vm()?.request_shutdown();
            Ok(json!({}))
        }
        "system_reset" => {
            need_vm()?.stop(StopReason::Reboot);
            Ok(json!({}))
        }
        "screendump" => {
            let vm = need_vm()?;
            let filename = args
                .get("filename")
                .and_then(Value::as_str)
                .context("filename missing")?;
            let screen = screen_arg(args, &vm)?;
            let (w, h, rgba) = vm
                .screen_rgba(screen, true)
                .with_context(|| if vm.has_display() { format!("Monitor {} is not in use", screen + 1) } else { "No display – the VM runs in console mode".into() })?;
            let data = if args.get("format").and_then(Value::as_str) == Some("png") {
                png::encode_rgb(w, h, &rgba)
            } else {
                runtime::encode_ppm(w, h, &rgba)
            };
            File::create(filename)?.write_all(&data)?;
            Ok(json!({}))
        }
        "vc-stats" => {
            let vm = need_vm()?;
            let mut stats = vm.shared.stats.to_json();
            if let Some(b) = vm.balloon() {
                b.refresh_stats();
                stats["balloon"] = b.shared().to_json();
            }
            Ok(stats)
        }
        // `percent` of the vCPUs' CPU time; 100: no limit. Until the next
        // boot, which takes it from vm.toml.
        "vc-cpu-limit" => {
            let percent = args.get("percent").and_then(Value::as_u64).context("percent missing")?;
            need_vm()?.set_cpu_limit(u32::try_from(percent).unwrap_or(u32::MAX))?;
            Ok(json!({}))
        }
        // QEMU's balloon commands: `value` is the memory size the guest should shrink to.
        "balloon" => {
            let vm = need_vm()?;
            let bytes = args.get("value").and_then(Value::as_u64).context("value (bytes) missing")?;
            vm.balloon().context("the VM has no balloon device (enable it in the VM settings)")?.set_target(bytes);
            Ok(json!({}))
        }
        "query-balloon" => {
            let vm = need_vm()?;
            let b = vm.balloon().context("the VM has no balloon device (enable it in the VM settings)")?;
            Ok(json!({ "actual": b.shared().actual_bytes() }))
        }
        // `screen` (optional, default 0): the monitor; `screens` in the reply
        // is how many the adapter has.
        "vc-display" => {
            let vm = need_vm()?;
            if !vm.has_display() {
                bail!("No display – the VM runs in console mode");
            }
            let screen = screen_arg(args, &vm)?;
            let name = display_section(current, screen).map_err(anyhow::Error::msg)?;
            Ok(json!({ "section": name, "screens": vm.monitors() }))
        }
        "vc-resize" => {
            let vm = need_vm()?;
            let size = |k: &str| args.get(k).and_then(Value::as_u64).filter(|v| (64..=8192).contains(v));
            let (Some(w), Some(h)) = (size("width"), size("height")) else { bail!("width/height missing or out of range") };
            let screen = screen_arg(args, &vm)?;
            Ok(json!({ "supported": vm.request_screen_size(screen, w as u32, h as u32) }))
        }
        "vc-clipboard-get" => {
            // `format` picks the payload: "text" (default, the old behaviour) or
            // "image" (adds `png`, base64). `latest` tells what the guest copied last.
            let vm = need_vm()?;
            let (serial, text, supported) = vm.clipboard_get();
            let (image_latest, png) = vm.clipboard_image_get();
            let mut r = json!({ "serial": serial, "text": text, "supported": supported, "latest": if image_latest { "image" } else { "text" } });
            if args.get("format").and_then(Value::as_str) == Some("image") {
                r["png"] = json!(vc_core::base64::encode(&png));
            }
            Ok(r)
        }
        "vc-clipboard-set" => match args.get("format").and_then(Value::as_str).unwrap_or("text") {
            "text" => {
                let text = args.get("text").and_then(Value::as_str).context("text missing")?;
                Ok(json!({ "supported": need_vm()?.clipboard_set(text) }))
            }
            "image" => {
                let data = args.get("png").and_then(Value::as_str).context("png missing")?;
                let png = vc_core::base64::decode(data).context("png is not base64")?;
                Ok(json!({ "supported": need_vm()?.clipboard_set_image(&png) }))
            }
            other => bail!("unknown clipboard format “{other}”"),
        },
        "vc-drop-files" => {
            let paths: Vec<PathBuf> = args
                .get("paths")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(PathBuf::from).collect())
                .filter(|p: &Vec<PathBuf>| !p.is_empty())
                .context("paths missing")?;
            let status = need_vm()?.drop_files(&paths)?;
            Ok(drop_status_json(&status))
        }
        // `{"muted": bool}` (optional) sets the runtime mute; the reply is the state.
        "vc-audio-input" => {
            let vm = need_vm()?;
            let Some(mic) = vm.mic() else { return Ok(json!({ "available": false })) };
            if let Some(m) = args.get("muted") {
                mic.set_muted(m.as_bool().context("muted must be a boolean")?);
            }
            Ok(mic.to_json())
        }
        "vc-drop-status" => Ok(drop_status_json(&need_vm()?.drop_status())),
        "input-send-event" => {
            let vm = need_vm()?;
            let events = args.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut pointer = POINTER.lock().unwrap();
            let (mut dx, mut dy, mut dz) = (0i32, 0i32, 0i32);
            let (mut moved, mut relative, mut absolute) = (false, false, false);
            // Absolute positions are relative to monitor `screen`.
            let screen = screen_arg(args, &vm)?;
            for e in events {
                let data = &e["data"];
                match e.get("type").and_then(Value::as_str) {
                    Some("key") => {
                        let down = data["down"].as_bool().unwrap_or(false);
                        if let Some(q) = data["key"]["data"].as_str() {
                            if let Some(bytes) = keymap::encode(q, down) {
                                vm.send_scancodes(&bytes);
                            }
                        }
                    }
                    Some("rel") => {
                        let v = data["value"].as_i64().unwrap_or(0) as i32;
                        match data["axis"].as_str() {
                            Some("x") => dx += v,
                            Some("y") => dy += v,
                            _ => {}
                        }
                        moved = true;
                        relative = true;
                    }
                    Some("abs") => {
                        let v = data["value"].as_f64().unwrap_or(0.0) / 32767.0;
                        match data["axis"].as_str() {
                            Some("x") => pointer.nx = v,
                            Some("y") => pointer.ny = v,
                            _ => {}
                        }
                        absolute = true;
                        moved = true;
                    }
                    Some("btn") => {
                        let down = data["down"].as_bool().unwrap_or(false);
                        let bit = match data["button"].as_str() {
                            Some("left") => 1,
                            Some("right") => 2,
                            Some("middle") => 4,
                            Some("wheel-up") => {
                                dz -= down as i32;
                                0
                            }
                            Some("wheel-down") => {
                                dz += down as i32;
                                0
                            }
                            _ => 0,
                        };
                        if down {
                            pointer.buttons |= bit;
                        } else {
                            pointer.buttons &= !bit;
                        }
                        moved = true;
                    }
                    _ => {}
                }
            }
            if !moved {
                return Ok(json!({}));
            }
            // The tablet covers the whole desktop (all monitors).
            let (tx, ty, (w, h)) = vm.desktop_pointer(screen, pointer.nx, pointer.ny);
            if absolute {
                // The PS/2 mouse is relative: move by the difference to the
                // last absolute position, in desktop pixels.
                let (x, y) = (tx * w as f64, ty * h as f64);
                dx += (x - pointer.x).round() as i32;
                dy += (y - pointer.y).round() as i32;
                (pointer.x, pointer.y) = (x, y);
            }
            // The USB tablet places the pointer exactly; the PS/2 mouse is
            // the fallback until the guest has a USB stack running.
            if !relative && vm.tablet_active() {
                vm.send_tablet(tx, ty, -dz, pointer.buttons);
            } else {
                vm.send_mouse(dx, dy, dz, pointer.buttons);
            }
            Ok(json!({}))
        }
        "vc-media" => {
            let drive = args.get("drive").and_then(Value::as_u64).unwrap_or(0) as usize;
            let path = args.get("path").and_then(Value::as_str).map(Path::new);
            need_vm()?.change_media(drive, path)?;
            Ok(json!({}))
        }
        "vc-usb-list" => Ok(usb_host::list_json(&*need_vm()?)),
        "vc-usb-attach" | "vc-usb-detach" => {
            let vm = need_vm()?;
            let id = |k: &str| args.get(k).and_then(Value::as_u64).and_then(|v| u16::try_from(v).ok());
            let (Some(vendor), Some(product)) = (id("vendor"), id("product")) else { bail!("vendor/product missing") };
            let serial = args.get("serial").and_then(Value::as_str);
            if cmd == "vc-usb-attach" {
                let port = usb_host::attach_matching(&vm, vendor, product, serial)?;
                Ok(json!({ "port": port }))
            } else {
                usb_host::detach_matching(&vm, vendor, product, serial)?;
                Ok(json!({}))
            }
        }
        "vc-snapshot" => {
            let vm = need_vm()?;
            let name = args.get("name").and_then(Value::as_str).unwrap_or_default();
            live_snapshot(&vm, bundle, name, false)
        }
        // What a Windows shutdown would do (see hostshutdown.rs); for testing.
        "vc-host-shutdown" => {
            let action = args.get("action").and_then(Value::as_str).unwrap_or("save").parse().map_err(anyhow::Error::msg)?;
            crate::hostshutdown::run_action(action)?;
            Ok(json!({}))
        }
        "query-virtualcraft" => {
            let vm = need_vm()?;
            Ok(json!({
                "backend": "native",
                "cpus": vm.cpus(),
                "display": vm.has_display(),
                "usb_tablet": vm.tablet_active(),
            }))
        }
        other => bail!("command {other} is not supported"),
    }
}
