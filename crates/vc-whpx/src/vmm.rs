//! The native VMM process (`virtualcraft-vmm`): runs one VM from a bundle
//! and serves the VirtualCraft control protocol (a QMP subset) plus the
//! serial console over TCP on 127.0.0.1.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use vc_core::config::{BootOrder, DisplayMode, NetworkMode, Protocol};
use vc_core::{runtime, VmBundle};

use crate::vm::{BootSpec, DiskSpec, NetSpec, RunState, StopReason, Vm, VmSpec};
use crate::{firmware, keymap, native_disk_format, png};

pub struct VmmArgs {
    pub bundle: PathBuf,
    pub qmp_port: u16,
    pub session_port: u16,
    pub serial_port: u16,
}

type CurrentVm = Arc<Mutex<Option<Arc<Vm>>>>;

/// Locally administered MAC derived from the VM id (stable across starts).
pub fn mac_for(id: &[u8; 16]) -> [u8; 6] {
    [0x52, 0x54, 0x00, id[0], id[1], id[2]]
}

fn build_spec(bundle: &VmBundle, sink: crate::devices::serial::SerialSink) -> Result<VmSpec> {
    let cfg = &bundle.config;
    let boot = match &cfg.boot.kernel {
        Some(kernel_path) => {
            let kernel = std::fs::read(bundle.resolve(kernel_path))
                .with_context(|| format!("Kernel {} lesen", kernel_path.display()))?;
            let initrd = match &cfg.boot.initrd {
                Some(p) => Some(std::fs::read(bundle.resolve(p)).with_context(|| format!("Initrd {} lesen", p.display()))?),
                None => None,
            };
            let mut cmdline = cfg.boot.cmdline.clone();
            if cmdline.trim().is_empty() && !cfg.disks.is_empty() {
                cmdline = "root=/dev/vda rw".into();
            }
            BootSpec::Linux { kernel, initrd, cmdline }
        }
        None => {
            let fw = firmware::locate().with_context(firmware::missing_hint)?;
            let vars_path = bundle.nvram_dir().join("efivars.fd");
            if !vars_path.exists() {
                std::fs::create_dir_all(bundle.nvram_dir())?;
                std::fs::copy(&fw.vars_template, &vars_path).context("UEFI-Variablen anlegen")?;
            }
            eprintln!("UEFI-Firmware: {}", fw.code.display());
            BootSpec::Uefi {
                code: std::fs::read(&fw.code).context("UEFI-Firmware lesen")?,
                vars: std::fs::read(&vars_path).context("UEFI-Variablen lesen")?,
                vars_path,
            }
        }
    };

    let mut disks = cfg
        .disks
        .iter()
        .map(|d| {
            Ok(DiskSpec {
                path: bundle.resolve(&d.file),
                format: native_disk_format(d.format)
                    .with_context(|| format!("Disk-Format {} wird nativ nicht unterstützt", d.format.id()))?,
                read_only: d.readonly,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Installation media: the ISO is attached as read-only virtio disk;
    // UEFI boots it via El Torito or its hybrid GPT.
    if let (Some(iso), true) = (&cfg.boot.iso, matches!(boot, BootSpec::Uefi { .. })) {
        let iso = DiskSpec {
            path: bundle.resolve(iso),
            format: vc_disk::NativeFormat::Raw,
            read_only: true,
        };
        if cfg.boot.order == BootOrder::CdromFirst || disks.is_empty() {
            disks.insert(0, iso);
        } else {
            disks.push(iso);
        }
    }

    let network = (cfg.network.mode == NetworkMode::User).then(|| NetSpec {
        mac: mac_for(cfg.id.as_bytes()),
        tcp_forwards: cfg
            .network
            .forwards
            .iter()
            .filter(|f| f.protocol == Protocol::Tcp)
            .map(|f| (f.host_port, f.guest_port))
            .collect(),
    });

    Ok(VmSpec {
        uuid: *cfg.id.as_bytes(),
        cpus: cfg.hardware.cpus.max(1),
        memory_mib: cfg.hardware.memory_mib,
        boot,
        graphics: cfg.display.mode == DisplayMode::Graphical,
        serial_sink: sink,
        disks,
        network,
    })
}

pub fn run(args: VmmArgs) -> Result<()> {
    let bundle = VmBundle::open(&args.bundle)?;
    eprintln!(
        "VirtualCraft VMM {} – VM „{}“ ({} vCPU, {} MiB)",
        vc_core::VERSION,
        bundle.config.name,
        bundle.config.hardware.cpus,
        bundle.config.hardware.memory_mib
    );
    std::fs::create_dir_all(bundle.runtime_dir())?;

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

    let serial_listener = TcpListener::bind(("127.0.0.1", args.serial_port)).context("Serial-Port belegen")?;
    spawn_serial_server(serial_listener, clients, current.clone());
    for port in [args.session_port, args.qmp_port] {
        let listener = TcpListener::bind(("127.0.0.1", port)).context("Monitor-Port belegen")?;
        spawn_monitor_server(listener, current.clone(), quit.clone());
    }

    let mut reboots: Vec<Instant> = Vec::new();
    loop {
        let spec = build_spec(&bundle, sink.clone())?;
        let vm = Vm::new(&spec)?;
        *current.lock().unwrap() = Some(vm.clone());
        vm.start()?;
        let reason = vm.wait();
        *current.lock().unwrap() = None;
        eprintln!("VM beendet: {reason:?}");
        match reason {
            StopReason::Reboot if !quit.load(Ordering::SeqCst) => {
                reboots.retain(|t| t.elapsed() < Duration::from_secs(30));
                reboots.push(Instant::now());
                if reboots.len() > 5 {
                    bail!("Gast startet ständig neu (Kernel-Panik?) – abgebrochen");
                }
                let _ = log.lock().unwrap().write_all(b"\r\n[VirtualCraft: Neustart]\r\n");
            }
            StopReason::Crash(e) => bail!("VM abgestürzt: {e}"),
            _ => break,
        }
    }
    let _ = log.lock().unwrap().flush();
    Ok(())
}

fn spawn_serial_server(listener: TcpListener, clients: Arc<Mutex<Vec<TcpStream>>>, current: CurrentVm) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let Ok(mut reader) = stream.try_clone() else { continue };
            clients.lock().unwrap().push(stream);
            let current = current.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if let Some(vm) = current.lock().unwrap().clone() {
                        vm.serial_input(&buf[..n]);
                    }
                }
            });
        }
    });
}

fn spawn_monitor_server(listener: TcpListener, current: CurrentVm, quit: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let current = current.clone();
            let quit = quit.clone();
            std::thread::spawn(move || {
                let _ = handle_monitor_client(stream, &current, &quit);
            });
        }
    });
}

fn handle_monitor_client(stream: TcpStream, current: &CurrentVm, quit: &AtomicBool) -> Result<()> {
    let mut writer = stream.try_clone()?;
    let greeting = json!({
        "QMP": {
            "version": {
                "qemu": { "major": 0, "minor": 1, "micro": 0 },
                "package": format!("VirtualCraft VMM {}", vc_core::VERSION)
            },
            "capabilities": []
        }
    });
    writeln!(writer, "{greeting}")?;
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
        let mut reply = match execute(cmd, &args, current) {
            Ok(v) => json!({ "return": v }),
            Err(e) => json!({ "error": { "class": "GenericError", "desc": format!("{e:#}") } }),
        };
        if let Some(id) = msg.get("id") {
            reply["id"] = id.clone();
        }
        writeln!(writer, "{reply}")?;
        if cmd == "quit" {
            quit.store(true, Ordering::SeqCst);
            if let Some(vm) = current.lock().unwrap().clone() {
                vm.stop(StopReason::HostQuit);
            }
        }
    }
    Ok(())
}

fn execute(cmd: &str, args: &Value, current: &CurrentVm) -> Result<Value> {
    let vm = current.lock().unwrap().clone();
    let need_vm = || vm.clone().context("VM startet gerade neu");
    match cmd {
        "qmp_capabilities" | "quit" => Ok(json!({})),
        "query-status" => Ok(match vm.map(|v| v.state()) {
            Some(RunState::Running) => json!({"status": "running", "running": true}),
            Some(RunState::Paused) => json!({"status": "paused", "running": false}),
            Some(RunState::Stopping) => json!({"status": "shutdown", "running": false}),
            None => json!({"status": "prelaunch", "running": false}),
        }),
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
                .context("filename fehlt")?;
            let (w, h, rgba) = vm
                .framebuffer_rgba()
                .context("Keine Anzeige – die VM läuft im Konsolenmodus")?;
            let data = if args.get("format").and_then(Value::as_str) == Some("png") {
                png::encode_rgb(w, h, &rgba)
            } else {
                runtime::encode_ppm(w, h, &rgba)
            };
            File::create(filename)?.write_all(&data)?;
            Ok(json!({}))
        }
        "input-send-event" => {
            let vm = need_vm()?;
            let events = args.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
            for e in events {
                if e.get("type").and_then(Value::as_str) != Some("key") {
                    continue; // pointer devices are not emulated natively yet
                }
                let data = &e["data"];
                let down = data["down"].as_bool().unwrap_or(false);
                if let Some(q) = data["key"]["data"].as_str() {
                    if let Some(bytes) = keymap::encode(q, down) {
                        vm.send_scancodes(&bytes);
                    }
                }
            }
            Ok(json!({}))
        }
        "query-virtualcraft" => {
            let vm = need_vm()?;
            Ok(json!({
                "backend": "native",
                "cpus": vm.cpus(),
                "display": vm.has_display(),
            }))
        }
        other => bail!("Befehl {other} wird nicht unterstützt"),
    }
}
