//! The Hyper-V VM process (`virtualcraft-vmm --hyperv`): provisions and
//! starts the Hyper-V VM, then stands in for it towards GUI and CLI – it
//! serves the same QMP subset as the native VMM (state, power, screenshots
//! via Hyper-V thumbnails, keyboard/mouse via synthetic devices) and bridges
//! COM1 (a named pipe) to the serial console port. It exits once the VM is
//! off.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use vc_core::{runtime, VmBundle};

use crate::host::{button, state, HyperV};
use crate::provision;

pub struct ProxyArgs {
    pub bundle: PathBuf,
    pub qmp_port: u16,
    pub session_port: u16,
    pub serial_port: u16,
}

type Job = Box<dyn FnOnce(&HyperV) -> Result<Value> + Send>;

/// Runs WMI calls on one thread (WMI connections are thread-bound).
#[derive(Clone)]
struct Worker {
    tx: Sender<(Job, Sender<Result<Value>>)>,
}

impl Worker {
    fn spawn(vm_id: String) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<(Job, Sender<Result<Value>>)>();
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::Builder::new().name("hyperv-wmi".into()).spawn(move || {
            let hv = match HyperV::connect(&vm_id) {
                Ok(hv) => {
                    let _ = ready_tx.send(Ok(()));
                    hv
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            for (job, reply) in rx {
                let _ = reply.send(job(&hv));
            }
        })?;
        ready_rx.recv().context("WMI-Thread")??;
        Ok(Worker { tx })
    }

    fn run(&self, job: impl FnOnce(&HyperV) -> Result<Value> + Send + 'static) -> Result<Value> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx.send((Box::new(job), reply_tx)).map_err(|_| anyhow::anyhow!("WMI-Thread beendet"))?;
        reply_rx.recv().context("WMI-Thread beendet")?
    }
}

pub fn run(args: ProxyArgs) -> Result<()> {
    let bundle = VmBundle::open(&args.bundle)?;
    eprintln!(
        "VirtualCraft {} – Hyper-V-VM „{}“ ({} vCPU, {} MiB{})",
        vc_core::VERSION,
        bundle.config.name,
        bundle.config.hardware.cpus,
        bundle.config.hardware.memory_mib,
        if bundle.config.hardware.gpu == vc_core::GpuMode::Partition { ", GPU-Partition" } else { "" }
    );
    std::fs::create_dir_all(bundle.runtime_dir())?;
    crate::host::check_access().context(
        "kein Zugriff auf Hyper-V – VirtualCraft als Administrator starten oder das Konto \
         zur Gruppe „Hyper-V-Administratoren“ hinzufügen",
    )?;

    // Provision before opening the monitor: the launcher waits for the
    // monitor, so errors end up in its message.
    let p = provision::provision(&bundle, &mut |line| eprintln!("[Hyper-V] {line}"))?;
    eprintln!("Hyper-V-VM {} {}", p.vm_id, if p.started { "gestartet" } else { "läuft bereits" });
    let worker = Worker::spawn(p.vm_id.clone())?;

    // Serial console: log file + TCP clients, fed from the COM1 pipe.
    let log = Arc::new(Mutex::new(
        OpenOptions::new().create(true).append(true).open(runtime::serial_log_path(&bundle))?,
    ));
    let clients: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    let (serial_in_tx, serial_in_rx) = mpsc::channel::<Vec<u8>>();
    let quit = Arc::new(AtomicBool::new(false));
    spawn_pipe_bridge(provision::serial_pipe(&bundle), log, clients.clone(), serial_in_rx, quit.clone());
    let serial_listener = TcpListener::bind(("127.0.0.1", args.serial_port)).context("Serial-Port belegen")?;
    spawn_serial_server(serial_listener, clients, serial_in_tx);

    for port in [args.session_port, args.qmp_port] {
        let listener = TcpListener::bind(("127.0.0.1", port)).context("Monitor-Port belegen")?;
        spawn_monitor_server(listener, worker.clone(), quit.clone());
    }

    // Lifetime: until Hyper-V reports the VM off (a guest reboot keeps it running).
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(1000));
        let off = match worker.run(|hv| Ok(json!(hv.state()?))) {
            Ok(v) => v.as_u64() == Some(state::OFF as u64),
            Err(_) => quit.load(Ordering::SeqCst),
        };
        // Hyper-V may still report "off" right after Start-VM.
        if off && (started.elapsed() > Duration::from_secs(5) || quit.load(Ordering::SeqCst)) {
            break;
        }
    }
    quit.store(true, Ordering::SeqCst);
    eprintln!("Hyper-V-VM ausgeschaltet");
    Ok(())
}

/// Bridges the VM's COM1 named pipe. Hyper-V creates the pipe when the VM
/// starts; synchronous pipe handles serialize reads and writes, so one
/// thread polls both directions.
fn spawn_pipe_bridge(
    pipe: String,
    log: Arc<Mutex<File>>,
    clients: Arc<Mutex<Vec<TcpStream>>>,
    input: Receiver<Vec<u8>>,
    quit: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        while !quit.load(Ordering::SeqCst) {
            let Ok(mut file) = OpenOptions::new().read(true).write(true).open(&pipe) else {
                std::thread::sleep(Duration::from_millis(500));
                continue;
            };
            let mut buf = vec![0u8; 4096];
            loop {
                let mut idle = true;
                match pipe_available(&file) {
                    Some(0) => {}
                    Some(n) => {
                        let n = (n as usize).min(buf.len());
                        match file.read(&mut buf[..n]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = log.lock().unwrap().write_all(&buf[..n]);
                                clients.lock().unwrap().retain_mut(|c| c.write_all(&buf[..n]).is_ok());
                                idle = false;
                            }
                        }
                    }
                    None => break, // pipe closed (VM off)
                }
                while let Ok(data) = input.try_recv() {
                    if file.write_all(&data).is_err() {
                        break;
                    }
                    idle = false;
                }
                if idle {
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        }
    });
}

/// Bytes waiting in a pipe; `None` once it is broken.
fn pipe_available(file: &File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn PeekNamedPipe(
            pipe: *mut std::ffi::c_void,
            buffer: *mut u8,
            size: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
    }
    let mut available = 0u32;
    // SAFETY: valid handle; only the out counter is written.
    let ok = unsafe {
        PeekNamedPipe(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(available)
}

fn spawn_serial_server(listener: TcpListener, clients: Arc<Mutex<Vec<TcpStream>>>, input: Sender<Vec<u8>>) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let Ok(mut reader) = stream.try_clone() else { continue };
            clients.lock().unwrap().push(stream);
            let input = input.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 || input.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
        }
    });
}

fn spawn_monitor_server(listener: TcpListener, worker: Worker, quit: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let worker = worker.clone();
            let quit = quit.clone();
            std::thread::spawn(move || {
                let _ = handle_client(stream, &worker, &quit);
            });
        }
    });
}

fn handle_client(stream: TcpStream, worker: &Worker, quit: &AtomicBool) -> Result<()> {
    let mut writer = stream.try_clone()?;
    let greeting = json!({
        "QMP": {
            "version": { "qemu": { "major": 0, "minor": 1, "micro": 0 }, "package": format!("VirtualCraft Hyper-V {}", vc_core::VERSION) },
            "capabilities": []
        }
    });
    writeln!(writer, "{greeting}")?;
    // Pointer state of this session (input arrives as absolute 0..32767).
    let mut pointer = (0.0f64, 0.0f64);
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
        let cmd = msg.get("execute").and_then(Value::as_str).unwrap_or("").to_string();
        let args = msg.get("arguments").cloned().unwrap_or(Value::Null);
        let mut reply = match execute(&cmd, args, worker, quit, &mut pointer) {
            Ok(v) => json!({ "return": v }),
            Err(e) => json!({ "error": { "class": "GenericError", "desc": format!("{e:#}") } }),
        };
        if let Some(id) = msg.get("id") {
            reply["id"] = id.clone();
        }
        writeln!(writer, "{reply}")?;
    }
    Ok(())
}

fn execute(cmd: &str, args: Value, worker: &Worker, quit: &AtomicBool, pointer: &mut (f64, f64)) -> Result<Value> {
    match cmd {
        "qmp_capabilities" => Ok(json!({})),
        "query-status" => {
            let s = worker.run(|hv| Ok(json!(hv.state()?)))?.as_u64().unwrap_or(0) as u16;
            Ok(match s {
                state::RUNNING => json!({"status": "running", "running": true}),
                state::PAUSED | state::PAUSE | state::SUSPENDED | state::SAVED => {
                    json!({"status": "paused", "running": false})
                }
                state::STARTING => json!({"status": "prelaunch", "running": false}),
                state::OFF | state::SHUTTING_DOWN => json!({"status": "shutdown", "running": false}),
                _ => json!({"status": "running", "running": true}),
            })
        }
        "stop" => worker.run(|hv| hv.request_state(state::PAUSE).map(|_| json!({}))),
        "cont" => worker.run(|hv| hv.request_state(state::RUNNING).map(|_| json!({}))),
        "system_reset" => worker.run(|hv| hv.request_state(state::RESET).map(|_| json!({}))),
        "system_powerdown" => worker.run(|hv| hv.shutdown().map(|_| json!({}))),
        "quit" => {
            quit.store(true, Ordering::SeqCst);
            worker.run(|hv| hv.request_state(state::OFF).map(|_| json!({})))
        }
        "screendump" => {
            let filename = args.get("filename").and_then(Value::as_str).context("filename fehlt")?.to_string();
            let png = args.get("format").and_then(Value::as_str) == Some("png");
            worker.run(move |hv| {
                let (w, h) = hv.resolution().unwrap_or((1024, 768));
                let rgba = hv.thumbnail(w, h)?;
                let data = if png { vc_whpx::png::encode_rgb(w, h, &rgba) } else { runtime::encode_ppm(w, h, &rgba) };
                File::create(&filename)?.write_all(&data)?;
                Ok(json!({}))
            })
        }
        "input-send-event" => {
            let events = args.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut scancodes = Vec::new();
            let mut moved = false;
            let mut actions: Vec<(i32, bool)> = Vec::new();
            let mut wheel = 0;
            for e in &events {
                let data = &e["data"];
                match e.get("type").and_then(Value::as_str) {
                    Some("key") => {
                        let down = data["down"].as_bool().unwrap_or(false);
                        if let Some(bytes) = data["key"]["data"].as_str().and_then(|q| vc_whpx::keymap::encode(q, down)) {
                            scancodes.extend(bytes);
                        }
                    }
                    Some("abs") => {
                        let v = data["value"].as_f64().unwrap_or(0.0) / 32767.0;
                        match data["axis"].as_str() {
                            Some("x") => pointer.0 = v,
                            Some("y") => pointer.1 = v,
                            _ => {}
                        }
                        moved = true;
                    }
                    Some("btn") => {
                        let down = data["down"].as_bool().unwrap_or(false);
                        match data["button"].as_str() {
                            Some("left") => actions.push((button::LEFT, down)),
                            Some("right") => actions.push((button::RIGHT, down)),
                            Some("middle") => actions.push((button::MIDDLE, down)),
                            Some("wheel-up") if down => wheel += 1,
                            Some("wheel-down") if down => wheel -= 1,
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            let (px, py) = *pointer;
            worker.run(move |hv| {
                if !scancodes.is_empty() {
                    hv.scancodes(&scancodes)?;
                }
                if moved {
                    let (w, h) = hv.resolution().unwrap_or((1024, 768));
                    let x = (px.clamp(0.0, 1.0) * (w - 1) as f64).round() as i32;
                    let y = (py.clamp(0.0, 1.0) * (h - 1) as f64).round() as i32;
                    hv.mouse_position(x, y)?;
                }
                for (b, down) in actions {
                    hv.mouse_button(b, down)?;
                }
                if wheel != 0 {
                    hv.mouse_wheel(wheel)?;
                }
                Ok(json!({}))
            })
        }
        "query-virtualcraft" => Ok(json!({ "backend": "hyperv", "display": true })),
        other => bail!("Befehl {other} wird nicht unterstützt"),
    }
}
