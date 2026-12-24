//! The server: accepts connections, frames messages, enforces limits.
//!
//! It keeps no VM state of its own: the library is read from disk for every
//! request and VM states are asked from the VM processes, so a GUI or CLI
//! running at the same time sees and causes no conflict. VMs are separate
//! processes; stopping the server leaves them running.

use crate::LockExt;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use uuid::Uuid;
use vc_backends::Backends;
use vc_core::Library;

use crate::events::{Bus, ConnHandle};
use crate::jobs::Jobs;
use crate::protocol::{self, ApiError, ErrorCode};
use crate::transport::{self, Listener, Stream};

#[derive(Debug, Clone)]
pub struct Config {
    /// Pipe name or socket path; `None`: the per-user default.
    pub endpoint: Option<String>,
    /// Library to serve; `None`: the default library (`VIRTUALCRAFT_HOME` etc.).
    pub home: Option<PathBuf>,
    pub max_message: usize,
    pub max_connections: usize,
    /// How long a message may stay incomplete after its first byte.
    pub incomplete_timeout: Duration,
    /// How often VM states are checked while somebody listens to events.
    pub poll_interval: Duration,
    /// Serve with administrator rights too, which gives them to every program of
    /// the user. Only for tests: CI runners have no other account.
    pub allow_elevated: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            endpoint: None,
            home: None,
            max_message: protocol::MAX_MESSAGE,
            max_connections: 16,
            incomplete_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_secs(1),
            allow_elevated: false,
        }
    }
}

/// State shared by all connections and jobs.
pub struct Shared {
    pub cfg: Config,
    pub backends: Backends,
    pub jobs: Jobs,
    pub bus: Bus,
    pub stop: AtomicBool,
    conns: AtomicUsize,
    conn_ids: AtomicU64,
    vm_locks: Mutex<HashMap<Uuid, Arc<Mutex<()>>>>,
    /// Serialises changes of the library file within this process.
    pub library_lock: Mutex<()>,
    pub monitor_wake: (Mutex<bool>, Condvar),
    /// Last observed state of every VM (id -> state, name); `None` while nobody listens.
    pub baseline: Mutex<Option<HashMap<Uuid, (String, String)>>>,
}

impl Shared {
    pub fn library(&self) -> Result<Library> {
        match &self.cfg.home {
            Some(h) => Library::open_home(h.clone()),
            None => Library::open_default(),
        }
    }

    /// Per-VM lock: operations on one VM run one after the other.
    pub fn vm_lock(&self, id: Uuid) -> Arc<Mutex<()>> {
        self.vm_locks.relock().entry(id).or_default().clone()
    }

    pub fn poke_monitor(&self) {
        *self.monitor_wake.0.relock() = true;
        self.monitor_wake.1.notify_all();
    }
}

pub struct Server {
    shared: Arc<Shared>,
    endpoint: String,
    accept: Option<JoinHandle<()>>,
    monitor: Option<JoinHandle<()>>,
}

impl Server {
    /// Binds the endpoint (failing if it is taken) and starts serving in the background.
    pub fn start(cfg: Config) -> Result<Server> {
        // A VMM started by us must not inherit the pipes of a piped caller.
        vc_core::process::keep_stdio_private();
        let endpoint = cfg.endpoint.clone().unwrap_or_else(transport::default_endpoint);
        let listener = transport::listen(&endpoint, cfg.allow_elevated).with_context(|| format!("listen on {endpoint}"))?;
        let shared = Arc::new(Shared {
            cfg,
            backends: Backends::new(),
            jobs: Jobs::default(),
            bus: Bus::default(),
            stop: AtomicBool::new(false),
            conns: AtomicUsize::new(0),
            conn_ids: AtomicU64::new(1),
            vm_locks: Mutex::default(),
            library_lock: Mutex::default(),
            monitor_wake: (Mutex::new(false), Condvar::new()),
            baseline: Mutex::new(None),
        });
        let endpoint = listener.endpoint();
        let s = shared.clone();
        let accept = std::thread::Builder::new().name("api-accept".into()).spawn(move || accept_loop(s, listener))?;
        let s = shared.clone();
        let monitor = std::thread::Builder::new().name("api-monitor".into()).spawn(move || crate::methods::monitor_loop(s))?;
        Ok(Server { shared, endpoint, accept: Some(accept), monitor: Some(monitor) })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Stops serving. Running jobs get a few seconds to finish; VMs are not touched.
    pub fn shutdown(mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.poke_monitor();
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while (self.shared.jobs.active() > 0 || self.shared.conns.load(Ordering::Relaxed) > 0) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Some(h) = self.monitor.take() {
            let _ = h.join();
        }
    }
}

fn accept_loop(shared: Arc<Shared>, mut listener: Box<dyn Listener>) {
    while !shared.stop.load(Ordering::Relaxed) {
        let stream = match listener.accept(Duration::from_millis(200)) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("API: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        if shared.conns.load(Ordering::Relaxed) >= shared.cfg.max_connections {
            let e = ApiError::new(ErrorCode::TooManyConnections, format!("at most {} connections at a time", shared.cfg.max_connections));
            let line = protocol::failure(&json!(null), &e) + "\n";
            let _ = stream.write_all(line.as_bytes(), Duration::from_secs(1));
            continue;
        }
        shared.conns.fetch_add(1, Ordering::Relaxed);
        let s = shared.clone();
        // The guard gives the slot back however the thread ends (also on a panic).
        let guard = ConnSlot(s.clone());
        let spawned = std::thread::Builder::new().name("api-conn".into()).spawn(move || {
            let _slot = guard;
            serve_connection(&s, stream);
        });
        if spawned.is_err() {
            eprintln!("API: cannot start a connection thread");
        }
    }
}

/// Counts one open connection; dropping it frees the slot.
struct ConnSlot(Arc<Shared>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.conns.fetch_sub(1, Ordering::Relaxed);
    }
}

const READ_SLICE: Duration = Duration::from_millis(250);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

fn serve_connection(shared: &Arc<Shared>, stream: Box<dyn Stream>) {
    let stream: Arc<dyn Stream> = Arc::from(stream);
    let (tx, rx) = sync_channel::<String>(1024);
    let conn = Arc::new(ConnHandle { id: shared.conn_ids.fetch_add(1, Ordering::Relaxed), tx, stream: stream.clone() });
    let writer_stream = stream.clone();
    let writer = std::thread::spawn(move || {
        for mut line in rx {
            line.push('\n');
            if writer_stream.write_all(line.as_bytes(), WRITE_TIMEOUT).is_err() {
                writer_stream.close();
                break;
            }
        }
    });

    let max = shared.cfg.max_message;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16 << 10];
    let mut partial_since: Option<Instant> = None;
    'conn: while !shared.stop.load(Ordering::Relaxed) {
        match stream.read(&mut chunk, READ_SLICE) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // Complete lines first, then check what is left over.
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let mut line: Vec<u8> = buf.drain(..=pos).collect();
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    if line.len() > max {
                        too_large(&conn, max);
                        break 'conn;
                    }
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    if let Some(reply) = crate::methods::handle_line(shared, &conn, &line) {
                        if conn.tx.send(reply).is_err() {
                            break 'conn;
                        }
                    }
                }
                if buf.len() > max {
                    too_large(&conn, max);
                    break;
                }
                partial_since = if buf.is_empty() { None } else { partial_since.or(Some(Instant::now())) };
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
        if partial_since.is_some_and(|t| t.elapsed() > shared.cfg.incomplete_timeout) {
            let e = ApiError::new(ErrorCode::InvalidRequest, "the message was not completed in time");
            let _ = conn.tx.try_send(protocol::failure(&json!(null), &e));
            break;
        }
    }
    shared.bus.unsubscribe(conn.id);
    // Let the writer send what is queued (the error above), then end.
    drop(conn);
    let _ = writer.join();
    stream.close();
}

fn too_large(conn: &ConnHandle, max: usize) {
    let e = ApiError::new(ErrorCode::InvalidRequest, format!("the message is larger than {max} bytes"));
    let _ = conn.tx.try_send(protocol::failure(&Value::Null, &e));
}
