//! The API methods. They call the same library code as the CLI
//! (`vc_core`, `vc_backends::ops`); nothing here reimplements it.

use crate::LockExt;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use uuid::Uuid;
use vc_backends::ops::{self, CreateSpec, VmPatch};
use vc_core::units::parse_size;
use vc_core::{runtime, snapshot, Library, VmBundle, VmState};

use crate::events::ConnHandle;
use crate::jobs;
use crate::protocol::{self, ApiError, ApiResult, ErrorCode, PROTOCOL_MAJOR, PROTOCOL_MINOR};
use crate::server::Shared;

pub const METHODS: &[&str] = &[
    "api.version",
    "host.info",
    "vm.list",
    "vm.get",
    "vm.create",
    "vm.update",
    "vm.delete",
    "vm.start",
    "vm.stop",
    "vm.pause",
    "vm.resume",
    "vm.reset",
    "snapshot.list",
    "snapshot.create",
    "snapshot.restore",
    "snapshot.delete",
    "events.subscribe",
    "events.unsubscribe",
    "job.get",
    "job.list",
    "job.cancel",
];

/// Handles one request line and returns the response line, if any.
pub fn handle_line(shared: &Arc<Shared>, conn: &Arc<ConnHandle>, line: &[u8]) -> Option<String> {
    let req = match protocol::parse_request(line) {
        Ok(r) => r,
        Err(rej) => return Some(protocol::failure(&rej.id, &rej.error)),
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(shared, conn, &req.method, req.params)))
        .unwrap_or_else(|_| Err(ApiError::new(ErrorCode::Internal, "internal error")));
    let id = req.id?;
    Some(match result {
        Ok(v) => protocol::success(&id, v),
        Err(e) => protocol::failure(&id, &e),
    })
}

// ---------------------------------------------------------------- parameters

struct P(Map<String, Value>);

impl P {
    /// Rejects parameters the method does not know (catches typos).
    fn new(m: Map<String, Value>, allowed: &[&str]) -> ApiResult<P> {
        if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(ApiError::params(format!("unknown parameter “{k}”")));
        }
        Ok(P(m))
    }

    fn str(&self, k: &str) -> ApiResult<String> {
        self.opt_str(k)?.ok_or_else(|| ApiError::params(format!("parameter “{k}” is required")))
    }

    fn opt_str(&self, k: &str) -> ApiResult<Option<String>> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(ApiError::params(format!("“{k}” must be a string"))),
        }
    }

    fn bool(&self, k: &str, default: bool) -> ApiResult<bool> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(ApiError::params(format!("“{k}” must be true or false"))),
        }
    }

    fn u64(&self, k: &str) -> ApiResult<Option<u64>> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| ApiError::params(format!("“{k}” must be a non-negative integer"))),
        }
    }
}

fn dispatch(shared: &Arc<Shared>, conn: &Arc<ConnHandle>, method: &str, params: Map<String, Value>) -> ApiResult<Value> {
    match method {
        "api.version" => {
            P::new(params, &[])?;
            Ok(json!({
                "protocol": format!("{PROTOCOL_MAJOR}.{PROTOCOL_MINOR}"),
                "major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR,
                "server": format!("virtualcraft {}", vc_core::VERSION),
                "capabilities": {
                    "methods": METHODS, "jobs": true, "events": true,
                    "max_message_bytes": shared.cfg.max_message, "max_connections": shared.cfg.max_connections,
                },
            }))
        }
        "host.info" => {
            P::new(params, &[])?;
            host_info(shared)
        }
        "vm.list" => vm_list(shared, P::new(params, &["group", "tag"])?),
        "vm.get" => {
            let p = P::new(params, &["vm"])?;
            let b = resolve(shared, &p.str("vm")?)?;
            Ok(vm_detail(shared, &b))
        }
        "vm.create" => vm_create(shared, params),
        "vm.update" => vm_update(shared, P::new(params, &["vm", "set"])?),
        "vm.delete" => vm_delete(shared, P::new(params, &["vm", "confirm", "delete_files", "wait"])?),
        "vm.start" => vm_start(shared, P::new(params, &["vm", "wait"])?),
        "vm.stop" => vm_stop(shared, P::new(params, &["vm", "force", "timeout_secs", "wait"])?),
        "vm.pause" | "vm.resume" | "vm.reset" => vm_control(shared, method, P::new(params, &["vm"])?),
        "snapshot.list" => snapshot_list(shared, P::new(params, &["vm"])?),
        "snapshot.create" => snapshot_create(shared, P::new(params, &["vm", "name", "wait"])?),
        "snapshot.restore" | "snapshot.delete" => snapshot_change(shared, method, P::new(params, &["vm", "snapshot", "wait"])?),
        "events.subscribe" => events_subscribe(shared, conn, P::new(params, &["topics"])?),
        "events.unsubscribe" => {
            P::new(params, &[])?;
            Ok(json!({ "unsubscribed": shared.bus.unsubscribe(conn.id) }))
        }
        "job.get" => {
            let p = P::new(params, &["job", "wait_ms"])?;
            let id = p.str("job")?;
            match p.u64("wait_ms")? {
                Some(ms) => wait_job(shared, &id, Duration::from_millis(ms.min(300_000))),
                None => shared.jobs.get(&id),
            }
        }
        "job.list" => {
            P::new(params, &[])?;
            Ok(json!({ "jobs": shared.jobs.list() }))
        }
        "job.cancel" => shared.jobs.cancel(&P::new(params, &["job"])?.str("job")?),
        other => Err(ApiError::new(ErrorCode::MethodNotFound, format!("unknown method “{other}”"))),
    }
}

// ---------------------------------------------------------------- helpers

fn lib(shared: &Shared) -> ApiResult<Library> {
    shared.library().map_err(|e| ApiError::failed(&e))
}

/// A VM is addressed by its ID; a name works if exactly one VM has it.
fn resolve(shared: &Shared, query: &str) -> ApiResult<VmBundle> {
    let bundles = lib(shared)?.bundles();
    let q = query.trim();
    if let Ok(id) = Uuid::parse_str(q) {
        return bundles.into_iter().find(|b| b.config.id == id).ok_or_else(|| ApiError::new(ErrorCode::VmNotFound, format!("no VM with ID {id}")));
    }
    let lower = q.to_lowercase();
    let mut named: Vec<VmBundle> = bundles.into_iter().filter(|b| b.config.name.to_lowercase() == lower).collect();
    match named.len() {
        0 => Err(ApiError::new(ErrorCode::VmNotFound, format!("no VM “{query}”"))),
        1 => Ok(named.remove(0)),
        _ => Err(ApiError::new(
            ErrorCode::VmAmbiguous,
            format!("several VMs are named “{query}” – use the ID: {}", named.iter().map(|b| b.config.id.to_string()).collect::<Vec<_>>().join(", ")),
        )),
    }
}

fn resolve_id(shared: &Shared, id: Uuid) -> ApiResult<VmBundle> {
    resolve(shared, &id.to_string())
}

pub fn state_info(s: &VmState) -> (&'static str, Option<String>) {
    match s {
        VmState::Stopped => ("stopped", None),
        VmState::Starting => ("starting", None),
        VmState::Running => ("running", None),
        VmState::Paused => ("paused", None),
        VmState::Error(e) => ("error", Some(e.clone())),
        VmState::Unknown(e) => ("unknown", Some(e.clone())),
    }
}

fn vm_summary(b: &VmBundle) -> Value {
    let (state, detail) = state_info(&runtime::state(b));
    let c = &b.config;
    json!({
        "id": c.id, "name": c.name, "state": state, "state_detail": detail, "os": c.os.id(),
        "cpus": c.hardware.cpus, "memory_mib": c.hardware.memory_mib,
        "backend": c.backend.kind.id(), "group": c.group, "tags": c.tags, "path": b.root,
        "guest_crash": vc_core::guestcrash::load(b),
    })
}

/// Keys that hold secrets never leave the server.
fn redact(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|k, _| {
                let k = k.to_lowercase();
                !["password", "secret", "credential", "token"].iter().any(|w| k.contains(w))
            });
            m.values_mut().for_each(redact);
        }
        Value::Array(a) => a.iter_mut().for_each(redact),
        _ => {}
    }
}

fn vm_detail(_shared: &Shared, b: &VmBundle) -> Value {
    let mut v = vm_summary(b);
    let mut config = serde_json::to_value(&b.config).unwrap_or(Value::Null);
    redact(&mut config);
    if let Some(vnc) = config.get_mut("vnc").and_then(Value::as_object_mut) {
        vnc.insert("password_set".into(), json!(!b.config.vnc.password.is_empty()));
    }
    let rt = runtime::summary(b).map(|s| {
        json!({ "backend": s.backend.id(), "pid": s.pid, "accelerator": s.accelerator, "started": s.started.to_rfc3339(), "serial": s.serial, "vnc": s.vnc, "sandbox": runtime::sandbox_status(b),
            "large_pages": runtime::large_page_status(b) })
    });
    let o = v.as_object_mut().unwrap();
    o.insert("config".into(), config);
    o.insert("runtime".into(), rt.unwrap_or(Value::Null));
    o.insert("problems".into(), json!(b.validate()));
    let tpm = match vc_core::tpmkey::status(b) {
        Ok(vc_core::tpmkey::Status::Plain) => json!({ "encryption": "none" }),
        Ok(vc_core::tpmkey::Status::Encrypted { passphrase, os_store }) => json!({ "encryption": "encrypted", "passphrase": passphrase, "account_store": os_store }),
        Ok(vc_core::tpmkey::Status::Interrupted) => json!({ "encryption": "interrupted" }),
        Err(e) => json!({ "encryption": "unknown", "error": format!("{e:#}") }),
    };
    o.insert("tpm".into(), json!({ "enabled": b.config.hardware.tpm, "state": tpm }));
    v
}

/// A path given by a client: absolute, an existing file, no device names.
fn check_path(label: &str, p: &Path) -> ApiResult<()> {
    let text = p.to_string_lossy();
    if text.contains('\0') {
        return Err(ApiError::params(format!("{label}: invalid path")));
    }
    if !p.is_absolute() {
        return Err(ApiError::params(format!("{label}: the path must be absolute: {text}")));
    }
    #[cfg(windows)]
    if text.starts_with(r"\\.\") || text.to_uppercase().starts_with(r"\\?\GLOBALROOT") {
        return Err(ApiError::params(format!("{label}: device paths are not allowed")));
    }
    if !p.is_file() {
        return Err(ApiError::params(format!("{label}: {text} is not an existing file")));
    }
    Ok(())
}

fn job_reply(shared: &Arc<Shared>, id: String, wait: bool) -> ApiResult<Value> {
    if wait {
        wait_job(shared, &id, Duration::from_secs(24 * 3600))
    } else {
        shared.jobs.get(&id)
    }
}

/// Waits in short slices so that a stopping server is not held up.
fn wait_job(shared: &Shared, id: &str, timeout: Duration) -> ApiResult<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let v = shared.jobs.wait(id, left.min(Duration::from_millis(500)))?;
        let done = matches!(v["state"].as_str(), Some("succeeded" | "failed" | "cancelled"));
        if done || left.is_zero() || shared.stop.load(Ordering::Relaxed) {
            return Ok(v);
        }
    }
}

/// Takes the VM's lock for a short synchronous operation.
fn with_vm_lock<T>(shared: &Shared, id: Uuid, f: impl FnOnce() -> ApiResult<T>) -> ApiResult<T> {
    let lock = shared.vm_lock(id);
    let deadline = Instant::now() + Duration::from_secs(2);
    let _g = loop {
        match lock.try_lock() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return Err(ApiError::new(ErrorCode::Busy, "another operation on this VM is in progress")),
        }
    };
    f()
}

// ---------------------------------------------------------------- host

fn host_info(shared: &Shared) -> ApiResult<Value> {
    let lib = lib(shared)?;
    let backends: Vec<Value> = shared
        .backends
        .all()
        .iter()
        .map(|b| {
            let i = b.info();
            json!({
                "id": i.kind.id(), "name": i.name, "version": i.version, "ready": i.ready, "detail": i.detail,
                "accelerators": i.accelerators.iter().map(|a| json!({ "name": a.name, "available": a.available, "detail": a.detail })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let cpu_models: Vec<Value> = match vc_backends::cpu_models() {
        Ok(m) => m.iter().map(|(m, missing)| json!({ "id": m.id(), "label": m.label(), "available": missing.is_empty(), "missing": missing })).collect(),
        Err(_) => Vec::new(),
    };
    Ok(json!({
        "version": vc_core::VERSION, "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
        "library": { "path": lib.base_dir(), "portable": lib.is_portable(), "vm_directory": lib.vm_dir() },
        "host_cpus": vc_backends::host_cpu_count(), "backends": backends, "cpu_models": cpu_models,
    }))
}

// ---------------------------------------------------------------- vm.*

fn vm_list(shared: &Shared, p: P) -> ApiResult<Value> {
    let group = p.opt_str("group")?;
    let tag = p.opt_str("tag")?;
    let mut vms = Vec::new();
    let mut unavailable = Vec::new();
    for e in lib(shared)?.entries() {
        match e.bundle {
            Ok(b) => {
                let c = &b.config;
                let ok = group.as_deref().map_or(true, |g| c.group.as_deref().unwrap_or("").eq_ignore_ascii_case(g.trim()))
                    && tag.as_deref().map_or(true, |t| c.tags.iter().any(|x| x.eq_ignore_ascii_case(t.trim())));
                if ok {
                    vms.push(vm_summary(&b));
                }
            }
            Err(err) => unavailable.push(json!({ "path": e.path, "error": err })),
        }
    }
    Ok(json!({ "vms": vms, "unavailable": unavailable }))
}

/// Accepts a size as a number of bytes or a string such as "8G".
fn size_param(m: &mut Map<String, Value>, key: &str) -> ApiResult<()> {
    if let Some(Value::String(s)) = m.get(key) {
        let bytes = parse_size(s).map_err(|e| ApiError::params(format!("{key}: {e}")))?;
        m.insert(key.into(), json!(bytes));
    }
    Ok(())
}

const MAX_DISK: u64 = 64 << 40;

fn vm_create(shared: &Arc<Shared>, mut params: Map<String, Value>) -> ApiResult<Value> {
    let wait = P(params.clone()).bool("wait", false)?;
    params.remove("wait");
    size_param(&mut params, "disk_size")?;
    let spec: CreateSpec = serde_json::from_value(Value::Object(params)).map_err(|e| ApiError::params(e.to_string()))?;
    let name = spec.name.trim();
    if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::params("name must be 1 to 128 characters without control characters"));
    }
    if spec.memory_mib.is_some_and(|m| m == 0 || m > (1 << 24)) {
        return Err(ApiError::params("memory_mib is out of range"));
    }
    if spec.disk_size.is_some_and(|s| s > MAX_DISK) {
        return Err(ApiError::params("disk_size is larger than 64 TiB"));
    }
    for (label, p) in [("iso", &spec.iso), ("kernel", &spec.kernel), ("initrd", &spec.initrd)] {
        if let Some(p) = p {
            check_path(label, p)?;
        }
    }
    let id = jobs::spawn(shared, "vm.create", None, false, move |ctx| {
        ctx.progress("creating");
        let shared = ctx.shared();
        let _l = shared.library_lock.relock();
        let mut lib = lib(shared)?;
        let (bundle, mut notes) = ops::create_vm(&mut lib, &shared.backends, &spec).map_err(|e| ApiError::failed(&e))?;
        // The API takes no passphrase (see "Secrets and paths"): it only says how to encrypt.
        notes.extend(ops::tpm_plain_note(&bundle.config));
        Ok(json!({ "vm": vm_summary(&bundle), "notes": notes }))
    })?;
    job_reply(shared, id, wait)
}

fn vm_update(shared: &Arc<Shared>, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let set = match p.0.get("set") {
        Some(Value::Object(m)) => m.clone(),
        _ => return Err(ApiError::params("“set” must be an object with the settings to change")),
    };
    let patch: VmPatch = serde_json::from_value(Value::Object(set)).map_err(|e| ApiError::params(e.to_string()))?;
    for (label, p) in [("iso", &patch.iso), ("kernel", &patch.kernel), ("initrd", &patch.initrd)] {
        if let Some(p) = p {
            check_path(label, p)?;
        }
    }
    if patch.name.as_ref().is_some_and(|n| n.trim().is_empty() || n.chars().any(char::is_control)) {
        return Err(ApiError::params("name must not be empty"));
    }
    let id = b.config.id;
    let (summary, outcome) = with_vm_lock(shared, id, || {
        let _l = shared.library_lock.relock();
        let mut lib = lib(shared)?;
        let mut b = resolve_id(shared, id)?;
        if !patch.only_management() && runtime::state(&b).is_active() {
            return Err(ApiError::state(format!("“{}” is running – stop it first", b.config.name)));
        }
        let outcome = ops::apply_patch(&mut lib, &mut b, &patch).map_err(|e| ApiError::failed(&e))?;
        Ok((vm_summary(&b), outcome))
    })?;
    // The generated VNC password is a secret and is not part of the answer.
    shared.bus.emit("vm.updated", json!({ "vm": id, "name": summary["name"] }));
    Ok(json!({ "vm": summary, "notes": outcome.notes, "warning": outcome.autostart_warning }))
}

fn vm_delete(shared: &Arc<Shared>, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    let confirm = p.opt_str("confirm")?;
    if confirm.as_deref().map(|c| c.trim().to_lowercase()) != Some(id.to_string()) {
        return Err(ApiError::new(ErrorCode::ConfirmationRequired, format!("deleting needs \"confirm\": \"{id}\" (the VM's full ID)")));
    }
    let delete_files = p.bool("delete_files", false)?;
    if runtime::state(&b).is_active() {
        return Err(ApiError::state(format!("“{}” is running – stop it first", b.config.name)));
    }
    let job = jobs::spawn(shared, "vm.delete", Some(id), false, move |ctx| {
        let shared = ctx.shared();
        let _l = shared.library_lock.relock();
        let mut lib = lib(shared)?;
        let b = resolve_id(shared, id)?;
        ops::remove_vm(&mut lib, &b, delete_files).map_err(|e| {
            let msg = format!("{e:#}");
            if msg.contains("is running") { ApiError::state(msg) } else { ApiError::new(ErrorCode::Failed, msg) }
        })?;
        Ok(json!({ "deleted": id, "files_deleted": delete_files }))
    })?;
    job_reply(shared, job, p.bool("wait", false)?)
}

/// A TPM state that needs its passphrase is its own error; the API never asks for one.
fn start_error(e: &anyhow::Error) -> ApiError {
    if e.downcast_ref::<vc_core::tpmkey::UnlockError>().is_some() {
        return ApiError::new(
            ErrorCode::TpmLocked,
            format!("{e:#}. Unlock it with virtualcraft-cli or the app; the API cannot take a passphrase"),
        );
    }
    ApiError::failed(e)
}

fn vm_start(shared: &Arc<Shared>, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    // A template or a clone with a missing base is refused before any key is touched.
    vc_core::template::check_startable(&b).map_err(|e| ApiError::failed(&e))?;
    if runtime::state(&b).is_active() {
        return Err(ApiError::state(format!("“{}” is already running", b.config.name)));
    }
    if b.config.hardware.tpm {
        if let Err(e) = vc_core::tpmkey::key_for_start(&b, None) {
            return Err(start_error(&e));
        }
    }
    let job = jobs::spawn(shared, "vm.start", Some(id), false, move |ctx| {
        let shared = ctx.shared();
        let b = resolve_id(shared, id)?;
        if runtime::state(&b).is_active() {
            return Err(ApiError::state(format!("“{}” is already running", b.config.name)));
        }
        ctx.progress("starting");
        let (kind, warning) = shared.backends.start_noted(&b, None).map_err(|e| start_error(&e))?;
        let (state, _) = state_info(&runtime::state(&b));
        Ok(json!({ "state": state, "backend": kind.id(), "warning": warning, "vnc": runtime::summary(&b).and_then(|s| s.vnc) }))
    })?;
    job_reply(shared, job, p.bool("wait", false)?)
}

fn vm_stop(shared: &Arc<Shared>, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    let force = p.bool("force", false)?;
    let timeout = Duration::from_secs(p.u64("timeout_secs")?.unwrap_or(120).min(3600));
    if !runtime::state(&b).is_active() {
        return Err(ApiError::state(format!("“{}” is not running", b.config.name)));
    }
    // Waiting for the guest to finish can be given up (the request stays).
    let job = jobs::spawn(shared, "vm.stop", Some(id), !force, move |ctx| {
        let shared = ctx.shared();
        let b = resolve_id(shared, id)?;
        if force {
            ctx.progress("powering off");
            runtime::power_off(&b).map_err(|e| ApiError::failed(&e))?;
        } else {
            ctx.progress("shutdown requested");
            runtime::shutdown(&b).map_err(|e| ApiError::failed(&e))?;
            let deadline = Instant::now() + timeout;
            while runtime::state(&b).is_active() {
                if ctx.cancelled() {
                    return Err(ApiError::new(ErrorCode::Failed, "cancelled; the shutdown request was already sent"));
                }
                if Instant::now() >= deadline {
                    return Err(ApiError::new(ErrorCode::Timeout, "the guest did not shut down in time (it may still do so; use force to power off)"));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        Ok(json!({ "state": "stopped", "forced": force }))
    })?;
    job_reply(shared, job, p.bool("wait", false)?)
}

fn vm_control(shared: &Arc<Shared>, method: &str, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    with_vm_lock(shared, id, || {
        let state = runtime::state(&b);
        let name = &b.config.name;
        let (ok, what) = match method {
            "vm.pause" => (state == VmState::Running, "running"),
            "vm.resume" => (state == VmState::Paused, "paused"),
            _ => (matches!(state, VmState::Running | VmState::Paused), "running or paused"),
        };
        if !ok {
            return Err(ApiError::state(format!("“{name}” must be {what} (it is {})", state_info(&state).0)));
        }
        match method {
            "vm.pause" => runtime::pause(&b),
            "vm.resume" => runtime::resume(&b),
            _ => runtime::reset(&b),
        }
        .map_err(|e| ApiError::failed(&e))?;
        shared.poke_monitor();
        Ok(json!({ "state": state_info(&runtime::state(&b)).0 }))
    })
}

// ---------------------------------------------------------------- snapshot.*

fn snapshot_json(t: &snapshot::SnapshotTree, s: &snapshot::Snapshot) -> Value {
    json!({
        "id": s.id, "name": s.name, "created": s.created.to_rfc3339(), "parent": s.parent,
        "live": s.is_live(), "auto": s.auto, "current": t.current == Some(s.id),
    })
}

/// A snapshot is addressed by its ID or by an unambiguous exact name.
fn find_snapshot(t: &snapshot::SnapshotTree, q: &str) -> ApiResult<Uuid> {
    let q = q.trim();
    if let Ok(id) = Uuid::parse_str(q) {
        return t.get(id).map(|s| s.id).ok_or_else(|| ApiError::new(ErrorCode::SnapshotNotFound, format!("no snapshot with ID {id}")));
    }
    let named: Vec<_> = t.snapshots.iter().filter(|s| s.name == q).collect();
    match named.as_slice() {
        [s] => Ok(s.id),
        [] => Err(ApiError::new(ErrorCode::SnapshotNotFound, format!("no snapshot “{q}”"))),
        _ => Err(ApiError::new(ErrorCode::SnapshotNotFound, format!("several snapshots are named “{q}” – use the ID"))),
    }
}

fn snapshot_list(shared: &Shared, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let t = snapshot::load(&b).map_err(|e| ApiError::failed(&e))?;
    let list: Vec<Value> = t.ordered().into_iter().map(|(_, s)| snapshot_json(&t, s)).collect();
    Ok(json!({ "snapshots": list, "current": t.current }))
}

fn snapshot_create(shared: &Arc<Shared>, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    let name = p.opt_str("name")?.unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d %H:%M").to_string());
    if name.trim().is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::params("the snapshot name must be 1 to 128 characters without control characters"));
    }
    let job = jobs::spawn(shared, "snapshot.create", Some(id), false, move |ctx| {
        let b = resolve_id(ctx.shared(), id)?;
        ctx.progress(if runtime::state(&b).is_active() { "taking a live snapshot" } else { "taking a snapshot" });
        let s = snapshot::create(&b, &name).map_err(|e| ApiError::failed(&e))?;
        let t = snapshot::load(&b).map_err(|e| ApiError::failed(&e))?;
        Ok(json!({ "snapshot": snapshot_json(&t, &s) }))
    })?;
    job_reply(shared, job, p.bool("wait", false)?)
}

fn snapshot_change(shared: &Arc<Shared>, method: &str, p: P) -> ApiResult<Value> {
    let b = resolve(shared, &p.str("vm")?)?;
    let id = b.config.id;
    let query = p.str("snapshot")?;
    let snap = find_snapshot(&snapshot::load(&b).map_err(|e| ApiError::failed(&e))?, &query)?;
    if runtime::state(&b).is_active() {
        return Err(ApiError::state(format!("“{}” is running – stop it first", b.config.name)));
    }
    let restore = method == "snapshot.restore";
    let job = jobs::spawn(shared, if restore { "snapshot.restore" } else { "snapshot.delete" }, Some(id), false, move |ctx| {
        let b = resolve_id(ctx.shared(), id)?;
        ctx.progress(if restore { "restoring" } else { "deleting" });
        if restore { snapshot::restore(&b, snap) } else { snapshot::delete(&b, snap) }.map_err(|e| ApiError::failed(&e))?;
        Ok(json!({ "snapshot": snap }))
    })?;
    job_reply(shared, job, p.bool("wait", false)?)
}

// ---------------------------------------------------------------- events

/// Compares the VM states with the last observation and emits the changes.
fn poll_states(shared: &Shared) -> HashMap<Uuid, (String, String)> {
    let mut current = HashMap::new();
    if let Ok(l) = shared.library() {
        for b in l.bundles() {
            current.insert(b.config.id, (state_info(&runtime::state(&b)).0.to_string(), b.config.name.clone()));
        }
    }
    let mut base = shared.baseline.relock();
    if let Some(old) = base.as_ref() {
        for (id, (state, name)) in &current {
            match old.get(id) {
                None => shared.bus.emit("vm.created", json!({ "vm": id, "name": name, "state": state })),
                Some((s, _)) if s != state => shared.bus.emit("vm.state", json!({ "vm": id, "name": name, "state": state, "previous": s })),
                _ => {}
            }
        }
        for (id, (_, name)) in old {
            if !current.contains_key(id) {
                shared.bus.emit("vm.deleted", json!({ "vm": id, "name": name }));
            }
        }
    }
    *base = Some(current.clone());
    current
}

pub fn monitor_loop(shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::Relaxed) {
        if shared.bus.has_subscribers() {
            poll_states(&shared);
        } else {
            *shared.baseline.relock() = None;
        }
        let (lock, cv) = &shared.monitor_wake;
        let mut woken = lock.relock();
        if !*woken {
            woken = cv.wait_timeout(woken, shared.cfg.poll_interval).unwrap_or_else(|p| p.into_inner()).0;
        }
        *woken = false;
    }
}

fn events_subscribe(shared: &Arc<Shared>, conn: &Arc<ConnHandle>, p: P) -> ApiResult<Value> {
    let topics: HashSet<String> = match p.0.get("topics") {
        None | Some(Value::Null) => HashSet::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|t| t.as_str().map(str::to_string).ok_or_else(|| ApiError::params("topics must be strings")))
            .collect::<ApiResult<_>>()?,
        Some(_) => return Err(ApiError::params("topics must be an array of strings")),
    };
    // Settles the baseline first, so no change falls between the snapshot and the first event.
    let states = poll_states(shared);
    shared.bus.subscribe(conn.clone(), topics.clone());
    let vms: Vec<Value> = states.iter().map(|(id, (s, n))| json!({ "id": id, "name": n, "state": s })).collect();
    Ok(json!({ "subscribed": true, "topics": topics, "vms": vms }))
}
