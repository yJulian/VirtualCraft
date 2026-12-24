//! What a running service leaves in the library for `service status`: a lock
//! that keeps a second instance away and a small JSON file with the state
//! and the outcome of the start plan.

use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::{json, Value};
use vc_core::Library;

const LOCK_FILE: &str = "service.lock";
const STATUS_FILE: &str = "service.json";

fn lock_path(lib: &Library) -> PathBuf {
    lib.base_dir().join(LOCK_FILE)
}

fn status_path(lib: &Library) -> PathBuf {
    lib.base_dir().join(STATUS_FILE)
}

/// Held by the one service per library for as long as it runs.
pub struct ServiceLock {
    _file: File,
}

impl ServiceLock {
    pub fn acquire(lib: &Library) -> Result<ServiceLock> {
        let path = lock_path(lib);
        match vc_core::lock::try_lock(&path).with_context(|| format!("lock {}", path.display()))? {
            Some(file) => Ok(ServiceLock { _file: file }),
            None => bail!(
                "another VirtualCraft service is already running on the library {} (see `virtualcraft-cli service status`)",
                lib.base_dir().display()
            ),
        }
    }
}

/// Whether a service holds this library.
pub fn service_running(lib: &Library) -> bool {
    !matches!(vc_core::lock::try_lock(&lock_path(lib)), Ok(Some(_)))
}

/// The status file, rewritten atomically on every change.
pub struct StatusFile {
    path: PathBuf,
    doc: Mutex<Value>,
}

impl StatusFile {
    pub fn create(lib: &Library, endpoint: &str) -> Result<StatusFile> {
        let s = StatusFile {
            path: status_path(lib),
            doc: Mutex::new(json!({
                "pid": std::process::id(),
                "started": Utc::now().to_rfc3339(),
                "state": "starting",
                "endpoint": endpoint,
                "vms": [],
            })),
        };
        s.write()?;
        Ok(s)
    }

    fn write(&self) -> Result<()> {
        let doc = self.doc.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&*doc)?).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).with_context(|| format!("replace {}", self.path.display()))
    }

    pub fn set_state(&self, state: &str) {
        self.doc.lock().unwrap_or_else(|p| p.into_inner())["state"] = json!(state);
        let _ = self.write();
    }

    /// Sets (or replaces) the entry of a VM.
    pub fn set_vm(&self, name: &str, id: &str, outcome: &str, detail: Option<&str>) {
        {
            let mut doc = self.doc.lock().unwrap_or_else(|p| p.into_inner());
            let entry = json!({ "name": name, "id": id, "outcome": outcome, "detail": detail });
            let vms = doc["vms"].as_array_mut().expect("vms is an array");
            match vms.iter_mut().find(|v| v["id"] == id) {
                Some(v) => *v = entry,
                None => vms.push(entry),
            }
        }
        let _ = self.write();
    }
}

/// Prints the status file of `lib`, if there is one.
pub fn print(lib: &Library) {
    let running = service_running(lib);
    let doc: Option<Value> = std::fs::read(status_path(lib)).ok().and_then(|d| serde_json::from_slice(&d).ok());
    match (running, doc) {
        (true, Some(d)) => {
            println!(
                "Service on this library: running (pid {}, since {}), {}",
                d["pid"], d["started"].as_str().unwrap_or("?"), d["state"].as_str().unwrap_or("?")
            );
            println!("API endpoint: {}", d["endpoint"].as_str().unwrap_or("?"));
            print_vms(&d);
        }
        (true, None) => println!("Service on this library: running (no status file)"),
        (false, Some(d)) => {
            println!("Service on this library: not running (last run since {})", d["started"].as_str().unwrap_or("?"));
            print_vms(&d);
        }
        (false, None) => println!("Service on this library: not running"),
    }
}

fn print_vms(d: &Value) {
    for v in d["vms"].as_array().into_iter().flatten() {
        let detail = v["detail"].as_str().map(|s| format!(": {s}")).unwrap_or_default();
        println!("  {:<24} {}{detail}", v["name"].as_str().unwrap_or("?"), v["outcome"].as_str().unwrap_or("?"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib() -> (Library, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vc-svc-status-{}", uuid_like()));
        (Library::open_home(dir.clone()).unwrap(), dir)
    }

    fn uuid_like() -> String {
        format!("{}-{:?}", std::process::id(), std::time::Instant::now())
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect()
    }

    #[test]
    fn second_service_is_refused() {
        let (lib, dir) = lib();
        assert!(!service_running(&lib));
        let first = ServiceLock::acquire(&lib).unwrap();
        assert!(service_running(&lib));
        let err = ServiceLock::acquire(&lib).err().expect("refused").to_string();
        assert!(err.contains("already running"), "{err}");
        drop(first);
        assert!(!service_running(&lib));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn status_file_collects_vms() {
        let (lib, dir) = lib();
        let s = StatusFile::create(&lib, "ep").unwrap();
        s.set_vm("a", "1", "skipped", Some("needs passphrase"));
        s.set_vm("a", "1", "failed", Some("x"));
        s.set_vm("b", "2", "started", None);
        s.set_state("running");
        let d: Value = serde_json::from_slice(&std::fs::read(status_path(&lib)).unwrap()).unwrap();
        assert_eq!(d["state"], "running");
        assert_eq!(d["vms"].as_array().unwrap().len(), 2);
        assert_eq!(d["vms"][0]["outcome"], "failed");
        let _ = std::fs::remove_dir_all(dir);
    }
}
