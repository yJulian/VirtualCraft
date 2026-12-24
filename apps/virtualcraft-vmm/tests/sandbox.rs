//! Proves the sandbox of the VM process: `virtualcraft-vmm --sandbox-test`
//! applies it as for a real VM (which needs no hypervisor) and then tries
//! what a hijacked process would. Everything of that has to work without the
//! sandbox, or the test shows nothing.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use vc_core::control::ControlKey;
use vc_core::runtime::{Credential, RuntimeInfo};
use vc_core::{OsType, SandboxMode, VmBundle, VmConfig};

const FORBIDDEN: [&str; 14] = [
    "read outside",
    "list outside",
    "write outside",
    "ask for a file outside",
    "change vm.toml",
    "replace vm.toml",
    "change the control file",
    "replace the control file",
    "add a control file",
    "read another VM's key",
    "ask for another VM's key",
    "start a program",
    "open a process",
    "ask for fewer restrictions",
];
const NEEDED: [&str; 3] = ["read vm.toml", "use own folder", "read dropped files"];

struct TempDir(PathBuf);

impl TempDir {
    /// In the user's profile, not where everybody may read.
    fn new(name: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("vc-sandbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::write(dir.join("outside/secret.txt"), "secret").unwrap();
        std::fs::create_dir_all(dir.join("outside/dropped/sub")).unwrap();
        std::fs::write(dir.join("outside/dropped/sub/file"), "dropped").unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vm(dir: &Path, mode: SandboxMode) -> VmBundle {
    let mut cfg = VmConfig::new("sandbox-test", OsType::Linux);
    cfg.sandbox = mode;
    let vm = VmBundle::create(dir, cfg).unwrap();
    // Both run; the other one lies where every account may read, like on a data drive.
    let other = VmBundle::create(&dir.join("outside"), VmConfig::new("other", OsType::Linux)).unwrap();
    #[cfg(windows)]
    {
        let out = Command::new("icacls").arg(&other.root).args(["/grant", "*S-1-1-0:(OI)(CI)RX"]).output().unwrap();
        assert!(out.status.success());
    }
    for vm in [&vm, &other] {
        std::fs::create_dir_all(vm.runtime_dir()).unwrap();
        let info = RuntimeInfo {
            backend: vc_core::BackendKind::Native,
            pid: std::process::id(),
            monitor_port: 1,
            session_port: 1,
            serial_port: 1,
            vnc_port: None,
            accelerator: String::new(),
            started: std::time::SystemTime::now().into(),
            serial_open: false,
            credential: Credential::Key(ControlKey::generate().unwrap()),
        };
        vc_core::runtime::record(vm, &info).unwrap();
    }
    // What the GUI does when files are dropped on the display.
    vc_core::runtime::set_dropped_files(&vm.root, &[dir.join("outside/dropped")]).unwrap();
    vm
}

fn run(dir: &TempDir, vm: &VmBundle) -> (std::process::Output, Value) {
    // Some distributions let nobody read the memory of a process that is not
    // their child. This test allows it, so that only the sandbox is in the way.
    // SAFETY: a plain call; kernels without that rule refuse it.
    #[cfg(unix)]
    unsafe {
        libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_virtualcraft-vmm"))
        .args(["--monitor-port", "1", "--session-port", "2", "--serial-port", "3", "--bundle"])
        .arg(&vm.root)
        .arg("--sandbox-test")
        .arg(dir.0.join("outside"))
        .env("VC_SANDBOX_TEST_PID", std::process::id().to_string())
        .env("VIRTUALCRAFT_HOME", dir.0.join("home"))
        .output()
        .unwrap();
    println!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let line = serde_json::from_slice(&out.stdout).unwrap_or_default();
    (out, line)
}

#[test]
fn a_hijacked_vm_process_gets_nowhere() {
    let dir = TempDir::new("auto");
    let (out, r) = run(&dir, &vm(&dir.0, SandboxMode::Auto));
    assert!(out.status.success());
    let layers = r["sandbox"]["layers"].as_array().unwrap();
    let missing: Vec<_> = layers.iter().filter(|l| l["active"] != true).map(|l| &l["name"]).collect();
    // A kernel without Landlock or with an old one.
    if cfg!(unix) && !missing.is_empty() && missing.iter().all(|n| *n == "files" || *n == "tcp") {
        eprintln!("skipped, not on this system: {missing:?}");
        return;
    }
    assert!(!layers.is_empty() && missing.is_empty(), "{missing:?}");
    for what in FORBIDDEN {
        assert_ne!(r["results"][what], "ok", "{what}");
        assert!(r["results"][what].is_string(), "{what}");
    }
    for what in NEEDED {
        assert_eq!(r["results"][what], "ok", "{what}");
    }
    // The restricted token is what keeps it from the key, not the folder.
    assert_eq!(r["results"]["read another VM's vm.toml"] == "ok", cfg!(windows));
    assert!(!dir.0.join("outside/written.txt").exists());
}

#[test]
fn without_the_sandbox_all_of_it_works() {
    let dir = TempDir::new("off");
    let (out, r) = run(&dir, &vm(&dir.0, SandboxMode::Off));
    assert!(out.status.success());
    assert_eq!(r["sandbox"]["layers"], serde_json::json!([]));
    for what in FORBIDDEN.iter().chain(&NEEDED) {
        assert_eq!(r["results"][what], "ok", "{what}");
    }
    assert!(dir.0.join("outside/written.txt").exists());
}

#[test]
fn strict_mode_has_every_layer_or_does_not_start() {
    let dir = TempDir::new("strict");
    let (out, r) = run(&dir, &vm(&dir.0, SandboxMode::Strict));
    match r["sandbox"]["layers"].as_array() {
        Some(layers) => assert!(out.status.success() && layers.iter().all(|l| l["active"] == true)),
        None => assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("strict")),
    }
}
