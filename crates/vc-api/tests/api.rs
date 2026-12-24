//! End-to-end tests of the API server against a temporary library: real
//! pipe/socket transport, no VM is started.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde_json::{json, Value};
use vc_api::client::RpcError;
use vc_api::{Client, Config, Server};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Env {
    home: PathBuf,
    endpoint: String,
}

impl Env {
    fn new() -> Env {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tag = format!("vc-api-test-{}-{n}", std::process::id());
        let home = std::env::temp_dir().join(&tag);
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let endpoint = if cfg!(windows) { tag.clone() } else { home.join("sock").join("api.sock").to_string_lossy().into_owned() };
        Env { home, endpoint }
    }

    fn config(&self) -> Config {
        Config {
            endpoint: Some(self.endpoint.clone()),
            home: Some(self.home.join("lib")),
            poll_interval: Duration::from_millis(100),
            allow_elevated: true,
            ..Config::default()
        }
    }

    fn start(&self) -> Server {
        Server::start(self.config()).unwrap()
    }

    fn client(&self) -> Client {
        Client::connect(Some(&self.endpoint)).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

#[test]
fn serves_with_administrator_rights_only_on_request() {
    let env = Env::new();
    let default = Server::start(Config { allow_elevated: false, ..env.config() });
    #[cfg(windows)]
    if vc_api::transport::is_elevated() {
        let why = format!("{:#}", default.err().expect("refused"));
        assert!(why.contains("administrator rights"), "{why}");
        return;
    }
    default.unwrap().shutdown();
}

fn rpc_err(r: anyhow::Result<Value>) -> RpcError {
    r.unwrap_err().downcast::<RpcError>().expect("an error answer")
}

fn create_vm(c: &mut Client, name: &str) -> Value {
    let job = c.call("vm.create", json!({ "name": name, "disk_size": "16M", "memory_mib": 64, "cpus": 1, "headless": true, "wait": true })).unwrap();
    assert_eq!(job["state"], "succeeded", "{job}");
    job["result"]["vm"].clone()
}

#[test]
fn version_and_capabilities() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let v = c.call("api.version", json!({})).unwrap();
    assert_eq!(v["major"], 1);
    assert!(v["protocol"].as_str().unwrap().starts_with("1."));
    let methods: Vec<&str> = v["capabilities"]["methods"].as_array().unwrap().iter().map(|m| m.as_str().unwrap()).collect();
    for m in ["vm.list", "vm.create", "vm.stop", "snapshot.restore", "events.subscribe", "job.cancel", "host.info"] {
        assert!(methods.contains(&m), "{m}");
    }
    let h = c.call("host.info", json!({})).unwrap();
    assert!(h["backends"].is_array() && h["library"]["path"].is_string());
    server.shutdown();
}

#[test]
fn malformed_input_gets_errors_and_the_connection_survives() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    for (line, code) in [
        (&b"this is not json\n"[..], -32700),
        (&b"[1,2]\n"[..], -32600),
        (&br#"{"jsonrpc":"2.0","id":1,"method":"nope.nothing"}"#[..], -32601),
        (&br#"{"jsonrpc":"2.0","id":1,"method":"vm.get","params":[]}"#[..], -32602),
        (&br#"{"jsonrpc":"2.0","id":1,"method":"vm.get","params":{"typo":1}}"#[..], -32602),
        (&br#"{"jsonrpc":"2.0","id":1,"method":"vm.get","params":{}}"#[..], -32602),
    ] {
        let mut l = line.to_vec();
        if l.last() != Some(&b'\n') {
            l.push(b'\n');
        }
        c.send_raw(&l).unwrap();
        let m = c.read_message(Duration::from_secs(5)).unwrap().expect("an answer");
        assert_eq!(m["error"]["code"], code, "{}", String::from_utf8_lossy(line));
        assert!(m["error"]["data"]["name"].is_string());
    }
    // Still usable, and a notification gets no answer.
    c.send_raw(b"{\"jsonrpc\":\"2.0\",\"method\":\"api.version\"}\n").unwrap();
    assert_eq!(c.call("api.version", json!({})).unwrap()["major"], 1);
    server.shutdown();
}

#[test]
fn oversized_message_is_refused_and_closes_the_connection() {
    let env = Env::new();
    let server = Server::start(Config { max_message: 2048, ..env.config() }).unwrap();
    let mut c = env.client();
    let mut big = br#"{"jsonrpc":"2.0","id":1,"method":"api.version","params":{"x":""#.to_vec();
    big.extend(std::iter::repeat(b'a').take(10_000));
    big.extend_from_slice(b"\"}}\n");
    c.send_raw(&big).unwrap();
    let m = c.read_message(Duration::from_secs(5)).unwrap().expect("an error answer");
    assert_eq!(m["error"]["code"], -32600);
    assert!(m["error"]["message"].as_str().unwrap().contains("larger"));
    // The server hangs up afterwards.
    assert!(c.read_message(Duration::from_secs(5)).is_err());
    // A new connection works.
    assert_eq!(env.client().call("api.version", json!({})).unwrap()["major"], 1);
    server.shutdown();
}

#[test]
fn incomplete_message_times_out() {
    let env = Env::new();
    let server = Server::start(Config { incomplete_timeout: Duration::from_millis(600), ..env.config() }).unwrap();
    let mut c = env.client();
    c.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":1,").unwrap();
    let m = c.read_message(Duration::from_secs(5)).unwrap().expect("a timeout error");
    assert_eq!(m["error"]["code"], -32600);
    assert!(c.read_message(Duration::from_secs(5)).is_err(), "connection closed");
    // An idle connection without a partial message is left alone.
    let mut idle = env.client();
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(idle.call("api.version", json!({})).unwrap()["major"], 1);
    server.shutdown();
}

#[test]
fn connection_limit() {
    let env = Env::new();
    let server = Server::start(Config { max_connections: 2, ..env.config() }).unwrap();
    let mut a = env.client();
    let mut b = env.client();
    a.call("api.version", json!({})).unwrap();
    b.call("api.version", json!({})).unwrap();
    let mut third = env.client();
    let m = third.read_message(Duration::from_secs(5)).unwrap().expect("a refusal");
    assert_eq!(m["error"]["code"], 1009);
    drop(a);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(env.client().call("api.version", json!({})).unwrap()["major"], 1);
    server.shutdown();
}

#[test]
fn endpoint_cannot_be_taken_twice() {
    let env = Env::new();
    let server = env.start();
    assert!(Server::start(env.config()).is_err(), "a second server must not take over the endpoint");
    server.shutdown();
    // Free again afterwards.
    env.start().shutdown();
}

#[cfg(unix)]
#[test]
fn socket_and_directory_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let server = env.start();
    let sock = std::path::Path::new(&env.endpoint);
    assert_eq!(std::fs::metadata(sock).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    server.shutdown();
    assert!(!sock.exists(), "the socket file is removed");
}

#[cfg(unix)]
#[test]
fn open_directory_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let dir = std::path::Path::new(&env.endpoint).parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Server::start(env.config()).is_err());
}

#[cfg(windows)]
#[test]
fn default_pipe_name_contains_the_user_sid() {
    let name = vc_api::transport::default_endpoint();
    assert!(name.starts_with(r"\\.\pipe\virtualcraft-api-S-1-"), "{name}");
}

#[test]
fn vm_lifecycle_of_the_library_without_running_anything() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 0);

    let vm = create_vm(&mut c, "alpha");
    let id = vm["id"].as_str().unwrap().to_string();
    assert_eq!(vm["state"], "stopped");
    // By ID and by (unique) name.
    assert_eq!(c.call("vm.get", json!({ "vm": id })).unwrap()["name"], "alpha");
    assert_eq!(c.call("vm.get", json!({ "vm": "ALPHA" })).unwrap()["id"], id.as_str());
    assert_eq!(rpc_err(c.call("vm.get", json!({ "vm": "nobody" }))).code, 1001);
    // An ID prefix is not an address.
    assert_eq!(rpc_err(c.call("vm.get", json!({ "vm": &id[..8] }))).code, 1001);

    // A second VM with the same name: only the ID works.
    let twin = create_vm(&mut c, "alpha");
    let e = rpc_err(c.call("vm.get", json!({ "vm": "alpha" })));
    assert_eq!(e.code, 1002, "{e}");
    assert_eq!(c.call("vm.get", json!({ "vm": twin["id"] })).unwrap()["id"], twin["id"]);
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 2);

    // Update, and secrets stay inside.
    let r = c.call("vm.update", json!({ "vm": id, "set": { "cpus": 2, "tag": "x,y", "vnc": true, "vnc_password": "s3cr3tpw" } })).unwrap();
    assert!(!r.to_string().contains("s3cr3tpw"));
    let d = c.call("vm.get", json!({ "vm": id })).unwrap();
    assert_eq!(d["cpus"], 2);
    assert_eq!(d["tags"], json!(["x", "y"]));
    assert_eq!(d["config"]["vnc"]["password_set"], true);
    assert!(!d.to_string().contains("s3cr3tpw"));
    assert!(!d.to_string().to_lowercase().contains("\"password\""));
    // Enabling VNC without a password generates one that is never shown.
    let r = c.call("vm.update", json!({ "vm": twin["id"], "set": { "vnc": true } })).unwrap();
    let twin_detail = c.call("vm.get", json!({ "vm": twin["id"] })).unwrap();
    assert_eq!(twin_detail["config"]["vnc"]["password_set"], true);
    assert!(r.get("generated_vnc_password").is_none());
    // Bad input.
    assert_eq!(rpc_err(c.call("vm.update", json!({ "vm": id, "set": { "cpus": 0 } }))).code, 1011);
    assert_eq!(rpc_err(c.call("vm.update", json!({ "vm": id, "set": { "nonsense": 1 } }))).code, -32602);
    assert_eq!(rpc_err(c.call("vm.update", json!({ "vm": id, "set": { "iso": "relative.iso" } }))).code, -32602);
    let absent = env.home.join("missing.iso");
    assert_eq!(rpc_err(c.call("vm.update", json!({ "vm": id, "set": { "iso": absent } }))).code, -32602);

    // Pause etc. need a running VM.
    assert_eq!(rpc_err(c.call("vm.pause", json!({ "vm": id }))).code, 1003);
    assert_eq!(rpc_err(c.call("vm.stop", json!({ "vm": id }))).code, 1003);

    // Snapshots (VM is stopped).
    let s = c.call("snapshot.create", json!({ "vm": id, "name": "one", "wait": true })).unwrap();
    assert_eq!(s["state"], "succeeded", "{s}");
    let snap = s["result"]["snapshot"]["id"].as_str().unwrap().to_string();
    let l = c.call("snapshot.list", json!({ "vm": id })).unwrap();
    assert_eq!(l["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(l["snapshots"][0]["name"], "one");
    let r = c.call("snapshot.restore", json!({ "vm": id, "snapshot": "one", "wait": true })).unwrap();
    assert_eq!(r["state"], "succeeded", "{r}");
    assert_eq!(rpc_err(c.call("snapshot.restore", json!({ "vm": id, "snapshot": "nope" }))).code, 1007);
    let d = c.call("snapshot.delete", json!({ "vm": id, "snapshot": snap, "wait": true })).unwrap();
    assert_eq!(d["state"], "succeeded", "{d}");
    assert_eq!(c.call("snapshot.list", json!({ "vm": id })).unwrap()["snapshots"].as_array().unwrap().len(), 0);

    // Delete needs the confirmation.
    assert_eq!(rpc_err(c.call("vm.delete", json!({ "vm": id }))).code, 1004);
    assert_eq!(rpc_err(c.call("vm.delete", json!({ "vm": id, "confirm": "alpha" }))).code, 1004);
    assert_eq!(rpc_err(c.call("vm.delete", json!({ "vm": id, "confirm": twin["id"] }))).code, 1004);
    let path = PathBuf::from(c.call("vm.get", json!({ "vm": id })).unwrap()["path"].as_str().unwrap());
    assert!(path.exists());
    let del = c.call("vm.delete", json!({ "vm": id, "confirm": id, "delete_files": true, "wait": true })).unwrap();
    assert_eq!(del["state"], "succeeded", "{del}");
    assert!(!path.exists());
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 1);
    server.shutdown();
}

#[test]
fn jobs_report_failures_and_unknown_ids() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    // Not waiting: a job id comes back, job.get with wait_ms finishes it.
    let j = c.call("vm.create", json!({ "name": "bad", "disk_size": "16M", "cpu_pinning": [9999] })).unwrap();
    let id = j["job"].as_str().unwrap().to_string();
    let done = c.call("job.get", json!({ "job": id, "wait_ms": 20000 })).unwrap();
    assert_eq!(done["state"], "failed", "{done}");
    assert_eq!(done["error"]["data"]["name"], "failed");
    assert!(done["error"]["message"].as_str().unwrap().contains("pinning"));
    assert!(c.call("job.list", json!({})).unwrap()["jobs"].as_array().unwrap().iter().any(|x| x["job"] == id.as_str()));
    assert_eq!(rpc_err(c.call("job.get", json!({ "job": "zzz" }))).code, 1005);
    assert_eq!(rpc_err(c.call("job.cancel", json!({ "job": "zzz" }))).code, 1005);
    // Nothing was left behind in the library.
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 0);
    // A finished job cannot be cancelled.
    assert_eq!(rpc_err(c.call("job.cancel", json!({ "job": id }))).code, 1003);
    // Bad create input.
    assert_eq!(rpc_err(c.call("vm.create", json!({ "name": "" }))).code, -32602);
    assert_eq!(rpc_err(c.call("vm.create", json!({ "name": "x", "iso": "rel.iso" }))).code, -32602);
    assert_eq!(rpc_err(c.call("vm.create", json!({ "name": "x", "bogus": 1 }))).code, -32602);
    assert_eq!(rpc_err(c.call("vm.create", json!({ "name": "x", "disk_size": "lots" }))).code, -32602);
    server.shutdown();
}

#[test]
fn events_reach_every_subscriber() {
    let env = Env::new();
    let server = env.start();
    let mut a = env.client();
    let mut b = env.client();
    let mut worker = env.client();
    let sub = a.call("events.subscribe", json!({})).unwrap();
    assert_eq!(sub["subscribed"], true);
    b.call("events.subscribe", json!({ "topics": ["vm"] })).unwrap();

    let vm = create_vm(&mut worker, "evt");
    let id = vm["id"].as_str().unwrap().to_string();
    worker.call("vm.update", json!({ "vm": id, "set": { "tag": "t" } })).unwrap();
    let d = worker.call("vm.delete", json!({ "vm": id, "confirm": id, "wait": true })).unwrap();
    assert_eq!(d["state"], "succeeded");

    fn collect(c: &mut Client, want: &[&str]) -> Vec<String> {
        let mut seen: Vec<String> = c.events.drain(..).map(|e| e["type"].as_str().unwrap().to_string()).collect();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !want.iter().all(|w| seen.iter().any(|s| s == w)) && std::time::Instant::now() < deadline {
            if let Some(m) = c.read_message(Duration::from_millis(200)).unwrap() {
                assert_eq!(m["method"], "event");
                seen.push(m["params"]["type"].as_str().unwrap().to_string());
            }
        }
        seen
    }
    let sa = collect(&mut a, &["job.finished", "vm.created", "vm.updated", "vm.deleted"]);
    for w in ["job.created", "job.finished", "vm.created", "vm.updated", "vm.deleted"] {
        assert!(sa.iter().any(|s| s == w), "client a missed {w}: {sa:?}");
    }
    let sb = collect(&mut b, &["vm.created", "vm.updated", "vm.deleted"]);
    assert!(sb.iter().all(|s| s.starts_with("vm.")), "topic filter: {sb:?}");
    for w in ["vm.created", "vm.updated", "vm.deleted"] {
        assert!(sb.iter().any(|s| s == w), "client b missed {w}: {sb:?}");
    }
    server.shutdown();
}

#[test]
fn two_clients_work_at_the_same_time() {
    let env = Env::new();
    let server = env.start();
    let endpoint = env.endpoint.clone();
    let threads: Vec<_> = (0..2)
        .map(|n| {
            let endpoint = endpoint.clone();
            std::thread::spawn(move || {
                let mut c = Client::connect(Some(&endpoint)).unwrap();
                for i in 0..3 {
                    let vm = create_vm(&mut c, &format!("w{n}-{i}"));
                    assert_eq!(c.call("vm.get", json!({ "vm": vm["id"] })).unwrap()["name"], format!("w{n}-{i}").as_str());
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let mut c = env.client();
    // Concurrent creation lost nothing (the library file is changed under a lock).
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 6);
    server.shutdown();
}

#[test]
fn a_library_changed_from_outside_is_seen_at_once() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let vm = create_vm(&mut c, "outside");
    // The "CLI" removes it from the library behind the server's back.
    let mut lib = vc_core::Library::open_home(env.home.join("lib")).unwrap();
    let b = vc_core::VmBundle::open(std::path::Path::new(vm["path"].as_str().unwrap())).unwrap();
    lib.remove(&b.root).unwrap();
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 0);
    server.shutdown();
}

#[test]
fn quick_connects_and_disconnects_do_not_break_accepting() {
    // A client that leaves before the server reaches ConnectNamedPipe used to
    // leave the waiting pipe instance broken (ERROR_NO_DATA): every later
    // accept failed and the server was dead.
    let env = Env::new();
    let server = env.start();
    for _ in 0..300 {
        drop(Client::connect(Some(&env.endpoint)));
    }
    std::thread::sleep(Duration::from_millis(300));
    let mut c = env.client();
    assert_eq!(c.call("api.version", json!({})).unwrap()["major"], 1);
    server.shutdown();
}

#[cfg(unix)]
#[test]
fn symlinked_directory_is_refused() {
    let env = Env::new();
    let target = env.home.join("target-dir");
    std::fs::create_dir_all(&target).unwrap();
    let dir = std::path::Path::new(&env.endpoint).parent().unwrap().to_path_buf();
    std::os::unix::fs::symlink(&target, &dir).unwrap();
    let e = Server::start(env.config()).err().expect("must refuse");
    assert!(format!("{e:#}").contains("not a directory"), "{e:#}");
    assert!(Client::connect(Some(&env.endpoint)).is_err());
}

#[test]
fn queued_job_can_be_cancelled() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let vm = create_vm(&mut c, "q");
    let id = vm["id"].as_str().unwrap().to_string();
    // Another operation of the VM is "running": hold its lock.
    let lock = server.shared().vm_lock(id.parse().unwrap());
    let guard = lock.lock().unwrap();
    let j = c.call("snapshot.create", json!({ "vm": id, "name": "never" })).unwrap();
    assert_eq!(j["state"], "queued");
    assert_eq!(j["cancellable"], true);
    let jid = j["job"].as_str().unwrap().to_string();
    c.call("job.cancel", json!({ "job": jid })).unwrap();
    let done = c.call("job.get", json!({ "job": jid, "wait_ms": 10000 })).unwrap();
    assert_eq!(done["state"], "cancelled", "{done}");
    drop(guard);
    assert_eq!(c.call("snapshot.list", json!({ "vm": id })).unwrap()["snapshots"].as_array().unwrap().len(), 0);
    server.shutdown();
}

/// A stand-in VM process: a monitor that says "running" and ignores the power button.
fn fake_vm_process(bundle: &vc_core::VmBundle) -> std::net::TcpListener {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let l2 = l.try_clone().unwrap();
    std::thread::spawn(move || {
        for s in l2.incoming() {
            let Ok(s) = s else { break };
            std::thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                let _ = writeln!(w, "{}", vc_core::monitor::greeting("fake"));
                for line in BufReader::new(s).lines() {
                    let Ok(line) = line else { break };
                    let reply = if line.contains("query-status") { r#"{"return":{"status":"running"}}"# } else { r#"{"return":{}}"# };
                    if writeln!(w, "{reply}").is_err() {
                        break;
                    }
                }
            });
        }
    });
    let info = vc_core::runtime::RuntimeInfo {
        backend: vc_core::BackendKind::Native,
        pid: std::process::id(),
        monitor_port: port,
        session_port: 0,
        serial_port: 0,
        vnc_port: None,
        accelerator: "fake".into(),
        started: chrono::Utc::now() - chrono::Duration::seconds(60),
        serial_open: false,
        credential: Default::default(),
    };
    std::fs::create_dir_all(bundle.runtime_dir()).unwrap();
    std::fs::write(bundle.runtime_dir().join(vc_core::runtime::RUNTIME_FILE), serde_json::to_string(&info).unwrap()).unwrap();
    l
}

#[test]
fn graceful_stop_waiting_for_the_guest_can_be_cancelled() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let vm = create_vm(&mut c, "g");
    let id = vm["id"].as_str().unwrap().to_string();
    let bundle = vc_core::VmBundle::open(std::path::Path::new(vm["path"].as_str().unwrap())).unwrap();
    let _fake = fake_vm_process(&bundle);
    assert_eq!(c.call("vm.get", json!({ "vm": id })).unwrap()["state"], "running");
    let j = c.call("vm.stop", json!({ "vm": id, "timeout_secs": 600 })).unwrap();
    let jid = j["job"].as_str().unwrap().to_string();
    // Wait until it is waiting for the guest.
    let t = std::time::Instant::now();
    loop {
        let g = c.call("job.get", json!({ "job": jid })).unwrap();
        if g["state"] == "running" && g["progress"] == "shutdown requested" {
            assert_eq!(g["cancellable"], true);
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "{g}");
        std::thread::sleep(Duration::from_millis(50));
    }
    c.call("job.cancel", json!({ "job": jid })).unwrap();
    let done = c.call("job.get", json!({ "job": jid, "wait_ms": 10000 })).unwrap();
    assert_eq!(done["state"], "cancelled", "{done}");
    // A forced stop cannot be cancelled once running; a finished one not at all.
    assert_eq!(rpc_err(c.call("job.cancel", json!({ "job": jid }))).code, 1003);
    let _ = std::fs::remove_file(bundle.runtime_dir().join(vc_core::runtime::RUNTIME_FILE));
    server.shutdown();
}

#[test]
fn encrypted_tpm_start_is_tpm_locked_and_vm_get_shows_it() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let vm = c.call("vm.create", json!({ "name": "t", "disk_size": "16M", "tpm": true, "headless": true, "wait": true })).unwrap()["result"]["vm"].clone();
    let id = vm["id"].as_str().unwrap().to_string();
    assert_eq!(c.call("vm.get", json!({ "vm": id })).unwrap()["tpm"]["state"]["encryption"], "none");
    let bundle = vc_core::VmBundle::open(std::path::Path::new(vm["path"].as_str().unwrap())).unwrap();
    // A passphrase-only protector: this account cannot open it.
    vc_core::tpmkey::encrypt(&bundle, "correct horse battery", false).unwrap();
    let t = c.call("vm.get", json!({ "vm": id })).unwrap()["tpm"].clone();
    assert_eq!(t["state"]["encryption"], "encrypted", "{t}");
    let e = rpc_err(c.call("vm.start", json!({ "vm": id })));
    assert_eq!(e.code, 1012, "{e}");
    assert_eq!(e.name.as_deref(), Some("tpm_locked"));
    assert!(!bundle.runtime_dir().join(vc_core::runtime::RUNTIME_FILE).exists());
    server.shutdown();
}

#[test]
fn a_template_cannot_be_removed_changed_or_started_through_the_api() {
    let env = Env::new();
    let server = env.start();
    let mut c = env.client();
    let vm = create_vm(&mut c, "base");
    let id = vm["id"].as_str().unwrap().to_string();
    let path = PathBuf::from(c.call("vm.get", json!({ "vm": id })).unwrap()["path"].as_str().unwrap());

    // Mark it as a template and make a linked clone, as the CLI does.
    let mut tpl = vc_core::VmBundle::open(&path).unwrap();
    vc_core::template::mark(&mut tpl).unwrap();
    let clone = vc_core::template::create_linked(&tpl, "child", &env.home.join("lib").join("VMs"), &mut |_, _| {}).unwrap();
    vc_core::Library::open_home(env.home.join("lib")).unwrap().add(&clone.root).unwrap();

    // Settings other than labels, snapshots and start are refused with an error, nothing is changed.
    let e = rpc_err(c.call("vm.update", json!({ "vm": id, "set": { "cpus": 2 } })));
    assert!(e.message.contains("template"), "{e}");
    let job = c.call("vm.update", json!({ "vm": id, "set": { "tag": "gold" } })).unwrap();
    assert!(job.get("vm").is_some(), "{job}");
    let j = c.call("snapshot.create", json!({ "vm": id, "name": "x", "wait": true })).unwrap();
    assert_eq!(j["state"], "failed", "{j}");
    assert!(j["error"]["message"].as_str().unwrap().contains("template"), "{j}");
    let j = c.call("vm.start", json!({ "vm": id, "wait": true }));
    assert!(j.is_err() || j.as_ref().unwrap()["state"] == "failed", "{j:?}");
    assert!(!vc_core::runtime::state(&vc_core::VmBundle::open(&path).unwrap()).is_active());

    // Removal is refused while a clone depends on it, with and without files.
    for files in [false, true] {
        let j = c.call("vm.delete", json!({ "vm": id, "confirm": id, "delete_files": files, "wait": true })).unwrap();
        assert_eq!(j["state"], "failed", "{j}");
        assert!(j["error"]["message"].as_str().unwrap().contains("child"), "{j}");
        assert!(path.exists());
    }
    assert_eq!(c.call("vm.list", json!({})).unwrap()["vms"].as_array().unwrap().len(), 2);

    // A clone that cannot be reached keeps blocking (its folder is renamed away, like an unplugged drive).
    // The folder stays readable here, so the clone counts as unreachable only when its vm.toml is damaged.
    let toml = clone.root.join("vm.toml");
    let saved = std::fs::read(&toml).unwrap();
    std::fs::write(&toml, b"not = [valid").unwrap();
    let j = c.call("vm.delete", json!({ "vm": id, "confirm": id, "delete_files": true, "wait": true })).unwrap();
    assert_eq!(j["state"], "failed", "{j}");
    assert!(path.exists());
    std::fs::write(&toml, saved).unwrap();

    // Without the clone the template can go.
    let cid = clone.config.id.to_string();
    let j = c.call("vm.delete", json!({ "vm": cid, "confirm": cid, "delete_files": true, "wait": true })).unwrap();
    assert_eq!(j["state"], "succeeded", "{j}");
    let j = c.call("vm.delete", json!({ "vm": id, "confirm": id, "delete_files": true, "wait": true })).unwrap();
    assert_eq!(j["state"], "succeeded", "{j}");
    assert!(!path.exists());
    server.shutdown();
}
