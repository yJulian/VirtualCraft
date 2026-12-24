use super::*;
use std::sync::mpsc;

const SHORT: Duration = Duration::from_millis(400);

fn key() -> ControlKey {
    ControlKey::generate().unwrap()
}

/// A server that answers every authenticated client with "in".
fn server(access: Access, channel: Channel, limit: Duration) -> u16 {
    let listener = listen(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    serve_with(listener, channel, access, limit, |mut s| {
        let _ = s.write_all(b"in");
        let _ = s.read(&mut [0; 16]);
    });
    port
}

fn raw(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn hello(s: &TcpStream) -> Value {
    parse(&read_line(s, MAX_LINE, Instant::now() + Duration::from_secs(10)).unwrap())
}

/// What else the server says until it closes the connection.
fn rest(mut s: &TcpStream) -> String {
    let mut data = Vec::new();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // A reset is as good as an end.
    match s.read_to_end(&mut data) {
        Err(e) if e.kind() != io::ErrorKind::ConnectionReset && e.kind() != io::ErrorKind::ConnectionAborted => panic!("still open: {e}"),
        _ => String::from_utf8_lossy(&data).into_owned(),
    }
}

fn auth_error(r: io::Result<TcpStream>) -> String {
    let e = r.err().expect("must not get in");
    assert!(e.get_ref().is_some_and(|e| e.is::<AuthError>()) || e.kind() != io::ErrorKind::PermissionDenied, "{e:?}");
    e.to_string()
}

#[test]
fn both_ends_know_the_key() {
    let k = key();
    for channel in [Channel::Monitor, Channel::Session, Channel::Serial] {
        let port = server(Access::Key(k.clone()), channel, HANDSHAKE_TIME);
        for _ in 0..3 {
            let mut s = connect(port, channel, Some(&k), SHORT).unwrap();
            let mut got = [0; 2];
            s.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"in", "nothing of the channel is lost in the handshake");
        }
    }
}

#[test]
fn strangers_learn_nothing() {
    let port = server(Access::Key(key()), Channel::Monitor, HANDSHAKE_TIME);
    // No key: as a program that knows the old protocol, or a browser.
    for text in ["{\"execute\":\"query-status\"}\n", "GET / HTTP/1.1\r\n\r\n", "\n", "[]\n", "{\"nonce\":1,\"proof\":2}\n", "\u{0}\n"] {
        let s = raw(port);
        let h = hello(&s);
        let keys: Vec<_> = h.as_object().unwrap().keys().collect();
        assert_eq!(keys, [HELLO, "nonce", "note"]);
        (&s).write_all(text.as_bytes()).unwrap();
        let answer = rest(&s);
        assert!(answer.is_empty() || answer == "{\"error\":\"not authenticated\"}\n", "{answer}");
    }
    // Another VM's key.
    let e = auth_error(connect(port, Channel::Monitor, Some(&key()), SHORT));
    assert!(e.contains("is not the process of this VM"), "{e}");
}

#[test]
fn a_proof_is_good_for_one_connection_channel_port_and_role() {
    let k = key();
    let (a, b) = ([1; 32], [2; 32]);
    let at = |channel, port| Endpoint { channel, port };
    let proof = json!(k.prove("client", at(Channel::Monitor, 1), &a, &b));
    assert!(k.verify(&proof, "client", at(Channel::Monitor, 1), &a, &b));
    assert!(!k.verify(&proof, "server", at(Channel::Monitor, 1), &a, &b), "role");
    assert!(!k.verify(&proof, "client", at(Channel::Session, 1), &a, &b), "channel");
    assert!(!k.verify(&proof, "client", at(Channel::Monitor, 2), &a, &b), "port");
    assert!(!k.verify(&proof, "client", at(Channel::Monitor, 1), &b, &a), "nonces");
    assert!(!key().verify(&proof, "client", at(Channel::Monitor, 1), &a, &b), "key");
    for bad in [json!(null), json!(""), json!("00"), json!(proof.as_str().unwrap()[..62]), json!("zz".repeat(32)), json!("é".repeat(32))] {
        assert!(!k.verify(&bad, "client", at(Channel::Monitor, 1), &a, &b), "{bad}");
    }
}

#[test]
fn replayed_and_reflected_messages_are_refused() {
    let k = key();
    let port = server(Access::Key(k.clone()), Channel::Monitor, HANDSHAKE_TIME);
    let at = Endpoint { channel: Channel::Monitor, port };
    let client = [7; 32];
    // A valid login, recorded ...
    let s = raw(port);
    let nonce = unhex(hello(&s)["nonce"].as_str().unwrap()).unwrap();
    let recorded = json!({ "nonce": hex(&client), "proof": k.prove("client", at, &nonce, &client) });
    write_line(&s, &recorded).unwrap();
    let answer = parse(&read_line(&s, PROOF_LINE, Instant::now() + Duration::from_secs(10)).unwrap());
    assert!(answer["proof"].is_string());
    // ... and sent again.
    let s = raw(port);
    assert_ne!(hello(&s)["nonce"], hex(&nonce), "every connection has a nonce of its own");
    write_line(&s, &recorded).unwrap();
    assert!(!rest(&s).contains("proof"));

    // A foreign listener that sends the client's proof back to it.
    let l = listen(0).unwrap();
    let port = l.local_addr().unwrap().port();
    let mirror = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        write_line(&s, &json!({ HELLO: VERSION, "nonce": hex(&[9; 32]) })).unwrap();
        let from_client = hello(&s);
        write_line(&s, &from_client).unwrap();
    });
    auth_error(connect(port, Channel::Monitor, Some(&k), SHORT));
    mirror.join().unwrap();
}

#[test]
fn a_stranger_cannot_pass_a_client_on_to_the_real_port() {
    let k = key();
    let real = server(Access::Key(k.clone()), Channel::Monitor, HANDSHAKE_TIME);
    let l = listen(0).unwrap();
    let port = l.local_addr().unwrap().port();
    let relay = std::thread::spawn(move || {
        let (client, _) = l.accept().unwrap();
        let server = raw(real);
        write_line(&client, &hello(&server)).unwrap();
        write_line(&server, &hello(&client)).unwrap();
        rest(&server)
    });
    auth_error(connect(port, Channel::Monitor, Some(&k), SHORT));
    assert!(!relay.join().unwrap().contains("proof"));
}

#[test]
fn a_client_with_a_key_insists_on_it() {
    // A server of an older version, and one that says nothing useful.
    for text in ["{\"VirtualCraft\":{\"version\":\"0.1.0\"}}\n", "SSH-2.0-x\r\n", "{\"VirtualCraft-Auth\":2}\n", "{\"VirtualCraft-Auth\":1,\"nonce\":\"ab\"}\n"] {
        let l = listen(0).unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.write_all(text.as_bytes());
            rest(&s)
        });
        auth_error(connect(port, Channel::Monitor, Some(&key()), SHORT));
        assert_eq!(t.join().unwrap(), "", "the client sent something to a server that did not ask for a proof");
    }
}

#[test]
fn size_and_time_are_limited() {
    let limit = Duration::from_millis(600);
    let port = server(Access::Key(key()), Channel::Session, limit);
    // Too long, with and without an end of the line.
    for text in ["x".repeat(MAX_LINE + 1), "x".repeat(100_000) + "\n"] {
        let s = raw(port);
        hello(&s);
        let t = Instant::now();
        let _ = (&s).write_all(text.as_bytes());
        assert!(!rest(&s).contains("proof") && t.elapsed() < limit, "refused at once");
    }
    // Truncated: the client leaves.
    let s = raw(port);
    hello(&s);
    (&s).write_all(b"{\"nonce\":").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    assert_eq!(rest(&s), "");
    // Silent, and one byte at a time.
    for drip in [false, true] {
        let s = raw(port);
        let t = Instant::now();
        hello(&s);
        let writer = s.try_clone().unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        let dripping = std::thread::spawn(move || {
            while drip && stopped.recv_timeout(Duration::from_millis(50)).is_err() {
                if (&writer).write_all(b" ").is_err() {
                    break;
                }
            }
        });
        assert_eq!(rest(&s), "");
        let took = t.elapsed();
        assert!(took >= limit / 2 && took < limit * 5, "{took:?}");
        let _ = stop.send(());
        dripping.join().unwrap();
    }
}

#[test]
fn half_open_connections_do_not_lock_clients_out() {
    let k = key();
    let port = server(Access::Key(k.clone()), Channel::Monitor, Duration::from_secs(60));
    let mut crowd: Vec<_> = (0..MAX_PENDING * 3).map(|_| raw(port)).collect();
    let t = Instant::now();
    for _ in 0..20 {
        drop(connect(port, Channel::Monitor, Some(&k), SHORT).unwrap());
    }
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    // The first ones were dropped long before their time was up.
    let first = crowd.remove(0);
    let t = Instant::now();
    assert!(!rest(&first).contains("proof"));
    assert!(t.elapsed() < Duration::from_secs(2));

    // While somebody keeps coming back: all places stay taken. Not as fast as
    // possible, which on a busy computer only shows how fast it is.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let own = stop.clone();
    let flood = std::thread::spawn(move || {
        let mut held = VecDeque::new();
        while !own.load(Ordering::Relaxed) {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                held.push_back(s);
            }
            if held.len() > 200 {
                held.pop_front();
            }
            if held.len() % 4 == 0 || held.len() == 200 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let ok = (0..50).filter(|_| connect(port, Channel::Monitor, Some(&k), Duration::from_secs(10)).is_ok()).count();
    stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
    assert!(ok >= 48, "{ok} of 50 got through");
}

/// What dropping the oldest connection relies on: its thread ends.
#[test]
fn hanging_up_ends_a_waiting_read() {
    let l = listen(0).unwrap();
    let _client = raw(l.local_addr().unwrap().port());
    let (s, _) = l.accept().unwrap();
    let s = Arc::new(s);
    let copy = s.clone();
    let waiting = std::thread::spawn(move || read_line(&copy, MAX_LINE, Instant::now() + Duration::from_secs(20)).is_err());
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    hang_up(&s);
    assert!(waiting.join().unwrap());
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

#[test]
fn an_open_channel_starts_at_once() {
    let port = server(Access::Open, Channel::Serial, HANDSHAKE_TIME);
    let mut got = [0; 2];
    raw(port).read_exact(&mut got).unwrap();
    assert_eq!(&got, b"in");
}

#[test]
fn the_key_does_not_show() {
    let k = ControlKey::from_hex(&"ab".repeat(32)).unwrap();
    assert!(!format!("{k:?} {:?}", Access::Key(k.clone())).contains("ab"));
    assert_eq!(*k.to_hex(), "ab".repeat(32));
    assert!(ControlKey::from_hex("ab").is_none() && ControlKey::from_hex(&"+1".repeat(32)).is_none());
    assert_ne!(key(), key());
}

/// Another program of the same user tries to bind the port as well.
#[cfg(windows)]
#[test]
fn the_port_cannot_be_shared() {
    use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket};
    #[link(name = "ws2_32")]
    extern "system" {
        fn socket(family: i32, kind: i32, protocol: i32) -> usize;
        fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, len: i32) -> i32;
        fn bind(s: usize, addr: *const u8, len: i32) -> i32;
    }
    let share = |port: u16| {
        // SAFETY: plain calls; the socket is owned and closed.
        unsafe {
            let s = OwnedSocket::from_raw_socket(socket(2, 1, 6) as _);
            let raw = s.as_raw_socket() as usize;
            let on = 1i32;
            assert_eq!(setsockopt(raw, 0xFFFF, 4 /* SO_REUSEADDR */, (&raw const on).cast(), 4), 0);
            let mut addr = [0u8; 16];
            addr[0] = 2;
            addr[2..4].copy_from_slice(&port.to_be_bytes());
            addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
            (bind(raw, addr.as_ptr(), 16) == 0).then_some(s)
        }
    };
    let ours = listen(0).unwrap();
    let port = ours.local_addr().unwrap().port();
    assert!(share(port).is_none());
    // It does work with a socket that allows it.
    drop(ours);
    let first = share(port).unwrap();
    assert!(share(port).is_some());
    drop(first);
}
