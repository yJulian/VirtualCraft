//! Who may use the control channels of a VM process ("Control channels" in
//! docs/technical.md).
//!
//! Every program of every user can connect to a port on 127.0.0.1, and so can
//! guests through the NAT. Each start of a VM therefore has a random
//! [`ControlKey`]. The launcher gives it to the VM process and records it in a
//! file that only the user can read ([`crate::private`]); before a channel is
//! used, both ends prove that they know it:
//!
//! ```text
//! server: {"VirtualCraft-Auth":1,"nonce":<S>,"note":...}
//! client: {"nonce":<C>,"proof":HMAC(key, "client", channel, port, S, C)}
//! server: {"proof":HMAC(key, "server", channel, port, S, C)}
//! ```
//!
//! One JSON object per line. The key itself never crosses the connection,
//! because the port may belong to another program by now. What follows is the
//! plain protocol of the channel; other programs cannot get into an
//! established loopback connection.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

const HELLO: &str = "VirtualCraft-Auth";
const VERSION: u64 = 1;
/// People see this in PuTTY, older versions of VirtualCraft in their error message.
const NOTE: &str = "Only for programs of the user who started this VM. Use this version's virtualcraft-cli, \
     or for the serial console: virtualcraft-cli set <vm> --serial-open true";
/// Longest line before the client is known.
const MAX_LINE: usize = 512;
/// `{"proof":"<64 digits>"}` and the end of the line.
const PROOF_LINE: usize = 77;
/// A client has to be done after this time, however slowly it sends.
const HANDSHAKE_TIME: Duration = Duration::from_secs(5);
/// Unknown clients per channel. One more displaces the oldest: real clients
/// need less than a millisecond, so whoever fills this up does not lock them out.
const MAX_PENDING: usize = 64;
/// Refused clients that get a line in the log.
const MAX_LOGGED: u32 = 10;

type Nonce = [u8; 32];

/// The secret of one start of a VM.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for ControlKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlKey(…)")
    }
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

impl ControlKey {
    pub fn generate() -> io::Result<ControlKey> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::getrandom(&mut key[..])?;
        Ok(ControlKey(key))
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(&self.0[..]))
    }

    pub fn from_hex(text: &str) -> Option<ControlKey> {
        unhex(text).map(|k| ControlKey(Zeroizing::new(k)))
    }

    fn mac(&self, role: &str, at: Endpoint, server: &Nonce, client: &Nonce) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..]).expect("HMAC takes any key length");
        m.update(format!("VirtualCraft control {VERSION}\n{role}\n{}\n{}\n", at.channel.name(), at.port).as_bytes());
        m.update(server);
        m.update(client);
        m
    }

    fn prove(&self, role: &str, at: Endpoint, server: &Nonce, client: &Nonce) -> String {
        hex(&self.mac(role, at, server, client).finalize().into_bytes())
    }

    /// In constant time.
    fn verify(&self, proof: &Value, role: &str, at: Endpoint, server: &Nonce, client: &Nonce) -> bool {
        let Some(proof) = proof.as_str().and_then(unhex) else { return false };
        self.mac(role, at, server, client).verify_slice(&proof).is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Short commands ([`crate::monitor`]).
    Monitor,
    /// The same protocol for a window's display and input.
    Session,
    /// The bytes of the guest's serial port.
    Serial,
}

impl Channel {
    pub fn name(self) -> &'static str {
        match self {
            Channel::Monitor => "monitor",
            Channel::Session => "session",
            Channel::Serial => "serial console",
        }
    }
}

/// What a proof is for: nobody can pass it on to another channel or port.
#[derive(Debug, Clone, Copy)]
struct Endpoint {
    channel: Channel,
    port: u16,
}

/// The other end does not know the key (or this side does not have it).
#[derive(Debug)]
pub struct AuthError(pub String);

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthError {}

impl AuthError {
    /// Whether this is why `e` happened. (An `io::Error` does not list what
    /// it was made from as its source.)
    pub fn caused(e: &anyhow::Error) -> bool {
        e.chain().any(|c| c.is::<AuthError>() || c.downcast_ref::<io::Error>().and_then(|e| e.get_ref()).is_some_and(|e| e.is::<AuthError>()))
    }
}

fn refused(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, AuthError(why.into()))
}

/// Reads a line of at most `max` bytes. The other end has to wait for an
/// answer after its line; only the server's proof is followed by something,
/// and there `max` is its exact length.
fn read_line(mut s: &TcpStream, max: usize, deadline: Instant) -> io::Result<String> {
    let mut line = vec![0; max];
    let mut len = 0;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        let n = s.read(&mut line[len..])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let end = line[len..len + n].iter().position(|b| *b == b'\n').map(|i| len + i);
        len += n;
        match end {
            Some(end) if end + 1 == len => {
                line.truncate(end);
                return String::from_utf8(line).map_err(|_| io::ErrorKind::InvalidData.into());
            }
            Some(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "more than one line")),
            None if len == max => return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long")),
            None => {}
        }
    }
}

fn write_line(mut s: &TcpStream, message: &Value) -> io::Result<()> {
    s.write_all(format!("{message}\n").as_bytes())
}

fn parse(line: &str) -> Value {
    serde_json::from_str(line).unwrap_or(Value::Null)
}

fn nonce() -> io::Result<Nonce> {
    let mut n = [0; 32];
    getrandom::getrandom(&mut n)?;
    Ok(n)
}

/// Client: proves to know `key` and has the server prove it. The read
/// timeout of the stream is undefined afterwards.
fn authenticate(s: &TcpStream, key: &ControlKey, at: Endpoint, limit: Duration) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(limit))?;
    let hello = parse(&read_line(s, MAX_LINE, deadline)?);
    if hello[HELLO] != VERSION {
        return Err(refused(format!("port {} does not ask for authentication: another program, or another version of VirtualCraft", at.port)));
    }
    let server = hello["nonce"].as_str().and_then(unhex).ok_or_else(|| refused("invalid greeting"))?;
    let client = nonce()?;
    write_line(s, &json!({ "nonce": hex(&client), "proof": key.prove("client", at, &server, &client) }))?;
    let answer = parse(&read_line(s, PROOF_LINE, deadline)?);
    if !key.verify(&answer["proof"], "server", at, &server, &client) {
        return Err(refused(format!("the program on port {} is not the process of this VM", at.port)));
    }
    s.set_write_timeout(None)
}

/// Server: lets nothing about the VM out before the client is known.
fn admit(s: &TcpStream, key: &ControlKey, channel: Channel, limit: Duration) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    let at = Endpoint { channel, port: s.local_addr()?.port() };
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(limit))?;
    let server = nonce()?;
    write_line(s, &json!({ HELLO: VERSION, "nonce": hex(&server), "note": NOTE }))?;
    let answer = parse(&read_line(s, MAX_LINE, deadline)?);
    let client = answer["nonce"].as_str().and_then(unhex);
    match client.filter(|c| key.verify(&answer["proof"], "client", at, &server, c)) {
        Some(client) => write_line(s, &json!({ "proof": key.prove("server", at, &server, &client) }))?,
        None => {
            let _ = write_line(s, &json!({ "error": "not authenticated" }));
            return Err(refused("no valid proof"));
        }
    }
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)
}

/// Who may use a channel.
#[derive(Debug, Clone)]
pub enum Access {
    Key(ControlKey),
    /// Everybody who can connect; only what `vm.toml` opens on purpose.
    Open,
}

/// Closes a connection that another thread may be reading from.
fn hang_up(s: &TcpStream) {
    let _ = s.shutdown(Shutdown::Both);
    // On Windows this only keeps new reads from waiting.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "kernel32")]
        extern "system" {
            fn CancelIoEx(file: *mut std::ffi::c_void, overlapped: *mut std::ffi::c_void) -> i32;
        }
        // SAFETY: an open socket; ends its requests of all threads.
        unsafe { CancelIoEx(s.as_raw_socket() as _, std::ptr::null_mut()) };
    }
}

/// Connections that are not authenticated yet, oldest first.
#[derive(Default)]
struct Pending {
    list: Mutex<VecDeque<(u64, Arc<TcpStream>)>>,
}

impl Pending {
    fn add(&self, id: u64, s: Arc<TcpStream>) {
        let mut list = self.list.lock().unwrap();
        while list.len() >= MAX_PENDING {
            if let Some((_, old)) = list.pop_front() {
                hang_up(&old);
            }
        }
        list.push_back((id, s));
    }

    /// `false`: it was displaced.
    fn remove(&self, id: u64) -> bool {
        let mut list = self.list.lock().unwrap();
        let at = list.iter().position(|(i, _)| *i == id);
        at.and_then(|i| list.remove(i)).is_some()
    }
}

/// Accepts clients of a channel for as long as the process runs. `handler`
/// runs on a thread of its own per connection.
pub fn serve(listener: TcpListener, channel: Channel, access: Access, handler: impl Fn(TcpStream) + Send + Sync + 'static) {
    serve_with(listener, channel, access, HANDSHAKE_TIME, handler);
}

fn serve_with(listener: TcpListener, channel: Channel, access: Access, limit: Duration, handler: impl Fn(TcpStream) + Send + Sync + 'static) {
    struct Server<H> {
        access: Access,
        pending: Pending,
        logged: AtomicU32,
        handler: H,
    }
    let server = Arc::new(Server { access, pending: Pending::default(), logged: AtomicU32::new(0), handler });
    std::thread::spawn(move || {
        let mut id = 0;
        // Only hands over: nothing here waits for a client.
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                // Out of handles, for example: they do not come back faster by asking.
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            id += 1;
            let stream = Arc::new(stream);
            if matches!(server.access, Access::Key(_)) {
                server.pending.add(id, stream.clone());
            }
            let own = server.clone();
            let spawned = std::thread::Builder::new().name("control".into()).spawn(move || {
                if let Access::Key(key) = &own.access {
                    let result = admit(&stream, key, channel, limit);
                    let kept = own.pending.remove(id);
                    if let Err(e) = result {
                        if kept && own.logged.fetch_add(1, Ordering::Relaxed) < MAX_LOGGED {
                            eprintln!("Control: refused a connection to the {}: {e}", channel.name());
                        }
                        return;
                    }
                    if !kept {
                        return;
                    }
                }
                // The list had the only other reference.
                if let Ok(stream) = Arc::try_unwrap(stream) {
                    (own.handler)(stream);
                }
            });
            if spawned.is_err() {
                server.pending.remove(id);
            }
        }
    });
}

/// Listens on 127.0.0.1. Nobody else can bind the port next to it.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}

/// Client: connects to a channel on this computer; without `key` as it is
/// (VMs started by older versions, open serial consoles).
pub fn connect(port: u16, channel: Channel, key: Option<&ControlKey>, timeout: Duration) -> io::Result<TcpStream> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut tries = 3;
    loop {
        let s = TcpStream::connect_timeout(&addr, timeout)?;
        s.set_nodelay(true)?;
        let Some(key) = key else { return Ok(s) };
        tries -= 1;
        // (On Windows `peer_addr` takes 15 ms after `connect_timeout`.)
        match authenticate(&s, key, Endpoint { channel, port }, timeout.max(Duration::from_secs(2))) {
            Ok(()) => {
                s.set_read_timeout(None)?;
                return Ok(s);
            }
            // Displaced by a crowd of other connections.
            Err(e) if tries > 0 && matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod tests;
