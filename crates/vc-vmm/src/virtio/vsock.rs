//! virtio-vsock: stream connections between programs on the host and in the
//! guest, without a network.
//!
//! The host side is one local endpoint per VM (`vsock_host`: a Unix socket,
//! or a named pipe on Windows) with a line of text in front of the stream:
//!
//! * `CONNECT <port>` connects to a program listening in the guest,
//! * `ACCEPT <port>` waits for one connection of the guest to that port,
//!
//! answered with `OK <port of the other side>` or `ERR <reason>`. Programs
//! that wait for the guest use the same endpoint instead of sockets of their
//! own, so there is no second name that somebody else could occupy.
//!
//! Everything in the packets is up to the guest: lengths are bounded before
//! anything is allocated, a guest that sends more than its credit loses the
//! connection, and its own credit figures only decide how much of its own
//! memory is filled.
//!
//! Lock order: the transport (`VirtioPci`) before `Hub::state`.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::Duration;

use anyhow::Result;
use serde_json::{json, Value};

use super::{Chain, Virtqueue, VirtioDevice, VirtioPci};
use crate::memory::GuestMemory;

/// Address of the host.
const HOST_CID: u64 = 2;
/// Address of the guest. Every VM has an endpoint of its own, so they need
/// not differ.
const GUEST_CID: u64 = 3;

const Q_RX: usize = 0;
const Q_TX: usize = 1;
const Q_EVENT: usize = 2;
const QUEUE_SIZE: u16 = 128;

const HEADER: usize = 44;
/// Largest payload of a packet (Linux: `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE`).
const MAX_PAYLOAD: usize = 64 * 1024;
/// Credit of the guest per connection: what may wait for the host program.
const BUF_ALLOC: u32 = 256 * 1024;
/// Bytes of the host program waiting for the guest, per connection.
const TO_GUEST: usize = 128 * 1024;
/// Clients of the endpoint, connected to the guest or not.
const MAX_CLIENTS: usize = 128;
/// Replies waiting for receive buffers. A guest that provokes more without
/// taking them loses some.
const MAX_REPLIES: usize = 1024;
/// Longest first line of a client.
const MAX_LINE: usize = 64;
/// How long the guest may take to answer a connection request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// First port of the host's side of `CONNECT`.
const FIRST_HOST_PORT: u32 = 0x4000_0000;

const TYPE_STREAM: u16 = 1;
const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;
/// Shutdown flags: the sender will not receive / not send any more.
const SHUT_RCV: u32 = 1;
const SHUT_SEND: u32 = 2;
/// Event: the transport was reset, all connections are gone.
const EVENT_TRANSPORT_RESET: u32 = 0;

/// A client's connection to the endpoint. One thread reads and one writes.
pub trait HostStream: Send + Sync {
    /// 0 once the client sends nothing more; an error if it is gone.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&self, data: &[u8]) -> io::Result<usize>;
    /// No more writes: the client reads the end of the stream.
    fn finish_writing(&self);
    /// Ends both directions, also reads and writes in progress. What was
    /// written before stays readable for the client.
    fn close(&self);
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Header {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    len: u32,
    kind: u16,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
}

impl Header {
    fn parse(b: &[u8; HEADER]) -> Header {
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Header {
            src_cid: u64_at(0),
            dst_cid: u64_at(8),
            src_port: u32_at(16),
            dst_port: u32_at(20),
            len: u32_at(24),
            kind: u16_at(28),
            op: u16_at(30),
            flags: u32_at(32),
            buf_alloc: u32_at(36),
            fwd_cnt: u32_at(40),
        }
    }

    fn bytes(&self) -> [u8; HEADER] {
        let mut b = [0; HEADER];
        b[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&self.kind.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }
}

/// The ports of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    host: u32,
    guest: u32,
}

impl Key {
    fn packet(self, op: u16, flags: u32) -> Header {
        Header {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: self.host,
            dst_port: self.guest,
            kind: TYPE_STREAM,
            op,
            flags,
            ..Header::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// `ACCEPT`: no connection of the guest to this port yet.
    Waiting(u32),
    /// `CONNECT`: the guest has not answered yet.
    Connecting,
    Open,
    /// The guest's side is gone; the client still gets what is buffered.
    Closing,
    /// Never became a connection.
    Failed(&'static str),
}

/// A client of the endpoint and its connection.
struct Link {
    phase: Phase,
    /// The connection the guest knows (`Connecting` and `Open`).
    key: Option<Key>,
    /// The other side's port for the `OK` line, once connected.
    greeting: Option<u32>,
    stream: Arc<dyn HostStream>,
    /// Wakes the two threads of the client after a change.
    changed: Arc<Condvar>,
    to_guest: VecDeque<u8>,
    to_host: VecDeque<u8>,
    /// What the client's end means for the guest: it sends nothing more
    /// (`SHUT_SEND`), or is gone (both flags).
    host_shut: u32,
    /// Shutdown flags sent to and received from the guest.
    shut_sent: u32,
    shut_got: u32,
    /// The guest's receive buffer, by its own account.
    peer_alloc: u32,
    peer_fwd: u32,
    /// Bytes sent to the guest, received from it, and passed on to the client.
    tx_cnt: u32,
    rx_cnt: u32,
    fwd_cnt: u32,
    /// `fwd_cnt` as the guest knows it.
    fwd_told: u32,
    credit_asked: bool,
    _slot: Arc<Slot>,
}

impl Link {
    /// Bytes the guest can take now.
    fn credit(&self) -> usize {
        self.peer_alloc.saturating_sub(self.tx_cnt.wrapping_sub(self.peer_fwd)) as usize
    }

    /// Tells the guest about freed buffer space before it runs out.
    fn credit_due(&self) -> bool {
        self.credit_asked || self.fwd_cnt.wrapping_sub(self.fwd_told) >= BUF_ALLOC / 4
    }

    /// Shutdown flags the guest should get now, once it has all data.
    fn shutdown_due(&self) -> u32 {
        if !self.to_guest.is_empty() {
            return 0;
        }
        self.host_shut & !self.shut_sent
    }

    /// The next packet of an open connection with at most `max` bytes.
    fn next_packet(&mut self, max: usize) -> Option<(Header, Vec<u8>)> {
        let key = self.key.filter(|_| self.phase == Phase::Open)?;
        let n = self.to_guest.len().min(self.credit()).min(max).min(MAX_PAYLOAD);
        let flags = self.shutdown_due();
        let mut data = Vec::new();
        let mut packet = if n > 0 {
            data.extend(self.to_guest.drain(..n));
            self.tx_cnt = self.tx_cnt.wrapping_add(n as u32);
            self.changed.notify_all(); // room for the reader
            key.packet(OP_RW, 0)
        } else if flags != 0 {
            self.shut_sent |= flags;
            key.packet(OP_SHUTDOWN, self.shut_sent)
        } else if self.credit_due() {
            key.packet(OP_CREDIT_UPDATE, 0)
        } else {
            return None;
        };
        packet.len = n as u32;
        self.stamp(&mut packet);
        Some((packet, data))
    }

    /// Every packet carries the state of our receive buffer.
    fn stamp(&mut self, packet: &mut Header) {
        packet.buf_alloc = BUF_ALLOC;
        packet.fwd_cnt = self.fwd_cnt;
        self.fwd_told = self.fwd_cnt;
        self.credit_asked = false;
    }

    /// The guest's side of the connection ended.
    fn detach(&mut self) {
        self.key = None;
        self.to_guest.clear();
        self.phase = match self.phase {
            Phase::Connecting => Phase::Failed("refused"),
            Phase::Open => Phase::Closing,
            other => other,
        };
        self.changed.notify_all();
    }
}

#[derive(Default)]
struct State {
    links: BTreeMap<u64, Link>,
    next_id: u64,
    next_port: u32,
    /// The link that was served last (they take turns).
    last_served: u64,
    /// Packets without data that go out first.
    replies: VecDeque<Header>,
    /// The guest must be told that its connections are gone.
    reset_event: bool,
}

impl State {
    fn reply(&mut self, packet: Header) {
        if self.replies.len() < MAX_REPLIES {
            self.replies.push_back(packet);
        }
    }

    fn find(&mut self, key: Key) -> Option<&mut Link> {
        self.links.values_mut().find(|l| l.key == Some(key))
    }

    /// Ends a connection from our side.
    fn abort(&mut self, key: Key) {
        // A request the guest has not seen yet needs no reset.
        let before = self.replies.len();
        self.replies.retain(|p| p.op != OP_REQUEST || (p.src_port, p.dst_port) != (key.host, key.guest));
        if self.replies.len() == before {
            self.reply(key.packet(OP_RST, 0));
        }
        if let Some(l) = self.find(key) {
            l.detach();
        }
    }

    /// The guest's driver started over: nothing of before exists for it.
    fn drop_guest(&mut self) {
        self.replies.clear();
        self.reset_event = false;
        for l in self.links.values_mut().filter(|l| l.key.is_some()) {
            l.detach();
        }
    }

    /// A packet from the guest; `data` is its payload.
    fn receive(&mut self, p: &Header, data: &[u8]) {
        if p.src_cid != GUEST_CID {
            return; // forged
        }
        if p.dst_cid != HOST_CID || p.kind != TYPE_STREAM {
            if p.op != OP_RST {
                self.reply(Header {
                    src_cid: p.dst_cid,
                    dst_cid: p.src_cid,
                    src_port: p.dst_port,
                    dst_port: p.src_port,
                    kind: p.kind,
                    op: OP_RST,
                    ..Header::default()
                });
            }
            return;
        }
        let key = Key { host: p.dst_port, guest: p.src_port };
        if p.op == OP_REQUEST {
            return self.request(key, p);
        }
        let Some(l) = self.find(key) else {
            if p.op != OP_RST {
                self.reply(key.packet(OP_RST, 0));
            }
            return;
        };
        (l.peer_alloc, l.peer_fwd) = (p.buf_alloc, p.fwd_cnt);
        let valid = match (p.op, l.phase) {
            (OP_RST, _) => {
                l.detach();
                return;
            }
            (OP_RESPONSE, Phase::Connecting) => {
                l.phase = Phase::Open;
                l.greeting = Some(key.host);
                true
            }
            (OP_RW, Phase::Open) => {
                // Bytes the writer has taken but not delivered count as well.
                let unread = l.rx_cnt.wrapping_sub(l.fwd_cnt) as usize;
                let fits = l.shut_got & SHUT_SEND == 0 && unread + data.len() <= BUF_ALLOC as usize;
                if fits {
                    l.rx_cnt = l.rx_cnt.wrapping_add(data.len() as u32);
                    l.to_host.extend(data);
                }
                fits
            }
            (OP_SHUTDOWN, Phase::Open) => {
                l.shut_got |= p.flags & (SHUT_RCV | SHUT_SEND);
                if l.shut_got & SHUT_RCV != 0 {
                    l.to_guest.clear();
                }
                // Both directions ended: confirmed with a reset.
                l.shut_got != SHUT_RCV | SHUT_SEND
            }
            (OP_CREDIT_UPDATE, Phase::Open) => true,
            (OP_CREDIT_REQUEST, Phase::Open) => {
                l.credit_asked = true;
                true
            }
            _ => false,
        };
        l.changed.notify_all();
        if !valid {
            self.abort(key);
        }
    }

    /// The guest connects to a port of the host.
    fn request(&mut self, key: Key, p: &Header) {
        if self.find(key).is_some() {
            return self.abort(key);
        }
        let Some(l) = self.links.values_mut().find(|l| l.phase == Phase::Waiting(key.host)) else {
            return self.reply(key.packet(OP_RST, 0));
        };
        l.phase = Phase::Open;
        l.key = Some(key);
        l.greeting = Some(key.guest);
        (l.peer_alloc, l.peer_fwd) = (p.buf_alloc, p.fwd_cnt);
        let mut response = key.packet(OP_RESPONSE, 0);
        l.stamp(&mut response);
        l.changed.notify_all();
        self.reply(response);
    }

    /// The next packet for the guest with at most `max` bytes of payload.
    fn next_packet(&mut self, max: usize) -> Option<(Header, Vec<u8>)> {
        if let Some(p) = self.replies.pop_front() {
            return Some((p, Vec::new()));
        }
        let last = self.last_served;
        let order: Vec<u64> =
            self.links.range(last + 1..).chain(self.links.range(..=last)).map(|(id, _)| *id).collect();
        for id in order {
            if let Some(packet) = self.links.get_mut(&id).and_then(|l| l.next_packet(max)) {
                self.last_served = id;
                return Some(packet);
            }
        }
        None
    }

    fn has_packets(&self) -> bool {
        !self.replies.is_empty()
            || self.links.values().any(|l| {
                l.phase == Phase::Open
                    && ((!l.to_guest.is_empty() && l.credit() > 0) || l.shutdown_due() != 0 || l.credit_due())
            })
    }
}

/// Counts the clients.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The host side: clients and their connections. It outlives a reboot of
/// the guest, so waiting clients stay.
#[derive(Default)]
pub struct Hub {
    state: Mutex<State>,
    clients: Arc<AtomicUsize>,
    transport: Mutex<Weak<Mutex<VirtioPci>>>,
}

impl Hub {
    /// Connects the clients with the device of a VM that is about to run.
    pub fn attach(&self, transport: &Arc<Mutex<VirtioPci>>) {
        *self.transport.lock().unwrap() = Arc::downgrade(transport);
        let mut t = transport.lock().unwrap();
        t.kick(Q_EVENT);
        t.kick(Q_RX);
    }

    /// The VM stopped.
    pub fn detach(&self) {
        *self.transport.lock().unwrap() = Weak::new();
        self.state().drop_guest();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Hands packets to the guest. Not with the state locked.
    fn kick(&self) {
        let transport = self.transport.lock().unwrap().upgrade();
        if let Some(t) = transport {
            t.lock().unwrap().kick(Q_RX);
        }
    }

    /// Serves a client of the endpoint on threads of its own.
    pub fn client(self: &Arc<Self>, stream: Arc<dyn HostStream>) {
        self.clients.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(Slot(self.clients.clone()));
        if self.clients.load(Ordering::Relaxed) > MAX_CLIENTS {
            eprintln!("vsock: more than {MAX_CLIENTS} clients");
            return stream.close();
        }
        let hub = self.clone();
        let spawned = std::thread::Builder::new().name("vsock-read".into()).spawn(move || {
            if let Err(e) = hub.serve(&stream, slot) {
                let _ = write_all(&*stream, format!("ERR {e}\n").as_bytes());
                stream.close();
            }
        });
        if let Err(e) = spawned {
            eprintln!("vsock: {e}");
        }
    }

    /// Reads the first line and then the client's data.
    fn serve(self: &Arc<Self>, stream: &Arc<dyn HostStream>, slot: Arc<Slot>) -> Result<(), &'static str> {
        let (line, rest) = read_line(&**stream).ok_or("no command")?;
        let (command, port) = parse_command(&line).ok_or("use CONNECT <port> or ACCEPT <port>")?;
        let id = self.add(command, port, stream.clone(), slot);
        let hub = self.clone();
        let spawned =
            std::thread::Builder::new().name("vsock-write".into()).spawn(move || hub.write_loop(id));
        if spawned.is_err() {
            self.finish(id);
            return Err("no thread");
        }
        if command == Command::Connect {
            self.kick();
            self.await_answer(id);
        }
        self.read_loop(id, &**stream, rest);
        Ok(())
    }

    fn add(&self, command: Command, port: u32, stream: Arc<dyn HostStream>, slot: Arc<Slot>) -> u64 {
        let mut st = self.state();
        st.next_id += 1;
        let id = st.next_id;
        let (phase, key) = match command {
            Command::Accept => (Phase::Waiting(port), None),
            Command::Connect => {
                let host = loop {
                    let host = FIRST_HOST_PORT | (st.next_port & (FIRST_HOST_PORT - 1));
                    st.next_port = st.next_port.wrapping_add(1);
                    if st.find(Key { host, guest: port }).is_none() {
                        break host;
                    }
                };
                (Phase::Connecting, Some(Key { host, guest: port }))
            }
        };
        let mut link = Link {
            phase,
            key,
            greeting: None,
            stream,
            changed: Arc::default(),
            to_guest: VecDeque::new(),
            to_host: VecDeque::new(),
            host_shut: 0,
            shut_sent: 0,
            shut_got: 0,
            peer_alloc: 0,
            peer_fwd: 0,
            tx_cnt: 0,
            rx_cnt: 0,
            fwd_cnt: 0,
            fwd_told: 0,
            credit_asked: false,
            _slot: slot,
        };
        if let Some(key) = key {
            let mut request = key.packet(OP_REQUEST, 0);
            link.stamp(&mut request);
            st.reply(request);
        }
        st.links.insert(id, link);
        id
    }

    /// Waits until the guest answered a connection request, or gives up.
    fn await_answer(&self, id: u64) {
        let st = self.state();
        let Some(changed) = st.links.get(&id).map(|l| l.changed.clone()) else { return };
        let connecting = |st: &mut State| st.links.get(&id).is_some_and(|l| l.phase == Phase::Connecting);
        let (mut st, timeout) = changed.wait_timeout_while(st, CONNECT_TIMEOUT, connecting).unwrap();
        if timeout.timed_out() {
            let key = st.links.get_mut(&id).and_then(|l| {
                l.phase = Phase::Failed("the guest does not answer");
                l.key
            });
            if let Some(key) = key {
                st.abort(key);
            }
            drop(st);
            self.kick();
        }
    }

    /// Client to guest, until either side ends.
    fn read_loop(&self, id: u64, stream: &dyn HostStream, mut data: Vec<u8>) {
        let mut buf = vec![0u8; 32 * 1024];
        let host_shut = loop {
            if !data.is_empty() && !self.queue_for_guest(id, &data) {
                return;
            }
            data.clear();
            match stream.read(&mut buf) {
                Ok(0) => break SHUT_SEND,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(_) => break SHUT_SEND | SHUT_RCV,
            }
        };
        if let Some(l) = self.state().links.get_mut(&id) {
            l.host_shut = host_shut;
            if matches!(l.phase, Phase::Waiting(_)) {
                l.phase = Phase::Failed("closed"); // nobody waits any more
            }
            l.changed.notify_all();
        }
        self.kick();
    }

    /// Waits for room and queues `data`; false if the connection is over.
    fn queue_for_guest(&self, id: u64, data: &[u8]) -> bool {
        let mut st = self.state();
        loop {
            let Some(l) = st.links.get_mut(&id) else { return false };
            match l.phase {
                Phase::Closing | Phase::Failed(_) => return false,
                // The guest does not want it.
                Phase::Open if l.shut_got & SHUT_RCV != 0 => return true,
                Phase::Open if l.to_guest.len() < TO_GUEST => {
                    l.to_guest.extend(data);
                    drop(st);
                    self.kick();
                    return true;
                }
                _ => {}
            }
            let changed = l.changed.clone();
            st = changed.wait(st).unwrap();
        }
    }

    /// Guest to client; also the answer to the first line and the end of the
    /// client.
    fn write_loop(&self, id: u64) {
        let mut finished = false;
        let mut st = self.state();
        loop {
            let Some(l) = st.links.get_mut(&id) else { return };
            let stream = l.stream.clone();
            let written = if let Phase::Failed(reason) = l.phase {
                drop(st);
                let _ = write_all(&*stream, format!("ERR {reason}\n").as_bytes());
                break;
            } else if let Some(port) = l.greeting.take() {
                drop(st);
                write_all(&*stream, format!("OK {port}\n").as_bytes())
            } else if !l.to_host.is_empty() {
                let n = l.to_host.len().min(MAX_PAYLOAD);
                let data: Vec<u8> = l.to_host.drain(..n).collect();
                drop(st);
                let written = write_all(&*stream, &data);
                self.delivered(id, n);
                written
            } else if l.phase == Phase::Closing {
                drop(st);
                break;
            } else if l.shut_got & SHUT_SEND != 0 && !finished {
                finished = true;
                drop(st);
                stream.finish_writing();
                Ok(())
            } else {
                let changed = l.changed.clone();
                st = changed.wait(st).unwrap();
                continue;
            };
            if written.is_err() {
                break; // the client is gone
            }
            st = self.state();
        }
        self.finish(id);
    }

    /// The client took `n` bytes: the guest may send as many more.
    fn delivered(&self, id: u64, n: usize) {
        let due = self.state().links.get_mut(&id).is_some_and(|l| {
            l.fwd_cnt = l.fwd_cnt.wrapping_add(n as u32);
            l.phase == Phase::Open && l.credit_due()
        });
        if due {
            self.kick();
        }
    }

    /// Forgets a client; the guest hears of it if it still is connected.
    fn finish(&self, id: u64) {
        let mut st = self.state();
        if let Some(key) = st.links.get(&id).and_then(|l| l.key) {
            st.abort(key);
        }
        let link = st.links.remove(&id);
        drop(st);
        if let Some(l) = link {
            l.changed.notify_all();
            l.stream.close();
        }
        self.kick();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Connect,
    Accept,
}

fn parse_command(line: &str) -> Option<(Command, u32)> {
    let (command, port) = line.trim_end_matches('\r').split_once(' ')?;
    let command = match command {
        "CONNECT" => Command::Connect,
        "ACCEPT" => Command::Accept,
        _ => return None,
    };
    // u32::MAX is VMADDR_PORT_ANY, not a port.
    let port = port.parse().ok().filter(|p| *p != u32::MAX)?;
    // From there on our side of CONNECT has its ports.
    (command == Command::Connect || port < FIRST_HOST_PORT).then_some((command, port))
}

/// The first line of a client and what came after it.
fn read_line(stream: &dyn HostStream) -> Option<(String, Vec<u8>)> {
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        if let Some(end) = got.iter().position(|&b| b == b'\n') {
            let rest = got.split_off(end + 1);
            got.pop();
            return Some((String::from_utf8(got).ok()?, rest));
        }
        if got.len() > MAX_LINE {
            return None;
        }
        match stream.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    }
}

fn write_all(stream: &dyn HostStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match stream.write(data)? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            n => data = &data[n..],
        }
    }
    Ok(())
}

/// The device the guest sees.
pub struct Vsock {
    hub: Arc<Hub>,
}

impl Vsock {
    pub fn new(hub: Arc<Hub>) -> Self {
        Vsock { hub }
    }

    /// Packets of the guest.
    fn transmit(&self, q: &mut Virtqueue, mem: &GuestMemory) -> bool {
        let mut used = false;
        for _ in 0..q.size {
            let Some(chain) = q.pop(mem) else { break };
            if let Some((header, data)) = read_packet(&chain, mem) {
                self.hub.state().receive(&header, &data);
            }
            q.push_used(mem, chain.head, 0);
            used = true;
        }
        used
    }

    /// Packets for the guest, as far as it has buffers.
    fn deliver(&self, q: &mut Virtqueue, mem: &GuestMemory) -> bool {
        let mut st = self.hub.state();
        let mut used = false;
        for _ in 0..q.size {
            if !st.has_packets() {
                break;
            }
            let Some(chain) = q.pop(mem) else { break };
            let mut written = 0;
            // A buffer without room for a header goes back empty.
            if let Some(max) = chain.writable_len().checked_sub(HEADER).filter(|m| *m > 0) {
                if let Some((header, data)) = st.next_packet(max) {
                    let mut packet = header.bytes().to_vec();
                    packet.extend_from_slice(&data);
                    written = chain.write_all(mem, &packet);
                }
            }
            q.push_used(mem, chain.head, written as u32);
            used = true;
        }
        used
    }

    /// Tells the guest after a restore that its connections are gone.
    fn event(&self, q: &mut Virtqueue, mem: &GuestMemory) -> bool {
        let mut st = self.hub.state();
        if !st.reset_event {
            return false;
        }
        let Some(chain) = q.pop(mem) else { return false };
        let written = chain.write_all(mem, &EVENT_TRANSPORT_RESET.to_le_bytes());
        st.reset_event = false;
        q.push_used(mem, chain.head, written as u32);
        true
    }
}

/// Header and payload of a packet, wherever the guest split it. `None` if it
/// is malformed; nothing beyond the largest packet is read.
fn read_packet(chain: &Chain, mem: &GuestMemory) -> Option<(Header, Vec<u8>)> {
    let mut bytes = Vec::new();
    for d in chain.descs.iter().filter(|d| !d.write) {
        let start = bytes.len();
        let n = (d.len as usize).min(HEADER + MAX_PAYLOAD - start);
        bytes.resize(start + n, 0);
        mem.read(d.addr, &mut bytes[start..]).ok()?;
    }
    let header = Header::parse(bytes.get(..HEADER)?.try_into().ok()?);
    let mut data = bytes.split_off(HEADER);
    // Only data packets have a payload.
    let len = if header.op == OP_RW { header.len as usize } else { 0 };
    if len > data.len() {
        return None;
    }
    data.truncate(len);
    Some((header, data))
}

impl VirtioDevice for Vsock {
    fn device_type(&self) -> u16 {
        19
    }

    fn pci_class(&self) -> u32 {
        0x07_80_00 // other communication controller
    }

    fn features(&self) -> u64 {
        0 // streams only
    }

    fn num_queues(&self) -> usize {
        3
    }

    fn queue_max_size(&self) -> u16 {
        QUEUE_SIZE
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cid = GUEST_CID.to_le_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            *b = cid.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let Some(q) = queues.get_mut(queue) else { return false };
        match queue {
            Q_RX => self.deliver(q, mem),
            Q_TX => self.transmit(q, mem),
            Q_EVENT => self.event(q, mem),
            _ => false,
        }
    }

    /// Packets of the guest are answered, and give credit for more data.
    fn follow_up(&self, queue: usize) -> Option<usize> {
        (queue == Q_TX).then_some(Q_RX)
    }

    fn reset(&mut self) {
        self.hub.state().drop_guest();
    }

    /// The clients of the endpoint cannot be saved, so a restored guest
    /// starts without connections (its listening sockets stay).
    fn save_state(&self) -> Option<Value> {
        Some(json!({ "cid": GUEST_CID }))
    }

    fn restore_state(&mut self, _state: &Value) -> Result<()> {
        let mut st = self.hub.state();
        st.drop_guest();
        st.reset_event = true;
        Ok(())
    }
}

#[cfg(test)]
#[path = "vsock_tests.rs"]
mod tests;
