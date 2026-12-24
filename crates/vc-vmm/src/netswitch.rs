//! Named VM-to-VM networks without Npcap or a TAP driver: `internal`
//! (guests only) and `host-only` (guests plus the host).
//!
//! ```text
//!  VMM A ──┐                          ┌── VMM B
//!   link   │ UDP datagrams on         │  link
//!          ├─ 127.0.0.1 ─ switch ─────┤
//!  VMM C ──┘   (one per network)      └── …
//! ```
//!
//! **Transport.** Every network has one *switch*: a learning Ethernet switch
//! behind a UDP socket on the loopback interface. VMMs are *links*: they send
//! the guest's frames to the switch and get the frames for their guest back.
//! The switch runs in a small process of its own (`virtualcraft-vmm
//! --net-switch <network>`) that the first VM on the network starts and that
//! ends 30 s after the last VM left, so the network survives any single VM
//! quitting or crashing. Why UDP on loopback: it is the same on Windows and
//! Linux, needs no rights, no driver and no files, one datagram carries one
//! frame (no framing, no head-of-line blocking), and a crashed peer leaves
//! nothing behind that would have to be cleaned up. Shared memory would be
//! faster but needs per-OS code, a lock-free ring protocol and liveness
//! detection of its own; a TCP mesh would add framing and connection state.
//!
//! **Finding the switch.** The switch port comes from a hash of the network
//! name: eight candidate ports in 20000–29999 (below the ephemeral ranges of
//! Windows and Linux). A link sends HELLO to all candidates; the switch
//! answers WELCOME with the network's name, so a foreign program or another
//! network on a candidate port is skipped. Without an answer the link starts
//! a switch, which binds the first candidate it can – binding is the
//! election: of two switches started at once only one gets the port, the
//! other finds it answering and exits. Links send HELLO every second; the
//! switch forgets links that were silent for 5 s, links look for a new
//! switch when theirs was silent for 3 s (and start one if needed).
//!
//! **Host-only.** The host has no interface in the network (that would need
//! a TAP/Npcap driver). Instead:
//! * the switch answers DHCP in the network's own subnet
//!   `192.168.N.0/24` (N = 100–199 from the name hash; host .1, guests
//!   .10–.250, leases by MAC address, no router and no DNS so guests do not
//!   send their internet traffic there);
//! * every VMM terminates the guest's traffic to the host address `.1`
//!   locally with the user-mode stack of the NAT network (`nat.rs`):
//!   connections to `192.168.N.1:port` reach the host's `127.0.0.1:port`,
//!   and the VM's port forwards (`127.0.0.1:host` → guest) work as with NAT.
//!   All VMMs answer as `.1` with the same MAC address, each only to its own
//!   guest, so this never crosses the switch.
//!
//! Trade-off: host programs cannot address a guest's IP directly (there is
//! no host route into the subnet); they reach guests through the forwarded
//! ports on 127.0.0.1, and guests reach host services at `.1`. In exchange
//! nothing is installed on the host and no admin rights are needed.

use std::collections::HashMap;
use std::hash::Hash;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::nat::{self, FrameSink, Lan, NatConfig};

/// MAC address of the host's end of a host-only network (locally administered).
pub const HOST_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0xFE, 0x00, 0x01];
const MAGIC: [u8; 4] = *b"VCSW";
const VERSION: u8 = 1;
const HEADER: usize = 14;
const KIND_HELLO: u8 = 1;
const KIND_WELCOME: u8 = 2;
const KIND_FRAME: u8 = 3;
const KIND_BYE: u8 = 4;
const CANDIDATES: usize = 8;
const PORT_BASE: u16 = 20000;
const PORT_SPAN: u64 = 10000;
/// The switch forgets a link after this long without a HELLO or frame.
const LINK_TIMEOUT: Duration = Duration::from_secs(5);
/// A link looks for a new switch after this long without a WELCOME.
const SWITCH_TIMEOUT: Duration = Duration::from_secs(3);
const HELLO_INTERVAL: Duration = Duration::from_secs(1);
/// The switch ends this long after its last link left.
const IDLE_EXIT: Duration = Duration::from_secs(30);
const MAC_AGE: Duration = Duration::from_secs(300);
const LEASE_SECS: u32 = 3600;
const FIRST_GUEST: u8 = 10;
const LAST_GUEST: u8 = 250;

/// Identity of a named network. Internal and host-only networks of the
/// same name are different networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetId {
    pub name: String,
    pub host_only: bool,
}

impl NetId {
    pub fn new(name: &str, host_only: bool) -> Self {
        NetId { name: name.trim().to_string(), host_only }
    }

    /// `internal:<name>` or `host-only:<name>` (the switch's argument).
    pub fn key(&self) -> String {
        format!("{}:{}", if self.host_only { "host-only" } else { "internal" }, self.name)
    }

    pub fn from_key(key: &str) -> Option<Self> {
        let (kind, name) = key.split_once(':')?;
        let host_only = match kind {
            "host-only" => true,
            "internal" => false,
            _ => return None,
        };
        (!name.trim().is_empty()).then(|| NetId::new(name, host_only))
    }

    fn hash(&self) -> u64 {
        fnv1a(self.key().as_bytes())
    }

    /// First three octets of the host-only subnet (`192.168.N.0/24`).
    pub fn subnet(&self) -> [u8; 3] {
        vc_core::config::Network::host_only_subnet(&self.name)
    }

    /// The host's address in a host-only network.
    pub fn host_ip(&self) -> [u8; 4] {
        let s = self.subnet();
        [s[0], s[1], s[2], 1]
    }

    fn candidate_ports(&self) -> [u16; CANDIDATES] {
        let key = self.key();
        std::array::from_fn(|i| {
            let mut b = key.clone().into_bytes();
            b.push(i as u8);
            PORT_BASE + (fnv1a(&b) % PORT_SPAN) as u16
        })
    }

    fn candidate_addrs(&self) -> [SocketAddr; CANDIDATES] {
        self.candidate_ports().map(|p| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, p)))
    }
}

/// `VC_TRACE_NET` logs the switch a link uses and the frames it carries (stderr).
fn trace() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VC_TRACE_NET").is_some())
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

// ---------------------------------------------------------------------------
// Wire format: MAGIC, VERSION, kind, network hash (u64 LE), payload
// HELLO   link -> switch: key length (u8), key, guest MAC, guest IPv4 (0: unknown)
// WELCOME switch -> link: key length (u8), key
// FRAME   both ways:      Ethernet frame
// BYE     link -> switch: –
// ---------------------------------------------------------------------------

fn message(net_hash: u64, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER + payload.len());
    m.extend_from_slice(&MAGIC);
    m.push(VERSION);
    m.push(kind);
    m.extend_from_slice(&net_hash.to_le_bytes());
    m.extend_from_slice(payload);
    m
}

fn parse(net_hash: u64, msg: &[u8]) -> Option<(u8, &[u8])> {
    if msg.len() < HEADER || msg[0..4] != MAGIC || msg[4] != VERSION || msg[6..14] != net_hash.to_le_bytes() {
        return None;
    }
    Some((msg[5], &msg[HEADER..]))
}

fn with_key(key: &str, rest: &[u8]) -> Vec<u8> {
    let k = &key.as_bytes()[..key.len().min(255)];
    let mut p = vec![k.len() as u8];
    p.extend_from_slice(k);
    p.extend_from_slice(rest);
    p
}

/// Splits a payload that starts with a key; `None` if it is not `key`.
fn strip_key<'a>(key: &str, payload: &'a [u8]) -> Option<&'a [u8]> {
    let n = *payload.first()? as usize;
    let k = payload.get(1..1 + n)?;
    (k == &key.as_bytes()[..key.len().min(255)]).then(|| &payload[1 + n..])
}

// ---------------------------------------------------------------------------
// Learning switch (pure logic, generic over the port type for tests)
// ---------------------------------------------------------------------------

/// An Ethernet learning switch: ports join and leave, source MACs are
/// learned, broadcast/multicast and unknown unicast are flooded.
pub struct Switch<P> {
    ports: HashMap<P, Instant>,
    macs: HashMap<[u8; 6], (P, Instant)>,
    /// Host-only: the switch's DHCP server.
    dhcp: Option<Dhcp>,
}

impl<P: Copy + Eq + Hash> Switch<P> {
    pub fn new(dhcp: Option<Dhcp>) -> Self {
        Switch { ports: HashMap::new(), macs: HashMap::new(), dhcp }
    }

    /// Adds or refreshes a port; true if it is new.
    pub fn join(&mut self, port: P, now: Instant) -> bool {
        self.ports.insert(port, now).is_none()
    }

    pub fn leave(&mut self, port: P) {
        self.ports.remove(&port);
        self.macs.retain(|_, (p, _)| *p != port);
    }

    /// Removes ports that were silent too long; returns them.
    pub fn expire(&mut self, now: Instant) -> Vec<P> {
        let gone: Vec<P> =
            self.ports.iter().filter(|(_, t)| now.duration_since(**t) > LINK_TIMEOUT).map(|(p, _)| *p).collect();
        for p in &gone {
            self.leave(*p);
        }
        self.macs.retain(|_, (_, t)| now.duration_since(*t) <= MAC_AGE);
        gone
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    pub fn ports(&self) -> usize {
        self.ports.len()
    }

    /// A link reported the address its guest uses (keeps leases across
    /// switch restarts).
    pub fn claim(&mut self, mac: [u8; 6], ip: [u8; 4]) {
        if let Some(d) = &mut self.dhcp {
            d.claim(mac, ip);
        }
    }

    /// Switches one frame that arrived on `from`; returns where it goes.
    pub fn frame(&mut self, from: P, frame: &[u8], now: Instant) -> Vec<(P, Vec<u8>)> {
        if frame.len() < 14 {
            return Vec::new();
        }
        self.ports.insert(from, now);
        let dst: [u8; 6] = frame[0..6].try_into().unwrap();
        let src: [u8; 6] = frame[6..12].try_into().unwrap();
        if src[0] & 1 == 0 && src != HOST_MAC {
            self.macs.insert(src, (from, now));
        }
        if let Some(d) = &mut self.dhcp {
            if is_dhcp_request(frame) {
                // The network's own DHCP server answers; requests are not flooded.
                return d.handle(frame).map(|r| vec![(from, r)]).unwrap_or_default();
            }
        }
        if dst[0] & 1 == 0 {
            if let Some((port, _)) = self.macs.get(&dst) {
                return if *port == from { Vec::new() } else { vec![(*port, frame.to_vec())] };
            }
        }
        self.ports.keys().filter(|p| **p != from).map(|p| (*p, frame.to_vec())).collect()
    }
}

// ---------------------------------------------------------------------------
// DHCP server of host-only networks
// ---------------------------------------------------------------------------

/// Hands out `subnet.10`–`subnet.250` by MAC address; the server is `subnet.1`.
pub struct Dhcp {
    subnet: [u8; 3],
    leases: HashMap<[u8; 6], u8>,
}

/// Parsed fields of a DHCP request.
struct DhcpRequest {
    msg_type: u8,
    xid: [u8; 4],
    flags: [u8; 2],
    chaddr: [u8; 6],
    ciaddr: [u8; 4],
    requested: Option<[u8; 4]>,
    server: Option<[u8; 4]>,
}

fn udp_payload(frame: &[u8]) -> Option<(u16, u16, &[u8])> {
    if frame.len() < 14 + 20 + 8 || frame[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &frame[14..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ip[9] != 17 || ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    Some((sport, dport, &udp[8..]))
}

fn is_dhcp_request(frame: &[u8]) -> bool {
    matches!(udp_payload(frame), Some((_, 67, _)))
}

fn parse_bootp(payload: &[u8], op: u8) -> Option<DhcpRequest> {
    if payload.len() < 240 || payload[0] != op || payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut req = DhcpRequest {
        msg_type: 0,
        xid: payload[4..8].try_into().unwrap(),
        flags: payload[10..12].try_into().unwrap(),
        ciaddr: payload[12..16].try_into().unwrap(),
        chaddr: payload[28..34].try_into().unwrap(),
        requested: None,
        server: None,
    };
    let mut i = 240;
    while i < payload.len() && payload[i] != 255 {
        if payload[i] == 0 {
            i += 1;
            continue;
        }
        let len = *payload.get(i + 1)? as usize;
        let val = payload.get(i + 2..i + 2 + len)?;
        match (payload[i], len) {
            (53, 1) => req.msg_type = val[0],
            (50, 4) => req.requested = Some(val.try_into().unwrap()),
            (54, 4) => req.server = Some(val.try_into().unwrap()),
            _ => {}
        }
        i += 2 + len;
    }
    Some(req)
}

/// Address handed to the guest in a DHCP ACK (seen by the link of that guest).
fn dhcp_ack_for(frame: &[u8], mac: [u8; 6]) -> Option<[u8; 4]> {
    let (67, 68, payload) = udp_payload(frame)? else { return None };
    let ack = parse_bootp(payload, 2)?;
    (ack.msg_type == 5 && ack.chaddr == mac).then(|| payload[16..20].try_into().unwrap())
}

impl Dhcp {
    pub fn new(subnet: [u8; 3]) -> Self {
        Dhcp { subnet, leases: HashMap::new() }
    }

    fn server(&self) -> [u8; 4] {
        [self.subnet[0], self.subnet[1], self.subnet[2], 1]
    }

    fn in_pool(&self, ip: [u8; 4]) -> Option<u8> {
        (ip[0..3] == self.subnet && (FIRST_GUEST..=LAST_GUEST).contains(&ip[3])).then_some(ip[3])
    }

    fn owner(&self, host: u8) -> Option<[u8; 6]> {
        self.leases.iter().find(|(_, h)| **h == host).map(|(m, _)| *m)
    }

    fn claim(&mut self, mac: [u8; 6], ip: [u8; 4]) {
        if let Some(h) = self.in_pool(ip) {
            if self.owner(h).is_none_or(|m| m == mac) {
                self.leases.insert(mac, h);
            }
        }
    }

    /// Lease of `mac`, or a free address: preferably one derived from the
    /// MAC (stable across switch restarts), else the lowest free one.
    fn pick(&mut self, mac: [u8; 6]) -> Option<u8> {
        if let Some(h) = self.leases.get(&mac) {
            return Some(*h);
        }
        let span = (LAST_GUEST - FIRST_GUEST) as u64 + 1;
        let preferred = FIRST_GUEST + (fnv1a(&mac) % span) as u8;
        let host = std::iter::once(preferred)
            .chain(FIRST_GUEST..=LAST_GUEST)
            .find(|h| self.owner(*h).is_none())?;
        self.leases.insert(mac, host);
        Some(host)
    }

    /// Answers a DHCP request frame; `None` if there is nothing to answer.
    pub fn handle(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let (_, _, payload) = udp_payload(frame)?;
        let req = parse_bootp(payload, 1)?;
        let mac = req.chaddr;
        let (reply_type, host) = match req.msg_type {
            1 => (2, self.pick(mac)?), // DISCOVER -> OFFER
            3 => {
                if req.server.is_some_and(|s| s != self.server()) {
                    return None; // the client chose another server
                }
                let wanted = req.requested.unwrap_or(req.ciaddr);
                match self.in_pool(wanted) {
                    Some(h) if self.owner(h).is_none_or(|m| m == mac) => {
                        self.leases.retain(|m, _| *m != mac);
                        self.leases.insert(mac, h);
                        (5, h) // ACK
                    }
                    _ => (6, 0), // NAK
                }
            }
            4 | 7 => {
                // DECLINE / RELEASE
                self.leases.remove(&mac);
                return None;
            }
            _ => return None,
        };
        let server = self.server();
        let mut r = vec![0u8; 240];
        r[0] = 2; // BOOTREPLY
        r[1] = 1;
        r[2] = 6;
        r[4..8].copy_from_slice(&req.xid);
        r[10..12].copy_from_slice(&req.flags);
        if reply_type != 6 {
            r[16..20].copy_from_slice(&[self.subnet[0], self.subnet[1], self.subnet[2], host]); // yiaddr
            r[20..24].copy_from_slice(&server); // siaddr
        }
        r[28..34].copy_from_slice(&mac);
        r[236..240].copy_from_slice(&[99, 130, 83, 99]);
        r.extend_from_slice(&[53, 1, reply_type]);
        r.extend_from_slice(&[54, 4]);
        r.extend_from_slice(&server);
        if reply_type != 6 {
            r.extend_from_slice(&[51, 4]);
            r.extend_from_slice(&LEASE_SECS.to_be_bytes());
            r.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
            r.extend_from_slice(&[28, 4, self.subnet[0], self.subnet[1], self.subnet[2], 255]);
        }
        r.push(255);
        Some(nat::udp_frame_from(HOST_MAC, [0xFF; 6], server, [255; 4], 67, 68, &r))
    }
}

// ---------------------------------------------------------------------------
// Switch process
// ---------------------------------------------------------------------------

/// Sends HELLO to `addr` and waits briefly for this network's WELCOME.
fn probe(net: &NetId, addr: SocketAddr) -> bool {
    let Ok(s) = UdpSocket::bind("127.0.0.1:0") else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
    let hash = net.hash();
    let hello = message(hash, KIND_HELLO, &with_key(&net.key(), &[0; 10]));
    let deadline = Instant::now() + Duration::from_millis(400);
    let mut buf = [0u8; 512];
    while Instant::now() < deadline {
        let _ = s.send_to(&hello, addr);
        if let Ok((n, from)) = s.recv_from(&mut buf) {
            if from == addr {
                if let Some((KIND_WELCOME, p)) = parse(hash, &buf[..n]) {
                    if strip_key(&net.key(), p).is_some() {
                        // Say goodbye so the switch does not count us as a link.
                        let _ = s.send_to(&message(hash, KIND_BYE, &[]), addr);
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Runs the switch of a network (`virtualcraft-vmm --net-switch <key>`).
/// Returns at once if another switch already serves it, else when the
/// network has been empty for 30 s.
pub fn run_switch(key: &str) -> Result<()> {
    let net = NetId::from_key(key).with_context(|| format!("invalid network {key:?} (internal:<name> or host-only:<name>)"))?;
    for addr in net.candidate_addrs() {
        match UdpSocket::bind(addr) {
            Ok(sock) => {
                serve(&net, sock);
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                if probe(&net, addr) {
                    return Ok(()); // someone else is the switch
                }
            }
            Err(_) => {} // e.g. an excluded port range on Windows
        }
    }
    anyhow::bail!("no free port for the switch of network {:?}", net.name)
}

fn serve(net: &NetId, sock: UdpSocket) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let hash = net.hash();
    let key = net.key();
    let welcome = message(hash, KIND_WELCOME, &with_key(&key, &[]));
    let mut sw: Switch<SocketAddr> = Switch::new(net.host_only.then(|| Dhcp::new(net.subnet())));
    let mut empty_since = Some(Instant::now());
    let mut last_expire = Instant::now();
    let mut buf = vec![0u8; 65536];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let now = Instant::now();
                match parse(hash, &buf[..n]) {
                    Some((KIND_HELLO, p)) => {
                        if let Some(rest) = strip_key(&key, p) {
                            sw.join(from, now);
                            if rest.len() >= 10 {
                                let mac: [u8; 6] = rest[0..6].try_into().unwrap();
                                let ip: [u8; 4] = rest[6..10].try_into().unwrap();
                                if ip != [0; 4] {
                                    sw.claim(mac, ip);
                                }
                            }
                            let _ = sock.send_to(&welcome, from);
                        }
                    }
                    Some((KIND_FRAME, frame)) => {
                        for (to, f) in sw.frame(from, frame, now) {
                            let _ = sock.send_to(&message(hash, KIND_FRAME, &f), to);
                        }
                    }
                    Some((KIND_BYE, _)) => sw.leave(from),
                    _ => {}
                }
            }
            // Timeouts, and on Windows ECONNRESET after a send to a link that is gone.
            Err(_) => {}
        }
        let now = Instant::now();
        if now.duration_since(last_expire) >= Duration::from_millis(500) {
            last_expire = now;
            sw.expire(now);
        }
        if sw.is_empty() {
            let since = *empty_since.get_or_insert(now);
            if now.duration_since(since) > IDLE_EXIT {
                return;
            }
        } else {
            empty_since = None;
        }
    }
}

/// Starts the switch of `net`: as `virtualcraft-vmm --net-switch` process
/// if that program can be found (the network then outlives this VM), else
/// as a thread of this process.
fn start_switch(net: &NetId) {
    if crate::sandbox::start_switch() {
        return;
    }
    if let Some(vmm) = switch_program() {
        let mut cmd = std::process::Command::new(vmm);
        cmd.arg("--net-switch")
            .arg(net.key())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        }
        if cmd.spawn().is_ok() {
            return;
        }
    }
    let key = net.key();
    let _ = std::thread::Builder::new().name("net-switch".into()).spawn(move || {
        let _ = run_switch(&key);
    });
}

fn switch_program() -> Option<std::path::PathBuf> {
    let name = format!("{}{}", crate::backend::VMM_BINARY, std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().ok()?;
    if exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case(name.as_str())) {
        return Some(exe);
    }
    if let Some(p) = std::env::var_os("VIRTUALCRAFT_VMM").map(std::path::PathBuf::from) {
        return p.is_file().then_some(p);
    }
    let sibling = exe.parent()?.join(name);
    sibling.is_file().then_some(sibling)
}

// ---------------------------------------------------------------------------
// Link (the VMM's end)
// ---------------------------------------------------------------------------

pub struct LinkConfig {
    pub net: NetId,
    pub mac: [u8; 6],
    /// Host-only: port forwards (host port on 127.0.0.1 -> guest port).
    pub tcp_forwards: Vec<(u16, u16)>,
    pub udp_forwards: Vec<(u16, u16)>,
    pub stats: Option<Arc<crate::stats::Stats>>,
}

struct LinkShared {
    net: NetId,
    candidates: [SocketAddr; CANDIDATES],
    /// Current switch and when it last answered.
    switch: Mutex<Option<(SocketAddr, Instant)>>,
    guest_ip: Arc<AtomicU32>,
    stop: AtomicBool,
}

impl LinkShared {
    fn candidate_index(&self, a: SocketAddr) -> Option<usize> {
        self.candidates.iter().position(|c| *c == a)
    }
}

/// Connects the NIC to the named network. The thread ends when
/// `from_guest` closes (the VM went away).
pub fn spawn(cfg: LinkConfig, from_guest: Receiver<Vec<u8>>, to_guest: FrameSink) -> Result<JoinHandle<()>> {
    let sock = UdpSocket::bind("127.0.0.1:0").context("bind the network link socket")?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    let to_guest = Arc::new(Mutex::new(to_guest));
    let shared = Arc::new(LinkShared {
        candidates: cfg.net.candidate_addrs(),
        net: cfg.net.clone(),
        switch: Mutex::new(None),
        guest_ip: Arc::new(AtomicU32::new(0)),
        stop: AtomicBool::new(false),
    });

    // Host-only: the host's end (.1) is this VMM's own user-mode stack.
    let local = if cfg.net.host_only {
        let (tx, rx) = mpsc::channel();
        let sink = to_guest.clone();
        nat::spawn(
            NatConfig {
                tcp_forwards: cfg.tcp_forwards.clone(),
                udp_forwards: cfg.udp_forwards.clone(),
                stats: None,
                lan: Lan {
                    gateway: cfg.net.host_ip(),
                    gateway_mac: HOST_MAC,
                    dns: None,
                    dhcp: false,
                    internet: false,
                    guest: shared.guest_ip.clone(),
                },
            },
            rx,
            Box::new(move |f| (sink.lock().unwrap())(f)),
        )
        .context("start the host side of the network – forwarding port already in use?")?;
        Some(tx)
    } else {
        None
    };

    let rx_sock = sock.try_clone()?;
    let rx_shared = shared.clone();
    let mac = cfg.mac;
    let receiver = std::thread::Builder::new()
        .name("net-link-rx".into())
        .spawn(move || link_receive(rx_sock, rx_shared, mac, to_guest))?;

    Ok(std::thread::Builder::new().name("net-link".into()).spawn(move || {
        link_transmit(sock, &shared, &cfg, from_guest, local);
        shared.stop.store(true, Ordering::Relaxed);
        let _ = receiver.join();
    })?)
}

fn link_receive(sock: UdpSocket, shared: Arc<LinkShared>, mac: [u8; 6], to_guest: Arc<Mutex<FrameSink>>) {
    let hash = shared.net.hash();
    let key = shared.net.key();
    let mut buf = vec![0u8; 65536];
    while !shared.stop.load(Ordering::Relaxed) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        match parse(hash, &buf[..n]) {
            Some((KIND_WELCOME, p)) if strip_key(&key, p).is_some() => {
                let Some(idx) = shared.candidate_index(from) else { continue };
                let mut sw = shared.switch.lock().unwrap();
                // Two switches (a rare start race): everyone settles on the
                // lower candidate, the other one runs empty and ends.
                let better = match *sw {
                    None => true,
                    Some((cur, t)) => {
                        cur == from
                            || t.elapsed() > SWITCH_TIMEOUT
                            || shared.candidate_index(cur).is_none_or(|c| idx < c)
                    }
                };
                if better {
                    if trace() && sw.map(|(a, _)| a) != Some(from) {
                        eprintln!("[net {}] switch at {from}", shared.net.key());
                    }
                    *sw = Some((from, Instant::now()));
                }
            }
            Some((KIND_FRAME, frame)) => {
                let current = shared.switch.lock().unwrap().map(|(a, _)| a);
                if trace() {
                    eprintln!("[net] rx {} bytes from {from} (switch {current:?}) dst {:02x?}", frame.len(), &frame[..6.min(frame.len())]);
                }
                if current != Some(from) {
                    continue;
                }
                if shared.net.host_only {
                    if let Some(ip) = dhcp_ack_for(frame, mac) {
                        shared.guest_ip.store(u32::from_be_bytes(ip), Ordering::Relaxed);
                    }
                }
                (to_guest.lock().unwrap())(frame.to_vec());
            }
            _ => {}
        }
    }
}

/// True for frames the host's end of a host-only network takes: everything
/// sent to the host MAC except DHCP (the switch's), and ARP asking for the host.
fn for_host(frame: &[u8], host_ip: [u8; 4]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    if frame[0..6] == HOST_MAC {
        return !is_dhcp_request(frame);
    }
    frame[0..6] == [0xFF; 6] && frame[12..14] == [0x08, 0x06] && frame.len() >= 42 && frame[38..42] == host_ip
}

/// The guest's own address from its ARP traffic (static configuration).
fn arp_sender(frame: &[u8]) -> Option<[u8; 4]> {
    (frame.len() >= 42 && frame[12..14] == [0x08, 0x06]).then(|| frame[28..32].try_into().unwrap())
}

fn link_transmit(
    sock: UdpSocket,
    shared: &LinkShared,
    cfg: &LinkConfig,
    from_guest: Receiver<Vec<u8>>,
    local: Option<mpsc::Sender<Vec<u8>>>,
) {
    let hash = shared.net.hash();
    let key = shared.net.key();
    let host_ip = shared.net.host_ip();
    let subnet = shared.net.subnet();
    let mut last_hello: Option<Instant> = None;
    let mut searching_since: Option<Instant> = None;
    let mut last_start: Option<Instant> = None;
    loop {
        let switch = {
            let mut sw = shared.switch.lock().unwrap();
            if sw.is_some_and(|(_, t)| t.elapsed() > SWITCH_TIMEOUT) {
                *sw = None;
            }
            sw.map(|(a, _)| a)
        };
        // Keep-alive, or the search for a switch (start one if none answers).
        let interval = if switch.is_some() { HELLO_INTERVAL } else { Duration::from_millis(250) };
        if last_hello.is_none_or(|t| t.elapsed() >= interval) {
            last_hello = Some(Instant::now());
            let ip = shared.guest_ip.load(Ordering::Relaxed).to_be_bytes();
            let mut claim = cfg.mac.to_vec();
            claim.extend_from_slice(&ip);
            let hello = message(hash, KIND_HELLO, &with_key(&key, &claim));
            match switch {
                Some(a) => {
                    searching_since = None;
                    let _ = sock.send_to(&hello, a);
                }
                None => {
                    for a in &shared.candidates {
                        let _ = sock.send_to(&hello, a);
                    }
                    let since = *searching_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(500)
                        && last_start.is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
                    {
                        last_start = Some(Instant::now());
                        start_switch(&shared.net);
                    }
                }
            }
        }
        let frame = match from_guest.recv_timeout(Duration::from_millis(100)) {
            Ok(f) => f,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(s) = &cfg.stats {
            s.net_tx(frame.len());
        }
        if let Some(local) = &local {
            if let Some(ip) = arp_sender(&frame).filter(|ip| ip[0..3] == subnet && ip[3] != 0 && ip[3] != 1 && ip[3] != 255) {
                shared.guest_ip.store(u32::from_be_bytes(ip), Ordering::Relaxed);
            }
            if for_host(&frame, host_ip) {
                let _ = local.send(frame);
                continue;
            }
        }
        if trace() {
            eprintln!("[net] tx {} bytes to {switch:?} dst {:02x?}", frame.len(), &frame[..6.min(frame.len())]);
        }
        if let Some(a) = switch {
            let _ = sock.send_to(&message(hash, KIND_FRAME, &frame), a);
        }
    }
    if let Some(a) = *shared.switch.lock().unwrap() {
        let _ = sock.send_to(&message(hash, KIND_BYE, &[]), a.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth(dst: [u8; 6], src: [u8; 6]) -> Vec<u8> {
        let mut f = dst.to_vec();
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0; 46]);
        f
    }

    const A: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xA];
    const B: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xB];
    const C: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xC];
    const BCAST: [u8; 6] = [0xFF; 6];

    fn dests(out: &[(u32, Vec<u8>)]) -> Vec<u32> {
        let mut d: Vec<u32> = out.iter().map(|(p, _)| *p).collect();
        d.sort();
        d
    }

    #[test]
    fn learning_flooding_and_leaving() {
        let now = Instant::now();
        let mut sw: Switch<u32> = Switch::new(None);
        for p in 1..=3 {
            assert!(sw.join(p, now));
        }
        assert!(!sw.join(1, now));
        // Broadcast and unknown unicast are flooded to all other ports.
        assert_eq!(dests(&sw.frame(1, &eth(BCAST, A), now)), vec![2, 3]);
        assert_eq!(dests(&sw.frame(2, &eth(C, B), now)), vec![1, 3]);
        // A and B are learned now: unicast goes to one port only.
        assert_eq!(dests(&sw.frame(2, &eth(A, B), now)), vec![1]);
        assert_eq!(dests(&sw.frame(1, &eth(B, A), now)), vec![2]);
        // Multicast is flooded.
        assert_eq!(dests(&sw.frame(1, &eth([0x01, 0, 0x5E, 0, 0, 1], A), now)), vec![2, 3]);
        // Frames for a MAC on the sending port go nowhere.
        assert!(sw.frame(1, &eth(A, [0x52, 0x54, 0, 0, 0, 0xD]), now).is_empty());
        // A moves to port 3 (e.g. the VM restarted): relearned.
        sw.frame(3, &eth(BCAST, A), now);
        assert_eq!(dests(&sw.frame(2, &eth(A, B), now)), vec![3]);
        // Port 3 leaves: its MACs are forgotten, frames for A flood again.
        sw.leave(3);
        assert_eq!(dests(&sw.frame(2, &eth(A, B), now)), vec![1]);
        assert_eq!(sw.ports(), 2);
    }

    #[test]
    fn silent_ports_expire() {
        let t0 = Instant::now();
        let mut sw: Switch<u32> = Switch::new(None);
        sw.join(1, t0);
        sw.join(2, t0);
        sw.frame(2, &eth(BCAST, B), t0);
        let later = t0 + LINK_TIMEOUT + Duration::from_secs(1);
        sw.join(1, later); // port 1 keeps sending HELLO
        assert_eq!(sw.expire(later), vec![2]);
        assert!(sw.frame(1, &eth(B, A), later).is_empty(), "nobody left to flood to");
        sw.leave(1);
        assert!(sw.is_empty());
    }

    fn dhcp_request(mac: [u8; 6], msg_type: u8, requested: Option<[u8; 4]>, server: Option<[u8; 4]>) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&[1, 2, 3, 4]);
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        p.extend_from_slice(&[53, 1, msg_type]);
        if let Some(r) = requested {
            p.extend_from_slice(&[50, 4]);
            p.extend_from_slice(&r);
        }
        if let Some(s) = server {
            p.extend_from_slice(&[54, 4]);
            p.extend_from_slice(&s);
        }
        p.push(255);
        let mut f = nat::udp_frame_from(mac, BCAST, [0; 4], [255; 4], 68, 67, &p);
        f[6..12].copy_from_slice(&mac);
        f
    }

    fn reply(frame: &[u8]) -> DhcpRequest {
        let (sport, dport, payload) = udp_payload(frame).unwrap();
        assert_eq!((sport, dport), (67, 68));
        let mut r = parse_bootp(payload, 2).unwrap();
        r.ciaddr = payload[16..20].try_into().unwrap(); // yiaddr, for the tests
        r
    }

    #[test]
    fn dhcp_offer_request_ack() {
        let net = NetId::new("lab", true);
        let s = net.subnet();
        let server = net.host_ip();
        let mut d = Dhcp::new(s);
        let offer = reply(&d.handle(&dhcp_request(A, 1, None, None)).unwrap());
        assert_eq!(offer.msg_type, 2);
        assert_eq!(offer.server, Some(server));
        let ip = offer.ciaddr;
        assert_eq!(ip[0..3], s);
        assert!((FIRST_GUEST..=LAST_GUEST).contains(&ip[3]));
        // Same MAC, same address; ACK on REQUEST.
        let ack = d.handle(&dhcp_request(A, 3, Some(ip), Some(server))).unwrap();
        assert_eq!(reply(&ack).msg_type, 5);
        assert_eq!(dhcp_ack_for(&ack, A), Some(ip));
        assert_eq!(dhcp_ack_for(&ack, B), None);
        // Another client gets another address, and a NAK for A's.
        let other = reply(&d.handle(&dhcp_request(B, 1, None, None)).unwrap()).ciaddr;
        assert_ne!(other, ip);
        assert_eq!(reply(&d.handle(&dhcp_request(B, 3, Some(ip), None)).unwrap()).msg_type, 6);
        // Requests for another server are ignored.
        assert!(d.handle(&dhcp_request(B, 3, Some(other), Some([10, 0, 0, 1]))).is_none());
        // Outside the pool: NAK.
        assert_eq!(reply(&d.handle(&dhcp_request(C, 3, Some([10, 0, 2, 15]), None)).unwrap()).msg_type, 6);
        // After RELEASE the address is free for others.
        assert!(d.handle(&dhcp_request(A, 7, None, None)).is_none());
        assert_eq!(reply(&d.handle(&dhcp_request(C, 3, Some(ip), None)).unwrap()).msg_type, 5);
    }

    #[test]
    fn dhcp_claims_survive_switch_restart() {
        let s = NetId::new("lab", true).subnet();
        let mut d = Dhcp::new(s);
        let ip = [s[0], s[1], s[2], 42];
        d.claim(A, ip);
        d.claim(B, ip); // taken: ignored
        assert_eq!(d.pick(A), Some(42));
        assert_ne!(d.pick(B), Some(42));
    }

    #[test]
    fn host_only_switch_answers_dhcp_only_to_the_requester() {
        let now = Instant::now();
        let net = NetId::new("lab", true);
        let mut sw: Switch<u32> = Switch::new(Some(Dhcp::new(net.subnet())));
        sw.join(1, now);
        sw.join(2, now);
        let out = sw.frame(1, &dhcp_request(A, 1, None, None), now);
        assert_eq!(dests(&out), vec![1]);
        assert_eq!(reply(&out[0].1).msg_type, 2);
        // Internal networks flood DHCP like any broadcast (a guest may serve it).
        let mut internal: Switch<u32> = Switch::new(None);
        internal.join(1, now);
        internal.join(2, now);
        assert_eq!(dests(&internal.frame(1, &dhcp_request(A, 1, None, None), now)), vec![2]);
    }

    #[test]
    fn net_ids() {
        let a = NetId::new("lab", false);
        let b = NetId::new("lab", true);
        assert_ne!(a.hash(), b.hash());
        assert_ne!(a.candidate_ports(), b.candidate_ports());
        assert!(a.candidate_ports().iter().all(|p| (20000..30000).contains(p)));
        assert_eq!(NetId::from_key(&b.key()), Some(b.clone()));
        assert_eq!(NetId::from_key("bogus:x"), None);
        assert_eq!(NetId::from_key("internal: "), None);
        let s = b.subnet();
        assert_eq!(s[0..2], [192, 168]);
        assert!((100..200).contains(&s[2]));
    }

    #[test]
    fn host_side_takes_its_frames() {
        let net = NetId::new("lab", true);
        let host = net.host_ip();
        assert!(for_host(&eth(HOST_MAC, A), host));
        assert!(!for_host(&dhcp_request(A, 3, None, None), host));
        let mut dhcp_unicast = dhcp_request(A, 3, None, None);
        dhcp_unicast[0..6].copy_from_slice(&HOST_MAC);
        assert!(!for_host(&dhcp_unicast, host), "DHCP renewals go to the switch");
        // ARP who-has .1
        let mut arp = BCAST.to_vec();
        arp.extend_from_slice(&A);
        arp.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&A);
        arp.extend_from_slice(&[192, 168, 1, 50]);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&host);
        assert!(for_host(&arp, host));
        assert_eq!(arp_sender(&arp), Some([192, 168, 1, 50]));
        assert!(!for_host(&eth(BCAST, A), host));
    }

    /// Two links and a switch thread on loopback: frames cross, the switch
    /// learns, and a link that leaves is dropped.
    #[test]
    fn links_talk_through_a_switch() {
        let net = NetId::new(&format!("test-{}", std::process::id()), false);
        let key = net.key();
        std::thread::spawn(move || run_switch(&key).unwrap());
        let (ga, ra) = mpsc::channel::<Vec<u8>>();
        let (gb, rb) = mpsc::channel::<Vec<u8>>();
        let (to_a, at_a) = mpsc::channel::<Vec<u8>>();
        let (to_b, at_b) = mpsc::channel::<Vec<u8>>();
        let link = |mac, rx, tx: mpsc::Sender<Vec<u8>>| {
            spawn(
                LinkConfig { net: net.clone(), mac, tcp_forwards: vec![], udp_forwards: vec![], stats: None },
                rx,
                Box::new(move |f| {
                    let _ = tx.send(f);
                }),
            )
            .unwrap()
        };
        let la = link(A, ra, to_a);
        let lb = link(B, rb, to_b);
        // Broadcast from A until the links have found the switch.
        let mut got = None;
        for _ in 0..50 {
            ga.send(eth(BCAST, A)).unwrap();
            if let Ok(f) = at_b.recv_timeout(Duration::from_millis(100)) {
                got = Some(f);
                break;
            }
        }
        assert_eq!(got.expect("B never saw A's broadcast")[6..12], A);
        // B answers A by unicast.
        let mut reply = None;
        for _ in 0..20 {
            gb.send(eth(A, B)).unwrap();
            if let Ok(f) = at_a.recv_timeout(Duration::from_millis(100)) {
                if f[6..12] == B {
                    reply = Some(f);
                    break;
                }
            }
        }
        assert!(reply.is_some(), "A never saw B's reply");
        drop(gb);
        lb.join().unwrap();
        drop(ga);
        la.join().unwrap();
    }
}
