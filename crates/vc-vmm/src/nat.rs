//! User-mode NAT networking (like QEMU's "slirp"), no admin rights or host
//! network configuration needed.
//!
//! ```text
//! 10.0.2.0/24   guest network
//! 10.0.2.2      gateway; connections to it reach the host's 127.0.0.1
//! 10.0.2.3      DNS (answered with the host's resolver)
//! 10.0.2.15     guest address (handed out via DHCP)
//! ```
//!
//! smoltcp terminates the guest's TCP/UDP flows ("any IP" mode) and the
//! NAT thread relays their payload through ordinary host sockets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket, UdpPacket,
};

pub const GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const DNS: [u8; 4] = [10, 0, 2, 3];
pub const GUEST: [u8; 4] = [10, 0, 2, 15];
pub const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
const TCP_BUFFER: usize = 128 * 1024;
const UDP_IDLE: Duration = Duration::from_secs(120);
const LISTEN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct NatConfig {
    /// TCP port forwards: host port (on 127.0.0.1) → guest port.
    pub tcp_forwards: Vec<(u16, u16)>,
    /// UDP port forwards: host port (on 127.0.0.1) → guest port.
    pub udp_forwards: Vec<(u16, u16)>,
    /// Counts the frames the guest sends (the receive side is counted at the sink).
    pub stats: Option<std::sync::Arc<crate::stats::Stats>>,
    /// Addressing; [`Lan::nat`] for the NAT network.
    pub lan: Lan,
}

/// Where the stack sits and what it may reach. The NAT network has a
/// gateway with internet access, DNS and DHCP; on a host-only network the
/// same engine is only the host's end (`netswitch.rs`): connections to the
/// gateway reach the host's 127.0.0.1, nothing else is routed, and the
/// network's switch hands out the addresses.
#[derive(Debug, Clone)]
pub struct Lan {
    pub gateway: [u8; 4],
    pub gateway_mac: [u8; 6],
    pub dns: Option<[u8; 4]>,
    /// Answer the guest's DHCP requests here.
    pub dhcp: bool,
    /// Relay connections to any address (NAT) or only to the gateway.
    pub internet: bool,
    /// The guest's IPv4 address as `u32` (0: not known yet), target of port forwards.
    pub guest: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl Lan {
    pub fn nat() -> Self {
        Lan {
            gateway: GATEWAY,
            gateway_mac: GATEWAY_MAC,
            dns: Some(DNS),
            dhcp: true,
            internet: true,
            guest: std::sync::Arc::new(u32::from_be_bytes(GUEST).into()),
        }
    }

    fn guest_ip(&self) -> Option<Ipv4Address> {
        let v = self.guest.load(std::sync::atomic::Ordering::Relaxed);
        (v != 0).then(|| Ipv4Address(v.to_be_bytes()))
    }
}

pub type FrameSink = Box<dyn Fn(Vec<u8>) + Send>;

static PROTECTED: OnceLock<Vec<u16>> = OnceLock::new();

/// TCP ports of this process on the host's loopback address that its own
/// guest cannot connect to (monitor, session, serial console, VNC). Everything
/// else there stays reachable through the gateway; the ports of other VMs are
/// protected by their keys (`vc_core::control`).
pub fn protect_ports(ports: Vec<u16>) {
    let _ = PROTECTED.set(ports);
}

/// Starts the NAT thread. It ends when the `from_guest` channel closes.
pub fn spawn(cfg: NatConfig, from_guest: Receiver<Vec<u8>>, to_guest: FrameSink) -> std::io::Result<JoinHandle<()>> {
    let mut forwards = Vec::new();
    for (host, guest) in &cfg.tcp_forwards {
        let l = TcpListener::bind(("127.0.0.1", *host))?;
        l.set_nonblocking(true)?;
        forwards.push((l, *guest));
    }
    let mut udp_forwards = Vec::new();
    for (host, guest) in &cfg.udp_forwards {
        let s = UdpSocket::bind(("127.0.0.1", *host))?;
        s.set_nonblocking(true)?;
        udp_forwards.push((s, *guest));
    }
    std::thread::Builder::new()
        .name("nat".into())
        .spawn(move || {
            let mut nat = Nat::new(cfg.lan, forwards, udp_forwards, to_guest);
            nat.stats = cfg.stats;
            nat.run(from_guest)
        })
}

// ---------------------------------------------------------------------------
// smoltcp device backed by in-memory queues
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Phy {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for RxTok {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

impl TxToken for TxTok<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for Phy {
    type RxToken<'a> = RxTok where Self: 'a;
    type TxToken<'a> = TxTok<'a> where Self: 'a;

    fn receive(&mut self, _t: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((RxTok(frame), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

// ---------------------------------------------------------------------------
// NAT state
// ---------------------------------------------------------------------------

enum HostSide {
    Connecting,
    Connected(TcpStream),
    Failed,
}

struct TcpConn {
    host: HostSide,
    key: Option<(u16, Ipv4Address, u16)>,
    created: std::time::Instant,
    host_eof: bool,
    guest_fin_sent: bool,
}

struct UdpFlow {
    host: UdpSocket,
    smol: SocketHandle,
    guest: IpEndpoint,
    last: std::time::Instant,
}

/// A client of a UDP port forward: its datagrams enter the guest from a
/// private gateway port, so the guest's replies find their way back.
struct FwdFlow {
    smol: SocketHandle,
    port: u16,
    last: std::time::Instant,
}

pub(crate) struct Nat {
    iface: Interface,
    phy: Phy,
    sockets: SocketSet<'static>,
    to_guest: FrameSink,
    stats: Option<std::sync::Arc<crate::stats::Stats>>,
    tcp: HashMap<SocketHandle, TcpConn>,
    syn_keys: HashSet<(u16, Ipv4Address, u16)>,
    connect_tx: Sender<(SocketHandle, std::io::Result<TcpStream>)>,
    connect_rx: Receiver<(SocketHandle, std::io::Result<TcpStream>)>,
    udp_endpoints: HashMap<(Ipv4Address, u16), SocketHandle>,
    udp_flows: HashMap<(u16, Ipv4Address, u16), UdpFlow>,
    dns: Option<SocketHandle>,
    lan: Lan,
    dns_tx: Sender<(Vec<u8>, IpEndpoint)>,
    dns_rx: Receiver<(Vec<u8>, IpEndpoint)>,
    forwards: Vec<(TcpListener, u16)>,
    udp_forwards: Vec<(UdpSocket, u16)>,
    fwd_flows: HashMap<(usize, SocketAddr), FwdFlow>,
    fwd_ports: HashSet<u16>,
    next_port: u16,
    protected: Vec<u16>,
}

fn ip(a: [u8; 4]) -> Ipv4Address {
    Ipv4Address(a)
}

fn host_target(lan: &Lan, dst: Ipv4Address) -> Ipv4Addr {
    if dst.0 == lan.gateway {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::from(dst.0)
    }
}

fn new_tcp_socket() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
    );
    s.set_nagle_enabled(false);
    s
}

fn new_udp_socket() -> udp::Socket<'static> {
    udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 * 1024]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 * 1024]),
    )
}

impl Nat {
    pub(crate) fn new(lan: Lan, forwards: Vec<(TcpListener, u16)>, udp_forwards: Vec<(UdpSocket, u16)>, to_guest: FrameSink) -> Self {
        let mut phy = Phy::default();
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(lan.gateway_mac)));
        config.random_seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let mut iface = Interface::new(config, &mut phy, Instant::now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip(lan.gateway)), 24));
            if let Some(dns) = lan.dns {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip(dns)), 24));
            }
        });
        if lan.internet {
            let _ = iface.routes_mut().add_default_ipv4_route(ip(lan.gateway));
            iface.set_any_ip(true);
        }

        let mut sockets = SocketSet::new(Vec::new());
        let dns = lan.dns.map(|addr| {
            let mut s = new_udp_socket();
            let _ = s.bind(IpListenEndpoint { addr: Some(IpAddress::Ipv4(ip(addr))), port: 53 });
            sockets.add(s)
        });
        let (connect_tx, connect_rx) = mpsc::channel();
        let (dns_tx, dns_rx) = mpsc::channel();
        Nat {
            iface,
            phy,
            sockets,
            to_guest,
            stats: None,
            tcp: HashMap::new(),
            syn_keys: HashSet::new(),
            connect_tx,
            connect_rx,
            udp_endpoints: HashMap::new(),
            udp_flows: HashMap::new(),
            dns,
            lan,
            dns_tx,
            dns_rx,
            forwards,
            udp_forwards,
            fwd_flows: HashMap::new(),
            fwd_ports: HashSet::new(),
            next_port: 49152,
            protected: PROTECTED.get().cloned().unwrap_or_default(),
        }
    }

    fn run(mut self, from_guest: Receiver<Vec<u8>>) {
        let mut idle = 0u32;
        loop {
            let timeout = if idle > 50 { Duration::from_millis(20) } else { Duration::from_millis(1) };
            match from_guest.recv_timeout(timeout) {
                Ok(f) => {
                    idle = 0;
                    self.ingest(f);
                    while let Ok(f) = from_guest.try_recv() {
                        self.ingest(f);
                    }
                }
                Err(RecvTimeoutError::Timeout) => idle = idle.saturating_add(1),
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.poll();
            let busy = self.service();
            self.poll();
            if busy {
                idle = 0;
            }
        }
    }

    pub(crate) fn poll(&mut self) {
        self.iface.poll(Instant::now(), &mut self.phy, &mut self.sockets);
        for frame in self.phy.tx.drain(..) {
            (self.to_guest)(frame);
        }
    }

    /// Inspects a frame from the guest before smoltcp sees it.
    pub(crate) fn ingest(&mut self, frame: Vec<u8>) {
        if let Some(s) = &self.stats {
            s.net_tx(frame.len());
        }
        if let Some(reply) = self.inspect(&frame) {
            if let Some(r) = reply {
                (self.to_guest)(r);
            }
            return;
        }
        self.phy.rx.push_back(frame);
    }

    /// Returns `Some(reply)` if the frame was fully handled here.
    #[allow(clippy::option_option)]
    fn inspect(&mut self, frame: &[u8]) -> Option<Option<Vec<u8>>> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
        let dst = ipv4.dst_addr();
        let src = ipv4.src_addr();
        let is_dns = Some(dst.0) == self.lan.dns;
        // Without internet access only the gateway (the host) is reachable.
        if !self.lan.internet && dst.0 != self.lan.gateway && !(self.lan.dhcp && dst.is_broadcast()) {
            return Some(None);
        }
        // smoltcp answers to the source address and asserts it can be routed to:
        // a guest packet from 0.0.0.0, broadcast or multicast (other than a
        // DHCP request, answered above) would crash the NAT thread.
        let bad_src = src.is_unspecified() || src.is_broadcast() || src.is_multicast();
        match ipv4.next_header() {
            IpProtocol::Udp => {
                let udp = UdpPacket::new_checked(ipv4.payload()).ok()?;
                if udp.dst_port() == 67 && self.lan.dhcp {
                    return Some(dhcp_reply(eth.src_addr().0, udp.payload()));
                }
                if bad_src {
                    return Some(None);
                }
                let fwd_reply = dst.0 == self.lan.gateway && self.fwd_ports.contains(&udp.dst_port());
                if !is_dns && !dst.is_broadcast() && !dst.is_multicast() && !fwd_reply {
                    self.ensure_udp_flow(src, udp.src_port(), dst, udp.dst_port());
                }
                None
            }
            IpProtocol::Tcp => {
                if bad_src {
                    return Some(None);
                }
                let tcp = TcpPacket::new_checked(ipv4.payload()).ok()?;
                if tcp.syn() && !tcp.ack() && !is_dns {
                    let key = (tcp.src_port(), dst, tcp.dst_port());
                    if !self.syn_keys.contains(&key) {
                        self.open_tcp(key);
                    }
                }
                None
            }
            _ if bad_src => Some(None),
            _ => None,
        }
    }

    fn open_tcp(&mut self, key: (u16, Ipv4Address, u16)) {
        let (_, dst, port) = key;
        let target = host_target(&self.lan, dst);
        // Without a socket the guest's stack gets a reset, as for a closed port.
        if (target.is_loopback() || target.is_unspecified()) && self.protected.contains(&port) {
            return;
        }
        let mut sock = new_tcp_socket();
        if sock.listen(IpListenEndpoint { addr: Some(IpAddress::Ipv4(dst)), port }).is_err() {
            return;
        }
        let handle = self.sockets.add(sock);
        self.syn_keys.insert(key);
        self.tcp.insert(
            handle,
            TcpConn {
                host: HostSide::Connecting,
                key: Some(key),
                created: std::time::Instant::now(),
                host_eof: false,
                guest_fin_sent: false,
            },
        );
        let target = SocketAddr::V4(SocketAddrV4::new(target, port));
        let tx = self.connect_tx.clone();
        std::thread::spawn(move || {
            let r = TcpStream::connect_timeout(&target, Duration::from_secs(15)).and_then(|s| {
                s.set_nonblocking(true)?;
                s.set_nodelay(true)?;
                Ok(s)
            });
            let _ = tx.send((handle, r));
        });
    }

    fn ensure_udp_flow(&mut self, guest: Ipv4Address, guest_port: u16, dst: Ipv4Address, port: u16) {
        let key = (guest_port, dst, port);
        if self.udp_flows.contains_key(&key) {
            return;
        }
        let smol = match self.udp_endpoints.get(&(dst, port)) {
            Some(h) => *h,
            None => {
                let mut s = new_udp_socket();
                if s.bind(IpListenEndpoint { addr: Some(IpAddress::Ipv4(dst)), port }).is_err() {
                    return;
                }
                let h = self.sockets.add(s);
                self.udp_endpoints.insert((dst, port), h);
                h
            }
        };
        let Ok(host) = UdpSocket::bind("0.0.0.0:0") else { return };
        if host.connect(SocketAddrV4::new(host_target(&self.lan, dst), port)).is_err() || host.set_nonblocking(true).is_err() {
            return;
        }
        self.udp_flows.insert(
            key,
            UdpFlow {
                host,
                smol,
                guest: IpEndpoint::new(IpAddress::Ipv4(guest), guest_port),
                last: std::time::Instant::now(),
            },
        );
    }

    /// Relays data between smoltcp sockets and host sockets.
    pub(crate) fn service(&mut self) -> bool {
        let mut busy = false;

        // Finished host connects
        while let Ok((handle, result)) = self.connect_rx.try_recv() {
            if let Some(conn) = self.tcp.get_mut(&handle) {
                conn.host = match result {
                    Ok(s) => HostSide::Connected(s),
                    Err(_) => {
                        self.sockets.get_mut::<tcp::Socket>(handle).abort();
                        HostSide::Failed
                    }
                };
            }
        }

        // TCP relay
        let mut remove = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        for (&handle, conn) in self.tcp.iter_mut() {
            let sock = self.sockets.get_mut::<tcp::Socket>(handle);
            if sock.state() == tcp::State::Listen && conn.created.elapsed() > LISTEN_TIMEOUT {
                remove.push(handle);
                continue;
            }
            match &mut conn.host {
                HostSide::Connecting => {
                    if !sock.is_open() {
                        remove.push(handle);
                    }
                }
                HostSide::Failed => {
                    if !sock.is_open() {
                        remove.push(handle);
                    }
                }
                HostSide::Connected(stream) => {
                    // guest -> host
                    while sock.can_recv() {
                        let r = sock.recv(|data| match stream.write(data) {
                            Ok(n) => (n, Ok(n)),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => (0, Ok(0)),
                            Err(e) => (0, Err(e)),
                        });
                        match r {
                            Ok(Ok(0)) => break,
                            Ok(Ok(_)) => busy = true,
                            _ => {
                                sock.abort();
                                break;
                            }
                        }
                    }
                    // Forward the guest's FIN once it was received and all
                    // data before it has been relayed.
                    let guest_closed = matches!(
                        sock.state(),
                        tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
                    );
                    if guest_closed && sock.recv_queue() == 0 && !conn.guest_fin_sent {
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        conn.guest_fin_sent = true;
                    }
                    // host -> guest
                    while !conn.host_eof && sock.can_send() {
                        let room = (sock.send_capacity() - sock.send_queue()).min(buf.len());
                        if room == 0 {
                            break;
                        }
                        match stream.read(&mut buf[..room]) {
                            Ok(0) => {
                                conn.host_eof = true;
                                sock.close();
                            }
                            Ok(n) => {
                                let _ = sock.send_slice(&buf[..n]);
                                busy = true;
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(_) => {
                                sock.abort();
                                break;
                            }
                        }
                    }
                    if matches!(sock.state(), tcp::State::Closed | tcp::State::TimeWait) {
                        remove.push(handle);
                    }
                }
            }
        }
        for h in remove {
            if let Some(conn) = self.tcp.remove(&h) {
                if let Some(k) = conn.key {
                    self.syn_keys.remove(&k);
                }
            }
            self.sockets.remove(h);
        }

        // UDP relay
        for (&(dst, port), &handle) in &self.udp_endpoints {
            let sock = self.sockets.get_mut::<udp::Socket>(handle);
            while let Ok((data, meta)) = sock.recv() {
                let key = (meta.endpoint.port, dst, port);
                if let Some(flow) = self.udp_flows.get_mut(&key) {
                    let _ = flow.host.send(data);
                    flow.last = std::time::Instant::now();
                    busy = true;
                }
            }
        }
        let mut expired = Vec::new();
        for (key, flow) in self.udp_flows.iter_mut() {
            loop {
                match flow.host.recv(&mut buf) {
                    Ok(n) => {
                        let sock = self.sockets.get_mut::<udp::Socket>(flow.smol);
                        let _ = sock.send_slice(&buf[..n], flow.guest);
                        flow.last = std::time::Instant::now();
                        busy = true;
                    }
                    Err(_) => break,
                }
            }
            if flow.last.elapsed() > UDP_IDLE {
                expired.push(*key);
            }
        }
        for key in expired {
            self.udp_flows.remove(&key);
            let endpoint = (key.1, key.2);
            if !self.udp_flows.keys().any(|k| (k.1, k.2) == endpoint) {
                if let Some(h) = self.udp_endpoints.remove(&endpoint) {
                    self.sockets.remove(h);
                }
            }
        }

        // UDP port forwards (host -> guest and the replies back). Until the
        // guest address is known (host-only: its DHCP lease) they are dropped.
        let guest = self.lan.guest_ip();
        for (i, (sock, guest_port)) in self.udp_forwards.iter().enumerate() {
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let Some(guest) = guest else { continue };
                let key = (i, from);
                if !self.fwd_flows.contains_key(&key) {
                    let mut port = self.next_port;
                    loop {
                        port = if port >= 65000 { 49152 } else { port + 1 };
                        if !self.fwd_ports.contains(&port) {
                            break;
                        }
                    }
                    self.next_port = port;
                    let mut s = new_udp_socket();
                    if s.bind(IpListenEndpoint { addr: Some(IpAddress::Ipv4(ip(self.lan.gateway))), port }).is_err() {
                        continue;
                    }
                    let smol = self.sockets.add(s);
                    self.fwd_ports.insert(port);
                    self.fwd_flows.insert(key, FwdFlow { smol, port, last: std::time::Instant::now() });
                }
                let flow = self.fwd_flows.get_mut(&key).unwrap();
                let remote = IpEndpoint::new(IpAddress::Ipv4(guest), *guest_port);
                let _ = self.sockets.get_mut::<udp::Socket>(flow.smol).send_slice(&buf[..n], remote);
                flow.last = std::time::Instant::now();
                busy = true;
            }
        }
        let mut fwd_expired = Vec::new();
        for (key, flow) in self.fwd_flows.iter_mut() {
            let s = self.sockets.get_mut::<udp::Socket>(flow.smol);
            while let Ok((data, _)) = s.recv() {
                let _ = self.udp_forwards[key.0].0.send_to(data, key.1);
                flow.last = std::time::Instant::now();
                busy = true;
            }
            if flow.last.elapsed() > UDP_IDLE {
                fwd_expired.push(*key);
            }
        }
        for key in fwd_expired {
            if let Some(f) = self.fwd_flows.remove(&key) {
                self.fwd_ports.remove(&f.port);
                self.sockets.remove(f.smol);
            }
        }

        // DNS
        while let Some(Ok((data, meta))) = self.dns.map(|h| self.sockets.get_mut::<udp::Socket>(h).recv()) {
            let query = data.to_vec();
            let tx = self.dns_tx.clone();
            let endpoint = meta.endpoint;
            std::thread::spawn(move || {
                if let Some(reply) = dns_answer(&query) {
                    let _ = tx.send((reply, endpoint));
                }
            });
        }
        while let Ok((reply, endpoint)) = self.dns_rx.try_recv() {
            if let Some(h) = self.dns {
                let _ = self.sockets.get_mut::<udp::Socket>(h).send_slice(&reply, endpoint);
            }
            busy = true;
        }

        // Port forwards (host -> guest)
        let mut accepted = Vec::new();
        for (listener, guest_port) in &self.forwards {
            while let Ok((stream, _)) = listener.accept() {
                accepted.push((stream, *guest_port));
            }
        }
        for (stream, guest_port) in accepted {
            let Some(guest) = guest else { continue };
            let _ = stream.set_nonblocking(true);
            let _ = stream.set_nodelay(true);
            let mut sock = new_tcp_socket();
            self.next_port = if self.next_port >= 65000 { 49152 } else { self.next_port + 1 };
            let local = IpListenEndpoint { addr: Some(IpAddress::Ipv4(ip(self.lan.gateway))), port: self.next_port };
            let remote = IpEndpoint::new(IpAddress::Ipv4(guest), guest_port);
            if sock.connect(self.iface.context(), remote, local).is_ok() {
                let handle = self.sockets.add(sock);
                self.tcp.insert(
                    handle,
                    TcpConn {
                        host: HostSide::Connected(stream),
                        key: None,
                        created: std::time::Instant::now(),
                        host_eof: false,
                        guest_fin_sent: false,
                    },
                );
                busy = true;
            }
        }
        busy
    }
}

// ---------------------------------------------------------------------------
// DHCP server
// ---------------------------------------------------------------------------

pub(crate) fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 { u16::from_be_bytes([chunk[0], chunk[1]]) } else { (chunk[0] as u16) << 8 };
        sum += word as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an Ethernet/IPv4/UDP frame from the gateway (UDP checksum 0 = none).
fn udp_frame(dst_mac: [u8; 6], src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    udp_frame_from(GATEWAY_MAC, dst_mac, src, dst, sport, dport, payload)
}

/// Builds an Ethernet/IPv4/UDP frame (UDP checksum 0 = none).
pub(crate) fn udp_frame_from(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut f = Vec::with_capacity(42 + payload.len());
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&[0x08, 0x00]);
    let total = (20 + 8 + payload.len()) as u16;
    let mut iph = [0u8; 20];
    iph[0] = 0x45;
    iph[2..4].copy_from_slice(&total.to_be_bytes());
    iph[8] = 64;
    iph[9] = 17;
    iph[12..16].copy_from_slice(&src);
    iph[16..20].copy_from_slice(&dst);
    let c = checksum(&iph);
    iph[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&iph);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}

fn dhcp_reply(client_mac: [u8; 6], req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 240 || req[0] != 1 || req[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut msg_type = 0;
    let mut i = 240;
    while i + 1 < req.len() && req[i] != 255 {
        if req[i] == 0 {
            i += 1;
            continue;
        }
        let len = req[i + 1] as usize;
        if req[i] == 53 && len == 1 && i + 2 < req.len() {
            msg_type = req[i + 2];
        }
        i += 2 + len;
    }
    let reply_type = match msg_type {
        1 => 2, // DISCOVER -> OFFER
        3 => 5, // REQUEST -> ACK
        _ => return None,
    };
    let mut r = vec![0u8; 240];
    r[0] = 2; // BOOTREPLY
    r[1] = 1;
    r[2] = 6;
    r[4..8].copy_from_slice(&req[4..8]); // xid
    r[10..12].copy_from_slice(&req[10..12]); // flags
    r[16..20].copy_from_slice(&GUEST); // yiaddr
    r[20..24].copy_from_slice(&GATEWAY); // siaddr
    r[28..44].copy_from_slice(&req[28..44]); // chaddr
    r[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let opts: [&[u8]; 8] = [
        &[53, 1, reply_type],
        &[54, 4, GATEWAY[0], GATEWAY[1], GATEWAY[2], GATEWAY[3]],
        &[51, 4, 0, 1, 81, 128], // lease 86400 s
        &[1, 4, 255, 255, 255, 0],
        &[3, 4, GATEWAY[0], GATEWAY[1], GATEWAY[2], GATEWAY[3]],
        &[6, 4, DNS[0], DNS[1], DNS[2], DNS[3]],
        &[28, 4, 10, 0, 2, 255],
        &[255],
    ];
    for o in opts {
        r.extend_from_slice(o);
    }
    let _ = client_mac;
    Some(udp_frame([0xFF; 6], GATEWAY, [255, 255, 255, 255], 67, 68, &r))
}

// ---------------------------------------------------------------------------
// DNS (answered with the host resolver)
// ---------------------------------------------------------------------------

fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        labels.push(String::from_utf8_lossy(query.get(pos..pos + len)?).into_owned());
        pos += len;
    }
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    let question_end = pos + 4;
    let name = labels.join(".");

    let mut answers: Vec<[u8; 4]> = Vec::new();
    let mut rcode = 0u16;
    if qtype == 1 {
        match (name.as_str(), 0u16).to_socket_addrs() {
            Ok(addrs) => {
                for a in addrs {
                    if let SocketAddr::V4(v4) = a {
                        let o = v4.ip().octets();
                        if !answers.contains(&o) {
                            answers.push(o);
                        }
                    }
                }
                if answers.is_empty() {
                    rcode = 0; // name exists, but no IPv4
                }
            }
            Err(_) => rcode = 3, // NXDOMAIN
        }
    }
    let mut r = Vec::with_capacity(question_end + answers.len() * 16);
    r.extend_from_slice(&query[0..2]);
    let rd = query[2] & 0x01;
    r.extend_from_slice(&(0x8080u16 | (rd as u16) << 8 | rcode).to_be_bytes());
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(&query[12..question_end]);
    for a in answers {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&[0, 4]);
        r.extend_from_slice(&a);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guest's TCP SYN to `dst`: port.
    fn syn(dst: [u8; 4], port: u16) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{EthernetRepr, Ipv4Repr, TcpControl, TcpRepr, TcpSeqNumber};
        let (src, dst) = (ip(GUEST), ip(dst));
        let tcp = TcpRepr {
            src_port: 40000,
            dst_port: port,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1),
            ack_number: None,
            window_len: 1000,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            payload: &[],
        };
        let ipv4 = Ipv4Repr { src_addr: src, dst_addr: dst, next_header: IpProtocol::Tcp, payload_len: tcp.buffer_len(), hop_limit: 64 };
        let eth = EthernetRepr {
            src_addr: EthernetAddress([2; 6]),
            dst_addr: EthernetAddress(GATEWAY_MAC),
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut frame = vec![0; eth.buffer_len() + ipv4.buffer_len() + tcp.buffer_len()];
        let caps = ChecksumCapabilities::default();
        eth.emit(&mut EthernetFrame::new_unchecked(&mut frame[..]));
        let rest = &mut frame[eth.buffer_len()..];
        ipv4.emit(&mut Ipv4Packet::new_unchecked(&mut *rest), &caps);
        tcp.emit(&mut TcpPacket::new_unchecked(&mut rest[ipv4.buffer_len()..]), &src.into(), &dst.into(), &caps);
        frame
    }

    #[test]
    fn guests_cannot_connect_to_their_own_control_ports() {
        let accepts = |l: &TcpListener| {
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            l.set_nonblocking(true).unwrap();
            while std::time::Instant::now() < deadline {
                if l.accept().is_ok() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        };
        let (control, service) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let port = |l: &TcpListener| l.local_addr().unwrap().port();
        let mut nat = Nat::new(Lan::nat(), vec![], vec![], Box::new(|_| {}));
        nat.protected = vec![port(&control)];
        // Through the gateway, and with the host's own addresses on the wire.
        for dst in [GATEWAY, [127, 0, 0, 1], [127, 0, 0, 2], [0, 0, 0, 0]] {
            nat.ingest(syn(dst, port(&control)));
            nat.poll();
            nat.service();
            assert!(nat.tcp.is_empty(), "{dst:?}");
        }
        assert!(!accepts(&control));
        // Other services of the host are a feature.
        nat.ingest(syn(GATEWAY, port(&service)));
        assert!(accepts(&service));
        // The same port on another computer has nothing to do with it.
        assert_eq!(host_target(&nat.lan, ip([192, 0, 2, 1])), Ipv4Addr::new(192, 0, 2, 1));
    }

    #[test]
    fn dns_localhost() {
        // id 0x1234, RD, one question "localhost" A IN
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(9);
        q.extend_from_slice(b"localhost");
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let r = dns_answer(&q).unwrap();
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert!(r[2] & 0x80 != 0);
    }

    /// An IPv4 frame from the guest with valid checksums.
    fn ip_frame(src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&((20 + seg.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let c = checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        ip.extend_from_slice(seg);
        let mut f = GATEWAY_MAC.to_vec();
        f.extend_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, 0x56, 0x08, 0x00]);
        f.extend_from_slice(&ip);
        f
    }

    /// smoltcp asserts that it answers to a routable address; packets from
    /// 0.0.0.0 or a broadcast address used to crash the NAT thread.
    #[test]
    fn packets_from_unroutable_sources_are_dropped() {
        let mut nat = Nat::new(Lan::nat(), vec![], vec![], Box::new(|_| {}));
        for src in [[0, 0, 0, 0], [255, 255, 255, 255], [224, 0, 0, 1]] {
            // ICMP echo to the gateway.
            let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
            let c = checksum(&icmp);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
            nat.ingest(ip_frame(src, GATEWAY, 1, &icmp));
            // A TCP SYN and a UDP datagram to ports nobody listens on.
            let mut tcp = vec![0x9C, 0x40, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0];
            let mut pseudo = [src, GATEWAY].concat();
            pseudo.extend_from_slice(&[0, 6, 0, 20]);
            pseudo.extend_from_slice(&tcp);
            let c = checksum(&pseudo);
            tcp[16..18].copy_from_slice(&c.to_be_bytes());
            nat.ingest(ip_frame(src, GATEWAY, 6, &tcp));
            nat.ingest(ip_frame(src, [10, 0, 2, 9], 17, &[0x9C, 0x40, 0, 9, 0, 8, 0, 0]));
            nat.poll();
        }
    }

    #[test]
    fn ip_checksum() {
        let hdr = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xC0, 0xA8, 0, 1, 0xC0, 0xA8, 0, 0xC7];
        assert_eq!(checksum(&hdr), 0xB861);
    }

    /// Host datagram -> forward -> guest, and the guest's reply back to the
    /// same host client (through ARP resolution like a real guest).
    #[test]
    fn udp_forward_roundtrip() {
        use std::sync::{Arc, Mutex};
        const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
        let host_port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let sock = UdpSocket::bind(("127.0.0.1", host_port)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let sink_frames = frames.clone();
        let mut nat = Nat::new(Lan::nat(), vec![], vec![(sock, 5353)], Box::new(move |f| sink_frames.lock().unwrap().push(f)));

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        client.send_to(b"ping", ("127.0.0.1", host_port)).unwrap();

        let mut got_ping = false;
        let mut pong = None;
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(10));
            nat.service();
            nat.poll();
            let batch: Vec<_> = frames.lock().unwrap().drain(..).collect();
            for f in batch {
                if f[12..14] == [0x08, 0x06] && f[20..22] == [0, 1] {
                    // ARP request for the guest: answer it
                    let mut r = Vec::new();
                    r.extend_from_slice(&GATEWAY_MAC);
                    r.extend_from_slice(&GUEST_MAC);
                    r.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2]);
                    r.extend_from_slice(&GUEST_MAC);
                    r.extend_from_slice(&GUEST);
                    r.extend_from_slice(&GATEWAY_MAC);
                    r.extend_from_slice(&GATEWAY);
                    nat.ingest(r);
                } else if f[12..14] == [0x08, 0x00] && f[23] == 17 && f[30..34] == GUEST {
                    assert_eq!(u16::from_be_bytes([f[36], f[37]]), 5353);
                    assert_eq!(&f[42..], b"ping");
                    got_ping = true;
                    let sport = u16::from_be_bytes([f[34], f[35]]);
                    let mut reply = udp_frame(GATEWAY_MAC, GUEST, GATEWAY, 5353, sport, b"pong");
                    reply[6..12].copy_from_slice(&GUEST_MAC);
                    nat.ingest(reply);
                }
            }
            let mut buf = [0u8; 64];
            if let Ok((n, _)) = client.recv_from(&mut buf) {
                pong = Some(buf[..n].to_vec());
                break;
            }
        }
        assert!(got_ping, "guest never saw the datagram");
        assert_eq!(pong.as_deref(), Some(&b"pong"[..]));
    }
}