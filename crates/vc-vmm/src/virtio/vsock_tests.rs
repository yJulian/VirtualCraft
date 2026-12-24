//! Tests of the vsock device with clients in memory and a guest that writes
//! its packets by hand.

use std::time::Instant;

use super::*;
use crate::virtio::test_queue::TestQueue;

/// What the device did with the client's end.
#[derive(Default)]
struct Output {
    data: Vec<u8>,
    closed: bool,
}

/// A client's end of a stream.
#[derive(Default)]
struct Pipe {
    /// Bytes the client sent, and whether it ended.
    input: Mutex<(VecDeque<u8>, bool)>,
    arrived: Condvar,
    output: Mutex<Output>,
    /// The client does not read.
    blocked: Mutex<bool>,
    unblocked: Condvar,
}

impl HostStream for Pipe {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut i = self.arrived.wait_while(self.input.lock().unwrap(), |i| i.0.is_empty() && !i.1).unwrap();
        let n = i.0.len().min(buf.len());
        for (b, v) in buf.iter_mut().zip(i.0.drain(..n)) {
            *b = v;
        }
        Ok(n)
    }

    fn write(&self, data: &[u8]) -> io::Result<usize> {
        drop(self.unblocked.wait_while(self.blocked.lock().unwrap(), |b| *b).unwrap());
        self.output.lock().unwrap().data.extend_from_slice(data);
        Ok(data.len())
    }

    fn finish_writing(&self) {}

    fn close(&self) {
        self.output.lock().unwrap().closed = true;
        self.end();
    }
}

impl Pipe {
    fn send(&self, data: &[u8]) {
        self.input.lock().unwrap().0.extend(data);
        self.arrived.notify_all();
    }

    fn end(&self) {
        self.input.lock().unwrap().1 = true;
        self.arrived.notify_all();
    }

    fn block(&self, on: bool) {
        *self.blocked.lock().unwrap() = on;
        self.unblocked.notify_all();
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap().data).into_owned()
    }

    fn received(&self) -> usize {
        self.output.lock().unwrap().data.len()
    }

    fn closed(&self) -> bool {
        self.output.lock().unwrap().closed
    }
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(5), "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

struct Guest {
    mem: GuestMemory,
    hub: Arc<Hub>,
    dev: Vsock,
    tx: TestQueue,
    rx: TestQueue,
}

impl Guest {
    fn new() -> Guest {
        let mem = GuestMemory::new(&[(0, 1 << 20)]).unwrap();
        let hub = Arc::new(Hub::default());
        let (tx, rx) = (TestQueue::new(&mem, 0x1000), TestQueue::new(&mem, 0x2000));
        Guest { dev: Vsock::new(hub.clone()), mem, hub, tx, rx }
    }

    fn client(&self, first: &str) -> Arc<Pipe> {
        let p = Arc::new(Pipe::default());
        p.send(first.as_bytes());
        self.hub.client(p.clone());
        p
    }

    fn wait_links(&self, n: usize) {
        eventually("clients", || self.hub.state().links.len() == n);
    }

    fn send(&mut self, h: Header, data: &[u8]) {
        self.mem.write(0x10000, &h.bytes()).unwrap();
        self.mem.write(0x20000, data).unwrap();
        self.tx.add(&self.mem, &[(0x10000, HEADER as u32, false), (0x20000, data.len() as u32, false)]);
        assert!(self.dev.transmit(&mut self.tx.queue, &self.mem));
    }

    /// A packet of the connection `key` with a receive buffer of 64 KiB.
    fn op(&mut self, key: Key, op: u16, flags: u32, data: &[u8]) {
        let h = Header {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: key.guest,
            dst_port: key.host,
            len: data.len() as u32,
            buf_alloc: 1 << 16,
            ..key.packet(op, flags)
        };
        self.send(h, data);
    }

    /// The next packet for the guest.
    fn recv(&mut self) -> Option<(Header, Vec<u8>)> {
        self.hub.state().has_packets().then_some(())?;
        self.rx.add(&self.mem, &[(0x30000, 4096, true)]);
        assert!(self.dev.deliver(&mut self.rx.queue, &self.mem));
        let len = self.rx.used(&self.mem)[0].1 as usize;
        let mut b = vec![0; len];
        self.mem.read(0x30000, &mut b).unwrap();
        let h = Header::parse(b[..HEADER].try_into().unwrap());
        assert_eq!(h.len as usize, len - HEADER);
        Some((h, b.split_off(HEADER)))
    }

    fn wait_recv(&mut self) -> (Header, Vec<u8>) {
        eventually("packet", || self.hub.state().has_packets());
        self.recv().unwrap()
    }

    /// A connection of the guest to port 80 of the host.
    fn accepted(&mut self) -> (Arc<Pipe>, Key) {
        let p = self.client("ACCEPT 80\n");
        self.wait_links(1);
        let key = Key { host: 80, guest: 1000 };
        self.op(key, OP_REQUEST, 0, &[]);
        assert_eq!(self.recv().unwrap().0.op, OP_RESPONSE);
        eventually("greeting", || p.text() == "OK 1000\n");
        (p, key)
    }
}

#[test]
fn host_connects_to_the_guest() {
    let mut g = Guest::new();
    let p = g.client("CONNECT 22\nhello");
    let (h, _) = g.wait_recv();
    assert_eq!((h.src_cid, h.dst_cid, h.dst_port, h.op, h.kind), (2, 3, 22, OP_REQUEST, TYPE_STREAM));
    assert_eq!((h.src_port, h.buf_alloc), (FIRST_HOST_PORT, BUF_ALLOC));
    assert_eq!(p.text(), "", "no answer before the guest's");
    let key = Key { host: h.src_port, guest: 22 };
    g.op(key, OP_RESPONSE, 0, &[]);
    // What the client sent right after its line reaches the guest.
    let (h, data) = g.wait_recv();
    assert_eq!((h.op, &data[..]), (OP_RW, &b"hello"[..]));
    g.op(key, OP_RW, 0, b"world");
    eventually("data", || p.text() == format!("OK {FIRST_HOST_PORT}\nworld"));
    // The client ends its direction, then the guest closes.
    p.end();
    let (h, _) = g.wait_recv();
    assert_eq!((h.op, h.flags), (OP_SHUTDOWN, SHUT_SEND));
    g.op(key, OP_RW, 0, b"!");
    g.op(key, OP_SHUTDOWN, SHUT_RCV | SHUT_SEND, &[]);
    assert_eq!(g.recv().unwrap().0.op, OP_RST);
    eventually("closed", || p.closed());
    assert!(p.text().ends_with("world!"), "data before the end is delivered");
    eventually("slot", || g.hub.clients.load(Ordering::Relaxed) == 0);
    assert!(g.hub.state().links.is_empty());
}

#[test]
fn refusals_and_bad_commands() {
    let mut g = Guest::new();
    let p = g.client("CONNECT 23\n");
    let (h, _) = g.wait_recv();
    g.op(Key { host: h.src_port, guest: 23 }, OP_RST, 0, &[]);
    eventually("refused", || p.closed() && p.text() == "ERR refused\n");
    for line in ["GET / HTTP/1.1\n", "CONNECT\n", "CONNECT x\n", "CONNECT 4294967295\n", "ACCEPT 1073741824\n"] {
        let p = g.client(line);
        eventually(line, || p.closed() && p.text().starts_with("ERR use"));
    }
    let p = g.client(&"x".repeat(1000));
    eventually("endless line", || p.closed() && p.text() == "ERR no command\n");
    // Nobody accepts this port.
    g.op(Key { host: 81, guest: 5 }, OP_REQUEST, 0, &[]);
    let (h, _) = g.recv().unwrap();
    assert_eq!((h.op, h.src_port, h.dst_port), (OP_RST, 81, 5));
    // A client that stopped waiting is not connected.
    let p = g.client("ACCEPT 81\n");
    p.end();
    eventually("gone", || p.closed());
    g.op(Key { host: 81, guest: 5 }, OP_REQUEST, 0, &[]);
    assert_eq!(g.recv().unwrap().0.op, OP_RST);
    // Other addresses do not exist, whatever the packet; resets are not answered.
    let h = Header { src_cid: 3, dst_cid: 9, src_port: 5, dst_port: 6, op: OP_REQUEST, kind: 1, ..Header::default() };
    g.send(h, &[]);
    assert_eq!(g.recv().unwrap().0, Header { src_cid: 9, dst_cid: 3, src_port: 6, dst_port: 5, op: OP_RST, ..h });
    g.send(Header { op: OP_RST, ..h }, &[]);
    g.send(Header { src_cid: 7, dst_cid: 2, ..h }, &[]);
    assert_eq!(g.recv(), None);
}

#[test]
fn credit_towards_the_guest() {
    let mut g = Guest::new();
    let (p, _) = g.accepted();
    // At most the 64 KiB it announced.
    p.send(&vec![7; 100_000]);
    let mut got = 0;
    while got < 1 << 16 {
        let (h, data) = g.wait_recv();
        assert_eq!(h.op, OP_RW);
        got += data.len();
    }
    assert_eq!(got, 1 << 16);
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(g.recv(), None, "no credit left");
    let update = |fwd_cnt, buf_alloc| Header {
        src_cid: GUEST_CID,
        dst_cid: HOST_CID,
        src_port: 1000,
        dst_port: 80,
        op: OP_CREDIT_UPDATE,
        kind: TYPE_STREAM,
        fwd_cnt,
        buf_alloc,
        ..Header::default()
    };
    // Figures that make no sense give no credit.
    g.send(update(u32::MAX, 10), &[]);
    assert_eq!(g.recv(), None);
    g.send(update(1 << 16, 1 << 16), &[]);
    while got < 100_000 {
        got += g.wait_recv().1.len();
    }
    assert_eq!(got, 100_000);
}

#[test]
fn credit_of_the_guest() {
    let mut g = Guest::new();
    let (p, key) = g.accepted();
    let all = BUF_ALLOC as usize;
    let fill = |g: &mut Guest| (0..all / 65536).for_each(|_| g.op(key, OP_RW, 0, &[1; 65536]));
    // The client does not read, so the credit runs out.
    p.block(true);
    fill(&mut g);
    assert_eq!(g.recv(), None);
    g.op(key, OP_CREDIT_REQUEST, 0, &[]);
    let (h, _) = g.recv().unwrap();
    assert_eq!((h.op, h.buf_alloc, h.fwd_cnt), (OP_CREDIT_UPDATE, BUF_ALLOC, 0));
    // Reading gives credit back without being asked.
    p.block(false);
    eventually("delivered", || p.received() == 8 + all);
    eventually("credit", || g.hub.state().links.values().all(|l| l.fwd_cnt == BUF_ALLOC));
    let mut fwd = 0;
    while let Some((h, _)) = g.recv() {
        assert_eq!(h.op, OP_CREDIT_UPDATE);
        fwd = h.fwd_cnt;
    }
    assert_eq!(fwd, BUF_ALLOC);
    // More than the credit: the guest loses the connection.
    p.block(true);
    fill(&mut g);
    g.op(key, OP_RW, 0, &[1]);
    assert_eq!(g.recv().unwrap().0.op, OP_RST);
    p.block(false);
    eventually("closed", || p.closed());
    assert_eq!(p.received(), 8 + 2 * all, "what was within the credit is delivered");
}

#[test]
fn restore_and_reset_drop_connections_but_not_waiting_clients() {
    let mut g = Guest::new();
    let (p, key) = g.accepted();
    let waiting = g.client("ACCEPT 81\n");
    g.wait_links(2);
    let state = g.dev.save_state().unwrap();
    g.dev.restore_state(&state).unwrap();
    eventually("closed", || p.closed());
    // The event waits for a buffer of the guest, and comes once.
    let mut ev = TestQueue::new(&g.mem, 0x3000);
    assert!(!g.dev.event(&mut ev.queue, &g.mem));
    g.mem.write_u64(0x40000, u64::MAX).unwrap();
    ev.add(&g.mem, &[(0x40000, 8, true)]);
    ev.add(&g.mem, &[(0x40000, 8, true)]);
    assert!(g.dev.event(&mut ev.queue, &g.mem));
    assert!(!g.dev.event(&mut ev.queue, &g.mem));
    assert_eq!((ev.used(&g.mem), g.mem.read_u32(0x40000).unwrap()), (vec![(0, 4)], EVENT_TRANSPORT_RESET));
    // Data on the old connection is refused.
    g.op(key, OP_RW, 0, b"x");
    assert_eq!(g.recv().unwrap().0.op, OP_RST);
    g.dev.reset();
    g.op(Key { host: 81, guest: 7 }, OP_REQUEST, 0, &[]);
    assert_eq!(g.recv().unwrap().0.op, OP_RESPONSE);
    eventually("accepted", || waiting.text() == "OK 7\n");
}

#[test]
fn clients_and_replies_are_limited() {
    let mut g = Guest::new();
    let all: Vec<_> = (0..MAX_CLIENTS).map(|_| g.client("ACCEPT 80\n")).collect();
    assert!(g.client("ACCEPT 80\n").closed());
    for p in &all {
        p.end();
    }
    eventually("slots", || g.hub.clients.load(Ordering::Relaxed) == 0);
    for guest in 0..3000 {
        g.op(Key { host: 9, guest }, OP_REQUEST, 0, &[]);
    }
    assert_eq!(g.hub.state().replies.len(), MAX_REPLIES);
}

/// Whatever the guest sends, the device survives and keeps its limits.
#[test]
fn hostile_packets() {
    let mut g = Guest::new();
    let mut seed = 0x1234_5678_9ABC_DEF1u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let pipes: Vec<_> = (0..8).map(|i| g.client(&format!("ACCEPT {}\n", i % 4))).collect();
    g.wait_links(8);
    for _ in 0..20_000 {
        let h = Header {
            src_cid: if rnd() % 16 == 0 { rnd() } else { GUEST_CID },
            dst_cid: if rnd() % 16 == 0 { rnd() } else { HOST_CID },
            src_port: (rnd() % 3) as u32,
            dst_port: (rnd() % 5) as u32,
            len: if rnd() % 4 == 0 { rnd() as u32 } else { (rnd() % 5000) as u32 },
            kind: if rnd() % 16 == 0 { rnd() as u16 } else { TYPE_STREAM },
            op: (rnd() % 9) as u16,
            flags: rnd() as u32,
            buf_alloc: rnd() as u32,
            fwd_cnt: rnd() as u32,
        };
        g.mem.write(0x10000, &h.bytes()).unwrap();
        let mut bufs = vec![(0x10000, (rnd() % 80) as u32, false)];
        for _ in 0..rnd() % 3 {
            let addr = if rnd() % 8 == 0 { rnd() } else { 0x10000 + rnd() % (1 << 19) };
            let len = if rnd() % 8 == 0 { u32::MAX } else { (rnd() % 5000) as u32 };
            bufs.push((addr, len, rnd() % 4 == 0));
        }
        g.tx.add(&g.mem, &bufs);
        g.dev.transmit(&mut g.tx.queue, &g.mem);
        if rnd() % 2 == 0 {
            g.rx.add(&g.mem, &[(0x30000, (rnd() % 5000) as u32, rnd() % 8 != 0)]);
            g.dev.deliver(&mut g.rx.queue, &g.mem);
        }
        let st = g.hub.state();
        assert!(st.replies.len() <= MAX_REPLIES);
        assert!(st.links.values().all(|l| l.to_host.len() <= BUF_ALLOC as usize));
    }
    g.hub.detach();
    for p in &pipes {
        p.end();
    }
    eventually("all threads ended", || g.hub.clients.load(Ordering::Relaxed) == 0);
}
