//! MAC address translation for bridging over Wi-Fi.
//!
//! A wireless adapter only carries frames with its own MAC as the source
//! (the driver refuses others and access points drop them), so the guest's
//! frames leave with the host adapter's MAC and the replies are mapped back
//! to the guest by IP address, as VirtualBox and VMware do.
//!
//! * Outgoing: Ethernet source -> host MAC. ARP: the sender hardware address
//!   becomes the host MAC and the request is sent (so the target learns guest
//!   IP -> host MAC); because Wi-Fi drivers do not pass ARP replies to the
//!   capture, the host resolves the target itself (`SendARP`) and the answer is
//!   handed to the guest. Gratuitous ARPs for the guest's IPs are repeated every
//!   few seconds, as the network's own ARP requests for them never reach us.
//!   DHCP requests get the BROADCAST flag, chaddr = host MAC and a client
//!   identifier (option 61) with the guest MAC, so the DHCP server leases the
//!   guest its own address; replies (matched by xid) get chaddr = guest MAC back.
//!   IPv6 is dropped (NDP would need link-layer option rewriting and ICMPv6
//!   checksums; the guest falls back to IPv4).
//! * Incoming: unicast frames for the host MAC whose IPv4 destination (or
//!   ARP target) is a learned guest IP go to the guest with the destination
//!   MAC rewritten. Everything else for the host MAC is not ours (the host
//!   stack sees it anyway). Broadcast and multicast pass unchanged. We never
//!   answer for the host's addresses.

use std::net::Ipv4Addr;

const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86DD;

pub struct MacTranslator {
    host: [u8; 6],
    guest: [u8; 6],
    /// Guest IPs that map incoming unicast frames back (also DHCP leases).
    ips: Vec<Ipv4Addr>,
    /// Addresses the guest really sends from (announced to the network).
    own: Vec<Ipv4Addr>,
    /// ARP requests of the guest waiting for the host to resolve them: (target, guest IP).
    resolve: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Transaction ids of the guest's DHCP requests.
    xids: Vec<[u8; 4]>,
    ipv6_noted: bool,
}

fn ethertype(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[12], f[13]])
}

/// Internet checksum over `data` (even/odd length), starting from `init`.
fn sum16(data: &[u8], init: u32) -> u32 {
    let mut s = init;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [b] = chunks.remainder() {
        s += u32::from(*b) << 8;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

/// UDP checksum of the datagram `udp` between `src` and `dst`.
fn udp_checksum(src: &[u8], dst: &[u8], udp: &[u8]) -> u16 {
    let mut s = sum16(src, 0);
    s = sum16(dst, s);
    s += 17 + udp.len() as u32;
    let c = fold(sum16(udp, s));
    if c == 0 {
        0xFFFF
    } else {
        c
    }
}

impl MacTranslator {
    pub fn new(host: [u8; 6], guest: [u8; 6]) -> Self {
        MacTranslator { host, guest, ips: Vec::new(), own: Vec::new(), resolve: Vec::new(), xids: Vec::new(), ipv6_noted: false }
    }

    fn learn_own(&mut self, ip: Ipv4Addr) {
        self.learn(ip);
        if !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast() && !self.own.contains(&ip) {
            self.own.push(ip);
            if self.own.len() > 4 {
                self.own.remove(0);
            }
        }
    }

    fn learn(&mut self, ip: Ipv4Addr) {
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || self.ips.contains(&ip) {
            return;
        }
        if self.ips.len() >= 16 {
            self.ips.remove(0);
        }
        self.ips.push(ip);
    }

    /// Rewrites a frame from the guest for the wire. `false`: drop it.
    pub fn outgoing(&mut self, f: &mut Vec<u8>) -> bool {
        if f.len() < 14 {
            return false;
        }
        f[6..12].copy_from_slice(&self.host);
        match ethertype(f) {
            ETH_ARP if f.len() >= 42 => {
                // Ethernet/IPv4 ARP: sender hw at 22..28, sender ip at 28..32.
                if f[14..20] != [0, 1, 8, 0, 6, 4] {
                    return true;
                }
                let spa = Ipv4Addr::new(f[28], f[29], f[30], f[31]);
                let tpa = Ipv4Addr::new(f[38], f[39], f[40], f[41]);
                if f[22..28] == self.guest {
                    f[22..28].copy_from_slice(&self.host);
                }
                let op = u16::from_be_bytes([f[20], f[21]]);
                if op == 1 && spa != tpa {
                    // Wi-Fi drivers keep ARP to themselves (replies never reach the
                    // capture): the host resolves the target for the guest, see
                    // `arp_reply`. The request still goes out so the target (router)
                    // learns guest IP -> host MAC. Address probes (sender 0.0.0.0)
                    // are not sent at all.
                    if spa.is_unspecified() {
                        return false;
                    }
                    if !self.resolve.contains(&(tpa, spa)) {
                        self.resolve.push((tpa, spa));
                    }
                }
                self.learn_own(spa);
                true
            }
            ETH_IPV4 => {
                self.outgoing_ipv4(f);
                true
            }
            ETH_IPV6 => {
                if !self.ipv6_noted {
                    self.ipv6_noted = true;
                    eprintln!("bridge: Wi-Fi MAC translation drops IPv6 from the guest (IPv4 only)");
                }
                false
            }
            _ => true,
        }
    }

    fn outgoing_ipv4(&mut self, f: &mut Vec<u8>) {
        if f.len() < 34 || f[14] >> 4 != 4 {
            return;
        }
        self.learn_own(Ipv4Addr::new(f[26], f[27], f[28], f[29]));
        let ihl = usize::from(f[14] & 15) * 4;
        let udp = 14 + ihl;
        // DHCP client -> server (UDP 68 -> 67), BOOTREQUEST, not fragmented.
        if f[23] != 17 || ihl < 20 || f.len() < udp + 8 + 240 || f[20] & 0x1F != 0 || f[21] != 0 {
            return;
        }
        if u16::from_be_bytes([f[udp], f[udp + 1]]) != 68 || u16::from_be_bytes([f[udp + 2], f[udp + 3]]) != 67 {
            return;
        }
        let bootp = udp + 8;
        if f[bootp] != 1 {
            return;
        }
        self.outgoing_dhcp(f, udp);
    }

    /// DHCP request of the guest: BROADCAST flag (the reply must reach us as a
    /// broadcast, the network only knows the host MAC); chaddr becomes the host
    /// MAC (access points and routers bind the lease to the MAC they see) and a
    /// client identifier (option 61) carrying the guest MAC keeps the lease
    /// distinct from the host's own.
    fn outgoing_dhcp(&mut self, f: &mut Vec<u8>, udp: usize) {
        let bootp = udp + 8;
        f[bootp + 10] |= 0x80;
        let xid = [f[bootp + 4], f[bootp + 5], f[bootp + 6], f[bootp + 7]];
        if !self.xids.contains(&xid) {
            if self.xids.len() >= 8 {
                self.xids.remove(0);
            }
            self.xids.push(xid);
        }
        if f[bootp + 28..bootp + 34] == self.guest {
            f[bootp + 28..bootp + 34].copy_from_slice(&self.host);
        }
        let end = (udp + usize::from(u16::from_be_bytes([f[udp + 4], f[udp + 5]]))).min(f.len());
        let (mut i, mut has_id) = (bootp + 240, false);
        while i + 1 < end && f[i] != 255 {
            if f[i] == 0 {
                i += 1;
                continue;
            }
            has_id |= f[i] == 61;
            i += 2 + usize::from(f[i + 1]);
        }
        let i = i.min(end);
        let mut added = 0u16;
        if !has_id {
            let opt = [61, 7, 1, self.guest[0], self.guest[1], self.guest[2], self.guest[3], self.guest[4], self.guest[5]];
            f.splice(i..i, opt);
            added = opt.len() as u16;
        }
        let udp_len = u16::from_be_bytes([f[udp + 4], f[udp + 5]]) + added;
        f[udp + 4..udp + 6].copy_from_slice(&udp_len.to_be_bytes());
        let total = u16::from_be_bytes([f[16], f[17]]) + added;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        f[24] = 0;
        f[25] = 0;
        let hc = fold(sum16(&f[14..udp], 0));
        f[24..26].copy_from_slice(&hc.to_be_bytes());
        self.fix_udp_checksum(f, udp);
    }

    /// Recomputes a non-zero UDP checksum after a rewrite (0 stays 0).
    fn fix_udp_checksum(&self, f: &mut [u8], udp: usize) {
        if f[udp + 6] != 0 || f[udp + 7] != 0 {
            f[udp + 6] = 0;
            f[udp + 7] = 0;
            let len = usize::from(u16::from_be_bytes([f[udp + 4], f[udp + 5]])).min(f.len() - udp);
            let c = udp_checksum(&f[26..30], &f[30..34], &f[udp..udp + len]);
            f[udp + 6..udp + 8].copy_from_slice(&c.to_be_bytes());
        }
    }
    /// ARP requests of the guest that the host should resolve (drains the queue).
    pub fn take_resolve(&mut self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        std::mem::take(&mut self.resolve)
    }

    /// ARP reply to the guest: `target` is at `mac`.
    pub fn arp_reply(&self, target: Ipv4Addr, mac: [u8; 6], guest_ip: Ipv4Addr) -> Vec<u8> {
        let mut f = Vec::with_capacity(42);
        f.extend_from_slice(&self.guest);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ETH_ARP.to_be_bytes());
        f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&target.octets());
        f.extend_from_slice(&self.guest);
        f.extend_from_slice(&guest_ip.octets());
        f
    }

    /// Gratuitous ARPs that tell the network the guest IPs live at the host
    /// MAC (the network's own ARP requests for them never reach the capture).
    pub fn announcements(&self) -> Vec<Vec<u8>> {
        self.own
            .iter()
            .map(|ip| {
                let mut f = Vec::with_capacity(42);
                f.extend_from_slice(&[0xFF; 6]);
                f.extend_from_slice(&self.host);
                f.extend_from_slice(&ETH_ARP.to_be_bytes());
                f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
                f.extend_from_slice(&self.host);
                f.extend_from_slice(&ip.octets());
                f.extend_from_slice(&[0; 6]);
                f.extend_from_slice(&ip.octets());
                f
            })
            .collect()
    }

    /// Whether a captured frame is for the guest, rewriting it if needed.
    pub fn incoming(&mut self, f: &mut [u8]) -> bool {
        if f.len() < 14 || f[6..12] == self.host || f[6..12] == self.guest {
            // our own (or the host's) transmissions
            return false;
        }
        let ty = ethertype(f);
        if ty == ETH_IPV6 {
            return false;
        }
        if ty == ETH_IPV4 {
            self.dhcp_reply(f);
        }
        if f[0] & 1 == 1 {
            return true;
        }
        if f[0..6] != self.host {
            return false;
        }
        let target = match ty {
            ETH_IPV4 if f.len() >= 34 => Ipv4Addr::new(f[30], f[31], f[32], f[33]),
            ETH_ARP if f.len() >= 42 && f[14..20] == [0, 1, 8, 0, 6, 4] => {
                // reply (or unicast request) for a guest IP: fix the target hardware address
                let ip = Ipv4Addr::new(f[38], f[39], f[40], f[41]);
                if self.ips.contains(&ip) && f[32..38] == self.host {
                    f[32..38].copy_from_slice(&self.guest);
                }
                ip
            }
            _ => return false,
        };
        if !self.ips.contains(&target) {
            return false;
        }
        f[0..6].copy_from_slice(&self.guest);
        true
    }

    /// DHCP server -> client reply to one of the guest's requests (matched by
    /// transaction id): chaddr goes back to the guest MAC and the leased
    /// address is remembered so its unicast traffic is mapped back.
    fn dhcp_reply(&mut self, f: &mut [u8]) {
        if f.len() < 34 || f[14] >> 4 != 4 || f[23] != 17 {
            return;
        }
        let udp = 14 + usize::from(f[14] & 15) * 4;
        let b = udp + 8;
        if f.len() < b + 240 || u16::from_be_bytes([f[udp], f[udp + 1]]) != 67 || f[b] != 2 || !self.xids.contains(&[f[b + 4], f[b + 5], f[b + 6], f[b + 7]]) {
            return;
        }
        if f[b + 28..b + 34] == self.host {
            f[b + 28..b + 34].copy_from_slice(&self.guest);
            self.fix_udp_checksum(f, udp);
        }
        self.learn(Ipv4Addr::new(f[b + 16], f[b + 17], f[b + 18], f[b + 19]));
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const HOST: [u8; 6] = [0x04, 0xCF, 0x4B, 1, 2, 3];
    const GUEST: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    const GW: [u8; 6] = [0xAA, 0xBB, 0xCC, 0, 0, 1];

    fn eth(dst: [u8; 6], src: [u8; 6], ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ty.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn arp(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0, 1, 8, 0, 6, 4];
        p.extend_from_slice(&op.to_be_bytes());
        p.extend_from_slice(&sha);
        p.extend_from_slice(&spa);
        p.extend_from_slice(&tha);
        p.extend_from_slice(&tpa);
        p
    }

    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8], csum: bool) -> Vec<u8> {
        let udp_len = 8 + data.len();
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let total = (20 + udp_len) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let hc = fold(sum16(&ip, 0));
        ip[10..12].copy_from_slice(&hc.to_be_bytes());
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(data);
        if csum {
            let c = udp_checksum(&src, &dst, &udp);
            udp[6..8].copy_from_slice(&c.to_be_bytes());
        }
        ip.extend_from_slice(&udp);
        ip
    }

    fn dhcp(op: u8, yiaddr: [u8; 4], chaddr: [u8; 6]) -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[0] = op;
        b[1] = 1;
        b[2] = 6;
        b[16..20].copy_from_slice(&yiaddr);
        b[4..8].copy_from_slice(&[1, 2, 3, 4]);
        b[28..34].copy_from_slice(&chaddr);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend_from_slice(&[53, 1, 1, 255]);
        b
    }

    #[test]
    fn arp_request_is_resolved_by_the_host() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let mut f = eth([0xFF; 6], GUEST, ETH_ARP, &arp(1, GUEST, [192, 168, 1, 50], [0; 6], [192, 168, 1, 1]));
        assert!(t.outgoing(&mut f), "sent so the router learns the guest IP");
        assert_eq!(f[22..28], HOST);
        assert_eq!(t.take_resolve(), vec![(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 50))]);
        assert!(t.ips.contains(&Ipv4Addr::new(192, 168, 1, 50)));
        let r = t.arp_reply(Ipv4Addr::new(192, 168, 1, 1), GW, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(r, eth(GUEST, GW, ETH_ARP, &arp(2, GW, [192, 168, 1, 1], GUEST, [192, 168, 1, 50])));
    }

    #[test]
    fn gratuitous_arp_gets_host_mac_and_is_announced() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let mut f = eth([0xFF; 6], GUEST, ETH_ARP, &arp(1, GUEST, [192, 168, 1, 50], [0; 6], [192, 168, 1, 50]));
        assert!(t.outgoing(&mut f));
        assert_eq!(f[6..12], HOST);
        assert_eq!(f[22..28], HOST);
        let a = t.announcements();
        assert_eq!(a, vec![eth([0xFF; 6], HOST, ETH_ARP, &arp(1, HOST, [192, 168, 1, 50], [0; 6], [192, 168, 1, 50]))]);
    }

    #[test]
    fn arp_probe_not_learned() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let mut f = eth([0xFF; 6], GUEST, ETH_ARP, &arp(1, GUEST, [0; 4], [0; 6], [192, 168, 1, 50]));
        assert!(!t.outgoing(&mut f));
        assert!(t.ips.is_empty());
        assert!(t.take_resolve().is_empty());
    }

    #[test]
    fn arp_reply_to_guest() {
        let mut t = MacTranslator::new(HOST, GUEST);
        t.learn(Ipv4Addr::new(192, 168, 1, 50));
        let mut f = eth(HOST, GW, ETH_ARP, &arp(2, GW, [192, 168, 1, 1], HOST, [192, 168, 1, 50]));
        assert!(t.incoming(&mut f));
        assert_eq!(f[0..6], GUEST);
        assert_eq!(f[32..38], GUEST);
        // reply for the host's own IP: not ours
        let mut g = eth(HOST, GW, ETH_ARP, &arp(2, GW, [192, 168, 1, 1], HOST, [192, 168, 1, 7]));
        assert!(!t.incoming(&mut g));
    }

    #[test]
    fn arp_request_for_guest_is_broadcast_through() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let orig = eth([0xFF; 6], GW, ETH_ARP, &arp(1, GW, [192, 168, 1, 1], [0; 6], [192, 168, 1, 50]));
        let mut f = orig.clone();
        assert!(t.incoming(&mut f));
        assert_eq!(f, orig);
    }

    #[test]
    fn dhcp_discover_broadcast_flag_and_checksum() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let data = dhcp(1, [0; 4], GUEST);
        let ip = ipv4_udp([0; 4], [255; 4], 68, 67, &data, true);
        let mut f = eth([0xFF; 6], GUEST, ETH_IPV4, &ip);
        assert!(t.outgoing(&mut f));
        assert_eq!(f[6..12], HOST);
        let bootp = 14 + 20 + 8;
        assert_eq!(f[bootp + 10] & 0x80, 0x80);
        assert_eq!(f[bootp + 28..bootp + 34], HOST, "chaddr is the MAC the network sees");
        let opts = &f[bootp + 240..];
        assert_eq!(opts, [53, 1, 1, 61, 7, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56, 255], "client id = guest MAC");
        assert_eq!(usize::from(u16::from_be_bytes([f[16], f[17]])), f.len() - 14);
        assert_eq!(fold(sum16(&f[14..34], 0)), 0, "IP header checksum");
        // checksum valid: sum over pseudo header + udp == 0xFFFF
        let udp = &f[34..];
        let mut s = sum16(&f[26..30], 0);
        s = sum16(&f[30..34], s);
        s += 17 + udp.len() as u32;
        assert_eq!(fold(sum16(udp, s)), 0);
        assert!(t.ips.is_empty(), "0.0.0.0 is not a guest address");
    }

    #[test]
    fn dhcp_without_udp_checksum_stays_zero() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let ip = ipv4_udp([0; 4], [255; 4], 68, 67, &dhcp(1, [0; 4], GUEST), false);
        let mut f = eth([0xFF; 6], GUEST, ETH_IPV4, &ip);
        assert!(t.outgoing(&mut f));
        assert_eq!(f[40..42], [0, 0]);
        assert_eq!(f[14 + 20 + 8 + 10] & 0x80, 0x80);
    }

    #[test]
    fn dhcp_ack_teaches_guest_ip_and_unicast_maps_back() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let mut req = eth([0xFF; 6], GUEST, ETH_IPV4, &ipv4_udp([0; 4], [255; 4], 68, 67, &dhcp(1, [0; 4], GUEST), true));
        assert!(t.outgoing(&mut req));
        let ip = ipv4_udp([192, 168, 1, 1], [255; 4], 67, 68, &dhcp(2, [192, 168, 1, 60], HOST), true);
        let mut f = eth([0xFF; 6], GW, ETH_IPV4, &ip);
        assert!(t.incoming(&mut f));
        assert_eq!(f[14 + 20 + 8 + 28..14 + 20 + 8 + 34], GUEST, "chaddr back to the guest");
        let mut s = sum16(&f[26..30], 0);
        s = sum16(&f[30..34], s);
        s += 17 + f[34..].len() as u32;
        assert_eq!(fold(sum16(&f[34..], s)), 0, "UDP checksum");
        let ip = ipv4_udp([8, 8, 8, 8], [192, 168, 1, 60], 53, 1000, b"x", true);
        let mut g = eth(HOST, GW, ETH_IPV4, &ip);
        assert!(t.incoming(&mut g));
        assert_eq!(g[0..6], GUEST);
        // traffic to the host's own IP is not forwarded
        let ip = ipv4_udp([8, 8, 8, 8], [192, 168, 1, 7], 53, 1000, b"x", true);
        let mut h = eth(HOST, GW, ETH_IPV4, &ip);
        assert!(!t.incoming(&mut h));
    }

    #[test]
    fn own_frames_and_ipv6_dropped() {
        let mut t = MacTranslator::new(HOST, GUEST);
        let mut f = eth([0xFF; 6], HOST, ETH_ARP, &arp(1, HOST, [1, 2, 3, 4], [0; 6], [1, 2, 3, 5]));
        assert!(!t.incoming(&mut f));
        let mut v6 = eth([0x33, 0x33, 0, 0, 0, 1], GUEST, ETH_IPV6, &[0; 40]);
        assert!(!t.outgoing(&mut v6));
        let mut v6in = eth([0x33, 0x33, 0, 0, 0, 1], GW, ETH_IPV6, &[0; 40]);
        assert!(!t.incoming(&mut v6in));
    }
}
