//! Targets: network packet handling (NAT, switch, DHCP), the guest RPC
//! channel with copy and paste / drag and drop, and the VM state file.

use std::time::{Duration, Instant};

use super::Cur;
use crate::guest_rpc::{GuestRpc, Regs};
use crate::nat::{checksum, Lan, Nat};
use crate::netswitch::{Dhcp, Switch};

fn frame_checksum(proto: u8, src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> u16 {
    let mut p = Vec::new();
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&[0, proto]);
    p.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    p.extend_from_slice(segment);
    checksum(&p)
}

/// An Ethernet/IPv4 frame with valid checksums around a fuzz payload, or
/// (sometimes) plain garbage.
fn frame(cur: &mut Cur, gateway: [u8; 4], guest: [u8; 4]) -> Vec<u8> {
    if cur.u8() % 6 == 0 {
        let n = cur.below(120);
        return cur.bytes(n);
    }
    let dst_ip = match cur.u8() % 6 {
        0 => [255, 255, 255, 255],
        1 => [224, 0, 0, cur.u8()],
        2 => [cur.u8(), cur.u8(), cur.u8(), cur.u8()],
        _ => gateway,
    };
    let src_ip = if cur.u8() % 4 == 0 { [cur.u8(), cur.u8(), cur.u8(), cur.u8()] } else { guest };
    let rnd = cur.u8();
    let proto = cur.pick(&[17u8, 6, 6, 17, 1, rnd]);
    // Ports that lead nowhere dangerous on the host (the NAT would connect to them).
    let ports = [9u16, 7, 53, 67, 68, 12345];
    let (sport, dport) = (40000 + cur.below(8) as u16, cur.pick(&ports));
    let mut seg = Vec::new();
    match proto {
        17 => {
            let n = cur.below(300);
            let body = if dport == 67 {
                // A DHCP request, mostly well-formed.
                let mut b = vec![0u8; 240];
                b[0] = 1;
                b[1] = 1;
                b[2] = 6;
                b[236..240].copy_from_slice(&[99, 130, 83, 99]);
                for i in 28..34 {
                    b[i] = cur.u8();
                }
                for _ in 0..cur.below(6) {
                    let rnd = cur.u8();
                    b.push(cur.pick(&[53u8, 50, 54, 61, 12, 55, 0, 255, rnd]));
                    let l = cur.below(8);
                    b.push(l as u8);
                    b.extend(cur.bytes(l));
                }
                b
            } else {
                cur.bytes(n)
            };
            seg.extend_from_slice(&sport.to_be_bytes());
            seg.extend_from_slice(&dport.to_be_bytes());
            seg.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
            seg.extend_from_slice(&[0, 0]);
            seg.extend_from_slice(&body);
            let c = frame_checksum(17, src_ip, dst_ip, &seg);
            seg[6..8].copy_from_slice(&c.to_be_bytes());
        }
        6 => {
            let body = if cur.u8() % 2 == 0 { Vec::new() } else { let n = cur.below(200); cur.bytes(n) };
            seg.extend_from_slice(&sport.to_be_bytes());
            seg.extend_from_slice(&dport.to_be_bytes());
            seg.extend_from_slice(&cur.u32().to_be_bytes());
            seg.extend_from_slice(&cur.u32().to_be_bytes());
            seg.push(5 << 4);
            let rnd = cur.u8();
            seg.push(cur.pick(&[0x02u8, 0x10, 0x18, 0x11, 0x04, 0x01, 0x12, rnd]));
            seg.extend_from_slice(&cur.u16().to_be_bytes());
            seg.extend_from_slice(&[0, 0, 0, 0]);
            seg.extend_from_slice(&body);
            let c = frame_checksum(6, src_ip, dst_ip, &seg);
            seg[16..18].copy_from_slice(&c.to_be_bytes());
        }
        _ => {
            let n = cur.below(60);
            seg = cur.bytes(n);
        }
    }
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((20 + seg.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 0, if cur.u8() % 8 == 0 { 0x20 } else { 0x40 }, if cur.u8() % 8 == 0 { cur.u8() } else { 0 }, 64, proto, 0, 0]);
    ip.extend_from_slice(&src_ip);
    ip.extend_from_slice(&dst_ip);
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&seg);
    let mut f = Vec::new();
    f.extend_from_slice(&if cur.u8() % 4 == 0 { [0xFF; 6] } else { [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02] });
    f.extend_from_slice(&[0x52, 0x54, 0, 0x12, 0x34, cur.u8() % 4]);
    f.extend_from_slice(&if cur.u8() % 16 == 0 { [0x08, 0x06] } else { [0x08, 0x00] });
    f.extend_from_slice(&ip);
    if cur.u8() % 16 == 0 {
        f.truncate(cur.below(f.len() + 1));
    }
    f
}

/// Frames of a guest into the user-mode NAT of a host-only network (no
/// internet, no DNS: the only host sockets are connects to 127.0.0.1).
pub fn nat(data: &[u8]) {
    let mut cur = Cur::new(data);
    let lan = Lan { internet: cur.u8() % 2 == 0, dns: None, ..Lan::nat() };
    let (gateway, guest) = (lan.gateway, crate::nat::GUEST);
    let mut nat = Nat::new(lan, Vec::new(), Vec::new(), Box::new(|_| {}));
    for _ in 0..1 + cur.below(40) {
        let f = frame(&mut cur, gateway, guest);
        nat.ingest(f);
        nat.poll();
        if cur.u8() % 4 == 0 {
            nat.service();
            nat.poll();
        }
    }
}

/// Frames into the learning switch and its DHCP server.
pub fn netswitch(data: &[u8]) {
    let mut cur = Cur::new(data);
    let subnet = [10, 77, cur.u8()];
    let mut sw: Switch<u32> = Switch::new(if cur.u8() % 2 == 0 { Some(Dhcp::new(subnet)) } else { None });
    let start = Instant::now();
    for i in 0..1 + cur.below(60) {
        let now = start + Duration::from_millis(i as u64 * 500 + cur.below(1000) as u64);
        match cur.u8() % 8 {
            0 => {
                let _ = sw.join(cur.below(5) as u32, now);
            }
            1 => sw.leave(cur.below(5) as u32),
            2 => {
                let _ = sw.expire(now + Duration::from_secs(cur.below(120) as u64));
            }
            3 => sw.claim([0x52, 0x54, 0, 0, 0, cur.u8()], [subnet[0], subnet[1], subnet[2], cur.u8()]),
            _ => {
                let f = frame(&mut cur, [subnet[0], subnet[1], subnet[2], 1], [0, 0, 0, 0]);
                let _ = sw.frame(cur.below(5) as u32, &f, now);
            }
        }
    }
    let _ = (sw.is_empty(), sw.ports());
}

fn rpc_message(rpc: &mut GuestRpc, id: u32, cookie: (u32, u32), text: &[u8]) {
    let regs = |kind: u32, ebx: u32| Regs { ebx, ecx: kind << 16, edx: id << 16, esi: cookie.0, edi: cookie.1 };
    rpc.message(regs(1, text.len() as u32));
    for chunk in text.chunks(4) {
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        rpc.message(regs(2, u32::from_le_bytes(w)));
    }
}

/// A guest talking to the host over the VMware backdoor message channel:
/// RPCI requests, the tools loop (TCLO), copy and paste packets, and raw
/// register values.
pub fn guest_rpc(data: &[u8]) {
    let mut cur = Cur::new(data);
    let mut rpc = GuestRpc::new(cur.u8() % 2 == 0, 1 + cur.below(4));
    let mut channels: Vec<(u32, (u32, u32), bool)> = Vec::new();
    for _ in 0..1 + cur.below(60) {
        match cur.u8() % 10 {
            0 | 1 => {
                let tclo = cur.u8() % 2 == 0;
                let proto = if tclo { 0x4F4C_4354 } else { 0x4943_5052 } | if cur.u8() % 2 == 0 { 0x8000_0000 } else { 0 };
                let out = rpc.message(Regs { ebx: proto, ecx: 0, edx: 0, esi: 0, edi: 0 });
                if out.ecx >> 16 & 1 != 0 {
                    channels.push((out.edx >> 16, (out.esi, out.edi), tclo));
                }
            }
            2..=5 if !channels.is_empty() => {
                let (id, cookie, tclo) = channels[cur.below(channels.len())];
                let text: Vec<u8> = match cur.u8() % 10 {
                    0 => {
                        // A copy and paste / drag and drop packet.
                        let mut t = b"dnd.transport ".to_vec();
                        let n = cur.below(200);
                        t.extend(cur.bytes(n));
                        t
                    }
                    1 if tclo => format!("OK ATR {}", cur.pick(&["toolbox", "toolbox-dnd", "vc-agent"])).into_bytes(),
                    2 => {
                        let n = cur.below(100);
                        let mut t = cur.pick(&["vc.clipboard.part ", "vc.clipboard.set ", "vc.clipboard.img 0 2 ", "vc.clipboard.img 1 2 ", "vc.file.capability a 1", "info-set guestinfo.vc.setup done", "tools.capability.resolution_server a 1", "tools.capability.display_topology_set 1", "vc.clipboard.capability x 1"]).as_bytes().to_vec();
                        t.extend(cur.bytes(n).iter().map(|b| b'A' + b % 26));
                        t
                    }
                    _ => {
                        let n = cur.below(60);
                        cur.bytes(n)
                    }
                };
                rpc_message(&mut rpc, id, cookie, &text);
                // Read whatever the host answers.
                let regs = |kind: u32, ebx: u32| Regs { ebx, ecx: kind << 16, edx: id << 16, esi: cookie.0, edi: cookie.1 };
                let r = rpc.message(regs(3, 0));
                for _ in 0..(r.ebx as usize).div_ceil(4).min(1 << 12) {
                    rpc.message(regs(4, 0));
                }
                rpc.message(regs(5, 0));
            }
            6 => {
                if let Some(i) = (!channels.is_empty()).then(|| cur.below(channels.len())) {
                    let (id, cookie, _) = channels.remove(i);
                    rpc.message(Regs { ebx: 0, ecx: 6 << 16, edx: id << 16, esi: cookie.0, edi: cookie.1 });
                }
            }
            7 => {
                // Host side: resolution, clock, clipboard and drops.
                match cur.u8() % 6 {
                    0 => rpc.request_screen_size(cur.below(5), cur.u32(), cur.u32()),
                    1 => rpc.sync_clock(cur.u8() % 2 == 0),
                    2 => {
                        let _ = rpc.clipboard_set("text");
                    }
                    3 => {
                        let n = cur.below(200);
                        let png = cur.bytes(n);
                        let _ = rpc.clipboard_set_image(&png);
                    }
                    4 => {
                        let n = cur.below(300);
                        let contents = cur.bytes(n);
                        let _ = rpc.drop_to_vmtools(&contents, 1, 1);
                    }
                    _ => {
                        let _ = rpc.drop_status();
                        let _ = rpc.take_setup_done();
                    }
                }
            }
            _ => {
                let regs = Regs { ebx: cur.u32(), ecx: cur.u32(), edx: cur.u32(), esi: cur.u32(), edi: cur.u32() };
                rpc.message(regs);
            }
        }
    }
    let _ = crate::dndcp::decode_clipboard(data);
}

/// The key and snapshot of all encrypted states here.
fn state_access() -> (vc_tpm::StateKey, vc_core::Uuid) {
    (vc_tpm::StateKey::from_parts([1; 16], [2; 16], zeroize::Zeroizing::new([3; 32])), vc_core::Uuid::from_bytes([4; 16]))
}

/// A VM state file: sections of JSON, bytes and sparse pages. The input is
/// tried as it is, plain or encrypted, and as the content of an encrypted
/// file with valid checksums, which mutations hardly ever have.
pub fn state_file(data: &[u8]) {
    use crate::state::StateReader;
    use std::io::Write;
    use vc_core::tpmkey::StateAccess;
    use vc_tpm::statefile::{self, SealedWriter};
    static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("vc-fuzz-{}-state", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    });
    let path = dir.join("input.vmstate");
    if std::fs::write(&path, data).is_err() {
        return;
    }
    let (key, id) = state_access();
    let access = StateAccess::sealed(key.clone(), id);
    let mut readers = Vec::from_iter(StateReader::open(&path));
    readers.extend(StateReader::open_with(&path, &access));
    let _ = crate::vmstate::SavedCpu::read(&path);
    let inner = dir.join("inner.vmstate");
    if let Ok(mut w) = SealedWriter::create(&inner, &key, id.into_bytes(), &serde_json::Value::Null) {
        let mut cur = Cur::new(data);
        // Only sometimes: a patch in the wrong place makes all of it invalid.
        for _ in 0..cur.u8().saturating_sub(253) {
            w.patch(cur.below(data.len() + 9) as u64, cur.u32().into());
        }
        if w.write_all(data).is_ok() && w.finish().is_ok() {
            readers.extend(StateReader::open_with(&inner, &access));
        }
    }
    let converted = dir.join("converted.vmstate");
    let _ = statefile::seal_file(&path, &converted, &key, id.into_bytes());
    let _ = statefile::unseal_file(&path, &converted, &key, id.into_bytes());
    for r in &mut readers {
        let _ = r.verify(false);
        for name in ["machine", "devices", "cpu", "vcpu0", "ram:0", "pci", "svga"] {
            if r.has(name) {
                let _ = r.json(name);
                let _ = r.bytes(name);
                let mem = std::sync::Mutex::new(vec![0u8; 1 << 20]);
                let _ = r.pages(
                    name,
                    1 << 20,
                    |off, buf| {
                        buf.copy_from_slice(&mem.lock().unwrap()[off as usize..][..buf.len()]);
                        Ok(())
                    },
                    |off, d| {
                        mem.lock().unwrap()[off as usize..][..d.len()].copy_from_slice(d);
                        Ok(())
                    },
                );
            }
        }
    }
    drop(readers);
    for file in [path, inner, converted] {
        let _ = std::fs::remove_file(file);
    }
}

/// A valid state file to start from, plain or encrypted.
pub fn state_seed(sealed: bool) -> Vec<u8> {
    use crate::state::StateWriter;
    let path = std::env::temp_dir().join(format!("vc-fuzz-{}-stateseed.vmstate", std::process::id()));
    let machine = serde_json::json!({"hypervisor": "WHPX", "devices": [1, 2]});
    let (key, id) = state_access();
    let mut w = if sealed {
        StateWriter::create_sealed(&path, &key, id.into_bytes(), &machine).unwrap()
    } else {
        StateWriter::create(&path).unwrap()
    };
    w.json("machine", &machine).unwrap();
    w.bytes("devices", &[1, 2, 3, 4]).unwrap();
    w.pages("ram:0", 1 << 20, |off, buf| {
        buf.fill(if off == 8192 { 7 } else { 0 });
        Ok(())
    })
    .unwrap();
    w.finish().unwrap();
    let data = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    data
}
