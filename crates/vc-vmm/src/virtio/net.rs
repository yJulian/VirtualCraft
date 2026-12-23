//! virtio-net with multiqueue. Frames from the guest go to the network
//! backend through a channel; frames for the guest are queued per queue pair
//! and delivered on RX kicks.
//!
//! Queue layout (virtio 1.x, 5.1.2): `rx0, tx0, rx1, tx1, …, ctrl`. The
//! control queue sits behind all pairs when `VIRTIO_NET_F_MQ` is negotiated
//! and at index 2 otherwise, so single-queue drivers (old Linux, early
//! virtio-win) see a plain one-pair device.
//!
//! Receive steering: every TX frame records its flow (symmetric hash over the
//! IPv4 addresses and TCP/UDP ports) with the pair it was sent on; frames of
//! that flow come back on the same pair, unknown flows are spread by hash.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Virtqueue, VirtioDevice};
use crate::memory::GuestMemory;

const F_MAC: u64 = 1 << 5;
const F_STATUS: u64 = 1 << 16;
const F_CTRL_VQ: u64 = 1 << 17;
const F_CTRL_RX: u64 = 1 << 18;
const F_MQ: u64 = 1 << 22;
/// `virtio_net_hdr_v1` (with num_buffers).
const HDR_LEN: usize = 12;
const MAX_PENDING: usize = 512;
const MAX_FLOWS: usize = 4096;
/// Upper bound of queue pairs (one per vCPU).
pub const MAX_QUEUE_PAIRS: usize = 8;

const CTRL_OK: u8 = 0;
const CTRL_ERR: u8 = 1;
const CLASS_RX: u8 = 0;
const RX_PROMISC: u8 = 0;
const RX_ALLMULTI: u8 = 1;
const CLASS_MAC: u8 = 1;
const MAC_TABLE_SET: u8 = 0;
const CLASS_MQ: u8 = 4;
const MQ_VQ_PAIRS_SET: u8 = 0;

/// Receive filter set through the control queue (`VIRTIO_NET_F_CTRL_RX`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RxFilter {
    promisc: bool,
    allmulti: bool,
    uni: Vec<[u8; 6]>,
    multi: Vec<[u8; 6]>,
}

impl Default for RxFilter {
    /// Like QEMU: promiscuous until the driver programs the filter.
    fn default() -> Self {
        RxFilter { promisc: true, allmulti: false, uni: Vec::new(), multi: Vec::new() }
    }
}

/// State shared between the device and the backend's frame sink.
pub struct RxShared {
    mac: [u8; 6],
    /// Frames waiting for guest buffers, one queue per pair.
    pending: Vec<VecDeque<Vec<u8>>>,
    active_pairs: usize,
    /// Flow hash -> pair the guest last sent it on.
    flows: HashMap<u32, u8>,
    filter: RxFilter,
    /// The driver negotiated CTRL_RX: apply `filter`.
    filtering: bool,
}

pub type RxQueue = Arc<Mutex<RxShared>>;

impl RxShared {
    fn accepts(&self, frame: &[u8]) -> bool {
        if !self.filtering || self.filter.promisc || frame.len() < 6 {
            return true;
        }
        let dst: [u8; 6] = frame[0..6].try_into().unwrap();
        if dst == [0xFF; 6] {
            return true;
        }
        if dst[0] & 1 != 0 {
            return self.filter.allmulti || self.filter.multi.contains(&dst);
        }
        dst == self.mac || self.filter.uni.contains(&dst)
    }

    fn steer(&self, frame: &[u8]) -> usize {
        if self.active_pairs <= 1 {
            return 0;
        }
        match flow_hash(frame) {
            Some(h) => match self.flows.get(&h) {
                Some(&p) if (p as usize) < self.active_pairs => p as usize,
                _ => h as usize % self.active_pairs,
            },
            None => 0,
        }
    }

    fn set_active_pairs(&mut self, pairs: usize) {
        self.active_pairs = pairs.clamp(1, self.pending.len());
        // Frames waiting on pairs that went away move to pair 0.
        let (first, rest) = self.pending.split_at_mut(1);
        for q in rest.iter_mut().skip(self.active_pairs - 1) {
            first[0].extend(q.drain(..));
        }
        while first[0].len() > MAX_PENDING {
            first[0].pop_front();
        }
        self.flows.clear();
    }
}

/// Symmetric hash of an IPv4 TCP/UDP flow (both directions hash alike).
fn flow_hash(frame: &[u8]) -> Option<u32> {
    if frame.len() < 14 + 20 || frame[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &frame[14..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    let proto = ip[9];
    if (proto != 6 && proto != 17) || ip.len() < ihl + 4 || ihl < 20 {
        return None;
    }
    let src = u32::from_be_bytes(ip[12..16].try_into().unwrap()) as u64;
    let dst = u32::from_be_bytes(ip[16..20].try_into().unwrap()) as u64;
    let sport = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]) as u64;
    let dport = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]) as u64;
    let a = src << 16 | sport;
    let b = dst << 16 | dport;
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    // 64-bit mix (splitmix64 finaliser) over both endpoints and the protocol.
    let mut x = lo ^ hi.rotate_left(29) ^ (proto as u64) << 56;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    Some(x as u32)
}

#[derive(Serialize, Deserialize)]
struct SavedNet {
    active_pairs: usize,
    filter: RxFilter,
}

pub struct Net {
    mac: [u8; 6],
    pairs: usize,
    to_backend: Sender<Vec<u8>>,
    rx: RxQueue,
    /// Negotiated features decide where the control queue is.
    driver_features: u64,
}

impl Net {
    /// `pairs`: queue pairs offered (1 = no multiqueue), at most [`MAX_QUEUE_PAIRS`].
    pub fn new(mac: [u8; 6], pairs: usize, to_backend: Sender<Vec<u8>>) -> (Self, RxQueue) {
        let pairs = pairs.clamp(1, MAX_QUEUE_PAIRS);
        let rx: RxQueue = Arc::new(Mutex::new(RxShared {
            mac,
            pending: (0..pairs).map(|_| VecDeque::new()).collect(),
            active_pairs: 1,
            flows: HashMap::new(),
            filter: RxFilter::default(),
            filtering: false,
        }));
        (Net { mac, pairs, to_backend, rx: rx.clone(), driver_features: 0 }, rx)
    }

    /// Queues a frame for the guest. Returns the RX queue to kick on the
    /// transport, or `None` if the receive filter dropped the frame.
    pub fn queue_frame(rx: &RxQueue, frame: Vec<u8>) -> Option<usize> {
        let mut s = rx.lock().unwrap();
        if !s.accepts(&frame) {
            return None;
        }
        let pair = s.steer(&frame);
        let q = &mut s.pending[pair];
        if q.len() >= MAX_PENDING {
            q.pop_front();
        }
        q.push_back(frame);
        Some(pair * 2)
    }

    fn ctrl_queue(&self) -> Option<usize> {
        if self.driver_features & F_CTRL_VQ == 0 {
            return None;
        }
        Some(if self.driver_features & F_MQ != 0 { self.pairs * 2 } else { 2 })
    }

    fn deliver_rx(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let pair = queue / 2;
        let Some(q) = queues.get_mut(queue) else { return false };
        let mut used = false;
        let mut s = self.rx.lock().unwrap();
        let Some(pending) = s.pending.get_mut(pair) else { return false };
        while !pending.is_empty() {
            let Some(chain) = q.pop(mem) else { break };
            let frame = pending.pop_front().unwrap_or_default();
            let mut buf = vec![0u8; HDR_LEN];
            buf[10..12].copy_from_slice(&1u16.to_le_bytes()); // num_buffers
            buf.extend_from_slice(&frame);
            // Frames larger than the posted buffer are dropped.
            let n = if buf.len() <= chain.writable_len() { chain.write_all(mem, &buf) } else { 0 };
            q.push_used(mem, chain.head, n as u32);
            used = true;
        }
        used
    }

    fn transmit(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let pair = (queue / 2) as u8;
        let Some(q) = queues.get_mut(queue) else { return false };
        let mut used = false;
        while let Some(chain) = q.pop(mem) {
            let data = chain.read_all(mem);
            if data.len() > HDR_LEN {
                let frame = data[HDR_LEN..].to_vec();
                if self.pairs > 1 {
                    if let Some(h) = flow_hash(&frame) {
                        let mut s = self.rx.lock().unwrap();
                        if s.flows.len() >= MAX_FLOWS {
                            s.flows.clear();
                        }
                        s.flows.insert(h, pair);
                    }
                }
                let _ = self.to_backend.send(frame);
            }
            q.push_used(mem, chain.head, 0);
            used = true;
        }
        used
    }

    fn control(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        let Some(q) = queues.get_mut(queue) else { return false };
        let mut used = false;
        while let Some(chain) = q.pop(mem) {
            let cmd = chain.read_all(mem);
            let ack = self.command(&cmd);
            let n = chain.write_all(mem, &[ack]);
            q.push_used(mem, chain.head, n as u32);
            used = true;
        }
        used
    }

    /// Executes one control command (`class, command, data…`); returns the ack.
    fn command(&mut self, cmd: &[u8]) -> u8 {
        let (Some(&class), Some(&op)) = (cmd.first(), cmd.get(1)) else { return CTRL_ERR };
        let data = &cmd[2..];
        let mut s = self.rx.lock().unwrap();
        match (class, op) {
            (CLASS_RX, RX_PROMISC | RX_ALLMULTI) if self.driver_features & F_CTRL_RX != 0 => {
                let Some(&on) = data.first() else { return CTRL_ERR };
                if op == RX_PROMISC {
                    s.filter.promisc = on != 0;
                } else {
                    s.filter.allmulti = on != 0;
                }
                CTRL_OK
            }
            (CLASS_MAC, MAC_TABLE_SET) if self.driver_features & F_CTRL_RX != 0 => match parse_mac_tables(data) {
                Some((uni, multi)) => {
                    s.filter.uni = uni;
                    s.filter.multi = multi;
                    CTRL_OK
                }
                None => CTRL_ERR,
            },
            (CLASS_MQ, MQ_VQ_PAIRS_SET) if self.driver_features & F_MQ != 0 => {
                let n = data.get(0..2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize);
                if n == 0 || n > self.pairs {
                    return CTRL_ERR;
                }
                s.set_active_pairs(n);
                CTRL_OK
            }
            _ => CTRL_ERR,
        }
    }
}

/// Parses the two `virtio_net_ctrl_mac` tables (unicast, then multicast).
fn parse_mac_tables(mut data: &[u8]) -> Option<(Vec<[u8; 6]>, Vec<[u8; 6]>)> {
    let mut table = || -> Option<Vec<[u8; 6]>> {
        let n = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?) as usize;
        let bytes = data.get(4..4 + n.checked_mul(6)?)?;
        let macs = bytes.chunks_exact(6).map(|c| c.try_into().unwrap()).collect();
        data = &data[4 + n * 6..];
        Some(macs)
    };
    let uni = table()?;
    let multi = table()?;
    Some((uni, multi))
}

impl VirtioDevice for Net {
    fn device_type(&self) -> u16 {
        1
    }

    fn pci_class(&self) -> u32 {
        0x02_00_00 // ethernet controller
    }

    fn features(&self) -> u64 {
        let mq = if self.pairs > 1 { F_MQ } else { 0 };
        F_MAC | F_STATUS | F_CTRL_VQ | F_CTRL_RX | mq
    }

    fn num_queues(&self) -> usize {
        self.pairs * 2 + 1
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 12];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&1u16.to_le_bytes()); // VIRTIO_NET_S_LINK_UP
        cfg[8..10].copy_from_slice(&(self.pairs as u16).to_le_bytes()); // max_virtqueue_pairs
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }

    fn process(&mut self, queue: usize, queues: &mut [Virtqueue], mem: &GuestMemory) -> bool {
        if Some(queue) == self.ctrl_queue() {
            return self.control(queue, queues, mem);
        }
        // Without MQ only the first pair exists for the driver.
        let pairs = if self.driver_features & F_MQ != 0 { self.pairs } else { 1 };
        if queue >= pairs * 2 {
            return false;
        }
        if queue % 2 == 0 {
            self.deliver_rx(queue, queues, mem)
        } else {
            self.transmit(queue, queues, mem)
        }
    }

    fn reset(&mut self) {
        self.driver_features = 0;
        let mut s = self.rx.lock().unwrap();
        s.pending.iter_mut().for_each(VecDeque::clear);
        s.active_pairs = 1;
        s.flows.clear();
        s.filter = RxFilter::default();
        s.filtering = false;
    }

    fn set_driver_features(&mut self, features: u64) {
        self.driver_features = features;
        self.rx.lock().unwrap().filtering = features & F_CTRL_RX != 0;
    }

    fn save_state(&self) -> Option<Value> {
        let s = self.rx.lock().unwrap();
        serde_json::to_value(SavedNet { active_pairs: s.active_pairs, filter: s.filter.clone() }).ok()
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        let saved: SavedNet = serde_json::from_value(state.clone())?;
        let mut s = self.rx.lock().unwrap();
        s.set_active_pairs(saved.active_pairs);
        s.filter = saved.filter;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_frame(dst_mac: [u8; 6], src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut f = dst_mac.to_vec();
        f.extend_from_slice(&[2, 0, 0, 0, 0, 9, 0x08, 0x00]);
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&[0, 8, 0, 0]);
        f
    }

    const MAC: [u8; 6] = [0x52, 0x54, 0, 1, 2, 3];

    #[test]
    fn flow_hash_is_symmetric() {
        let a = udp_frame(MAC, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 53);
        let b = udp_frame(MAC, [10, 0, 0, 2], [10, 0, 0, 1], 53, 1000);
        assert_eq!(flow_hash(&a), flow_hash(&b));
        let c = udp_frame(MAC, [10, 0, 0, 2], [10, 0, 0, 1], 53, 1001);
        assert_ne!(flow_hash(&a), flow_hash(&c));
    }

    #[test]
    fn features_and_queue_layout() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut single, _) = Net::new(MAC, 1, tx.clone());
        assert_eq!(single.features() & F_MQ, 0);
        assert_eq!(single.num_queues(), 3);
        let (mut multi, _) = Net::new(MAC, 4, tx);
        assert_ne!(multi.features() & F_MQ, 0);
        assert_eq!(multi.num_queues(), 9);
        let mut cfg = [0u8; 2];
        multi.read_config(8, &mut cfg);
        assert_eq!(u16::from_le_bytes(cfg), 4);
        // Control queue: after all pairs with MQ, index 2 without.
        multi.set_driver_features(F_CTRL_VQ | F_MQ);
        assert_eq!(multi.ctrl_queue(), Some(8));
        multi.set_driver_features(F_CTRL_VQ);
        assert_eq!(multi.ctrl_queue(), Some(2));
        single.set_driver_features(F_MAC);
        assert_eq!(single.ctrl_queue(), None);
    }

    #[test]
    fn pairs_set_and_steering() {
        let (tx, _r) = std::sync::mpsc::channel();
        let (mut net, rx) = Net::new(MAC, 4, tx);
        net.set_driver_features(F_CTRL_VQ | F_MQ);
        let frame = udp_frame(MAC, [10, 0, 0, 2], [10, 0, 0, 1], 53, 1000);
        // Before VQ_PAIRS_SET everything arrives on pair 0.
        assert_eq!(Net::queue_frame(&rx, frame.clone()), Some(0));
        assert_eq!(net.command(&[CLASS_MQ, MQ_VQ_PAIRS_SET, 5, 0]), CTRL_ERR);
        assert_eq!(net.command(&[CLASS_MQ, MQ_VQ_PAIRS_SET, 4, 0]), CTRL_OK);
        // A flow the guest sent on pair 3 comes back on pair 3.
        let reply = udp_frame(MAC, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 53);
        rx.lock().unwrap().flows.insert(flow_hash(&reply).unwrap(), 3);
        assert_eq!(Net::queue_frame(&rx, frame.clone()), Some(6));
        // Shrinking to one pair moves the waiting frames to pair 0.
        assert_eq!(net.command(&[CLASS_MQ, MQ_VQ_PAIRS_SET, 1, 0]), CTRL_OK);
        let s = rx.lock().unwrap();
        assert_eq!(s.pending[0].len(), 2);
        assert!(s.pending[3].is_empty());
    }

    #[test]
    fn rx_filter() {
        let (tx, _r) = std::sync::mpsc::channel();
        let (mut net, rx) = Net::new(MAC, 1, tx);
        let other = [0x52, 0x54, 0, 9, 9, 9];
        let mcast = [0x01, 0x00, 0x5E, 0, 0, 0xFB];
        let to = |mac: [u8; 6]| udp_frame(mac, [1, 1, 1, 1], [2, 2, 2, 2], 1, 2);
        // Without CTRL_RX everything is accepted.
        assert!(Net::queue_frame(&rx, to(other)).is_some());
        net.set_driver_features(F_CTRL_VQ | F_CTRL_RX);
        assert_eq!(net.command(&[CLASS_RX, RX_PROMISC, 0]), CTRL_OK);
        let mut table = vec![CLASS_MAC, MAC_TABLE_SET, 0, 0, 0, 0, 1, 0, 0, 0];
        table.extend_from_slice(&mcast);
        assert_eq!(net.command(&table), CTRL_OK);
        assert!(Net::queue_frame(&rx, to(MAC)).is_some());
        assert!(Net::queue_frame(&rx, to([0xFF; 6])).is_some());
        assert!(Net::queue_frame(&rx, to(mcast)).is_some());
        assert!(Net::queue_frame(&rx, to(other)).is_none());
        assert!(Net::queue_frame(&rx, to([0x01, 0x00, 0x5E, 0, 0, 1])).is_none());
        assert_eq!(net.command(&[CLASS_RX, RX_ALLMULTI, 1]), CTRL_OK);
        assert!(Net::queue_frame(&rx, to([0x01, 0x00, 0x5E, 0, 0, 1])).is_some());
        // Saved and restored with the device.
        let saved = net.save_state().unwrap();
        net.reset();
        net.set_driver_features(F_CTRL_VQ | F_CTRL_RX);
        net.restore_state(&saved).unwrap();
        assert!(Net::queue_frame(&rx, to(other)).is_none());
    }
}
