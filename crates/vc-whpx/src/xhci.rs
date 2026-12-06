//! xHCI host controller (USB 3.x, xHCI 1.1) with an eight-port root hub
//! (ports 1-4 are USB 2, ports 5-8 USB 3), one interrupter, 32 device slots
//! and 32-byte contexts. It looks like QEMU's `qemu-xhci` (1b36:000d), which
//! Linux, Windows and OVMF drive with their inbox class drivers.
//!
//! Devices plug in behind the [`UsbDevice`] trait (emulated ones and host
//! passthrough, see `usb_host.rs`). Transfers are executed synchronously on
//! the doorbell write; a device that is not ready answers [`UsbReply::Nak`]
//! and the endpoint is retried from a 1 ms host timer, which is also how
//! asynchronous host devices complete.
//!
//! Not supported: isochronous endpoints (their TDs complete without data),
//! streams, port power switching, suspend/resume and live snapshots of the
//! controller state (a restored VM sees a freshly reset controller).

use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::bus::{read_le, write_le, IrqLine};
use crate::devices::ioapic::IoApic;
use crate::devices::timer::Timer;
use crate::memory::GuestMemory;
use crate::partition::Partition;
use crate::pci::{BarKind, BarSpec, PciConfig, PciDevice};

// ---------------------------------------------------------------------
// Device interface
// ---------------------------------------------------------------------

/// Bus speed of a device; decides the root hub port (USB 3 ports only take
/// SuperSpeed devices).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbSpeed {
    Low,
    Full,
    High,
    Super,
}

impl UsbSpeed {
    /// xHCI protocol speed ID (the default speed table).
    fn id(self) -> u32 {
        match self {
            UsbSpeed::Full => 1,
            UsbSpeed::Low => 2,
            UsbSpeed::High => 3,
            UsbSpeed::Super => 4,
        }
    }
}

/// The 8 bytes of a SETUP stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupPacket {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

impl SetupPacket {
    pub fn from_bytes(b: [u8; 8]) -> Self {
        SetupPacket {
            request_type: b[0],
            request: b[1],
            value: u16::from_le_bytes([b[2], b[3]]),
            index: u16::from_le_bytes([b[4], b[5]]),
            length: u16::from_le_bytes([b[6], b[7]]),
        }
    }

    pub fn device_to_host(&self) -> bool {
        self.request_type & 0x80 != 0
    }
}

/// Transfer type of a non-control endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpKind {
    Bulk,
    Interrupt,
}

/// Outcome of one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbReply {
    /// Completed; the data of an IN transfer (empty for OUT and for
    /// requests without a data stage).
    Ok(Vec<u8>),
    /// Not ready (or still in flight): the controller asks again later with
    /// the same arguments.
    Nak,
    /// The endpoint or request is not supported (halts the endpoint).
    Stall,
    /// Transaction error (device gone, I/O failure).
    Error,
}

/// A USB device behind a root hub port. Called with the controller locked,
/// so implementations must not block.
pub trait UsbDevice: Send {
    fn speed(&self) -> UsbSpeed;

    /// Port reset.
    fn reset(&mut self) {}

    /// The controller assigned a bus address (informational: SET_ADDRESS is
    /// never forwarded, passthrough devices are addressed by the host).
    fn set_address(&mut self, _address: u8) {}

    /// Control transfer: SETUP, the OUT data (empty for IN) and the status
    /// stage together.
    fn control(&mut self, setup: &SetupPacket, out_data: &[u8]) -> UsbReply;

    /// IN transaction on endpoint `ep` (address with bit 7), at most
    /// `max_len` bytes.
    fn transfer_in(&mut self, ep: u8, kind: EpKind, max_len: usize) -> UsbReply;

    /// OUT transaction on endpoint `ep`.
    fn transfer_out(&mut self, ep: u8, kind: EpKind, data: &[u8]) -> UsbReply;

    /// CLEAR_FEATURE(ENDPOINT_HALT) or the controller's endpoint reset.
    fn clear_halt(&mut self, _ep: u8) {}
}

// ---------------------------------------------------------------------
// Register layout
// ---------------------------------------------------------------------

const BAR_SIZE: u64 = 0x4000;
const CAP_LENGTH: u64 = 0x40;
const OP: u64 = CAP_LENGTH;
const PORT_REGS: u64 = OP + 0x400;
const RT_OFF: u64 = 0x1000;
const DB_OFF: u64 = 0x2000;
const XECP_OFF: u64 = 0x500;

pub const MAX_SLOTS: usize = 32;
const USB2_PORTS: usize = 4;
const USB3_PORTS: usize = 4;
pub const NUM_PORTS: usize = USB2_PORTS + USB3_PORTS;

const CMD_RS: u32 = 1 << 0;
const CMD_HCRST: u32 = 1 << 1;
const CMD_INTE: u32 = 1 << 2;
const CMD_KEEP: u32 = 0x0000_0C0C; // INTE, HSEE, EWE (and reserved zero)
const STS_HCH: u32 = 1 << 0;
const STS_EINT: u32 = 1 << 3;
const STS_PCD: u32 = 1 << 4;
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;

const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_LWS: u32 = 1 << 16;
const PORTSC_CHANGES: u32 = 0x7F << 17; // CSC PEC WRC OCC PRC PLC CEC
const PORTSC_CSC: u32 = 1 << 17;
const PORTSC_PEC: u32 = 1 << 18;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_WPR: u32 = 1 << 31;
const PORTSC_WAKE: u32 = 7 << 25;

const PLS_U0: u32 = 0;
const PLS_RX_DETECT: u32 = 5;
const PLS_POLLING: u32 = 7;

// TRB types
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_ISOCH: u32 = 5;
const TRB_LINK: u32 = 6;
const TRB_EVENT_DATA: u32 = 7;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS: u32 = 11;
const TRB_CONFIGURE: u32 = 12;
const TRB_EVALUATE: u32 = 13;
const TRB_RESET_EP: u32 = 14;
const TRB_STOP_EP: u32 = 15;
const TRB_SET_DEQ: u32 = 16;
const TRB_RESET_DEVICE: u32 = 17;
const TRB_FORCE_EVENT: u32 = 18;
const TRB_NOOP_CMD: u32 = 23;
const TRB_EV_TRANSFER: u32 = 32;
const TRB_EV_COMMAND: u32 = 33;
const TRB_EV_PORT: u32 = 34;

const TRB_CYCLE: u32 = 1 << 0;
const TRB_TC: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_CH: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;

// completion codes
const CC_SUCCESS: u32 = 1;
const CC_TRANSACTION_ERROR: u32 = 4;
const CC_TRB_ERROR: u32 = 5;
const CC_STALL: u32 = 6;
const CC_NO_SLOTS: u32 = 9;
const CC_SLOT_NOT_ENABLED: u32 = 11;
const CC_SHORT_PACKET: u32 = 13;
const CC_PARAMETER: u32 = 17;
const CC_CONTEXT_STATE: u32 = 19;
const CC_RING_STOPPED: u32 = 24;

// endpoint states
const EP_RUNNING: u8 = 1;
const EP_HALTED: u8 = 2;
const EP_STOPPED: u8 = 3;

// slot states
const SLOT_DEFAULT: u32 = 1;
const SLOT_ADDRESSED: u32 = 2;
const SLOT_CONFIGURED: u32 = 3;

const EP_TYPE_CONTROL: u8 = 4;

/// TDs per endpoint and pass (guards against runaway rings).
const MAX_TDS_PER_RUN: usize = 256;
const TICK: Duration = Duration::from_millis(1);

/// Interrupt delivery requested by the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Irq {
    /// INTx line level.
    Level(bool),
    /// Message-signalled interrupt.
    Msi { addr: u64, data: u32 },
}

type Notifier = Box<dyn Fn(Irq) + Send>;

#[derive(Clone, Copy)]
struct Trb {
    param: u64,
    status: u32,
    control: u32,
}

impl Trb {
    fn ty(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    fn len(&self) -> usize {
        (self.status & 0x1FFFF) as usize
    }
}

/// Position in a transfer or command ring.
#[derive(Clone, Copy)]
struct Cursor {
    addr: u64,
    cycle: bool,
}

struct Ep {
    deq: u64,
    dcs: bool,
    ep_type: u8,
    state: u8,
    /// The doorbell was rung and the ring may hold work.
    armed: bool,
}

struct Slot {
    port: usize,
    eps: [Option<Ep>; 32],
}

struct Port {
    device: Option<Box<dyn UsbDevice>>,
    /// Caller-chosen label of the attached device (for detach by identity).
    tag: Option<String>,
    connected: bool,
    enabled: bool,
    pls: u32,
    speed: u32,
    changes: u32,
    wake: u32,
}

impl Port {
    fn empty() -> Self {
        Port { device: None, tag: None, connected: false, enabled: false, pls: PLS_RX_DETECT, speed: 0, changes: 0, wake: 0 }
    }

    fn portsc(&self) -> u32 {
        let mut v = PORTSC_PP | self.pls << 5 | self.changes | self.wake;
        if self.connected {
            v |= PORTSC_CCS | self.speed << 10;
        }
        if self.enabled {
            v |= PORTSC_PED;
        }
        v
    }
}

fn is_usb3(port: usize) -> bool {
    port >= USB2_PORTS
}

pub struct Xhci {
    cfg: PciConfig,
    msi_cap: usize,
    mem: Arc<GuestMemory>,
    notify: Notifier,
    started: Instant,
    running: bool,
    cmd: u32,
    sts: u32,
    dnctrl: u32,
    config: u32,
    dcbaap: u64,
    crcr_ring: Cursor,
    crr: bool,
    iman: u32,
    imod: u32,
    erst_size: u32,
    erst_base: u64,
    erdp: u64,
    er_seg: u32,
    er_pos: u32,
    er_cycle: bool,
    ports: Vec<Port>,
    slots: Vec<Option<Slot>>,
    timer: Option<Timer>,
}

impl Xhci {
    /// Controller wired to the platform: MSI if the guest enables it, INTx
    /// on `gsi` otherwise.
    pub fn new(mem: Arc<GuestMemory>, partition: Arc<Partition>, ioapic: Arc<Mutex<IoApic>>, gsi: u8) -> Arc<Mutex<Self>> {
        let line = IrqLine::new(ioapic, gsi);
        let notify: Notifier = Box::new(move |irq| match irq {
            Irq::Level(l) => line.set_level(l),
            Irq::Msi { addr, data } => crate::virtio::deliver_msi(&partition, addr, data),
        });
        let xhci = Arc::new(Mutex::new(Xhci::with_notifier(mem, notify)));
        let weak: Weak<Mutex<Xhci>> = Arc::downgrade(&xhci);
        let timer = Timer::new("xhci", move || {
            if let Some(x) = weak.upgrade() {
                x.lock().unwrap().poll();
            }
        });
        timer.arm(Instant::now(), Some(TICK));
        xhci.lock().unwrap().timer = Some(timer);
        xhci
    }

    /// Controller without platform wiring or timer (tests call [`Xhci::poll`]).
    pub fn with_notifier(mem: Arc<GuestMemory>, notify: Notifier) -> Self {
        let mut cfg = PciConfig::new(0x1B36, 0x000D, 0x0C_03_30, 0x03);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: BAR_SIZE, prefetchable: false });
        cfg.set_u8(0x60, 0x30); // serial bus release number: USB 3.0
        let msi_cap = cfg.add_msi_capability();
        Xhci {
            cfg,
            msi_cap,
            mem,
            notify,
            started: Instant::now(),
            running: false,
            cmd: 0,
            sts: 0,
            dnctrl: 0,
            config: 0,
            dcbaap: 0,
            crcr_ring: Cursor { addr: 0, cycle: true },
            crr: false,
            iman: 0,
            imod: 0x0FA0,
            erst_size: 0,
            erst_base: 0,
            erdp: 0,
            er_seg: 0,
            er_pos: 0,
            er_cycle: true,
            ports: (0..NUM_PORTS).map(|_| Port::empty()).collect(),
            slots: (0..=MAX_SLOTS).map(|_| None).collect(),
            timer: None,
        }
    }

    // ----- host side: hot-plug ------------------------------------------

    /// Plugs a device into a free root hub port (USB 3 ports for SuperSpeed
    /// devices, USB 2 ports otherwise) and tells the guest; returns the
    /// 1-based port number.
    pub fn attach(&mut self, device: Box<dyn UsbDevice>, tag: &str) -> Result<usize> {
        let speed = device.speed();
        let range = if speed == UsbSpeed::Super { USB2_PORTS..NUM_PORTS } else { 0..USB2_PORTS };
        let Some(p) = range.clone().find(|&p| !self.ports[p].connected) else {
            bail!("no free USB {} port on the virtual controller", if speed == UsbSpeed::Super { 3 } else { 2 });
        };
        let port = &mut self.ports[p];
        port.speed = speed.id();
        port.connected = true;
        port.tag = Some(tag.to_string());
        port.device = Some(device);
        if is_usb3(p) {
            // SuperSpeed links train on their own.
            port.enabled = true;
            port.pls = PLS_U0;
        } else {
            port.enabled = false;
            port.pls = PLS_POLLING;
        }
        port.changes |= PORTSC_CSC;
        self.port_changed(p);
        Ok(p + 1)
    }

    /// Unplugs the device attached with `tag`; false if there is none.
    pub fn detach(&mut self, tag: &str) -> bool {
        let Some(p) = self.ports.iter().position(|p| p.tag.as_deref() == Some(tag)) else { return false };
        let port = &mut self.ports[p];
        port.device = None;
        port.tag = None;
        port.connected = false;
        port.enabled = false;
        port.speed = 0;
        port.pls = PLS_RX_DETECT;
        port.changes |= PORTSC_CSC;
        self.port_changed(p);
        true
    }

    /// Tags of the attached devices with their 1-based port numbers.
    pub fn attached(&self) -> Vec<(String, usize)> {
        self.ports.iter().enumerate().filter_map(|(i, p)| p.tag.clone().map(|t| (t, i + 1))).collect()
    }

    fn port_changed(&mut self, p: usize) {
        self.sts |= STS_PCD;
        let param = (p as u64 + 1) << 24;
        self.post_event(param, CC_SUCCESS << 24, TRB_EV_PORT << 10);
    }

    // ----- memory helpers -----------------------------------------------

    fn read_trb(&self, addr: u64) -> Option<Trb> {
        let mut b = [0u8; 16];
        self.mem.read(addr, &mut b).ok()?;
        Some(Trb {
            param: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            status: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            control: u32::from_le_bytes(b[12..16].try_into().unwrap()),
        })
    }

    fn read_dwords<const N: usize>(&self, addr: u64) -> [u32; N] {
        let mut out = [0u32; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = self.mem.read_u32(addr + 4 * i as u64).unwrap_or(0);
        }
        out
    }

    fn write_dwords(&self, addr: u64, v: &[u32]) {
        for (i, d) in v.iter().enumerate() {
            let _ = self.mem.write_u32(addr + 4 * i as u64, *d);
        }
    }

    /// The next valid TRB of a ring (following Link TRBs); `None` where the
    /// producer has not written yet. Returns the address too.
    fn next_trb(&self, cur: &mut Cursor) -> Option<(u64, Trb)> {
        for _ in 0..16 {
            let trb = self.read_trb(cur.addr)?;
            if (trb.control & TRB_CYCLE != 0) != cur.cycle {
                return None;
            }
            if trb.ty() == TRB_LINK {
                if trb.control & TRB_TC != 0 {
                    cur.cycle = !cur.cycle;
                }
                cur.addr = trb.param & !0xF;
                continue;
            }
            let at = cur.addr;
            cur.addr += 16;
            return Some((at, trb));
        }
        None
    }

    fn device_context(&self, slot: usize) -> u64 {
        self.mem.read_u64(self.dcbaap + 8 * slot as u64).unwrap_or(0) & !0x3F
    }

    /// Mirrors an endpoint's state and dequeue pointer into the output
    /// device context (drivers read them back).
    fn sync_ep(&self, slot: usize, dci: usize) {
        let Some(ep) = self.slots[slot].as_ref().and_then(|s| s.eps[dci].as_ref()) else { return };
        let base = self.device_context(slot);
        if base == 0 {
            return;
        }
        let at = base + 32 * dci as u64;
        let dw0 = self.mem.read_u32(at).unwrap_or(0);
        let _ = self.mem.write_u32(at, (dw0 & !7) | ep.state as u32);
        let _ = self.mem.write_u64(at + 8, ep.deq | ep.dcs as u64);
    }

    fn set_slot_state(&self, slot: usize, state: u32, address: Option<u32>) {
        let base = self.device_context(slot);
        if base == 0 {
            return;
        }
        let dw3 = self.mem.read_u32(base + 12).unwrap_or(0);
        let dw3 = (dw3 & !(0x1F << 27)) | state << 27;
        let dw3 = address.map_or(dw3, |a| (dw3 & !0xFF) | a);
        let _ = self.mem.write_u32(base + 12, dw3);
    }

    // ----- events and interrupts ----------------------------------------

    fn post_event(&mut self, param: u64, status: u32, control: u32) {
        if self.erst_size == 0 || self.erst_base == 0 {
            return;
        }
        let seg_at = |seg: u32| self.erst_base + 16 * seg as u64;
        let seg_base = self.mem.read_u64(seg_at(self.er_seg)).unwrap_or(0) & !0xF;
        let seg_len = self.mem.read_u32(seg_at(self.er_seg) + 8).unwrap_or(0) & 0xFFFF;
        if seg_base == 0 || seg_len < 16 {
            return;
        }
        // The ring is full when the next slot is the one the guest still owns.
        let (next_seg, next_pos) =
            if self.er_pos + 1 >= seg_len { ((self.er_seg + 1) % self.erst_size, 0) } else { (self.er_seg, self.er_pos + 1) };
        let next_base = self.mem.read_u64(seg_at(next_seg)).unwrap_or(0) & !0xF;
        if next_base + 16 * next_pos as u64 == self.erdp & !0xF {
            return;
        }
        let at = seg_base + 16 * self.er_pos as u64;
        let control = (control & !TRB_CYCLE) | self.er_cycle as u32;
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&param.to_le_bytes());
        b[8..12].copy_from_slice(&status.to_le_bytes());
        // The cycle bit (last dword) becomes visible last.
        let _ = self.mem.write(at, &b[..12]);
        let _ = self.mem.write_u32(at + 12, control);
        if next_seg == 0 && next_pos == 0 {
            self.er_cycle = !self.er_cycle;
        }
        self.er_seg = next_seg;
        self.er_pos = next_pos;
        self.iman |= IMAN_IP;
        self.sts |= STS_EINT;
        if self.interrupts_enabled() {
            match self.cfg.msi_message(self.msi_cap) {
                Some((addr, data)) => (self.notify)(Irq::Msi { addr, data }),
                None => self.update_intx(),
            }
        }
    }

    fn interrupts_enabled(&self) -> bool {
        self.cmd & CMD_INTE != 0 && self.iman & IMAN_IE != 0
    }

    fn update_intx(&self) {
        if self.cfg.msi_message(self.msi_cap).is_some() {
            (self.notify)(Irq::Level(false));
            return;
        }
        let disabled = self.cfg.command() & (1 << 10) != 0;
        (self.notify)(Irq::Level(self.iman & IMAN_IP != 0 && self.interrupts_enabled() && !disabled));
    }

    fn command_event(&mut self, trb_addr: u64, code: u32, slot: usize) {
        self.post_event(trb_addr, code << 24, TRB_EV_COMMAND << 10 | (slot as u32) << 24);
    }

    fn transfer_event(&mut self, slot: usize, dci: usize, param: u64, code: u32, residual: usize, event_data: bool) {
        let control = TRB_EV_TRANSFER << 10 | (dci as u32) << 16 | (slot as u32) << 24 | (event_data as u32) << 2;
        self.post_event(param, code << 24 | (residual as u32 & 0xFF_FFFF), control);
    }

    // ----- reset ----------------------------------------------------------

    fn reset(&mut self) {
        self.running = false;
        self.cmd = 0;
        self.sts = 0;
        self.config = 0;
        self.dcbaap = 0;
        self.crr = false;
        self.crcr_ring = Cursor { addr: 0, cycle: true };
        self.iman = 0;
        self.imod = 0x0FA0;
        self.erst_size = 0;
        self.erst_base = 0;
        self.erdp = 0;
        self.er_seg = 0;
        self.er_pos = 0;
        self.er_cycle = true;
        self.slots.iter_mut().for_each(|s| *s = None);
        for p in &mut self.ports {
            p.changes = 0;
            p.enabled = false;
            if p.connected {
                p.changes = PORTSC_CSC;
                p.pls = PLS_POLLING;
            } else {
                p.pls = PLS_RX_DETECT;
            }
        }
        for i in USB2_PORTS..NUM_PORTS {
            if self.ports[i].connected {
                self.ports[i].enabled = true;
                self.ports[i].pls = PLS_U0;
            }
        }
        (self.notify)(Irq::Level(false));
    }

    // ----- commands -------------------------------------------------------

    fn run_commands(&mut self) {
        if !self.running || self.crcr_ring.addr == 0 {
            return;
        }
        self.crr = true;
        for _ in 0..1024 {
            let mut cur = self.crcr_ring;
            let Some((at, trb)) = self.next_trb(&mut cur) else { break };
            self.crcr_ring = cur;
            let slot = (trb.control >> 24) as usize;
            let (code, slot_id) = self.exec_command(&trb, slot);
            if trace_enabled() {
                eprintln!("[xhci] command type {} slot {slot} -> code {code}", trb.ty());
            }
            self.command_event(at, code, slot_id);
        }
        self.crr = false;
    }

    fn exec_command(&mut self, trb: &Trb, slot: usize) -> (u32, usize) {
        let needs_slot = !matches!(trb.ty(), TRB_ENABLE_SLOT | TRB_NOOP_CMD | TRB_FORCE_EVENT);
        if needs_slot && (slot == 0 || slot > MAX_SLOTS || self.slots[slot].is_none()) {
            // Address Device on a slot that was never enabled is the typical case.
            return (CC_SLOT_NOT_ENABLED, slot);
        }
        let dci = ((trb.control >> 16) & 0x1F) as usize;
        let code = match trb.ty() {
            TRB_ENABLE_SLOT => match (1..=MAX_SLOTS).find(|&i| self.slots[i].is_none()) {
                Some(id) => {
                    self.slots[id] = Some(Slot { port: 0, eps: Default::default() });
                    return (CC_SUCCESS, id);
                }
                None => return (CC_NO_SLOTS, 0),
            },
            TRB_DISABLE_SLOT => {
                self.slots[slot] = None;
                CC_SUCCESS
            }
            TRB_ADDRESS => self.cmd_address(trb.param & !0xF, slot, trb.control & (1 << 9) != 0),
            TRB_CONFIGURE => self.cmd_configure(trb.param & !0xF, slot, trb.control & (1 << 9) != 0),
            TRB_EVALUATE => self.cmd_evaluate(trb.param & !0xF, slot),
            TRB_RESET_EP | TRB_STOP_EP => {
                if dci == 0 || dci > 31 {
                    CC_PARAMETER
                } else {
                    match self.slots[slot].as_mut().and_then(|s| s.eps[dci].as_mut()) {
                        Some(ep) => {
                            ep.armed = false;
                            ep.state = EP_STOPPED;
                            let ep_addr = (dci / 2) as u8 | if dci & 1 == 1 { 0x80 } else { 0 };
                            if trb.ty() == TRB_RESET_EP {
                                let port = self.slots[slot].as_ref().unwrap().port;
                                if let Some(d) = self.ports[port].device.as_mut() {
                                    d.clear_halt(ep_addr);
                                }
                            }
                            self.sync_ep(slot, dci);
                            CC_SUCCESS
                        }
                        None => 12, // Endpoint Not Enabled
                    }
                }
            }
            TRB_SET_DEQ => match self.slots[slot].as_mut().and_then(|s| s.eps.get_mut(dci)).and_then(|e| e.as_mut()) {
                Some(ep) if ep.state == EP_STOPPED || ep.state == EP_HALTED => {
                    ep.deq = trb.param & !0xF;
                    ep.dcs = trb.param & 1 != 0;
                    self.sync_ep(slot, dci);
                    CC_SUCCESS
                }
                Some(_) => CC_CONTEXT_STATE,
                None => 12,
            },
            TRB_RESET_DEVICE => {
                if let Some(s) = self.slots[slot].as_mut() {
                    for e in s.eps.iter_mut().skip(2) {
                        *e = None;
                    }
                }
                let base = self.device_context(slot);
                if base != 0 {
                    // Endpoints other than EP0 are disabled again.
                    for d in 2..32u64 {
                        let _ = self.mem.write_u32(base + 32 * d, 0);
                    }
                }
                self.set_slot_state(slot, SLOT_DEFAULT, Some(0));
                CC_SUCCESS
            }
            TRB_NOOP_CMD | TRB_FORCE_EVENT => CC_SUCCESS,
            _ => CC_TRB_ERROR,
        };
        (code, slot)
    }

    fn cmd_address(&mut self, input: u64, slot: usize, bsr: bool) -> u32 {
        let flags: [u32; 2] = self.read_dwords(input);
        if flags[1] & 3 != 3 {
            return CC_PARAMETER;
        }
        let sctx: [u32; 8] = self.read_dwords(input + 32);
        let ep0: [u32; 8] = self.read_dwords(input + 64);
        let port_id = ((sctx[1] >> 16) & 0xFF) as usize;
        if port_id == 0 || port_id > NUM_PORTS || !self.ports[port_id - 1].connected {
            return CC_PARAMETER;
        }
        let out = self.device_context(slot);
        if out == 0 {
            return CC_PARAMETER;
        }
        let _ = self.mem.write(out, &[0u8; 32 * 32]);
        let (state, address) = if bsr { (SLOT_DEFAULT, 0) } else { (SLOT_ADDRESSED, slot as u32) };
        let mut s = sctx;
        s[0] = (s[0] & !(0x1F << 27)) | 1 << 27;
        s[3] = address | state << 27;
        self.write_dwords(out, &s);
        let mut e = ep0;
        e[0] = (e[0] & !7) | EP_RUNNING as u32;
        self.write_dwords(out + 32, &e);
        let mut eps: [Option<Ep>; 32] = Default::default();
        eps[1] = Some(Ep {
            deq: u64::from(ep0[2]) & !0xF | u64::from(ep0[3]) << 32,
            dcs: ep0[2] & 1 != 0,
            ep_type: EP_TYPE_CONTROL,
            state: EP_RUNNING,
            armed: false,
        });
        self.slots[slot] = Some(Slot { port: port_id - 1, eps });
        if !bsr {
            if let Some(d) = self.ports[port_id - 1].device.as_mut() {
                d.set_address(slot as u8);
            }
        }
        CC_SUCCESS
    }

    fn cmd_configure(&mut self, input: u64, slot: usize, deconfigure: bool) -> u32 {
        let out = self.device_context(slot);
        if out == 0 {
            return CC_PARAMETER;
        }
        if deconfigure {
            if let Some(s) = self.slots[slot].as_mut() {
                for e in s.eps.iter_mut().skip(2) {
                    *e = None;
                }
            }
            for d in 2..32u64 {
                let _ = self.mem.write_u32(out + 32 * d, 0);
            }
            self.set_slot_state(slot, SLOT_ADDRESSED, None);
            return CC_SUCCESS;
        }
        let flags: [u32; 2] = self.read_dwords(input);
        let (drop, add) = (flags[0], flags[1]);
        for dci in 2..32usize {
            if drop & (1 << dci) != 0 {
                if let Some(s) = self.slots[slot].as_mut() {
                    s.eps[dci] = None;
                }
                let _ = self.mem.write_u32(out + 32 * dci as u64, 0);
            }
            if add & (1 << dci) != 0 {
                let ctx: [u32; 8] = self.read_dwords(input + 32 * (dci as u64 + 1));
                let ep_type = ((ctx[1] >> 3) & 7) as u8;
                let mut e = ctx;
                e[0] = (e[0] & !7) | EP_RUNNING as u32;
                self.write_dwords(out + 32 * dci as u64, &e);
                if let Some(s) = self.slots[slot].as_mut() {
                    s.eps[dci] = Some(Ep {
                        deq: u64::from(ctx[2]) & !0xF | u64::from(ctx[3]) << 32,
                        dcs: ctx[2] & 1 != 0,
                        ep_type,
                        state: EP_RUNNING,
                        armed: false,
                    });
                }
            }
        }
        if add & 1 != 0 {
            // context entries of the slot context
            let sctx0 = self.mem.read_u32(input + 32).unwrap_or(0);
            let cur = self.mem.read_u32(out).unwrap_or(0);
            let _ = self.mem.write_u32(out, (cur & !(0x1F << 27)) | (sctx0 & (0x1F << 27)));
        }
        let configured = self.slots[slot].as_ref().is_some_and(|s| s.eps.iter().skip(2).any(|e| e.is_some()));
        self.set_slot_state(slot, if configured { SLOT_CONFIGURED } else { SLOT_ADDRESSED }, None);
        CC_SUCCESS
    }

    fn cmd_evaluate(&mut self, input: u64, slot: usize) -> u32 {
        let out = self.device_context(slot);
        if out == 0 {
            return CC_PARAMETER;
        }
        let flags: [u32; 2] = self.read_dwords(input);
        if flags[1] & 1 != 0 {
            let s: [u32; 3] = self.read_dwords(input + 32);
            let _ = self.mem.write_u32(out + 4, (self.mem.read_u32(out + 4).unwrap_or(0) & 0xFFFF_0000) | (s[1] & 0xFFFF));
            let dw2 = self.mem.read_u32(out + 8).unwrap_or(0);
            let _ = self.mem.write_u32(out + 8, (dw2 & 0x003F_FFFF) | (s[2] & 0xFFC0_0000));
        }
        if flags[1] & 2 != 0 {
            let dw1 = self.mem.read_u32(input + 64 + 4).unwrap_or(0);
            let cur = self.mem.read_u32(out + 32 + 4).unwrap_or(0);
            let _ = self.mem.write_u32(out + 32 + 4, (cur & 0xFFFF) | (dw1 & 0xFFFF_0000));
        }
        CC_SUCCESS
    }

    // ----- transfers ------------------------------------------------------

    fn doorbell(&mut self, n: usize, value: u32) {
        if n == 0 {
            if value & 0xFF == 0 {
                self.run_commands();
            }
            return;
        }
        let dci = (value & 0xFF) as usize;
        if !self.running || n > MAX_SLOTS || dci == 0 || dci > 31 {
            return;
        }
        let Some(ep) = self.slots[n].as_mut().and_then(|s| s.eps[dci].as_mut()) else { return };
        match ep.state {
            EP_STOPPED | EP_RUNNING => {
                ep.state = EP_RUNNING;
                ep.armed = true;
                self.sync_ep(n, dci);
                self.run_endpoint(n, dci);
            }
            _ => {} // halted endpoints wait for Reset Endpoint
        }
    }

    /// Retries endpoints whose device answered NAK (timer tick).
    pub fn poll(&mut self) {
        if !self.running {
            return;
        }
        for slot in 1..=MAX_SLOTS {
            for dci in 1..32 {
                if self.slots[slot].as_ref().and_then(|s| s.eps[dci].as_ref()).is_some_and(|e| e.armed && e.state == EP_RUNNING) {
                    self.run_endpoint(slot, dci);
                }
            }
        }
    }

    fn run_endpoint(&mut self, slot: usize, dci: usize) {
        for _ in 0..MAX_TDS_PER_RUN {
            let Some(ep) = self.slots[slot].as_ref().and_then(|s| s.eps[dci].as_ref()) else { return };
            if !ep.armed || ep.state != EP_RUNNING {
                return;
            }
            let cur = Cursor { addr: ep.deq, cycle: ep.dcs };
            let ep_type = ep.ep_type;
            let outcome = if dci == 1 { self.control_td(slot, cur) } else { self.data_td(slot, dci, ep_type, cur) };
            let ep = self.slots[slot].as_mut().and_then(|s| s.eps[dci].as_mut()).unwrap();
            match outcome {
                Outcome::Done(next) => {
                    ep.deq = next.addr;
                    ep.dcs = next.cycle;
                    self.sync_ep(slot, dci);
                }
                Outcome::Idle => {
                    ep.armed = false;
                    return;
                }
                Outcome::Nak => return,
                Outcome::Halt => {
                    ep.state = EP_HALTED;
                    ep.armed = false;
                    self.sync_ep(slot, dci);
                    return;
                }
            }
        }
    }

    /// Reads `trbs` into a contiguous buffer (data of an OUT transfer).
    fn gather(&self, trbs: &[(u64, Trb)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (_, t) in trbs {
            let len = t.len();
            if t.control & TRB_IDT != 0 {
                out.extend_from_slice(&t.param.to_le_bytes()[..len.min(8)]);
            } else {
                let mut b = vec![0u8; len];
                let _ = self.mem.read(t.param, &mut b);
                out.extend_from_slice(&b);
            }
        }
        out
    }

    /// Writes `data` over the buffers of `trbs` in order; returns how much
    /// went into each.
    fn scatter(&self, trbs: &[(u64, Trb)], data: &[u8]) -> Vec<usize> {
        let mut pos = 0;
        trbs.iter()
            .map(|(_, t)| {
                let n = t.len().min(data.len() - pos);
                if n > 0 {
                    let _ = self.mem.write(t.param, &data[pos..pos + n]);
                }
                pos += n;
                n
            })
            .collect()
    }

    fn device_of(&mut self, slot: usize) -> Option<&mut Box<dyn UsbDevice>> {
        let port = self.slots[slot].as_ref()?.port;
        self.ports[port].device.as_mut()
    }

    fn control_td(&mut self, slot: usize, start: Cursor) -> Outcome {
        let mut cur = start;
        let Some((setup_at, setup)) = self.next_trb(&mut cur) else { return Outcome::Idle };
        if setup.ty() != TRB_SETUP {
            return Outcome::Done(cur); // malformed: skip
        }
        let packet = SetupPacket::from_bytes(setup.param.to_le_bytes());
        let mut stages = vec![(setup_at, setup)];
        let mut data: Vec<(u64, Trb)> = Vec::new();
        loop {
            let Some((at, t)) = self.next_trb(&mut cur) else { return Outcome::Idle }; // TD not complete yet
            match t.ty() {
                TRB_DATA | TRB_NORMAL => data.push((at, t)),
                TRB_STATUS => {
                    stages.push((at, t));
                    break;
                }
                _ => stages.push((at, t)), // Event Data
            }
        }
        let total: usize = data.iter().map(|(_, t)| t.len()).sum();
        let out = if packet.device_to_host() { Vec::new() } else { self.gather(&data) };
        let reply = match self.device_of(slot) {
            Some(d) => d.control(&packet, &out),
            None => UsbReply::Error,
        };
        let status_at = stages.iter().find(|(_, t)| t.ty() == TRB_STATUS).map(|(a, _)| *a).unwrap_or(setup_at);
        let fail_at = data.first().map_or(status_at, |(a, _)| *a);
        match reply {
            UsbReply::Nak => Outcome::Nak,
            UsbReply::Stall => {
                self.transfer_event(slot, 1, fail_at, CC_STALL, total, false);
                Outcome::Halt
            }
            UsbReply::Error => {
                self.transfer_event(slot, 1, fail_at, CC_TRANSACTION_ERROR, total, false);
                Outcome::Halt
            }
            UsbReply::Ok(bytes) => {
                let bytes = &bytes[..bytes.len().min(total)];
                let wrote = if packet.device_to_host() { self.scatter(&data, bytes) } else { vec![0; data.len()] };
                if let Some((at, t)) = stages.first().filter(|(_, t)| t.control & TRB_IOC != 0) {
                    self.transfer_event(slot, 1, *at, CC_SUCCESS, 0, false);
                    let _ = t;
                }
                for ((at, t), n) in data.iter().zip(&wrote) {
                    let short = packet.device_to_host() && *n < t.len();
                    if t.control & TRB_IOC != 0 || (short && t.control & TRB_ISP != 0) {
                        let code = if short { CC_SHORT_PACKET } else { CC_SUCCESS };
                        self.transfer_event(slot, 1, *at, code, total - bytes.len(), false);
                    }
                }
                for (at, t) in stages.iter().skip(1) {
                    if t.control & TRB_IOC != 0 {
                        if t.ty() == TRB_EVENT_DATA {
                            self.transfer_event(slot, 1, t.param, CC_SUCCESS, 0, true);
                        } else {
                            self.transfer_event(slot, 1, *at, CC_SUCCESS, 0, false);
                        }
                    }
                }
                Outcome::Done(cur)
            }
        }
    }

    fn data_td(&mut self, slot: usize, dci: usize, ep_type: u8, start: Cursor) -> Outcome {
        let mut cur = start;
        let mut trbs: Vec<(u64, Trb)> = Vec::new();
        loop {
            let Some((at, t)) = self.next_trb(&mut cur) else { return Outcome::Idle };
            let chained = t.control & TRB_CH != 0;
            trbs.push((at, t));
            if !chained && t.ty() != TRB_EVENT_DATA || trbs.len() > 64 {
                break;
            }
        }
        let normal: Vec<(u64, Trb)> = trbs.iter().filter(|(_, t)| t.ty() == TRB_NORMAL || t.ty() == TRB_ISOCH).copied().collect();
        let total: usize = normal.iter().map(|(_, t)| t.len()).sum();
        let is_in = dci & 1 == 1;
        let ep_addr = (dci / 2) as u8 | if is_in { 0x80 } else { 0 };
        let kind = if matches!(ep_type, 3 | 7) { EpKind::Interrupt } else { EpKind::Bulk };
        let isoch = matches!(ep_type, 1 | 5);
        let reply = if isoch {
            // Isochronous transfers are not supported: complete empty.
            UsbReply::Ok(Vec::new())
        } else if is_in {
            match self.device_of(slot) {
                Some(d) => d.transfer_in(ep_addr, kind, total),
                None => UsbReply::Error,
            }
        } else {
            let data = self.gather(&normal);
            match self.device_of(slot) {
                Some(d) => d.transfer_out(ep_addr, kind, &data),
                None => UsbReply::Error,
            }
        };
        let first = trbs.first().map(|(a, _)| *a).unwrap_or(start.addr);
        match reply {
            UsbReply::Nak => Outcome::Nak,
            UsbReply::Stall => {
                self.transfer_event(slot, dci, first, CC_STALL, total, false);
                Outcome::Halt
            }
            UsbReply::Error => {
                self.transfer_event(slot, dci, first, CC_TRANSACTION_ERROR, total, false);
                Outcome::Halt
            }
            UsbReply::Ok(mut bytes) => {
                bytes.truncate(total);
                let wrote = if is_in { self.scatter(&normal, &bytes) } else { vec![0; normal.len()] };
                let transferred = if is_in { bytes.len() } else { total };
                let short = transferred < total;
                if short {
                    // The TD ends at the short TRB: ISP reports it there,
                    // otherwise the TD's IOC TRB does.
                    let at_short = normal.iter().zip(&wrote).position(|((_, t), n)| *n < t.len()).unwrap_or(0);
                    let isp = normal[at_short].1.control & TRB_ISP != 0;
                    let ioc = trbs.iter().rev().find(|(_, t)| t.control & TRB_IOC != 0);
                    let target = if isp { Some(normal[at_short].0) } else { ioc.map(|(a, _)| *a) };
                    if let Some(at) = target {
                        self.transfer_event(slot, dci, at, CC_SHORT_PACKET, total - transferred, false);
                    }
                } else {
                    for (at, t) in &trbs {
                        if t.control & TRB_IOC != 0 {
                            if t.ty() == TRB_EVENT_DATA {
                                self.transfer_event(slot, dci, t.param, CC_SUCCESS, 0, true);
                            } else {
                                self.transfer_event(slot, dci, *at, CC_SUCCESS, 0, false);
                            }
                        }
                    }
                }
                Outcome::Done(cur)
            }
        }
    }

    // ----- ports ----------------------------------------------------------

    fn port_write(&mut self, p: usize, v: u32) {
        let usb3 = is_usb3(p);
        let port = &mut self.ports[p];
        port.changes &= !(v & PORTSC_CHANGES);
        port.wake = v & PORTSC_WAKE;
        if v & PORTSC_LWS != 0 && port.connected && port.enabled {
            port.pls = (v >> 5) & 0xF;
        }
        if v & PORTSC_PED != 0 && !usb3 && port.enabled {
            // writing 1 disables a USB 2 port
            port.enabled = false;
            port.changes |= PORTSC_PEC;
            port.pls = PLS_POLLING;
            self.port_changed(p);
            return;
        }
        let warm = usb3 && v & PORTSC_WPR != 0;
        if (v & PORTSC_PR != 0 || warm) && port.connected {
            if let Some(d) = port.device.as_mut() {
                d.reset();
            }
            port.enabled = true;
            port.pls = PLS_U0;
            port.changes |= PORTSC_PRC;
            if warm {
                port.changes |= PORTSC_WRC;
            }
            self.port_changed(p);
        }
    }

    // ----- register file --------------------------------------------------

    fn mfindex(&self) -> u32 {
        ((self.started.elapsed().as_micros() / 125) & 0x3FFF) as u32
    }

    fn read32(&self, off: u64) -> u32 {
        match off {
            0x00 => (0x0100 << 16) | CAP_LENGTH as u32,
            0x04 => MAX_SLOTS as u32 | 1 << 8 | (NUM_PORTS as u32) << 24,
            0x08 => 0x0000_0040 | 0x0000_0001, // IST 1, ERST max 2^4
            0x0C => 0,
            0x10 => 1 | ((XECP_OFF as u32 >> 2) << 16), // AC64, 32-byte contexts
            0x14 => DB_OFF as u32,
            0x18 => RT_OFF as u32,
            0x1C => 0,
            o if o == OP => self.cmd,
            o if o == OP + 0x04 => self.sts | if self.running { 0 } else { STS_HCH },
            o if o == OP + 0x08 => 1, // 4 KiB pages
            o if o == OP + 0x14 => self.dnctrl,
            o if o == OP + 0x18 => (self.crr as u32) << 3,
            o if o == OP + 0x1C => 0,
            o if o == OP + 0x30 => self.dcbaap as u32,
            o if o == OP + 0x34 => (self.dcbaap >> 32) as u32,
            o if o == OP + 0x38 => self.config,
            o if (PORT_REGS..PORT_REGS + 0x10 * NUM_PORTS as u64).contains(&o) => {
                let p = ((o - PORT_REGS) / 0x10) as usize;
                if (o - PORT_REGS) % 0x10 == 0 {
                    self.ports[p].portsc()
                } else {
                    0
                }
            }
            // supported protocol capabilities
            o if o == XECP_OFF => 0x0200_0002 | 4 << 8, // USB 2.0, next in 4 dwords
            o if o == XECP_OFF + 4 => 0x2042_5355,      // "USB "
            o if o == XECP_OFF + 8 => 1 | (USB2_PORTS as u32) << 8,
            o if o == XECP_OFF + 0x10 => 0x0300_0002, // USB 3.0, last
            o if o == XECP_OFF + 0x14 => 0x2042_5355,
            o if o == XECP_OFF + 0x18 => (USB2_PORTS as u32 + 1) | (USB3_PORTS as u32) << 8,
            o if o == RT_OFF => self.mfindex(),
            o if o == RT_OFF + 0x20 => self.iman,
            o if o == RT_OFF + 0x24 => self.imod,
            o if o == RT_OFF + 0x28 => self.erst_size,
            o if o == RT_OFF + 0x30 => self.erst_base as u32,
            o if o == RT_OFF + 0x34 => (self.erst_base >> 32) as u32,
            o if o == RT_OFF + 0x38 => self.erdp as u32,
            o if o == RT_OFF + 0x3C => (self.erdp >> 32) as u32,
            _ => 0,
        }
    }

    fn write32(&mut self, off: u64, v: u32) {
        match off {
            o if o == OP => {
                if v & CMD_HCRST != 0 {
                    self.reset();
                    return;
                }
                self.cmd = v & CMD_KEEP | (v & CMD_RS);
                if trace_enabled() && (v & CMD_RS != 0) != self.running {
                    eprintln!("[xhci] controller {}", if v & CMD_RS != 0 { "running" } else { "stopped" });
                }
                self.running = v & CMD_RS != 0;
                self.update_intx();
            }
            o if o == OP + 0x04 => {
                self.sts &= !(v & (STS_EINT | STS_PCD | 1 << 2));
                if v & STS_EINT != 0 {
                    // keep the line state consistent
                    self.update_intx();
                }
            }
            o if o == OP + 0x14 => self.dnctrl = v,
            o if o == OP + 0x18 => {
                if v & (1 << 2) != 0 && self.crr {
                    // Command Abort: ring stops, the guest is told.
                    self.crr = false;
                    let at = self.crcr_ring.addr;
                    self.command_event(at, CC_RING_STOPPED, 0);
                } else if !self.crr {
                    self.crcr_ring = Cursor { addr: (self.crcr_ring.addr & !0xFFFF_FFFF) | (v as u64 & !0x3F), cycle: v & 1 != 0 };
                }
            }
            o if o == OP + 0x1C => {
                if !self.crr {
                    self.crcr_ring.addr = (self.crcr_ring.addr & 0xFFFF_FFFF) | (v as u64) << 32;
                }
            }
            o if o == OP + 0x30 => self.dcbaap = (self.dcbaap & !0xFFFF_FFFF) | (v as u64 & !0x3F),
            o if o == OP + 0x34 => self.dcbaap = (self.dcbaap & 0xFFFF_FFFF) | (v as u64) << 32,
            o if o == OP + 0x38 => self.config = v & 0xFF,
            o if (PORT_REGS..PORT_REGS + 0x10 * NUM_PORTS as u64).contains(&o) => {
                if (o - PORT_REGS) % 0x10 == 0 {
                    self.port_write(((o - PORT_REGS) / 0x10) as usize, v);
                }
            }
            o if o == RT_OFF + 0x20 => {
                if v & IMAN_IP != 0 {
                    self.iman &= !IMAN_IP;
                }
                self.iman = (self.iman & !IMAN_IE) | v & IMAN_IE;
                self.update_intx();
            }
            o if o == RT_OFF + 0x24 => self.imod = v,
            o if o == RT_OFF + 0x28 => self.erst_size = v & 0xFFFF,
            o if o == RT_OFF + 0x30 => self.erst_base = (self.erst_base & !0xFFFF_FFFF) | (v as u64 & !0x3F),
            o if o == RT_OFF + 0x34 => {
                self.erst_base = (self.erst_base & 0xFFFF_FFFF) | (v as u64) << 32;
                // The upper half completes the base address: restart the ring.
                self.er_seg = 0;
                self.er_pos = 0;
                self.er_cycle = true;
            }
            o if o == RT_OFF + 0x38 => self.erdp = (self.erdp & !0xFFFF_FFFF) | (v as u64 & !0x7),
            o if o == RT_OFF + 0x3C => self.erdp = (self.erdp & 0xFFFF_FFFF) | (v as u64) << 32,
            o if (DB_OFF..DB_OFF + 4 * 256).contains(&o) => self.doorbell(((o - DB_OFF) / 4) as usize, v),
            _ => {}
        }
    }

    /// Register read of 1, 2, 4 or 8 bytes.
    pub fn mmio_read(&self, off: u64, len: usize) -> u64 {
        if len == 8 {
            return self.read32(off) as u64 | (self.read32(off + 4) as u64) << 32;
        }
        let v = self.read32(off & !3) as u64 >> ((off & 3) * 8);
        v & if len >= 4 { 0xFFFF_FFFF } else { (1u64 << (len * 8)) - 1 }
    }

    pub fn mmio_write(&mut self, off: u64, len: usize, v: u64) {
        match len {
            8 => {
                self.write32(off, v as u32);
                self.write32(off + 4, (v >> 32) as u32);
            }
            4 => self.write32(off, v as u32),
            _ => {
                let shift = (off & 3) * 8;
                let mask = ((1u64 << (len * 8)) - 1) << shift;
                let old = self.read32(off & !3) as u64;
                self.write32(off & !3, ((old & !mask) | (v << shift & mask)) as u32);
            }
        }
    }
}

/// VC_TRACE_XHCI=1 logs controller start/stop and every command.
fn trace_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VC_TRACE_XHCI").is_some())
}

enum Outcome {
    /// TD finished; the ring continues at the cursor.
    Done(Cursor),
    /// No (complete) TD on the ring.
    Idle,
    /// The device is not ready; retry on the next tick.
    Nak,
    /// Error or stall: the endpoint halts.
    Halt,
}

impl PciDevice for Xhci {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn config_changed(&mut self) {
        self.update_intx();
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar != 0 {
            return data.fill(0xFF);
        }
        write_le(data, self.mmio_read(off, data.len()));
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar == 0 {
            self.mmio_write(off, data.len(), read_le(data));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Fake HID keyboard with a bulk loopback pair: enough surface for the
    /// controller's ring handling.
    struct TestDevice {
        reports: VecDeque<Vec<u8>>,
        bulk: Vec<u8>,
        address: u8,
        configuration: u8,
    }

    impl TestDevice {
        fn new() -> Self {
            TestDevice { reports: VecDeque::new(), bulk: Vec::new(), address: 0, configuration: 0 }
        }
    }

    const DEVICE_DESC: [u8; 18] = [18, 1, 0, 2, 0, 0, 0, 8, 0x34, 0x12, 0x78, 0x56, 0, 1, 0, 0, 0, 1];

    impl UsbDevice for TestDevice {
        fn speed(&self) -> UsbSpeed {
            UsbSpeed::High
        }

        fn set_address(&mut self, a: u8) {
            self.address = a;
        }

        fn control(&mut self, s: &SetupPacket, _out: &[u8]) -> UsbReply {
            match (s.request_type, s.request) {
                (0x80, 6) if s.value >> 8 == 1 => UsbReply::Ok(DEVICE_DESC.to_vec()),
                (0x00, 9) => {
                    self.configuration = s.value as u8;
                    UsbReply::Ok(Vec::new())
                }
                _ => UsbReply::Stall,
            }
        }

        fn transfer_in(&mut self, ep: u8, kind: EpKind, max_len: usize) -> UsbReply {
            match (ep, kind) {
                (0x81, EpKind::Interrupt) => self.reports.pop_front().map_or(UsbReply::Nak, UsbReply::Ok),
                (0x82, EpKind::Bulk) => {
                    let n = max_len.min(self.bulk.len());
                    UsbReply::Ok(self.bulk.drain(..n).collect())
                }
                _ => UsbReply::Stall,
            }
        }

        fn transfer_out(&mut self, ep: u8, _kind: EpKind, data: &[u8]) -> UsbReply {
            if ep == 2 {
                self.bulk.extend_from_slice(data);
                UsbReply::Ok(Vec::new())
            } else {
                UsbReply::Stall
            }
        }
    }

    const DCBAA: u64 = 0x1000;
    const CMD_RING: u64 = 0x2000;
    const EVENT_RING: u64 = 0x3000;
    const ERST: u64 = 0x4000;
    const INPUT: u64 = 0x5000;
    const DEV_CTX: u64 = 0x6000;
    const EP0_RING: u64 = 0x7000;
    const INT_RING: u64 = 0x8000;
    const BULK_OUT_RING: u64 = 0x8800;
    const BULK_IN_RING: u64 = 0x9000;
    const BUF: u64 = 0xA000;

    /// Plays the guest driver against a controller on plain memory.
    struct Rig {
        x: Xhci,
        mem: Arc<GuestMemory>,
        irqs: Arc<Mutex<Vec<Irq>>>,
        cmd_idx: u64,
        cmd_cycle: u32,
        event_idx: u64,
        ev_cycle: bool,
    }

    fn trb(mem: &GuestMemory, at: u64, param: u64, status: u32, control: u32) {
        mem.write_u64(at, param).unwrap();
        mem.write_u32(at + 8, status).unwrap();
        mem.write_u32(at + 12, control).unwrap();
    }

    impl Rig {
        fn new() -> Rig {
            let mem = Arc::new(GuestMemory::new(&[(0, 1 << 20)]).unwrap());
            let irqs = Arc::new(Mutex::new(Vec::new()));
            let sink = irqs.clone();
            let mut x = Xhci::with_notifier(mem.clone(), Box::new(move |i| sink.lock().unwrap().push(i)));
            // event ring: one segment of 64 TRBs
            mem.write_u64(ERST, EVENT_RING).unwrap();
            mem.write_u32(ERST + 8, 64).unwrap();
            x.mmio_write(RT_OFF + 0x28, 4, 1);
            x.mmio_write(RT_OFF + 0x38, 8, EVENT_RING);
            x.mmio_write(RT_OFF + 0x30, 8, ERST);
            x.mmio_write(RT_OFF + 0x20, 4, IMAN_IE as u64);
            x.mmio_write(OP + 0x30, 8, DCBAA);
            mem.write_u64(DCBAA + 8, DEV_CTX).unwrap();
            x.mmio_write(OP + 0x18, 8, CMD_RING | 1);
            x.mmio_write(OP, 4, (CMD_RS | CMD_INTE) as u64);
            trb(&mem, CMD_RING + 16 * 15, CMD_RING, 0, TRB_LINK << 10 | TRB_TC | 1);
            Rig { x, mem, irqs, cmd_idx: 0, cmd_cycle: 1, event_idx: 0, ev_cycle: true }
        }

        fn command(&mut self, param: u64, control: u32) -> (u32, usize) {
            if self.cmd_idx == 15 {
                // the producer hands the link TRB over with its own cycle bit
                trb(&self.mem, CMD_RING + 16 * 15, CMD_RING, 0, TRB_LINK << 10 | TRB_TC | self.cmd_cycle);
                self.cmd_idx = 0;
                self.cmd_cycle ^= 1;
            }
            trb(&self.mem, CMD_RING + 16 * self.cmd_idx, param, 0, control | self.cmd_cycle);
            self.cmd_idx += 1;
            self.x.mmio_write(DB_OFF, 4, 0);
            let ev = self.event().expect("command completion");
            assert_eq!(ev.ty(), TRB_EV_COMMAND);
            (ev.status >> 24, (ev.control >> 24) as usize)
        }

        fn event(&mut self) -> Option<Trb> {
            let t = self.x.read_trb(EVENT_RING + 16 * self.event_idx)?;
            if (t.control & 1 != 0) != self.ev_cycle {
                return None;
            }
            self.event_idx += 1;
            if self.event_idx == 64 {
                self.event_idx = 0;
                self.ev_cycle = !self.ev_cycle;
            }
            self.x.mmio_write(RT_OFF + 0x38, 8, EVENT_RING + 16 * self.event_idx);
            Some(t)
        }

        fn address_device(&mut self) {
            assert_eq!(self.command(0, TRB_ENABLE_SLOT << 10), (CC_SUCCESS, 1));
            // input context: A0, A1; slot context with root port 1; EP0
            self.mem.write(INPUT, &[0u8; 0x400]).unwrap();
            self.mem.write_u32(INPUT + 4, 3).unwrap();
            self.mem.write_u32(INPUT + 32, 1 << 27 | 3 << 20).unwrap();
            self.mem.write_u32(INPUT + 36, 1 << 16).unwrap();
            self.mem.write_u32(INPUT + 64 + 4, 4 << 3 | 64 << 16).unwrap();
            self.mem.write_u64(INPUT + 64 + 8, EP0_RING | 1).unwrap();
            let r = self.command(INPUT, TRB_ADDRESS << 10 | 1 << 24);
            assert_eq!(r, (CC_SUCCESS, 1));
        }

        fn ring(&mut self, dci: u32) {
            self.x.mmio_write(DB_OFF + 4, 4, dci as u64);
        }
    }

    fn attach(rig: &mut Rig) -> usize {
        let port = rig.x.attach(Box::new(TestDevice::new()), "test").unwrap();
        let ev = rig.event().expect("port status change");
        assert_eq!(ev.ty(), TRB_EV_PORT);
        assert_eq!(ev.param >> 24, port as u64);
        port
    }

    #[test]
    fn capability_registers_describe_the_controller() {
        let rig = Rig::new();
        assert_eq!(rig.x.mmio_read(0, 1), CAP_LENGTH);
        assert_eq!(rig.x.mmio_read(2, 2), 0x0100);
        let hcs1 = rig.x.mmio_read(4, 4);
        assert_eq!(hcs1 >> 24, NUM_PORTS as u64);
        assert_eq!(hcs1 & 0xFF, MAX_SLOTS as u64);
        // extended capability list: USB 2.0 then USB 3.0 protocol
        let xecp = (rig.x.mmio_read(0x10, 4) >> 16) << 2;
        assert_eq!(rig.x.mmio_read(xecp, 1), 2);
        assert_eq!(rig.x.mmio_read(xecp + 4, 4), 0x2042_5355);
        let next = (rig.x.mmio_read(xecp, 4) >> 8) & 0xFF;
        assert_eq!(rig.x.mmio_read(xecp + 4 * next + 3, 1), 3);
    }

    #[test]
    fn hot_plug_reports_port_changes_and_reset_enables_the_port() {
        let mut rig = Rig::new();
        let port = attach(&mut rig);
        assert!(!rig.irqs.lock().unwrap().is_empty());
        let reg = PORT_REGS + 0x10 * (port as u64 - 1);
        let sc = rig.x.mmio_read(reg, 4) as u32;
        assert!(sc & PORTSC_CCS != 0 && sc & PORTSC_CSC != 0);
        assert_eq!((sc >> 10) & 0xF, 3, "high speed");
        assert_eq!(sc & PORTSC_PED, 0);
        // acknowledge, reset
        rig.x.mmio_write(reg, 4, (PORTSC_PP | PORTSC_CSC) as u64);
        assert_eq!(rig.x.mmio_read(reg, 4) as u32 & PORTSC_CSC, 0);
        rig.x.mmio_write(reg, 4, (PORTSC_PP | PORTSC_PR) as u64);
        let sc = rig.x.mmio_read(reg, 4) as u32;
        assert!(sc & PORTSC_PED != 0 && sc & PORTSC_PRC != 0 && sc & PORTSC_PR == 0);
        assert_eq!(rig.event().unwrap().ty(), TRB_EV_PORT);
        // unplug
        assert!(rig.x.detach("test"));
        assert_eq!(rig.x.mmio_read(reg, 4) as u32 & PORTSC_CCS, 0);
        assert_eq!(rig.event().unwrap().ty(), TRB_EV_PORT);
        assert!(!rig.x.detach("test"));
    }

    #[test]
    fn control_transfer_reads_the_device_descriptor() {
        let mut rig = Rig::new();
        attach(&mut rig);
        rig.address_device();
        // slot context in the output context: addressed, address = slot id
        assert_eq!(rig.mem.read_u32(DEV_CTX + 12).unwrap(), 1 | SLOT_ADDRESSED << 27);
        // GET_DESCRIPTOR(device) with 18 bytes, one data buffer
        let setup = u64::from_le_bytes([0x80, 6, 0, 1, 0, 0, 18, 0]);
        trb(&rig.mem, EP0_RING, setup, 8, TRB_SETUP << 10 | TRB_IDT | 3 << 16 | 1);
        trb(&rig.mem, EP0_RING + 16, BUF, 18, TRB_DATA << 10 | 1 << 16 | 1);
        trb(&rig.mem, EP0_RING + 32, 0, 0, TRB_STATUS << 10 | TRB_IOC | 1);
        rig.ring(1);
        let ev = rig.event().expect("transfer event");
        assert_eq!(ev.ty(), TRB_EV_TRANSFER);
        assert_eq!(ev.param, EP0_RING + 32);
        assert_eq!(ev.status >> 24, CC_SUCCESS);
        assert_eq!((ev.control >> 16) & 0x1F, 1);
        let mut got = [0u8; 18];
        rig.mem.read(BUF, &mut got).unwrap();
        assert_eq!(got, DEVICE_DESC);
        // the output context's dequeue pointer follows the ring
        assert_eq!(rig.mem.read_u64(DEV_CTX + 32 + 8).unwrap(), (EP0_RING + 48) | 1);
        // unsupported request: stall halts the endpoint until it is reset
        let bad = u64::from_le_bytes([0x80, 0x55, 0, 0, 0, 0, 0, 0]);
        trb(&rig.mem, EP0_RING + 48, bad, 8, TRB_SETUP << 10 | TRB_IDT | 1);
        trb(&rig.mem, EP0_RING + 64, 0, 0, TRB_STATUS << 10 | TRB_IOC | 1 << 16 | 1);
        rig.ring(1);
        let ev = rig.event().expect("stall event");
        assert_eq!(ev.status >> 24, CC_STALL);
        assert_eq!(rig.mem.read_u32(DEV_CTX + 32).unwrap() & 7, EP_HALTED as u32);
        assert_eq!(rig.command(0, TRB_RESET_EP << 10 | 1 << 16 | 1 << 24), (CC_SUCCESS, 1));
        assert_eq!(rig.command(EP0_RING + 80 | 1, TRB_SET_DEQ << 10 | 1 << 16 | 1 << 24), (CC_SUCCESS, 1));
    }

    fn configure_endpoints(rig: &mut Rig) {
        // interrupt IN (DCI 3), bulk OUT (DCI 4), bulk IN (DCI 5)
        rig.mem.write(INPUT, &[0u8; 0x400]).unwrap();
        rig.mem.write_u32(INPUT + 4, 1 | 1 << 3 | 1 << 4 | 1 << 5).unwrap();
        rig.mem.write_u32(INPUT + 32, 5 << 27).unwrap();
        for (dci, ty, ring) in [(3u64, 7u32, INT_RING), (4, 2, BULK_OUT_RING), (5, 6, BULK_IN_RING)] {
            let at = INPUT + 32 * (dci + 1);
            rig.mem.write_u32(at + 4, ty << 3 | 512 << 16).unwrap();
            rig.mem.write_u64(at + 8, ring | 1).unwrap();
        }
        assert_eq!(rig.command(INPUT, TRB_CONFIGURE << 10 | 1 << 24), (CC_SUCCESS, 1));
        assert_eq!(rig.mem.read_u32(DEV_CTX + 12).unwrap() >> 27, SLOT_CONFIGURED);
        assert_eq!(rig.mem.read_u32(DEV_CTX + 32 * 3).unwrap() & 7, EP_RUNNING as u32);
    }

    #[test]
    fn interrupt_in_waits_for_a_report_then_completes() {
        let mut rig = Rig::new();
        attach(&mut rig);
        rig.address_device();
        configure_endpoints(&mut rig);
        trb(&rig.mem, INT_RING, BUF, 8, TRB_NORMAL << 10 | TRB_IOC | 1);
        rig.ring(3);
        assert!(rig.event().is_none(), "NAK: nothing to report yet");
        rig.x.poll();
        assert!(rig.event().is_none());
        // the device gets a key report; the next tick completes the TD
        rig.x.ports[0].device = {
            let mut d = TestDevice::new();
            d.reports.push_back(vec![0, 0, 4, 0, 0, 0, 0, 0]);
            Some(Box::new(d))
        };
        rig.x.poll();
        let ev = rig.event().expect("transfer event");
        assert_eq!(ev.ty(), TRB_EV_TRANSFER);
        assert_eq!(ev.status >> 24, CC_SUCCESS);
        assert_eq!((ev.control >> 16) & 0x1F, 3);
        let mut got = [0u8; 8];
        rig.mem.read(BUF, &mut got).unwrap();
        assert_eq!(got, [0, 0, 4, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn bulk_loopback_with_chained_buffers_and_short_packet() {
        let mut rig = Rig::new();
        attach(&mut rig);
        rig.address_device();
        configure_endpoints(&mut rig);
        rig.mem.write(BUF, b"hello xhci world").unwrap();
        // OUT: two chained TRBs (5 + 11 bytes)
        trb(&rig.mem, BULK_OUT_RING, BUF, 5, TRB_NORMAL << 10 | TRB_CH | 1);
        trb(&rig.mem, BULK_OUT_RING + 16, BUF + 5, 11, TRB_NORMAL << 10 | TRB_IOC | 1);
        rig.ring(4);
        let ev = rig.event().expect("out event");
        assert_eq!((ev.status >> 24, ev.param), (CC_SUCCESS, BULK_OUT_RING + 16));
        // IN: asks for 64 bytes, gets 16: short packet reported at the IOC TRB
        trb(&rig.mem, BULK_IN_RING, BUF + 0x100, 64, TRB_NORMAL << 10 | TRB_IOC | 1);
        rig.ring(5);
        let ev = rig.event().expect("in event");
        assert_eq!(ev.status >> 24, CC_SHORT_PACKET);
        assert_eq!(ev.status & 0xFF_FFFF, 48, "residual");
        let mut got = [0u8; 16];
        rig.mem.read(BUF + 0x100, &mut got).unwrap();
        assert_eq!(&got, b"hello xhci world");
    }

    #[test]
    fn link_trb_wraps_and_toggles_the_cycle_bit() {
        let mut rig = Rig::new();
        for _ in 0..40 {
            assert_eq!(rig.command(0, TRB_NOOP_CMD << 10).0, CC_SUCCESS);
        }
    }

    #[test]
    fn bad_slots_are_rejected_and_slots_can_be_disabled() {
        let mut rig = Rig::new();
        assert_eq!(rig.command(INPUT, TRB_ADDRESS << 10 | 7 << 24).0, CC_SLOT_NOT_ENABLED);
        assert_eq!(rig.command(0, TRB_ENABLE_SLOT << 10), (CC_SUCCESS, 1));
        assert_eq!(rig.command(0, TRB_DISABLE_SLOT << 10 | 1 << 24).0, CC_SUCCESS);
        assert_eq!(rig.command(0, TRB_DISABLE_SLOT << 10 | 1 << 24).0, CC_SLOT_NOT_ENABLED);
    }
    #[test]
    fn interrupts_follow_iman_and_msi() {
        let mut rig = Rig::new();
        attach(&mut rig);
        assert_eq!(rig.irqs.lock().unwrap().last(), Some(&Irq::Level(true)));
        // the guest acknowledges: IP cleared, line drops
        rig.x.mmio_write(RT_OFF + 0x20, 4, (IMAN_IP | IMAN_IE) as u64);
        assert_eq!(rig.irqs.lock().unwrap().last(), Some(&Irq::Level(false)));
        // with MSI enabled the event sends a message instead
        let cap = rig.x.msi_cap;
        rig.x.cfg.write(cap + 4, &0xFEE0_0000u32.to_le_bytes());
        rig.x.cfg.write(cap + 12, &0x41u16.to_le_bytes());
        rig.x.cfg.write(cap + 2, &[1]);
        rig.irqs.lock().unwrap().clear();
        rig.x.detach("test");
        rig.x.attach(Box::new(TestDevice::new()), "t").unwrap();
        assert!(rig.irqs.lock().unwrap().iter().any(|i| matches!(i, Irq::Msi { addr: 0xFEE0_0000, data: 0x41 })));
    }
}
