//! Bridged networking through Npcap: the guest appears as its own host on
//! the physical network, with its own MAC address.
//!
//! `wpcap.dll` is loaded at run time (Npcap installs it under
//! `%SystemRoot%\System32\Npcap`), so VirtualCraft works without Npcap and
//! only reports it when a bridged VM is started. Frames from the guest go out
//! with `pcap_sendpacket`; a receive thread hands frames for the guest MAC
//! (plus broadcast and multicast) to the NIC model through the same
//! [`FrameSink`] the NAT backend uses.
//!
//! Wi-Fi: drivers and access points drop frames whose source MAC is not the
//! adapter's own, so wireless adapters use MAC address translation
//! (`bridge_wifi.rs`, automatic or forced by `network.bridge_mac_translation`).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use anyhow::{anyhow, bail, Context, Result};

use crate::bridge_wifi::MacTranslator;
use crate::nat::FrameSink;

pub const NPCAP_URL: &str = "https://npcap.com";

/// A host network adapter that can be bridged.
#[derive(Debug, Clone)]
pub struct BridgeAdapter {
    /// Npcap device name (`\Device\NPF_{GUID}`), what `network.bridge_adapter` stores.
    pub name: String,
    /// Friendly name (e.g. "Ethernet") or Npcap's description.
    pub description: String,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Option<Ipv4Addr>,
    /// Wi-Fi adapters usually cannot carry foreign MAC addresses.
    pub wireless: bool,
}

// ---------------------------------------------------------------------------
// Dynamic loading of wpcap.dll
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

/// Search the DLL's own directory for its dependencies (Packet.dll).
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;
const ERRBUF: usize = 256;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct PktHdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

struct Pcap {
    findalldevs: unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int,
    freealldevs: unsafe extern "C" fn(*mut PcapIf),
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void,
    set_snaplen: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_promisc: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_timeout: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_immediate_mode: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    activate: unsafe extern "C" fn(*mut c_void) -> c_int,
    next_ex: unsafe extern "C" fn(*mut c_void, *mut *mut PktHdr, *mut *const u8) -> c_int,
    sendpacket: unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int,
    geterr: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    close: unsafe extern "C" fn(*mut c_void),
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn npcap_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    root.join("System32").join("Npcap")
}

/// Whether Npcap's `wpcap.dll` exists (it may still fail to load).
pub fn npcap_installed() -> bool {
    npcap_dir().join("wpcap.dll").is_file()
}

fn pcap() -> Result<&'static Pcap, String> {
    static API: OnceLock<Result<Pcap, String>> = OnceLock::new();
    API.get_or_init(load_pcap).as_ref().map_err(Clone::clone)
}

fn load_pcap() -> Result<Pcap, String> {
    let path = npcap_dir().join("wpcap.dll");
    let missing = || format!("Npcap is not installed – bridged networking needs it ({NPCAP_URL})");
    if !path.is_file() {
        return Err(missing());
    }
    let w = wide(&path.to_string_lossy());
    // SAFETY: valid null-terminated wide string; the module is never unloaded.
    let module = unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
    if module.is_null() {
        return Err(format!("{} could not be loaded ({NPCAP_URL})", path.display()));
    }
    macro_rules! sym {
        ($name:literal) => {{
            // SAFETY: the function pointer types match the pcap C API.
            let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
            if p.is_null() {
                return Err(format!("wpcap.dll lacks {} (outdated Npcap?)", $name));
            }
            unsafe { std::mem::transmute::<*mut c_void, _>(p) }
        }};
    }
    Ok(Pcap {
        findalldevs: sym!("pcap_findalldevs"),
        freealldevs: sym!("pcap_freealldevs"),
        create: sym!("pcap_create"),
        set_snaplen: sym!("pcap_set_snaplen"),
        set_promisc: sym!("pcap_set_promisc"),
        set_timeout: sym!("pcap_set_timeout"),
        set_immediate_mode: sym!("pcap_set_immediate_mode"),
        activate: sym!("pcap_activate"),
        next_ex: sym!("pcap_next_ex"),
        sendpacket: sym!("pcap_sendpacket"),
        geterr: sym!("pcap_geterr"),
        close: sym!("pcap_close"),
    })
}

// ---------------------------------------------------------------------------
// Adapter list
// ---------------------------------------------------------------------------

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(family: u32, flags: u32, reserved: *mut c_void, addrs: *mut c_void, size: *mut u32) -> u32;
}

/// Prefix of `IP_ADAPTER_ADDRESSES_LH` up to `IfType`.
#[repr(C)]
struct AdapterAddresses {
    length: u32,
    if_index: u32,
    next: *const AdapterAddresses,
    adapter_name: *const c_char,
    first_unicast: *const UnicastAddress,
    first_anycast: *const c_void,
    first_multicast: *const c_void,
    first_dns: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical: [u8; 8],
    physical_len: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
}

#[repr(C)]
struct UnicastAddress {
    length: u32,
    flags: u32,
    next: *const UnicastAddress,
    sockaddr: *const u8,
    sockaddr_len: i32,
}

const IF_TYPE_IEEE80211: u32 = 71;

struct HostAdapter {
    guid: String,
    friendly: String,
    mac: Option<[u8; 6]>,
    ipv4: Option<Ipv4Addr>,
    wireless: bool,
}

unsafe fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Friendly names, MAC and IPv4 of the host adapters (keyed by GUID).
fn host_adapters() -> Vec<HostAdapter> {
    let mut size = 32 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: the buffer has `size` bytes; flags skip anycast/multicast/DNS.
        let r = unsafe { GetAdaptersAddresses(2, 0x2 | 0x4 | 0x8, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
        match r {
            0 => break,
            111 => continue, // ERROR_BUFFER_OVERFLOW: size was updated
            _ => return Vec::new(),
        }
    }
    let mut out = Vec::new();
    // SAFETY: Windows filled `buf` with a linked list that lives inside it.
    unsafe {
        let mut p = buf.as_ptr().cast::<AdapterAddresses>();
        while !p.is_null() {
            let a = &*p;
            let guid = CStr::from_ptr(a.adapter_name).to_string_lossy().into_owned();
            let mac = (a.physical_len == 6).then(|| [a.physical[0], a.physical[1], a.physical[2], a.physical[3], a.physical[4], a.physical[5]]);
            let mut ipv4 = None;
            let mut u = a.first_unicast;
            while !u.is_null() && ipv4.is_none() {
                let ua = &*u;
                // sockaddr_in: family (2 bytes, AF_INET = 2), port, address
                if ua.sockaddr_len >= 8 && !ua.sockaddr.is_null() && *ua.sockaddr == 2 {
                    let b = std::slice::from_raw_parts(ua.sockaddr.add(4), 4);
                    ipv4 = Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                }
                u = ua.next;
            }
            let mut friendly = wide_to_string(a.friendly_name);
            let description = wide_to_string(a.description);
            if !description.is_empty() && description != friendly {
                friendly = format!("{friendly} ({description})");
            }
            out.push(HostAdapter { guid, friendly, mac, ipv4, wireless: a.if_type == IF_TYPE_IEEE80211 });
            p = a.next;
        }
    }
    out
}

/// Lists the adapters Npcap can capture on. `Err` carries a message for the
/// user (Npcap missing or not loadable).
pub fn list_adapters() -> Result<Vec<BridgeAdapter>, String> {
    let api = pcap()?;
    let mut errbuf = [0 as c_char; ERRBUF];
    let mut devs: *mut PcapIf = std::ptr::null_mut();
    // SAFETY: `errbuf` has the size pcap requires; the list is freed below.
    if unsafe { (api.findalldevs)(&mut devs, errbuf.as_mut_ptr()) } != 0 {
        // SAFETY: pcap wrote a NUL-terminated message.
        return Err(unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().into_owned());
    }
    let host = host_adapters();
    let mut out = Vec::new();
    let mut p = devs;
    while !p.is_null() {
        // SAFETY: `p` is an element of the list returned by pcap_findalldevs.
        let d = unsafe { &*p };
        let name = unsafe { CStr::from_ptr(d.name) }.to_string_lossy().into_owned();
        let descr = (!d.description.is_null()).then(|| unsafe { CStr::from_ptr(d.description) }.to_string_lossy().into_owned());
        let found = host.iter().find(|h| name.contains(&h.guid));
        // Loopback and virtual miniports (WAN, Network Monitor) have no MAC: not bridgeable.
        let is_loopback = d.flags & 1 != 0;
        if !is_loopback && found.is_some_and(|h| h.mac.is_some()) {
            out.push(BridgeAdapter {
                description: found.map(|h| h.friendly.clone()).or(descr).unwrap_or_else(|| name.clone()),
                mac: found.and_then(|h| h.mac),
                ipv4: found.and_then(|h| h.ipv4),
                wireless: found.is_some_and(|h| h.wireless),
                name,
            });
        }
        p = d.next;
    }
    // SAFETY: `devs` came from pcap_findalldevs.
    unsafe { (api.freealldevs)(devs) };
    Ok(out)
}

// ---------------------------------------------------------------------------
// Bridge
// ---------------------------------------------------------------------------

/// An activated capture handle, closed when the last thread drops it.
struct Handle {
    api: &'static Pcap,
    raw: *mut c_void,
}

// SAFETY: Npcap handles may be used for receiving and sending from
// different threads; each direction is used by one thread only.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `raw` is a valid handle and nobody uses it any more.
        unsafe { (self.api.close)(self.raw) };
    }
}

impl Handle {
    fn open(adapter: &str) -> Result<Handle> {
        let api = pcap().map_err(|e| anyhow!(e))?;
        let name = CString::new(adapter).context("adapter name")?;
        let mut errbuf = [0 as c_char; ERRBUF];
        // SAFETY: valid C strings and buffer.
        let raw = unsafe { (api.create)(name.as_ptr(), errbuf.as_mut_ptr()) };
        if raw.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().into_owned();
            bail!("cannot open adapter {adapter}: {msg}");
        }
        let handle = Handle { api, raw };
        // SAFETY: `raw` is a valid, not yet activated handle.
        let r = unsafe {
            (api.set_snaplen)(raw, 65535);
            (api.set_promisc)(raw, 1);
            (api.set_timeout)(raw, 20);
            (api.set_immediate_mode)(raw, 1);
            (api.activate)(raw)
        };
        if r < 0 {
            bail!("cannot activate adapter {adapter}: {}", handle.error());
        }
        Ok(handle)
    }

    fn error(&self) -> String {
        // SAFETY: pcap_geterr returns a NUL-terminated string owned by the handle.
        unsafe { CStr::from_ptr((self.api.geterr)(self.raw)) }.to_string_lossy().into_owned()
    }

    fn send(&self, frame: &[u8]) -> bool {
        // SAFETY: the slice is valid for `len` bytes.
        unsafe { (self.api.sendpacket)(self.raw, frame.as_ptr(), frame.len() as c_int) == 0 }
    }
}

/// Whether a captured frame is meant for the guest: its MAC, broadcast or
/// multicast – but never the guest's own frames coming back.
fn for_guest(frame: &[u8], mac: &[u8; 6]) -> bool {
    frame.len() >= 14 && frame[6..12] != mac[..] && (frame[0] & 1 == 1 || frame[0..6] == mac[..])
}

#[link(name = "iphlpapi")]
extern "system" {
    fn SendARP(dest: u32, src: u32, mac: *mut u32, len: *mut u32) -> u32;
}

/// Resolves `target` with the host's own ARP (the Wi-Fi driver does not pass
/// ARP replies to the capture) and answers the guest's request.
fn resolve_for_guest(tr: Arc<Mutex<MacTranslator>>, sink: Arc<Mutex<FrameSink>>, target: Ipv4Addr, guest_ip: Ipv4Addr) {
    let _ = std::thread::Builder::new().name("bridge-arp".into()).spawn(move || {
        let mut mac = [0u32; 2];
        let mut len = 6u32;
        // SAFETY: `mac` has room for the 6-byte hardware address.
        let r = unsafe { SendARP(u32::from_ne_bytes(target.octets()), 0, mac.as_mut_ptr(), &mut len) };
        if r == 0 && len == 6 {
            let b: [u8; 8] = unsafe { std::mem::transmute(mac) };
            let reply = tr.lock().map(|t| t.arp_reply(target, [b[0], b[1], b[2], b[3], b[4], b[5]], guest_ip));
            if let (Ok(frame), Ok(sink)) = (reply, sink.lock()) {
                sink(frame);
            }
        }
    });
}

/// `VC_BRIDGE_TRACE=1`: logs ARP frames and the decision of the translator.
/// `VC_BRIDGE_TRACE=1`: logs ICMP and ARP frames with the translator's decision.
fn trace(dir: &str, f: &[u8], pass: bool) {
    static ON: OnceLock<bool> = OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("VC_BRIDGE_TRACE").is_some()) || f.len() < 34 {
        return;
    }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    if f[12..14] == [8, 0] && f[23] == 1 {
        eprintln!("bridge {dir} ICMP {} -> {} dstmac={} pass={pass}", Ipv4Addr::new(f[26], f[27], f[28], f[29]), Ipv4Addr::new(f[30], f[31], f[32], f[33]), hex(&f[0..6]));
    } else if f[12..14] == [8, 6] {
        eprintln!("bridge {dir} ARP dst={} src={} {} pass={pass}", hex(&f[0..6]), hex(&f[6..12]), hex(&f[14..f.len().min(42)]));
    }
}

/// Starts the bridge. Ends when the `from_guest` channel closes.
pub fn spawn(adapter: &str, mac: [u8; 6], translate: Option<bool>, from_guest: Receiver<Vec<u8>>, to_guest: FrameSink) -> Result<JoinHandle<()>> {
    let to_guest = Arc::new(Mutex::new(to_guest));
    let handle = Arc::new(Handle::open(adapter)?);
    let stop = Arc::new(AtomicBool::new(false));
    // Wi-Fi: translate MAC addresses (automatic for wireless adapters).
    let info = list_adapters().ok().and_then(|l| l.into_iter().find(|a| a.name == adapter));
    let translator = match (translate, info) {
        (Some(false), _) => None,
        (forced, Some(a)) if forced == Some(true) || a.wireless => a.mac.map(|host| {
            eprintln!("bridge: Wi-Fi MAC address translation active (host MAC {})", host.map(|b| format!("{b:02x}")).join(":"));
            Arc::new(Mutex::new(MacTranslator::new(host, mac)))
        }),
        _ => None,
    };

    let rx_handle = handle.clone();
    let rx_stop = stop.clone();
    let rx_tr = translator.clone();
    let rx_sink = to_guest.clone();
    std::thread::Builder::new().name("bridge-rx".into()).spawn(move || {
        while !rx_stop.load(Ordering::Relaxed) {
            let mut hdr: *mut PktHdr = std::ptr::null_mut();
            let mut data: *const u8 = std::ptr::null();
            // SAFETY: valid out pointers; the packet is copied before the next call.
            let r = unsafe { (rx_handle.api.next_ex)(rx_handle.raw, &mut hdr, &mut data) };
            match r {
                1 => {
                    // SAFETY: pcap guarantees `caplen` bytes at `data`.
                    let frame = unsafe { std::slice::from_raw_parts(data, (*hdr).caplen as usize) };
                    if let Some(tr) = &rx_tr {
                        let mut f = frame.to_vec();
                        let pass = tr.lock().map_or(false, |mut t| t.incoming(&mut f));
                        trace("rx", frame, pass);
                        if pass {
                            if let Ok(sink) = rx_sink.lock() {
                                sink(f);
                            }
                        }
                    } else if for_guest(frame, &mac) {
                        if let Ok(sink) = rx_sink.lock() {
                            sink(frame.to_vec());
                        }
                    }
                }
                0 => {}
                _ => {
                    eprintln!("bridge: receive stopped: {}", rx_handle.error());
                    break;
                }
            }
        }
    })?;

    Ok(std::thread::Builder::new().name("bridge-tx".into()).spawn(move || {
        let mut failed = 0u32;
        let announce_every = Duration::from_secs(5);
        let mut last_announce = Instant::now();
        loop {
            let mut frame = match from_guest.recv_timeout(announce_every) {
                Ok(f) => f,
                Err(RecvTimeoutError::Timeout) => Vec::new(),
                Err(RecvTimeoutError::Disconnected) => break,
            };
            if let Some(tr) = &translator {
                if last_announce.elapsed() >= announce_every {
                    last_announce = Instant::now();
                    let frames = tr.lock().map(|t| t.announcements()).unwrap_or_default();
                    for a in frames {
                        handle.send(&a);
                    }
                }
                if frame.is_empty() {
                    continue;
                }
                let (pass, wanted) = tr.lock().map_or((false, Vec::new()), |mut t| (t.outgoing(&mut frame), t.take_resolve()));
                trace("tx", &frame, pass);
                for (target, guest_ip) in wanted {
                    resolve_for_guest(tr.clone(), to_guest.clone(), target, guest_ip);
                }
                if !pass {
                    continue;
                }
            } else if frame.is_empty() {
                continue;
            }
            if !handle.send(&frame) {
                // Wi-Fi drivers typically refuse foreign source MACs; do not flood the log.
                if failed % 500 == 0 {
                    eprintln!("bridge: send failed ({failed} so far): {}", handle.error());
                }
                failed += 1;
            }
        }
        stop.store(true, Ordering::Relaxed);
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_filter() {
        let mac = [0x52, 0x54, 0, 1, 2, 3];
        let mut f = vec![0u8; 20];
        f[0..6].copy_from_slice(&mac);
        assert!(for_guest(&f, &mac));
        f[0..6].copy_from_slice(&[0xFF; 6]);
        assert!(for_guest(&f, &mac));
        f[0..6].copy_from_slice(&[0x01, 0, 0x5E, 0, 0, 1]);
        assert!(for_guest(&f, &mac));
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 9]);
        assert!(!for_guest(&f, &mac));
        // the guest's own frame looped back by the capture driver
        f[0..6].copy_from_slice(&[0xFF; 6]);
        f[6..12].copy_from_slice(&mac);
        assert!(!for_guest(&f, &mac));
    }

    /// Manual: summary of the frames captured on the Wi-Fi adapter for 8 s.
    #[test]
    #[ignore]
    fn capture_wifi() {
        let a = list_adapters().unwrap().into_iter().find(|a| a.wireless && a.ipv4.is_some_and(|i| !i.is_link_local())).unwrap();
        let h = Handle::open(&a.name).unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while std::time::Instant::now() < end {
            let mut hdr: *mut PktHdr = std::ptr::null_mut();
            let mut data: *const u8 = std::ptr::null();
            if unsafe { (h.api.next_ex)(h.raw, &mut hdr, &mut data) } == 1 {
                let f = unsafe { std::slice::from_raw_parts(data, (*hdr).caplen as usize) };
                if f.len() >= 14 {
                    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                    eprintln!("F dst={} src={} type={:02x}{:02x} len={}", hex(&f[0..6]), hex(&f[6..12]), f[12], f[13], f.len());
                }
            }
        }
    }

    /// Lists the adapters when Npcap is installed (read-only, no capture).
    #[test]
    fn list_when_installed() {
        if !npcap_installed() {
            return;
        }
        let list = list_adapters().expect("npcap adapters");
        for a in &list {
            eprintln!("{} | {} | {:?} | {:?} | wifi={}", a.name, a.description, a.mac, a.ipv4, a.wireless);
        }
        assert!(list.iter().all(|a| a.name.starts_with(r"\Device\NPF_")));
    }
}
