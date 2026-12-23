//! Host USB devices for the virtual xHCI controller, through **UsbDk**
//! (<https://github.com/daynix/UsbDk>): the driver takes a device away from
//! the host's own drivers and hands raw transfers to us.
//!
//! `UsbDkHelper.dll` is loaded at run time (like Npcap for bridging), so
//! VirtualCraft runs without UsbDk; [`list_devices`] then fails with a
//! message that names the download page.
//!
//! Limits: isochronous transfers are not supported (cameras and audio
//! interfaces do not work), and only the configuration the host has
//! selected is available (SET_CONFIGURATION to another one is accepted but
//! ignored, UsbDk cannot switch configurations). The FFI layouts follow
//! `UsbDkHelper.h`; they could not be checked against real hardware in the
//! environment this was written in.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Result};
use serde_json::json;

use crate::vm::Vm;
use crate::xhci::{EpKind, SetupPacket, UsbDevice, UsbReply, UsbSpeed};

pub const DOWNLOAD_URL: &str = "https://github.com/daynix/UsbDk/releases";

/// What the GUI shows when UsbDk is missing.
pub fn missing_message() -> String {
    format!(
        "USB pass-through needs the UsbDk driver, which is not installed. \
         Download the installer from {DOWNLOAD_URL} and install it (administrator rights are required)."
    )
}

type Handle = *mut c_void;

const MAX_DEVICE_ID_LEN: usize = 200;

#[repr(C)]
#[derive(Clone, Copy)]
struct DkDeviceId {
    device_id: [u16; MAX_DEVICE_ID_LEN],
    instance_id: [u16; MAX_DEVICE_ID_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DkDeviceInfo {
    id: DkDeviceId,
    filter_id: u64,
    port: u64,
    speed: u64,
    descriptor: [u8; 18],
}

#[repr(C)]
struct DkConfigRequest {
    id: DkDeviceId,
    index: u64,
}

#[repr(C)]
#[derive(Default)]
struct DkTransferRequest {
    endpoint_address: u64,
    buffer: u64,
    buffer_length: u64,
    transfer_type: u64,
    iso_packets_size: u64,
    iso_packets: u64,
    /// `USB_DK_TRANSFER_RESULT`: bytes transferred and USBD status.
    bytes_transferred: u64,
    usbd_status: i32,
    _pad: u32,
}

const TRANSFER_CONTROL: u64 = 0;
const TRANSFER_BULK: u64 = 1;
const TRANSFER_INTERRUPT: u64 = 2;

// TransferResult
const TRANSFER_FAILURE: i32 = 0;
const TRANSFER_SUCCESS: i32 = 1;
const TRANSFER_ASYNC: i32 = 2;

const USBD_STATUS_STALL: u32 = 0xC000_0004;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn CreateEventW(attrs: *mut c_void, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetOverlappedResult(file: Handle, ov: *mut Overlapped, transferred: *mut u32, wait: i32) -> i32;
    fn CancelIoEx(file: Handle, ov: *mut Overlapped) -> i32;
    fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(key: isize, subkey: *const u16, value: *const u16, flags: u32, ty: *mut u32, data: *mut c_void, size: *mut u32) -> i32;
}

struct Api {
    get_devices_list: unsafe extern "system" fn(*mut *mut DkDeviceInfo, *mut u32) -> i32,
    release_devices_list: unsafe extern "system" fn(*mut DkDeviceInfo),
    start_redirect: unsafe extern "system" fn(*const DkDeviceId) -> Handle,
    stop_redirect: unsafe extern "system" fn(Handle) -> i32,
    get_config_descriptor: unsafe extern "system" fn(*const DkConfigRequest, *mut *mut u8, *mut u32) -> i32,
    release_config_descriptor: unsafe extern "system" fn(*mut u8),
    read_pipe: unsafe extern "system" fn(Handle, *mut DkTransferRequest, *mut Overlapped) -> i32,
    write_pipe: unsafe extern "system" fn(Handle, *mut DkTransferRequest, *mut Overlapped) -> i32,
    abort_pipe: unsafe extern "system" fn(Handle, u64) -> i32,
    reset_pipe: unsafe extern "system" fn(Handle, u64) -> i32,
    set_altsetting: unsafe extern "system" fn(Handle, u64, u64) -> i32,
    reset_device: unsafe extern "system" fn(Handle) -> i32,
    system_handle: unsafe extern "system" fn(Handle) -> Handle,
}

// SAFETY: plain function pointers into a DLL that stays loaded.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

fn api() -> Result<&'static Api> {
    static API: OnceLock<std::result::Result<Api, String>> = OnceLock::new();
    API.get_or_init(load).as_ref().map_err(|e| anyhow!("{e}"))
}

fn load() -> std::result::Result<Api, String> {
    let mut candidates = Vec::new();
    for var in ["%ProgramFiles%", "%ProgramW6432%"] {
        let src = wide(&format!("{var}\\UsbDk Runtime Library\\UsbDkHelper.dll"));
        let mut buf = vec![0u16; 520];
        // SAFETY: buffers are valid for the sizes given.
        let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 && (n as usize) <= buf.len() {
            candidates.push(from_wide(&buf));
        }
    }
    candidates.push("UsbDkHelper.dll".to_string());
    let module = candidates
        .iter()
        // SAFETY: valid null-terminated wide strings.
        .map(|p| unsafe { LoadLibraryW(wide(p).as_ptr()) })
        .find(|h| !h.is_null())
        .ok_or_else(missing_message)?;
    let sym = |name: &str| -> std::result::Result<*mut c_void, String> {
        let c = format!("{name}\0");
        // SAFETY: valid module and null-terminated name.
        let p = unsafe { GetProcAddress(module, c.as_ptr()) };
        if p.is_null() {
            Err(format!("UsbDkHelper.dll lacks {name} – update UsbDk ({DOWNLOAD_URL})"))
        } else {
            Ok(p)
        }
    };
    // SAFETY: the prototypes follow UsbDkHelper.h.
    unsafe {
        Ok(Api {
            get_devices_list: std::mem::transmute(sym("UsbDk_GetDevicesList")?),
            release_devices_list: std::mem::transmute(sym("UsbDk_ReleaseDevicesList")?),
            start_redirect: std::mem::transmute(sym("UsbDk_StartRedirect")?),
            stop_redirect: std::mem::transmute(sym("UsbDk_StopRedirect")?),
            get_config_descriptor: std::mem::transmute(sym("UsbDk_GetConfigurationDescriptor")?),
            release_config_descriptor: std::mem::transmute(sym("UsbDk_ReleaseConfigurationDescriptor")?),
            read_pipe: std::mem::transmute(sym("UsbDk_ReadPipe")?),
            write_pipe: std::mem::transmute(sym("UsbDk_WritePipe")?),
            abort_pipe: std::mem::transmute(sym("UsbDk_AbortPipe")?),
            reset_pipe: std::mem::transmute(sym("UsbDk_ResetPipe")?),
            set_altsetting: std::mem::transmute(sym("UsbDk_SetAltsetting")?),
            reset_device: std::mem::transmute(sym("UsbDk_ResetDevice")?),
            system_handle: std::mem::transmute(sym("UsbDk_GetRedirectorSystemHandle")?),
        })
    }
}

/// True if UsbDk can be used on this machine.
pub fn available() -> bool {
    api().is_ok()
}

// ---------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------

/// A USB device of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDeviceInfo {
    pub vendor: u16,
    pub product: u16,
    /// Serial number; `None` for devices without one (Windows then
    /// invents a port-dependent instance ID).
    pub serial: Option<String>,
    pub description: String,
    pub speed: UsbSpeed,
    /// Hub port, for telling identical devices apart.
    pub port: u64,
    pub class: u8,
    instance_id: String,
    device_id: String,
}

impl HostDeviceInfo {
    /// Stable label of this device ("1209:0001" or "1209:0001:SERIAL"), also
    /// used as the tag of the attached device.
    pub fn key(&self) -> String {
        match &self.serial {
            Some(s) => format!("{:04x}:{:04x}:{s}", self.vendor, self.product),
            None => format!("{:04x}:{:04x}", self.vendor, self.product),
        }
    }

    /// Matches an attach/auto-attach filter.
    pub fn matches(&self, vendor: u16, product: u16, serial: Option<&str>) -> bool {
        self.vendor == vendor
            && self.product == product
            && serial.map_or(true, |s| self.serial.as_deref().is_some_and(|mine| mine.eq_ignore_ascii_case(s)))
    }
}

/// Windows generates instance IDs like `5&2b8f8d3&0&3` for devices without a
/// serial number; a real serial has no `&`.
fn serial_from_instance(instance: &str) -> Option<String> {
    (!instance.is_empty() && !instance.contains('&')).then(|| instance.to_string())
}

/// Friendly name from the device's registry key (no need to open the
/// device, so enumeration does not disturb it).
fn registry_description(device_id: &str, instance_id: &str) -> Option<String> {
    let key = wide(&format!("SYSTEM\\CurrentControlSet\\Enum\\{device_id}\\{instance_id}"));
    for value in ["FriendlyName", "DeviceDesc"] {
        let v = wide(value);
        let mut buf = vec![0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: valid strings and buffer; HKEY_LOCAL_MACHINE; RRF_RT_REG_SZ.
        let r = unsafe { RegGetValueW(0x8000_0002u32 as i32 as isize, key.as_ptr(), v.as_ptr(), 2, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
        if r == 0 {
            let s = from_wide(&buf);
            // "@usb.inf,%usb\vid_1234&pid_5678.devicedesc%;Real Name"
            let name = s.rsplit(';').next().unwrap_or(&s).trim().to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

/// Devices UsbDk can redirect (hubs left out).
pub fn list_devices() -> Result<Vec<HostDeviceInfo>> {
    let api = api()?;
    let mut list: *mut DkDeviceInfo = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: out parameters are valid.
    if unsafe { (api.get_devices_list)(&mut list, &mut count) } == 0 {
        bail!("UsbDk could not list the USB devices – is the UsbDk driver service running?");
    }
    let mut out = Vec::new();
    for i in 0..count as usize {
        // SAFETY: UsbDk returned `count` entries.
        let d = unsafe { *list.add(i) };
        let desc = d.descriptor;
        if desc[4] == 9 {
            continue; // hub
        }
        let device_id = from_wide(&d.id.device_id);
        let instance_id = from_wide(&d.id.instance_id);
        let (vendor, product) = (u16::from_le_bytes([desc[8], desc[9]]), u16::from_le_bytes([desc[10], desc[11]]));
        out.push(HostDeviceInfo {
            vendor,
            product,
            serial: serial_from_instance(&instance_id),
            description: registry_description(&device_id, &instance_id).unwrap_or_else(|| format!("USB device {vendor:04x}:{product:04x}")),
            speed: match d.speed {
                1 => UsbSpeed::Low,
                2 => UsbSpeed::Full,
                4 => UsbSpeed::Super,
                _ => UsbSpeed::High,
            },
            port: d.port,
            class: desc[4],
            instance_id,
            device_id,
        });
    }
    // SAFETY: list came from UsbDk_GetDevicesList.
    unsafe { (api.release_devices_list)(list) };
    Ok(out)
}

// ---------------------------------------------------------------------
// Redirected device
// ---------------------------------------------------------------------

/// One transfer in flight (the kernel owns buffer and request until it
/// completes, so both live on the heap).
struct Pending {
    request: Box<DkTransferRequest>,
    buffer: Box<[u8]>,
    overlapped: Box<Overlapped>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.overlapped.event.is_null() {
            // SAFETY: the event was created by us.
            unsafe { CloseHandle(self.overlapped.event) };
        }
    }
}

enum Completion {
    Done { bytes: usize, status: u32 },
    Failed,
}

#[derive(Clone, Copy)]
struct EpInfo {
    isochronous: bool,
    max_packet: usize,
}

/// A redirected host device behind the virtual controller.
pub struct HostDevice {
    api: &'static Api,
    redirector: Handle,
    system: Handle,
    info: HostDeviceInfo,
    device_descriptor: [u8; 18],
    configurations: Vec<Vec<u8>>,
    active_configuration: u8,
    endpoints: HashMap<u8, EpInfo>,
    /// Pending transfers by endpoint address (control: 0x100).
    pending: HashMap<u16, Pending>,
    /// IN data that exceeded what the guest asked for.
    carry: HashMap<u8, Vec<u8>>,
}

// SAFETY: the raw handles are only used under the controller's lock.
unsafe impl Send for HostDevice {}

const CONTROL_KEY: u16 = 0x100;

/// Redirects `info`'s device to us; the host loses it until [`Drop`].
pub fn open(info: &HostDeviceInfo) -> Result<HostDevice> {
    let api = api()?;
    let mut id = DkDeviceId { device_id: [0; MAX_DEVICE_ID_LEN], instance_id: [0; MAX_DEVICE_ID_LEN] };
    for (dst, src) in [(&mut id.device_id, &info.device_id), (&mut id.instance_id, &info.instance_id)] {
        for (d, c) in dst.iter_mut().zip(src.encode_utf16().take(MAX_DEVICE_ID_LEN - 1)) {
            *d = c;
        }
    }
    // Descriptors first: they are read from the device before it is redirected.
    let mut configurations = Vec::new();
    let mut fresh = list_raw_descriptor(&id).unwrap_or([0; 18]);
    if fresh[0] == 0 {
        fresh = [0; 18];
    }
    for index in 0..4u64 {
        let request = DkConfigRequest { id, index };
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: valid request and out parameters.
        if unsafe { (api.get_config_descriptor)(&request, &mut ptr, &mut len) } == 0 || ptr.is_null() {
            break;
        }
        // SAFETY: UsbDk returned `len` bytes at `ptr`.
        configurations.push(unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec());
        // SAFETY: came from UsbDk_GetConfigurationDescriptor.
        unsafe { (api.release_config_descriptor)(ptr) };
        if fresh[17] != 0 && configurations.len() >= fresh[17] as usize {
            break;
        }
    }
    // SAFETY: valid device ID.
    let redirector = unsafe { (api.start_redirect)(&id) };
    if redirector.is_null() || redirector as isize == -1 {
        bail!("UsbDk could not take over {} (in use by another program, or administrator rights are missing)", info.description);
    }
    // SAFETY: valid redirector handle.
    let system = unsafe { (api.system_handle)(redirector) };
    let mut endpoints = HashMap::new();
    for c in &configurations {
        let mut i = 0;
        while i + 2 <= c.len() && c[i] as usize >= 2 {
            if c[i + 1] == 5 && c[i] >= 7 && i + 7 <= c.len() {
                let attr = c[i + 3] & 3;
                endpoints.insert(
                    c[i + 2],
                    EpInfo {
                        isochronous: attr == 1,
                        max_packet: (u16::from_le_bytes([c[i + 4], c[i + 5]]) & 0x7FF).max(1) as usize,
                    },
                );
            }
            i += c[i] as usize;
        }
    }
    let active = configurations.first().and_then(|c| c.get(5)).copied().unwrap_or(1);
    Ok(HostDevice {
        api,
        redirector,
        system,
        info: info.clone(),
        device_descriptor: fresh,
        configurations,
        active_configuration: active,
        endpoints,
        pending: HashMap::new(),
        carry: HashMap::new(),
    })
}

/// The 18-byte device descriptor of the device with this ID (from the
/// enumeration, which UsbDk fills from the device).
fn list_raw_descriptor(id: &DkDeviceId) -> Option<[u8; 18]> {
    let api = api().ok()?;
    let mut list: *mut DkDeviceInfo = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: valid out parameters.
    if unsafe { (api.get_devices_list)(&mut list, &mut count) } == 0 {
        return None;
    }
    let mut found = None;
    for i in 0..count as usize {
        // SAFETY: `count` entries.
        let d = unsafe { *list.add(i) };
        if d.id.device_id == id.device_id && d.id.instance_id == id.instance_id {
            found = Some(d.descriptor);
        }
    }
    // SAFETY: from UsbDk_GetDevicesList.
    unsafe { (api.release_devices_list)(list) };
    found
}

impl HostDevice {
    pub fn info(&self) -> &HostDeviceInfo {
        &self.info
    }

    fn submit(&mut self, key: u16, ep: u8, transfer_type: u64, is_in: bool, buffer: Vec<u8>) -> Result<(), UsbReply> {
        // SAFETY: plain event creation.
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(UsbReply::Error);
        }
        let mut p = Pending {
            request: Box::default(),
            buffer: buffer.into_boxed_slice(),
            overlapped: Box::new(Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event }),
        };
        p.request.endpoint_address = ep as u64;
        p.request.buffer = p.buffer.as_mut_ptr() as u64;
        p.request.buffer_length = p.buffer.len() as u64;
        p.request.transfer_type = transfer_type;
        let f = if is_in { self.api.read_pipe } else { self.api.write_pipe };
        // SAFETY: request, buffer and overlapped are heap allocated and stay
        // alive in `pending` until the transfer completes or is cancelled.
        let r = unsafe { f(self.redirector, &mut *p.request, &mut *p.overlapped) };
        match r {
            TRANSFER_FAILURE => Err(UsbReply::Error),
            TRANSFER_SUCCESS | TRANSFER_ASYNC => {
                self.pending.insert(key, p);
                Ok(())
            }
            _ => Err(UsbReply::Error),
        }
    }

    /// Completion of the transfer under `key`, if it has finished.
    fn complete(&mut self, key: u16) -> Option<(Completion, Pending)> {
        let p = self.pending.get_mut(&key)?;
        // SAFETY: valid event handle.
        if unsafe { WaitForSingleObject(p.overlapped.event, 0) } != 0 {
            return None;
        }
        let mut bytes = 0u32;
        // SAFETY: the overlapped belongs to this transfer.
        let ok = unsafe { GetOverlappedResult(self.system, &mut *p.overlapped, &mut bytes, 0) } != 0;
        let status = p.request.usbd_status as u32;
        let c = if ok && status & 0x8000_0000 == 0 || ok && status == USBD_STATUS_STALL {
            Completion::Done { bytes: bytes as usize, status }
        } else {
            Completion::Failed
        };
        let p = self.pending.remove(&key)?;
        Some((c, p))
    }

    fn control_pipe(&mut self, setup: &SetupPacket, out: &[u8]) -> UsbReply {
        if !self.pending.contains_key(&CONTROL_KEY) {
            let mut buf = vec![
                setup.request_type,
                setup.request,
                setup.value as u8,
                (setup.value >> 8) as u8,
                setup.index as u8,
                (setup.index >> 8) as u8,
                setup.length as u8,
                (setup.length >> 8) as u8,
            ];
            if setup.device_to_host() {
                buf.resize(8 + setup.length as usize, 0);
            } else {
                buf.extend_from_slice(out);
            }
            if let Err(e) = self.submit(CONTROL_KEY, 0, TRANSFER_CONTROL, setup.device_to_host(), buf) {
                return e;
            }
        }
        self.control_pipe_done(setup)
    }
    fn control_pipe_done(&mut self, setup: &SetupPacket) -> UsbReply {
        match self.complete(CONTROL_KEY) {
            Some((Completion::Done { status, .. }, _)) if status == USBD_STATUS_STALL => UsbReply::Stall,
            Some((Completion::Done { bytes, .. }, p)) => {
                if setup.device_to_host() {
                    let end = (8 + bytes.saturating_sub(8)).min(p.buffer.len());
                    UsbReply::Ok(p.buffer[8..end].to_vec())
                } else {
                    UsbReply::Ok(Vec::new())
                }
            }
            Some((Completion::Failed, _)) => UsbReply::Error,
            None => UsbReply::Nak,
        }
    }

    fn data_transfer(&mut self, ep: u8, kind: EpKind, is_in: bool, len: usize, out: &[u8]) -> UsbReply {
        let key = ep as u16;
        let transfer_type = if kind == EpKind::Interrupt { TRANSFER_INTERRUPT } else { TRANSFER_BULK };
        if !self.pending.contains_key(&key) {
            let buffer = if is_in {
                // whole packets only, otherwise the device may babble
                let mps = self.endpoints.get(&ep).map_or(64, |e| e.max_packet);
                vec![0u8; (len / mps).max(1) * mps]
            } else {
                out.to_vec()
            };
            if let Err(e) = self.submit(key, ep, transfer_type, is_in, buffer) {
                return e;
            }
        }
        match self.complete(key) {
            None => UsbReply::Nak,
            Some((Completion::Failed, _)) => UsbReply::Error,
            Some((Completion::Done { status, .. }, _)) if status == USBD_STATUS_STALL => UsbReply::Stall,
            Some((Completion::Done { bytes, .. }, p)) => {
                if is_in {
                    let data = p.buffer[..bytes.min(p.buffer.len())].to_vec();
                    UsbReply::Ok(data)
                } else {
                    UsbReply::Ok(Vec::new())
                }
            }
        }
    }
}

impl UsbDevice for HostDevice {
    fn speed(&self) -> UsbSpeed {
        self.info.speed
    }

    fn reset(&mut self) {
        self.abort_all();
        // SAFETY: valid redirector.
        unsafe { (self.api.reset_device)(self.redirector) };
    }

    fn control(&mut self, s: &SetupPacket, out: &[u8]) -> UsbReply {
        match (s.request_type, s.request) {
            (0x80, 6) if s.value >> 8 == 1 && self.device_descriptor[0] != 0 => {
                let mut d = self.device_descriptor.to_vec();
                d.truncate(s.length as usize);
                UsbReply::Ok(d)
            }
            (0x80, 6) if s.value >> 8 == 2 => match self.configurations.get((s.value & 0xFF) as usize) {
                Some(c) => {
                    let mut d = c.clone();
                    d.truncate(s.length as usize);
                    UsbReply::Ok(d)
                }
                None => UsbReply::Stall,
            },
            (0x00, 9) => {
                self.active_configuration = s.value as u8;
                UsbReply::Ok(Vec::new())
            }
            (0x80, 8) => UsbReply::Ok(vec![self.active_configuration]),
            (0x01, 11) => {
                // SAFETY: valid redirector.
                let ok = unsafe { (self.api.set_altsetting)(self.redirector, s.index as u64, s.value as u64) } != 0;
                if ok {
                    UsbReply::Ok(Vec::new())
                } else {
                    UsbReply::Stall
                }
            }
            (0x02, 1) if s.value == 0 => {
                self.clear_halt(s.index as u8);
                UsbReply::Ok(Vec::new())
            }
            _ => self.control_pipe(s, out),
        }
    }

    fn transfer_in(&mut self, ep: u8, kind: EpKind, max_len: usize) -> UsbReply {
        if self.endpoints.get(&ep).is_some_and(|e| e.isochronous) {
            return UsbReply::Stall;
        }
        if let Some(c) = self.carry.get_mut(&ep) {
            let n = max_len.min(c.len());
            let data: Vec<u8> = c.drain(..n).collect();
            if c.is_empty() {
                self.carry.remove(&ep);
            }
            return UsbReply::Ok(data);
        }
        match self.data_transfer(ep, kind, true, max_len, &[]) {
            UsbReply::Ok(mut data) if data.len() > max_len => {
                self.carry.insert(ep, data.split_off(max_len));
                UsbReply::Ok(data)
            }
            r => r,
        }
    }

    fn transfer_out(&mut self, ep: u8, kind: EpKind, data: &[u8]) -> UsbReply {
        if self.endpoints.get(&ep).is_some_and(|e| e.isochronous) {
            return UsbReply::Stall;
        }
        self.data_transfer(ep, kind, false, data.len(), data)
    }

    fn clear_halt(&mut self, ep: u8) {
        self.pending.remove(&(ep as u16)).map(|p| self.cancel(p));
        // SAFETY: valid redirector.
        unsafe { (self.api.reset_pipe)(self.redirector, ep as u64) };
    }
}

impl HostDevice {
    fn cancel(&self, mut p: Pending) {
        // SAFETY: the overlapped belongs to a transfer on this handle; waiting
        // makes sure the kernel is done with the buffers before they are freed.
        unsafe {
            CancelIoEx(self.system, &mut *p.overlapped);
            let mut n = 0u32;
            GetOverlappedResult(self.system, &mut *p.overlapped, &mut n, 1);
        }
    }

    fn abort_all(&mut self) {
        let keys: Vec<u16> = self.pending.keys().copied().collect();
        for k in keys {
            if let Some(p) = self.pending.remove(&k) {
                // SAFETY: valid redirector.
                unsafe { (self.api.abort_pipe)(self.redirector, if k == CONTROL_KEY { 0 } else { k as u64 }) };
                self.cancel(p);
            }
        }
        self.carry.clear();
    }
}

impl Drop for HostDevice {
    fn drop(&mut self) {
        self.abort_all();
        // SAFETY: valid redirector; the device returns to the host.
        unsafe { (self.api.stop_redirect)(self.redirector) };
    }
}

// ---------------------------------------------------------------------
// Glue between the VM and the host (monitor commands, auto-attach)
// ---------------------------------------------------------------------

impl HostDeviceInfo {
    /// Identifies this very device (not just its model) while attached.
    pub fn tag(&self) -> String {
        format!("{}#{}", self.key(), self.instance_id)
    }
}

/// `vc-usb-list`: host devices with their attach state, or the reason why
/// there are none.
pub fn list_json(vm: &Vm) -> serde_json::Value {
    if !vm.has_xhci() {
        return json!({ "devices": [], "error": "The VM has no USB 3 (xHCI) controller. Enable it in the VM settings (USB) and restart the VM." });
    }
    match list_devices() {
        Err(e) => json!({ "devices": [], "error": format!("{e:#}") }),
        Ok(devices) => {
            let attached = vm.usb_attached();
            let devices: Vec<_> = devices
                .iter()
                .map(|d| {
                    json!({
                        "vendor": d.vendor,
                        "product": d.product,
                        "serial": d.serial,
                        "description": d.description,
                        "attached": attached.iter().any(|(t, _)| *t == d.tag()),
                    })
                })
                .collect();
            json!({ "devices": devices })
        }
    }
}

fn find(vendor: u16, product: u16, serial: Option<&str>, attached: &[(String, usize)], want_attached: bool) -> Result<HostDeviceInfo> {
    let found: Vec<_> = list_devices()?.into_iter().filter(|d| d.matches(vendor, product, serial)).collect();
    if found.is_empty() {
        bail!("USB device {vendor:04x}:{product:04x} is not plugged into the host");
    }
    found
        .into_iter()
        .find(|d| attached.iter().any(|(t, _)| *t == d.tag()) == want_attached)
        .ok_or_else(|| anyhow!("USB device {vendor:04x}:{product:04x} is {}", if want_attached { "not attached" } else { "already attached" }))
}

/// `vc-usb-attach`: passes the (first free) matching host device to the guest.
pub fn attach_matching(vm: &Vm, vendor: u16, product: u16, serial: Option<&str>) -> Result<usize> {
    let info = find(vendor, product, serial, &vm.usb_attached(), false)?;
    let device = open(&info)?;
    vm.usb_attach(Box::new(device), &info.tag())
}

/// `vc-usb-detach`: gives the matching device back to the host.
pub fn detach_matching(vm: &Vm, vendor: u16, product: u16, serial: Option<&str>) -> Result<()> {
    let attached = vm.usb_attached();
    let matching = attached.iter().find(|(tag, _)| {
        let mut parts = tag.split('#').next().unwrap_or("").splitn(3, ':');
        let v = parts.next().and_then(|v| u16::from_str_radix(v, 16).ok());
        let p = parts.next().and_then(|v| u16::from_str_radix(v, 16).ok());
        let s = parts.next();
        v == Some(vendor) && p == Some(product) && serial.map_or(true, |w| s.is_some_and(|s| s.eq_ignore_ascii_case(w)))
    });
    match matching {
        Some((tag, _)) => {
            vm.usb_detach(tag);
            Ok(())
        }
        None => bail!("USB device {vendor:04x}:{product:04x} is not attached"),
    }
}

/// One round of auto-attach: plugs in devices that match an auto-attach
/// filter and unplugs attached ones that left the host. `failed` remembers
/// devices that could not be opened so the log is not flooded.
pub fn auto_attach_pass(vm: &Vm, filters: &[vc_core::config::UsbFilter], failed: &mut std::collections::HashSet<String>) -> Result<()> {
    let devices = list_devices()?;
    let attached = vm.usb_attached();
    for (tag, _) in &attached {
        if !devices.iter().any(|d| d.tag() == *tag) {
            eprintln!("USB: {tag} left the host, unplugged from the guest");
            vm.usb_detach(tag);
        }
    }
    failed.retain(|t| devices.iter().any(|d| d.tag() == *t));
    for d in &devices {
        let wanted = filters.iter().any(|f| f.auto_attach && f.matches(d.vendor, d.product, d.serial.as_deref()));
        if !wanted || attached.iter().any(|(t, _)| *t == d.tag()) || failed.contains(&d.tag()) {
            continue;
        }
        match open(d).and_then(|dev| vm.usb_attach(Box::new(dev), &d.tag())) {
            Ok(port) => eprintln!("USB: {} ({}) attached to port {port}", d.description, d.key()),
            Err(e) => {
                eprintln!("USB: {} could not be attached: {e:#}", d.key());
                failed.insert(d.tag());
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    fn info(serial: Option<&str>) -> HostDeviceInfo {
        HostDeviceInfo {
            vendor: 0x1209,
            product: 0x0001,
            serial: serial.map(str::to_string),
            description: "Test".into(),
            speed: UsbSpeed::High,
            port: 1,
            class: 0,
            instance_id: String::new(),
            device_id: String::new(),
        }
    }

    #[test]
    fn serial_numbers_are_told_from_generated_instance_ids() {
        assert_eq!(serial_from_instance("0123456789AB"), Some("0123456789AB".into()));
        assert_eq!(serial_from_instance("5&2b8f8d3&0&3"), None);
        assert_eq!(serial_from_instance(""), None);
    }

    #[test]
    fn filters_match_with_and_without_serial() {
        let with = info(Some("ABC"));
        assert!(with.matches(0x1209, 1, None));
        assert!(with.matches(0x1209, 1, Some("abc")));
        assert!(!with.matches(0x1209, 1, Some("xyz")));
        assert!(!with.matches(0x1209, 2, None));
        let without = info(None);
        assert!(without.matches(0x1209, 1, None));
        assert!(!without.matches(0x1209, 1, Some("abc")));
        assert_eq!(with.key(), "1209:0001:ABC");
        assert_eq!(without.key(), "1209:0001");
    }

    #[test]
    fn transfer_request_layout_matches_the_c_header() {
        assert_eq!(std::mem::size_of::<DkDeviceId>(), 800);
        assert_eq!(std::mem::size_of::<DkTransferRequest>(), 64);
        assert_eq!(std::mem::size_of::<DkDeviceInfo>(), 848);
    }

    #[test]
    fn missing_usbdk_gives_a_message_with_the_download_link() {
        if !available() {
            let e = list_devices().unwrap_err().to_string();
            assert!(e.contains(DOWNLOAD_URL), "{e}");
        }
    }
}
