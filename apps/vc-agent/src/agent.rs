use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[path = "clipboard.rs"]
mod clipboard;
#[path = "clock.rs"]
pub mod clock;
#[path = "files.rs"]
mod files;
#[path = "image.rs"]
mod image;

// ---------------------------------------------------------------------------
// Backdoor and message channels (open-vm-tools lib/message)
// ---------------------------------------------------------------------------

const MAGIC: u32 = 0x564D_5868;
const PORT: u32 = 0x5658;
const CMD_MESSAGE: u32 = 30;
const RPCI: u32 = 0x4943_5052;
const TCLO: u32 = 0x4F4C_4354;
const FLAG_COOKIE: u32 = 0x8000_0000;

const OPEN: u32 = 0;
const SENDSIZE: u32 = 1;
const SENDPAYLOAD: u32 = 2;
const RECVSIZE: u32 = 3;
const RECVPAYLOAD: u32 = 4;
const RECVSTATUS: u32 = 5;
const CLOSE: u32 = 6;

const SUCCESS: u32 = 0x0001;
const DORECV: u32 = 0x0002;

#[derive(Clone, Copy, Default)]
struct Regs {
    ebx: u32,
    ecx: u32,
    edx: u32,
    esi: u32,
    edi: u32,
}

/// A message channel call (its result is not in EAX).
fn backdoor(r: Regs) -> Regs {
    backdoor_call(r).1
}

/// `IN EAX, DX` on the backdoor port; the VMM answers through the registers.
/// Returns EAX and the others.
fn backdoor_call(r: Regs) -> (u32, Regs) {
    let mut out = r;
    // The port number is the lower half of EDX (above it: the channel).
    out.edx = r.edx & 0xFFFF_0000 | PORT;
    let mut eax = MAGIC;
    let mut rbx = r.ebx as u64;
    // SAFETY: only called after the CPUID check confirmed a VMware-compatible
    // hypervisor, which handles this port (also from user mode).
    unsafe {
        std::arch::asm!(
            "xchg rbx, {bx}",
            "in eax, dx",
            "xchg rbx, {bx}",
            bx = inout(reg) rbx,
            inout("eax") eax,
            inout("ecx") out.ecx,
            inout("edx") out.edx,
            inout("esi") out.esi,
            inout("edi") out.edi,
        );
    }
    out.ebx = rbx as u32;
    (eax, out)
}

fn vmware_platform() -> bool {
    let leaf1 = std::arch::x86_64::__cpuid(1);
    if leaf1.ecx & (1 << 31) == 0 {
        return false;
    }
    // 0x4000_0000 normally; 0x4000_0100 when the VM has Hyper-V
    // enlightenments, which own the first range.
    [0x4000_0000, 0x4000_0100].into_iter().any(|leaf| {
        let h = std::arch::x86_64::__cpuid(leaf);
        let mut sig = Vec::new();
        for r in [h.ebx, h.ecx, h.edx] {
            sig.extend_from_slice(&r.to_le_bytes());
        }
        sig == b"VMwareVMware"
    })
}

struct Channel {
    id: u32,
    cookie: (u32, u32),
}

impl Channel {
    fn open(proto: u32) -> Option<Channel> {
        let out = backdoor(Regs { ebx: proto | FLAG_COOKIE, ecx: OPEN << 16 | CMD_MESSAGE, edx: PORT, ..Default::default() });
        (out.ecx >> 16 & SUCCESS != 0).then(|| Channel { id: out.edx >> 16, cookie: (out.esi, out.edi) })
    }

    fn call(&self, kind: u32, ebx: u32) -> Regs {
        backdoor(Regs {
            ebx,
            ecx: kind << 16 | CMD_MESSAGE,
            edx: self.id << 16 | PORT,
            esi: self.cookie.0,
            edi: self.cookie.1,
        })
    }

    fn send(&self, data: &[u8]) -> bool {
        if self.call(SENDSIZE, data.len() as u32).ecx >> 16 & SUCCESS == 0 {
            return false;
        }
        data.chunks(4).all(|chunk| {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            self.call(SENDPAYLOAD, u32::from_le_bytes(w)).ecx >> 16 & SUCCESS != 0
        })
    }

    /// The next message (empty if none), or `None` if the channel failed.
    fn receive(&self) -> Option<Vec<u8>> {
        let r = self.call(RECVSIZE, 0);
        let status = r.ecx >> 16;
        if status & SUCCESS == 0 {
            return None;
        }
        if status & DORECV == 0 {
            return Some(Vec::new());
        }
        let size = r.ebx as usize;
        let mut buf = Vec::with_capacity(size + 4);
        while buf.len() < size {
            let r = self.call(RECVPAYLOAD, SUCCESS);
            if r.ecx >> 16 & SUCCESS == 0 {
                return None;
            }
            buf.extend_from_slice(&r.ebx.to_le_bytes());
        }
        buf.truncate(size);
        self.call(RECVSTATUS, SUCCESS);
        Some(buf)
    }

    /// RPCI request; returns the reply without its "1 "/"0 " status.
    fn request(&self, text: &str) -> Option<String> {
        if !self.send(text.as_bytes()) {
            return None;
        }
        let reply = String::from_utf8_lossy(&self.receive()?).into_owned();
        reply.strip_prefix("1 ").map(str::to_string)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.call(CLOSE, 0);
    }
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

#[repr(C)]
struct DisplayDevice {
    cb: u32,
    device_name: [u16; 32],
    device_string: [u16; 128],
    state_flags: u32,
    device_id: [u16; 128],
    device_key: [u16; 128],
}

#[repr(C)]
struct OpenAdapterFromGdiDisplayName {
    device_name: [u16; 32],
    adapter: u32,
    luid: u64,
    source_id: u32,
}

#[repr(C)]
struct KmtEscape {
    adapter: u32,
    device: u32,
    kind: u32,
    flags: u32,
    data: *mut c_void,
    size: u32,
    context: u32,
}

#[link(name = "user32")]
extern "system" {
    fn EnumDisplayDevicesW(device: *const u16, index: u32, dd: *mut DisplayDevice, flags: u32) -> i32;
    fn ChangeDisplaySettingsExW(device: *const u16, mode: *const u8, hwnd: *mut c_void, flags: u32, param: *mut c_void) -> i32;
    fn EnumDisplaySettingsW(device: *const u16, index: u32, mode: *mut u8) -> i32;
}

/// The modes Windows offers for the primary display ("WxH" list, for diagnostics).
fn list_modes() -> String {
    let mut out = Vec::new();
    for i in 0..256 {
        let mut mode = [0u8; 220];
        mode[68..70].copy_from_slice(&220u16.to_le_bytes());
        // SAFETY: mode is a DEVMODEW with dmSize set.
        if unsafe { EnumDisplaySettingsW(std::ptr::null(), i, mode.as_mut_ptr()) } == 0 {
            break;
        }
        let w = u32::from_le_bytes(mode[172..176].try_into().unwrap());
        let h = u32::from_le_bytes(mode[176..180].try_into().unwrap());
        let s = format!("{w}x{h}");
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.join(" ")
}

#[link(name = "gdi32")]
extern "system" {
    fn D3DKMTOpenAdapterFromGdiDisplayName(args: *mut OpenAdapterFromGdiDisplayName) -> i32;
    fn D3DKMTEscape(args: *const KmtEscape) -> i32;
    fn D3DKMTCloseAdapter(args: *const u32) -> i32;
}

const DISPLAY_DEVICE_PRIMARY_DEVICE: u32 = 0x4;
const D3DKMT_ESCAPE_DRIVERPRIVATE: u32 = 0;
const DM_PELSWIDTH: u32 = 0x0008_0000;
const DM_PELSHEIGHT: u32 = 0x0010_0000;
const CDS_UPDATEREGISTRY: u32 = 0x1;
const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;

/// Escape understood by vcdisp (see vcdisp.h).
const VC_ESCAPE_MAGIC: u32 = 0x5643_4450;
const VC_ESCAPE_SET_CUSTOM_MODE: u32 = 1;

fn primary_display() -> Option<[u16; 32]> {
    for i in 0.. {
        let mut dd: DisplayDevice = unsafe { std::mem::zeroed() };
        dd.cb = std::mem::size_of::<DisplayDevice>() as u32;
        // SAFETY: dd is a properly sized DISPLAY_DEVICEW.
        if unsafe { EnumDisplayDevicesW(std::ptr::null(), i, &mut dd, 0) } == 0 {
            return None;
        }
        if dd.state_flags & DISPLAY_DEVICE_PRIMARY_DEVICE != 0 {
            return Some(dd.device_name);
        }
    }
    None
}

/// Lets vcdisp offer `width`×`height` (fails with other display drivers).
fn add_custom_mode(device: &[u16; 32], width: u32, height: u32) -> bool {
    let mut open = OpenAdapterFromGdiDisplayName { device_name: *device, adapter: 0, luid: 0, source_id: 0 };
    // SAFETY: valid argument structures for the D3DKMT thunks.
    unsafe {
        if D3DKMTOpenAdapterFromGdiDisplayName(&mut open) < 0 {
            return false;
        }
        let mut data = [VC_ESCAPE_MAGIC, VC_ESCAPE_SET_CUSTOM_MODE, width, height];
        let esc = KmtEscape {
            adapter: open.adapter,
            device: 0,
            kind: D3DKMT_ESCAPE_DRIVERPRIVATE,
            flags: 0,
            data: data.as_mut_ptr() as *mut c_void,
            size: std::mem::size_of_val(&data) as u32,
            context: 0,
        };
        let ok = D3DKMTEscape(&esc) >= 0;
        D3DKMTCloseAdapter(&open.adapter);
        ok
    }
}

fn change_mode(width: u32, height: u32) -> i32 {
    // DEVMODEW (220 bytes): dmSize at 68, dmFields at 72, dmPelsWidth at 172, dmPelsHeight at 176.
    let mut mode = [0u8; 220];
    mode[68..70].copy_from_slice(&220u16.to_le_bytes());
    mode[72..76].copy_from_slice(&(DM_PELSWIDTH | DM_PELSHEIGHT).to_le_bytes());
    mode[172..176].copy_from_slice(&width.to_le_bytes());
    mode[176..180].copy_from_slice(&height.to_le_bytes());
    // SAFETY: mode is a DEVMODEW. Saved in the registry: Windows restores the
    // stored configuration when the monitor is re-announced after the escape.
    unsafe {
        ChangeDisplaySettingsExW(std::ptr::null(), mode.as_ptr(), std::ptr::null_mut(), CDS_UPDATEREGISTRY, std::ptr::null_mut())
    }
}

fn current_mode() -> Option<(u32, u32)> {
    let mut mode = [0u8; 220];
    mode[68..70].copy_from_slice(&220u16.to_le_bytes());
    // SAFETY: mode is a DEVMODEW with dmSize set.
    if unsafe { EnumDisplaySettingsW(std::ptr::null(), ENUM_CURRENT_SETTINGS, mode.as_mut_ptr()) } == 0 {
        return None;
    }
    Some((u32::from_le_bytes(mode[172..176].try_into().unwrap()), u32::from_le_bytes(mode[176..180].try_into().unwrap())))
}

fn set_resolution(width: u32, height: u32) -> Result<(), String> {
    let device = primary_display().ok_or("no primary display")?;
    let custom = add_custom_mode(&device, width, height);
    // Windows re-reads the modes after the escape and may re-apply its
    // stored configuration meanwhile: switch until the mode holds.
    let mut last = 0;
    let mut stable = 0;
    for _ in 0..40 {
        if current_mode() == Some((width, height)) {
            stable += 1;
            if stable >= 4 {
                return Ok(());
            }
        } else {
            stable = 0;
            last = change_mode(width, height);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if current_mode() == Some((width, height)) {
        return Ok(());
    }
    log(&format!("modes offered: {}", list_modes()));
    Err(format!("mode change failed ({last}){}", if custom { "" } else { ", vcdisp not active" }))
}

// ---------------------------------------------------------------------------
// Tools loop
// ---------------------------------------------------------------------------

fn log(text: &str) {
    let path = std::env::temp_dir().join("vc-agent.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{text}");
    }
}

/// Width and height from "Resolution_Set W H" or "DisplayTopology_Set N , X Y W H".
fn parse_size(command: &str) -> Option<(u32, u32)> {
    if let Some(args) = command.strip_prefix("Resolution_Set ") {
        let mut it = args.split_whitespace().map(|v| v.parse().ok());
        return Some((it.next()??, it.next()??));
    }
    let args = command.strip_prefix("DisplayTopology_Set ")?;
    let first = args.split(',').nth(1)?;
    let v: Vec<u32> = first.split_whitespace().filter_map(|v| v.parse().ok()).collect();
    (v.len() == 4).then(|| (v[2], v[3]))
}

fn handle(command: &str) -> String {
    match command.split_whitespace().next().unwrap_or("") {
        "reset" => "OK ATR toolbox".into(),
        "ping" => "OK ".into(),
        "Capabilities_Register" => {
            if let Some(rpci) = Channel::open(RPCI) {
                for cap in [
                    "tools.capability.resolution_set 1",
                    "tools.capability.display_topology_set 1",
                    "tools.capability.resolution_server toolbox 1",
                    "vc.clipboard.capability toolbox 1",
                    "vc.file.capability toolbox 1",
                ] {
                    rpci.request(cap);
                }
            }
            "OK ".into()
        }
        c if c.starts_with("vc.file.") => files::handle(command),
        "vc.clipboard.push" => {
            let text = command.split_once(' ').map_or("", |(_, t)| t);
            if clipboard::set_text(text) {
                "OK ".into()
            } else {
                "ERROR Clipboard busy".into()
            }
        }
        "vc.clipboard.imgpush" => clipboard::image_piece(command),
        "Time_Synchronize" => clock::user_command(command),
        "Resolution_Set" | "DisplayTopology_Set" => match parse_size(command) {
            Some((w, h)) => match set_resolution(w, h) {
                Ok(()) => {
                    log(&format!("resolution {w}x{h}"));
                    "OK ".into()
                }
                Err(e) => {
                    log(&format!("resolution {w}x{h}: {e}"));
                    format!("ERROR {e}")
                }
            },
            None => "ERROR Invalid arguments".into(),
        },
        _ => "ERROR Unknown command".into(),
    }
}

/// The unattended setup's last step leaves a marker file; once the host
/// acknowledged `vc.setup.done` (it then ejects the setup disc) it is removed.
fn report_setup_done() {
    let Some(dir) = std::env::var_os("ProgramData") else { return };
    let marker = std::path::Path::new(&dir).join("VirtualCraft").join("setup-done");
    loop {
        if marker.exists() {
            if let Some(rpci) = Channel::open(RPCI) {
                if rpci.request("vc.setup.done").is_some() {
                    let _ = std::fs::remove_file(&marker);
                    log("setup done reported");
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

pub fn run() {
    if !vmware_platform() {
        log("not running on a VirtualCraft/VMware-compatible platform");
        return;
    }
    clipboard::start();
    std::thread::spawn(report_setup_done);
    tools_loop(handle, Duration::from_millis(250), &AtomicBool::new(false));
}

/// Polls the host for commands and answers with `handle`'s results until
/// `stop` is set; an idle channel is asked every `max_idle`.
fn tools_loop(handle: fn(&str) -> String, max_idle: Duration, stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        let Some(tclo) = Channel::open(TCLO) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let mut result = Vec::new();
        let mut idle = Duration::from_millis(10);
        while !stop.load(Ordering::SeqCst) {
            // Sending the previous result also tells the host we are polling.
            if !tclo.send(&result) {
                break;
            }
            let Some(msg) = tclo.receive() else { break };
            if msg.is_empty() {
                result.clear();
                std::thread::sleep(idle);
                idle = (idle * 2).min(max_idle);
                continue;
            }
            let command = String::from_utf8_lossy(&msg).trim_end_matches('\0').to_string();
            result = handle(&command).into_bytes();
            idle = Duration::from_millis(10);
        }
        // The VMM restarted or a snapshot was restored: open a new channel.
        drop(tclo);
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("Resolution_Set 1024 768"), Some((1024, 768)));
        assert_eq!(parse_size("DisplayTopology_Set 1 , 0 0 1920 1078"), Some((1920, 1078)));
        assert_eq!(parse_size("DisplayTopology_Set 1"), None);
    }
}
