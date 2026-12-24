//! VMware "GuestRPC" over the backdoor port: the message channels that
//! open-vm-tools (`vmtoolsd`) uses. Guests on VMware-compatible platforms
//! (Fedora, Ubuntu, ...) ship it, so with this the host can set the display
//! resolution without any guest install: `vmtoolsd`'s resolutionKMS plugin
//! passes a "DisplayTopology_Set" to `vmwgfx`, and the desktop follows.
//!
//! Two kinds of channels exist (see open-vm-tools `lib/message`, `lib/rpcIn`):
//! * RPCI: the guest sends a request, the host answers "1 <result>" or
//!   "0 <error>".
//! * TCLO: the guest sends the result of the previous host command and then
//!   polls for the next one (an empty message means "nothing to do").
//!
//! Only the low-bandwidth transfer (4 bytes per backdoor call) is offered.

use std::collections::HashMap;
use std::time::Instant;

use vc_core::unattend;

use crate::dndcp::{self, DndCp};
use crate::filedrop::{AgentSend, Plan};

/// The TCLO application of `vmware-user`, which runs `dndcp`.
const DND_APP: &str = "toolbox-dnd";

/// The TCLO applications that can set the guest's clock: `vmtoolsd`'s system
/// service (plugin timeSync) and vc-agent's user part, and vc-agent's service.
const CLOCK_APPS: [&str; 2] = ["toolbox", "vc-clock"];

/// `BDOOR_CMD_GETTIME`, `BDOOR_CMD_GETTIMEFULL` and
/// `BDOOR_CMD_GETTIMEFULL_WITH_LAG`: the host's time.
pub const CMD_GETTIME: u32 = 23;
pub const CMD_GETTIMEFULL: u32 = 46;
pub const CMD_GETTIMEFULL_WITH_LAG: u32 = 55;
/// The error (µs) up to which open-vm-tools leaves a slow clock alone.
const MAX_CLOCK_LAG_US: u32 = 100_000;

/// Answers the `BDOOR_CMD_GETTIME*` calls for the host time `now` (since
/// 1970, UTC): `(eax, ebx, ecx, edx, esi, edi)`. The newer two keep EAX (the
/// magic number) to show that they worked and return 64-bit seconds in ESI:EDX.
pub fn host_time(cmd: u32, now: std::time::Duration, magic: u32) -> [u32; 6] {
    let (secs, us) = (now.as_secs(), now.subsec_micros());
    if cmd == CMD_GETTIME {
        [secs as u32, us, MAX_CLOCK_LAG_US, 0, 0, 0]
    } else {
        // EDI: interrupt lag, none here.
        [magic, us, MAX_CLOCK_LAG_US, secs as u32, (secs >> 32) as u32, 0]
    }
}

/// `BDOOR_CMD_MESSAGE`
pub const CMD_MESSAGE: u32 = 30;

const RPCI_PROTOCOL: u32 = 0x4943_5052;
const TCLO_PROTOCOL: u32 = 0x4F4C_4354;
const FLAG_COOKIE: u32 = 0x8000_0000;
const MAX_CHANNELS: usize = 8;
const MAX_MESSAGE: usize = 64 * 1024;

mod msg {
    pub const OPEN: u32 = 0;
    pub const SENDSIZE: u32 = 1;
    pub const SENDPAYLOAD: u32 = 2;
    pub const RECVSIZE: u32 = 3;
    pub const RECVPAYLOAD: u32 = 4;
    pub const RECVSTATUS: u32 = 5;
    pub const CLOSE: u32 = 6;
}

mod status {
    pub const SUCCESS: u32 = 0x0001;
    pub const DORECV: u32 = 0x0002;
}

/// Backdoor registers (lower 32 bits) around one call.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Regs {
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
}

struct Channel {
    tclo: bool,
    cookie: (u32, u32),
    /// Message being received from the guest.
    incoming: Vec<u8>,
    incoming_size: usize,
    /// Message for the guest and how much of it was read.
    outgoing: Option<Vec<u8>>,
    read: usize,
    /// TCLO: the guest application ("toolbox", "toolbox-dnd") and the
    /// commands waiting for its next poll.
    app: Option<String>,
    queue: Vec<Vec<u8>>,
    /// The command delivered last was a `vc.file.*` one (its result is the
    /// next message of the guest).
    last_file: bool,
}

/// How a file drop to the guest stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DropState {
    #[default]
    Idle,
    Running,
    Done,
    Failed,
}

/// Progress of the latest file drop (see `vc-drop-status`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropStatus {
    pub state: DropState,
    pub sent: u64,
    pub total: u64,
    pub files: usize,
    /// The reason of a failure, or a note on a finished drop.
    pub message: String,
}

/// How files reach the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropMethod {
    /// The Windows guest agent takes them in chunks.
    Agent,
    /// open-vm-tools: the files go on the guest clipboard (copy and paste channel).
    VmTools,
}

/// File drops: the guest agent's TCLO application and the transfer to it.
#[derive(Default)]
struct Files {
    app: Option<String>,
    send: Option<AgentSend>,
    /// The method and size of the latest drop.
    last: Option<(DropMethod, u64, usize)>,
}

#[derive(Default)]
pub struct GuestRpc {
    channels: HashMap<u16, Channel>,
    next_cookie: u32,
    /// The application that sets the resolution (from
    /// "tools.capability.resolution_server") and whether it takes topologies.
    resolution_app: Option<String>,
    topology: bool,
    /// The last requested size per monitor, sent once a tools application
    /// can take it (see `flush_resolution`).
    wanted: Vec<Option<(u32, u32)>>,
    /// Work around GNOME keeping standard modes (see `avoid_standard_mode`).
    avoid_standard_modes: bool,
    clipboard: Clipboard,
    /// Copy and paste with open-vm-tools (`vmware-user`, application `toolbox-dnd`).
    dndcp: DndCp,
    files: Files,
    clock: Option<ClockSync>,
    /// The guest reported the end of the unattended installation.
    setup_done: bool,
}

/// A request to set the guest's clock to the host's time.
struct ClockSync {
    command: &'static str,
    /// The applications that got it already. The others get it when they
    /// attach: after a restore the tools have to open their channel again.
    sent: Vec<String>,
}

/// Text clipboard shared with the guest (see the `vc.clipboard.*` messages).
#[derive(Default)]
struct Clipboard {
    /// The TCLO application of a guest agent that takes `vc.clipboard.push`.
    app: Option<String>,
    /// Latest text known on both sides and a counter of guest-side changes.
    text: String,
    serial: u64,
    /// Chunks of a long `vc.clipboard.set` received so far.
    partial: String,
    /// The latest image (a PNG file) on the clipboard, and whether the latest
    /// change from the guest was the image (else the text).
    image: Vec<u8>,
    image_latest: bool,
    /// Pieces of an image from the agent received so far (`vc.clipboard.img`).
    partial_image: Vec<u8>,
}

impl GuestRpc {
    /// `avoid_standard_modes`: for Linux desktops (GNOME), not needed for
    /// Windows. `monitors`: displays of the adapter (the topology sent to
    /// the guest has that many).
    pub fn new(avoid_standard_modes: bool, monitors: usize) -> Self {
        // Cookies differ between machines: after a restore the tools still
        // use the channels of the old one, which must not be taken for new ones.
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        GuestRpc { avoid_standard_modes, wanted: vec![None; monitors.max(1)], next_cookie: seed, ..Default::default() }
    }

    /// Asks the guest's tools to set the clock to the host's time (they read
    /// it with `BDOOR_CMD_GETTIMEFULL`), now or as soon as they attach.
    /// `backward`: also if the guest's clock is ahead.
    pub fn sync_clock(&mut self, backward: bool) {
        let command = if backward { "Time_Synchronize 1" } else { "Time_Synchronize 0" };
        self.clock = Some(ClockSync { command, sent: Vec::new() });
        for ch in self.channels.values_mut() {
            Self::queue_clock_sync(&mut self.clock, ch);
        }
    }

    fn queue_clock_sync(clock: &mut Option<ClockSync>, ch: &mut Channel) {
        let (Some(sync), Some(app), true) = (clock, &ch.app, ch.tclo) else { return };
        if CLOCK_APPS.contains(&app.as_str()) && !sync.sent.contains(app) {
            ch.queue.retain(|c| !c.starts_with(b"Time_Synchronize"));
            ch.queue.push(sync.command.into());
            sync.sent.push(app.clone());
        }
    }

    /// Handles `BDOOR_CMD_MESSAGE`; returns the output registers.
    pub fn message(&mut self, regs: Regs) -> Regs {
        let kind = regs.ecx >> 16;
        let id = (regs.edx >> 16) as u16;
        let mut out = Regs { ebx: regs.ebx, ecx: 0, edx: regs.edx & 0xFFFF, esi: regs.esi, edi: regs.edi };
        let ok = |out: &mut Regs, extra: u32| out.ecx = (status::SUCCESS | extra) << 16;
        if kind == msg::OPEN {
            if let Some((id, cookie)) = self.open(regs.ebx) {
                ok(&mut out, 0);
                out.edx = (id as u32) << 16;
                (out.esi, out.edi) = cookie;
            }
            return out;
        }
        let Some(ch) = self.channels.get_mut(&id) else { return out };
        if ch.cookie != (regs.esi, regs.edi) && ch.cookie != (0, 0) {
            return out;
        }
        match kind {
            msg::SENDSIZE => {
                let size = regs.ebx as usize;
                if size <= MAX_MESSAGE {
                    ch.incoming.clear();
                    ch.incoming_size = size;
                    ok(&mut out, 0);
                    if size == 0 {
                        self.received(id);
                    }
                }
            }
            msg::SENDPAYLOAD => {
                let left = ch.incoming_size - ch.incoming.len();
                if left > 0 {
                    ch.incoming.extend_from_slice(&regs.ebx.to_le_bytes()[..left.min(4)]);
                    ok(&mut out, 0);
                    if ch.incoming.len() == ch.incoming_size {
                        self.received(id);
                    }
                }
            }
            msg::RECVSIZE => {
                if ch.outgoing.is_none() && ch.tclo {
                    if ch.app.as_deref() == Some(DND_APP) && ch.queue.is_empty() {
                        if let Some(packet) = self.dndcp.poll(Instant::now()) {
                            ch.queue.push(transport_command(&packet));
                        }
                    }
                    if ch.app.is_some() && ch.app == self.files.app && ch.queue.is_empty() {
                        if let Some(command) = self.files.send.as_mut().and_then(|s| s.next()) {
                            ch.queue.push(command.into_bytes());
                        }
                    }
                    if let Some(next) = (!ch.queue.is_empty()).then(|| ch.queue.remove(0)) {
                        ch.last_file = next.starts_with(b"vc.file.");
                        if next.starts_with(b"DisplayTopology_Set") || next.starts_with(b"Resolution_Set") || next.starts_with(b"Time_Synchronize") {
                            eprintln!("guest-rpc: delivering “{}”", String::from_utf8_lossy(&next));
                        }
                        ch.outgoing = Some(next);
                    }
                }
                match &ch.outgoing {
                    Some(m) => {
                        ch.read = 0;
                        ok(&mut out, status::DORECV);
                        out.edx = msg::SENDSIZE << 16;
                        out.ebx = m.len() as u32;
                    }
                    None => ok(&mut out, 0),
                }
            }
            msg::RECVPAYLOAD => {
                if let Some(m) = &ch.outgoing {
                    let mut word = [0u8; 4];
                    let end = (ch.read + 4).min(m.len());
                    word[..end - ch.read].copy_from_slice(&m[ch.read..end]);
                    ch.read = end;
                    out.ebx = u32::from_le_bytes(word);
                    out.edx = msg::SENDPAYLOAD << 16;
                    ok(&mut out, 0);
                }
            }
            msg::RECVSTATUS => {
                ch.outgoing = None;
                ok(&mut out, 0);
            }
            msg::CLOSE => {
                self.channels.remove(&id);
                ok(&mut out, 0);
            }
            _ => {}
        }
        out
    }

    fn open(&mut self, ebx: u32) -> Option<(u16, (u32, u32))> {
        let proto = ebx & !FLAG_COOKIE;
        if proto != RPCI_PROTOCOL && proto != TCLO_PROTOCOL || self.channels.len() >= MAX_CHANNELS {
            return None;
        }
        let id = (0..MAX_CHANNELS as u16).find(|i| !self.channels.contains_key(i))?;
        let cookie = if ebx & FLAG_COOKIE != 0 {
            self.next_cookie = self.next_cookie.wrapping_mul(1_103_515_245).wrapping_add(12_345 + id as u32);
            (self.next_cookie | 1, self.next_cookie.rotate_left(16) | 1)
        } else {
            (0, 0)
        };
        let tclo = proto == TCLO_PROTOCOL;
        self.channels.insert(
            id,
            Channel {
                tclo,
                cookie,
                incoming: Vec::new(),
                incoming_size: 0,
                outgoing: None,
                read: 0,
                app: None,
                // A new tools loop starts with a reset (answered "OK ATR <app>").
                queue: if tclo { vec![b"reset".to_vec()] } else { Vec::new() },
                last_file: false,
            },
        );
        Some((id, cookie))
    }

    /// A complete message arrived from the guest on channel `id`.
    fn received(&mut self, id: u16) {
        let Some(ch) = self.channels.get_mut(&id) else { return };
        // Binary packets of the copy and paste transport (not text).
        if !ch.tclo {
            if let Some(packet) = ch.incoming.strip_prefix(format!("{} ", dndcp::COMMAND).as_bytes()) {
                let reaction = self.dndcp.handle_packet(packet);
                self.dnd_reaction(reaction);
                if let Some(ch) = self.channels.get_mut(&id) {
                    ch.outgoing = Some(b"1 ".to_vec());
                }
                return;
            }
        }
        let text = String::from_utf8_lossy(&ch.incoming).trim_end_matches('\0').to_string();
        if ch.tclo && std::mem::take(&mut ch.last_file) {
            // The agent's answer to a `vc.file.*` command.
            if let Some(send) = &mut self.files.send {
                send.acked(&text);
            }
            return;
        }
        if ch.tclo {
            // The result of our previous command.
            if let Some(app) = text.strip_prefix("OK ATR ") {
                let app = app.trim().to_string();
                ch.app = Some(app.clone());
                ch.queue.push(b"Capabilities_Register".to_vec());
                if app == DND_APP {
                    // Copy and paste is a tools option the host switches on.
                    ch.queue.push(b"Set_Option copypaste 1".to_vec());
                    self.dndcp.reset();
                }
                Self::queue_clock_sync(&mut self.clock, ch);
                // A tools loop that restarts opens a new channel without
                // closing the old one.
                self.channels.retain(|&other, c| other == id || !c.tclo || c.app.as_deref() != Some(app.as_str()));
                eprintln!("guest-rpc: tools application “{app}” attached");
            } else if !text.is_empty() && text != "OK " {
                eprintln!("guest-rpc: {text}");
            }
            return;
        }
        let reply = self.rpci(&text);
        if let Some(ch) = self.channels.get_mut(&id) {
            ch.outgoing = Some(reply.into_bytes());
        }
    }

    /// Answers a guest request.
    fn rpci(&mut self, request: &str) -> String {
        let mut words = request.split_whitespace();
        match words.next().unwrap_or("") {
            "info-get" => "0 No value found".into(),
            // The guest reports the end of the unattended installation: our
            // agent (Windows) with `vc.setup.done`, open-vm-tools (Linux) with
            // `vmware-rpctool "info-set guestinfo.vc.setup done"`.
            unattend::SETUP_DONE_REQUEST => {
                self.setup_done = true;
                "1 ".into()
            }
            "info-set" => {
                if words.next() == Some(unattend::SETUP_DONE_INFO_KEY) && words.next() == Some("done") {
                    self.setup_done = true;
                }
                "1 ".into()
            }
            "tools.capability.resolution_server" => {
                if let (Some(app), Some(on)) = (words.next(), words.next()) {
                    if on == "1" {
                        self.resolution_app = Some(app.to_string());
                        self.flush_resolution();
                    } else if self.resolution_app.as_deref() == Some(app) {
                        self.resolution_app = None;
                    }
                }
                "1 ".into()
            }
            // Clipboard of a guest agent (apps/vc-agent): the agent announces
            // itself, then sends its text in `part`s and a final `set`.
            "vc.clipboard.capability" => {
                if let (Some(app), Some(on)) = (words.next(), words.next()) {
                    self.clipboard.app = (on == "1").then(|| app.to_string());
                    eprintln!("guest-rpc: clipboard agent “{app}” {}", if on == "1" { "ready" } else { "off" });
                }
                "1 ".into()
            }
            // The agent takes dropped files (`vc.file.*` commands).
            "vc.file.capability" => {
                if let (Some(app), Some(on)) = (words.next(), words.next()) {
                    self.files.app = (on == "1").then(|| app.to_string());
                    eprintln!("guest-rpc: file drop agent “{app}” {}", if on == "1" { "ready" } else { "off" });
                }
                "1 ".into()
            }
            // An image from the agent: `vc.clipboard.img <index> <count> <base64 of a PNG piece>`;
            // the piece with index 0 starts a new image.
            "vc.clipboard.img" => {
                let mut f = request.splitn(4, ' ').skip(1);
                let (index, count) = (f.next().and_then(|v| v.parse::<usize>().ok()), f.next().and_then(|v| v.parse::<usize>().ok()));
                let piece = f.next().and_then(vc_core::base64::decode);
                match (index, count, piece) {
                    (Some(index), Some(count), Some(piece)) if index < count => {
                        if index == 0 {
                            self.clipboard.partial_image.clear();
                        }
                        if self.clipboard.partial_image.len() + piece.len() <= MAX_IMAGE {
                            self.clipboard.partial_image.extend_from_slice(&piece);
                        } else {
                            // Too big: what follows cannot form a PNG any more.
                            self.clipboard.partial_image.clear();
                        }
                        if index + 1 == count {
                            let png = std::mem::take(&mut self.clipboard.partial_image);
                            if !png.starts_with(PNG_SIGNATURE) {
                                eprintln!("guest-rpc: clipboard image from the agent dropped (not a PNG or over {} MiB)", MAX_IMAGE >> 20);
                            } else {
                                self.guest_image_changed(png);
                            }
                        }
                        "1 ".into()
                    }
                    _ => "0 bad image piece".into(),
                }
            }
            "vc.clipboard.part" | "vc.clipboard.set" => {
                let last = request.starts_with("vc.clipboard.set");
                let body = request.split_once(' ').map_or("", |(_, b)| b);
                if self.clipboard.partial.len() + body.len() <= 16 * 1024 * 1024 {
                    self.clipboard.partial.push_str(body);
                }
                if last {
                    let text = std::mem::take(&mut self.clipboard.partial);
                    self.guest_clipboard_changed(text);
                }
                "1 ".into()
            }
            // The versions of copy and paste and drag and drop that the host
            // (we) speaks: CP version 4, DnD not offered.
            "tools.capability.copypaste_version" | "tools.capability.dnd_version" => "1 ".into(),
            "vmx.capability.copypaste_version" => "1 4".into(),
            "vmx.capability.dnd_version" => "1 1".into(),
            "tools.capability.display_topology_set" => {
                let before = self.topology;
                self.topology = words.next().is_some_and(|v| v != "0");
                // Extra monitors need a topology: send it as soon as possible.
                if self.topology && !before && self.wanted.len() > 1 {
                    self.flush_resolution();
                }
                "1 ".into()
            }
            _ => "1 ".into(),
        }
    }

    /// Whether the guest reported the end of the installation (reported once).
    pub fn take_setup_done(&mut self) -> bool {
        std::mem::take(&mut self.setup_done)
    }

    /// Asks the guest to give monitor `screen` the size `width`×`height`;
    /// the other monitors keep what was asked for them before. Sent as soon
    /// as a tools application with resolution support is running.
    pub fn request_screen_size(&mut self, screen: usize, width: u32, height: u32) {
        let size = if self.avoid_standard_modes { avoid_standard_mode(width, height) } else { (width, height) };
        if let Some(slot) = self.wanted.get_mut(screen) {
            *slot = Some(size);
            self.flush_resolution();
        }
    }

    /// A text arrived from the guest; counts as a change unless it is what we know.
    fn guest_clipboard_changed(&mut self, text: String) {
        if text != self.clipboard.text {
            self.clipboard.text = text;
            self.clipboard.image_latest = false;
            self.clipboard.serial += 1;
        }
    }

    /// An image (PNG file) arrived from the guest; same rule as for text.
    fn guest_image_changed(&mut self, png: Vec<u8>) {
        if png != self.clipboard.image {
            self.clipboard.image = png;
            self.clipboard.image_latest = true;
            self.clipboard.serial += 1;
        }
    }

    /// The latest clipboard text and a counter that grows when the guest changed it.
    pub fn clipboard_get(&self) -> (u64, &str) {
        (self.clipboard.serial, &self.clipboard.text)
    }

    /// The image (PNG file) of the guest clipboard and whether it, rather than
    /// the text, is what the guest copied last. Empty before any image.
    pub fn clipboard_image(&self) -> (bool, &[u8]) {
        (self.clipboard.image_latest, &self.clipboard.image)
    }

    /// Puts an image (a PNG file) on the guest clipboard. True if a guest takes
    /// clipboard data (also when this image is too big for it, then it is only
    /// logged: asking again would not help).
    pub fn clipboard_set_image(&mut self, png: &[u8]) -> bool {
        if png.is_empty() || png.len() > MAX_IMAGE {
            eprintln!("guest-rpc: clipboard image of {} bytes not sent (limit {} MiB)", png.len(), MAX_IMAGE >> 20);
            return self.clipboard_supported();
        }
        self.clipboard.image = png.to_vec();
        self.clipboard.text.clear();
        if let Some(app) = self.clipboard.app.clone() {
            let Some(ch) = self.channels.values_mut().find(|c| c.tclo && c.app.as_deref() == Some(app.as_str())) else {
                return false;
            };
            // Only the newest clipboard matters.
            ch.queue.retain(|c| !c.starts_with(b"vc.clipboard.push ") && !c.starts_with(b"vc.clipboard.imgpush "));
            ch.queue.extend(image_commands("vc.clipboard.imgpush", png));
            return true;
        }
        if !self.dndcp.ready() {
            return false;
        }
        if !DndCp::image_fits(png.len()) {
            eprintln!("guest-rpc: image of {} bytes is too big for open-vm-tools (4 MiB), not sent", png.len());
            return true;
        }
        let packets = self.dndcp.push_image(png);
        self.send_transport(packets);
        true
    }

    /// Whether a guest takes host clipboard text (our agent or open-vm-tools).
    pub fn clipboard_supported(&self) -> bool {
        self.clipboard.app.is_some() || self.dndcp.ready()
    }

    /// Puts `text` on the guest clipboard (sent to an agent that announced support).
    pub fn clipboard_set(&mut self, text: &str) -> bool {
        self.clipboard.text = text.to_string();
        self.clipboard.image.clear();
        if let Some(app) = self.clipboard.app.clone() {
            let Some(ch) = self.channels.values_mut().find(|c| c.tclo && c.app.as_deref() == Some(app.as_str())) else {
                return false;
            };
            // Only the newest text matters.
            ch.queue.retain(|c| !c.starts_with(b"vc.clipboard.push ") && !c.starts_with(b"vc.clipboard.imgpush "));
            ch.queue.push(format!("vc.clipboard.push {text}").into_bytes());
            return true;
        }
        if !self.dndcp.ready() {
            return false;
        }
        let packets = self.dndcp.push_text(text);
        self.send_transport(packets);
        true
    }

    /// Queues copy and paste packets for the guest's `vmware-user`.
    fn send_transport(&mut self, packets: Vec<Vec<u8>>) {
        if let Some(ch) = self.channels.values_mut().find(|c| c.tclo && c.app.as_deref() == Some(DND_APP)) {
            ch.queue.extend(packets.iter().map(|p| transport_command(p)));
        }
    }

    /// Acts on what a copy and paste packet led to.
    fn dnd_reaction(&mut self, reaction: dndcp::Reaction) {
        self.send_transport(reaction.packets);
        // Text wins when the guest offers both (a copied table has both).
        if let Some(png) = reaction.png.filter(|_| reaction.text.is_none()) {
            self.guest_image_changed(png);
        } else if let Some(text) = reaction.text {
            self.guest_clipboard_changed(text);
        }
    }

    /// How a file drop can reach the guest right now (the agent comes first).
    pub fn drop_method(&self) -> Option<DropMethod> {
        let agent = self.files.app.as_deref().is_some_and(|app| self.channels.values().any(|c| c.tclo && c.app.as_deref() == Some(app)));
        if agent {
            Some(DropMethod::Agent)
        } else {
            self.dndcp.ready().then_some(DropMethod::VmTools)
        }
    }

    /// Starts sending `plan` to the guest agent.
    pub fn drop_to_agent(&mut self, plan: Plan) -> Result<(), String> {
        if self.drop_method() != Some(DropMethod::Agent) {
            return Err("the guest agent is not running".into());
        }
        if self.drop_status().state == DropState::Running {
            return Err("another drop is still in progress".into());
        }
        self.files.last = Some((DropMethod::Agent, plan.bytes, plan.files));
        self.files.send = Some(AgentSend::new(plan));
        Ok(())
    }

    /// Puts files (`file_contents`: XDR from `filedrop::file_contents`) on the
    /// clipboard of an open-vm-tools guest.
    pub fn drop_to_vmtools(&mut self, file_contents: &[u8], files: usize, bytes: u64) -> Result<(), String> {
        if self.drop_status().state == DropState::Running {
            return Err("another drop is still in progress".into());
        }
        let packet = self.dndcp.push_files(file_contents).map_err(str::to_string)?;
        self.files.send = None;
        self.files.last = Some((DropMethod::VmTools, bytes, files));
        self.send_transport(vec![packet]);
        Ok(())
    }

    /// Progress of the latest file drop.
    pub fn drop_status(&mut self) -> DropStatus {
        let Some((method, total, files)) = self.files.last else { return DropStatus::default() };
        let mut status = DropStatus { total, files, ..Default::default() };
        match method {
            DropMethod::Agent => {
                let Some(send) = self.files.send.as_mut() else { return DropStatus::default() };
                status.sent = send.sent;
                if send.stalled(Instant::now()) || send.error().is_some() {
                    status.state = DropState::Failed;
                    status.message = send.error().unwrap_or_default().to_string();
                } else if send.complete() {
                    status.state = DropState::Done;
                } else {
                    status.state = DropState::Running;
                }
            }
            DropMethod::VmTools => {
                if self.dndcp.sending() {
                    status.state = DropState::Running;
                } else {
                    status.state = DropState::Done;
                    status.sent = total;
                    status.message = "The files are on the VM's clipboard: paste them with Ctrl+V in its file manager".into();
                }
            }
        }
        status
    }

    /// Whether a guest application takes resolution requests.
    pub fn resolution_supported(&self) -> bool {
        self.resolution_app.is_some()
    }

    /// Sends the wanted sizes to the tools application. One monitor: only
    /// after a request. Several: always (the guest enables the extra
    /// monitors only through a topology); sizes never asked for are
    /// [`DEFAULT_SCREEN`], and the monitors stand side by side, left to
    /// right, in the order of the guest's display units. Without topology
    /// support only monitor 0 can be set.
    fn flush_resolution(&mut self) {
        let Some(app) = self.resolution_app.clone() else { return };
        let Some(command) = topology_command(&self.wanted, self.topology) else { return };
        if let Some(ch) = self.channels.values_mut().find(|c| c.tclo && c.app.as_deref() == Some(app.as_str())) {
            // Only the newest request matters.
            ch.queue.retain(|c| !c.starts_with(b"DisplayTopology_Set") && !c.starts_with(b"Resolution_Set"));
            eprintln!("guest-rpc: asking “{app}” for “{command}”");
            ch.queue.push(command.into_bytes());
        }
    }
}

/// The TCLO command that gives the monitors the `wanted` sizes (see
/// `GuestRpc::flush_resolution`), `None` if there is nothing to ask for.
fn topology_command(wanted: &[Option<(u32, u32)>], topology: bool) -> Option<String> {
    if wanted.len() > 1 && topology {
        let mut x = 0u32;
        let mut command = format!("DisplayTopology_Set {}", wanted.len());
        for size in wanted {
            let (w, h) = size.unwrap_or(DEFAULT_SCREEN);
            command += &format!(" , {x} 0 {w} {h}");
            x = x.saturating_add(w);
        }
        return Some(command);
    }
    let (w, h) = (*wanted.first()?)?;
    Some(if topology { format!("DisplayTopology_Set 1 , 0 0 {w} {h}") } else { format!("Resolution_Set {w} {h}") })
}

/// Size of a monitor nobody asked a size for (what `vmwgfx` starts with).
pub const DEFAULT_SCREEN: (u32, u32) = (1024, 768);

/// The largest clipboard image (PNG file) shared with a guest.
pub const MAX_IMAGE: usize = 16 << 20;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
/// Bytes of a PNG per message (the base64 text must fit into one RPC message).
const IMAGE_PIECE: usize = 36 * 1024;

/// The commands `<verb> <index> <count> <base64 piece>` that carry `png` to
/// a guest agent, in order.
fn image_commands(verb: &str, png: &[u8]) -> Vec<Vec<u8>> {
    let count = png.chunks(IMAGE_PIECE).count();
    png.chunks(IMAGE_PIECE)
        .enumerate()
        .map(|(i, piece)| format!("{verb} {i} {count} {}", vc_core::base64::encode(piece)).into_bytes())
        .collect()
}

/// A TCLO command that carries a copy and paste packet.
fn transport_command(packet: &[u8]) -> Vec<u8> {
    let mut command = format!("{} ", dndcp::COMMAND).into_bytes();
    command.extend_from_slice(packet);
    command
}

/// VESA DMT modes near 60 Hz (width, height, refresh) that Linux lists on
/// every `vmwgfx` connector (`drm_add_modes_noedid`).
const DMT_60HZ: [(u32, u32, f64); 14] = [
    (848, 480, 60.0004),
    (1024, 768, 60.0038),
    (1280, 720, 60.0),
    (1280, 768, 59.9947),
    (1280, 960, 60.0),
    (1366, 768, 60.0),
    (1600, 900, 60.0),
    (1600, 1200, 60.0),
    (1792, 1344, 59.9998),
    (1856, 1392, 59.9952),
    (1920, 1080, 60.0),
    (1920, 1440, 60.0),
    (2048, 1152, 60.0),
    (4096, 2160, 60.0),
];

/// Refresh rate of the timing `vmwgfx` invents for its preferred mode
/// (`vmw_guess_mode_timing`).
fn guessed_refresh(width: u32, height: u32) -> f64 {
    // (sizes beyond any display are cut: the product must not overflow)
    let total = (width.min(1 << 20) as u64 + 150) * (height.min(1 << 20) as u64 + 150);
    let clock_khz = total / 100 * 6;
    clock_khz as f64 * 1000.0 / total as f64
}

/// GNOME (mutter) keeps its current monitor configuration on a hotplug as
/// long as the current mode is still offered. If the preferred mode we ask
/// for matches a standard mode of the same size within mutter's 0.001 Hz
/// tolerance, that mode stays in the list after the next change and the
/// guest never follows again. Such sizes are requested two lines shorter.
fn avoid_standard_mode(width: u32, mut height: u32) -> (u32, u32) {
    let collides = |w: u32, h: u32| {
        let r = guessed_refresh(w, h);
        DMT_60HZ.iter().any(|&(dw, dh, dr)| dw == w && dh == h && (dr - r).abs() < 0.001)
    };
    while height > 2 && collides(width, height) {
        height -= 2;
    }
    (width, height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_modes_are_avoided() {
        assert_eq!(avoid_standard_mode(1600, 900), (1600, 898));
        assert_eq!(avoid_standard_mode(1920, 1080), (1920, 1078));
        assert_eq!(avoid_standard_mode(1500, 844), (1500, 844));
        // 59.9962 Hz guessed vs. 60.0 Hz: different modes for mutter.
        assert_eq!(avoid_standard_mode(1366, 768), (1366, 768));
    }

    /// Guest side of a channel, as in open-vm-tools' `lib/message`.
    struct Guest<'a> {
        rpc: &'a mut GuestRpc,
        id: u32,
        cookie: (u32, u32),
    }

    impl<'a> Guest<'a> {
        fn open(rpc: &'a mut GuestRpc, proto: u32) -> Self {
            let out = rpc.message(Regs { ebx: proto | FLAG_COOKIE, ecx: msg::OPEN << 16, ..Default::default() });
            assert_eq!(out.ecx >> 16 & status::SUCCESS, status::SUCCESS);
            Guest { rpc, id: out.edx >> 16, cookie: (out.esi, out.edi) }
        }

        fn call(&mut self, kind: u32, ebx: u32) -> Regs {
            self.rpc.message(Regs { ebx, ecx: kind << 16, edx: self.id << 16, esi: self.cookie.0, edi: self.cookie.1 })
        }

        fn send(&mut self, text: &str) {
            self.send_bytes(text.as_bytes());
        }

        fn send_bytes(&mut self, data: &[u8]) {
            assert_ne!(self.call(msg::SENDSIZE, data.len() as u32).ecx, 0);
            for chunk in data.chunks(4) {
                let mut w = [0u8; 4];
                w[..chunk.len()].copy_from_slice(chunk);
                assert_ne!(self.call(msg::SENDPAYLOAD, u32::from_le_bytes(w)).ecx, 0);
            }
        }

        fn receive(&mut self) -> String {
            let out = self.call(msg::RECVSIZE, 0);
            if (out.ecx >> 16) & status::DORECV == 0 {
                return String::new();
            }
            let size = out.ebx as usize;
            let mut buf = Vec::new();
            while buf.len() < size {
                buf.extend_from_slice(&self.call(msg::RECVPAYLOAD, status::SUCCESS).ebx.to_le_bytes());
            }
            buf.truncate(size);
            self.call(msg::RECVSTATUS, status::SUCCESS);
            String::from_utf8_lossy(&buf).into_owned()
        }
    }

    #[test]
    fn clipboard_roundtrip() {
        let mut rpc = GuestRpc::new(false, 1);
        {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox");
            assert_eq!(tclo.receive(), "Capabilities_Register");
        }
        assert!(!rpc.clipboard_set("early"));
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("vc.clipboard.capability toolbox 1");
            assert_eq!(rpci.receive(), "1 ");
            // Chunked text with a newline and non-ASCII characters.
            rpci.send("vc.clipboard.part héllo\n");
            assert_eq!(rpci.receive(), "1 ");
            rpci.send("vc.clipboard.set wörld");
            assert_eq!(rpci.receive(), "1 ");
        }
        assert_eq!(rpc.clipboard_get(), (1, "héllo\nwörld"));
        // The same text again (an echo) is no change.
        rpc.guest_clipboard_changed("héllo\nwörld".into());
        assert_eq!(rpc.clipboard_get().0, 1);

        assert!(rpc.clipboard_supported());
        assert!(rpc.clipboard_set("from host"));
        assert!(rpc.clipboard_set("newer"));
        assert_eq!(rpc.clipboard_get(), (1, "newer"));
        let id = *rpc.channels.iter().find(|(_, c)| c.tclo).unwrap().0 as u32;
        let cookie = rpc.channels[&(id as u16)].cookie;
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.clipboard.push newer");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "");
    }

    #[test]
    fn host_time_for_the_tools() {
        let now = std::time::Duration::new(0x1_2345_6789, 654_321_000);
        assert_eq!(host_time(CMD_GETTIMEFULL, now, 7), [7, 654_321, MAX_CLOCK_LAG_US, 0x2345_6789, 1, 0]);
        assert_eq!(host_time(CMD_GETTIMEFULL_WITH_LAG, now, 7), [7, 654_321, MAX_CLOCK_LAG_US, 0x2345_6789, 1, 0]);
        assert_eq!(host_time(CMD_GETTIME, now, 7)[..2], [0x2345_6789, 654_321]);
    }

    #[test]
    fn clock_sync_reaches_the_tools_once() {
        let mut rpc = GuestRpc::new(false, 1);
        // Asked for right after a restore: the tools only attach later.
        rpc.sync_clock(true);
        let attach = |rpc: &mut GuestRpc, app: &str| {
            let mut tclo = Guest::open(rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send(&format!("OK ATR {app}"));
            assert_eq!(tclo.receive(), "Capabilities_Register");
            tclo.send("OK ");
            let first = tclo.receive();
            (tclo.id, tclo.cookie, first)
        };
        let (id, cookie, first) = attach(&mut rpc, "toolbox");
        assert_eq!(first, "Time_Synchronize 1");
        assert_eq!(attach(&mut rpc, "vc-clock").2, "Time_Synchronize 1");
        assert_eq!(attach(&mut rpc, DND_APP).2, "Set_Option copypaste 1");
        // While they are attached: at the next poll, only the latest request.
        rpc.sync_clock(true);
        rpc.sync_clock(false);
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "Time_Synchronize 0");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "");
        // Restarted tools are not asked again.
        assert_eq!(attach(&mut rpc, "toolbox").2, "");
    }

    #[test]
    fn setup_done_signals() {
        for request in ["vc.setup.done", "info-set guestinfo.vc.setup done"] {
            let mut rpc = GuestRpc::new(false, 1);
            {
                let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
                rpci.send("info-set guestinfo.other done");
                assert_eq!(rpci.receive(), "1 ");
                rpci.send("info-set guestinfo.vc.setup running");
                assert_eq!(rpci.receive(), "1 ");
            }
            assert!(!rpc.take_setup_done());
            {
                let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
                rpci.send(request);
                assert_eq!(rpci.receive(), "1 ");
            }
            assert!(rpc.take_setup_done());
            assert!(!rpc.take_setup_done());
        }
    }

    #[test]
    fn image_clipboard_with_the_agent() {
        let mut rpc = GuestRpc::new(false, 1);
        {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox");
            assert_eq!(tclo.receive(), "Capabilities_Register");
        }
        // A PNG that needs three pieces.
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend((0..2 * IMAGE_PIECE + 100).map(|i| (i * 13 + 5) as u8));
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("vc.clipboard.capability toolbox 1");
            assert_eq!(rpci.receive(), "1 ");
            for (i, piece) in png.chunks(IMAGE_PIECE).enumerate() {
                rpci.send(&format!("vc.clipboard.img {i} 3 {}", vc_core::base64::encode(piece)));
                assert_eq!(rpci.receive(), "1 ");
            }
            // Garbage is refused and a non-PNG is dropped.
            rpci.send("vc.clipboard.img 0 1 !!");
            assert_eq!(rpci.receive(), "0 bad image piece");
            rpci.send("vc.clipboard.img 0 1 AAAA");
            assert_eq!(rpci.receive(), "1 ");
        }
        assert_eq!(rpc.clipboard_get().0, 1);
        assert_eq!(rpc.clipboard_image(), (true, &png[..]));
        // The same image again is no change; text afterwards is.
        rpc.guest_image_changed(png.clone());
        assert_eq!(rpc.clipboard_get().0, 1);
        rpc.guest_clipboard_changed("text".into());
        assert_eq!((rpc.clipboard_get().0, rpc.clipboard_image().0), (2, false));

        // Host to guest: in pieces, in order; a newer text replaces what is queued.
        assert!(rpc.clipboard_set_image(&png));
        assert!(rpc.clipboard_set_image(&png));
        let id = *rpc.channels.iter().find(|(_, c)| c.tclo).unwrap().0 as u32;
        let cookie = rpc.channels[&(id as u16)].cookie;
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        let mut got = Vec::new();
        for i in 0..3 {
            let cmd = tclo.receive();
            let rest = cmd.strip_prefix(&format!("vc.clipboard.imgpush {i} 3 ")).expect("next piece");
            got.extend(vc_core::base64::decode(rest).unwrap());
            tclo.send("OK ");
        }
        assert_eq!(got, png);
        assert_eq!(tclo.receive(), "");
        // Oversized images are not queued.
        assert!(tclo.rpc.clipboard_set_image(&vec![0; MAX_IMAGE + 1]));
        assert_eq!(tclo.receive(), "");
    }

    #[test]
    fn open_vm_tools_copy_paste() {
        let mut rpc = GuestRpc::new(false, 1);
        let (id, cookie) = {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox-dnd");
            assert_eq!(tclo.receive(), "Capabilities_Register");
            tclo.send("OK ");
            assert_eq!(tclo.receive(), "Set_Option copypaste 1");
            (tclo.id, tclo.cookie)
        };
        assert!(!rpc.clipboard_supported());
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("vmx.capability.copypaste_version");
            assert_eq!(rpci.receive(), "1 4");
            // The guest pings (header: cmd 1, params 4 0 caps).
            let mut ping = vec![0u8; dndcp::HEADER_SIZE];
            ping[0] = 1;
            ping[20] = 4;
            ping[28] = 0x15;
            let mut request = format!("{} ", dndcp::COMMAND).into_bytes();
            request.extend_from_slice(&ping);
            rpci.send_bytes(&request);
            assert_eq!(rpci.receive(), "1 ");
        }
        assert!(rpc.clipboard_supported());
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        let reply = tclo.receive();
        assert!(reply.starts_with("copypaste.transport "));
        assert_eq!(reply.len(), "copypaste.transport ".len() + dndcp::HEADER_SIZE);
        assert!(tclo.rpc.clipboard_set("to guest"));
        tclo.send("OK ");
        assert!(tclo.receive().contains("to guest"));
    }

    fn drop_plan(name: &str, content: &[u8]) -> (std::path::PathBuf, Plan) {
        let dir = std::env::temp_dir().join(format!("vc-rpc-drop-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("note.txt"), content).unwrap();
        let plan = crate::filedrop::collect(&[dir.join("note.txt")]).unwrap();
        (dir, plan)
    }

    #[test]
    fn files_go_to_the_agent_step_by_step() {
        let mut rpc = GuestRpc::new(false, 1);
        let (dir, plan) = drop_plan("agent", b"hello");
        assert_eq!(rpc.drop_method(), None);
        assert!(rpc.drop_to_agent(plan.clone()).is_err());
        let (id, cookie) = {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox");
            assert_eq!(tclo.receive(), "Capabilities_Register");
            (tclo.id, tclo.cookie)
        };
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("vc.file.capability toolbox 1");
            assert_eq!(rpci.receive(), "1 ");
        }
        assert_eq!(rpc.drop_method(), Some(DropMethod::Agent));
        rpc.drop_to_agent(plan.clone()).unwrap();
        assert!(rpc.drop_to_agent(plan).is_err());
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.start 1 5");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.begin 5 note.txt");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.part aGVsbG8=");
        assert_eq!(tclo.rpc.drop_status(), DropStatus { state: DropState::Running, sent: 5, total: 5, files: 1, message: String::new() });
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.end");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.done");
        // The last acknowledgement ends the drop; then the channel is idle.
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "");
        assert_eq!(tclo.rpc.drop_status().state, DropState::Done);

        // A failure of the agent is reported and stops the transfer.
        let (dir2, plan) = drop_plan("agent2", b"x");
        tclo.rpc.drop_to_agent(plan).unwrap();
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "vc.file.start 1 1");
        tclo.send("ERROR Desktop not writable");
        assert_eq!(tclo.receive(), "");
        let status = tclo.rpc.drop_status();
        assert_eq!((status.state, status.message.as_str()), (DropState::Failed, "Desktop not writable"));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[test]
    fn files_go_to_open_vm_tools_through_the_clipboard() {
        let mut rpc = GuestRpc::new(false, 1);
        let (dir, plan) = drop_plan("vmtools", b"hello");
        let contents = crate::filedrop::file_contents(&plan).unwrap();
        assert!(rpc.drop_to_vmtools(&contents, 1, 5).is_err());
        let (id, cookie) = {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox-dnd");
            assert_eq!(tclo.receive(), "Capabilities_Register");
            tclo.send("OK ");
            assert_eq!(tclo.receive(), "Set_Option copypaste 1");
            (tclo.id, tclo.cookie)
        };
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            let mut ping = vec![0u8; dndcp::HEADER_SIZE];
            ping[0] = 1;
            ping[20] = 4;
            ping[28] = 0x15;
            let mut request = format!("{} ", dndcp::COMMAND).into_bytes();
            request.extend_from_slice(&ping);
            rpci.send_bytes(&request);
            assert_eq!(rpci.receive(), "1 ");
        }
        assert_eq!(rpc.drop_method(), Some(DropMethod::VmTools));
        rpc.drop_to_vmtools(&contents, 1, 5).unwrap();
        assert_eq!(rpc.drop_status().state, DropState::Done);
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        // The ping reply, then the clipboard with the file inside.
        tclo.send("OK ");
        assert!(tclo.receive().starts_with("copypaste.transport "));
        tclo.send("OK ");
        let clip = tclo.receive();
        assert!(clip.starts_with("copypaste.transport "));
        assert!(clip.contains("note.txt") && clip.contains("hello"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tools_loop_gets_the_resolution() {
        let mut rpc = GuestRpc::new(true, 1);
        rpc.request_screen_size(0, 1920, 1080);

        let (tclo_id, tclo_cookie) = {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox");
            assert_eq!(tclo.receive(), "Capabilities_Register");
            (tclo.id, tclo.cookie)
        };
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("info-get guestinfo.vmwgfx.vkms_enable");
            assert_eq!(rpci.receive(), "0 No value found");
            rpci.send("tools.capability.display_topology_set 2");
            assert_eq!(rpci.receive(), "1 ");
            rpci.send("tools.capability.resolution_server toolbox 1");
            assert_eq!(rpci.receive(), "1 ");
        }
        let mut tclo = Guest { rpc: &mut rpc, id: tclo_id, cookie: tclo_cookie };
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "DisplayTopology_Set 1 , 0 0 1920 1078");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "");

        // A wrong cookie is refused.
        tclo.cookie.0 ^= 1;
        assert_eq!(tclo.call(msg::RECVSIZE, 0).ecx, 0);
    }

    #[test]
    fn topology_for_several_monitors() {
        // One monitor: nothing until asked; without topology support a plain resolution.
        assert_eq!(topology_command(&[None], true), None);
        assert_eq!(topology_command(&[Some((800, 600))], false).as_deref(), Some("Resolution_Set 800 600"));
        // Several: all of them, side by side, defaults for those never asked for.
        let wanted = [Some((1920, 1078)), None, Some((1280, 1024))];
        assert_eq!(
            topology_command(&wanted, true).as_deref(),
            Some("DisplayTopology_Set 3 , 0 0 1920 1078 , 1920 0 1024 768 , 2944 0 1280 1024")
        );
        assert_eq!(topology_command(&wanted, false).as_deref(), Some("Resolution_Set 1920 1078"));

        // The extra monitors are switched on as soon as the tools can take a topology.
        let mut rpc = GuestRpc::new(false, 2);
        let (id, cookie) = {
            let mut tclo = Guest::open(&mut rpc, TCLO_PROTOCOL);
            tclo.send("");
            assert_eq!(tclo.receive(), "reset");
            tclo.send("OK ATR toolbox");
            assert_eq!(tclo.receive(), "Capabilities_Register");
            (tclo.id, tclo.cookie)
        };
        {
            let mut rpci = Guest::open(&mut rpc, RPCI_PROTOCOL);
            rpci.send("tools.capability.resolution_server toolbox 1");
            assert_eq!(rpci.receive(), "1 ");
            rpci.send("tools.capability.display_topology_set 2");
            assert_eq!(rpci.receive(), "1 ");
        }
        let mut tclo = Guest { rpc: &mut rpc, id, cookie };
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "DisplayTopology_Set 2 , 0 0 1024 768 , 1024 0 1024 768");
        // A size for the second monitor keeps the first one's.
        tclo.rpc.request_screen_size(1, 1600, 1200);
        tclo.rpc.request_screen_size(0, 1280, 720);
        tclo.rpc.request_screen_size(5, 640, 480);
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "DisplayTopology_Set 2 , 0 0 1280 720 , 1280 0 1600 1200");
        tclo.send("OK ");
        assert_eq!(tclo.receive(), "");
    }
    #[test]
    fn absurd_sizes_do_not_overflow_the_topology() {
        let wanted = [Some((u32::MAX, 1)), Some((u32::MAX, 1)), None];
        let command = topology_command(&wanted, true).unwrap();
        assert!(command.starts_with("DisplayTopology_Set 3 , 0 0 4294967295 1 , 4294967295 0"));
        assert_eq!(avoid_standard_mode(u32::MAX, u32::MAX).0, u32::MAX);
    }
}
