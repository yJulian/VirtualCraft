//! Copy and paste (version 4) as spoken by `vmware-user` of open-vm-tools
//! (plugin `dndcp`) in Linux guests, host side. Text and PNG images go both
//! ways, files only from the host to the guest.
//!
//! Transport: the guest sends an RPCI `copypaste.transport <packet>` and the
//! host answers with a TCLO command of the same name to the guest's
//! `toolbox-dnd` channel. A packet is a fixed little-endian header of 14
//! words (see [`Hdr`]) followed by a payload slice of the message's binary.
//! A binary that does not fit into one packet (65 380 payload bytes) is sent
//! in pieces: the receiver asks for each next piece with `REQUEST_NEXT`.
//!
//! Flow (the guest decides nothing on its own, the host drives it):
//! * the guest pings (`PING` with its capability bits); the host answers with
//!   `PING_REPLY` listing what it accepts (plain text copy/paste),
//! * guest to host: the host sends `REQUEST_CLIPBOARD` now and then; the guest
//!   answers `SEND_CLIPBOARD` with a serialized `CPClipboard` (an empty or
//!   "not changed" clip when there is nothing new),
//! * host to guest: the host sends `RECV_CLIPBOARD` with a `CPClipboard`; the
//!   guest takes over the X11 selections (CLIPBOARD and PRIMARY),
//! * files from the host: the same `RECV_CLIPBOARD`, with the files inline as
//!   `CPFORMAT_FILECONTENTS` (see `filedrop`); vmware-user writes them to a
//!   staging directory and offers them as copied files, so they are pasted
//!   with Ctrl+V in the file manager. (Drag and drop of the same data
//!   crashes the GTK 4 build of vmware-user, see `filedrop`.)
//!
//! Reimplemented from the protocol (open-vm-tools is LGPL), not copied.

use std::time::{Duration, Instant};

/// Size of the fixed packet header.
pub const HEADER_SIZE: usize = 56;
/// `DND_MAX_TRANSPORT_PACKET_SIZE`: the largest packet (header and payload).
pub const MAX_PACKET: usize = (1 << 16) - 100;
/// Largest payload of one packet.
pub const MAX_PAYLOAD: usize = MAX_PACKET - HEADER_SIZE;
/// `DND_CP_MSG_MAX_BINARY_SIZE_V4`.
pub const MAX_BINARY: usize = 1 << 22;
/// A clipboard item must stay below this (`CPCLIPITEM_MAX_SIZE_V3`).
const MAX_ITEM: usize = MAX_BINARY - 13 - 100;

/// The RPCI/TCLO command that carries packets.
pub const COMMAND: &str = "copypaste.transport";

mod cmd {
    pub const PING: u32 = 1;
    pub const PING_REPLY: u32 = 2;
    pub const REQUEST_NEXT: u32 = 3;
    pub const REPLY: u32 = 4;
    pub const REQUEST_CLIPBOARD: u32 = 2000;
    pub const RECV_CLIPBOARD: u32 = 2002;
    pub const SEND_CLIPBOARD: u32 = 2003;
}

/// Message type and source as the host sends them (`DND_CP_MSG_TYPE_CP`,
/// `DND_CP_MSG_SRC_HOST`); the guest does not check them.
const TYPE_CP: u32 = 2;
const SRC_HOST: u32 = 1;

pub const CAP_VALID: u32 = 1 << 0;
pub const CAP_CP: u32 = 1 << 2;
pub const CAP_PLAIN_TEXT_CP: u32 = 1 << 4;
/// Images (PNG) on the clipboard; vmware-user only sends or takes them with this.
pub const CAP_IMAGE_CP: u32 = 1 << 8;
/// Without this the guest ignores files that come with the clipboard.
pub const CAP_FILE_CONTENT_CP: u32 = 1 << 12;
/// What this host accepts.
const OUR_CAPS: u32 = CAP_VALID | CAP_CP | CAP_PLAIN_TEXT_CP | CAP_IMAGE_CP | CAP_FILE_CONTENT_CP;

/// Protocol version announced in ping, requests and clipboards.
const VERSION_MAJOR: u32 = 4;

/// `DND_CPFORMAT`: `CPFORMAT_TEXT` is 1, `CPFORMAT_MAX` is 11.
const FORMAT_TEXT: u32 = 1;
const FORMAT_FILECONTENTS: u32 = 5;
const FORMAT_IMG_PNG: u32 = 6;
const FORMAT_MAX: u32 = 11;

/// How often the host asks the guest for its clipboard, and how long it
/// waits for an answer before asking again.
const POLL_INTERVAL: Duration = Duration::from_millis(1000);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// A packet header (`DnDCPMsgHdrV4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hdr {
    pub cmd: u32,
    pub kind: u32,
    pub src: u32,
    pub session: u32,
    pub status: u32,
    pub params: [u32; 6],
    pub binary_size: u32,
    pub payload_offset: u32,
    pub payload_size: u32,
}

impl Hdr {
    fn parse(packet: &[u8]) -> Option<Hdr> {
        if packet.len() < HEADER_SIZE || packet.len() > MAX_PACKET {
            return None;
        }
        let w = |i: usize| u32::from_le_bytes(packet[i * 4..i * 4 + 4].try_into().unwrap());
        let h = Hdr {
            cmd: w(0),
            kind: w(1),
            src: w(2),
            session: w(3),
            status: w(4),
            params: [w(5), w(6), w(7), w(8), w(9), w(10)],
            binary_size: w(11),
            payload_offset: w(12),
            payload_size: w(13),
        };
        // The same checks as the C code: sizes add up and stay in bounds.
        let (size, offset, payload) = (h.binary_size as u64, h.payload_offset as u64, h.payload_size as u64);
        let ok = payload <= MAX_PAYLOAD as u64
            && payload + HEADER_SIZE as u64 == packet.len() as u64
            && size <= MAX_BINARY as u64
            && offset <= size
            && payload <= size
            && offset + payload <= size;
        ok.then_some(h)
    }

    fn write(&self, out: &mut Vec<u8>) {
        let words = [
            self.cmd,
            self.kind,
            self.src,
            self.session,
            self.status,
            self.params[0],
            self.params[1],
            self.params[2],
            self.params[3],
            self.params[4],
            self.params[5],
            self.binary_size,
            self.payload_offset,
            self.payload_size,
        ];
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
}

/// A message to send; its binary may need several packets.
struct Outgoing {
    hdr: Hdr,
    binary: Vec<u8>,
    sent: usize,
}

impl Outgoing {
    fn new(cmd: u32, session: u32, params: [u32; 6], binary: Vec<u8>) -> Self {
        let hdr = Hdr {
            cmd,
            kind: TYPE_CP,
            src: SRC_HOST,
            session,
            params,
            binary_size: binary.len() as u32,
            ..Default::default()
        };
        Outgoing { hdr, binary, sent: 0 }
    }

    /// The next packet, and whether the whole binary is out afterwards.
    fn next_packet(&mut self) -> (Vec<u8>, bool) {
        let n = (self.binary.len() - self.sent).min(MAX_PAYLOAD);
        let mut hdr = self.hdr;
        hdr.payload_offset = self.sent as u32;
        hdr.payload_size = n as u32;
        let mut packet = Vec::with_capacity(HEADER_SIZE + n);
        hdr.write(&mut packet);
        packet.extend_from_slice(&self.binary[self.sent..self.sent + n]);
        self.sent += n;
        (packet, self.sent >= self.binary.len())
    }
}

/// A big message from the guest that is still arriving.
struct Incoming {
    hdr: Hdr,
    binary: Vec<u8>,
}

/// What a received packet leads to.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Reaction {
    /// Packets for the guest.
    pub packets: Vec<Vec<u8>>,
    /// New clipboard text from the guest.
    pub text: Option<String>,
    /// New clipboard image (a PNG file) from the guest.
    pub png: Option<Vec<u8>>,
}

/// Host side of one guest's copy and paste channel.
#[derive(Default)]
pub struct DndCp {
    /// The guest pinged and was answered.
    ready: bool,
    session: u32,
    incoming: Option<Incoming>,
    outgoing: Option<Outgoing>,
    /// When the guest was last asked for its clipboard, and whether the
    /// answer is still missing.
    asked: Option<Instant>,
    waiting: bool,
    /// The last text we put on the guest (answers a guest-side request).
    host_text: Option<String>,
    /// The same for an image (PNG).
    host_image: Option<Vec<u8>>,
}

impl DndCp {
    /// Forgets everything (the guest's tools restarted or went away).
    pub fn reset(&mut self) {
        *self = DndCp::default();
    }

    /// Whether the guest announced itself, so text can be exchanged.
    pub fn ready(&self) -> bool {
        self.ready
    }

    fn next_session(&mut self) -> u32 {
        self.session = self.session.wrapping_add(1).max(1);
        self.session
    }

    /// Handles one packet received from the guest.
    pub fn handle_packet(&mut self, packet: &[u8]) -> Reaction {
        let mut out = Reaction::default();
        let Some(hdr) = Hdr::parse(packet) else {
            eprintln!("dndcp: invalid packet ({} bytes)", packet.len());
            return out;
        };
        let payload = &packet[HEADER_SIZE..];
        if hdr.cmd == cmd::REQUEST_NEXT {
            if std::env::var_os("VC_DNDCP_TRACE").is_some() {
                eprintln!("dndcp: guest asks for the next piece of {:?}", hdr.params);
            }
            if let Some(o) = &mut self.outgoing {
                let (p, done) = o.next_packet();
                out.packets.push(p);
                if done {
                    self.outgoing = None;
                }
            }
            return out;
        }
        if hdr.binary_size as usize <= MAX_PAYLOAD {
            // A short message: the binary is the payload.
            if hdr.payload_offset != 0 {
                return out;
            }
            self.incoming = None;
            self.handle_message(hdr, payload.to_vec(), &mut out);
            return out;
        }
        // A piece of a big message.
        if self.incoming.as_ref().is_some_and(|i| i.hdr.session != hdr.session) {
            self.incoming = None;
        }
        match &mut self.incoming {
            None => {
                if hdr.payload_offset != 0 {
                    return out;
                }
                self.incoming = Some(Incoming { hdr, binary: payload.to_vec() });
            }
            Some(i) => {
                if i.hdr.binary_size != hdr.binary_size || i.binary.len() != hdr.payload_offset as usize {
                    self.incoming = None;
                    return out;
                }
                i.binary.extend_from_slice(payload);
            }
        }
        let i = self.incoming.as_ref().unwrap();
        if i.binary.len() < i.hdr.binary_size as usize {
            let request = Outgoing::new(
                cmd::REQUEST_NEXT,
                hdr.session,
                [i.hdr.cmd, i.hdr.binary_size, i.binary.len() as u32, 0, 0, 0],
                Vec::new(),
            );
            out.packets.push(request.into_single());
        } else {
            let i = self.incoming.take().unwrap();
            self.handle_message(i.hdr, i.binary, &mut out);
        }
        out
    }

    fn handle_message(&mut self, hdr: Hdr, binary: Vec<u8>, out: &mut Reaction) {
        if std::env::var_os("VC_DNDCP_TRACE").is_some() {
            eprintln!("dndcp: guest sent cmd {} session {} status {} params {:?} binary {} bytes", hdr.cmd, hdr.session, hdr.status, hdr.params, binary.len());
        }
        match hdr.cmd {
            cmd::PING => {
                // Whatever was going on with an earlier connection is over.
                self.reset();
                self.ready = true;
                let caps = hdr.params[2] & OUR_CAPS | CAP_VALID;
                eprintln!("dndcp: guest pinged (version {}.{}, caps {:#x}), accepting {caps:#x}", hdr.params[0], hdr.params[1], hdr.params[2]);
                out.packets.push(
                    Outgoing::new(cmd::PING_REPLY, 0, [VERSION_MAJOR, 0, caps, 0, 0, 0], Vec::new()).into_single(),
                );
            }
            cmd::SEND_CLIPBOARD => {
                self.waiting = false;
                match decode_clipboard(&binary) {
                    Some(clip) if clip.changed => (out.text, out.png) = (clip.text, clip.png),
                    Some(_) => {}
                    None => eprintln!("dndcp: unreadable clipboard from the guest ({} bytes)", binary.len()),
                }
            }
            cmd::REQUEST_CLIPBOARD => {
                // The guest wants ours.
                if let Some(text) = self.host_text.clone() {
                    out.packets.extend(self.push_text(&text));
                } else if let Some(png) = self.host_image.clone() {
                    out.packets.extend(self.push_image(&png));
                }
            }
            cmd::REPLY => eprintln!("dndcp: reply to {} with status {}", hdr.params[0], hdr.status),
            _ => {}
        }
    }

    /// Asks the guest for its clipboard when it is time to (call often).
    pub fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        if !self.ready || self.incoming.is_some() || self.outgoing.is_some() {
            return None;
        }
        if let Some(t) = self.asked {
            let wait = if self.waiting { ANSWER_TIMEOUT } else { POLL_INTERVAL };
            if now.duration_since(t) < wait {
                return None;
            }
        }
        self.asked = Some(now);
        self.waiting = true;
        let session = self.next_session();
        // Parameters: version major/minor, capabilities, passive (0) copy.
        Some(Outgoing::new(cmd::REQUEST_CLIPBOARD, session, [VERSION_MAJOR, 0, OUR_CAPS, 0, 0, 0], Vec::new()).into_single())
    }

    /// Packets that put `text` on the guest's clipboard (the first one; the
    /// rest follows on the guest's `REQUEST_NEXT`). Empty if the guest is not
    /// ready or the text is too big.
    pub fn push_text(&mut self, text: &str) -> Vec<Vec<u8>> {
        self.host_text = Some(text.to_string());
        self.host_image = None;
        let binary = encode_clipboard(text);
        if !self.ready || text.is_empty() || text.len() + 1 >= MAX_ITEM || binary.len() > MAX_BINARY {
            return Vec::new();
        }
        vec![self.send_clipboard(binary)]
    }

    /// Packets that put an image (a PNG file) on the guest's clipboard, like
    /// [`push_text`](Self::push_text). Empty if the guest is not ready or the
    /// image does not fit into the 4 MiB the protocol allows.
    pub fn push_image(&mut self, png: &[u8]) -> Vec<Vec<u8>> {
        self.host_image = Some(png.to_vec());
        self.host_text = None;
        if !self.ready || !Self::image_fits(png.len()) {
            return Vec::new();
        }
        vec![self.send_clipboard(encode_image_clipboard(png))]
    }

    /// Whether a PNG of `len` bytes can go to the guest at all.
    pub fn image_fits(len: usize) -> bool {
        len > 0 && len < MAX_ITEM
    }

    /// The first packet of a `RECV_CLIPBOARD` with `binary`.
    fn send_clipboard(&mut self, binary: Vec<u8>) -> Vec<u8> {
        let session = self.next_session();
        let mut message = Outgoing::new(cmd::RECV_CLIPBOARD, session, [VERSION_MAJOR, 0, OUR_CAPS, 0, 0, 0], binary);
        let (packet, done) = message.next_packet();
        self.outgoing = (!done).then_some(message);
        packet
    }

    /// Packets that put files on the guest clipboard; `file_contents` is the
    /// XDR `CPFileContents` of `filedrop::file_contents`.
    pub fn push_files(&mut self, file_contents: &[u8]) -> Result<Vec<u8>, &'static str> {
        if !self.ready {
            return Err("the guest has no open-vm-tools desktop session (vmware-user) that takes clipboard data");
        }
        let binary = encode_file_clipboard(file_contents);
        if file_contents.len() >= MAX_ITEM || binary.len() > MAX_BINARY {
            return Err("too much data for the clipboard of open-vm-tools (4 MB)");
        }
        if self.outgoing.is_some() {
            return Err("the previous clipboard transfer is still running");
        }
        // The clipboard now holds files, not the text a guest-side request would get.
        self.host_text = None;
        Ok(self.send_clipboard(binary))
    }

    /// Whether pieces of a big clipboard are still waiting for the guest to ask for them.
    pub fn sending(&self) -> bool {
        self.outgoing.is_some()
    }
}

impl Outgoing {
    /// The packet of a message without binary.
    fn into_single(mut self) -> Vec<u8> {
        self.next_packet().0
    }
}

/// The text and PNG image of a `CPClipboard` and whether the sender flagged
/// it as changed.
#[derive(Debug, PartialEq, Eq)]
pub struct Clip {
    pub text: Option<String>,
    pub png: Option<Vec<u8>>,
    pub changed: bool,
}

/// Serializes a clipboard holding `text` (`CPClipboard_Serialize`): the
/// number of formats, per format 1 byte "exists", 4 bytes size and the data
/// (text is NUL terminated UTF-8), and a final "changed" byte.
pub fn encode_clipboard(text: &str) -> Vec<u8> {
    let mut data = text.as_bytes().to_vec();
    data.push(0);
    encode_item(FORMAT_TEXT, &data)
}

/// A clipboard that holds the files of `CPFileContents` (see
/// `filedrop::file_contents`).
pub fn encode_file_clipboard(file_contents: &[u8]) -> Vec<u8> {
    encode_item(FORMAT_FILECONTENTS, file_contents)
}

/// A serialized clipboard with the one item `format` (`data` as it is).
fn encode_item(present: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    out.extend_from_slice(&FORMAT_MAX.to_le_bytes());
    for format in 1..FORMAT_MAX {
        if format == present {
            out.push(1);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        } else {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    out.push(1);
    out
}

/// A clipboard that holds the image `png` (a PNG file).
pub fn encode_image_clipboard(png: &[u8]) -> Vec<u8> {
    encode_item(FORMAT_IMG_PNG, png)
}

/// Reads a serialized clipboard (`CPClipboard_Unserialize`), keeping text and image.
pub fn decode_clipboard(buf: &[u8]) -> Option<Clip> {
    let mut pos = 0usize;
    let mut take = |n: usize| {
        let s = buf.get(pos..pos.checked_add(n)?)?;
        pos += n;
        Some(s)
    };
    let formats = u32::from_le_bytes(take(4)?.try_into().ok()?).min(FORMAT_MAX);
    let mut text = None;
    let mut png = None;
    for format in 1..formats {
        let exists = take(1)?[0] != 0;
        let size = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
        if exists && size > 0 {
            let data = take(size)?;
            if format == FORMAT_TEXT {
                let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                text = Some(String::from_utf8_lossy(&data[..end]).into_owned());
            } else if format == FORMAT_IMG_PNG {
                png = Some(data.to_vec());
            }
        }
    }
    // The "changed" byte may be missing from old senders: then it changed.
    let rest = &buf[pos..];
    let changed = rest.len() != 1 || rest[0] != 0;
    Some(Clip { text, png, changed })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(packet: &[u8]) -> Vec<u32> {
        packet[..HEADER_SIZE].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    /// A packet as the guest builds it (type and source swapped, as the C
    /// code of the guest passes them in the other order).
    fn guest_packet(cmd: u32, session: u32, params: [u32; 6], binary: &[u8]) -> Vec<u8> {
        let mut m = Outgoing::new(cmd, session, params, binary.to_vec());
        m.hdr.kind = 3;
        m.hdr.src = 2;
        m.next_packet().0
    }

    #[test]
    fn clipboard_layout() {
        // 11 formats; text "hi" with its NUL; nine empty formats; changed.
        let mut expect = vec![11, 0, 0, 0, 1, 3, 0, 0, 0, b'h', b'i', 0];
        for _ in 0..9 {
            expect.extend_from_slice(&[0, 0, 0, 0, 0]);
        }
        expect.push(1);
        assert_eq!(encode_clipboard("hi"), expect);
        assert_eq!(decode_clipboard(&expect), Some(Clip { text: Some("hi".into()), png: None, changed: true }));

        // "Not changed" clip of the guest: nothing but the flag cleared.
        let mut same = vec![11, 0, 0, 0];
        for _ in 0..10 {
            same.extend_from_slice(&[0, 0, 0, 0, 0]);
        }
        same.push(0);
        assert_eq!(decode_clipboard(&same), Some(Clip { text: None, png: None, changed: false }));

        // Truncated and oversized items are refused.
        assert_eq!(decode_clipboard(&expect[..9]), None);
        assert_eq!(decode_clipboard(&[11, 0, 0, 0, 1, 255, 255, 0, 0, b'x']), None);
        // Flag missing: counts as changed. RTF (3) is skipped without harm.
        let mut old = vec![4, 0, 0, 0, 1, 2, 0, 0, 0, b'a', 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, b'x'];
        assert_eq!(decode_clipboard(&old), Some(Clip { text: Some("a".into()), png: None, changed: true }));
        old.push(0);
        assert_eq!(decode_clipboard(&old).unwrap().changed, false);
    }

    #[test]
    fn header_layout() {
        let mut dnd = DndCp::default();
        // Ping: version 4.0, caps with file copy/paste and more than we take.
        let ping = guest_packet(cmd::PING, 0, [4, 0, 0xFFFF, 0, 0, 0], &[]);
        assert_eq!(ping.len(), HEADER_SIZE);
        let reaction = dnd.handle_packet(&ping);
        assert!(dnd.ready());
        let reply = &reaction.packets[0];
        // cmd, type CP, src host, session 0, status 0, params 4 0 caps 0 0 0, sizes 0.
        assert_eq!(words(reply), [2, 2, 1, 0, 0, 4, 0, 0x1115, 0, 0, 0, 0, 0, 0]);
        assert_eq!(reply.len(), HEADER_SIZE);

        // Request for the guest clipboard.
        let t = Instant::now();
        let request = dnd.poll(t).unwrap();
        assert_eq!(words(&request), [2000, 2, 1, 1, 0, 4, 0, 0x1115, 0, 0, 0, 0, 0, 0]);
        // Not again before the answer or the timeout.
        assert!(dnd.poll(t + Duration::from_secs(2)).is_none());
        let answer = guest_packet(cmd::SEND_CLIPBOARD, 1, [4, 0, 0, 0, 0, 0], &encode_clipboard("from guest"));
        assert_eq!(dnd.handle_packet(&answer).text.as_deref(), Some("from guest"));
        assert!(dnd.poll(t + Duration::from_millis(500)).is_none());
        let second = dnd.poll(t + Duration::from_millis(1500)).unwrap();
        assert_eq!(words(&second)[3], 2);

        // Invalid packets (size mismatch, short) are ignored.
        let mut bad = ping.clone();
        bad.push(0);
        assert_eq!(dnd.handle_packet(&bad), Reaction::default());
        assert_eq!(dnd.handle_packet(&ping[..20]), Reaction::default());
    }

    #[test]
    fn host_text_in_one_packet() {
        let mut dnd = DndCp::default();
        assert!(dnd.push_text("early").is_empty());
        dnd.handle_packet(&guest_packet(cmd::PING, 0, [4, 0, 0x15, 0, 0, 0], &[]));
        let packets = dnd.push_text("héllo");
        assert_eq!(packets.len(), 1);
        let w = words(&packets[0]);
        assert_eq!(&w[..5], &[2002, 2, 1, 1, 0]);
        let binary = &packets[0][HEADER_SIZE..];
        assert_eq!((w[11] as usize, w[12], w[13] as usize), (binary.len(), 0, binary.len()));
        assert_eq!(decode_clipboard(binary).unwrap().text.as_deref(), Some("héllo"));
    }

    #[test]
    fn images_go_both_ways() {
        let png: Vec<u8> = (0..150_000u32).map(|i| (i * 7 + 3) as u8).collect();
        // Layout: PNG is format 6, the item sits after five empty ones.
        let clip = encode_image_clipboard(&png);
        assert_eq!(&clip[..4], &[11, 0, 0, 0]);
        assert_eq!(&clip[4..4 + 5 * 5], &[0u8; 25][..]);
        assert_eq!(clip[29], 1);
        assert_eq!(decode_clipboard(&clip), Some(Clip { text: None, png: Some(png.clone()), changed: true }));

        // Host to guest, in pieces like a big text; a late guest request gets it again.
        let mut dnd = DndCp::default();
        assert!(dnd.push_image(&png).is_empty());
        dnd.handle_packet(&guest_packet(cmd::PING, 0, [4, 0, 0x115, 0, 0, 0], &[]));
        let packets = dnd.push_image(&png);
        assert_eq!(packets.len(), 1);
        assert!(dnd.sending());
        let total = words(&packets[0])[11] as usize;
        let mut binary = packets[0][HEADER_SIZE..].to_vec();
        let next = guest_packet(cmd::REQUEST_NEXT, 1, [2002, total as u32, 0, 0, 0, 0], &[]);
        while binary.len() < total {
            binary.extend_from_slice(&dnd.handle_packet(&next).packets[0][HEADER_SIZE..]);
        }
        assert_eq!(decode_clipboard(&binary).unwrap().png.as_deref(), Some(&png[..]));
        let again = dnd.handle_packet(&guest_packet(cmd::REQUEST_CLIPBOARD, 2, [4, 0, 0x115, 0, 0, 0], &[]));
        assert_eq!(again.packets.len(), 1);

        // Too big for the 4 MiB message limit: refused, not truncated.
        assert!(dnd.push_image(&vec![0; MAX_ITEM]).is_empty());
        assert!(!DndCp::image_fits(0));

        // Guest to host.
        let mut message = Outgoing::new(cmd::SEND_CLIPBOARD, 9, [4, 0, 0, 0, 0, 0], clip);
        let got = loop {
            let (packet, done) = message.next_packet();
            let reaction = dnd.handle_packet(&packet);
            if done {
                break reaction;
            }
        };
        assert_eq!(got.png.as_deref(), Some(&png[..]));
        assert_eq!(got.text, None);
    }

    #[test]
    fn big_host_text_goes_in_pieces() {
        let mut dnd = DndCp::default();
        dnd.handle_packet(&guest_packet(cmd::PING, 0, [4, 0, 0x15, 0, 0, 0], &[]));
        let text = "x".repeat(150_000);
        let mut packets = dnd.push_text(&text);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), MAX_PACKET);
        let mut binary = packets[0][HEADER_SIZE..].to_vec();
        let total = words(&packets[0])[11] as usize;
        let request_next = guest_packet(cmd::REQUEST_NEXT, 1, [2002, total as u32, 0, 0, 0, 0], &[]);
        while binary.len() < total {
            packets = dnd.handle_packet(&request_next).packets;
            let w = words(&packets[0]);
            assert_eq!(w[12] as usize, binary.len());
            binary.extend_from_slice(&packets[0][HEADER_SIZE..]);
        }
        assert_eq!(decode_clipboard(&binary).unwrap().text.unwrap(), text);
        // Nothing left to send.
        assert!(dnd.handle_packet(&request_next).packets.is_empty());
    }

    #[test]
    fn files_go_on_the_clipboard() {
        let x = encode_file_clipboard(b"DATA");
        // 11 formats; only FILECONTENTS (5) is present, with 4 bytes.
        let mut expect = vec![11, 0, 0, 0];
        for format in 1..11 {
            if format == 5 {
                expect.extend_from_slice(&[1, 4, 0, 0, 0, b'D', b'A', b'T', b'A']);
            } else {
                expect.extend_from_slice(&[0, 0, 0, 0, 0]);
            }
        }
        expect.push(1);
        assert_eq!(x, expect);

        let mut dnd = DndCp::default();
        assert!(dnd.push_files(b"DATA").is_err());
        dnd.handle_packet(&guest_packet(cmd::PING, 0, [4, 0, 0x15, 0, 0, 0], &[]));
        let packet = dnd.push_files(b"DATA").unwrap();
        assert_eq!(&words(&packet)[..5], &[2002, 2, 1, 1, 0]);
        assert_eq!(&packet[HEADER_SIZE..], &expect[..]);
        assert!(!dnd.sending());
        // Too big for one message: refused with a reason.
        assert!(dnd.push_files(&vec![0; MAX_ITEM]).unwrap_err().contains("4 MB"));

        // A bigger one goes in pieces and keeps the channel busy meanwhile.
        let big = vec![7u8; 200_000];
        let first = dnd.push_files(&big).unwrap();
        assert_eq!(first.len(), MAX_PACKET);
        assert!(dnd.sending());
        assert!(dnd.push_files(b"x").is_err());
        let next = guest_packet(cmd::REQUEST_NEXT, 2, [2002, words(&first)[11], 0, 0, 0, 0], &[]);
        while dnd.sending() {
            assert_eq!(dnd.handle_packet(&next).packets.len(), 1);
        }
    }

    #[test]
    fn big_guest_text_is_requested_piece_by_piece() {
        let mut dnd = DndCp::default();
        dnd.handle_packet(&guest_packet(cmd::PING, 0, [4, 0, 0x15, 0, 0, 0], &[]));
        let text = "ä".repeat(100_000);
        let mut message = Outgoing::new(cmd::SEND_CLIPBOARD, 7, [4, 0, 0, 0, 0, 0], encode_clipboard(&text));
        let got;
        let mut pieces = 0;
        loop {
            let (packet, done) = message.next_packet();
            pieces += 1;
            let reaction = dnd.handle_packet(&packet);
            if done {
                got = reaction.text;
                break;
            }
            // The host asks for the next piece.
            let w = words(&reaction.packets[0]);
            assert_eq!((w[0], w[3], w[5]), (cmd::REQUEST_NEXT, 7, cmd::SEND_CLIPBOARD));
            assert_eq!(w[7] as usize, message.sent);
        }
        assert_eq!(pieces, 4);
        assert_eq!(got.unwrap(), text);
    }
}
