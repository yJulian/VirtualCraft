//! VMware SVGA II display adapter (PCI 15AD:0405), 2D part.
//!
//! BAR0 holds the index/value register ports, BAR1 the video memory, BAR2
//! the command FIFO (both RAM-backed and mapped into the guest). Linux'
//! `vmwgfx` drives it as "legacy display unit": the framebuffer lies at the
//! start of the video memory, the FIFO carries update, fence and cursor
//! commands. Until a driver enables SVGA mode the adapter is a VGA with the
//! Bochs VBE interface (the [`StdVga`] core), which SeaVGABIOS and OVMF use.
//!
//! Guest-backed objects (MOBs, surfaces, screen targets) and, with 3D
//! acceleration, DX contexts are handled by `vc_svga3d`. With 3D the device
//! also offers command buffers (`SVGA_REG_COMMAND_LOW/HIGH`), which
//! `vmwgfx` needs for DX contexts; they are executed synchronously when
//! the guest submits them.
//!
//! Several monitors (`display.monitors`, up to [`MAX_MONITORS`]): the
//! adapter reports them in `SVGA_REG_NUM_DISPLAYS`. Monitor `n` shows screen
//! target `n` (`vmwgfx` with guest-backed objects: one display unit per
//! target) or screen object `n` (`SVGA_CAP_SCREEN_OBJECT_2`, backed by the
//! video memory, as used by drivers without guest-backed objects). Each
//! monitor has its own [`Screen`] with its own dirty tracking; their places
//! on the guest desktop ([`VmwareSvga::layout`]) map the pointer, which
//! spans the whole desktop. `vmwgfx` switches extra display units on only
//! after a layout request, which open-vm-tools sends when it gets
//! `DisplayTopology_Set` over GuestRPC (see `guest_rpc`). The legacy display
//! unit and the firmware picture are always monitor 0.
//!
//! Register and command layouts follow `svga_reg.h` (MIT, VMware).

use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vc_core::Rect;
use vc_svga3d::{mob::MOB_MAX_SIZE, CmdError, Svga3d, TargetKey};

use crate::bus::{read_le, write_le, IrqLine};
use crate::memory::{GuestMemory, HostBuffer};
use crate::hv::HvVm;
use crate::pci::{BarKind, BarSpec, PciConfig, PciDevice};
use crate::screen::Screen;
use crate::state::{field, load_fields, save_fields};
use crate::hv::MapFlags;
use crate::vga::{LegacyVga, StdVga};

pub const VRAM_SIZE: usize = 64 << 20;
const FIFO_SIZE: usize = 2 << 20;
const MAX_WIDTH: u32 = 4096;
const MAX_HEIGHT: u32 = 2400;
const MAX_CURSOR: u32 = 256;

const SVGA_ID_0: u32 = 0x9000_0000;
const SVGA_ID_2: u32 = 0x9000_0002;

mod reg {
    pub const ID: u32 = 0;
    pub const ENABLE: u32 = 1;
    pub const WIDTH: u32 = 2;
    pub const HEIGHT: u32 = 3;
    pub const MAX_WIDTH: u32 = 4;
    pub const MAX_HEIGHT: u32 = 5;
    pub const DEPTH: u32 = 6;
    pub const BITS_PER_PIXEL: u32 = 7;
    pub const PSEUDOCOLOR: u32 = 8;
    pub const RED_MASK: u32 = 9;
    pub const GREEN_MASK: u32 = 10;
    pub const BLUE_MASK: u32 = 11;
    pub const BYTES_PER_LINE: u32 = 12;
    pub const FB_START: u32 = 13;
    pub const FB_OFFSET: u32 = 14;
    pub const VRAM_SIZE: u32 = 15;
    pub const FB_SIZE: u32 = 16;
    pub const CAPABILITIES: u32 = 17;
    pub const MEM_START: u32 = 18;
    pub const MEM_SIZE: u32 = 19;
    pub const CONFIG_DONE: u32 = 20;
    pub const SYNC: u32 = 21;
    pub const BUSY: u32 = 22;
    pub const GUEST_ID: u32 = 23;
    pub const CURSOR_X: u32 = 25;
    pub const CURSOR_Y: u32 = 26;
    pub const CURSOR_ON: u32 = 27;
    pub const HOST_BITS_PER_PIXEL: u32 = 28;
    pub const MEM_REGS: u32 = 30;
    pub const NUM_DISPLAYS: u32 = 31;
    pub const PITCHLOCK: u32 = 32;
    pub const IRQMASK: u32 = 33;
    pub const TRACES: u32 = 45;
    pub const COMMAND_LOW: u32 = 48;
    pub const COMMAND_HIGH: u32 = 49;
    pub const MAX_PRIMARY_MEM: u32 = 50;
    pub const SUGGESTED_GBOBJECT_MEM_SIZE_KB: u32 = 51;
    pub const DEV_CAP: u32 = 52;
    pub const SCREENTARGET_MAX_WIDTH: u32 = 55;
    pub const SCREENTARGET_MAX_HEIGHT: u32 = 56;
    pub const MOB_MAX_SIZE: u32 = 57;
    pub const CURSOR_MAX_BYTE_SIZE: u32 = 66;
    pub const CURSOR_MAX_DIMENSION: u32 = 67;
    pub const PALETTE_BASE: u32 = 1024;
}

mod cap {
    pub const CURSOR: u32 = 0x20;
    pub const CURSOR_BYPASS: u32 = 0x40;
    pub const CURSOR_BYPASS_2: u32 = 0x80;
    pub const EIGHT_BIT_EMULATION: u32 = 0x100;
    pub const ALPHA_CURSOR: u32 = 0x200;
    pub const THREE_D: u32 = 0x4000;
    pub const EXTENDED_FIFO: u32 = 0x8000;
    pub const PITCHLOCK: u32 = 0x2_0000;
    pub const IRQMASK: u32 = 0x4_0000;
    pub const TRACES: u32 = 0x20_0000;
    pub const SCREEN_OBJECT_2: u32 = 0x80_0000;
    pub const COMMAND_BUFFERS: u32 = 0x100_0000;
    pub const GBOBJECTS: u32 = 0x800_0000;
    pub const DX: u32 = 0x1000_0000;
    /// The screens' bounding box is not limited (only their own sizes).
    pub const NO_BB_RESTRICTION: u32 = 0x4000_0000;
}

/// Capabilities added with 3D acceleration.
const CAPABILITIES_3D: u32 = cap::THREE_D | cap::COMMAND_BUFFERS | cap::DX;

const CAPABILITIES: u32 = cap::CURSOR
    | cap::CURSOR_BYPASS
    | cap::CURSOR_BYPASS_2
    | cap::EIGHT_BIT_EMULATION
    | cap::ALPHA_CURSOR
    | cap::EXTENDED_FIFO
    | cap::PITCHLOCK
    | cap::IRQMASK
    | cap::TRACES
    | cap::SCREEN_OBJECT_2
    | cap::GBOBJECTS
    | cap::NO_BB_RESTRICTION;

/// Most monitors of one adapter (`display.monitors`).
pub const MAX_MONITORS: usize = 4;

/// `SVGA_GMR_FRAMEBUFFER`: a guest pointer into the video memory.
const GMR_FRAMEBUFFER: u32 = 0xFFFF_FFFE;

/// `SVGA_SCREEN_*` flags of a screen object.
mod screen_flag {
    pub const MUST_BE_SET: u32 = 1 << 0;
    pub const DEACTIVATE: u32 = 1 << 3;
}

/// A screen object (`SVGA_CMD_DEFINE_SCREEN`, `SVGA_CAP_SCREEN_OBJECT_2`)
/// whose backing store lies in the video memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenObject {
    pub width: u32,
    pub height: u32,
    /// Position in the guest's desktop.
    pub x: i32,
    pub y: i32,
    /// Backing store: byte offset and pitch in the video memory.
    pub offset: u32,
    pub pitch: u32,
    pub flags: u32,
}

/// The guest framebuffer of the screen object blits (`SVGA_CMD_DEFINE_GMRFB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Gmrfb {
    offset: u32,
    pitch: u32,
}

/// Screen objects by id; id `n` is monitor `n`.
#[derive(Clone, Default, Serialize, Deserialize)]
struct ScreenObjects {
    screens: std::collections::BTreeMap<u32, ScreenObject>,
    gmrfb: Option<Gmrfb>,
}

/// What a monitor shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// A screen target (guest-backed objects, `vmwgfx`).
    Target(TargetKey),
    /// A screen object in the video memory.
    Object(u32, ScreenObject),
    /// The legacy SVGA framebuffer at the start of the video memory (monitor 0).
    Legacy { width: u32, height: u32, pitch: u32 },
    /// VGA, VBE or the firmware's RAM framebuffer (monitor 0).
    Firmware,
}

impl Source {
    /// Top-left corner in the guest's desktop.
    fn origin(&self) -> (i32, i32) {
        match self {
            Source::Target(t) => (t.x, t.y),
            Source::Object(_, s) => (s.x, s.y),
            Source::Legacy { .. } | Source::Firmware => (0, 0),
        }
    }
}

/// The host side of one monitor.
#[derive(Default)]
struct Head {
    /// Picture without the cursor and what it shows.
    base: Screen,
    shown: Option<Source>,
    /// Where the cursor was last drawn into the published picture.
    cursor_drawn: Option<Rect>,
    cursor_changed: bool,
    /// The screen target last shown through the shared texture (monitor 0).
    gpu_shown: Option<TargetKey>,
}

/// Where a monitor lies in the guest's desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadPlace {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

/// Guest memory the guest may put into MOBs (`SUGGESTED_GBOBJECT_MEM_SIZE_KB`).
const GBOBJECT_MEM_KB: u32 = 1 << 20;

/// Command buffers (`SVGACBHeader`, `svga_reg.h`).
mod cb {
    pub const HEADER_SIZE: usize = 64;
    /// `SVGA_CB_MAX_SIZE_4MB`
    pub const MAX_SIZE: usize = 4 << 20;
    pub const CONTEXT_MASK: u32 = 0x3F;
    pub const CONTEXT_DEVICE: u32 = 0x3F;
    /// Contexts 0 and 1 (`SVGA_CB_CONTEXT_MAX`).
    pub const CONTEXT_MAX: u32 = 2;

    pub const STATUS_COMPLETED: u32 = 1;
    pub const STATUS_COMMAND_ERROR: u32 = 3;
    pub const STATUS_CB_HEADER_ERROR: u32 = 4;

    pub const FLAG_NO_IRQ: u32 = 1 << 0;
    pub const FLAG_DX_CONTEXT: u32 = 1 << 1;
    pub const FLAG_MOB: u32 = 1 << 2;

    /// `SVGADeviceContextCmdId` and their body sizes.
    pub fn device_command_size(id: u32) -> Option<usize> {
        match id {
            0 => Some(0),     // NOP
            1 | 2 => Some(8), // START_STOP_CONTEXT, PREEMPT
            3..=5 => Some(4), // START_QUEUE, ASYNC_STOP_QUEUE, EMPTY_CONTEXT_QUEUE
            _ => None,
        }
    }
}

/// Errors reported per command stream before the log goes quiet.
const MAX_LOGGED_ERRORS: u32 = 20;

/// FIFO registers (32-bit words at the start of BAR2).
mod fifo {
    pub const MIN: usize = 0;
    pub const MAX: usize = 1;
    pub const NEXT_CMD: usize = 2;
    pub const STOP: usize = 3;
    pub const CAPABILITIES: usize = 4;
    pub const FLAGS: usize = 5;
    pub const FENCE: usize = 6;
    pub const HW_VERSION_3D: usize = 7;
    pub const PITCHLOCK: usize = 8;
    pub const CURSOR_ON: usize = 9;
    pub const CURSOR_X: usize = 10;
    pub const CURSOR_Y: usize = 11;
    pub const CURSOR_COUNT: usize = 12;
    pub const FENCE_GOAL: usize = 289;
    pub const BUSY: usize = 290;
    pub const NUM_REGS: usize = 291;

    pub const CAP_FENCE: u32 = 1 << 0;
    pub const CAP_PITCHLOCK: u32 = 1 << 2;
    pub const CAP_CURSOR_BYPASS_3: u32 = 1 << 4;
    pub const CAP_RESERVE: u32 = 1 << 6;
    pub const CAPS: u32 = CAP_FENCE | CAP_PITCHLOCK | CAP_CURSOR_BYPASS_3 | CAP_RESERVE;
}

mod irq {
    pub const ANY_FENCE: u32 = 1 << 0;
    pub const FIFO_PROGRESS: u32 = 1 << 1;
    pub const FENCE_GOAL: u32 = 1 << 2;
    pub const COMMAND_BUFFER: u32 = 1 << 3;
    pub const ERROR: u32 = 1 << 4;
}

mod cmd {
    pub const UPDATE: u32 = 1;
    pub const RECT_COPY: u32 = 3;
    pub const RECT_ROP_COPY: u32 = 14;
    pub const DEFINE_CURSOR: u32 = 19;
    pub const DEFINE_ALPHA_CURSOR: u32 = 22;
    pub const UPDATE_VERBOSE: u32 = 25;
    pub const FRONT_ROP_FILL: u32 = 29;
    pub const FENCE: u32 = 30;
    pub const ESCAPE: u32 = 33;
    pub const DEFINE_SCREEN: u32 = 34;
    pub const DESTROY_SCREEN: u32 = 35;
    pub const DEFINE_GMRFB: u32 = 36;
    pub const BLIT_GMRFB_TO_SCREEN: u32 = 37;
    pub const BLIT_SCREEN_TO_GMRFB: u32 = 38;
    pub const ANNOTATION_FILL: u32 = 39;
    pub const ANNOTATION_COPY: u32 = 40;
    pub const NOP: u32 = 45;
    /// 3D commands carry an explicit size (`id`, `size`, body).
    pub const FIRST_3D: u32 = 1000;
    pub const LAST_3D: u32 = 1999;
}

#[derive(Clone, Serialize, Deserialize)]
struct Regs {
    index: u32,
    id: u32,
    enable: u32,
    width: u32,
    height: u32,
    bpp: u32,
    pitchlock: u32,
    config_done: u32,
    guest_id: u32,
    cursor_x: u32,
    cursor_y: u32,
    cursor_on: u32,
    irq_mask: u32,
    irq_status: u32,
    traces: u32,
    #[serde(default)]
    dev_cap: u32,
    #[serde(default)]
    cmd_high: u32,
    palette: Vec<u32>,
}

impl Default for Regs {
    fn default() -> Self {
        Regs {
            index: 0,
            id: SVGA_ID_2,
            enable: 0,
            width: 1024,
            height: 768,
            bpp: 32,
            pitchlock: 0,
            config_done: 0,
            guest_id: 0,
            cursor_x: 0,
            cursor_y: 0,
            cursor_on: 0,
            irq_mask: 0,
            irq_status: 0,
            traces: 0,
            dev_cap: 0,
            cmd_high: 0,
            palette: vec![0; 768],
        }
    }
}

/// A firmware framebuffer in guest RAM (32-bit XRGB).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamFb {
    pub addr: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
}

pub type SharedRamFb = Arc<Mutex<Option<RamFb>>>;

impl RamFb {
    /// Parses QEMU's `RAMFBCfg` (big-endian: address, fourcc, flags, width, height, stride).
    pub fn parse(cfg: &[u8]) -> Option<RamFb> {
        const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");
        const ARGB8888: u32 = u32::from_le_bytes(*b"AR24");
        let word = |o: usize| -> Option<u32> { Some(u32::from_be_bytes(cfg.get(o..o + 4)?.try_into().ok()?)) };
        let addr = u64::from_be_bytes(cfg.get(0..8)?.try_into().ok()?);
        let (fourcc, width, height, stride) = (word(8)?, word(16)?, word(20)?, word(24)?);
        let ok = addr != 0
            && (fourcc == XRGB8888 || fourcc == ARGB8888)
            && (1..=4096).contains(&width)
            && (1..=4096).contains(&height)
            && stride >= width * 4;
        ok.then_some(RamFb { addr, width, height, stride })
    }
}

/// The hardware cursor as premultiplied RGBA.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Cursor {
    width: u32,
    height: u32,
    hot_x: u32,
    hot_y: u32,
    rgba: Vec<u8>,
}

pub struct VmwareSvga {
    vga: StdVga,
    hv: Arc<dyn HvVm>,
    mem: Arc<GuestMemory>,
    /// Guest-backed objects and, with a renderer, 3D.
    gb: Svga3d,
    /// Command errors logged so far (the log stops after a few).
    errors_logged: u32,
    /// OVMF has no driver for this adapter; its GOP is a RAM framebuffer
    /// (QEMU "ramfb", configured through fw_cfg) shown until SVGA mode.
    ramfb: SharedRamFb,
    /// Updates of screen targets and screen objects not shown yet, by id.
    target_damage: std::collections::BTreeMap<u32, Rect>,
    object_damage: std::collections::BTreeMap<u32, Rect>,
    fifo: HostBuffer,
    fifo_at: Option<u64>,
    irq: IrqLine,
    regs: Regs,
    cursor: Cursor,
    objects: ScreenObjects,
    /// One per monitor (`display.monitors`).
    heads: Vec<Head>,
    /// Changes with every new cursor image (for viewers that draw it).
    cursor_serial: u32,
    /// Whether the CPU picture includes the cursor (not when a viewer
    /// draws it over the shared texture).
    cursor_in_picture: bool,
    fifo_error_logged: bool,
    /// A screen object command was refused (logged once).
    screen_error_logged: bool,
}

/// A frame in the shared display texture.
pub struct GpuPresent {
    pub texture: vc_svga3d::SharedTexture,
    pub width: u32,
    pub height: u32,
    pub dirty: Rect,
}

/// Reads a little-endian word of a FIFO command.
fn word(args: &[u32], i: usize) -> u32 {
    args.get(i).copied().unwrap_or(0)
}

impl VmwareSvga {
    /// `accel3d`: offer SVGA3D (DX contexts) rendered on the host GPU; falls
    /// back to 2D when the host has no usable Direct3D 11 device.
    /// `monitors`: displays the guest may use (1 to [`MAX_MONITORS`]).
    pub fn new(
        hv: Arc<dyn HvVm>,
        mem: Arc<GuestMemory>,
        legacy: bool,
        irq: IrqLine,
        ramfb: SharedRamFb,
        accel3d: bool,
        monitors: usize,
    ) -> Result<Self> {
        let renderer = if accel3d {
            match vc_svga3d::create_renderer() {
                Ok(r) => {
                    eprintln!("svga: 3D acceleration with {}", r.description());
                    Some(r)
                }
                Err(e) => {
                    eprintln!("svga: no 3D acceleration: {e}");
                    None
                }
            }
        } else {
            None
        };
        let mut cfg = PciConfig::new(0x15AD, 0x0405, 0x03_00_00, 0x00);
        cfg.set_subsystem(0x15AD, 0x0405);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Io, size: 0x10, prefetchable: false });
        cfg.add_bar(1, BarSpec { kind: BarKind::Mem32, size: VRAM_SIZE as u64, prefetchable: true });
        cfg.add_bar(2, BarSpec { kind: BarKind::Mem32, size: FIFO_SIZE as u64, prefetchable: false });
        let vga = StdVga::with_config(hv.clone(), legacy, cfg, 1, VRAM_SIZE)?;
        let svga = VmwareSvga {
            vga,
            hv,
            mem,
            gb: Svga3d::new(renderer),
            errors_logged: 0,
            ramfb,
            target_damage: Default::default(),
            object_damage: Default::default(),
            fifo: HostBuffer::new(FIFO_SIZE)?,
            fifo_at: None,
            irq,
            regs: Regs::default(),
            cursor: Cursor::default(),
            objects: ScreenObjects::default(),
            heads: (0..monitors.clamp(1, MAX_MONITORS)).map(|_| Head::default()).collect(),
            cursor_serial: 0,
            cursor_in_picture: true,
            fifo_error_logged: false,
            screen_error_logged: false,
        };
        svga.init_fifo_caps();
        Ok(svga)
    }

    fn fifo_read(&self, index: usize) -> u32 {
        let mut b = [0u8; 4];
        self.fifo.read(index * 4, &mut b);
        u32::from_le_bytes(b)
    }

    fn fifo_write(&self, index: usize, v: u32) {
        self.fifo.write(index * 4, &v.to_le_bytes());
    }

    /// FIFO registers the host owns.
    fn init_fifo_caps(&self) {
        self.fifo_write(fifo::CAPABILITIES, fifo::CAPS);
        self.fifo_write(fifo::FLAGS, 0);
        self.fifo_write(fifo::HW_VERSION_3D, 0);
    }

    /// Whether the FIFO's register area includes `index`.
    fn fifo_has(&self, index: usize) -> bool {
        self.regs.config_done != 0 && self.fifo_read(fifo::MIN) as usize > index * 4
    }

    fn svga_enabled(&self) -> bool {
        self.regs.enable & 1 != 0
    }

    fn capabilities(&self) -> u32 {
        if self.gb.has_renderer() {
            CAPABILITIES | CAPABILITIES_3D
        } else {
            CAPABILITIES
        }
    }

    fn pitch(&self) -> u32 {
        if self.regs.pitchlock != 0 {
            return self.regs.pitchlock;
        }
        if self.fifo_has(fifo::PITCHLOCK) {
            let p = self.fifo_read(fifo::PITCHLOCK);
            if p != 0 {
                return p;
            }
        }
        self.regs.width * 4
    }

    fn update_irq(&self) {
        let disabled = self.vga.config().command() & (1 << 10) != 0;
        self.irq.set_level(self.regs.irq_status & self.regs.irq_mask != 0 && !disabled);
    }

    fn raise(&mut self, flags: u32) {
        self.regs.irq_status |= flags;
        self.update_irq();
    }

    fn reg_read(&mut self, index: u32) -> u32 {
        let r = &self.regs;
        match index {
            reg::ID => r.id,
            reg::ENABLE => r.enable,
            reg::WIDTH => r.width,
            reg::HEIGHT => r.height,
            reg::MAX_WIDTH => MAX_WIDTH,
            reg::MAX_HEIGHT => MAX_HEIGHT,
            reg::DEPTH => 24,
            reg::BITS_PER_PIXEL | reg::HOST_BITS_PER_PIXEL => 32,
            reg::PSEUDOCOLOR => 0,
            reg::RED_MASK => 0xFF_0000,
            reg::GREEN_MASK => 0xFF00,
            reg::BLUE_MASK => 0xFF,
            reg::BYTES_PER_LINE => self.pitch(),
            reg::FB_START => self.vga.config().bar_address(1).unwrap_or(0) as u32,
            reg::FB_OFFSET => 0,
            reg::VRAM_SIZE => VRAM_SIZE as u32,
            reg::FB_SIZE => self.pitch() * r.height,
            reg::CAPABILITIES => self.capabilities(),
            reg::MEM_START => self.vga.config().bar_address(2).unwrap_or(0) as u32,
            reg::MEM_SIZE => FIFO_SIZE as u32,
            reg::CONFIG_DONE => r.config_done,
            reg::SYNC => 0,
            reg::BUSY => {
                self.process_fifo();
                0
            }
            reg::GUEST_ID => r.guest_id,
            reg::CURSOR_X => r.cursor_x,
            reg::CURSOR_Y => r.cursor_y,
            reg::CURSOR_ON => r.cursor_on,
            reg::MEM_REGS => fifo::NUM_REGS as u32,
            // `vmwgfx` reports display units at or above this as disconnected.
            reg::NUM_DISPLAYS => self.heads.len() as u32,
            reg::PITCHLOCK => r.pitchlock,
            reg::IRQMASK => r.irq_mask,
            reg::TRACES => r.traces,
            reg::MAX_PRIMARY_MEM => 128 << 20,
            reg::SUGGESTED_GBOBJECT_MEM_SIZE_KB => GBOBJECT_MEM_KB,
            reg::DEV_CAP => self.gb.devcap(r.dev_cap),
            reg::COMMAND_HIGH => r.cmd_high,
            reg::SCREENTARGET_MAX_WIDTH => MAX_WIDTH,
            reg::SCREENTARGET_MAX_HEIGHT => MAX_HEIGHT,
            reg::MOB_MAX_SIZE => MOB_MAX_SIZE as u32,
            // Newer vmwgfx (Linux 7.x) rejects every hardware cursor while these read 0.
            reg::CURSOR_MAX_DIMENSION => MAX_CURSOR,
            reg::CURSOR_MAX_BYTE_SIZE => MAX_CURSOR * MAX_CURSOR * 4,
            i if (reg::PALETTE_BASE..reg::PALETTE_BASE + 768).contains(&i) => r.palette[(i - reg::PALETTE_BASE) as usize],
            _ => 0,
        }
    }

    fn reg_write(&mut self, index: u32, v: u32) {
        match index {
            reg::ID => {
                if (SVGA_ID_0..=SVGA_ID_2).contains(&v) {
                    self.regs.id = v;
                }
            }
            reg::ENABLE => {
                self.regs.enable = v;
                self.vga.request_redraw();
            }
            reg::WIDTH => {
                self.regs.width = v.clamp(1, MAX_WIDTH);
                self.vga.request_redraw();
            }
            reg::HEIGHT => {
                self.regs.height = v.clamp(1, MAX_HEIGHT);
                self.vga.request_redraw();
            }
            // Only 32 bits per pixel (depth 24) are supported.
            reg::BITS_PER_PIXEL => {}
            reg::CONFIG_DONE => {
                self.regs.config_done = v;
                self.init_fifo_caps();
            }
            reg::SYNC => self.process_fifo(),
            reg::GUEST_ID => self.regs.guest_id = v,
            reg::CURSOR_X => self.regs.cursor_x = v,
            reg::CURSOR_Y => self.regs.cursor_y = v,
            reg::CURSOR_ON => self.regs.cursor_on = v,
            reg::PITCHLOCK => {
                self.regs.pitchlock = v;
                self.vga.request_redraw();
            }
            reg::IRQMASK => {
                self.regs.irq_mask = v;
                self.update_irq();
            }
            reg::TRACES => self.regs.traces = v,
            reg::DEV_CAP => self.regs.dev_cap = v,
            reg::COMMAND_HIGH => self.regs.cmd_high = v,
            reg::COMMAND_LOW if self.gb.has_renderer() => {
                let pa = (self.regs.cmd_high as u64) << 32 | (v & !cb::CONTEXT_MASK) as u64;
                self.submit_command_buffer(pa, v & cb::CONTEXT_MASK);
            }
            i if (reg::PALETTE_BASE..reg::PALETTE_BASE + 768).contains(&i) => {
                self.regs.palette[(i - reg::PALETTE_BASE) as usize] = v;
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------
    // Command FIFO
    // -----------------------------------------------------------------

    /// Executes all complete commands between STOP and NEXT_CMD.
    pub fn process_fifo(&mut self) {
        if self.regs.config_done == 0 {
            return;
        }
        let (min, max) = (self.fifo_read(fifo::MIN) as usize, self.fifo_read(fifo::MAX) as usize);
        let next = self.fifo_read(fifo::NEXT_CMD) as usize;
        let mut stop = self.fifo_read(fifo::STOP) as usize;
        let valid = min >= 16
            && max <= FIFO_SIZE
            && min < max
            && (min | max | next | stop) % 4 == 0
            && (min..max).contains(&next)
            && (min..max).contains(&stop);
        if !valid {
            return;
        }
        let ring = (max - min) / 4;
        let progressed = stop != next;
        while stop != next {
            let avail = if next >= stop { next - stop } else { max - stop + next - min } / 4;
            let at = |i: usize| -> u32 {
                let off = (stop - min) / 4 + i;
                self.fifo_read(min / 4 + off % ring)
            };
            let len = match command_length(at(0), avail, &at) {
                Length::Words(n) if n <= avail => n,
                Length::Words(_) | Length::Incomplete => break,
                Length::Invalid => {
                    if !self.fifo_error_logged {
                        eprintln!("svga: unknown FIFO command {} – dropping the queue", at(0));
                        self.fifo_error_logged = true;
                    }
                    stop = next;
                    break;
                }
            };
            let args: Vec<u32> = (0..len).map(at).collect();
            self.execute(&args);
            stop = min + ((stop - min) + len * 4) % (max - min);
        }
        self.fifo_write(fifo::STOP, stop as u32);
        self.fifo_write(fifo::BUSY, 0);
        if progressed {
            self.raise(irq::FIFO_PROGRESS);
        }
    }

    fn execute(&mut self, args: &[u32]) {
        match args[0] {
            cmd::FENCE => {
                let fence = word(args, 1);
                self.fifo_write(fifo::FENCE, fence);
                let mut flags = irq::ANY_FENCE;
                if self.fifo_has(fifo::FENCE_GOAL) {
                    let goal = self.fifo_read(fifo::FENCE_GOAL);
                    if fence.wrapping_sub(goal) as i32 >= 0 {
                        flags |= irq::FENCE_GOAL;
                    }
                }
                self.raise(flags);
            }
            cmd::DEFINE_ALPHA_CURSOR => {
                let (w, h) = (word(args, 4), word(args, 5));
                let mut rgba = Vec::with_capacity((w * h * 4) as usize);
                for &p in &args[6..] {
                    // BGRA, premultiplied
                    rgba.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, p as u8, (p >> 24) as u8]);
                }
                self.set_cursor(word(args, 2), word(args, 3), w, h, rgba);
            }
            cmd::DEFINE_CURSOR => self.define_mask_cursor(args),
            // Guest writes to the mapped video memory are tracked anyway.
            cmd::UPDATE | cmd::UPDATE_VERBOSE => {}
            cmd::DEFINE_SCREEN => self.define_screen(args),
            cmd::DESTROY_SCREEN => {
                self.objects.screens.remove(&word(args, 1));
            }
            cmd::DEFINE_GMRFB => {
                let (gmr, offset, pitch, format) = (word(args, 1), word(args, 2), word(args, 3), word(args, 4));
                // SVGAGMRImageFormat: bits per pixel in the low byte; 32 only.
                self.objects.gmrfb = (gmr == GMR_FRAMEBUFFER && format & 0xFF == 32 && pitch > 0).then_some(Gmrfb { offset, pitch });
                if self.objects.gmrfb.is_none() {
                    self.screen_error("GMRFB outside the video memory or not 32 bits per pixel");
                }
            }
            cmd::BLIT_GMRFB_TO_SCREEN | cmd::BLIT_SCREEN_TO_GMRFB => self.blit(args),
            cmd::FIRST_3D..=cmd::LAST_3D => {
                let body = vc_svga3d::body::words_to_bytes(&args[2..]);
                if let Err(e) = self.execute_3d(args[0], &body, None) {
                    self.log_error(args[0], &e);
                }
            }
            _ => {}
        }
    }

    /// Executes a 3D command and records the screen update it reports.
    fn execute_3d(&mut self, id: u32, body: &[u8], dx_context: Option<u32>) -> Result<(), CmdError> {
        if let Some(d) = self.gb.execute(id, body, &*self.mem, dx_context)? {
            // Only targets that show something (the guest picks the ids).
            if self.gb.target(d.stid).is_some() {
                let rect = Rect { x: d.x, y: d.y, w: d.w, h: d.h };
                let e = self.target_damage.entry(d.stid).or_default();
                *e = e.union(&rect);
            }
        }
        Ok(())
    }

    fn screen_error(&mut self, what: &str) {
        if !std::mem::replace(&mut self.screen_error_logged, true) {
            eprintln!("svga: screen object command refused: {what}");
        }
    }

    /// `SVGA_CMD_DEFINE_SCREEN`: `SVGAScreenObject` (size, id, flags,
    /// size, root, backing store, clone count).
    fn define_screen(&mut self, args: &[u32]) {
        let (size, id, flags) = (word(args, 1) as usize, word(args, 2), word(args, 3));
        let (width, height, x, y) = (word(args, 4), word(args, 5), word(args, 6) as i32, word(args, 7) as i32);
        // Without a backing store (screen object version 1) the host would keep the memory.
        if size < 40 {
            return self.screen_error("screen without backing store");
        }
        let (gmr, offset, pitch) = (word(args, 8), word(args, 9), word(args, 10));
        let pitch = if pitch == 0 { width * 4 } else { pitch };
        let fits = self.vga.linear_geometry(offset as usize, width as usize, height as usize, pitch as usize).is_some();
        let valid = flags & screen_flag::MUST_BE_SET != 0
            && (1..=MAX_WIDTH).contains(&width)
            && (1..=MAX_HEIGHT).contains(&height)
            && gmr == GMR_FRAMEBUFFER
            && fits;
        if !valid {
            return self.screen_error("invalid screen definition (only video memory backing stores are supported)");
        }
        self.objects.screens.insert(id, ScreenObject { width, height, x, y, offset, pitch, flags });
        self.object_damage.remove(&id);
    }

    /// Copies between the GMRFB and a screen's backing store (both in the
    /// video memory). The destination rectangle of `BLIT_GMRFB_TO_SCREEN`
    /// and the source of `BLIT_SCREEN_TO_GMRFB` are screen coordinates.
    fn blit(&mut self, args: &[u32]) {
        let to_screen = args[0] == cmd::BLIT_GMRFB_TO_SCREEN;
        let (fb_x, fb_y) = (word(args, 1) as i32, word(args, 2) as i32);
        let (left, top, right, bottom) = (word(args, 3) as i32, word(args, 4) as i32, word(args, 5) as i32, word(args, 6) as i32);
        let id = word(args, 7);
        let (Some(fb), Some(s)) = (self.objects.gmrfb, self.objects.screens.get(&id).copied()) else {
            return self.screen_error("blit without GMRFB or screen");
        };
        // Clip to the screen, moving the GMRFB origin along.
        let (x0, y0) = (left.max(0), top.max(0));
        let (x1, y1) = (right.min(s.width as i32), bottom.min(s.height as i32));
        let (fx, fy) = (fb_x + (x0 - left), fb_y + (y0 - top));
        if x1 <= x0 || y1 <= y0 || fx < 0 || fy < 0 {
            return;
        }
        let (w, h) = ((x1 - x0) as usize, (y1 - y0) as usize);
        let fb_geometry = self.vga.linear_geometry(fb.offset as usize + fy as usize * fb.pitch as usize + fx as usize * 4, w, h, fb.pitch as usize);
        if fb_geometry.is_none() {
            return self.screen_error("blit outside the video memory");
        }
        let vram = self.vga.vram();
        let mut row = vec![0u8; w * 4];
        for r in 0..h {
            let fb_off = fb.offset as usize + (fy as usize + r) * fb.pitch as usize + fx as usize * 4;
            let screen_off = s.offset as usize + (y0 as usize + r) * s.pitch as usize + x0 as usize * 4;
            let (src, dst) = if to_screen { (fb_off, screen_off) } else { (screen_off, fb_off) };
            vram.read(src, &mut row);
            vram.write(dst, &row);
        }
        if to_screen {
            // Host writes are not in the guest's dirty pages.
            let rect = Rect { x: x0 as u32, y: y0 as u32, w: w as u32, h: h as u32 };
            let e = self.object_damage.entry(id).or_default();
            *e = e.union(&rect);
        }
    }

    fn log_error(&mut self, id: u32, e: &CmdError) {
        if self.errors_logged < MAX_LOGGED_ERRORS {
            self.errors_logged += 1;
            eprintln!("svga: command {id} failed: {e}");
            if self.errors_logged == MAX_LOGGED_ERRORS {
                eprintln!("svga: further command errors are not logged");
            }
        }
    }

    // -----------------------------------------------------------------
    // Command buffers
    // -----------------------------------------------------------------

    /// Executes the command buffer whose `SVGACBHeader` is at `pa` and
    /// reports its status in the header.
    fn submit_command_buffer(&mut self, pa: u64, context: u32) {
        // Commands the guest queued in the FIFO earlier come first.
        self.process_fifo();
        let mut hdr = [0u8; cb::HEADER_SIZE];
        if self.mem.read(pa, &mut hdr).is_err() {
            return;
        }
        let u32_at = |o: usize| u32::from_le_bytes(hdr[o..o + 4].try_into().unwrap());
        let (flags, length, offset, dx_context) = (u32_at(16), u32_at(20) as usize, u32_at(32) as usize, u32_at(36));
        let ptr = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let header_ok = hdr[40..].iter().all(|&b| b == 0)
            && length <= cb::MAX_SIZE
            && offset <= length
            && (context < cb::CONTEXT_MAX || context == cb::CONTEXT_DEVICE);
        let mut commands = vec![0u8; if header_ok { length } else { 0 }];
        let readable = header_ok
            && if flags & cb::FLAG_MOB != 0 {
                // ptr.mob: MOB id, then the offset in it
                self.gb.read_mob(ptr as u32, ptr >> 32, &mut commands, &*self.mem).is_ok()
            } else {
                self.mem.read(ptr, &mut commands).is_ok()
            };
        let (status, error_offset) = if !readable {
            (cb::STATUS_CB_HEADER_ERROR, 0)
        } else {
            let result = if context == cb::CONTEXT_DEVICE {
                device_commands(&commands[offset..])
            } else {
                let dx = (flags & cb::FLAG_DX_CONTEXT != 0).then_some(dx_context);
                self.run_commands(&commands[offset..], dx)
            };
            match result {
                Ok(()) => (cb::STATUS_COMPLETED, 0),
                Err(at) => (cb::STATUS_COMMAND_ERROR, (offset + at) as u32),
            }
        };
        let _ = self.mem.write_u32(pa + 4, error_offset);
        let _ = self.mem.write_u32(pa, status);
        if status != cb::STATUS_COMPLETED {
            self.raise(irq::COMMAND_BUFFER | irq::ERROR);
        } else if flags & cb::FLAG_NO_IRQ == 0 {
            self.raise(irq::COMMAND_BUFFER);
        }
    }

    /// Executes a stream of FIFO-format commands; on failure returns the
    /// byte offset of the failing command (nothing after it runs).
    fn run_commands(&mut self, bytes: &[u8], dx_context: Option<u32>) -> Result<(), usize> {
        let words: Vec<u32> = bytes.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        let mut i = 0;
        let result = loop {
            if i >= words.len() {
                break Ok(());
            }
            let at = |k: usize| words.get(i + k).copied().unwrap_or(0);
            let avail = words.len() - i;
            let id = at(0);
            let len = match command_length(id, avail, &at) {
                Length::Words(n) if n <= avail => n,
                _ => {
                    self.log_error(id, &CmdError::Invalid("command (unknown or truncated)"));
                    break Err(i * 4);
                }
            };
            if (cmd::FIRST_3D..=cmd::LAST_3D).contains(&id) {
                if let Err(e) = self.execute_3d(id, &bytes[(i + 2) * 4..(i + len) * 4], dx_context) {
                    self.log_error(id, &e);
                    break Err(i * 4);
                }
            } else {
                self.execute(&words[i..i + len]);
            }
            i += len;
        };
        self.gb.flush();
        result
    }

    fn set_cursor(&mut self, hot_x: u32, hot_y: u32, width: u32, height: u32, rgba: Vec<u8>) {
        self.cursor = Cursor { width, height, hot_x: hot_x.min(width), hot_y: hot_y.min(height), rgba };
        self.heads.iter_mut().for_each(|h| h.cursor_changed = true);
        self.cursor_serial = self.cursor_serial.wrapping_add(1);
    }

    /// AND/XOR mask cursor: 1-bit AND mask, 1- or 32-bit XOR mask.
    fn define_mask_cursor(&mut self, args: &[u32]) {
        let (w, h, and_depth, xor_depth) = (word(args, 4), word(args, 5), word(args, 6), word(args, 7));
        if and_depth != 1 || !matches!(xor_depth, 1 | 32) {
            return;
        }
        let and_len = pixmap_words(w, h, and_depth);
        let and = &args[8..8 + and_len];
        let xor = &args[8 + and_len..];
        let bit = |mask: &[u32], depth: u32, x: u32, y: u32| -> u32 {
            let row = pixmap_words(w, 1, depth);
            let bitpos = x * depth;
            let wd = mask[y as usize * row + (bitpos / 32) as usize];
            // Bytes are in memory order, bits MSB first within each byte.
            let byte = (wd >> ((bitpos / 8 % 4) * 8)) as u8;
            if depth == 1 {
                ((byte >> (7 - bitpos % 8)) & 1) as u32
            } else {
                wd
            }
        };
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let transparent = bit(and, 1, x, y) == 1;
                let px = if xor_depth == 1 {
                    if bit(xor, 1, x, y) == 1 { 0xFF_FFFF } else { 0 }
                } else {
                    bit(xor, 32, x, y)
                };
                let p = match (transparent, px) {
                    (true, 0) => [0, 0, 0, 0],
                    // Inverting pixels are approximated as black.
                    (true, _) => [0, 0, 0, 0xFF],
                    (false, p) => [(p >> 16) as u8, (p >> 8) as u8, p as u8, 0xFF],
                };
                rgba.extend_from_slice(&p);
            }
        }
        self.set_cursor(word(args, 2), word(args, 3), w, h, rgba);
    }

    // -----------------------------------------------------------------
    // Display
    // -----------------------------------------------------------------

    /// Where the cursor image's top-left corner is in the guest's desktop,
    /// and whether the guest shows it.
    fn cursor_place(&self) -> (bool, i32, i32) {
        let (on, x, y) = if self.fifo_has(fifo::CURSOR_COUNT) && self.fifo_read(fifo::CURSOR_COUNT) != 0 {
            (self.fifo_read(fifo::CURSOR_ON), self.fifo_read(fifo::CURSOR_X), self.fifo_read(fifo::CURSOR_Y))
        } else {
            (self.regs.cursor_on, self.regs.cursor_x, self.regs.cursor_y)
        };
        (on == 1, x as i32 - self.cursor.hot_x as i32, y as i32 - self.cursor.hot_y as i32)
    }

    /// The cursor's rectangle on a `width`×`height` monitor at `origin`
    /// (desktop coordinates), if it is visible there.
    fn cursor_rect(&self, width: u32, height: u32, origin: (i32, i32)) -> Option<Rect> {
        let c = &self.cursor;
        if c.width == 0 || c.height == 0 {
            return None;
        }
        let (on, x, y) = self.cursor_place();
        if !on {
            return None;
        }
        let (x0, y0) = (x - origin.0, y - origin.1);
        let (x1, y1) = ((x0 + c.width as i32).min(width as i32), (y0 + c.height as i32).min(height as i32));
        let (x0, y0) = (x0.max(0), y0.max(0));
        (x1 > x0 && y1 > y0).then(|| Rect { x: x0 as u32, y: y0 as u32, w: (x1 - x0) as u32, h: (y1 - y0) as u32 })
    }

    /// What monitor `head` shows. `vmwgfx` gives display unit `n` screen
    /// target `n`; a driver with screen objects uses screen id `n`.
    fn source(&self, head: usize) -> Option<Source> {
        let id = head as u32;
        if let Some(t) = self.gb.target(id) {
            return Some(Source::Target(t));
        }
        if head == 0 {
            // A target no other monitor claims (other guest numbering).
            if let Some(t) = self.gb.primary().filter(|t| t.stid as usize >= self.heads.len()) {
                return Some(Source::Target(t));
            }
        }
        if self.svga_enabled() {
            if let Some(s) = self.objects.screens.get(&id).filter(|s| s.flags & screen_flag::DEACTIVATE == 0) {
                return Some(Source::Object(id, *s));
            }
            if head == 0 && self.objects.screens.is_empty() {
                return Some(Source::Legacy { width: self.regs.width, height: self.regs.height, pitch: self.pitch() });
            }
            return None;
        }
        (head == 0).then_some(Source::Firmware)
    }

    /// The monitors (as many as configured): where each lies in the guest's
    /// desktop, `None` for one the guest does not use.
    pub fn layout(&self) -> Vec<Option<HeadPlace>> {
        (0..self.heads.len())
            .map(|i| {
                let src = self.source(i)?;
                let (x, y) = src.origin();
                let (width, height) = match src {
                    Source::Target(t) => (t.width, t.height),
                    Source::Object(_, s) => (s.width, s.height),
                    Source::Legacy { width, height, .. } => (width, height),
                    Source::Firmware => self.firmware_resolution()?,
                };
                Some(HeadPlace { x, y, width, height })
            })
            .collect()
    }

    /// Number of monitors.
    pub fn monitors(&self) -> usize {
        self.heads.len()
    }

    /// Brings the pictures of all monitors up to date: `screens[i]` shows
    /// monitor `i` (with the cursor drawn in, unless a viewer draws it).
    /// Returns what changed per screen. With `gpu`, monitor 0 goes into the
    /// shared display texture instead and its frame is returned.
    pub fn update_screens(&mut self, screens: &mut [Screen], gpu: bool) -> (Option<GpuPresent>, Vec<Option<Rect>>) {
        self.process_fifo();
        let sources: Vec<Option<Source>> = (0..screens.len().min(self.heads.len())).map(|i| self.source(i)).collect();
        // One dirty page query serves every picture in the video memory.
        let in_vram = sources.iter().any(|s| matches!(s, Some(Source::Object(..) | Source::Legacy { .. })));
        let pages = if in_vram { self.vga.take_dirty_pages() } else { None };
        let mut frame = None;
        let mut dirty = Vec::with_capacity(screens.len());
        for (i, screen) in screens.iter_mut().enumerate() {
            let Some(&src) = sources.get(i) else {
                dirty.push(None);
                continue;
            };
            if i == 0 && gpu {
                frame = self.present_gpu(screen, src, pages.as_deref());
                dirty.push(None);
            } else {
                dirty.push(self.update_head(i, src, screen, pages.as_deref()));
            }
        }
        (frame, dirty)
    }

    /// Updates the picture of monitor `i` from `src`; returns what changed.
    /// A monitor the guest does not use is published as an empty picture.
    fn update_head(&mut self, i: usize, src: Option<Source>, screen: &mut Screen, pages: Option<&[u64]>) -> Option<Rect> {
        let mut head = std::mem::take(&mut self.heads[i]);
        let damage = self.update_head_with(&mut head, src, screen, pages);
        self.heads[i] = head;
        damage
    }

    fn update_head_with(&mut self, head: &mut Head, src: Option<Source>, screen: &mut Screen, pages: Option<&[u64]>) -> Option<Rect> {
        let changed = head.shown != src;
        let base_damage = match src {
            None => {
                *head = Head::default();
                return screen.resize(0, 0).then_some(Rect::default());
            }
            Some(Source::Firmware) => {
                head.shown = src;
                head.cursor_drawn = None;
                if let Some((w, h, rgba)) = self.ramfb_picture() {
                    return screen.replace(w, h, &rgba);
                }
                return self.vga.update_screen(screen);
            }
            Some(Source::Target(t)) => self.update_target(head, &t),
            Some(Source::Object(id, s)) => {
                let forced = self.object_damage.remove(&id);
                let g = self.vga.linear_geometry(s.offset as usize, s.width as usize, s.height as usize, s.pitch as usize)?;
                self.vga.update_linear_pages(&mut head.base, &g, if changed { None } else { pages }, forced)
            }
            Some(Source::Legacy { width, height, pitch }) => {
                let g = self.vga.linear_geometry(0, width as usize, height as usize, pitch as usize)?;
                self.vga.update_linear_pages(&mut head.base, &g, if changed { None } else { pages }, None)
            }
        };
        head.shown = src;
        let origin = src.map_or((0, 0), |s| s.origin());
        let (w, h) = (head.base.width, head.base.height);
        let resized = screen.resize(w, h);
        let mut damage = if resized || changed { Some(Rect::full(w, h)) } else { base_damage };
        let cursor = if self.cursor_in_picture { self.cursor_rect(w, h, origin) } else { None };
        if std::mem::take(&mut head.cursor_changed) || cursor != head.cursor_drawn {
            for r in [cursor, head.cursor_drawn].into_iter().flatten() {
                damage = Some(damage.map_or(r, |d| d.union(&r)));
            }
        } else if let (Some(c), Some(d)) = (cursor, damage) {
            if intersects(&c, &d) {
                damage = Some(d.union(&c));
            }
        }
        let damage = damage?.clamp(w, h);
        // Restore the damaged area from the cursor-free picture, then draw the cursor.
        let stride = w as usize * 4;
        for y in damage.y..damage.y + damage.h {
            let off = y as usize * stride + damage.x as usize * 4;
            let len = damage.w as usize * 4;
            screen.rgba[off..off + len].copy_from_slice(&head.base.rgba[off..off + len]);
        }
        if let Some(c) = cursor {
            self.draw_cursor(screen, c, origin);
        }
        head.cursor_drawn = cursor;
        Some(damage)
    }

    /// Copies the updated part of a screen target into the cursor-free picture.
    fn update_target(&mut self, head: &mut Head, target: &TargetKey) -> Option<Rect> {
        let resized = head.base.resize(target.width, target.height);
        let pending = self.target_damage.remove(&target.stid);
        let rect = if resized || head.shown != Some(Source::Target(*target)) {
            Rect::full(target.width, target.height)
        } else {
            pending?.clamp(target.width, target.height)
        };
        if rect.is_empty() {
            return None;
        }
        let row = rect.w as usize * 4;
        let mut rgba = vec![0u8; row * rect.h as usize];
        self.gb.read_rect(target, &*self.mem, (rect.x, rect.y, rect.w, rect.h), &mut rgba);
        let stride = head.base.width as usize * 4;
        for (i, src) in rgba.chunks_exact(row).enumerate() {
            let off = (rect.y as usize + i) * stride + rect.x as usize * 4;
            head.base.rgba[off..off + row].copy_from_slice(src);
        }
        Some(rect)
    }

    /// Draws the cursor into `at` (a rectangle from [`Self::cursor_rect`]
    /// for a monitor at `origin`).
    fn draw_cursor(&self, screen: &mut Screen, at: Rect, origin: (i32, i32)) {
        let c = &self.cursor;
        let (_, gx, gy) = self.cursor_place();
        let (x0, y0) = (gx - origin.0, gy - origin.1);
        let stride = screen.width as usize * 4;
        for y in at.y..at.y + at.h {
            let cy = (y as i32 - y0) as u32;
            for x in at.x..at.x + at.w {
                let cx = (x as i32 - x0) as u32;
                let src = &c.rgba[((cy * c.width + cx) * 4) as usize..][..4];
                let a = src[3] as u32;
                if a == 0 {
                    continue;
                }
                let dst = &mut screen.rgba[y as usize * stride + x as usize * 4..][..3];
                for i in 0..3 {
                    // premultiplied "over"
                    dst[i] = (src[i] as u32 + dst[i] as u32 * (255 - a) / 255).min(255) as u8;
                }
            }
        }
    }

    /// Size of the firmware picture (VGA, VBE, RAM framebuffer).
    fn firmware_resolution(&self) -> Option<(u32, u32)> {
        self.vga.resolution().or_else(|| self.ramfb.lock().unwrap().map(|f| (f.width, f.height)))
    }

    /// Resolution of monitor 0.
    pub fn resolution(&self) -> Option<(u32, u32)> {
        self.layout().first().copied().flatten().map(|p| (p.width, p.height))
    }

    /// Whether frames can go through the shared display texture (3D on).
    pub fn gpu_presentable(&self) -> bool {
        self.gb.has_renderer()
    }

    /// Draws the cursor into the CPU picture (`true`) or leaves it to the
    /// viewer (`false`, with the shared texture).
    pub fn set_cursor_in_picture(&mut self, on: bool) {
        if self.cursor_in_picture != on {
            self.cursor_in_picture = on;
            self.heads.iter_mut().for_each(|h| h.cursor_changed = true);
        }
    }

    /// Brings the shared display texture up to date with monitor 0: a 3D
    /// screen target is copied on the GPU, anything else (firmware, 2D
    /// modes) uploaded from the CPU picture in `screen`. Returns the frame
    /// if something changed. (The renderer has one shared texture: other
    /// monitors always go through the CPU.)
    fn present_gpu(&mut self, screen: &mut Screen, src: Option<Source>, pages: Option<&[u64]>) -> Option<GpuPresent> {
        if let Some(Source::Target(t)) = src {
            let head = &mut self.heads[0];
            let pending = self.target_damage.remove(&t.stid);
            let rect = if head.gpu_shown != Some(t) { Rect::full(t.width, t.height) } else { pending?.clamp(t.width, t.height) };
            head.gpu_shown = Some(t);
            // The CPU picture is stale now; it is drawn in full when used again.
            head.shown = None;
            if rect.is_empty() {
                return None;
            }
            return match self.gb.present(&t, &*self.mem, (rect.x, rect.y, rect.w, rect.h)) {
                Ok(texture) => Some(GpuPresent { texture, width: t.width, height: t.height, dirty: rect }),
                Err(e) => {
                    self.log_error(cmd::UPDATE, &CmdError::Host(e));
                    None
                }
            };
        }
        if self.heads[0].gpu_shown.take().is_some() {
            *screen = Screen::default();
        }
        let dirty = self.update_head(0, src, screen, pages)?;
        if screen.width == 0 || dirty.is_empty() {
            return None;
        }
        let (stride, row) = (screen.width as usize * 4, dirty.w as usize * 4);
        let mut rgba = Vec::with_capacity(row * dirty.h as usize);
        for y in dirty.y..dirty.y + dirty.h {
            let off = y as usize * stride + dirty.x as usize * 4;
            rgba.extend_from_slice(&screen.rgba[off..off + row]);
        }
        match self.gb.present_pixels(screen.width, screen.height, (dirty.x, dirty.y, dirty.w, dirty.h), &rgba) {
            Ok(texture) => Some(GpuPresent { texture, width: screen.width, height: screen.height, dirty }),
            Err(e) => {
                self.log_error(cmd::UPDATE, &CmdError::Host(e));
                None
            }
        }
    }

    /// The hardware cursor on monitor `head`, for viewers that draw it
    /// themselves (position relative to the monitor; with several monitors
    /// only the one under the pointer shows it).
    pub fn cursor_state(&self, head: usize) -> vc_core::CursorState {
        let c = &self.cursor;
        let (on, gx, gy) = self.cursor_place();
        let src = self.source(head);
        let (ox, oy) = src.map_or((0, 0), |s| s.origin());
        // Only an SVGA picture has the hardware cursor.
        let svga = matches!(src, Some(Source::Target(_) | Source::Object(..) | Source::Legacy { .. }));
        let here = self.heads.len() == 1
            || self.layout().get(head).copied().flatten().is_some_and(|p| {
                let (hx, hy) = (gx + c.hot_x as i32 - p.x, gy + c.hot_y as i32 - p.y);
                (0..p.width as i32).contains(&hx) && (0..p.height as i32).contains(&hy)
            });
        vc_core::CursorState {
            visible: on && c.width > 0 && c.height > 0 && svga && here,
            x: gx - ox,
            y: gy - oy,
            width: c.width,
            height: c.height,
            hot_x: c.hot_x,
            hot_y: c.hot_y,
            serial: self.cursor_serial,
            rgba: c.rgba.clone(),
        }
    }

    /// The firmware framebuffer in guest RAM, while nothing else is shown.
    fn ramfb_picture(&self) -> Option<(u32, u32, Vec<u8>)> {
        if self.vga.resolution().is_some() {
            return None;
        }
        let fb = (*self.ramfb.lock().unwrap())?;
        let (w, h, stride) = (fb.width as usize, fb.height as usize, fb.stride as usize);
        let mut rgba = vec![0u8; w * h * 4];
        for (y, row) in rgba.chunks_exact_mut(w * 4).enumerate() {
            self.mem.read(fb.addr + (y * stride) as u64, row).ok()?;
            for px in row.chunks_exact_mut(4) {
                px.swap(0, 2); // BGRX -> RGBX
                px[3] = 0xFF;
            }
        }
        Some((fb.width, fb.height, rgba))
    }

    /// Current picture of monitor 0 as RGBA (independent of the incremental updates).
    pub fn snapshot(&mut self) -> Option<(u32, u32, Vec<u8>)> {
        self.snapshot_head(0, true)
    }

    /// The picture of monitor `head`, the hardware cursor drawn in or left out.
    pub fn snapshot_head(&mut self, head: usize, cursor: bool) -> Option<(u32, u32, Vec<u8>)> {
        let src = self.source(head)?;
        let (width, height, rgba) = match src {
            Source::Target(t) => {
                let mut rgba = vec![0u8; t.width as usize * t.height as usize * 4];
                self.gb.read_rect(&t, &*self.mem, (0, 0, t.width, t.height), &mut rgba);
                (t.width, t.height, rgba)
            }
            Source::Object(_, s) => {
                let g = self.vga.linear_geometry(s.offset as usize, s.width as usize, s.height as usize, s.pitch as usize)?;
                self.vga.snapshot_linear(&g)
            }
            Source::Legacy { width, height, pitch } => {
                let g = self.vga.linear_geometry(0, width as usize, height as usize, pitch as usize)?;
                self.vga.snapshot_linear(&g)
            }
            Source::Firmware => return self.ramfb_picture().or_else(|| self.vga.snapshot()),
        };
        let mut screen = Screen { width, height, rgba };
        if let Some(c) = self.cursor_rect(width, height, src.origin()).filter(|_| cursor) {
            self.draw_cursor(&mut screen, c, src.origin());
        }
        Some((screen.width, screen.height, screen.rgba))
    }
}

/// Device context commands (start/stop, preempt): nothing to do for a device
/// that executes every buffer when it is submitted; only checks the stream.
fn device_commands(bytes: &[u8]) -> Result<(), usize> {
    let mut off = 0;
    while off + 4 <= bytes.len() {
        let id = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let size = cb::device_command_size(id).ok_or(off)?;
        if off + 4 + size > bytes.len() {
            return Err(off);
        }
        off += 4 + size;
    }
    Ok(())
}

fn intersects(a: &Rect, b: &Rect) -> bool {
    a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h
}

/// 32-bit words of a `w`×`h` pixmap with `depth` bits per pixel (rows padded to 32 bits).
fn pixmap_words(w: u32, h: u32, depth: u32) -> usize {
    ((w as usize * depth as usize).div_ceil(32)) * h as usize
}

enum Length {
    Words(usize),
    Incomplete,
    Invalid,
}

/// Length in 32-bit words of the command starting with `id`; `at(i)` reads
/// word `i` of it, `avail` words are in the FIFO.
fn command_length(id: u32, avail: usize, at: &dyn Fn(usize) -> u32) -> Length {
    let need = |n: usize| if n > avail { Length::Incomplete } else { Length::Words(n) };
    let fixed = match id {
        cmd::UPDATE => 5,
        cmd::RECT_COPY => 7,
        cmd::RECT_ROP_COPY => 8,
        cmd::UPDATE_VERBOSE => 6,
        cmd::FRONT_ROP_FILL => 7,
        cmd::FENCE => 2,
        cmd::NOP => 1,
        cmd::DESTROY_SCREEN => 2,
        cmd::DEFINE_GMRFB => 5,
        cmd::BLIT_GMRFB_TO_SCREEN | cmd::BLIT_SCREEN_TO_GMRFB => 8,
        cmd::ANNOTATION_FILL => 2,
        cmd::ANNOTATION_COPY => 4,
        cmd::DEFINE_SCREEN => {
            // `SVGAScreenObject` starts with its own size in bytes.
            if avail < 2 {
                return Length::Incomplete;
            }
            let size = at(1) as usize;
            if !(28..=64).contains(&size) || size % 4 != 0 {
                return Length::Invalid;
            }
            return need(1 + size / 4);
        }
        cmd::DEFINE_CURSOR | cmd::DEFINE_ALPHA_CURSOR => {
            let header = if id == cmd::DEFINE_CURSOR { 8 } else { 6 };
            if avail < header {
                return Length::Incomplete;
            }
            let (w, h) = (at(4), at(5));
            if w > MAX_CURSOR || h > MAX_CURSOR {
                return Length::Invalid;
            }
            if id == cmd::DEFINE_ALPHA_CURSOR {
                return need(header + (w * h) as usize);
            }
            let (and_depth, xor_depth) = (at(6), at(7));
            if and_depth > 32 || xor_depth > 32 {
                return Length::Invalid;
            }
            return need(header + pixmap_words(w, h, and_depth) + pixmap_words(w, h, xor_depth));
        }
        cmd::ESCAPE => {
            if avail < 3 {
                return Length::Incomplete;
            }
            let size = at(2) as usize;
            if size > FIFO_SIZE {
                return Length::Invalid;
            }
            return need(3 + size.div_ceil(4));
        }
        cmd::FIRST_3D..=cmd::LAST_3D => {
            if avail < 2 {
                return Length::Incomplete;
            }
            let size = at(1) as usize;
            if size > FIFO_SIZE || size % 4 != 0 {
                return Length::Invalid;
            }
            return need(2 + size / 4);
        }
        _ => return Length::Invalid,
    };
    need(fixed)
}

impl LegacyVga for VmwareSvga {
    fn vga(&mut self) -> &mut StdVga {
        &mut self.vga
    }
}

impl PciDevice for VmwareSvga {
    fn config(&self) -> &PciConfig {
        self.vga.config()
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        self.vga.cfg_mut()
    }

    fn config_changed(&mut self) {
        self.vga.config_changed();
        let want = self.vga.config().bar_address(2);
        if want != self.fifo_at {
            if let Some(old) = self.fifo_at.take() {
                let _ = self.hv.unmap(old, FIFO_SIZE as u64);
            }
            if let Some(addr) = want {
                // SAFETY: the FIFO buffer lives as long as this device; unmapped in Drop.
                let ok = unsafe { self.hv.map(self.fifo.as_ptr(), addr, FIFO_SIZE as u64, MapFlags::RAM).is_ok() };
                if ok {
                    self.fifo_at = Some(addr);
                }
            }
        }
        self.update_irq();
    }

    fn bar_read(&mut self, bar: usize, offset: u64, data: &mut [u8]) {
        match bar {
            0 => {
                let v = match offset {
                    0 => self.regs.index,
                    1 => {
                        let index = self.regs.index;
                        self.reg_read(index)
                    }
                    8 => self.regs.irq_status,
                    _ => 0,
                };
                write_le(data, v as u64);
            }
            1 => self.vga.bar_read(1, offset, data),
            2 => self.fifo.read(offset as usize, data),
            _ => data.fill(0xFF),
        }
    }

    fn bar_write(&mut self, bar: usize, offset: u64, data: &[u8]) {
        match bar {
            0 => {
                let v = read_le(data) as u32;
                match offset {
                    0 => self.regs.index = v,
                    1 => {
                        let index = self.regs.index;
                        self.reg_write(index, v);
                    }
                    8 => {
                        self.regs.irq_status &= !v;
                        self.update_irq();
                    }
                    _ => {}
                }
            }
            1 => self.vga.bar_write(1, offset, data),
            2 => self.fifo.write(offset as usize, data),
            _ => {}
        }
    }

    fn save_state(&self) -> Value {
        let mut state = self.vga.save_state();
        state["svga"] = save_fields!(self; regs, cursor, gb, objects);
        state["svga"]["ramfb"] = serde_json::to_value(*self.ramfb.lock().unwrap()).expect("ramfb state");
        state
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        self.vga.restore_state(state)?;
        let svga = &state["svga"];
        load_fields!(self, svga; regs, cursor);
        let gb: Svga3d = field(svga, "gb")?;
        self.gb.restore(gb, &*self.mem);
        *self.ramfb.lock().unwrap() = svga.get("ramfb").and_then(|v| serde_json::from_value(v.clone()).ok()).flatten();
        // States from before screen objects have none.
        self.objects = if svga.get("objects").is_some() { field(svga, "objects")? } else { ScreenObjects::default() };
        self.target_damage.clear();
        self.object_damage.clear();
        let monitors = self.heads.len();
        self.heads = (0..monitors).map(|_| Head { cursor_changed: true, ..Head::default() }).collect();
        self.config_changed();
        Ok(())
    }

    fn save_blob(&self) -> Option<Vec<u8>> {
        let mut blob = self.vga.save_blob()?;
        blob.extend_from_slice(&self.fifo.to_vec());
        Some(blob)
    }

    fn restore_blob(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != VRAM_SIZE + FIFO_SIZE {
            bail!("invalid SVGA memory in VM state");
        }
        self.vga.restore_blob(&data[..VRAM_SIZE])?;
        self.fifo.write(0, &data[VRAM_SIZE..]);
        Ok(())
    }
}

impl Drop for VmwareSvga {
    fn drop(&mut self) {
        if let Some(addr) = self.fifo_at.take() {
            let _ = self.hv.unmap(addr, FIFO_SIZE as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::ioapic::IoApic;
    use vc_svga3d::mob::{mobfmt, PAGE};
    use vc_svga3d::proto::cmd as cmd3d;

    /// An adapter with `monitors` displays on a VM without a hypervisor
    /// (no dirty tracking: every picture in the video memory is read in full).
    fn device(monitors: usize) -> VmwareSvga {
        let hv: Arc<dyn HvVm> = Arc::new(crate::hv::NullVm);
        let mem = Arc::new(GuestMemory::new(&[(0, 64 * PAGE)]).unwrap());
        let irq = IrqLine::new(Arc::new(Mutex::new(IoApic::new(hv.clone(), 1))), 16);
        VmwareSvga::new(hv, mem, false, irq, Arc::new(Mutex::new(None)), false, monitors).unwrap()
    }

    fn pixel(s: &Screen, x: u32, y: u32) -> [u8; 4] {
        s.rgba[((y * s.width + x) * 4) as usize..][..4].try_into().unwrap()
    }

    /// Fills a `w`×`h` BGRX picture at `offset` of the video memory with `bgrx`.
    fn fill(d: &VmwareSvga, offset: usize, pitch: usize, (w, h): (usize, usize), bgrx: [u8; 4]) {
        for y in 0..h {
            d.vga.vram().write(offset + y * pitch, &bgrx.repeat(w));
        }
    }

    fn define_screen(d: &mut VmwareSvga, id: u32, (w, h): (u32, u32), (x, y): (i32, i32), offset: u32) {
        let args = [cmd::DEFINE_SCREEN, 44, id, screen_flag::MUST_BE_SET, w, h, x as u32, y as u32, GMR_FRAMEBUFFER, offset, w * 4, 0];
        assert!(matches!(command_length(args[0], args.len(), &|i| args[i]), Length::Words(12)));
        d.execute(&args);
    }

    #[test]
    fn screen_objects_are_monitors() {
        let mut d = device(2);
        assert_eq!(d.reg_read(reg::NUM_DISPLAYS), 2);
        assert_ne!(d.reg_read(reg::CAPABILITIES) & cap::SCREEN_OBJECT_2, 0);
        d.reg_write(reg::ENABLE, 1);
        fill(&d, 0, 16, (4, 2), [0x10, 0x20, 0x30, 0]);
        fill(&d, 8192, 12, (3, 2), [0x01, 0x02, 0x03, 0]);
        define_screen(&mut d, 0, (4, 2), (0, 0), 0);
        define_screen(&mut d, 1, (3, 2), (4, 0), 8192);
        // Neither the GMR nor the size of an invalid screen is accepted.
        d.execute(&[cmd::DEFINE_SCREEN, 44, 3, screen_flag::MUST_BE_SET, 3, 2, 0, 0, 7, 0, 12, 0]);
        d.execute(&[cmd::DEFINE_SCREEN, 44, 2, screen_flag::MUST_BE_SET, 3, 2, 0, 0, GMR_FRAMEBUFFER, VRAM_SIZE as u32 - 8, 12, 0]);
        assert_eq!(d.objects.screens.len(), 2);
        assert_eq!(
            d.layout(),
            [Some(HeadPlace { x: 0, y: 0, width: 4, height: 2 }), Some(HeadPlace { x: 4, y: 0, width: 3, height: 2 })]
        );

        let mut screens = vec![Screen::default(), Screen::default(), Screen::default()];
        let (gpu, dirty) = d.update_screens(&mut screens, false);
        assert!(gpu.is_none());
        assert_eq!(dirty, [Some(Rect::full(4, 2)), Some(Rect::full(3, 2)), None]);
        assert_eq!(pixel(&screens[0], 3, 1), [0x30, 0x20, 0x10, 0xFF]);
        assert_eq!(pixel(&screens[1], 0, 0), [0x03, 0x02, 0x01, 0xFF]);
        // Nothing changed: nothing to publish.
        assert_eq!(d.update_screens(&mut screens, false).1, [None, None, None]);

        // A blit from the GMRFB lands on monitor 1 only, clipped to it.
        fill(&d, 4096, 16, (4, 1), [0xAA, 0xBB, 0xCC, 0]);
        d.execute(&[cmd::DEFINE_GMRFB, GMR_FRAMEBUFFER, 4096, 16, 0x1820]);
        d.execute(&[cmd::BLIT_GMRFB_TO_SCREEN, 0, 0, 1, 1, 9, 2, 1]);
        let (_, dirty) = d.update_screens(&mut screens, false);
        assert_eq!(dirty, [None, Some(Rect { x: 1, y: 1, w: 2, h: 1 }), None]);
        assert_eq!(pixel(&screens[1], 2, 1), [0xCC, 0xBB, 0xAA, 0xFF]);
        assert_eq!(pixel(&screens[1], 0, 1), [0x03, 0x02, 0x01, 0xFF]);

        // The cursor shows on the monitor under it, in that monitor's coordinates.
        d.execute(&[cmd::DEFINE_ALPHA_CURSOR, 0, 0, 0, 1, 1, 0xFF00_FF00]);
        (d.regs.cursor_x, d.regs.cursor_y, d.regs.cursor_on) = (5, 1, 1);
        let (_, dirty) = d.update_screens(&mut screens, false);
        assert_eq!(dirty[1], Some(Rect { x: 1, y: 1, w: 1, h: 1 }));
        assert_eq!(pixel(&screens[1], 1, 1), [0, 0xFF, 0, 0xFF]);
        let (c0, c1) = (d.cursor_state(0), d.cursor_state(1));
        assert!(!c0.visible && c1.visible);
        assert_eq!((c1.x, c1.y), (1, 1));
        assert_eq!(d.snapshot_head(1, true).map(|(w, h, _)| (w, h)), Some((3, 2)));

        // A destroyed screen is published once as an empty picture.
        d.execute(&[cmd::DESTROY_SCREEN, 1]);
        assert_eq!(d.layout()[1], None);
        let (_, dirty) = d.update_screens(&mut screens, false);
        assert_eq!((dirty[1], screens[1].width), (Some(Rect::default()), 0));
        assert_eq!(d.update_screens(&mut screens, false).1[1], None);
        assert!(d.snapshot_head(1, true).is_none());
    }

    #[test]
    fn screen_objects_survive_snapshots() {
        let mut d = device(2);
        d.reg_write(reg::ENABLE, 1);
        define_screen(&mut d, 1, (3, 2), (1024, 0), 8192);
        let state = d.save_state();
        let mut e = device(2);
        e.restore_state(&state).unwrap();
        assert_eq!(e.layout()[1], Some(HeadPlace { x: 1024, y: 0, width: 3, height: 2 }));
        // States from before screen objects load without them.
        let mut old = state.clone();
        old["svga"].as_object_mut().unwrap().remove("objects");
        let mut f = device(2);
        f.restore_state(&old).unwrap();
        assert!(f.objects.screens.is_empty());
    }

    /// `vmwgfx` puts monitor `n` on screen target `n`, placed in the desktop.
    #[test]
    fn screen_targets_are_monitors() {
        let mut d = device(2);
        d.reg_write(reg::ENABLE, 1);
        // Two MOBs over the same two pages (page table at page 1), one surface each.
        d.mem.write(PAGE, &10u64.to_le_bytes()).unwrap();
        d.mem.write(PAGE + 8, &11u64.to_le_bytes()).unwrap();
        d.mem.write(10 * PAGE, &[0x11, 0x22, 0x33, 0]).unwrap();
        let mut run = |id: u32, body: &[u32]| d.execute_3d(id, &vc_svga3d::body::words_to_bytes(body), None).unwrap();
        run(cmd3d::DEFINE_GB_MOB64, &[7, mobfmt::PT64_1, 1, 0, 2 * PAGE as u32]);
        run(cmd3d::DEFINE_GB_MOB64, &[8, mobfmt::PT64_1, 1, 0, 2 * PAGE as u32]);
        run(cmd3d::DEFINE_GB_SURFACE, &[3, 0, 1, 1, 0, 0, 16, 16, 1]);
        run(cmd3d::DEFINE_GB_SURFACE, &[4, 0, 1, 1, 0, 0, 2, 2, 1]);
        run(cmd3d::BIND_GB_SURFACE, &[3, 7]);
        run(cmd3d::BIND_GB_SURFACE, &[4, 8]);
        run(cmd3d::DEFINE_GB_SCREENTARGET, &[0, 16, 16, 0, 0, 1, 0]);
        run(cmd3d::DEFINE_GB_SCREENTARGET, &[1, 2, 2, 16, 0, 0, 0]);
        run(cmd3d::BIND_GB_SCREENTARGET, &[0, 3, 0, 0]);
        run(cmd3d::BIND_GB_SCREENTARGET, &[1, 4, 0, 0]);
        assert_eq!(
            d.layout(),
            [Some(HeadPlace { x: 0, y: 0, width: 16, height: 16 }), Some(HeadPlace { x: 16, y: 0, width: 2, height: 2 })]
        );
        let mut screens = vec![Screen::default(), Screen::default()];
        let (_, dirty) = d.update_screens(&mut screens, false);
        assert_eq!(dirty, [Some(Rect::full(16, 16)), Some(Rect::full(2, 2))]);
        assert_eq!(pixel(&screens[0], 0, 0), [0x33, 0x22, 0x11, 0xFF]);
        assert_eq!(pixel(&screens[1], 0, 0), [0x33, 0x22, 0x11, 0xFF]);
        // An update of target 1 only touches monitor 1.
        d.execute_3d(cmd3d::UPDATE_GB_SCREENTARGET, &vc_svga3d::body::words_to_bytes(&[1, 1, 0, 1, 1]), None).unwrap();
        let (_, dirty) = d.update_screens(&mut screens, false);
        assert_eq!(dirty, [None, Some(Rect { x: 1, y: 0, w: 1, h: 1 })]);
        // Monitor 1 switched off in the guest: its target goes away.
        d.execute_3d(cmd3d::DESTROY_GB_SCREENTARGET, &vc_svga3d::body::words_to_bytes(&[1]), None).unwrap();
        assert_eq!(d.layout()[1], None);
        assert_eq!(d.resolution(), Some((16, 16)));
    }

    #[test]
    fn device_context_commands() {
        let stream: Vec<u8> = [1u32, 1, 0, 2, 0, 0].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(device_commands(&stream), Ok(()));
        assert_eq!(device_commands(&stream[..20]), Err(12));
        assert_eq!(device_commands(&9u32.to_le_bytes()), Err(0));
    }

    #[test]
    fn command_lengths() {
        let words = [cmd::DEFINE_ALPHA_CURSOR, 0, 1, 1, 2, 3];
        let at = |i: usize| words[i];
        assert!(matches!(command_length(cmd::DEFINE_ALPHA_CURSOR, 6, &at), Length::Incomplete));
        assert!(matches!(command_length(cmd::DEFINE_ALPHA_CURSOR, 12, &at), Length::Words(12)));
        let mono = [cmd::DEFINE_CURSOR, 0, 0, 0, 32, 32, 1, 1];
        let at = |i: usize| mono[i];
        assert!(matches!(command_length(cmd::DEFINE_CURSOR, 100, &at), Length::Words(72)));
        assert!(matches!(command_length(cmd::FENCE, 1, &|_| 0), Length::Incomplete));
        assert!(matches!(command_length(77, 10, &|_| 0), Length::Invalid));
        assert_eq!(pixmap_words(33, 2, 1), 4);
    }
}
