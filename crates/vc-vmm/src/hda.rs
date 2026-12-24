//! Intel High Definition Audio controller (ICH6, 8086:2668) with a duplex
//! codec modelled on QEMU's `hda-duplex`: Audio Function Group, one stereo
//! DAC (44.1/48 kHz, 16-bit) behind a line-out pin complex, and one stereo
//! ADC fed by a microphone pin complex, each with presence detect and a
//! mute/volume amplifier. Linux `snd_hda_intel` (generic parser) and the
//! Windows inbox HD Audio driver bind to it.
//!
//! Implemented from the Intel HDA specification 1.0a: global registers,
//! CORB/RIRB DMA rings (and the immediate command interface), stream
//! descriptors with buffer descriptor lists (BDL), IOC interrupts, LPIB and
//! the DMA position buffer. Interrupts use the PCI INTx line.
//!
//! Playback is guest-driven: a host timer advances every running output
//! stream by the elapsed real time, reads that many bytes through the BDL
//! and hands PCM to a [`PcmSink`] (WASAPI, see `audio_out.rs`). Input
//! streams run the same way in the other direction: the ADC's stream tag
//! selects the stream that receives frames from a [`PcmSource`] (WASAPI
//! capture, see `audio_in.rs`; silence without one), written through the BDL
//! into guest memory. Live snapshots store the registers; the host streams
//! simply restart.

use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::devices::timer::Timer;
use crate::memory::GuestMemory;
use crate::pci::{self, BarKind, BarSpec, PciConfig, PciDevice};
use crate::state::{load_fields, save_fields};

const MMIO_SIZE: u64 = 0x4000;
const REG_SIZE: usize = 0x200;

const IN_STREAMS: usize = 4;
const OUT_STREAMS: usize = 4;
const STREAMS: usize = IN_STREAMS + OUT_STREAMS;
const SD_BASE: usize = 0x80;
const SD_SIZE: usize = 0x20;

// Global registers
const GCTL: usize = 0x08;
const WAKEEN: usize = 0x0C;
const STATESTS: usize = 0x0E;
const INTCTL: usize = 0x20;
const INTSTS: usize = 0x24;
const WALCLK: usize = 0x30;
const CORBLBASE: usize = 0x40;
const CORBWP: usize = 0x48;
const CORBRP: usize = 0x4A;
const CORBCTL: usize = 0x4C;
const CORBSTS: usize = 0x4D;
const CORBSIZE: usize = 0x4E;
const RIRBLBASE: usize = 0x50;
const RIRBWP: usize = 0x58;
const RINTCNT: usize = 0x5A;
const RIRBCTL: usize = 0x5C;
const RIRBSTS: usize = 0x5D;
const RIRBSIZE: usize = 0x5E;
const ICOI: usize = 0x60;
const IRII: usize = 0x64;
const ICIS: usize = 0x68;
const DPLBASE: usize = 0x70;
const DPUBASE: usize = 0x74;

// Stream descriptor registers (relative)
const SD_CTL: usize = 0x00;
const SD_STS: usize = 0x03;
const SD_LPIB: usize = 0x04;
const SD_CBL: usize = 0x08;
const SD_LVI: usize = 0x0C;
const SD_FIFOS: usize = 0x10;
const SD_FMT: usize = 0x12;
const SD_BDPL: usize = 0x18;
const SD_BDPU: usize = 0x1C;

const CTL_SRST: u8 = 1 << 0;
const CTL_RUN: u8 = 1 << 1;
const CTL_IOCE: u8 = 1 << 2;
const CTL_FEIE: u8 = 1 << 3;
const CTL_DEIE: u8 = 1 << 4;
const STS_BCIS: u8 = 1 << 2;
const STS_FIFOE: u8 = 1 << 3;
const STS_DESE: u8 = 1 << 4;
const STS_FIFORDY: u8 = 1 << 5;

/// Longest time one tick may advance a stream (after pauses and stalls).
const MAX_TICK: Duration = Duration::from_millis(100);
const TICK: Duration = Duration::from_millis(4);
/// Codec address of the one codec on the link.
const CODEC_VENDOR: u32 = 0x1AF4_0022;

/// Receives the guest's PCM output.
pub trait PcmSink: Send {
    /// Interleaved 16-bit stereo frames at `rate` Hz.
    fn play(&mut self, frames: &[i16], rate: u32);
}

/// Provides the guest's PCM input (microphone).
pub trait PcmSource: Send {
    /// Fills `out` with interleaved 16-bit stereo frames at `rate` Hz;
    /// whatever the host cannot deliver in time stays silence.
    fn capture(&mut self, out: &mut [i16], rate: u32);
}

// ---------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------

const NID_ROOT: u8 = 0;
const NID_AFG: u8 = 1;
const NID_DAC: u8 = 2;
const NID_PIN: u8 = 3;
const NID_ADC: u8 = 4;
const NID_MIC: u8 = 5;

/// Amplifier capabilities: mute capable, 0 dB at step 0x4A, 0x4A steps.
const AMP_CAPS: u32 = 0x8000_4A4A;
const AMP_ZERO_DB: u8 = 0x4A;
/// Line out, rear jack, 1/8" green, association 1.
const PIN_CONFIG_DEFAULT: u32 = 0x0101_4010;
/// Mic in, rear jack, 1/8" pink, association 2.
const MIC_CONFIG_DEFAULT: u32 = 0x01A1_9020;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Codec {
    /// DAC stream (bits 7:4) and channel (3:0).
    stream: u8,
    format: u16,
    /// Left and right amp: bit 7 mute, 6:0 gain step.
    amp: [u8; 2],
    pin_ctl: u8,
    eapd: u8,
    power: [u8; 3],
    config: u32,
    subsystem: u32,
    // Input side (absent in snapshots from before audio input).
    /// ADC stream (bits 7:4) and channel (3:0).
    adc_stream: u8,
    adc_format: u16,
    /// Left and right input amp of the ADC.
    adc_amp: [u8; 2],
    mic_ctl: u8,
    mic_config: u32,
    /// Power states of the ADC and the mic pin.
    power_in: [u8; 2],
}

impl Default for Codec {
    fn default() -> Self {
        Codec {
            stream: 0,
            format: 0x0011,
            amp: [AMP_ZERO_DB; 2],
            pin_ctl: 0,
            eapd: 2,
            power: [0; 3],
            config: PIN_CONFIG_DEFAULT,
            subsystem: 0x1AF4_1100,
            adc_stream: 0,
            adc_format: 0x0011,
            adc_amp: [AMP_ZERO_DB; 2],
            mic_ctl: 0,
            mic_config: MIC_CONFIG_DEFAULT,
            power_in: [0; 2],
        }
    }
}

/// Linear gain of an amplifier register byte (bit 7 mute, 6:0 step of 0.25 dB).
fn amp_gain(a: u8) -> f32 {
    if a & 0x80 != 0 {
        0.0
    } else {
        let db = (a & 0x7F) as f32 - AMP_ZERO_DB as f32;
        10f32.powf(db * 0.25 / 20.0)
    }
}

impl Codec {
    fn parameter(nid: u8, id: u8) -> u32 {
        match (nid, id) {
            (_, 0x00) => CODEC_VENDOR,
            (_, 0x02) => 0x0010_0100,
            (NID_ROOT, 0x04) => 0x0001_0001, // one function group at node 1
            (NID_AFG, 0x04) => 0x0002_0004,  // widgets 2 to 5
            (NID_AFG, 0x05) => 0x01,         // audio function group
            (NID_AFG, 0x08) => 0,
            (NID_AFG | NID_DAC | NID_ADC, 0x0A) => 0x0002_0060, // 16 bit; 44.1 and 48 kHz
            (NID_AFG | NID_DAC | NID_ADC, 0x0B) => 0x1,         // PCM
            // audio output: stereo, out amp, amp override, format override
            (NID_DAC, 0x09) => 0x0000_001D,
            // audio input: stereo, in amp, amp override, format override, connection list
            (NID_ADC, 0x09) => 0x0010_011B,
            // pin complex: stereo, connection list
            (NID_PIN, 0x09) => 0x0040_0101,
            // mic pin complex: stereo
            (NID_MIC, 0x09) => 0x0040_0001,
            (NID_PIN, 0x0C) => 0x14, // presence detect, output capable
            (NID_MIC, 0x0C) => 0x24, // presence detect, input capable
            (NID_AFG | NID_DAC, 0x12) => AMP_CAPS,
            (NID_AFG | NID_ADC, 0x0D) => AMP_CAPS,
            (NID_PIN | NID_ADC, 0x0E) => 1,
            (NID_AFG, 0x0F) => 0x0F,
            _ => 0,
        }
    }

    fn power_index(nid: u8) -> usize {
        (nid.saturating_sub(1) as usize).min(2)
    }

    /// Executes one verb and returns its response.
    fn verb(&mut self, cmd: u32) -> u32 {
        if cmd >> 28 != 0 {
            return 0; // no such codec
        }
        let nid = ((cmd >> 20) & 0xFF) as u8;
        if nid > NID_MIC {
            return 0;
        }
        let id4 = ((cmd >> 16) & 0xF) as u8;
        let payload16 = (cmd & 0xFFFF) as u16;
        match id4 {
            0x2 => {
                // set converter format
                match nid {
                    NID_DAC => self.format = payload16,
                    NID_ADC => self.adc_format = payload16,
                    _ => {}
                }
                return 0;
            }
            0xA => {
                return match nid {
                    NID_DAC => self.format as u32,
                    NID_ADC => self.adc_format as u32,
                    _ => 0,
                }
            }
            0x3 => {
                // set amp gain/mute: bit 15 output amp, bit 14 input amp,
                // bits 13/12 left/right
                let gain = (payload16 & 0xFF) as u8;
                let (amp, flag) = match nid {
                    NID_DAC => (&mut self.amp, 0x8000),
                    NID_ADC => (&mut self.adc_amp, 0x4000),
                    _ => return 0,
                };
                if payload16 & flag != 0 {
                    if payload16 & 0x2000 != 0 {
                        amp[0] = gain;
                    }
                    if payload16 & 0x1000 != 0 {
                        amp[1] = gain;
                    }
                }
                return 0;
            }
            0xB => {
                // get amp gain/mute: bit 15 output (else input), bit 13 left
                let side = if payload16 & 0x2000 != 0 { 0 } else { 1 };
                return match nid {
                    NID_DAC if payload16 & 0x8000 != 0 => self.amp[side] as u32,
                    NID_ADC if payload16 & 0x8000 == 0 => self.adc_amp[side] as u32,
                    _ => 0,
                };
            }
            _ => {}
        }
        let verb = ((cmd >> 8) & 0xFFF) as u16;
        let p = (cmd & 0xFF) as u8;
        match verb {
            0xF00 => Self::parameter(nid, p),
            0xF01 => 0, // connection select (single input)
            0xF02 => match (nid, p) {
                (NID_PIN, 0) => NID_DAC as u32,
                (NID_ADC, 0) => NID_MIC as u32,
                _ => 0,
            },
            0xF05 => {
                let s = match nid {
                    NID_ADC | NID_MIC => self.power_in[nid as usize - 4],
                    _ => self.power[Self::power_index(nid)],
                } as u32;
                s | s << 4
            }
            0x705 => {
                match nid {
                    NID_ADC | NID_MIC => self.power_in[nid as usize - 4] = p & 3,
                    _ => self.power[Self::power_index(nid)] = p & 3,
                }
                0
            }
            0xF06 => match nid {
                NID_DAC => self.stream as u32,
                NID_ADC => self.adc_stream as u32,
                _ => 0,
            },
            0x706 => {
                match nid {
                    NID_DAC => self.stream = p,
                    NID_ADC => self.adc_stream = p,
                    _ => {}
                }
                0
            }
            0xF07 => match nid {
                NID_PIN => self.pin_ctl as u32,
                NID_MIC => self.mic_ctl as u32,
                _ => 0,
            },
            0x707 => {
                match nid {
                    NID_PIN => self.pin_ctl = p,
                    NID_MIC => self.mic_ctl = p,
                    _ => {}
                }
                0
            }
            0xF08 => (nid == NID_PIN) as u32 * self.eapd as u32,
            0x70C => {
                if nid == NID_PIN {
                    self.eapd = p & 7;
                }
                0
            }
            0xF09 => {
                // pin sense: something is plugged in
                if nid == NID_PIN || nid == NID_MIC {
                    0x8000_0000
                } else {
                    0
                }
            }
            0xF1C => match nid {
                NID_PIN => self.config,
                NID_MIC => self.mic_config,
                _ => 0,
            },
            0x71C..=0x71F => {
                let shift = (verb - 0x71C) * 8;
                match nid {
                    NID_PIN => self.config = self.config & !(0xFF << shift) | (p as u32) << shift,
                    NID_MIC => self.mic_config = self.mic_config & !(0xFF << shift) | (p as u32) << shift,
                    _ => {}
                }
                0
            }
            0xF20 => self.subsystem,
            0x720..=0x723 => {
                let shift = (verb - 0x720) * 8;
                self.subsystem = self.subsystem & !(0xFF << shift) | (p as u32) << shift;
                0
            }
            0x7FF => {
                // function reset
                *self = Codec::default();
                0
            }
            _ => 0,
        }
    }

    /// Linear gain of the DAC amplifier for left and right.
    fn gains(&self) -> [f32; 2] {
        [amp_gain(self.amp[0]), amp_gain(self.amp[1])]
    }

    /// Linear gain of the ADC input amplifier for left and right.
    fn input_gains(&self) -> [f32; 2] {
        [amp_gain(self.adc_amp[0]), amp_gain(self.adc_amp[1])]
    }
}

// ---------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------

/// One buffer descriptor list entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BdlEntry {
    addr: u64,
    len: u32,
    ioc: bool,
}

fn read_bdl(mem: &GuestMemory, base: u64, index: u32) -> Option<BdlEntry> {
    let at = base.checked_add(index as u64 * 16)?;
    Some(BdlEntry {
        addr: mem.read_u64(at).ok()?,
        len: mem.read_u32(at + 8).ok()?,
        ioc: mem.read_u32(at + 12).ok()? & 1 != 0,
    })
}

#[derive(Default, Serialize, Deserialize)]
struct StreamRun {
    running: bool,
    /// Current BDL entry and byte offset within it.
    bdl_idx: u32,
    off: u32,
    /// Fraction of a frame still owed to the guest.
    frac: f64,
    #[serde(skip)]
    last: Option<Instant>,
    /// Bytes of an incomplete frame carried to the next tick.
    #[serde(skip)]
    carry: Vec<u8>,
}

/// Sample rate of an SDnFMT value.
fn format_rate(fmt: u16) -> u32 {
    let base = if fmt & 0x4000 != 0 { 44_100 } else { 48_000 };
    let mult = ((fmt >> 11) & 7) as u32 + 1;
    let div = ((fmt >> 8) & 7) as u32 + 1;
    base * mult / div
}

/// (channels, container bytes per sample) of an SDnFMT value.
fn format_layout(fmt: u16) -> (usize, usize) {
    let channels = (fmt & 0xF) as usize + 1;
    let bytes = match (fmt >> 4) & 7 {
        0 => 1,
        1 => 2,
        _ => 4,
    };
    (channels, bytes)
}

/// Converts guest samples to interleaved 16-bit stereo (first two channels,
/// mono is duplicated) and applies the amplifier gains.
fn convert_pcm(data: &[u8], fmt: u16, gains: [f32; 2]) -> Vec<i16> {
    let (channels, bytes) = format_layout(fmt);
    let frame = channels * bytes;
    let sample = |s: &[u8]| -> f32 {
        match (bytes, (fmt >> 4) & 7) {
            (1, _) => (s[0] as f32 - 128.0) / 128.0,
            (2, _) => i16::from_le_bytes([s[0], s[1]]) as f32 / 32768.0,
            _ => i32::from_le_bytes([s[0], s[1], s[2], s[3]]) as f32 / 2_147_483_648.0,
        }
    };
    let mut out = Vec::with_capacity(data.len() / frame * 2);
    for f in data.chunks_exact(frame) {
        let l = sample(&f[..bytes]);
        let r = if channels > 1 { sample(&f[bytes..2 * bytes]) } else { l };
        for (v, g) in [(l, gains[0]), (r, gains[1])] {
            out.push((v * g * 32767.0).round().clamp(-32768.0, 32767.0) as i16);
        }
    }
    out
}

/// Converts interleaved 16-bit stereo capture frames to the guest's stream
/// format (first channel gets left, second right, further channels silent;
/// 8-bit unsigned, 16-bit, or 32-bit containers with the sample left-aligned)
/// and applies the input amplifier gains.
fn encode_capture(stereo: &[i16], fmt: u16, gains: [f32; 2]) -> Vec<u8> {
    let (channels, bytes) = format_layout(fmt);
    let mut out = Vec::with_capacity(stereo.len() / 2 * channels * bytes);
    for f in stereo.chunks_exact(2) {
        for c in 0..channels {
            let v = if c < 2 { (f[c] as f32 * gains[c]).round().clamp(-32768.0, 32767.0) as i16 } else { 0 };
            match bytes {
                1 => out.push(((v >> 8) as i8 as u8) ^ 0x80),
                2 => out.extend_from_slice(&v.to_le_bytes()),
                _ => out.extend_from_slice(&((v as i32) << 16).to_le_bytes()),
            }
        }
    }
    out
}

// ---------------------------------------------------------------------
// Controller
// ---------------------------------------------------------------------

pub struct Hda {
    cfg: PciConfig,
    mem: Arc<GuestMemory>,
    irq: Box<dyn Fn(bool) + Send>,
    sink: Option<Box<dyn PcmSink>>,
    source: Option<Box<dyn PcmSource>>,
    regs: Vec<u8>,
    codec: Codec,
    run: Vec<StreamRun>,
    /// Responses since the last RIRB interrupt.
    rirb_count: u32,
    created: Instant,
    timer: Option<Timer>,
}

fn sd(i: usize, reg: usize) -> usize {
    SD_BASE + i * SD_SIZE + reg
}

impl Hda {
    pub fn new(
        mem: Arc<GuestMemory>,
        irq: Box<dyn Fn(bool) + Send>,
        sink: Option<Box<dyn PcmSink>>,
        source: Option<Box<dyn PcmSource>>,
    ) -> Arc<Mutex<Hda>> {
        let hda = Arc::new(Mutex::new(Hda::new_unarmed(mem, irq, sink, source)));
        let weak: Weak<Mutex<Hda>> = Arc::downgrade(&hda);
        let timer = Timer::new("hda-streams", move || {
            if let Some(h) = weak.upgrade() {
                h.lock().unwrap().tick();
            }
        });
        hda.lock().unwrap().timer = Some(timer);
        hda
    }

    fn new_unarmed(
        mem: Arc<GuestMemory>,
        irq: Box<dyn Fn(bool) + Send>,
        sink: Option<Box<dyn PcmSink>>,
        source: Option<Box<dyn PcmSource>>,
    ) -> Hda {
        let mut cfg = PciConfig::new(0x8086, 0x2668, 0x04_03_00, 0x01);
        cfg.set_subsystem(0x1AF4, 0x1100);
        cfg.set_interrupt_pin(1);
        cfg.add_bar(0, BarSpec { kind: BarKind::Mem32, size: MMIO_SIZE, prefetchable: false });
        cfg.set_writable(0x40..0x80); // TCSEL and vendor registers the driver programs
        let mut hda = Hda {
            cfg,
            mem,
            irq,
            sink,
            source,
            regs: vec![0; REG_SIZE],
            codec: Codec::default(),
            run: (0..STREAMS).map(|_| StreamRun::default()).collect(),
            rirb_count: 0,
            created: Instant::now(),
            timer: None,
        };
        hda.reset();
        hda
    }

    fn reg16(&self, o: usize) -> u16 {
        u16::from_le_bytes([self.regs[o], self.regs[o + 1]])
    }

    fn reg32(&self, o: usize) -> u32 {
        u32::from_le_bytes(self.regs[o..o + 4].try_into().unwrap())
    }

    fn set16(&mut self, o: usize, v: u16) {
        self.regs[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn set32(&mut self, o: usize, v: u32) {
        self.regs[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Controller reset (CRST asserted): registers to their defaults, the
    /// codec reset as well.
    fn reset(&mut self) {
        self.regs.fill(0);
        // GCAP: OSS, ISS, BSS 0, NSDO 0, 64-bit addressing
        let gcap = (OUT_STREAMS as u16) << 12 | (IN_STREAMS as u16) << 8 | 1;
        self.set16(0x00, gcap);
        self.regs[0x03] = 1; // VMAJ
        self.set16(0x04, 0x003C); // OUTPAY
        self.set16(0x06, 0x001D); // INPAY
        self.set16(0x18, 0x0030); // OUTSTRMPAY
        self.set16(0x1A, 0x0018); // INSTRMPAY
        self.regs[CORBSIZE] = 0x42;
        self.regs[RIRBSIZE] = 0x42;
        self.regs[RINTCNT] = 1;
        for i in 0..STREAMS {
            self.regs[sd(i, SD_STS)] = STS_FIFORDY;
            self.set16(sd(i, SD_FIFOS), if i < IN_STREAMS { 0x80 } else { 0x40 });
            self.set16(sd(i, SD_FMT), 0x0011);
        }
        self.codec = Codec::default();
        self.run.iter_mut().for_each(|r| *r = StreamRun::default());
        self.rirb_count = 0;
        self.update_irq();
    }

    // ---- interrupts ---------------------------------------------------

    fn update_irq(&mut self) {
        let mut sts = 0u32;
        let wake = self.reg16(STATESTS) & self.reg16(WAKEEN) != 0;
        let rirb = self.regs[RIRBSTS] & 1 != 0 && self.regs[RIRBCTL] & 1 != 0
            || self.regs[RIRBSTS] & 4 != 0 && self.regs[RIRBCTL] & 4 != 0;
        let corb = self.regs[CORBSTS] & 1 != 0 && self.regs[CORBCTL] & 1 != 0;
        if wake || rirb || corb {
            sts |= 1 << 30;
        }
        for i in 0..STREAMS {
            let ctl = self.regs[sd(i, SD_CTL)];
            let s = self.regs[sd(i, SD_STS)];
            let pending = s & STS_BCIS != 0 && ctl & CTL_IOCE != 0
                || s & STS_FIFOE != 0 && ctl & CTL_FEIE != 0
                || s & STS_DESE != 0 && ctl & CTL_DEIE != 0;
            if pending {
                sts |= 1 << i;
            }
        }
        if sts != 0 {
            sts |= 1 << 31;
        }
        self.set32(INTSTS, sts);
        let ctl = self.reg32(INTCTL);
        let level = ctl & 1 << 31 != 0 && sts & ctl & 0x4000_00FF != 0;
        let disabled = self.cfg.command() & (1 << 10) != 0;
        (self.irq)(level && !disabled);
    }

    // ---- CORB / RIRB ----------------------------------------------------

    fn ring_entries(size_reg: u8) -> u32 {
        match size_reg & 3 {
            0 => 2,
            1 => 16,
            _ => 256,
        }
    }

    fn ring_base(&self, o: usize) -> u64 {
        self.reg32(o) as u64 | (self.reg32(o + 4) as u64) << 32
    }

    /// Processes the commands the guest queued in the CORB.
    fn run_corb(&mut self) {
        if self.regs[CORBCTL] & 2 == 0 || self.regs[GCTL] & 1 == 0 {
            return;
        }
        let entries = Self::ring_entries(self.regs[CORBSIZE]);
        let wp = (self.reg16(CORBWP) as u32 & 0xFF) % entries;
        let mut rp = (self.reg16(CORBRP) as u32 & 0xFF) % entries;
        let base = self.ring_base(CORBLBASE);
        while rp != wp {
            rp = (rp + 1) % entries;
            let Ok(cmd) = self.mem.read_u32(base + rp as u64 * 4) else {
                self.regs[CORBSTS] |= 1; // memory error
                break;
            };
            let response = self.codec.verb(cmd);
            self.push_response(response);
        }
        self.set16(CORBRP, rp as u16 | self.reg16(CORBRP) & 0x8000);
        self.update_irq();
    }

    fn push_response(&mut self, response: u32) {
        if self.regs[RIRBCTL] & 2 == 0 {
            return;
        }
        let entries = Self::ring_entries(self.regs[RIRBSIZE]);
        let wp = (self.reg16(RIRBWP) as u32 + 1) % entries;
        let at = self.ring_base(RIRBLBASE) + wp as u64 * 8;
        let _ = self.mem.write_u64(at, response as u64); // codec 0, solicited
        self.set16(RIRBWP, wp as u16);
        self.rirb_count += 1;
        let limit = match self.regs[RINTCNT] {
            0 => 256,
            n => n as u32,
        };
        if self.rirb_count >= limit {
            self.rirb_count = 0;
            self.regs[RIRBSTS] |= 1;
        }
    }

    fn immediate_command(&mut self) {
        let cmd = self.reg32(ICOI);
        let response = self.codec.verb(cmd);
        self.set32(IRII, response);
        self.regs[ICIS] = self.regs[ICIS] & !1 | 2; // done, response valid
    }

    // ---- register access ------------------------------------------------

    /// (read/write bits, write-1-to-clear bits) of a register byte.
    fn write_mask(o: usize) -> (u8, u8) {
        match o {
            0x08 => (0x03, 0),         // GCTL: CRST, FCNTRL
            0x09 => (0x01, 0),         // unsolicited response enable
            0x0A | 0x0B => (0, 0),
            0x0C | 0x0D => (0xFF, 0),  // WAKEEN
            0x0E => (0, 0xFF),         // STATESTS
            0x0F => (0, 0x7F),
            0x10 => (0, 0x02),         // GSTS flush status
            0x20 => (0xFF, 0),
            0x23 => (0xC0, 0),         // INTCTL: CIE, GIE
            0x38..=0x3B => (0xFF, 0),  // SSYNC
            0x40 => (0x80, 0),         // CORBLBASE low bits are zero
            0x41..=0x47 => (0xFF, 0),
            0x48 => (0xFF, 0),
            0x4A => (0, 0),            // handled separately
            0x4C => (0x03, 0),
            0x4D => (0, 0x01),
            0x4E => (0x03, 0),
            0x50 => (0x80, 0),
            0x51..=0x57 => (0xFF, 0),
            0x5A => (0xFF, 0),
            0x5C => (0x07, 0),
            0x5D => (0, 0x05),
            0x5E => (0x03, 0),
            0x60..=0x63 => (0xFF, 0),  // ICOI
            0x68 => (0x01, 0x02),      // ICIS
            0x70 => (0x81, 0),         // DPLBASE
            0x71..=0x77 => (0xFF, 0),
            _ if o >= SD_BASE && o < SD_BASE + STREAMS * SD_SIZE => {
                match (o - SD_BASE) % SD_SIZE {
                    0 => (0x1F, 0),
                    1 => (0, 0),
                    2 => (0xFF, 0), // stream number, direction
                    3 => (0, STS_BCIS | STS_FIFOE | STS_DESE),
                    8..=0xB => (0xFF, 0), // CBL
                    0xC => (0xFF, 0),
                    0x12 | 0x13 => (0xFF, 0), // FMT
                    0x18 => (0x80, 0),
                    0x19..=0x1F => (0xFF, 0),
                    _ => (0, 0),
                }
            }
            _ => (0, 0),
        }
    }

    fn mmio_read(&mut self, off: u64, data: &mut [u8]) {
        let wall = (self.created.elapsed().as_nanos() * 24 / 1000) as u32; // 24 MHz
        self.set32(WALCLK, wall);
        for (i, b) in data.iter_mut().enumerate() {
            *b = self.regs.get(off as usize + i).copied().unwrap_or(0);
        }
    }

    fn mmio_write(&mut self, off: u64, data: &[u8]) {
        let off = off as usize;
        if off >= REG_SIZE {
            return;
        }
        let in_reset = self.regs[GCTL] & 1 == 0;
        let old_crst = !in_reset;
        let end = (off + data.len()).min(REG_SIZE);
        let old_run: Vec<u8> = (0..STREAMS).map(|i| self.regs[sd(i, SD_CTL)]).collect();
        for (i, &v) in data.iter().enumerate().take(end - off) {
            let o = off + i;
            // Nothing but GCTL is writable while the controller is in reset.
            if in_reset && !(GCTL..GCTL + 4).contains(&o) {
                continue;
            }
            self.write_byte(o, v);
        }
        let span = off..end;
        let touches = |a: usize, len: usize| span.start < a + len && a < span.end;

        if touches(GCTL, 1) {
            let new_crst = self.regs[GCTL] & 1 != 0;
            if old_crst && !new_crst {
                self.reset();
            } else if !old_crst && new_crst {
                // The codec signals its presence after leaving reset.
                self.set16(STATESTS, self.reg16(STATESTS) | 1);
            }
        }
        if touches(CORBRP, 2) && data.len() >= 1 {
            let hi = if off <= CORBRP + 1 && end > CORBRP + 1 { data[CORBRP + 1 - off] } else { self.regs[CORBRP + 1] };
            if hi & 0x80 != 0 {
                self.set16(CORBRP, 0x8000);
            } else {
                self.set16(CORBRP, 0);
            }
        }
        if touches(RIRBWP, 2) {
            if off <= RIRBWP + 1 && end > RIRBWP + 1 && data[RIRBWP + 1 - off] & 0x80 != 0 {
                self.set16(RIRBWP, 0);
                self.rirb_count = 0;
            }
        }
        if touches(CORBWP, 2) || touches(CORBCTL, 1) {
            self.run_corb();
        }
        if touches(ICIS, 1) && self.regs[ICIS] & 1 != 0 {
            self.immediate_command();
        }
        for i in 0..STREAMS {
            let ctl = self.regs[sd(i, SD_CTL)];
            let old = old_run[i];
            if ctl & CTL_SRST != 0 && old & CTL_SRST == 0 {
                self.reset_stream(i);
            }
            let run = ctl & CTL_RUN != 0 && ctl & CTL_SRST == 0;
            if run && !self.run[i].running {
                self.start_stream(i);
            } else if !run && self.run[i].running {
                self.run[i].running = false;
                self.update_posbuf(i);
            }
        }
        self.update_irq();
    }

    fn write_byte(&mut self, o: usize, v: u8) {
        let (rw, w1c) = Self::write_mask(o);
        let cur = self.regs[o];
        // bits that are neither writable nor clearable keep their value
        let keep = !(rw | w1c);
        self.regs[o] = (cur & keep) | (v & rw) | (cur & w1c & !v);
    }

    // ---- streams --------------------------------------------------------

    fn reset_stream(&mut self, i: usize) {
        let ctl = self.regs[sd(i, SD_CTL)];
        for r in 1..SD_SIZE {
            self.regs[sd(i, r)] = 0;
        }
        self.regs[sd(i, SD_CTL)] = ctl & CTL_SRST;
        self.regs[sd(i, SD_STS)] = STS_FIFORDY;
        let fifos = if i < IN_STREAMS { 0x80 } else { 0x40 };
        self.set16(sd(i, SD_FIFOS), fifos);
        self.set16(sd(i, SD_FMT), 0x0011);
        self.run[i] = StreamRun::default();
        self.update_posbuf(i);
    }

    fn start_stream(&mut self, i: usize) {
        if self.reg32(sd(i, SD_LPIB)) == 0 {
            self.run[i].bdl_idx = 0;
            self.run[i].off = 0;
        }
        let r = &mut self.run[i];
        r.running = true;
        r.last = Some(Instant::now());
        r.frac = 0.0;
        if let Some(t) = &self.timer {
            t.arm(Instant::now() + TICK, Some(TICK));
        }
    }

    fn update_posbuf(&self, i: usize) {
        let base = self.reg32(DPLBASE) as u64 | (self.reg32(DPUBASE) as u64) << 32;
        if base & 1 != 0 {
            let at = (base & !0x7F) + i as u64 * 8;
            let _ = self.mem.write_u32(at, self.reg32(sd(i, SD_LPIB)));
        }
    }

    /// Advances all running streams by the real time since their last tick.
    pub(crate) fn tick(&mut self) {
        let now = Instant::now();
        self.advance(now);
        if !self.run.iter().any(|r| r.running) {
            if let Some(t) = &self.timer {
                t.disarm();
            }
        }
    }

    fn advance(&mut self, now: Instant) {
        for i in 0..STREAMS {
            if self.run[i].running {
                let last = self.run[i].last.replace(now).unwrap_or(now);
                self.advance_stream(i, now.saturating_duration_since(last).min(MAX_TICK));
            }
        }
        self.update_irq();
    }

    /// `frames` frames of microphone audio in the format of input stream `i`;
    /// silence unless the ADC listens to the stream.
    fn capture_bytes(&mut self, i: usize, fmt: u16, frames: usize) -> Vec<u8> {
        let mut stereo = vec![0i16; frames * 2];
        let tag = self.regs[sd(i, SD_CTL) + 2] >> 4;
        if tag != 0 && tag == self.codec.adc_stream >> 4 {
            if let Some(source) = &mut self.source {
                source.capture(&mut stereo, format_rate(fmt));
            }
        }
        encode_capture(&stereo, fmt, self.codec.input_gains())
    }

    /// Moves `dt` worth of audio through the BDL of stream `i`: output
    /// streams are read and played, input streams are filled.
    fn advance_stream(&mut self, i: usize, dt: Duration) {
        let fmt = self.reg16(sd(i, SD_FMT));
        let rate = format_rate(fmt);
        let (channels, bytes) = format_layout(fmt);
        let frame = channels * bytes;
        let owed = rate as f64 * dt.as_secs_f64() + self.run[i].frac;
        let frames = (owed + 1e-6).floor();
        self.run[i].frac = owed - frames;
        let mut todo = frames as usize * frame;
        let bdl = self.reg32(sd(i, SD_BDPL)) as u64 | (self.reg32(sd(i, SD_BDPU)) as u64) << 32;
        let lvi = self.regs[sd(i, SD_LVI)] as u32;
        let cbl = self.reg32(sd(i, SD_CBL));
        let mut lpib = self.reg32(sd(i, SD_LPIB));
        let mut pcm: Vec<u8> = std::mem::take(&mut self.run[i].carry);
        // Input streams: the bytes the guest receives, written through the BDL.
        let input = i < IN_STREAMS;
        let capture = if input { self.capture_bytes(i, fmt, todo / frame) } else { Vec::new() };
        let mut done = 0;

        while todo > 0 {
            let Some(e) = read_bdl(&self.mem, bdl & !0x7F, self.run[i].bdl_idx).filter(|e| e.len > 0) else {
                self.regs[sd(i, SD_STS)] |= STS_DESE; // descriptor error
                self.run[i].running = false;
                break;
            };
            let off = self.run[i].off;
            let n = (e.len.saturating_sub(off) as usize).min(todo);
            // A buffer address at the end of the address space names no memory.
            let dma = e.addr.checked_add(off as u64);
            if input {
                // a failed write (bad guest address) is dropped like on real DMA
                if let Some(at) = dma {
                    let _ = self.mem.write(at, &capture[done..done + n]);
                }
                done += n;
            } else {
                let start = pcm.len();
                pcm.resize(start + n, 0);
                if dma.is_none_or(|at| self.mem.read(at, &mut pcm[start..]).is_err()) {
                    pcm[start..].fill(0);
                }
            }
            todo -= n;
            lpib = lpib.wrapping_add(n as u32);
            self.run[i].off += n as u32;
            if self.run[i].off >= e.len {
                self.run[i].off = 0;
                if e.ioc {
                    self.regs[sd(i, SD_STS)] |= STS_BCIS;
                }
                let wrap = self.run[i].bdl_idx >= lvi;
                self.run[i].bdl_idx = if wrap { 0 } else { self.run[i].bdl_idx + 1 };
            }
            if cbl != 0 && lpib >= cbl {
                lpib -= cbl;
            }
        }
        self.set32(sd(i, SD_LPIB), lpib);
        self.update_posbuf(i);

        let whole = pcm.len() / frame * frame;
        self.run[i].carry = pcm[whole..].to_vec();
        pcm.truncate(whole);
        // Output streams only reach the sink while the DAC listens to them.
        let tag = self.regs[sd(i, SD_CTL) + 2] >> 4;
        let output = i >= IN_STREAMS;
        if output && !pcm.is_empty() && tag != 0 && tag == self.codec.stream >> 4 {
            let frames = convert_pcm(&pcm, fmt, self.codec.gains());
            if let Some(sink) = &mut self.sink {
                sink.play(&frames, rate);
            }
        }
    }
}

impl PciDevice for Hda {
    fn config(&self) -> &PciConfig {
        &self.cfg
    }

    fn config_mut(&mut self) -> &mut PciConfig {
        &mut self.cfg
    }

    fn config_changed(&mut self) {
        self.update_irq();
    }

    fn save_state(&self) -> Value {
        pci::with_config(save_fields!(self; regs, codec, run, rirb_count), &self.cfg)
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; regs, codec, run, rirb_count);
        self.cfg.restore(&state["config"])?;
        // The host stream restarts; running streams continue from now.
        let now = Instant::now();
        let mut any = false;
        for r in &mut self.run {
            if r.running {
                r.last = Some(now);
                any = true;
            }
        }
        if any {
            if let Some(t) = &self.timer {
                t.arm(now + TICK, Some(TICK));
            }
        }
        self.update_irq();
        Ok(())
    }

    fn bar_read(&mut self, bar: usize, off: u64, data: &mut [u8]) {
        if bar == 0 {
            self.mmio_read(off, data);
        } else {
            data.fill(0xFF);
        }
    }

    fn bar_write(&mut self, bar: usize, off: u64, data: &[u8]) {
        if bar == 0 {
            self.mmio_write(off, data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default, Clone)]
    struct Capture(Arc<Mutex<(Vec<i16>, u32)>>);

    impl PcmSink for Capture {
        fn play(&mut self, frames: &[i16], rate: u32) {
            let mut g = self.0.lock().unwrap();
            g.0.extend_from_slice(frames);
            g.1 = rate;
        }
    }

    /// Microphone that delivers a rising counter on both channels.
    struct Ramp(i16);

    impl PcmSource for Ramp {
        fn capture(&mut self, out: &mut [i16], _rate: u32) {
            for f in out.chunks_exact_mut(2) {
                f[0] = self.0;
                f[1] = -self.0;
                self.0 += 1;
            }
        }
    }

    const RAM: u64 = 0x10_0000;

    fn setup() -> (Hda, Arc<GuestMemory>, Capture, Arc<AtomicBool>) {
        let mem = Arc::new(GuestMemory::new(&[(0, RAM)]).unwrap());
        let cap = Capture::default();
        let line = Arc::new(AtomicBool::new(false));
        let l = line.clone();
        let hda = Hda::new_unarmed(
            mem.clone(),
            Box::new(move |v| l.store(v, Ordering::SeqCst)),
            Some(Box::new(cap.clone())),
            Some(Box::new(Ramp(100))),
        );
        (hda, mem, cap, line)
    }

    fn w32(h: &mut Hda, o: usize, v: u32) {
        h.mmio_write(o as u64, &v.to_le_bytes());
    }

    fn r32(h: &mut Hda, o: usize) -> u32 {
        let mut b = [0; 4];
        h.mmio_read(o as u64, &mut b);
        u32::from_le_bytes(b)
    }

    fn leave_reset(h: &mut Hda) {
        w32(h, GCTL, 1);
    }

    fn verb(nid: u8, verb: u16, payload: u8) -> u32 {
        (nid as u32) << 20 | (verb as u32) << 8 | payload as u32
    }

    #[test]
    fn reset_and_codec_presence() {
        let (mut h, ..) = setup();
        assert_eq!(r32(&mut h, GCTL) & 1, 0);
        assert_eq!(h.reg16(STATESTS), 0);
        leave_reset(&mut h);
        assert_eq!(r32(&mut h, GCTL) & 1, 1);
        assert_eq!(h.reg16(STATESTS) & 1, 1);
        // STATESTS is write-1-to-clear
        h.mmio_write(STATESTS as u64, &[1, 0]);
        assert_eq!(h.reg16(STATESTS), 0);
        assert_eq!(r32(&mut h, 0) & 0xFFFF, 0x4401);
        // CRST back to 0 resets the registers
        w32(&mut h, INTCTL, 0x8000_00FF);
        assert_eq!(r32(&mut h, INTCTL), 0x8000_00FF);
        w32(&mut h, GCTL, 0);
        assert_eq!(r32(&mut h, INTCTL), 0);
    }

    #[test]
    fn verbs_describe_the_widget_tree() {
        let mut c = Codec::default();
        assert_eq!(c.verb(verb(0, 0xF00, 0)), CODEC_VENDOR);
        assert_eq!(c.verb(verb(0, 0xF00, 4)), 0x0001_0001);
        assert_eq!(c.verb(verb(1, 0xF00, 4)), 0x0002_0004);
        assert_eq!(c.verb(verb(1, 0xF00, 5)), 1);
        assert_eq!(c.verb(verb(2, 0xF00, 9)) >> 20, 0); // audio output
        assert_eq!(c.verb(verb(3, 0xF00, 9)) >> 20, 4); // pin complex
        assert_eq!(c.verb(verb(3, 0xF02, 0)), 2); // pin -> DAC
        assert_eq!(c.verb(verb(3, 0xF09, 0)) >> 31, 1); // plugged in
        assert_eq!(c.verb(verb(3, 0xF1C, 0)), PIN_CONFIG_DEFAULT);
        assert_eq!(c.verb(verb(9, 0xF00, 0)), 0); // no such node
        assert_eq!(c.verb(1 << 28 | verb(0, 0xF00, 0)), 0); // no such codec
    }

    #[test]
    fn verbs_amp_format_stream() {
        let mut c = Codec::default();
        // set output amp, left+right, muted, gain 0x20
        c.verb(2 << 20 | 0x3 << 16 | 0xB000 | 0x80 | 0x20);
        assert_eq!(c.verb(2 << 20 | 0xB << 16 | 0xA000), 0xA0);
        assert_eq!(c.gains(), [0.0, 0.0]);
        c.verb(2 << 20 | 0x3 << 16 | 0xB000 | AMP_ZERO_DB as u32);
        assert!((c.gains()[0] - 1.0).abs() < 1e-6);
        c.verb(2 << 20 | 0x2 << 16 | 0x4011);
        assert_eq!(c.verb(2 << 20 | 0xA << 16), 0x4011);
        c.verb(verb(2, 0x706, 0x10));
        assert_eq!(c.verb(verb(2, 0xF06, 0)), 0x10);
        c.verb(verb(3, 0x707, 0x40));
        assert_eq!(c.verb(verb(3, 0xF07, 0)), 0x40);
        c.verb(verb(1, 0x705, 3));
        assert_eq!(c.verb(verb(1, 0xF05, 0)), 0x33);
        c.verb(verb(3, 0x71C, 0x11));
        assert_eq!(c.verb(verb(3, 0xF1C, 0)) & 0xFF, 0x11);
    }

    #[test]
    fn corb_rirb_roundtrip() {
        let (mut h, mem, _, line) = setup();
        leave_reset(&mut h);
        let (corb, rirb) = (0x1000u64, 0x2000u64);
        w32(&mut h, CORBLBASE, corb as u32);
        w32(&mut h, RIRBLBASE, rirb as u32);
        w32(&mut h, INTCTL, 0x8000_0000 | 1 << 30);
        // CORB read pointer reset handshake
        h.mmio_write(CORBRP as u64 + 1, &[0x80]);
        assert_eq!(h.reg16(CORBRP), 0x8000);
        h.mmio_write(CORBRP as u64 + 1, &[0x00]);
        assert_eq!(h.reg16(CORBRP), 0);
        h.mmio_write(RIRBWP as u64 + 1, &[0x80]);
        h.mmio_write(RIRBCTL as u64, &[0x03]); // interrupt + DMA
        h.mmio_write(CORBCTL as u64, &[0x02]);
        mem.write_u32(corb + 4, verb(0, 0xF00, 0)).unwrap();
        mem.write_u32(corb + 8, verb(1, 0xF00, 4)).unwrap();
        h.mmio_write(CORBWP as u64, &[2, 0]);
        assert_eq!(h.reg16(CORBRP), 2);
        assert_eq!(h.reg16(RIRBWP), 2);
        assert_eq!(mem.read_u64(rirb + 8).unwrap() as u32, CODEC_VENDOR);
        assert_eq!(mem.read_u64(rirb + 16).unwrap() as u32, 0x0002_0004);
        assert_eq!(h.regs[RIRBSTS] & 1, 1);
        assert!(line.load(Ordering::SeqCst));
        assert_eq!(r32(&mut h, INTSTS) >> 30, 3);
        h.mmio_write(RIRBSTS as u64, &[1]);
        assert!(!line.load(Ordering::SeqCst));
    }

    #[test]
    fn immediate_command() {
        let (mut h, ..) = setup();
        leave_reset(&mut h);
        w32(&mut h, ICOI, verb(0, 0xF00, 0));
        h.mmio_write(ICIS as u64, &[1]);
        assert_eq!(r32(&mut h, IRII), CODEC_VENDOR);
        assert_eq!(h.regs[ICIS] & 3, 2);
    }

    #[test]
    fn bdl_walk_ioc_and_position() {
        let (mut h, mem, cap, line) = setup();
        leave_reset(&mut h);
        // DAC listens to stream tag 1
        h.codec.verb(verb(2, 0x706, 0x10));
        let (bdl, buf0, buf1) = (0x3000u64, 0x4000u64, 0x5000u64);
        // two 4-byte-frame buffers of 1920 bytes (480 frames = 10 ms at 48 kHz)
        for (n, buf) in [buf0, buf1].into_iter().enumerate() {
            let e = bdl + n as u64 * 16;
            mem.write_u64(e, buf).unwrap();
            mem.write_u32(e + 8, 1920).unwrap();
            mem.write_u32(e + 12, if n == 0 { 1 } else { 0 }).unwrap();
            for k in 0..480 {
                mem.write(buf + k * 4, &(1000i16 + n as i16).to_le_bytes()).unwrap();
                mem.write(buf + k * 4 + 2, &(-1000i16).to_le_bytes()).unwrap();
            }
        }
        let s = IN_STREAMS; // first output stream
        w32(&mut h, DPLBASE, 0x6000 | 1);
        w32(&mut h, sd(s, SD_BDPL), bdl as u32);
        w32(&mut h, sd(s, SD_CBL), 3840);
        h.mmio_write(sd(s, SD_LVI) as u64, &[1]);
        h.mmio_write(sd(s, SD_FMT) as u64, &0x0011u16.to_le_bytes());
        // stream tag 1, IOCE, RUN
        h.mmio_write(sd(s, SD_CTL) as u64, &[CTL_RUN | CTL_IOCE, 0, 0x10]);
        w32(&mut h, INTCTL, 0x8000_0000 | 1 << s);
        assert!(h.run[s].running);

        let t0 = h.run[s].last.unwrap();
        // 5 ms: half of buffer 0, no interrupt yet
        h.advance(t0 + Duration::from_millis(5));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 960);
        assert!(!line.load(Ordering::SeqCst));
        assert_eq!(h.mem.read_u32(0x6000 + s as u64 * 8).unwrap(), 960);
        // 7 more ms cross the end of buffer 0 (IOC) into buffer 1
        h.advance(t0 + Duration::from_millis(12));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 2304);
        assert!(line.load(Ordering::SeqCst));
        assert_eq!(h.regs[sd(s, SD_STS)] & STS_BCIS, STS_BCIS);
        assert_eq!(r32(&mut h, INTSTS) & (1 << s), 1 << s);
        // acknowledge
        h.mmio_write(sd(s, SD_STS) as u64, &[STS_BCIS]);
        assert!(!line.load(Ordering::SeqCst));
        // 10 ms more: wraps after the last entry back to buffer 0
        h.advance(t0 + Duration::from_millis(22));
        assert_eq!(h.run[s].bdl_idx, 0);
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 384);
        let g = cap.0.lock().unwrap();
        assert_eq!(g.1, 48000);
        assert_eq!(g.0.len(), 22 * 48 * 2);
        assert_eq!(&g.0[..2], &[1000, -1000]);
        assert_eq!(&g.0[480 * 2..480 * 2 + 2], &[1001, -1000]);
    }

    #[test]
    fn duplex_widget_tree() {
        let mut c = Codec::default();
        assert_eq!(c.verb(verb(2, 0xF00, 9)) >> 20, 0); // DAC
        assert_eq!(c.verb(verb(4, 0xF00, 9)) >> 20, 1); // ADC: audio input
        assert_eq!(c.verb(verb(5, 0xF00, 9)) >> 20, 4); // mic pin complex
        assert_eq!(c.verb(verb(4, 0xF00, 0x0E)), 1); // one connection
        assert_eq!(c.verb(verb(4, 0xF02, 0)), 5); // ADC <- mic pin
        assert_eq!(c.verb(verb(5, 0xF00, 0x0C)) & 0x24, 0x24); // input capable, presence detect
        assert_eq!(c.verb(verb(5, 0xF09, 0)) >> 31, 1);
        // config default: jack, device class "mic in" (0xA)
        let cfg = c.verb(verb(5, 0xF1C, 0));
        assert_eq!(cfg, MIC_CONFIG_DEFAULT);
        assert_eq!((cfg >> 20) & 0xF, 0xA);
        assert_eq!(cfg >> 30, 0);
        assert_eq!(c.verb(verb(6, 0xF00, 0)), 0); // no such node
        // pin control (input enable), stream tag, format, power
        c.verb(verb(5, 0x707, 0x24));
        assert_eq!(c.verb(verb(5, 0xF07, 0)), 0x24);
        c.verb(verb(4, 0x706, 0x20));
        assert_eq!(c.verb(verb(4, 0xF06, 0)), 0x20);
        assert_eq!(c.verb(verb(2, 0xF06, 0)), 0); // DAC untouched
        c.verb(4 << 20 | 0x2 << 16 | 0x4011);
        assert_eq!(c.verb(4 << 20 | 0xA << 16), 0x4011);
        c.verb(verb(4, 0x705, 2));
        assert_eq!(c.verb(verb(4, 0xF05, 0)), 0x22);
        assert_eq!(c.verb(verb(1, 0xF05, 0)), 0);
        // input amp: left muted, right at step 0x20
        c.verb(4 << 20 | 0x3 << 16 | 0x6000 | 0x80);
        c.verb(4 << 20 | 0x3 << 16 | 0x5000 | 0x20);
        assert_eq!(c.verb(4 << 20 | 0xB << 16 | 0x2000), 0x80);
        assert_eq!(c.verb(4 << 20 | 0xB << 16), 0x20);
        assert_eq!(c.input_gains()[0], 0.0);
        assert!(c.input_gains()[1] < 0.5);
        // the output amp is separate
        assert_eq!(c.gains(), [1.0, 1.0]);
        // function reset restores the defaults
        c.verb(verb(1, 0x7FF, 0));
        assert_eq!(c.verb(verb(4, 0xF06, 0)), 0);
    }

    #[test]
    fn old_codec_state_loads() {
        // snapshot written before audio input: no input fields
        let old = serde_json::json!({
            "stream": 16, "format": 17, "amp": [74, 74], "pin_ctl": 0x40, "eapd": 2,
            "power": [0, 0, 0], "config": PIN_CONFIG_DEFAULT, "subsystem": 0,
        });
        let c: Codec = serde_json::from_value(old).unwrap();
        assert_eq!(c.stream, 16);
        assert_eq!(c.mic_config, MIC_CONFIG_DEFAULT);
        assert_eq!(c.adc_amp, [AMP_ZERO_DB; 2]);
    }

    #[test]
    fn capture_encoding() {
        let s = [16384i16, -16384, 100, 200];
        assert_eq!(encode_capture(&s, 0x0011, [1.0, 1.0]), [0, 0x40, 0, 0xC0, 100, 0, 200, 0]);
        // mono takes the left channel; the gain applies
        assert_eq!(encode_capture(&s, 0x0010, [0.5, 1.0]), [0, 0x20, 50, 0]);
        // 8-bit unsigned
        assert_eq!(encode_capture(&[0, 0], 0x0000, [1.0; 2]), [0x80]);
        // 32-bit container, left-aligned
        assert_eq!(encode_capture(&[1, 2], 0x0031, [1.0; 2]), [0, 0, 1, 0, 0, 0, 2, 0]);
    }

    fn setup_input(h: &mut Hda, mem: &GuestMemory, fmt: u16) -> usize {
        // ADC listens to stream tag 2
        h.codec.verb(verb(4, 0x706, 0x20));
        let (bdl, buf0, buf1) = (0x3000u64, 0x4000u64, 0x5000u64);
        for (n, buf) in [buf0, buf1].into_iter().enumerate() {
            let e = bdl + n as u64 * 16;
            mem.write_u64(e, buf).unwrap();
            mem.write_u32(e + 8, 1920).unwrap();
            mem.write_u32(e + 12, if n == 1 { 1 } else { 0 }).unwrap();
        }
        let s = 0; // first input stream
        w32(h, DPLBASE, 0x6000 | 1);
        w32(h, sd(s, SD_BDPL), bdl as u32);
        w32(h, sd(s, SD_CBL), 3840);
        h.mmio_write(sd(s, SD_LVI) as u64, &[1]);
        h.mmio_write(sd(s, SD_FMT) as u64, &fmt.to_le_bytes());
        h.mmio_write(sd(s, SD_CTL) as u64, &[CTL_RUN | CTL_IOCE, 0, 0x20]);
        w32(h, INTCTL, 0x8000_0000 | 1 << s);
        s
    }

    #[test]
    fn buffers_at_the_end_of_the_address_space_are_dropped_dma() {
        let (mut h, mem, _, _) = setup();
        leave_reset(&mut h);
        let s = setup_input(&mut h, &mem, 0x0011);
        // Both buffers start just below 2^64: no memory there, no overflow.
        mem.write_u64(0x3000, u64::MAX - 3).unwrap();
        mem.write_u64(0x3010, u64::MAX - 3).unwrap();
        let t0 = h.run[s].last.unwrap();
        h.advance(t0 + Duration::from_millis(5));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 960);
        // A descriptor list at the end of the address space has no entries.
        w32(&mut h, sd(s, SD_BDPL), 0xFFFF_FF80);
        w32(&mut h, sd(s, SD_BDPU), 0xFFFF_FFFF);
        h.run[s].bdl_idx = 4000;
        h.advance(t0 + Duration::from_millis(10));
        assert_eq!(h.regs[sd(s, SD_STS)] & STS_DESE, STS_DESE);
    }

    #[test]
    fn input_dma_fills_the_bdl() {
        let (mut h, mem, _, line) = setup();
        leave_reset(&mut h);
        let s = setup_input(&mut h, &mem, 0x0011);
        assert!(h.run[s].running);
        let t0 = h.run[s].last.unwrap();
        // 5 ms = 240 frames: half of buffer 0, counter 100.. in left, negated in right
        h.advance(t0 + Duration::from_millis(5));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 960);
        assert_eq!(h.mem.read_u32(0x6000 + s as u64 * 8).unwrap(), 960);
        assert_eq!(mem.read_u32(0x4000).unwrap(), (100u16 as u32) | ((-100i16 as u16 as u32) << 16));
        assert_eq!(mem.read_u32(0x4000 + 239 * 4).unwrap() & 0xFFFF, 339);
        assert!(!line.load(Ordering::SeqCst));
        // 10 more ms cross into buffer 1, whose end raises IOC only after 20 ms total
        h.advance(t0 + Duration::from_millis(15));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 2880);
        assert_eq!(mem.read_u32(0x5000).unwrap() & 0xFFFF, 100 + 480);
        assert!(!line.load(Ordering::SeqCst));
        h.advance(t0 + Duration::from_millis(22));
        assert!(line.load(Ordering::SeqCst));
        assert_eq!(h.regs[sd(s, SD_STS)] & STS_BCIS, STS_BCIS);
        assert_eq!(r32(&mut h, INTSTS) & (1 << s), 1 << s);
        assert_eq!(h.run[s].bdl_idx, 0); // wrapped
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 3840 + 384 - 3840);
        h.mmio_write(sd(s, SD_STS) as u64, &[STS_BCIS]);
        assert!(!line.load(Ordering::SeqCst));
    }

    #[test]
    fn input_stream_without_adc_binding_records_silence() {
        let (mut h, mem, ..) = setup();
        leave_reset(&mut h);
        let s = setup_input(&mut h, &mem, 0x0011);
        h.codec.verb(verb(4, 0x706, 0x30)); // ADC moved to another tag
        mem.write_u32(0x4000, 0xDEAD_BEEF).unwrap();
        let t0 = h.run[s].last.unwrap();
        h.advance(t0 + Duration::from_millis(5));
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 960); // position still advances
        assert_eq!(mem.read_u32(0x4000).unwrap(), 0);
    }

    #[test]
    fn input_mono_16bit_44k1() {
        let (mut h, mem, ..) = setup();
        leave_reset(&mut h);
        let s = setup_input(&mut h, &mem, 0x4010);
        let t0 = h.run[s].last.unwrap();
        h.advance(t0 + Duration::from_millis(10)); // 441 frames of 2 bytes
        assert_eq!(h.reg32(sd(s, SD_LPIB)), 882);
        assert_eq!(mem.read_u32(0x4000).unwrap(), 100 | 101 << 16);
    }

    #[test]
    fn stream_reset_handshake_and_stop() {
        let (mut h, ..) = setup();
        leave_reset(&mut h);
        let s = IN_STREAMS;
        h.mmio_write(sd(s, SD_CTL) as u64, &[CTL_SRST]);
        assert_eq!(h.regs[sd(s, SD_CTL)] & CTL_SRST, CTL_SRST);
        h.mmio_write(sd(s, SD_CTL) as u64, &[0]);
        assert_eq!(h.regs[sd(s, SD_CTL)] & CTL_SRST, 0);
        h.mmio_write(sd(s, SD_CTL) as u64, &[CTL_RUN]);
        assert!(h.run[s].running);
        h.mmio_write(sd(s, SD_CTL) as u64, &[0]);
        assert!(!h.run[s].running);
    }

    #[test]
    fn formats() {
        assert_eq!(format_rate(0x0011), 48_000);
        assert_eq!(format_rate(0x4011), 44_100);
        assert_eq!(format_rate(0x0811), 96_000);
        assert_eq!(format_rate(0x0111), 24_000);
        assert_eq!(format_layout(0x0011), (2, 2));
        assert_eq!(format_layout(0x0031), (2, 4));
        let pcm = convert_pcm(&[0, 0x40, 0, 0xC0], 0x0011, [1.0, 0.5]);
        assert_eq!(pcm, vec![16384, -8192]);
    }
}
