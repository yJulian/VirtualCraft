//! Intel 8254 programmable interval timer (I/O 0x40-0x43) and the speaker
//! gate/output bits of port 0x61, which firmware and kernels use to
//! calibrate their clocks. Counters are derived from host time; channel 0
//! raises IRQ 0 from a host timer thread.

use std::time::{Duration, Instant};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::timer::Timer;
use crate::bus::{IrqLine, PioDevice};
use crate::state::{load_fields, save_fields};

pub const PIT_PORT: u16 = 0x40;
pub const SPEAKER_PORT: u16 = 0x61;
/// IRQ 0 is routed to GSI 2 (MADT interrupt source override).
pub const PIT_GSI: u8 = 2;
const PIT_HZ: u64 = 1_193_182;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Access {
    Lo,
    Hi,
    LoHi,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Channel {
    mode: u8,
    access: Access,
    reload: u32,
    /// When counting started (None: not yet loaded or gate low).
    #[serde(with = "crate::state::age_opt")]
    start: Option<Instant>,
    latch: Option<u16>,
    status_latch: Option<u8>,
    read_hi: bool,
    write_hi: bool,
    write_lo: u8,
    gate: bool,
}

impl Channel {
    fn new(gate: bool) -> Self {
        Channel {
            mode: 0,
            access: Access::LoHi,
            reload: 0x10000,
            start: None,
            latch: None,
            status_latch: None,
            read_hi: false,
            write_hi: false,
            write_lo: 0,
            gate,
        }
    }

    fn ticks(&self) -> u64 {
        self.start
            .map(|s| (s.elapsed().as_nanos() as u64).saturating_mul(PIT_HZ) / 1_000_000_000)
            .unwrap_or(0)
    }

    fn periodic(&self) -> bool {
        matches!(self.mode & 3, 2 | 3)
    }

    fn count(&self) -> u16 {
        let Some(_) = self.start else { return self.reload as u16 };
        let t = self.ticks();
        let r = self.reload as u64;
        let v = if self.periodic() {
            r - t % r
        } else {
            // mode 0/1/4/5: counts down once, then wraps around
            (r.wrapping_sub(t)) & 0xFFFF
        };
        v as u16
    }

    fn output(&self) -> bool {
        if self.start.is_none() {
            return false;
        }
        let t = self.ticks();
        let r = self.reload as u64;
        match self.mode & 7 {
            0 => t >= r,
            2 | 6 => t % r != r - 1,
            3 | 7 => t % r < r.div_ceil(2),
            4 | 5 => t != r,
            _ => t >= r,
        }
    }

    fn period(&self) -> Duration {
        Duration::from_nanos(self.reload as u64 * 1_000_000_000 / PIT_HZ)
    }
}

pub struct Pit {
    channels: [Channel; 3],
    speaker: u8,
    timer: Timer,
}

impl Pit {
    pub fn new(irq: IrqLine) -> Self {
        Pit {
            channels: [Channel::new(true), Channel::new(true), Channel::new(false)],
            speaker: 0,
            timer: Timer::new("pit", move || irq.trigger()),
        }
    }

    fn loaded(&mut self, ch: usize) {
        let c = &mut self.channels[ch];
        c.start = c.gate.then(Instant::now);
        if ch == 0 {
            self.arm_timer();
        }
    }

    /// Programs the IRQ 0 timer from channel 0's state.
    fn arm_timer(&self) {
        let c = self.channels[0];
        match c.start {
            Some(start) if c.periodic() => self.timer.arm(start + c.period(), Some(c.period())),
            // A one-shot count that already expired does not fire again.
            Some(start) if (c.mode == 0 || c.mode == 4) && start + c.period() > Instant::now() => {
                self.timer.arm(start + c.period(), None)
            }
            _ => self.timer.disarm(),
        }
    }

    fn write_control(&mut self, v: u8) {
        let ch = (v >> 6) as usize;
        if ch == 3 {
            // read-back command
            for i in 0..3 {
                if v & (2 << i) == 0 {
                    continue;
                }
                let c = &mut self.channels[i];
                if v & 0x20 == 0 && c.latch.is_none() {
                    c.latch = Some(c.count());
                }
                if v & 0x10 == 0 {
                    let access = match c.access {
                        Access::Lo => 1,
                        Access::Hi => 2,
                        Access::LoHi => 3,
                    };
                    c.status_latch = Some((c.output() as u8) << 7 | access << 4 | c.mode << 1);
                }
            }
            return;
        }
        let c = &mut self.channels[ch];
        let access = (v >> 4) & 3;
        if access == 0 {
            if c.latch.is_none() {
                c.latch = Some(c.count());
            }
            return;
        }
        c.access = match access {
            1 => Access::Lo,
            2 => Access::Hi,
            _ => Access::LoHi,
        };
        c.mode = (v >> 1) & 7;
        if c.mode > 5 {
            c.mode -= 4;
        }
        c.read_hi = false;
        c.write_hi = false;
        c.start = None;
        if ch == 0 {
            self.timer.disarm();
        }
    }

    fn write_counter(&mut self, ch: usize, v: u8) {
        let c = &mut self.channels[ch];
        let value = match c.access {
            Access::Lo => v as u32,
            Access::Hi => (v as u32) << 8,
            Access::LoHi => {
                if !c.write_hi {
                    c.write_lo = v;
                    c.write_hi = true;
                    return;
                }
                c.write_hi = false;
                c.write_lo as u32 | (v as u32) << 8
            }
        };
        c.reload = if value == 0 { 0x10000 } else { value };
        self.loaded(ch);
    }

    fn read_counter(&mut self, ch: usize) -> u8 {
        let c = &mut self.channels[ch];
        if let Some(s) = c.status_latch.take() {
            return s;
        }
        let value = c.latch.unwrap_or_else(|| c.count());
        let (byte, done) = match c.access {
            Access::Lo => (value as u8, true),
            Access::Hi => ((value >> 8) as u8, true),
            Access::LoHi => {
                if c.read_hi {
                    c.read_hi = false;
                    ((value >> 8) as u8, true)
                } else {
                    c.read_hi = true;
                    (value as u8, false)
                }
            }
        };
        if done {
            c.latch = None;
        }
        byte
    }
}

impl PioDevice for Pit {
    fn save_state(&self) -> Option<Value> {
        Some(save_fields!(self; channels, speaker))
    }

    fn restore_state(&mut self, state: &Value) -> Result<()> {
        load_fields!(self, state; channels, speaker);
        self.arm_timer();
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        data[0] = match offset {
            0..=2 => self.read_counter(offset as usize),
            _ => 0xFF,
        };
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        match offset {
            0..=2 => self.write_counter(offset as usize, data[0]),
            3 => self.write_control(data[0]),
            _ => {}
        }
    }
}

/// Port 0x61 (system control port B): bit 0 gates PIT channel 2, bit 5
/// reflects its output, bit 4 toggles with memory refresh.
pub struct SpeakerPort {
    pit: std::sync::Arc<std::sync::Mutex<Pit>>,
    start: Instant,
}

impl SpeakerPort {
    pub fn new(pit: std::sync::Arc<std::sync::Mutex<Pit>>) -> Self {
        SpeakerPort { pit, start: Instant::now() }
    }
}

impl PioDevice for SpeakerPort {
    fn pio_read(&mut self, _offset: u16, data: &mut [u8]) {
        let pit = self.pit.lock().unwrap();
        let refresh = (self.start.elapsed().as_nanos() / 15_085) & 1 == 1;
        let out = pit.channels[2].output();
        data.fill(0);
        data[0] = (pit.speaker & 0x03) | (refresh as u8) << 4 | (out as u8) << 5;
    }

    fn pio_write(&mut self, _offset: u16, data: &[u8]) {
        let mut pit = self.pit.lock().unwrap();
        let gate = data[0] & 1 != 0;
        pit.speaker = data[0] & 0x03;
        let c = &mut pit.channels[2];
        let rising = gate && !c.gate;
        c.gate = gate;
        if !gate {
            // counting pauses; restart on the next rising edge
            c.start = None;
        } else if rising || c.start.is_none() {
            pit.loaded(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode0_counts_down() {
        let mut c = Channel::new(true);
        c.reload = 0xFFFF;
        c.start = Some(Instant::now());
        let a = c.count();
        std::thread::sleep(Duration::from_millis(5));
        let b = c.count();
        assert!(b < a);
        assert!(!c.output());
    }
}
