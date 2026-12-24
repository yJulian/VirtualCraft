//! MC146818 CMOS real time clock: wall clock (UTC or local time, settable by
//! the guest), CMOS memory and the periodic interrupt on IRQ 8.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use super::timer::Timer;
use crate::bus::{IrqLine, PioDevice};
use crate::state::{self, load_fields, save_fields};

pub const RTC_PORT: u16 = 0x70;
pub const RTC_IRQ: u8 = 8;

const REG_A: u8 = 0x0A;
const REG_B: u8 = 0x0B;
const REG_C: u8 = 0x0C;
const B_SET: u8 = 0x80;
const B_PIE: u8 = 0x40;
const B_BINARY: u8 = 0x04;
const B_24H: u8 = 0x02;
const C_IRQF: u8 = 0x80;
const C_PF: u8 = 0x40;

pub struct Rtc {
    index: u8,
    nvram: [u8; 128],
    /// The guest expects local time instead of UTC (Windows).
    local_time: bool,
    /// Guest clock minus host UTC, in seconds (time zone + guest adjustments).
    offset: i64,
    /// Register C flags, shared with the periodic timer thread.
    flags: Arc<AtomicU8>,
    timer: Option<Timer>,
}

impl Rtc {
    pub fn new() -> Self {
        let mut nvram = [0u8; 128];
        nvram[REG_A as usize] = 0x26; // 32.768 kHz, 1024 Hz periodic rate
        nvram[REG_B as usize] = B_24H;
        Rtc {
            index: 0,
            nvram,
            local_time: false,
            offset: 0,
            flags: Arc::new(AtomicU8::new(0)),
            timer: None,
        }
    }

    /// RTC whose CMOS also reports the memory size (read by firmware).
    /// `local_time`: the clock shows the host's local time (Windows keeps the
    /// RTC that way), otherwise UTC.
    pub fn with_memory(low_end: u64, high_size: u64, local_time: bool, irq: IrqLine) -> Self {
        let mut rtc = Rtc::new();
        let set16 = |n: &mut [u8; 128], i: usize, v: u64| {
            let v = v.min(0xFFFF) as u16;
            n[i..i + 2].copy_from_slice(&v.to_le_bytes());
        };
        set16(&mut rtc.nvram, 0x15, 640);
        let ext_kb = low_end.saturating_sub(1 << 20) >> 10;
        set16(&mut rtc.nvram, 0x17, ext_kb);
        set16(&mut rtc.nvram, 0x30, ext_kb);
        set16(&mut rtc.nvram, 0x34, low_end.saturating_sub(16 << 20) >> 16);
        let high = (high_size >> 16).min(0xFF_FFFF);
        rtc.nvram[0x5B] = high as u8;
        rtc.nvram[0x5C] = (high >> 8) as u8;
        rtc.nvram[0x5D] = (high >> 16) as u8;
        rtc.local_time = local_time;
        rtc.offset = rtc.zone();
        let flags = rtc.flags.clone();
        rtc.timer = Some(Timer::new("rtc", move || {
            let old = flags.fetch_or(C_PF | C_IRQF, Ordering::SeqCst);
            // IRQ 8 is edge triggered: a new edge only after register C was read.
            if old & C_IRQF == 0 {
                irq.trigger();
            }
        }));
        rtc
    }

    /// Presets a CMOS byte (firmware configuration).
    pub fn set_nvram(&mut self, index: u8, value: u8) {
        self.nvram[(index & 0x7F) as usize] = value;
    }

    /// Offset from UTC of the zone this clock is meant to show, right now.
    fn zone(&self) -> i64 {
        if self.local_time {
            chrono::Local::now().offset().local_minus_utc() as i64
        } else {
            0
        }
    }

    fn now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
            + self.offset
    }

    fn encode(&self, v: u32) -> u8 {
        if self.nvram[REG_B as usize] & B_BINARY != 0 {
            v as u8
        } else {
            (((v / 10) << 4) | (v % 10)) as u8
        }
    }

    fn decode(&self, v: u8) -> u32 {
        if self.nvram[REG_B as usize] & B_BINARY != 0 {
            v as u32
        } else {
            (v >> 4) as u32 * 10 + (v & 0x0F) as u32
        }
    }

    fn update_periodic(&mut self) {
        let Some(timer) = &self.timer else { return };
        let rate = self.nvram[REG_A as usize] & 0x0F;
        if self.nvram[REG_B as usize] & B_PIE == 0 || rate == 0 {
            timer.disarm();
            return;
        }
        // rate 1 and 2 are aliases for 256 and 128 Hz
        let rate = if rate < 3 { rate + 7 } else { rate };
        let hz = 32_768u64 >> (rate - 1);
        let period = Duration::from_nanos(1_000_000_000 / hz);
        timer.arm(Instant::now() + period, Some(period));
    }

    /// Applies a guest write to a time/date register by adjusting the offset.
    fn set_time_field(&mut self, index: u8, raw: u8) {
        let secs = self.now();
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400);
        let (mut year, mut month, mut day) = civil_from_days(days);
        let (mut h, mut m, mut s) = (tod / 3600, tod / 60 % 60, tod % 60);
        let v = self.decode(raw & if index == 0x04 { 0x7F } else { 0xFF }) as i64;
        match index {
            0x00 => s = v,
            0x02 => m = v,
            0x04 => h = v,
            0x07 => day = v as u32,
            0x08 => month = v as u32,
            0x09 => year = year / 100 * 100 + v,
            0x32 => year = v * 100 + year % 100,
            _ => return,
        }
        if !(1..=12).contains(&month) || day == 0 || day > 31 {
            return;
        }
        let new = days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + s;
        self.offset = (self.offset + (new - secs)).clamp(-MAX_OFFSET, MAX_OFFSET);
    }
}

impl Default for Rtc {
    fn default() -> Self {
        Self::new()
    }
}

/// What stays of a guest's deviation from the expected clock across a
/// restore: another time zone (a Windows that keeps the RTC in UTC, a Linux
/// that keeps it in local time). The rest is drift of a guest that wrote its
/// own, by then outdated, time into the clock.
/// The guest clock may differ from the host's by this many seconds at most (about 30000 years).
const MAX_OFFSET: i64 = 1 << 40;

fn kept_deviation(deviation: i64) -> i64 {
    const QUARTER: i64 = 900;
    if deviation.abs() > 26 * 3600 {
        return 0;
    }
    (deviation + QUARTER / 2).div_euclid(QUARTER) * QUARTER
}

/// Converts days since 1970-01-01 to (year, month, day). (H. Hinnant's algorithm)
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

impl PioDevice for Rtc {
    fn save_state(&self) -> Option<Value> {
        let mut s = save_fields!(self; index, offset);
        s["zone"] = json!(self.zone());
        s["nvram"] = json!(self.nvram.to_vec());
        s["flags"] = json!(self.flags.load(Ordering::SeqCst));
        Some(s)
    }

    fn restore_state(&mut self, s: &Value) -> Result<()> {
        load_fields!(self, s; index, offset);
        // A state file is not trusted: keep the clock arithmetic in range.
        self.offset = self.offset.clamp(-MAX_OFFSET, MAX_OFFSET);
        // The clock shows the host's time of today. Only the zone may have
        // changed: with daylight saving time, or on another host.
        let zone = self.zone();
        let deviation = match s.get("zone").and_then(Value::as_i64) {
            Some(saved) => self.offset - saved.clamp(-MAX_OFFSET, MAX_OFFSET),
            // Older states: up to an hour is daylight saving time.
            None => Some(self.offset - zone).filter(|d| d.abs() > 3600).unwrap_or(0),
        };
        self.offset = zone + kept_deviation(deviation);
        let nvram: Vec<u8> = state::field(s, "nvram")?;
        if nvram.len() != self.nvram.len() {
            bail!("invalid CMOS contents in VM state");
        }
        self.nvram.copy_from_slice(&nvram);
        self.flags.store(state::field(s, "flags")?, Ordering::SeqCst);
        self.update_periodic();
        Ok(())
    }

    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        if offset != 1 {
            data[0] = self.index;
            return;
        }
        let secs = self.now();
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        data[0] = match self.index {
            0x00 => self.encode(tod % 60),
            0x02 => self.encode(tod / 60 % 60),
            0x04 => self.encode(tod / 3600),
            0x06 => self.encode(((days + 4).rem_euclid(7) + 1) as u32),
            0x07 => self.encode(day),
            0x08 => self.encode(month),
            0x09 => self.encode((year % 100) as u32),
            0x32 => self.encode((year / 100) as u32),
            REG_A => self.nvram[REG_A as usize] & 0x7F, // update not in progress
            REG_C => self.flags.swap(0, Ordering::SeqCst),
            0x0D => 0x80, // battery ok
            i => self.nvram[(i & 0x7F) as usize],
        };
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        if offset == 0 {
            self.index = data[0] & 0x7F; // bit 7 = NMI disable
            return;
        }
        let v = data[0];
        match self.index {
            0x00 | 0x02 | 0x04 | 0x07 | 0x08 | 0x09 | 0x32 => self.set_time_field(self.index, v),
            0x06 | REG_C | 0x0D => {}
            REG_A => {
                self.nvram[REG_A as usize] = v & 0x7F;
                self.update_periodic();
            }
            REG_B => {
                // 12-hour mode is not supported; keep 24h.
                self.nvram[REG_B as usize] = (v & !B_SET) | B_24H;
                self.update_periodic();
            }
            i => self.nvram[i as usize] = v,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_386), (2025, 10, 25));
        assert_eq!(days_from_civil(2025, 10, 25), 20_386);
        assert_eq!(days_from_civil(2000, 2, 29), civil_days(2000, 2, 29));
    }

    fn civil_days(y: i64, m: u32, d: u32) -> i64 {
        (0..40_000).find(|&n| civil_from_days(n) == (y, m, d)).unwrap()
    }

    #[test]
    fn restored_clock_shows_the_host_time() {
        let restored = |zone: Option<i64>, offset: i64| {
            let mut state = Rtc::new().save_state().unwrap();
            state["offset"] = json!(offset);
            match zone {
                Some(z) => state["zone"] = json!(z),
                None => drop(state.as_object_mut().unwrap().remove("zone")),
            }
            let mut rtc = Rtc::new(); // UTC: zone 0 now
            rtc.restore_state(&state).unwrap();
            rtc.offset
        };
        assert_eq!(restored(Some(0), 0), 0);
        assert_eq!(restored(Some(7200), 7200), 0, "saved in another zone (or in summer)");
        assert_eq!(restored(Some(0), -3 * 3600 - 7), -3 * 3600, "the guest keeps another zone, not its drift");
        assert_eq!(restored(Some(7200), 0), -7200, "a guest with its RTC in UTC although local time is set");
        assert_eq!(restored(Some(0), -400 * 86_400), 0, "an outdated clock written back by the guest");
        assert_eq!(restored(None, 3600), 0, "older state across a daylight saving change");
        assert_eq!(restored(None, 5 * 3600), 5 * 3600);
    }

    #[test]
    fn a_state_with_absurd_clock_values_does_not_overflow() {
        for (offset, zone) in [(i64::MIN, 0), (i64::MAX, i64::MIN), (0, i64::MAX), (-5, i64::MIN)] {
            let mut state = Rtc::new().save_state().unwrap();
            state["offset"] = json!(offset);
            state["zone"] = json!(zone);
            let mut rtc = Rtc::new();
            rtc.restore_state(&state).unwrap();
            for index in [0x00, 0x04, 0x07, 0x09, 0x32] {
                rtc.pio_write(0, &[index]);
                rtc.pio_read(1, &mut [0u8]);
                rtc.pio_write(1, &[0x12]);
            }
        }
    }

    #[test]
    fn guest_can_set_hours() {
        let mut rtc = Rtc::new();
        rtc.pio_write(0, &[0x04]);
        rtc.pio_write(1, &[0x23]); // BCD 23h
        let mut b = [0u8];
        rtc.pio_read(1, &mut b);
        assert_eq!(b[0], 0x23);
    }
}
