//! MC146818 CMOS real time clock (read-only wall clock in UTC).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::bus::PioDevice;

pub const RTC_PORT: u16 = 0x70;

pub struct Rtc {
    index: u8,
    nvram: [u8; 128],
}

impl Rtc {
    pub fn new() -> Self {
        Rtc {
            index: 0,
            nvram: [0; 128],
        }
    }
}

impl Rtc {
    /// RTC whose CMOS also reports the memory size (read by firmware).
    pub fn with_memory(low_end: u64, high_size: u64) -> Self {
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
        rtc
    }
}

impl Default for Rtc {
    fn default() -> Self {
        Self::new()
    }
}

fn bcd(v: u32) -> u8 {
    (((v / 10) << 4) | (v % 10)) as u8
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

impl PioDevice for Rtc {
    fn pio_read(&mut self, offset: u16, data: &mut [u8]) {
        data.fill(0);
        if offset != 1 {
            data[0] = self.index;
            return;
        }
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as i64;
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        data[0] = match self.index {
            0x00 => bcd(tod % 60),
            0x02 => bcd(tod / 60 % 60),
            0x04 => bcd(tod / 3600),
            0x06 => bcd(((days + 4).rem_euclid(7) + 1) as u32),
            0x07 => bcd(day),
            0x08 => bcd(month),
            0x09 => bcd((year % 100) as u32),
            0x32 => bcd((year / 100) as u32),
            0x0A => 0x26,       // 32.768 kHz, update not in progress
            0x0B => 0x02,       // 24h mode, BCD
            0x0C => 0x00,
            0x0D => 0x80,       // battery ok
            i => self.nvram[(i & 0x7F) as usize],
        };
    }

    fn pio_write(&mut self, offset: u16, data: &[u8]) {
        if offset == 0 {
            self.index = data[0] & 0x7F; // bit 7 = NMI disable
        } else if self.index >= 0x0E {
            self.nvram[self.index as usize] = data[0];
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn civil() {
        assert_eq!(super::civil_from_days(0), (1970, 1, 1));
        assert_eq!(super::civil_from_days(20_386), (2025, 10, 25));
    }
}
