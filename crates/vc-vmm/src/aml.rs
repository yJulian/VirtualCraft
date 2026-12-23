//! Tiny ACPI Machine Language (AML) encoder for the DSDT.

fn pkg_length(content_len: usize) -> Vec<u8> {
    for n in 1..=4usize {
        let total = content_len + n;
        let fits = match n {
            1 => total <= 0x3F,
            2 => total <= 0xFFF,
            3 => total <= 0xF_FFFF,
            _ => total <= 0xFFF_FFFF,
        };
        if fits {
            if n == 1 {
                return vec![total as u8];
            }
            let mut v = vec![(((n - 1) << 6) | (total & 0x0F)) as u8];
            for i in 1..n {
                v.push((total >> (4 + (i - 1) * 8)) as u8);
            }
            return v;
        }
    }
    panic!("AML object too large");
}

fn with_pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = op.to_vec();
    v.extend(pkg_length(body.len()));
    v.extend_from_slice(body);
    v
}

/// NameSeg (exactly four characters, padded with `_`).
fn name_seg(name: &str) -> [u8; 4] {
    let mut s = [b'_'; 4];
    for (i, b) in name.bytes().take(4).enumerate() {
        s[i] = b;
    }
    s
}

pub fn integer(v: u64) -> Vec<u8> {
    match v {
        0 => vec![0x00],
        1 => vec![0x01],
        v if v <= 0xFF => vec![0x0A, v as u8],
        v if v <= 0xFFFF => {
            let mut b = vec![0x0B];
            b.extend_from_slice(&(v as u16).to_le_bytes());
            b
        }
        v if v <= 0xFFFF_FFFF => {
            let mut b = vec![0x0C];
            b.extend_from_slice(&(v as u32).to_le_bytes());
            b
        }
        v => {
            let mut b = vec![0x0E];
            b.extend_from_slice(&v.to_le_bytes());
            b
        }
    }
}

/// String constant.
pub fn string(s: &str) -> Vec<u8> {
    let mut v = vec![0x0D];
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// Compressed EISA id, e.g. `PNP0A03`.
pub fn eisa_id(id: &str) -> Vec<u8> {
    let b = id.as_bytes();
    let c = |i: usize| (b[i] - 0x40) as u16;
    let vendor = (c(0) << 10) | (c(1) << 5) | c(2);
    let product = u16::from_str_radix(&id[3..7], 16).unwrap_or(0);
    let mut v = vec![0x0C];
    v.extend_from_slice(&vendor.to_be_bytes());
    v.extend_from_slice(&product.to_be_bytes());
    v
}

/// `Name (NAME, <data>)`
pub fn name(n: &str, data: Vec<u8>) -> Vec<u8> {
    let mut v = vec![0x08];
    v.extend_from_slice(&name_seg(n));
    v.extend(data);
    v
}

/// `Package () { elements }`
pub fn package(elements: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![elements.len() as u8];
    for e in elements {
        body.extend_from_slice(e);
    }
    with_pkg(&[0x12], &body)
}

pub fn buffer(bytes: &[u8]) -> Vec<u8> {
    let mut body = integer(bytes.len() as u64);
    body.extend_from_slice(bytes);
    with_pkg(&[0x11], &body)
}

/// `Device (NAME) { body }`
pub fn device(n: &str, body: &[u8]) -> Vec<u8> {
    let mut b = name_seg(n).to_vec();
    b.extend_from_slice(body);
    with_pkg(&[0x5B, 0x82], &b)
}

/// `Scope (\NAME) { body }`
pub fn scope_root(n: &str, body: &[u8]) -> Vec<u8> {
    let mut b = vec![b'\\'];
    b.extend_from_slice(&name_seg(n));
    b.extend_from_slice(body);
    with_pkg(&[0x10], &b)
}

/// Resource template builder (`ResourceTemplate () { ... }` as a buffer).
#[derive(Default)]
pub struct Resources(Vec<u8>);

impl Resources {
    pub fn bus_numbers(mut self, min: u16, max: u16) -> Self {
        self.0.extend_from_slice(&[0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00]);
        for v in [0, min, max, 0, max - min + 1] {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    pub fn io_fixed(mut self, base: u16, len: u8) -> Self {
        self.0.extend_from_slice(&[0x47, 0x01]);
        self.0.extend_from_slice(&base.to_le_bytes());
        self.0.extend_from_slice(&base.to_le_bytes());
        self.0.extend_from_slice(&[0x01, len]);
        self
    }

    /// `IRQNoFlags () { irq }` (ISA: edge triggered, active high).
    pub fn irq(mut self, irq: u8) -> Self {
        self.0.push(0x22);
        self.0.extend_from_slice(&(1u16 << irq).to_le_bytes());
        self
    }

    pub fn io_window(mut self, min: u16, max: u16) -> Self {
        self.0.extend_from_slice(&[0x88, 0x0D, 0x00, 0x01, 0x0C, 0x03]);
        for v in [0, min, max, 0, max - min + 1] {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    pub fn mem32_window(mut self, min: u32, max: u32) -> Self {
        // read/write, cacheable
        self.0.extend_from_slice(&[0x87, 0x17, 0x00, 0x00, 0x0C, 0x03]);
        for v in [0, min, max, 0, max - min + 1] {
            self.0.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    /// `Memory32Fixed (ReadWrite, base, len)`
    pub fn mem32_fixed(mut self, base: u32, len: u32) -> Self {
        self.0.extend_from_slice(&[0x86, 0x09, 0x00, 0x01]);
        self.0.extend_from_slice(&base.to_le_bytes());
        self.0.extend_from_slice(&len.to_le_bytes());
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0x79, 0x00]);
        buffer(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        assert_eq!(eisa_id("PNP0A03"), vec![0x0C, 0x41, 0xD0, 0x0A, 0x03]);
        assert_eq!(pkg_length(10), vec![11]);
        // 100 + 2 = 102 = 0x66 -> 0x46, 0x06
        assert_eq!(pkg_length(100), vec![0x46, 0x06]);
        assert_eq!(integer(0x1234), vec![0x0B, 0x34, 0x12]);
    }
}
