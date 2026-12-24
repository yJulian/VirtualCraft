//! A seeded random generator and the mutations applied to corpus inputs.

/// splitmix64: tiny, fast, good enough, and the same on every platform.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

/// Values that sit on the edge of sizes, counts and indices.
const INTERESTING: [u64; 22] = [
    0, 1, 2, 3, 4, 7, 8, 0x0F, 0x10, 0x1F, 0x20, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x1_0000,
    0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF,
];

pub fn random_input(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len.min(256) + 1);
    (0..len).map(|_| rng.next() as u8).collect()
}

/// Applies one to a few mutations; `other` is a second corpus entry to splice from.
pub fn mutate(rng: &mut Rng, data: &mut Vec<u8>, other: &[u8], max_len: usize) {
    for _ in 0..1 + rng.below(4) {
        if data.is_empty() {
            data.extend((0..1 + rng.below(16)).map(|_| rng.next() as u8));
            continue;
        }
        let at = rng.below(data.len());
        match rng.below(11) {
            0 => data[at] ^= 1 << rng.below(8),
            1 => data[at] = rng.next() as u8,
            2 => {
                let v = INTERESTING[rng.below(INTERESTING.len())];
                let n = [1, 2, 4, 8][rng.below(4)].min(data.len() - at);
                data[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
            }
            3 => {
                let n = [2, 4].map(|n: usize| n.min(data.len() - at))[rng.below(2)];
                let mut b = [0u8; 8];
                b[..n].copy_from_slice(&data[at..at + n]);
                let d = rng.below(35) as i64 - 17;
                let v = (u64::from_le_bytes(b) as i64).wrapping_add(d) as u64;
                data[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
            }
            4 => {
                let n = 1 + rng.below(16);
                let bytes: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                data.splice(at..at, bytes);
            }
            5 => {
                let n = (1 + rng.below(16)).min(data.len() - at);
                data.drain(at..at + n);
            }
            6 => {
                let n = (1 + rng.below(32)).min(data.len() - at);
                let chunk = data[at..at + n].to_vec();
                data.splice(at..at, chunk);
            }
            7 if !other.is_empty() => {
                let from = rng.below(other.len());
                let n = (1 + rng.below(32)).min(other.len() - from);
                data.splice(at..at, other[from..from + n].iter().copied());
            }
            8 => {
                let n = (1 + rng.below(16)).min(data.len() - at);
                let b = rng.next() as u8;
                data[at..at + n].fill(b);
            }
            9 => data.truncate(at + 1),
            _ => data[at] = data[at].wrapping_add(rng.below(5) as u8).wrapping_sub(2),
        }
    }
    data.truncate(max_len);
}
