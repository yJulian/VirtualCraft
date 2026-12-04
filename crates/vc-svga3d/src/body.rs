//! Bounds-checked access to command bodies and the command error type.
//!
//! Every field a command handler reads goes through [`Body`], so a short or
//! malformed command from the guest turns into an error instead of a panic
//! or an out-of-bounds read.

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum CmdError {
    /// The body is shorter than the command's structure.
    Truncated { id: u32, need: usize, have: usize },
    /// The command refers to an object that does not exist.
    NoObject { what: &'static str, id: u32 },
    /// A field has a value the device does not accept.
    Invalid(&'static str),
    /// Guest memory access outside RAM or beyond a MOB.
    Memory,
    /// A DX command outside a DX context.
    NoContext,
    /// The host renderer failed.
    Host(String),
}

impl fmt::Display for CmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmdError::Truncated { id, need, have } => write!(f, "command {id}: body has {have} bytes, needs {need}"),
            CmdError::NoObject { what, id } => write!(f, "unknown {what} {id}"),
            CmdError::Invalid(what) => write!(f, "invalid {what}"),
            CmdError::Memory => write!(f, "guest memory access out of range"),
            CmdError::NoContext => write!(f, "DX command without a DX context"),
            CmdError::Host(e) => write!(f, "host renderer: {e}"),
        }
    }
}

impl std::error::Error for CmdError {}

pub type CmdResult<T = ()> = Result<T, CmdError>;

/// The body of one command (without the `id`/`size` header).
#[derive(Clone, Copy)]
pub struct Body<'a> {
    id: u32,
    data: &'a [u8],
}

impl<'a> Body<'a> {
    pub fn new(id: u32, data: &'a [u8]) -> Self {
        Body { id, data }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn bytes(&self, off: usize, len: usize) -> CmdResult<&'a [u8]> {
        let end = off.checked_add(len).ok_or(CmdError::Invalid("command offset"))?;
        self.data.get(off..end).ok_or(CmdError::Truncated { id: self.id, need: end, have: self.data.len() })
    }

    /// Everything from `off` to the end.
    pub fn rest(&self, off: usize) -> CmdResult<&'a [u8]> {
        self.bytes(off, self.data.len().saturating_sub(off))
    }

    /// Requires at least `len` bytes.
    pub fn need(&self, len: usize) -> CmdResult {
        self.bytes(0, len).map(|_| ())
    }

    pub fn u8(&self, off: usize) -> CmdResult<u8> {
        Ok(self.bytes(off, 1)?[0])
    }

    pub fn u16(&self, off: usize) -> CmdResult<u16> {
        Ok(u16::from_le_bytes(self.bytes(off, 2)?.try_into().unwrap()))
    }

    pub fn u32(&self, off: usize) -> CmdResult<u32> {
        Ok(u32::from_le_bytes(self.bytes(off, 4)?.try_into().unwrap()))
    }

    pub fn i32(&self, off: usize) -> CmdResult<i32> {
        Ok(self.u32(off)? as i32)
    }

    pub fn u64(&self, off: usize) -> CmdResult<u64> {
        Ok(u64::from_le_bytes(self.bytes(off, 8)?.try_into().unwrap()))
    }

    pub fn f32(&self, off: usize) -> CmdResult<f32> {
        Ok(f32::from_bits(self.u32(off)?))
    }

    pub fn f32x4(&self, off: usize) -> CmdResult<[f32; 4]> {
        Ok([self.f32(off)?, self.f32(off + 4)?, self.f32(off + 8)?, self.f32(off + 12)?])
    }

    /// The complete records of `size` bytes from `off` to the end of the body.
    pub fn records(&self, off: usize, size: usize) -> CmdResult<impl Iterator<Item = Body<'a>> + 'a> {
        let rest = self.rest(off)?;
        let id = self.id;
        Ok(rest.chunks_exact(size).map(move |c| Body::new(id, c)))
    }
}

/// Little-endian 32-bit words to bytes (FIFO commands arrive as words).
pub fn words_to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let data = [1, 0, 0, 0, 2, 0];
        let b = Body::new(1000, &data);
        assert_eq!(b.u32(0), Ok(1));
        assert_eq!(b.u16(4), Ok(2));
        assert_eq!(b.u32(4), Err(CmdError::Truncated { id: 1000, need: 8, have: 6 }));
        assert!(b.u32(usize::MAX).is_err());
        assert_eq!(b.records(0, 2).unwrap().count(), 3);
    }
}
