//! TPM 2.0 response codes (Part 2, 6.6).

pub type Rc = u32;

pub const SUCCESS: Rc = 0x000;
pub const BAD_TAG: Rc = 0x01E;

// Format-zero errors (version 1).
pub const INITIALIZE: Rc = 0x100;
pub const LOCALITY: Rc = 0x107;
pub const AUTH_MISSING: Rc = 0x125;
pub const AUTH_UNAVAILABLE: Rc = 0x12F;
pub const COMMAND_SIZE: Rc = 0x142;
pub const COMMAND_CODE: Rc = 0x143;
pub const AUTHSIZE: Rc = 0x144;

// Format-one errors: combined with a parameter, handle or session number.
pub const ATTRIBUTES: Rc = 0x082;
pub const HASH: Rc = 0x083;
pub const VALUE: Rc = 0x084;
pub const HIERARCHY: Rc = 0x085;
pub const HANDLE: Rc = 0x08B;
pub const AUTH_FAIL: Rc = 0x08E;
pub const SIZE: Rc = 0x095;
pub const SYMMETRIC: Rc = 0x096;
pub const INSUFFICIENT: Rc = 0x09A;
pub const INTEGRITY: Rc = 0x09F;
pub const CURVE: Rc = 0x0A6;
pub const ECC_POINT: Rc = 0x0A7;

// Warnings
pub const OBJECT_MEMORY: Rc = 0x902;
pub const SESSION_MEMORY: Rc = 0x903;

/// Error caused by parameter `n` (1-based).
pub fn param(rc: Rc, n: u32) -> Rc {
    rc | 0x040 | ((n & 0xF) << 8)
}

/// Error caused by handle `n` (1-based).
pub fn handle(rc: Rc, n: u32) -> Rc {
    rc | ((n & 0x7) << 8)
}

/// Error caused by session `n` (1-based).
pub fn session(rc: Rc, n: u32) -> Rc {
    rc | 0x800 | ((n & 0x7) << 8)
}
