//! SVGA3D for the VirtualCraft VMM: the guest-backed objects and DX
//! contexts of the VMware SVGA II adapter, executed by a host renderer
//! (Direct3D 11 on Windows).
//!
//! The crate is hypervisor independent: the VMM hands it command bodies
//! and access to guest memory ([`GuestMem`]). Every guest-supplied value is
//! checked before use ([`body::Body`]); malformed commands are reported as
//! [`CmdError`] so the device can flag them to the guest.
//!
//! Layouts and constants follow VMware's MIT-licensed `svga3d_*.h` headers.

pub mod body;
pub mod devcaps;
mod device;
pub mod dx;
pub mod dxbc;
pub mod format;
pub mod mem;
pub mod mob;
pub mod proto;
pub mod renderer;
pub mod surface;

#[cfg(windows)]
pub mod d3d11;

pub use body::{CmdError, CmdResult};
pub use device::{Damage, Svga3d, Target, TargetKey};
pub use mem::GuestMem;
pub use renderer::{Renderer, SharedTexture};

/// Creates the host renderer of this platform.
pub fn create_renderer() -> Result<Box<dyn Renderer>, String> {
    #[cfg(windows)]
    {
        Ok(Box::new(d3d11::D3d11Renderer::new()?))
    }
    #[cfg(not(windows))]
    {
        Err("no 3D renderer on this platform".into())
    }
}
