//! VirtualCraft core library.
//!
//! Contains everything that is independent of a concrete hypervisor:
//! the VM configuration model, the on-disk bundle layout (`*.vcvm`),
//! the portable package format (`*.vcraft`), the VM library, the
//! [`backend::Backend`] trait and the shared process/monitor control in
//! [`runtime`].

pub mod assoc;
pub mod autosnap;
pub mod autostart;
pub mod base64;
pub mod backend;
pub mod bundle;
pub mod catalog;
pub mod cloudimg;
pub mod clone;
pub mod config;
pub mod control;
pub mod disktools;
pub mod framebuffer;
pub mod guestcrash;
pub mod imagelist;
pub mod iso9660;
pub mod library;
pub mod lock;
pub mod package;
pub mod private;
pub mod process;
pub mod monitor;
pub mod runtime;
pub mod snapshot;
pub mod stats;
pub mod template;

pub mod tpmkey;
pub mod unattend;
pub mod units;
mod util;

pub use backend::{
    AcceleratorStatus, Backend, BackendInfo, ConsoleConnection, DisplaySession, Frame, InputEvent,
    MouseButton, RuntimeSummary, VmState,
};
pub use bundle::VmBundle;
pub use framebuffer::{CursorState, FrameUpdate, GpuFrame, Rect};
pub use config::*;
pub use library::{Library, LibraryEntry};
pub use util::sanitize_file_name;
/// IDs of VMs and snapshots.
pub use uuid::Uuid;

/// Version of the VirtualCraft suite.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
