//! The hypervisor backend abstraction.
//!
//! Every backend runs a VM as a separate host process that outlives the GUI
//! or CLI that started it. The process exposes
//!
//! * a JSON monitor ([`crate::monitor`], two TCP ports: one for short-lived
//!   control connections, one for a long-lived display session),
//! * the guest's serial console on a TCP port.
//!
//! Backends therefore only differ in *how they launch* that process;
//! controlling a running VM is shared code in [`crate::runtime`].

use anyhow::Result;

use crate::bundle::VmBundle;
use crate::config::BackendKind;

/// Lifecycle state of a VM as seen by VirtualCraft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmState {
    Stopped,
    Starting,
    Running,
    Paused,
    /// The guest crashed or the monitor reported an error state.
    Error(String),
    /// Process alive but not answering.
    Unknown(String),
}

impl VmState {
    pub fn label(&self) -> String {
        match self {
            VmState::Stopped => "Powered off".into(),
            VmState::Starting => "Starting …".into(),
            VmState::Running => "Running".into(),
            VmState::Paused => "Paused".into(),
            VmState::Error(e) => format!("Error: {e}"),
            VmState::Unknown(e) => format!("Unknown ({e})"),
        }
    }

    /// True while a backend process exists.
    pub fn is_active(&self) -> bool {
        !matches!(self, VmState::Stopped)
    }
}

/// Availability of one acceleration technology on this host.
#[derive(Debug, Clone)]
pub struct AcceleratorStatus {
    pub name: String,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct BackendInfo {
    pub kind: BackendKind,
    pub name: String,
    pub version: Option<String>,
    /// Whether VMs can be started with this backend at all.
    pub ready: bool,
    pub detail: String,
    pub accelerators: Vec<AcceleratorStatus>,
}

/// A captured display frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
}

impl MouseButton {
    pub fn wire_name(self) -> &'static str {
        match self {
            MouseButton::Left => "left",
            MouseButton::Middle => "middle",
            MouseButton::Right => "right",
            MouseButton::WheelUp => "wheel-up",
            MouseButton::WheelDown => "wheel-down",
        }
    }
}

/// Input for the guest display. Keys use "qcode" names (`a`, `ret`,
/// `shift`, `ctrl`, `f1`, ...), which name physical key positions.
#[derive(Debug, Clone, PartialEq)]
pub enum InputEvent {
    Key { qcode: String, down: bool },
    /// Absolute pointer position, normalized to 0.0..=1.0.
    MouseMove { x: f32, y: f32 },
    MouseButton { button: MouseButton, down: bool },
}

/// A long-lived connection for display preview and input.
pub trait DisplaySession: Send {
    fn frame(&mut self) -> Result<Frame>;
    /// Waits up to `timeout` for the picture to change and returns the
    /// changed region (the whole picture on the first call).
    fn update(&mut self, timeout: std::time::Duration) -> Result<Option<crate::framebuffer::FrameUpdate>>;
    /// Asks the guest to adopt this display resolution (best effort: needs
    /// a guest component such as open-vm-tools on a VMware SVGA adapter).
    fn request_resolution(&mut self, _width: u32, _height: u32) -> Result<()> {
        Ok(())
    }
    fn send_input(&mut self, events: &[InputEvent]) -> Result<()>;
    /// Tells the VM whether this viewer can show frames as shared GPU
    /// textures ([`crate::framebuffer::GpuFrame`]).
    fn set_gpu_capable(&mut self, _capable: bool) {}
    /// Tells the VM that this viewer draws the hardware cursor itself (so
    /// it is left out of the picture and published with [`Self::cursor`]).
    fn set_draws_cursor(&mut self, _draws: bool) {}
    /// The hardware cursor (with GPU frames or `set_draws_cursor`), if it changed.
    fn cursor(&mut self) -> Option<crate::framebuffer::CursorState> {
        None
    }
    /// How many monitors the VM has (each has its own session, see
    /// `runtime::open_display_screen`).
    fn screens(&self) -> usize {
        1
    }
}

/// Bidirectional serial console stream.
pub type ConsoleConnection = std::net::TcpStream;

/// Information about a running VM process.
#[derive(Debug, Clone)]
pub struct RuntimeSummary {
    pub backend: BackendKind,
    pub pid: u32,
    pub accelerator: String,
    pub started: chrono::DateTime<chrono::Utc>,
    pub serial: String,
    /// The serial console takes every program, not only VirtualCraft's own.
    pub serial_open: bool,
    pub vnc: Option<String>,
}

/// A hypervisor backend.
pub trait Backend: Send + Sync {
    fn kind(&self) -> BackendKind;

    fn info(&self) -> BackendInfo;

    /// Reasons why this backend cannot run the given VM (empty = ok).
    fn check(&self, vm: &VmBundle) -> Vec<String>;

    /// Launches the VM process and waits until its monitor is reachable.
    /// `tpm_key` is the key of an encrypted TPM state (native VMM only, from
    /// [`crate::tpmkey::key_for_start`]).
    fn start(&self, vm: &VmBundle, tpm_key: Option<&crate::tpmkey::StateKey>) -> Result<()>;
}
