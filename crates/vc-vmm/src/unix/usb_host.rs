//! USB passthrough on hosts without a backend yet (Linux: usbfs is the
//! planned route). The emulated xHCI controller and its devices still work.

use anyhow::{bail, Result};
use serde_json::json;

use crate::vm::Vm;

const UNSUPPORTED: &str = "USB passthrough is only available on Windows hosts so far";

/// `vc-usb-list`.
pub fn list_json(_vm: &Vm) -> serde_json::Value {
    json!({ "devices": [], "error": UNSUPPORTED })
}

/// `vc-usb-attach`.
pub fn attach_matching(_vm: &Vm, _vendor: u16, _product: u16, _serial: Option<&str>) -> Result<usize> {
    bail!(UNSUPPORTED)
}

/// `vc-usb-detach`.
pub fn detach_matching(_vm: &Vm, vendor: u16, product: u16, _serial: Option<&str>) -> Result<()> {
    bail!("USB device {vendor:04x}:{product:04x} is not attached")
}

/// Auto-attach finds nothing to attach.
pub fn auto_attach_pass(_vm: &Vm, _filters: &[vc_core::config::UsbFilter], _failed: &mut std::collections::HashSet<String>) -> Result<()> {
    Ok(())
}
