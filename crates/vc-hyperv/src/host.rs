//! Controlling a running Hyper-V VM through WMI (`root\virtualization\v2`):
//! state changes, shutdown, thumbnail screenshots, synthetic keyboard and
//! mouse. A [`HyperV`] connection is bound to the thread that created it.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use wmi::{IWbemClassWrapper, Variant, WMIConnection};

pub const NAMESPACE: &str = r"root\virtualization\v2";

/// `Msvm_ComputerSystem.EnabledState` / `RequestStateChange` values.
pub mod state {
    pub const RUNNING: u16 = 2;
    pub const OFF: u16 = 3;
    pub const SHUTTING_DOWN: u16 = 4;
    pub const SAVED: u16 = 6;
    pub const PAUSE: u16 = 9;
    pub const RESET: u16 = 11;
    pub const PAUSED: u16 = 32768;
    pub const SUSPENDED: u16 = 32769;
    pub const STARTING: u16 = 32770;
}

/// Synthetic mouse button indices (`Msvm_SyntheticMouse`).
pub mod button {
    pub const LEFT: i32 = 1;
    pub const RIGHT: i32 = 2;
    pub const MIDDLE: i32 = 3;
}

/// Whether this process may use the Hyper-V WMI provider (administrator or
/// member of "Hyper-V Administrators"); `Err` describes why not.
pub fn check_access() -> Result<()> {
    let con = WMIConnection::with_namespace_path(NAMESPACE)
        .map_err(|e| anyhow::anyhow!("Hyper-V-WMI nicht erreichbar: {e}"))?;
    let mut it = con
        .exec_query("SELECT Name FROM Msvm_VirtualSystemManagementService")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    match it.next() {
        Some(Ok(_)) => Ok(()),
        Some(Err(e)) => bail!("{e}"),
        None => bail!("Hyper-V-Verwaltungsdienst nicht gefunden"),
    }
}

/// Names of the host GPUs that support partitioning.
pub fn partitionable_gpus() -> Result<Vec<String>> {
    let con = WMIConnection::with_namespace_path(NAMESPACE)?;
    let mut names = Vec::new();
    for gpu in con.exec_query("SELECT Name FROM Msvm_PartitionableGpu")? {
        if let Variant::String(name) = gpu?.get_property("Name")? {
            names.push(gpu_display_name(&name));
        }
    }
    Ok(names)
}

/// `\\?\PCI#VEN_8086&DEV_A7A0&...` → the adapter name from Win32_VideoController.
fn gpu_display_name(device_path: &str) -> String {
    let id = device_path
        .split('#')
        .nth(1)
        .and_then(|s| s.get(..21)) // VEN_xxxx&DEV_xxxx
        .unwrap_or_default()
        .to_string();
    WMIConnection::new()
        .ok()
        .and_then(|c| {
            c.exec_query("SELECT Name, PNPDeviceID FROM Win32_VideoController").ok()?.flatten().find_map(|v| {
                let pnp = match v.get_property("PNPDeviceID").ok()? {
                    Variant::String(s) => s,
                    _ => return None,
                };
                match (pnp.contains(&id) && !id.is_empty(), v.get_property("Name").ok()?) {
                    (true, Variant::String(n)) => Some(n),
                    _ => None,
                }
            })
        })
        .unwrap_or_else(|| id.clone())
}

fn wql_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn as_i64(v: &Variant) -> Option<i64> {
    Some(match *v {
        Variant::I1(x) => x as i64,
        Variant::I2(x) => x as i64,
        Variant::I4(x) => x as i64,
        Variant::I8(x) => x,
        Variant::UI1(x) => x as i64,
        Variant::UI2(x) => x as i64,
        Variant::UI4(x) => x as i64,
        Variant::UI8(x) => x as i64,
        _ => return None,
    })
}

pub struct HyperV {
    con: WMIConnection,
    /// VM GUID (`Msvm_ComputerSystem.Name`)
    id: String,
    /// Object paths by query (they stay valid while the VM exists).
    paths: RefCell<HashMap<String, String>>,
    resolution: Cell<Option<(Instant, (u32, u32))>>,
}

impl HyperV {
    pub fn connect(vm_id: &str) -> Result<Self> {
        let con = WMIConnection::with_namespace_path(NAMESPACE).context("Hyper-V-WMI verbinden")?;
        Ok(HyperV {
            con,
            id: vm_id.to_string(),
            paths: RefCell::default(),
            resolution: Cell::new(None),
        })
    }

    /// Object path of the first result of `wql`, cached.
    fn path_of(&self, wql: &str) -> Result<String> {
        if let Some(p) = self.paths.borrow().get(wql) {
            return Ok(p.clone());
        }
        let p = self.query_one(wql)?.path()?;
        self.paths.borrow_mut().insert(wql.to_string(), p.clone());
        Ok(p)
    }

    fn query_one(&self, wql: &str) -> Result<IWbemClassWrapper> {
        self.con
            .exec_query(wql)?
            .next()
            .with_context(|| format!("nicht gefunden: {wql}"))?
            .map_err(Into::into)
    }

    fn system(&self) -> Result<IWbemClassWrapper> {
        self.query_one(&format!("SELECT * FROM Msvm_ComputerSystem WHERE Name='{}'", wql_str(&self.id)))
    }

    /// Calls a WMI method; `ReturnValue` 0 (done) and 4096 (job started) count as success.
    fn call(&self, path: &str, class: &str, method: &str, params: &[(&str, Variant)]) -> Result<Option<IWbemClassWrapper>> {
        let input = match self.con.get_object(class)?.get_method(method)? {
            Some(sig) => {
                let inst = sig.spawn_instance()?;
                for (name, value) in params {
                    inst.put_property(name, value.clone())?;
                }
                Some(inst)
            }
            None => None,
        };
        let out = self.con.exec_method(path, method, input.as_ref())?;
        if let Some(o) = &out {
            if let Ok(rv) = o.get_property("ReturnValue") {
                match as_i64(&rv) {
                    Some(0) | Some(4096) | None => {}
                    Some(code) => bail!("{class}.{method} fehlgeschlagen (Code {code})"),
                }
            }
        }
        Ok(out)
    }

    /// `EnabledState` of the VM.
    pub fn state(&self) -> Result<u16> {
        let v = self.system()?.get_property("EnabledState")?;
        Ok(as_i64(&v).unwrap_or(0) as u16)
    }

    pub fn request_state(&self, requested: u16) -> Result<()> {
        let path = self.path_of(&format!("SELECT * FROM Msvm_ComputerSystem WHERE Name='{}'", wql_str(&self.id)))?;
        self.call(&path, "Msvm_ComputerSystem", "RequestStateChange", &[("RequestedState", Variant::I4(requested as i32))])
            .map(drop)
    }

    /// Graceful shutdown through the guest's shutdown integration service.
    pub fn shutdown(&self) -> Result<()> {
        let comp = self
            .query_one(&format!("SELECT * FROM Msvm_ShutdownComponent WHERE SystemName='{}'", wql_str(&self.id)))
            .context("Herunterfahren-Dienst im Gast nicht verfügbar (Integrationsdienste?)")?;
        self.call(
            &comp.path()?,
            "Msvm_ShutdownComponent",
            "InitiateShutdown",
            &[("Force", Variant::Bool(false)), ("Reason", Variant::String("VirtualCraft".into()))],
        )
        .map(drop)
    }

    /// Current guest display resolution (re-read at most once per second).
    pub fn resolution(&self) -> Option<(u32, u32)> {
        if let Some((at, res)) = self.resolution.get() {
            if at.elapsed() < Duration::from_secs(1) {
                return Some(res);
            }
        }
        let head = self
            .query_one(&format!("SELECT * FROM Msvm_VideoHead WHERE SystemName='{}'", wql_str(&self.id)))
            .ok()?;
        let w = as_i64(&head.get_property("CurrentHorizontalResolution").ok()?)? as u32;
        let h = as_i64(&head.get_property("CurrentVerticalResolution").ok()?)? as u32;
        let res = (w > 0 && h > 0).then_some((w, h))?;
        self.resolution.set(Some((Instant::now(), res)));
        Some(res)
    }

    /// Screenshot as RGBA (Hyper-V delivers RGB565).
    pub fn thumbnail(&self, width: u32, height: u32) -> Result<Vec<u8>> {
        let svc = self.path_of("SELECT * FROM Msvm_VirtualSystemManagementService")?;
        let settings = self.path_of(&format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{}' \
             AND VirtualSystemType='Microsoft:Hyper-V:System:Realized'",
            wql_str(&self.id)
        ))?;
        let out = self
            .call(
                &svc,
                "Msvm_VirtualSystemManagementService",
                "GetVirtualSystemThumbnailImage",
                &[
                    ("TargetSystem", Variant::String(settings)),
                    ("WidthPixels", Variant::I4(width as i32)),
                    ("HeightPixels", Variant::I4(height as i32)),
                ],
            )?
            .context("kein Bild")?;
        let Variant::Array(data) = out.get_property("ImageData")? else { bail!("kein Bild") };
        let bytes: Vec<u8> = data.iter().map(|v| as_i64(v).unwrap_or(0) as u8).collect();
        Ok(rgb565_to_rgba(&bytes, (width * height) as usize))
    }

    fn device(&self, class: &str) -> Result<String> {
        self.path_of(&format!("SELECT * FROM {class} WHERE SystemName='{}'", wql_str(&self.id)))
    }

    /// Sends PC/AT scancodes (set 1, make and break codes).
    pub fn scancodes(&self, codes: &[u8]) -> Result<()> {
        let path = self.device("Msvm_Keyboard")?;
        let array = Variant::Array(codes.iter().map(|&c| Variant::UI1(c)).collect());
        self.call(&path, "Msvm_Keyboard", "TypeScancodes", &[("Scancodes", array)]).map(drop)
    }

    pub fn ctrl_alt_del(&self) -> Result<()> {
        let path = self.device("Msvm_Keyboard")?;
        self.call(&path, "Msvm_Keyboard", "TypeCtrlAltDel", &[]).map(drop)
    }

    /// Moves the synthetic mouse to a guest pixel position.
    pub fn mouse_position(&self, x: i32, y: i32) -> Result<()> {
        let path = self.device("Msvm_SyntheticMouse")?;
        self.call(
            &path,
            "Msvm_SyntheticMouse",
            "SetAbsolutePosition",
            &[("horizontalPosition", Variant::I4(x)), ("verticalPosition", Variant::I4(y))],
        )
        .map(drop)
    }

    pub fn mouse_button(&self, index: i32, pressed: bool) -> Result<()> {
        let path = self.device("Msvm_SyntheticMouse")?;
        self.call(
            &path,
            "Msvm_SyntheticMouse",
            "SetButtonState",
            &[("buttonIndex", Variant::I4(index)), ("isPressed", Variant::Bool(pressed))],
        )
        .map(drop)
    }

    /// Wheel: positive values scroll up.
    pub fn mouse_wheel(&self, steps: i32) -> Result<()> {
        let path = self.device("Msvm_SyntheticMouse")?;
        self.call(&path, "Msvm_SyntheticMouse", "SetScrollPosition", &[("scrollValue", Variant::I4(steps * 120))])
            .map(drop)
    }
}

/// Converts little-endian RGB565 pixels to RGBA.
pub fn rgb565_to_rgba(data: &[u8], pixels: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(pixels * 4);
    for px in data.chunks_exact(2).take(pixels) {
        let v = u16::from_le_bytes([px[0], px[1]]);
        let r = ((v >> 11) & 0x1F) as u8;
        let g = ((v >> 5) & 0x3F) as u8;
        let b = (v & 0x1F) as u8;
        out.extend_from_slice(&[(r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2), 0xFF]);
    }
    out.resize(pixels * 4, 0);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn rgb565() {
        // pure red, green, blue, white
        let px = [0x00, 0xF8, 0xE0, 0x07, 0x1F, 0x00, 0xFF, 0xFF];
        let rgba = super::rgb565_to_rgba(&px, 4);
        assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&rgba[4..8], &[0, 255, 0, 255]);
        assert_eq!(&rgba[8..12], &[0, 0, 255, 255]);
        assert_eq!(&rgba[12..16], &[255, 255, 255, 255]);
    }
}
