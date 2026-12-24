//! Connects the VNC server ([`crate::vnc`]) to the running VM of the VMM
//! process: picture, keyboard, pointer and clipboard.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use vc_core::VmBundle;

use crate::vm::Vm;
use crate::vmm::CurrentVm;
use crate::vnc::{self, CursorImage, Frame, VncHost, VncOptions};
use crate::keymap;

struct Host {
    current: CurrentVm,
    /// Last pointer position in guest pixels, for the PS/2 fallback.
    ps2: Mutex<(f64, f64)>,
    /// Clipboard serial of the guest's latest text: the serial also grows for
    /// images, which VNC can't carry, and then the old text must not be resent.
    text_serial: Mutex<u64>,
}

impl Host {
    fn vm(&self) -> Option<Arc<Vm>> {
        self.current.lock().unwrap().clone()
    }
}

impl VncHost for Host {
    fn frame(&self) -> Option<Frame> {
        // The cursor goes along as a shape, the server draws it where a client wants that.
        // With several monitors VNC shows the first one (as with VMware's VNC server).
        let vm = self.vm()?;
        let (width, height, rgba) = vm.framebuffer_rgba_with_cursor(false)?;
        let cursor = vm.cursor_state(0).map(|c| CursorImage {
            visible: c.visible,
            x: c.x,
            y: c.y,
            width: c.width,
            height: c.height,
            hot_x: c.hot_x,
            hot_y: c.hot_y,
            serial: c.serial,
            rgba: c.rgba,
        });
        Some(Frame { width, height, rgba, cursor })
    }

    fn key(&self, qcode: &str, down: bool) {
        if let (Some(vm), Some(bytes)) = (self.vm(), keymap::encode(qcode, down)) {
            vm.send_scancodes(&bytes);
        }
    }

    fn pointer(&self, x: f64, y: f64, buttons: u8, wheel: i32) {
        let Some(vm) = self.vm() else { return };
        // VNC shows the first monitor; the pointer devices span all of them.
        let (x, y, (w, h)) = vm.desktop_pointer(0, x, y);
        // The USB tablet places the pointer exactly; the PS/2 mouse is the
        // fallback until the guest has a USB stack running.
        if vm.tablet_active() {
            vm.send_tablet(x, y, wheel, buttons);
        } else {
            let mut last = self.ps2.lock().unwrap();
            let (tx, ty) = (x * w as f64, y * h as f64);
            let (dx, dy) = ((tx - last.0).round() as i32, (ty - last.1).round() as i32);
            *last = (tx, ty);
            vm.send_mouse(dx, dy, -wheel, buttons);
        }
    }

    fn clipboard(&self, text: &str) {
        if let Some(vm) = self.vm() {
            vm.clipboard_set(text);
        }
    }

    fn resize(&self, width: u32, height: u32) -> bool {
        self.vm().is_some_and(|vm| vm.request_resolution(width, height))
    }

    fn clipboard_serial(&self) -> u64 {
        let Some(vm) = self.vm() else { return 0 };
        let serial = vm.clipboard_serial();
        let mut text_serial = self.text_serial.lock().unwrap();
        if !vm.clipboard_image_latest() {
            *text_serial = serial;
        }
        *text_serial
    }

    fn clipboard_text(&self) -> String {
        self.vm().map(|vm| vm.clipboard_get().1).unwrap_or_default()
    }
}

/// Starts the VNC server for this VM on `port`, as configured in `[vnc]`.
pub(crate) fn start(current: CurrentVm, bundle: &VmBundle, port: u16) -> Result<()> {
    let cfg = &bundle.config.vnc;
    if let Some(problem) = cfg.problem() {
        anyhow::bail!("{problem}");
    }
    let addr = cfg.listen_addr();
    let listener = TcpListener::bind((addr, port)).with_context(|| format!("bind VNC port {addr}:{port}"))?;
    let password = (!cfg.password.is_empty()).then(|| cfg.password.clone());
    let auth = if password.is_some() { "password" } else { "no password, loopback only" };
    vnc::serve(
        listener,
        Arc::new(Host { current, ps2: Mutex::new((0.0, 0.0)), text_serial: Mutex::new(0) }),
        VncOptions { name: bundle.config.name.clone(), password },
    )?;
    eprintln!("VNC: listening on {addr}:{port} ({auth})");
    if let Some(w) = cfg.no_password_warning() {
        eprintln!("Warning: {w}");
    }
    Ok(())
}
