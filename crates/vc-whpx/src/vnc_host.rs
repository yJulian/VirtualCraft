//! Connects the VNC server ([`crate::vnc`]) to the running VM of the VMM
//! process: picture, keyboard, pointer and clipboard.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use vc_core::VmBundle;

use crate::vm::Vm;
use crate::vmm::CurrentVm;
use crate::vnc::{self, Frame, VncHost, VncOptions};
use crate::keymap;

struct Host {
    current: CurrentVm,
    /// Last pointer position in guest pixels, for the PS/2 fallback.
    ps2: Mutex<(f64, f64)>,
}

impl Host {
    fn vm(&self) -> Option<Arc<Vm>> {
        self.current.lock().unwrap().clone()
    }
}

impl VncHost for Host {
    fn frame(&self) -> Option<Frame> {
        let (width, height, rgba) = self.vm()?.framebuffer_rgba()?;
        Some(Frame { width, height, rgba })
    }

    fn key(&self, qcode: &str, down: bool) {
        if let (Some(vm), Some(bytes)) = (self.vm(), keymap::encode(qcode, down)) {
            vm.send_scancodes(&bytes);
        }
    }

    fn pointer(&self, x: f64, y: f64, buttons: u8, wheel: i32) {
        let Some(vm) = self.vm() else { return };
        // The USB tablet places the pointer exactly; the PS/2 mouse is the
        // fallback until the guest has a USB stack running.
        if vm.tablet_active() {
            vm.send_tablet(x, y, wheel, buttons);
        } else {
            let (w, h) = vm.screen_size().unwrap_or((1024, 768));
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
        Arc::new(Host { current, ps2: Mutex::new((0.0, 0.0)) }),
        VncOptions { name: bundle.config.name.clone(), password },
    )?;
    eprintln!("VNC: listening on {addr}:{port} ({auth})");
    Ok(())
}
