//! Microphone button of the display toolbar: shows whether the host
//! microphone reaches the guest (on, in use = the guest records right now,
//! muted) and mutes/unmutes it at runtime through the VMM's `vc-audio-input`.
//! Only offered when the VM has `hardware.audio_input`; the mute is not saved.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use vc_core::runtime::{self, MicState};
use vc_core::VmBundle;

const POLL: Duration = Duration::from_millis(1000);

#[derive(Default)]
struct Shared {
    state: Option<MicState>,
    notices: VecDeque<(String, bool)>,
}

pub struct MicButton {
    vm: VmBundle,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
}

impl MicButton {
    /// `None` when the VM has no microphone input (nothing to offer).
    pub fn new(ctx: &egui::Context, vm: &VmBundle) -> Option<Self> {
        if !vm.config.hardware.audio_input {
            return None;
        }
        let shared = Arc::new(Mutex::new(Shared::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, v, c, st) = (shared.clone(), vm.clone(), ctx.clone(), stop.clone());
        std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let now = runtime::mic_state(&v, None).ok().filter(|m| m.available);
                let changed = {
                    let mut g = s.lock().unwrap();
                    let changed = g.state != now;
                    g.state = now;
                    changed
                };
                if changed {
                    c.request_repaint();
                }
                std::thread::sleep(POLL);
            }
        });
        Some(MicButton { vm: vm.clone(), shared, stop })
    }

    /// A message for the app's toast area (cleared by reading it).
    pub fn take_notice(&mut self) -> Option<(String, bool)> {
        self.shared.lock().unwrap().notices.pop_front()
    }

    /// The toolbar button (nothing while the VMM does not answer).
    pub fn button(&mut self, ui: &mut egui::Ui) {
        let Some(state) = self.shared.lock().unwrap().state else { return };
        let (text, hint) = if state.muted {
            (
                RichText::new("Mic off").color(Color32::from_rgb(220, 90, 80)),
                "Microphone muted: the guest hears silence and the host microphone is closed. Click to unmute (until the VM stops)",
            )
        } else if state.recording {
            (
                RichText::new("Mic in use").color(Color32::from_rgb(230, 160, 40)),
                "The guest is recording from the host microphone right now. Click to mute (until the VM stops)",
            )
        } else {
            (
                RichText::new("Mic on").color(Color32::from_rgb(90, 190, 120)),
                "The guest can use the host microphone (it is only opened while the guest records). Click to mute (until the VM stops)",
            )
        };
        if ui.button(text).on_hover_text(hint).clicked() {
            self.set_muted(ui.ctx(), !state.muted);
        }
    }

    fn set_muted(&self, ctx: &egui::Context, muted: bool) {
        let (vm, shared, ctx) = (self.vm.clone(), self.shared.clone(), ctx.clone());
        std::thread::spawn(move || {
            let mut g = match runtime::mic_state(&vm, Some(muted)) {
                Ok(s) => {
                    let mut g = shared.lock().unwrap();
                    g.state = Some(s);
                    g
                }
                Err(e) => {
                    let mut g = shared.lock().unwrap();
                    g.notices.push_back((format!("Microphone: {e:#}"), true));
                    g
                }
            };
            g.notices.truncate(8);
            ctx.request_repaint();
        });
    }
}

impl Drop for MicButton {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}
