//! Host audio input on hosts without a backend yet: the guest records
//! silence (ALSA/PipeWire capture is a TODO).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::hda::PcmSource;

/// Handle to mute the microphone and to ask whether it is in use.
#[derive(Clone, Default)]
pub struct MicControl(Arc<AtomicBool>);

impl MicControl {
    pub fn set_muted(&self, muted: bool) {
        self.0.store(muted, Ordering::Relaxed);
    }

    pub fn muted(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn recording(&self) -> bool {
        false
    }

    /// Reply of vc-audio-input.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "available": false, "muted": self.muted(), "recording": false })
    }
}

#[derive(Default)]
pub struct AudioIn {
    control: MicControl,
}

impl AudioIn {
    pub fn new() -> AudioIn {
        AudioIn::default()
    }

    pub fn control(&self) -> MicControl {
        self.control.clone()
    }
}

impl PcmSource for AudioIn {
    fn capture(&mut self, out: &mut [i16], _rate: u32) {
        out.fill(0);
    }
}
