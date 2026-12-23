//! Host audio output on hosts without a backend yet: the guest's sound
//! card works, its output is discarded (ALSA/PipeWire output is a TODO).

use crate::hda::PcmSink;

#[derive(Default)]
pub struct AudioOut;

impl AudioOut {
    pub fn new() -> AudioOut {
        AudioOut
    }
}

impl PcmSink for AudioOut {
    fn play(&mut self, _frames: &[i16], _rate: u32) {}
}
