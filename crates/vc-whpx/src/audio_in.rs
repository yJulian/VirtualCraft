//! Host audio input (microphone) through WASAPI (shared mode, event driven).
//!
//! A worker thread captures the default recording endpoint and appends the
//! frames (as stereo float at the device rate) to a ring buffer. The HDA
//! controller pulls from it at the rate the guest programmed; the queue
//! resamples by linear interpolation and bounds the latency. The microphone is
//! only opened while the guest actually records (a pull happened in the last
//! second or so), so the host's "microphone in use" indicator stays off
//! otherwise. Without a device, or without microphone permission, the guest
//! gets silence.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Media::Audio::{
    eCapture, eConsole, IAudioCaptureClient, IAudioClient, IMMDeviceEnumerator, MMDeviceEnumerator,
    AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_MULTITHREADED};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::audio_out::{layout_of, Layout};
use crate::hda::PcmSource;

/// More captured audio than this means the guest reads slower than the host
/// records; the oldest part is dropped down to `TRIM_TO`.
const MAX_QUEUED: Duration = Duration::from_millis(200);
const TRIM_TO: Duration = Duration::from_millis(40);
/// Delivery starts (again) once this much audio is queued.
const PREFILL: Duration = Duration::from_millis(20);
/// The device is closed this long after the guest's last read.
const IDLE: Duration = Duration::from_millis(1500);
const RETRY: Duration = Duration::from_secs(3);

/// Captured stereo frames at the device rate and the resampler that drains them.
#[derive(Default)]
struct Queue {
    frames: VecDeque<[f32; 2]>,
    rate: u32,
    /// Fractional read position between `frames[0]` and `frames[1]`.
    pos: f64,
    primed: bool,
}

impl Queue {
    fn push(&mut self, rate: u32, stereo: &[f32]) {
        if self.rate != rate {
            *self = Queue { rate, ..Queue::default() };
        }
        self.frames.extend(stereo.chunks_exact(2).map(|f| [f[0], f[1]]));
        let max = (MAX_QUEUED.as_secs_f64() * rate as f64) as usize;
        if self.frames.len() > max {
            let keep = (TRIM_TO.as_secs_f64() * rate as f64) as usize;
            self.frames.drain(..self.frames.len() - keep);
        }
    }

    /// Fills `out` (interleaved stereo at `rate`); silence while the queue is
    /// being prefilled or ran dry.
    fn pull(&mut self, out: &mut [i16], rate: u32) {
        out.fill(0);
        if rate == 0 || self.rate == 0 {
            return;
        }
        if !self.primed {
            if (self.frames.len() as f64) < PREFILL.as_secs_f64() * self.rate as f64 {
                return;
            }
            self.primed = true;
        }
        let step = self.rate as f64 / rate as f64;
        for frame in out.chunks_exact_mut(2) {
            if self.frames.len() < 2 {
                self.primed = false;
                self.pos = 0.0;
                return;
            }
            let (a, b) = (self.frames[0], self.frames[1]);
            let frac = self.pos as f32;
            for c in 0..2 {
                let v = a[c] + (b[c] - a[c]) * frac;
                frame[c] = (v * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
            }
            self.pos += step;
            let whole = (self.pos as usize).min(self.frames.len());
            self.frames.drain(..whole);
            self.pos -= whole as f64;
        }
    }
}

struct Shared {
    queue: Mutex<Queue>,
    /// Time of the guest's last read; the device is only open while recent.
    last_use: Mutex<Option<Instant>>,
    stop: AtomicBool,
    /// Runtime mute (not persisted): the guest gets silence and the host
    /// device stays closed.
    muted: AtomicBool,
    /// Frames captured from the device (reported at the end with VC_AUDIO_LOG).
    captured: AtomicU64,
}

impl Shared {
    /// The guest read recently, i.e. it is recording.
    fn guest_recording(&self) -> bool {
        self.last_use.lock().unwrap().is_some_and(|t| t.elapsed() < IDLE)
    }

    /// The host device should be open.
    fn wanted(&self) -> bool {
        !self.muted.load(Ordering::Relaxed) && self.guest_recording()
    }
}

/// Handle to mute the microphone and to ask whether it is in use; stays
/// valid (and harmless) after the AudioIn is gone.
#[derive(Clone)]
pub struct MicControl(Arc<Shared>);

impl MicControl {
    pub fn set_muted(&self, muted: bool) {
        self.0.muted.store(muted, Ordering::Relaxed);
    }

    pub fn muted(&self) -> bool {
        self.0.muted.load(Ordering::Relaxed)
    }

    /// The guest is recording right now (also true while muted: it then
    /// records silence).
    pub fn recording(&self) -> bool {
        self.0.guest_recording()
    }

    /// Reply of c-audio-input.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "available": true, "muted": self.muted(), "recording": self.recording() })
    }
}

pub struct AudioIn {
    shared: Arc<Shared>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AudioIn {
    /// Starts the capture worker. Never fails: without a device the guest
    /// records silence.
    pub fn new() -> AudioIn {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            last_use: Mutex::new(None),
            stop: AtomicBool::new(false),
            muted: AtomicBool::new(false),
            captured: AtomicU64::new(0),
        });
        let s = shared.clone();
        let worker = std::thread::Builder::new().name("audio-in".into()).spawn(move || {
            // SAFETY: COM initialisation of this thread; uninitialised never
            // (the thread lives as long as the VM).
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            }
            while !s.stop.load(Ordering::Relaxed) {
                if !s.wanted() {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                // SAFETY: WASAPI calls on this thread's own objects.
                let result = unsafe { run_session(&s) };
                *s.queue.lock().unwrap() = Queue::default();
                if let Err(e) = result {
                    if std::env::var_os("VC_BIOS_LOG").is_some() {
                        eprintln!("audio input: {e}");
                    }
                    // sleep in small steps so a stop request is honoured quickly
                    let mut waited = Duration::ZERO;
                    while waited < RETRY && !s.stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100));
                        waited += Duration::from_millis(100);
                    }
                }
            }
        });
        AudioIn { shared, worker: worker.ok() }
    }

    pub fn control(&self) -> MicControl {
        MicControl(self.shared.clone())
    }
}

impl Default for AudioIn {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AudioIn {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if std::env::var_os("VC_AUDIO_LOG").is_some() {
            eprintln!("audio input: {} frames captured from the host device", self.shared.captured.load(Ordering::Relaxed));
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl PcmSource for AudioIn {
    fn capture(&mut self, out: &mut [i16], rate: u32) {
        *self.shared.last_use.lock().unwrap() = Some(Instant::now());
        if self.shared.muted.load(Ordering::Relaxed) {
            out.fill(0);
            *self.shared.queue.lock().unwrap() = Queue::default();
            return;
        }
        self.shared.queue.lock().unwrap().pull(out, rate);
    }
}

/// One capture session on the default endpoint; returns on error, stop or
/// when the guest stopped recording.
unsafe fn run_session(s: &Shared) -> windows::core::Result<()> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
    let device = enumerator.GetDefaultAudioEndpoint(eCapture, eConsole)?;
    let client: IAudioClient = device.Activate(CLSCTX_ALL, None)?;
    let mix = client.GetMixFormat()?;
    let layout = layout_of(mix);
    let init = client.Initialize(
        AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
        1_000_000, // 100 ms endpoint buffer
        0,
        mix,
        None,
    );
    CoTaskMemFree(Some(mix as *const _));
    init?;
    let event: HANDLE = CreateEventW(None, false, false, None)?;
    let result = (|| {
        client.SetEventHandle(event)?;
        let capture: IAudioCaptureClient = client.GetService()?;
        client.Start()?;
        while !s.stop.load(Ordering::Relaxed) && s.wanted() {
            if WaitForSingleObject(event, 200) != WAIT_OBJECT_0 {
                // no event for a while: device gone or engine stalled
                if capture.GetNextPacketSize().is_err() {
                    break;
                }
                continue;
            }
            loop {
                let avail = capture.GetNextPacketSize()?;
                if avail == 0 {
                    break;
                }
                let mut data: *mut u8 = std::ptr::null_mut();
                let (mut frames, mut flags) = (0u32, 0u32);
                capture.GetBuffer(&mut data, &mut frames, &mut flags, None, None)?;
                let silent = flags & 2 != 0; // AUDCLNT_BUFFERFLAGS_SILENT
                let stereo = if silent || data.is_null() {
                    vec![0.0; frames as usize * 2]
                } else {
                    read_frames(data, frames as usize, layout)
                };
                capture.ReleaseBuffer(frames)?;
                s.captured.fetch_add(frames as u64, Ordering::Relaxed);
                s.queue.lock().unwrap().push(layout.rate, &stereo);
            }
        }
        let _ = client.Stop();
        Ok(())
    })();
    let _ = windows::Win32::Foundation::CloseHandle(event);
    result
}

/// Converts device frames to stereo float (mono is duplicated, extra
/// channels are dropped).
unsafe fn read_frames(src: *const u8, frames: usize, l: Layout) -> Vec<f32> {
    let bytes = l.bits / 8;
    let data = std::slice::from_raw_parts(src, frames * l.channels * bytes);
    decode_frames(data, l)
}

fn decode_frames(data: &[u8], l: Layout) -> Vec<f32> {
    let bytes = l.bits / 8;
    let sample = |s: &[u8]| -> f32 {
        match (l.float, bytes) {
            (true, 4) => f32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            (false, 2) => i16::from_le_bytes([s[0], s[1]]) as f32 / 32768.0,
            (false, 3) => (i32::from_le_bytes([0, s[0], s[1], s[2]]) >> 8) as f32 / 8_388_608.0,
            (false, 4) => i32::from_le_bytes([s[0], s[1], s[2], s[3]]) as f32 / 2_147_483_648.0,
            _ => 0.0,
        }
    };
    let frame = l.channels * bytes;
    let mut out = Vec::with_capacity(data.len() / frame.max(1) * 2);
    for f in data.chunks_exact(frame.max(1)) {
        let left = sample(&f[..bytes]);
        let right = if l.channels > 1 { sample(&f[bytes..2 * bytes]) } else { left };
        out.push(left);
        out.push(right);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resamples_and_primes() {
        let mut q = Queue::default();
        let mut out = vec![1i16; 8];
        // nothing queued: silence
        q.pull(&mut out, 48_000);
        assert!(out.iter().all(|&v| v == 0));
        // 100 ms of constant 0.5 at 24 kHz, read at 48 kHz (10 ms)
        q.push(24_000, &vec![0.5; 2400 * 2]);
        let mut out = vec![0i16; 480 * 2];
        q.pull(&mut out, 48_000);
        assert!(out.iter().all(|&v| (v - 16384).abs() <= 1), "{:?}", &out[..4]);
        // 10 ms at 48 kHz consumed 5 ms of the 24 kHz source
        assert_eq!(q.frames.len(), 2400 - 240);
    }

    #[test]
    fn short_queue_waits_for_prefill_then_runs_dry() {
        let mut q = Queue::default();
        q.push(48_000, &vec![0.25; 240 * 2]); // 5 ms
        let mut out = vec![1i16; 16];
        q.pull(&mut out, 48_000);
        assert!(out.iter().all(|&v| v == 0));
        q.push(48_000, &vec![0.25; 960 * 2]); // now 25 ms
        let mut out = vec![0i16; 2400 * 2]; // asks for 50 ms
        q.pull(&mut out, 48_000);
        assert_eq!(out[0], 8192);
        assert_eq!(out[out.len() - 1], 0); // ran dry
        assert!(!q.primed);
    }

    fn test_shared() -> Arc<Shared> {
        Arc::new(Shared {
            queue: Mutex::default(),
            last_use: Mutex::new(None),
            stop: AtomicBool::new(false),
            muted: AtomicBool::new(false),
            captured: AtomicU64::new(0),
        })
    }

    #[test]
    fn mute_closes_the_device_but_keeps_recording_state() {
        let s = test_shared();
        let c = MicControl(s.clone());
        assert!(!s.wanted() && !c.recording());
        *s.last_use.lock().unwrap() = Some(Instant::now());
        assert!(s.wanted() && c.recording() && !c.muted());
        c.set_muted(true);
        assert!(!s.wanted(), "muted: host device must not be opened");
        assert!(c.recording(), "the guest still records (silence)");
        assert_eq!(c.to_json(), serde_json::json!({ "available": true, "muted": true, "recording": true }));
        c.set_muted(false);
        assert!(s.wanted());
        *s.last_use.lock().unwrap() = Some(Instant::now() - IDLE - Duration::from_millis(1));
        assert!(!s.wanted() && !c.recording());
    }

    #[test]
    fn muted_capture_is_silent_and_drops_queued_audio() {
        let s = test_shared();
        s.queue.lock().unwrap().push(48_000, &vec![0.5; 2400 * 2]);
        let mut input = AudioIn { shared: s.clone(), worker: None };
        let mut out = vec![1i16; 960];
        input.capture(&mut out, 48_000);
        assert_eq!(out[0], 16384);
        MicControl(s.clone()).set_muted(true);
        s.queue.lock().unwrap().push(48_000, &vec![0.5; 2400 * 2]);
        input.capture(&mut out, 48_000);
        assert!(out.iter().all(|&v| v == 0));
        assert!(s.queue.lock().unwrap().frames.is_empty());
    }

    #[test]
    fn latency_is_bounded() {
        let mut q = Queue::default();
        q.push(48_000, &vec![0.1; 48_000 * 2]); // one second
        assert_eq!(q.frames.len(), (TRIM_TO.as_secs_f64() * 48_000.0) as usize);
    }

    #[test]
    fn decodes_device_formats() {
        let f16 = Layout { rate: 48_000, channels: 1, float: false, bits: 16 };
        assert_eq!(decode_frames(&[0, 0x40, 0, 0xC0], f16), vec![0.5, 0.5, -0.5, -0.5]);
        let f32s = Layout { rate: 48_000, channels: 2, float: true, bits: 32 };
        let mut d = Vec::new();
        d.extend_from_slice(&0.25f32.to_le_bytes());
        d.extend_from_slice(&(-0.5f32).to_le_bytes());
        assert_eq!(decode_frames(&d, f32s), vec![0.25, -0.5]);
    }
}
