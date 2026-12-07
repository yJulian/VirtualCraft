//! Host audio output through WASAPI (shared mode, event driven).
//!
//! The emulated sound card hands over PCM at whatever rate the guest
//! programmed. A worker thread owns the WASAPI stream: it resamples the
//! queued audio to the device's mix format (linear interpolation) and fills
//! the endpoint buffer whenever the engine asks for more. A short prefill
//! (jitter buffer) keeps timer jitter of the guest-driven DMA from turning
//! into clicks. Without an audio device the data is discarded silently and
//! the worker retries now and then (e.g. when a device is plugged in).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Media::Audio::{
    eConsole, eRender, IAudioClient, IAudioRenderClient, IMMDeviceEnumerator, MMDeviceEnumerator,
    AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, WAVEFORMATEX, WAVEFORMATEXTENSIBLE,
};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_MULTITHREADED};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::hda::PcmSink;

/// Audio queued ahead of the device is capped here; more means the guest
/// runs ahead of the host clock, and the excess is dropped.
const MAX_QUEUED: Duration = Duration::from_millis(400);
/// Playback starts (again) once this much audio is queued.
const PREFILL: Duration = Duration::from_millis(40);
const RETRY: Duration = Duration::from_secs(3);

/// Queue of guest audio and the resampler that drains it.
#[derive(Default)]
struct Queue {
    chunks: VecDeque<(u32, Vec<f32>)>,
    /// Position within the first chunk, in source frames.
    pos: f64,
    /// Last frame of the previous chunk, for interpolation.
    prev: [f32; 2],
    /// Queued source duration in seconds.
    queued: f64,
    primed: bool,
}

impl Queue {
    fn push(&mut self, rate: u32, stereo: Vec<f32>) {
        self.queued += (stereo.len() / 2) as f64 / rate as f64;
        self.chunks.push_back((rate, stereo));
    }

    /// Fills `out` (stereo frames at `mix_rate`); silence when the queue
    /// runs dry or is still being prefilled.
    fn fill(&mut self, out: &mut [f32], mix_rate: u32) {
        if !self.primed {
            if self.queued < PREFILL.as_secs_f64() {
                out.fill(0.0);
                return;
            }
            self.primed = true;
        }
        for frame in out.chunks_exact_mut(2) {
            let Some((rate, data)) = self.chunks.front() else {
                frame.fill(0.0);
                self.primed = false;
                self.pos = 0.0;
                continue;
            };
            let n = data.len() / 2;
            let idx = self.pos as usize;
            let frac = (self.pos - idx as f64) as f32;
            for c in 0..2 {
                let a = if idx == 0 { self.prev[c] } else { data[(idx - 1) * 2 + c] };
                let b = data[idx * 2 + c];
                frame[c] = a + (b - a) * frac;
            }
            let step = *rate as f64 / mix_rate as f64;
            self.pos += step;
            let consumed = self.pos.floor() as usize;
            if consumed >= n {
                self.prev = [data[(n - 1) * 2], data[(n - 1) * 2 + 1]];
                self.pos -= n as f64;
                self.queued = (self.queued - n as f64 / *rate as f64).max(0.0);
                self.chunks.pop_front();
            }
        }
    }
}

struct Shared {
    queue: Mutex<Queue>,
    /// The WASAPI stream is running (frames are accepted).
    active: AtomicBool,
    stop: AtomicBool,
    /// Frames accepted from the guest (reported at the end with VC_AUDIO_LOG).
    played: AtomicU64,
}

pub struct AudioOut {
    shared: Arc<Shared>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AudioOut {
    /// Starts the output worker. Never fails: without a device the audio
    /// is discarded.
    pub fn new() -> AudioOut {
        let shared = Arc::new(Shared { queue: Mutex::default(), active: AtomicBool::new(false), stop: AtomicBool::new(false), played: AtomicU64::new(0) });
        let s = shared.clone();
        let worker = std::thread::Builder::new().name("audio-out".into()).spawn(move || {
            // SAFETY: COM initialisation of this thread; uninitialised never
            // (the thread lives as long as the VM).
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            }
            while !s.stop.load(Ordering::Relaxed) {
                // SAFETY: WASAPI calls on this thread's own objects.
                let result = unsafe { run_session(&s) };
                s.active.store(false, Ordering::Relaxed);
                *s.queue.lock().unwrap() = Queue::default();
                if let Err(e) = result {
                    if std::env::var_os("VC_BIOS_LOG").is_some() {
                        eprintln!("audio output: {e}");
                    }
                }
                // sleep in small steps so a stop request is honoured quickly
                let mut waited = Duration::ZERO;
                while waited < RETRY && !s.stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    waited += Duration::from_millis(100);
                }
            }
        });
        AudioOut { shared, worker: worker.ok() }
    }
}

impl Default for AudioOut {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AudioOut {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if std::env::var_os("VC_AUDIO_LOG").is_some() {
            eprintln!("audio output: {} frames delivered to the host stream", self.shared.played.load(Ordering::Relaxed));
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl PcmSink for AudioOut {
    fn play(&mut self, frames: &[i16], rate: u32) {
        if !self.shared.active.load(Ordering::Relaxed) || rate == 0 {
            return;
        }
        let stereo: Vec<f32> = frames.iter().map(|&s| s as f32 / 32768.0).collect();
        let mut q = self.shared.queue.lock().unwrap();
        if q.queued < MAX_QUEUED.as_secs_f64() {
            self.shared.played.fetch_add(frames.len() as u64 / 2, Ordering::Relaxed);
            q.push(rate, stereo);
        }
    }
}

/// Sample layout of the endpoint's mix format.
#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) rate: u32,
    pub(crate) channels: usize,
    pub(crate) float: bool,
    pub(crate) bits: usize,
}

pub(crate) unsafe fn layout_of(fmt: *const WAVEFORMATEX) -> Layout {
    // The structure is packed; read through unaligned copies.
    let f = std::ptr::read_unaligned(fmt);
    let tag = f.wFormatTag;
    let float = match tag {
        3 => true,
        0xFFFE => {
            let ext = std::ptr::read_unaligned(fmt as *const WAVEFORMATEXTENSIBLE);
            ext.SubFormat.data1 == 3
        }
        _ => false,
    };
    Layout { rate: f.nSamplesPerSec, channels: f.nChannels.max(1) as usize, float, bits: f.wBitsPerSample as usize }
}

/// One playback session on the default endpoint; returns on error or stop.
unsafe fn run_session(s: &Shared) -> windows::core::Result<()> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
    let device = enumerator.GetDefaultAudioEndpoint(eRender, eConsole)?;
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
        let render: IAudioRenderClient = client.GetService()?;
        let capacity = client.GetBufferSize()?;
        client.Start()?;
        s.active.store(true, Ordering::Relaxed);
        let mut scratch: Vec<f32> = Vec::new();
        while !s.stop.load(Ordering::Relaxed) {
            if WaitForSingleObject(event, 200) != WAIT_OBJECT_0 {
                // no event for a while: device gone or engine stalled
                if client.GetCurrentPadding().is_err() {
                    break;
                }
                continue;
            }
            let free = capacity - client.GetCurrentPadding()?;
            if free == 0 {
                continue;
            }
            scratch.resize(free as usize * 2, 0.0);
            s.queue.lock().unwrap().fill(&mut scratch, layout.rate);
            let buf = render.GetBuffer(free)?;
            write_frames(buf, &scratch, layout);
            render.ReleaseBuffer(free, 0)?;
        }
        let _ = client.Stop();
        Ok(())
    })();
    let _ = windows::Win32::Foundation::CloseHandle(event);
    result
}

/// Writes stereo float frames in the device's format (extra channels silent).
unsafe fn write_frames(dst: *mut u8, stereo: &[f32], l: Layout) {
    let frames = stereo.len() / 2;
    let bytes = l.bits / 8;
    let out = std::slice::from_raw_parts_mut(dst, frames * l.channels * bytes);
    out.fill(0);
    for (i, f) in stereo.chunks_exact(2).enumerate() {
        for (c, &v) in f.iter().enumerate().take(l.channels) {
            let at = (i * l.channels + c) * bytes;
            let v = v.clamp(-1.0, 1.0);
            match (l.float, bytes) {
                (true, 4) => out[at..at + 4].copy_from_slice(&v.to_le_bytes()),
                (false, 2) => out[at..at + 2].copy_from_slice(&((v * 32767.0) as i16).to_le_bytes()),
                (false, 4) => out[at..at + 4].copy_from_slice(&((v as f64 * 2_147_483_647.0) as i32).to_le_bytes()),
                (false, 3) => out[at..at + 3].copy_from_slice(&((v * 8_388_607.0) as i32).to_le_bytes()[..3]),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampler_rates_and_prefill() {
        let mut q = Queue::default();
        // 100 ms of constant 0.5 at 24 kHz
        q.push(24_000, vec![0.5; 2400 * 2]);
        let mut out = vec![0.0; 480 * 2]; // 10 ms at 48 kHz
        q.fill(&mut out, 48_000);
        assert!(out.iter().skip(4).all(|&v| (v - 0.5).abs() < 1e-6), "doubled frames");
        // 100 ms - 10 ms still queued (before the lag of the first frame)
        assert!((q.queued - 0.095).abs() < 0.006);
        // a short queue is not played before the prefill is reached
        let mut q = Queue::default();
        q.push(48_000, vec![0.5; 480 * 2]);
        let mut out = vec![1.0; 16];
        q.fill(&mut out, 48_000);
        assert!(out.iter().all(|&v| v == 0.0));
    }

    #[test]
    fn underrun_returns_silence_and_reprimes() {
        let mut q = Queue::default();
        q.push(48_000, vec![0.25; 2400 * 2]); // 50 ms
        let mut out = vec![0.0; 4800 * 2];
        q.fill(&mut out, 48_000);
        assert_eq!(out[2000], 0.25);
        assert_eq!(out[out.len() - 1], 0.0); // ran dry
        assert!(!q.primed);
    }
}
