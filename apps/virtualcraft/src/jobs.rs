//! Background jobs (start, export, import, create, ...) with progress.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::Result;
use eframe::egui;

/// What the GUI should do once a job finished successfully.
pub enum JobDone {
    Message(String),
    /// A bundle was created/imported and must be registered (and selected).
    Register { root: PathBuf, message: String },
}

#[derive(Clone, Default)]
pub struct Progress(Arc<Mutex<(u64, u64)>>);

impl Progress {
    pub fn set(&self, done: u64, total: u64) {
        *self.0.lock().unwrap() = (done, total);
    }

    pub fn fraction(&self) -> Option<f32> {
        let (done, total) = *self.0.lock().unwrap();
        (total > 0).then(|| done as f32 / total as f32)
    }
}

pub struct Job {
    pub title: String,
    pub progress: Progress,
    handle: Option<JoinHandle<Result<JobDone>>>,
}

impl Job {
    pub fn spawn(
        ctx: &egui::Context,
        title: impl Into<String>,
        f: impl FnOnce(Progress) -> Result<JobDone> + Send + 'static,
    ) -> Job {
        let progress = Progress::default();
        let p = progress.clone();
        let ctx = ctx.clone();
        let handle = std::thread::spawn(move || {
            let r = f(p);
            ctx.request_repaint();
            r
        });
        Job {
            title: title.into(),
            progress,
            handle: Some(handle),
        }
    }

    /// Returns the result once the job has finished.
    pub fn poll(&mut self) -> Option<Result<JobDone>> {
        if self.handle.as_ref()?.is_finished() {
            let h = self.handle.take()?;
            Some(h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("Hintergrundaufgabe abgestürzt"))))
        } else {
            None
        }
    }
}
