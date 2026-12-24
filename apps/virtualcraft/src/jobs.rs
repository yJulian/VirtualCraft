//! Background jobs (start, export, import, create, ...) with progress.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::Result;
use eframe::egui;

/// What the GUI should do once a job finished successfully.
pub enum JobDone {
    Message(String),
    /// A bundle was created/imported and must be registered (and selected).
    Register { root: PathBuf, message: String },
    /// The VM's TPM state needs its passphrase: ask (again).
    AskTpm(Box<crate::tpm_dialog::TpmDialog>),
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

/// A flag the job checks to stop early (shared with whoever offers "Cancel").
#[derive(Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub fn as_atomic(&self) -> &AtomicBool {
        &self.0
    }
}

pub struct Job {
    pub title: String,
    pub progress: Progress,
    /// Set for jobs that can be cancelled.
    pub cancel: Option<CancelFlag>,
    /// The file a download job produces.
    pub target: Option<PathBuf>,
    handle: Option<JoinHandle<Result<JobDone>>>,
}

impl Job {
    pub fn spawn(
        ctx: &egui::Context,
        title: impl Into<String>,
        f: impl FnOnce(Progress) -> Result<JobDone> + Send + 'static,
    ) -> Job {
        Self::spawn_with(ctx, title, Progress::default(), None, None, f)
    }

    /// Like [Job::spawn], with a progress and cancel flag shared with the caller.
    pub fn spawn_with(
        ctx: &egui::Context,
        title: impl Into<String>,
        progress: Progress,
        cancel: Option<CancelFlag>,
        target: Option<PathBuf>,
        f: impl FnOnce(Progress) -> Result<JobDone> + Send + 'static,
    ) -> Job {
        let p = progress.clone();
        let ctx = ctx.clone();
        let handle = std::thread::spawn(move || {
            let r = f(p);
            ctx.request_repaint();
            r
        });
        Job { title: title.into(), progress, cancel, target, handle: Some(handle) }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(CancelFlag::is_cancelled)
    }

    /// Returns the result once the job has finished.
    pub fn poll(&mut self) -> Option<Result<JobDone>> {
        if self.handle.as_ref()?.is_finished() {
            let h = self.handle.take()?;
            Some(h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("Background task crashed"))))
        } else {
            None
        }
    }
}
