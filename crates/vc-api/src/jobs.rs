//! Long-running operations. Each job runs on its own thread; jobs of the
//! same VM run one after the other.

use crate::LockExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::protocol::{ApiError, ApiResult, ErrorCode};
use crate::server::Shared;

const MAX_ACTIVE: usize = 32;
const KEEP_FINISHED: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn name(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Running => "running",
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }

    pub fn finished(self) -> bool {
        matches!(self, JobState::Succeeded | JobState::Failed | JobState::Cancelled)
    }
}

struct Job {
    id: String,
    method: String,
    vm: Option<String>,
    state: JobState,
    cancellable: bool,
    cancel: Arc<AtomicBool>,
    progress: Option<String>,
    result: Option<Value>,
    error: Option<ApiError>,
    created: chrono::DateTime<chrono::Utc>,
    finished: Option<chrono::DateTime<chrono::Utc>>,
}

impl Job {
    fn to_json(&self) -> Value {
        json!({
            "job": self.id, "method": self.method, "vm": self.vm, "state": self.state.name(),
            "cancellable": (self.cancellable && !self.state.finished()) || self.state == JobState::Queued,
            "progress": self.progress, "result": self.result,
            "error": self.error.as_ref().map(ApiError::to_json),
            "created": self.created.to_rfc3339(), "finished": self.finished.map(|t| t.to_rfc3339()),
        })
    }
}

#[derive(Default)]
pub struct Jobs {
    map: Mutex<HashMap<String, Job>>,
    changed: Condvar,
}

/// What a running job sees.
pub struct JobCtx {
    id: String,
    shared: Arc<Shared>,
    cancel: Arc<AtomicBool>,
}

impl JobCtx {
    pub fn progress(&self, text: &str) {
        if let Some(j) = self.shared.jobs.map.relock().get_mut(&self.id) {
            j.progress = Some(text.to_string());
        }
        self.shared.bus.emit("job.progress", json!({ "job": self.id, "progress": text }));
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }
}

impl Jobs {
    pub fn get(&self, id: &str) -> ApiResult<Value> {
        self.map.relock().get(id).map(Job::to_json).ok_or_else(|| ApiError::new(ErrorCode::JobNotFound, format!("no job “{id}”")))
    }

    pub fn list(&self) -> Vec<Value> {
        let map = self.map.relock();
        let mut jobs: Vec<&Job> = map.values().collect();
        jobs.sort_by_key(|j| j.created);
        jobs.into_iter().map(Job::to_json).collect()
    }

    pub fn active(&self) -> usize {
        self.map.relock().values().filter(|j| !j.state.finished()).count()
    }

    /// Waits until the job has finished (or `timeout` has passed) and returns its state.
    pub fn wait(&self, id: &str, timeout: Duration) -> ApiResult<Value> {
        let deadline = Instant::now() + timeout;
        let mut map = self.map.relock();
        loop {
            let job = map.get(id).ok_or_else(|| ApiError::new(ErrorCode::JobNotFound, format!("no job “{id}”")))?;
            let left = deadline.saturating_duration_since(Instant::now());
            if job.state.finished() || left.is_zero() {
                return Ok(job.to_json());
            }
            map = self.changed.wait_timeout(map, left).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    pub fn cancel(&self, id: &str) -> ApiResult<Value> {
        let map = self.map.relock();
        let job = map.get(id).ok_or_else(|| ApiError::new(ErrorCode::JobNotFound, format!("no job “{id}”")))?;
        if job.state.finished() {
            return Err(ApiError::state("the job has already finished"));
        }
        if !job.cancellable && job.state != JobState::Queued {
            return Err(ApiError::new(ErrorCode::NotCancellable, format!("{} cannot be cancelled once started", job.method)));
        }
        job.cancel.store(true, Ordering::Relaxed);
        Ok(job.to_json())
    }

    fn finish(&self, shared: &Shared, id: &str, outcome: ApiResult<Value>, cancelled: bool) {
        let finished_json = {
            let mut map = self.map.relock();
            if let Some(j) = map.get_mut(id) {
                j.finished = Some(chrono::Utc::now());
                match outcome {
                    Ok(v) => {
                        j.state = JobState::Succeeded;
                        j.result = Some(v);
                    }
                    Err(e) if cancelled => {
                        j.state = JobState::Cancelled;
                        j.error = Some(e);
                    }
                    Err(e) => {
                        j.state = JobState::Failed;
                        j.error = Some(e);
                    }
                }
            }
            // Forget the oldest finished jobs.
            let mut done: Vec<(chrono::DateTime<chrono::Utc>, String)> =
                map.values().filter(|j| j.state.finished()).map(|j| (j.finished.unwrap_or(j.created), j.id.clone())).collect();
            if done.len() > KEEP_FINISHED {
                done.sort();
                for (_, old) in done.iter().take(done.len() - KEEP_FINISHED) {
                    map.remove(old);
                }
            }
            map.get(id).map(Job::to_json)
        };
        self.changed.notify_all();
        if let Some(j) = finished_json {
            shared.bus.emit("job.finished", j);
        }
        shared.poke_monitor();
    }

    fn set_running(&self, id: &str) {
        if let Some(j) = self.map.relock().get_mut(id) {
            j.state = JobState::Running;
        }
        self.changed.notify_all();
    }
}

/// Starts `work` as a job. If `vm` is given, it waits for the VM's other
/// operations first (cancellable while it waits). Returns the job id.
pub fn spawn<F>(shared: &Arc<Shared>, method: &str, vm: Option<uuid::Uuid>, cancellable: bool, work: F) -> ApiResult<String>
where
    F: FnOnce(&JobCtx) -> ApiResult<Value> + Send + 'static,
{
    if shared.jobs.active() >= MAX_ACTIVE {
        return Err(ApiError::new(ErrorCode::Busy, "too many jobs are running"));
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let cancel = Arc::new(AtomicBool::new(false));
    shared.jobs.map.relock().insert(
        id.clone(),
        Job {
            id: id.clone(),
            method: method.to_string(),
            vm: vm.map(|v| v.to_string()),
            state: JobState::Queued,
            cancellable,
            cancel: cancel.clone(),
            progress: None,
            result: None,
            error: None,
            created: chrono::Utc::now(),
            finished: None,
        },
    );
    shared.bus.emit("job.created", json!({ "job": id, "method": method, "vm": vm.map(|v| v.to_string()) }));
    let ctx = JobCtx { id: id.clone(), shared: shared.clone(), cancel };
    let shared = shared.clone();
    let thread_id = id.clone();
    std::thread::Builder::new()
        .name(format!("api-job-{method}"))
        .spawn(move || {
            let lock = vm.map(|v| shared.vm_lock(v));
            // Queued behind other operations of the same VM.
            let _guard = loop {
                let Some(lock) = &lock else { break None };
                match lock.try_lock() {
                    Ok(g) => break Some(g),
                    Err(std::sync::TryLockError::Poisoned(p)) => break Some(p.into_inner()),
                    Err(_) => {}
                }
                if ctx.cancelled() {
                    shared.jobs.finish(&shared, &thread_id, Err(ApiError::new(ErrorCode::Failed, "cancelled")), true);
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            if ctx.cancelled() {
                shared.jobs.finish(&shared, &thread_id, Err(ApiError::new(ErrorCode::Failed, "cancelled")), true);
                return;
            }
            shared.jobs.set_running(&thread_id);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&ctx)))
                .unwrap_or_else(|_| Err(ApiError::new(ErrorCode::Internal, "the operation panicked")));
            let cancelled = ctx.cancelled() && outcome.is_err();
            shared.jobs.finish(&shared, &thread_id, outcome, cancelled);
        })
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("cannot start a job thread: {e}")))?;
    Ok(id)
}
