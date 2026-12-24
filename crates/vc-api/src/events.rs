//! Event distribution to subscribed connections.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::protocol;
use crate::transport::Stream;

/// The sending side of one connection.
pub struct ConnHandle {
    pub id: u64,
    pub tx: SyncSender<String>,
    pub stream: Arc<dyn Stream>,
}

struct Sub {
    conn: Arc<ConnHandle>,
    /// Empty: everything. Otherwise event type prefixes such as `vm` or `job.finished`.
    topics: HashSet<String>,
}

#[derive(Default)]
pub struct Bus {
    subs: Mutex<Vec<Sub>>,
    seq: AtomicU64,
}

fn matches(topics: &HashSet<String>, kind: &str) -> bool {
    topics.is_empty() || topics.iter().any(|t| kind == t || kind.strip_prefix(t.as_str()).is_some_and(|r| r.starts_with('.')))
}

impl Bus {
    pub fn subscribe(&self, conn: Arc<ConnHandle>, topics: HashSet<String>) {
        let mut subs = self.subs.lock().unwrap();
        subs.retain(|s| s.conn.id != conn.id);
        subs.push(Sub { conn, topics });
    }

    pub fn unsubscribe(&self, conn: u64) -> bool {
        let mut subs = self.subs.lock().unwrap();
        let before = subs.len();
        subs.retain(|s| s.conn.id != conn);
        subs.len() != before
    }

    pub fn has_subscribers(&self) -> bool {
        !self.subs.lock().unwrap().is_empty()
    }

    /// Sends `{type, time, seq, ...fields}` to every matching subscriber. A
    /// subscriber that cannot keep up is disconnected, never waited for.
    pub fn emit(&self, kind: &str, fields: Value) {
        let mut event = json!({ "type": kind, "time": chrono::Utc::now().to_rfc3339(), "seq": self.seq.fetch_add(1, Ordering::Relaxed) });
        if let (Some(e), Value::Object(f)) = (event.as_object_mut(), fields) {
            e.extend(f);
        }
        let line = protocol::notification(&event);
        let mut subs = self.subs.lock().unwrap();
        subs.retain(|s| {
            if !matches(&s.topics, kind) {
                return true;
            }
            match s.conn.tx.try_send(line.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    s.conn.stream.close();
                    false
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_matching() {
        let none = HashSet::new();
        assert!(matches(&none, "vm.state"));
        let vm: HashSet<String> = ["vm".to_string()].into();
        assert!(matches(&vm, "vm.state") && matches(&vm, "vm"));
        assert!(!matches(&vm, "vmx.state") && !matches(&vm, "job.finished"));
        let exact: HashSet<String> = ["job.finished".to_string()].into();
        assert!(matches(&exact, "job.finished") && !matches(&exact, "job.progress"));
    }
}
