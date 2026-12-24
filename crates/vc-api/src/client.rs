//! A small synchronous client, used by `virtualcraft-cli api call` and the tests.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::transport::{self, Stream};

/// An error answer of the server.
#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub name: Option<String>,
    pub message: String,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.name.as_deref().unwrap_or("error"), self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

pub struct Client {
    stream: Box<dyn Stream>,
    buf: Vec<u8>,
    next_id: u64,
    /// Events that arrived while waiting for an answer.
    pub events: VecDeque<Value>,
}

const TIMEOUT: Duration = Duration::from_secs(30);

impl Client {
    /// Connects to `endpoint` (default: the per-user endpoint).
    pub fn connect(endpoint: Option<&str>) -> Result<Client> {
        let endpoint = endpoint.map(str::to_string).unwrap_or_else(transport::default_endpoint);
        let stream = transport::connect(&endpoint, Duration::from_secs(5))
            .with_context(|| format!("cannot reach the VirtualCraft API at {endpoint} (is `virtualcraft-cli api serve` running?)"))?;
        Ok(Client { stream, buf: Vec::new(), next_id: 1, events: VecDeque::new() })
    }

    /// Sends one raw line (for tests of malformed input).
    pub fn send_raw(&self, bytes: &[u8]) -> Result<()> {
        self.stream.write_all(bytes, TIMEOUT).map_err(Into::into)
    }

    /// Next complete message, or `None` after `timeout`.
    pub fn read_message(&mut self, timeout: Duration) -> Result<Option<Value>> {
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(Some(serde_json::from_slice(&line).context("the server sent invalid JSON")?));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            match self.stream.read(&mut chunk, left) {
                Ok(0) => bail!("the server closed the connection"),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Calls a method and returns its result; an error answer becomes an [`RpcError`].
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.call_timeout(method, params, TIMEOUT)
    }

    pub fn call_timeout(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string() + "\n";
        self.send_raw(line.as_bytes())?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(msg) = self.read_message(left)? else { bail!("no answer to {method} within {timeout:?}") };
            if msg.get("method").and_then(Value::as_str) == Some("event") {
                self.events.push_back(msg["params"].clone());
                continue;
            }
            if msg.get("id") != Some(&json!(id)) {
                // E.g. a connection-level error with a null id.
                if let Some(e) = msg.get("error") {
                    return Err(rpc_error(e).into());
                }
                continue;
            }
            return match msg.get("error") {
                Some(e) => Err(rpc_error(e).into()),
                None => msg.get("result").cloned().ok_or_else(|| anyhow!("the answer has neither result nor error")),
            };
        }
    }
}

fn rpc_error(e: &Value) -> RpcError {
    RpcError {
        code: e["code"].as_i64().unwrap_or(0),
        name: e["data"]["name"].as_str().map(str::to_string),
        message: e["message"].as_str().unwrap_or("").to_string(),
    }
}
