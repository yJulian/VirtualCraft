//! The JSON monitor of a VM process: one JSON object per line. The server
//! greets with [`greeting`]; the client sends `{"execute": <command>,
//! "arguments": {...}}` and gets `{"return": ...}` or `{"error": {"desc":
//! ...}}`, possibly after asynchronous `{"event": ...}` lines. The native
//! VMM and the Hyper-V stand-in process both serve it, so every backend is
//! controlled through [`Monitor`]. Before the greeting both ends prove who
//! they are ([`crate::control`]).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

use crate::control::Channel;
use crate::runtime::RuntimeInfo;

/// Key of the greeting object.
const GREETING: &str = "VirtualCraft";

/// The first line a monitor server sends; `package` names the server.
pub fn greeting(package: &str) -> Value {
    json!({ GREETING: { "version": crate::VERSION, "package": package } })
}

pub struct Monitor {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Monitor {
    /// Connects to a VM process, on its monitor or session channel, and
    /// reads the greeting.
    pub fn connect(vm: &RuntimeInfo, channel: Channel, timeout: Duration) -> Result<Self> {
        let stream = vm.connect(channel, timeout)?;
        stream.set_read_timeout(Some(timeout.max(Duration::from_secs(2))))?;
        let writer = stream.try_clone()?;
        let mut monitor = Monitor {
            reader: BufReader::new(stream),
            writer,
        };
        let greeting = monitor.read_message()?;
        // "QMP": VM processes started by older versions of VirtualCraft.
        if greeting.get(GREETING).is_none() && greeting.get("QMP").is_none() {
            bail!("unexpected monitor greeting: {greeting}");
        }
        Ok(monitor)
    }

    /// Sets the timeout for subsequent responses.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<()> {
        // On Windows a cloned socket handle keeps its own timeout: set it on
        // the handle that reads.
        self.reader.get_ref().set_read_timeout(Some(timeout))?;
        Ok(())
    }

    fn read_message(&mut self) -> Result<Value> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.reader.read_line(&mut line)?;
            if n == 0 {
                bail!("monitor connection closed");
            }
            if !line.trim().is_empty() {
                return serde_json::from_str(line.trim())
                    .with_context(|| format!("invalid monitor response: {line}"));
            }
        }
    }

    /// Executes a command and returns its `return` value. Events are skipped.
    pub fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let mut msg = json!({ "execute": command });
        if let Some(args) = arguments {
            msg["arguments"] = args;
        }
        let mut text = msg.to_string();
        text.push('\n');
        self.writer.write_all(text.as_bytes())?;
        loop {
            let reply = match self.read_message() {
                Ok(r) => r,
                // `quit` may close the connection before answering.
                Err(_) if command == "quit" => return Ok(Value::Null),
                Err(e) => return Err(e),
            };
            if let Some(ret) = reply.get("return") {
                return Ok(ret.clone());
            }
            if let Some(err) = reply.get("error") {
                let desc = err
                    .get("desc")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error");
                return Err(anyhow!("{command}: {desc}"));
            }
            // asynchronous event – ignore
        }
    }
}
