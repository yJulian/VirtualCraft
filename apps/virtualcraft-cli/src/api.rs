//! `virtualcraft-cli api serve|call`: the local API (see docs/api.md).

use std::io::Read;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use vc_api::{client::RpcError, signals, Client, Config, Server};

#[derive(Subcommand)]
pub enum ApiCommand {
    /// Serves the local API (named pipe / Unix socket) until Ctrl+C; running VMs are not affected
    Serve {
        /// Pipe name or socket path (default: per user; also VIRTUALCRAFT_API_ENDPOINT)
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Calls an API method and prints the result as JSON
    Call {
        method: String,
        /// Parameters as a JSON object; "-" reads them from stdin
        params: Option<String>,
        #[arg(long)]
        endpoint: Option<String>,
        /// Give up waiting for the answer after this many seconds
        #[arg(long, default_value_t = 3600)]
        timeout: u64,
        /// After the answer keep printing events (one JSON per line) until interrupted
        #[arg(long)]
        follow: bool,
    },
}

fn endpoint(arg: Option<String>) -> Option<String> {
    arg.or_else(|| std::env::var("VIRTUALCRAFT_API_ENDPOINT").ok().filter(|e| !e.is_empty()))
}

pub fn run(cmd: ApiCommand) -> Result<()> {
    match cmd {
        ApiCommand::Serve { endpoint: e } => {
            signals::install();
            let server = Server::start(Config { endpoint: endpoint(e), ..Config::default() })?;
            println!("VirtualCraft API {}.{} listening on {}", vc_api::PROTOCOL_MAJOR, vc_api::PROTOCOL_MINOR, server.endpoint());
            while !signals::stop_requested() {
                std::thread::sleep(Duration::from_millis(200));
            }
            server.shutdown();
            println!("API stopped; running VMs keep running.");
            Ok(())
        }
        ApiCommand::Call { method, params, endpoint: e, timeout, follow } => {
            let text = match params.as_deref() {
                None => "{}".to_string(),
                Some("-") => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s).context("read stdin")?;
                    s
                }
                Some(p) => p.to_string(),
            };
            let params: serde_json::Value = if text.trim().is_empty() { serde_json::json!({}) } else { serde_json::from_str(&text).context("the parameters are not valid JSON")? };
            let mut client = Client::connect(endpoint(e).as_deref())?;
            match client.call_timeout(&method, params, Duration::from_secs(timeout)) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                Err(err) => match err.downcast_ref::<RpcError>() {
                    Some(r) => {
                        eprintln!("{}", serde_json::json!({ "code": r.code, "name": r.name, "message": r.message }));
                        std::process::exit(1);
                    }
                    None => return Err(err),
                },
            }
            if follow {
                signals::install();
                while !signals::stop_requested() {
                    while let Some(ev) = client.events.pop_front() {
                        println!("{ev}");
                    }
                    match client.read_message(Duration::from_millis(250))? {
                        Some(m) if m["method"] == "event" => println!("{}", m["params"]),
                        Some(_) | None => {}
                    }
                }
            }
            Ok(())
        }
    }
}
