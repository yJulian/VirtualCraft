//! VirtualCraft local API: JSON-RPC 2.0 over a named pipe (Windows) or a
//! Unix socket (Linux), reachable by the current user only. See
//! `docs/api.md`.

pub mod client;
pub mod events;
pub mod jobs;
pub mod methods;
pub mod protocol;
pub mod server;
pub mod signals;
pub mod transport;

pub use client::Client;
pub use protocol::{ApiError, ErrorCode, PROTOCOL_MAJOR, PROTOCOL_MINOR};
pub use server::{Config, Server};
