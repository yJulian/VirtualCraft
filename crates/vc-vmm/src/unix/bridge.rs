//! Bridged networking on hosts without a backend yet (a TAP device or
//! AF_PACKET socket is the planned Linux route).

use std::net::Ipv4Addr;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;

use anyhow::{bail, Result};

use crate::nat::FrameSink;

/// Where Windows users get Npcap; kept for the shared UI text.
pub const NPCAP_URL: &str = "https://npcap.com";

/// A host network adapter that can be bridged.
#[derive(Debug, Clone)]
pub struct BridgeAdapter {
    pub name: String,
    pub description: String,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Option<Ipv4Addr>,
    pub wireless: bool,
}

/// Whether the packet capture library is there (Windows: Npcap).
pub fn npcap_installed() -> bool {
    false
}

pub fn list_adapters() -> Result<Vec<BridgeAdapter>, String> {
    Err("Bridged networking is only available on Windows hosts so far".into())
}

pub fn spawn(_adapter: &str, _mac: [u8; 6], _translate: Option<bool>, _from_guest: Receiver<Vec<u8>>, _to_guest: FrameSink) -> Result<JoinHandle<()>> {
    bail!("Bridged networking is only available on Windows hosts so far")
}
