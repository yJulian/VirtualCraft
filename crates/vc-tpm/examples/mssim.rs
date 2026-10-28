//! Serves the TPM over the TCP protocol of Microsoft's TPM simulator, so
//! that tools built on tpm2-tss can talk to it (`--tcti mssim:host=…`).
//!
//! ```text
//! cargo run -p vc-tpm --example mssim -- [state.json] [port] [EK CA directory]
//! tpm2_startup -c -T mssim:host=127.0.0.1,port=2321
//! ```
//!
//! The command port is `port`, the platform port (power, NV, cancel
//! signals) `port + 1`. Power-on starts a TPM from the state file, as a
//! VM boot would. With a CA directory, the EK certificates are provisioned
//! first (as the VMM does with the library's CA).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use vc_tpm::{EkCa, Tpm};

const SEND_COMMAND: u32 = 8;
const REMOTE_HANDSHAKE: u32 = 15;
const SESSION_END: u32 = 20;
const STOP: u32 = 21;
const POWER_ON: u32 = 1;
const POWER_OFF: u32 = 2;

fn read_u32(s: &mut TcpStream) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn command_port(mut s: TcpStream, tpm: Arc<Mutex<Tpm>>) -> std::io::Result<()> {
    loop {
        match read_u32(&mut s)? {
            SEND_COMMAND => {
                let mut locality = [0u8; 1];
                s.read_exact(&mut locality)?;
                let len = read_u32(&mut s)? as usize;
                let mut cmd = vec![0u8; len];
                s.read_exact(&mut cmd)?;
                let resp = tpm.lock().unwrap().execute(&cmd, locality[0]);
                s.write_all(&(resp.len() as u32).to_be_bytes())?;
                s.write_all(&resp)?;
                s.write_all(&0u32.to_be_bytes())?;
            }
            REMOTE_HANDSHAKE => {
                read_u32(&mut s)?; // client version
                s.write_all(&1u32.to_be_bytes())?;
                s.write_all(&0u32.to_be_bytes())?; // flags
                s.write_all(&0u32.to_be_bytes())?;
            }
            SESSION_END | STOP => return Ok(()),
            _ => s.write_all(&0u32.to_be_bytes())?,
        }
    }
}

/// The TPM is powered from the start; clients signal power-on on every
/// connect, which (as in the reference simulator) only matters after a
/// power-off.
static POWERED: AtomicBool = AtomicBool::new(true);

fn platform_port(mut s: TcpStream, tpm: Arc<Mutex<Tpm>>, state: Option<PathBuf>) -> std::io::Result<()> {
    loop {
        match read_u32(&mut s)? {
            SESSION_END | STOP => return Ok(()),
            POWER_ON => {
                if !POWERED.swap(true, Ordering::SeqCst) {
                    *tpm.lock().unwrap() = Tpm::open(state.as_deref()).expect("open TPM state");
                }
                s.write_all(&0u32.to_be_bytes())?;
            }
            POWER_OFF => {
                POWERED.store(false, Ordering::SeqCst);
                s.write_all(&0u32.to_be_bytes())?;
            }
            _ => s.write_all(&0u32.to_be_bytes())?,
        }
    }
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let state = args.next().map(PathBuf::from);
    let port: u16 = args.next().map_or(Ok(2321), |p| p.parse())?;
    let mut tpm = Tpm::open(state.as_deref())?;
    if let Some(dir) = args.next() {
        tpm.provision_ek_certificates(&EkCa::load_or_create(dir.as_ref())?)?;
    }
    let tpm = Arc::new(Mutex::new(tpm));
    let commands = TcpListener::bind(("127.0.0.1", port))?;
    let platform = TcpListener::bind(("127.0.0.1", port + 1))?;
    println!("TPM simulator on ports {port}/{}", port + 1);
    {
        let tpm = tpm.clone();
        std::thread::spawn(move || {
            for s in platform.incoming().flatten() {
                let (tpm, state) = (tpm.clone(), state.clone());
                std::thread::spawn(move || platform_port(s, tpm, state));
            }
        });
    }
    for s in commands.incoming().flatten() {
        let tpm = tpm.clone();
        std::thread::spawn(move || {
            if let Err(e) = command_port(s, tpm) {
                if e.kind() != std::io::ErrorKind::UnexpectedEof {
                    eprintln!("connection: {e}");
                }
            }
        });
    }
    Ok(())
}
