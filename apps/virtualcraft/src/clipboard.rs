//! Clipboard sync while a VM display is open: text copied on the host goes to
//! the guest and the other way round, depending on `display.clipboard`.
//!
//! The guest side is the VMM's `vc-clipboard-get/-set` (see `vc_core::runtime::
//! ClipboardLink`). Echo loops are avoided by remembering the last text each
//! side handed over (hash) and the guest's change counter.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vc_core::runtime::ClipboardLink;
use vc_core::{ClipboardMode, VmBundle};

const POLL: Duration = Duration::from_millis(300);

fn hash(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// Runs the sync on a background thread until `stop` is set.
pub fn spawn(vm: &VmBundle, stop: Arc<AtomicBool>) {
    let mode = vm.config.display.clipboard;
    if mode == ClipboardMode::Off {
        return;
    }
    let vm = vm.clone();
    std::thread::spawn(move || run(&vm, mode, &stop));
}

fn run(vm: &VmBundle, mode: ClipboardMode, stop: &AtomicBool) {
    let Ok(mut host) = arboard::Clipboard::new() else { return };
    // Hash of the host text the guest already has (or gave us).
    let mut synced: Option<u64> = None;
    let mut serial: Option<u64> = None;
    let mut link: Option<ClipboardLink> = None;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(POLL);
        if link.is_none() {
            match ClipboardLink::open(vm) {
                Ok(l) => link = Some(l),
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
        }
        if step(link.as_mut().unwrap(), &mut host, mode, &mut synced, &mut serial).is_err() {
            // The VM restarted or the VMM has no clipboard: reconnect later.
            link = None;
            serial = None;
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

fn step(
    link: &mut ClipboardLink,
    host: &mut arboard::Clipboard,
    mode: ClipboardMode,
    synced: &mut Option<u64>,
    serial: &mut Option<u64>,
) -> anyhow::Result<()> {
    let guest = link.get()?;
    // Guest to host: the first reading is the baseline, not news.
    if let Some(seen) = *serial {
        if seen != guest.serial && mode == ClipboardMode::Both {
            *synced = Some(hash(&guest.text));
            let _ = host.set_text(guest.text.clone());
        }
    }
    *serial = Some(guest.serial);
    // Host to guest.
    if let Ok(text) = host.get_text() {
        let h = hash(&text);
        if *synced != Some(h) && !text.is_empty() {
            // Without a guest agent there is nobody to take it: try again later.
            if link.set(&text)? {
                *synced = Some(h);
            }
        }
    }
    Ok(())
}
