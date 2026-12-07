//! Files dropped on the VM display go into the guest: the VMM's
//! `vc-drop-files` takes them (agent in Windows guests, the clipboard of
//! open-vm-tools in Linux guests), `vc-drop-status` reports the progress.
//! Runs as a background thread; progress goes to the status bar, the result
//! to a toast.

use std::path::PathBuf;
use std::time::Duration;

use vc_core::runtime::DropLink;
use vc_core::VmBundle;

/// What the drop thread reports.
pub enum Report {
    /// Text for the status bar; `None` when the drop is over.
    Progress(Option<String>),
    /// A message for the toast area (`true`: an error).
    Notice(String, bool),
}

/// Starts dropping `paths` into the VM.
pub fn spawn(vm: &VmBundle, paths: Vec<PathBuf>, report: impl Fn(Report) + Send + 'static) {
    let vm = vm.clone();
    std::thread::spawn(move || {
        let result = run(&vm, &paths, &report);
        report(Report::Progress(None));
        match result {
            Ok(note) => report(Report::Notice(note, false)),
            Err(e) => report(Report::Notice(format!("Dropping into the VM failed: {e:#}"), true)),
        }
    });
}

fn run(vm: &VmBundle, paths: &[PathBuf], report: &impl Fn(Report)) -> anyhow::Result<String> {
    report(Report::Progress(Some("Dropping files into the VM …".into())));
    let mut link = DropLink::open(vm)?;
    let mut status = link.drop_files(paths)?;
    while status.running() {
        report(Report::Progress(Some(status.progress_text())));
        std::thread::sleep(Duration::from_millis(250));
        status = link.status()?;
    }
    status.outcome().map_err(|e| anyhow::anyhow!(e))
}