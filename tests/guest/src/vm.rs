//! Drives `virtualcraft-cli` and the VMs it starts.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use vc_core::control::Channel;
use vc_core::monitor::Monitor;
use vc_core::{process, runtime, Library, VmBundle, VmState};

use crate::image::{Images, READY};

/// Set by Ctrl+C: every wait ends, so the VMs are still stopped and removed.
pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Limit for CLI commands that do not wait for a guest.
const CLI: Duration = Duration::from_secs(60);
/// Limit for one command in the guest.
pub const SHELL: Duration = Duration::from_secs(60);
const DIRECT_BOOT: Duration = Duration::from_secs(120);
const FIRMWARE_BOOT: Duration = Duration::from_secs(240);
const POWER_OFF: Duration = Duration::from_secs(60);

pub struct Host {
    cli: PathBuf,
    /// `VIRTUALCRAFT_HOME` of this run.
    pub home: PathBuf,
    /// Stretches every timeout (slow or nested hosts).
    scale: f64,
    calls: AtomicU32,
}

/// What `virtualcraft-cli host` says about the native backend.
pub struct Capabilities {
    /// Why the hypervisor cannot be used.
    pub unavailable: Option<String>,
    pub enlightenments: bool,
    pub summary: String,
    cpu_models: Vec<String>,
}

impl Capabilities {
    fn parse(text: &str) -> Self {
        let mut native = text.lines().skip_while(|l| !l.contains("] VirtualCraft native"));
        let title = native.next().unwrap_or_default().trim();
        let detail = native.next().unwrap_or_default().trim();
        let offered = text.split_once("Hyper-V enlightenments: ").map(|(_, t)| t.lines().next().unwrap_or_default());
        Capabilities {
            unavailable: (!title.starts_with("[ready]")).then(|| match title {
                "" => "virtualcraft-cli host does not list the native backend".into(),
                _ => detail.to_string(),
            }),
            enlightenments: offered.is_some_and(|s| s.contains("reference TSC page")),
            summary: title.trim_start_matches("[ready]").trim().to_string(),
            cpu_models: text
                .lines()
                .filter_map(|l| l.trim().strip_prefix('✔')?.split_whitespace().next().map(str::to_string))
                .collect(),
        }
    }

    pub fn runs_cpu_model(&self, model: &str) -> bool {
        self.cpu_models.iter().any(|m| m == model)
    }
}

/// Polls `done` until it returns something, the time is up (`None`) or the
/// run is interrupted.
pub fn poll<T>(limit: Duration, mut done: impl FnMut() -> Result<Option<T>>) -> Result<Option<T>> {
    let end = Instant::now() + limit;
    loop {
        if let Some(v) = done()? {
            return Ok(Some(v));
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            bail!("interrupted");
        }
        if Instant::now() > end {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Host {
    pub fn new(cli: PathBuf, home: PathBuf, scale: f64) -> Self {
        Host { cli, home, scale, calls: AtomicU32::new(0) }
    }

    pub fn limit(&self, t: Duration) -> Duration {
        t.mul_f64(self.scale)
    }

    pub fn capabilities(&self) -> Result<Capabilities> {
        Ok(Capabilities::parse(&self.cli(["host"])?))
    }

    pub fn cli<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Result<String> {
        self.cli_within(CLI, args)
    }

    /// Runs the CLI and returns its output. The output goes to a file, not a
    /// pipe: a started VMM may hold on to its launcher's handles, and a pipe
    /// would then not end before the VM does.
    pub fn cli_within<S: AsRef<OsStr>>(&self, limit: Duration, args: impl IntoIterator<Item = S>) -> Result<String> {
        self.cli_input(limit, args, None)
    }

    /// [`Self::cli_within`] with `input` on standard input (a passphrase, one line).
    pub fn cli_input<S: AsRef<OsStr>>(&self, limit: Duration, args: impl IntoIterator<Item = S>, input: Option<&str>) -> Result<String> {
        let mut cmd = Command::new(&self.cli);
        cmd.args(args).env("VIRTUALCRAFT_HOME", &self.home).stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
        let shown = format!("{:?}", cmd.get_args().collect::<Vec<_>>());
        let log = self.home.join(format!("cli-{}.log", self.calls.fetch_add(1, Ordering::Relaxed)));
        let out = File::create(&log)?;
        cmd.stdout(out.try_clone()?).stderr(out);
        let mut child = cmd.spawn().with_context(|| format!("start {}", self.cli.display()))?;
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            stdin.write_all(input.as_bytes()).context("write to standard input")?;
        }
        let status = match poll(self.limit(limit), || Ok(child.try_wait()?)) {
            Ok(Some(status)) => status,
            other => {
                let _ = child.kill();
                let _ = child.wait();
                other?;
                bail!("virtualcraft-cli {shown} did not finish in time:\n{}", read_lossy(&log));
            }
        };
        let text = read_lossy(&log);
        let _ = fs::remove_file(&log);
        ensure!(status.success(), "virtualcraft-cli {shown} failed ({status}):\n{}", text.trim());
        Ok(text)
    }

    pub fn bundles(&self) -> Vec<VmBundle> {
        Library::open_at(self.home.clone(), false).map(|l| l.bundles()).unwrap_or_default()
    }

    /// Creates a VM that boots kernel and initramfs directly into a shell.
    pub fn direct_vm(&self, images: &Images, name: &str, extra: &[&str]) -> Result<Vm<'_>> {
        let (kernel, initrd) = (images.kernel.to_string_lossy(), images.initrd.to_string_lossy());
        let boot = ["--kernel", &kernel, "--initrd", &initrd, "--cmdline", "console=ttyS0 rdinit=/vcinit", "--headless"];
        self.create(name, &[&boot, extra].concat(), Boot::Direct, None)
    }

    /// Creates a VM that boots the Alpine ISO through the firmware.
    pub fn iso_vm(&self, images: &Images, name: &str, extra: &[&str]) -> Result<Vm<'_>> {
        self.create(name, &[&["--iso", &images.iso.to_string_lossy()], extra].concat(), Boot::Firmware, None)
    }

    /// [`Self::iso_vm`] with `input` on the standard input of `create` (a passphrase).
    pub fn iso_vm_input(&self, images: &Images, name: &str, extra: &[&str], input: &str) -> Result<Vm<'_>> {
        self.create(name, &[&["--iso", &images.iso.to_string_lossy()], extra].concat(), Boot::Firmware, Some(input))
    }

    fn create(&self, name: &str, args: &[&str], boot: Boot, input: Option<&str>) -> Result<Vm<'_>> {
        // Without network and disks unless a test asks for them (the last
        // value of a repeated option would be an error, so look first).
        let mut all = vec!["create", name];
        for (option, value) in [("--memory", "768M"), ("--disk-size", "0"), ("--network", "none")] {
            if !args.contains(&option) {
                all.extend([option, value]);
            }
        }
        all.extend(args);
        self.cli_input(CLI, &all, input)?;
        let bundle = self.bundles().into_iter().find(|b| b.config.name == name).context("the new VM is not in the library")?;
        Ok(Vm { host: self, name: name.into(), bundle, boot, passphrase: None, pid: 0, tty: None, pos: 0, commands: 0 })
    }

    /// Copies the logs of all VMs to `dir` and removes the VMs. Returns the
    /// end of the logs for the failure report.
    pub fn clean_up(&self, dir: &Path) -> Result<String> {
        let mut report = String::new();
        // Also when interrupted: the CLI calls below have to run.
        let interrupted = INTERRUPTED.swap(false, Ordering::SeqCst);
        let mut failed = None;
        for vm in self.bundles() {
            let name = &vm.config.name;
            // Before `stop`, which removes the runtime file.
            let pid = runtime::load(&vm).map(|i| i.pid);
            for (path, label) in [(runtime::serial_log_path(&vm), "serial"), (runtime::process_log_path(&vm), "process")] {
                let text = clean(&read_lossy(&path));
                fs::write(dir.join(format!("{name}.{label}.log")), &text)?;
                let lines: Vec<&str> = text.lines().collect();
                report += &format!("--- {name}: {label} log, last lines\n");
                for l in &lines[lines.len().saturating_sub(60)..] {
                    report += &format!("    {l}\n");
                }
            }
            let stopped = if pid.is_some() { self.cli(["stop", "--force", name]).map(drop) } else { Ok(()) };
            let gone = |pid| poll(Duration::from_secs(10), || Ok((!process::process_alive(pid)).then_some(())));
            if let Some(pid) = pid.filter(|p| !matches!(gone(*p), Ok(Some(())))) {
                process::kill_process(pid);
                failed = Some(anyhow!("the VMM of {name} (PID {pid}) had to be killed"));
            }
            if let Err(e) = stopped.and_then(|_| self.cli(["remove", name, "--delete-files"])) {
                failed = Some(e.context(format!("remove {name}")));
            }
        }
        INTERRUPTED.store(interrupted, Ordering::SeqCst);
        failed.map_or(Ok(report), Err)
    }
}

/// Ends VMs that a killed run left behind and deletes its directory. Goes
/// through the monitor only: after a while a PID may belong to anything.
pub fn sweep(home: &Path) {
    let Ok(lib) = Library::open_at(home.to_path_buf(), false) else { return };
    for vm in lib.bundles() {
        if let Some(mut m) = runtime::load(&vm)
            .and_then(|i| Monitor::connect(&i, Channel::Monitor, Duration::from_millis(400)).ok())
        {
            let _ = m.execute("quit", None);
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    let _ = fs::remove_dir_all(home);
}

fn read_lossy(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

/// Console output from `from` on, one character per byte, so that positions
/// in the text are positions in the file.
fn read_console(path: &Path, from: u64) -> String {
    let mut buf = Vec::new();
    if let Ok(mut f) = File::open(path) {
        let _ = f.seek(SeekFrom::Start(from)).and_then(|_| f.read_to_end(&mut buf));
    }
    buf.iter().map(|b| if b.is_ascii() { *b as char } else { '?' }).collect()
}

/// Console output without carriage returns and escape sequences.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {}
            // CSI: parameters up to a final letter; other sequences: one character.
            '\x1b' => {
                if chars.next() == Some('[') {
                    let _ = chars.find(|c| ('@'..='~').contains(c));
                }
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Boot {
    Direct,
    Firmware,
}

pub struct Vm<'a> {
    host: &'a Host,
    pub name: String,
    pub bundle: VmBundle,
    boot: Boot,
    /// Of the encrypted TPM state.
    pub passphrase: Option<&'static str>,
    pid: u32,
    tty: Option<TcpStream>,
    /// How far the serial log has been read; it is appended to at each start.
    pos: u64,
    commands: u32,
}

impl Vm<'_> {
    /// Runs `virtualcraft-cli set` for this VM.
    pub fn set(&self, args: &[&str]) -> Result<()> {
        self.host.cli(["set", &self.name].iter().chain(args)).map(drop)
    }

    /// A command that reads the TPM passphrase and may convert or check
    /// live snapshots.
    pub fn tpm(&self, args: &[&str], passphrase: &str) -> Result<String> {
        self.host.cli_input(Duration::from_secs(180), args, Some(&format!("{passphrase}\n")))
    }

    /// Changes settings the CLI has no option for.
    pub fn configure(&mut self, change: impl FnOnce(&mut vc_core::VmConfig)) -> Result<()> {
        self.bundle = VmBundle::open(&self.bundle.root)?;
        change(&mut self.bundle.config);
        self.bundle.save()
    }

    pub fn start(&mut self) -> Result<()> {
        let line = self.passphrase.map(|p| format!("{p}\n"));
        self.start_with(line.as_deref())
    }

    /// Starts the VM; `input` is the TPM passphrase on standard input.
    pub fn start_with(&mut self, input: Option<&str>) -> Result<()> {
        self.pos = fs::metadata(runtime::serial_log_path(&self.bundle)).map_or(0, |m| m.len());
        let args: &[&str] = if input.is_some() { &["start", "--passphrase-stdin", &self.name] } else { &["start", &self.name] };
        self.host.cli_input(CLI, args.iter().map(|a| *a), input)?;
        let info = runtime::load(&self.bundle).context("a started VM has no runtime file")?;
        self.pid = info.pid;
        // The monitor answers before the machine is built or restored; console
        // input is dropped until then.
        poll(self.host.limit(CLI), || match runtime::state(&self.bundle) {
            VmState::Running => Ok(Some(())),
            VmState::Stopped => bail!("the VMM ended right after the start"),
            _ => Ok(None),
        })?
        .context("the VM does not get to the running state")?;
        let tty = runtime::open_console(&self.bundle)?;
        tty.set_write_timeout(Some(Duration::from_secs(5)))?;
        // The output is read from the log, which also has what came before
        // this connection. The VMM's copy to us still has to be taken off.
        let mut copy = tty.try_clone()?;
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while matches!(copy.read(&mut buf), Ok(n) if n > 0) {}
        });
        self.tty = Some(tty);
        Ok(())
    }

    /// Starts the VM and waits for its shell.
    pub fn boot(&mut self) -> Result<()> {
        self.start()?;
        self.wait_boot()
    }

    /// [`Self::boot`] with the TPM passphrase on standard input.
    pub fn boot_with(&mut self, input: &str) -> Result<()> {
        self.start_with(Some(input))?;
        self.wait_boot()
    }

    /// Waits for the shell of a (re)booting guest.
    pub fn wait_boot(&mut self) -> Result<()> {
        if self.boot == Boot::Direct {
            self.wait_for(READY, DIRECT_BOOT)?;
        } else {
            self.wait_for("login: ", FIRMWARE_BOOT)?;
            // getty may still drop input right after its prompt.
            let mut tries = 0;
            loop {
                self.send("root\n")?;
                match self.wait_for(":~# ", Duration::from_secs(10)) {
                    Ok(_) => break,
                    Err(e) if tries == 5 => return Err(e.context("log in as root")),
                    Err(_) => tries += 1,
                }
            }
        }
        self.sh("dmesg -n 1").context("first command in the guest").map(drop)
    }

    pub fn send(&mut self, text: &str) -> Result<()> {
        self.tty.as_mut().context("the VM is not started")?.write_all(text.as_bytes()).context("write to the serial console")
    }

    /// Waits until the guest prints `text`; returns the output up to it.
    pub fn wait_for(&mut self, text: &str, limit: Duration) -> Result<String> {
        self.wait_until(limit, &format!("“{text}” on the serial console"), |out| {
            out.find(text).map(|at| (out[..at].to_string(), at + text.len()))
        })
    }

    /// `find` gets the raw new output, returns a result and how much it used.
    fn wait_until<T>(&mut self, limit: Duration, what: &str, find: impl Fn(&str) -> Option<(T, usize)>) -> Result<T> {
        let path = runtime::serial_log_path(&self.bundle);
        let limit = self.host.limit(limit);
        let found = poll(limit, || {
            // Asked first, so that the last output is still searched.
            let alive = process::process_alive(self.pid);
            match find(&read_console(&path, self.pos)) {
                None if !alive => bail!("the VMM ended while waiting for {what}"),
                found => Ok(found),
            }
        })?;
        let (value, used) = found.with_context(|| format!("no {what} within {:.0} s", limit.as_secs_f64()))?;
        self.pos += used as u64;
        Ok(value)
    }

    /// Runs a command in the guest's shell; an exit code other than 0 is an
    /// error. Returns the trimmed output.
    pub fn sh(&mut self, cmd: &str) -> Result<String> {
        self.sh_within(SHELL, cmd)
    }

    pub fn sh_within(&mut self, limit: Duration, cmd: &str) -> Result<String> {
        self.commands += 1;
        let id = self.commands;
        // The quotes keep the markers out of the echoed command line.
        self.send(&format!("echo VC''B{id}; {cmd}; echo VC''E{id}=$?.\n"))?;
        let (out, code) = self
            .wait_until(limit, "end of the command", |raw| parse_command(raw, id))
            .with_context(|| format!("guest command: {cmd}"))?;
        ensure!(code == 0, "guest command failed with {code}: {cmd}\n{out}");
        Ok(out)
    }

    /// Sends a command that ends the shell (poweroff, reboot).
    pub fn sh_last(&mut self, cmd: &str) -> Result<()> {
        self.send(&format!("{cmd}\n"))
    }

    /// Waits until the VMM has ended by itself with a guest power-off.
    pub fn wait_power_off(&mut self) -> Result<()> {
        self.wait_exit()?;
        let log = self.process_log();
        ensure!(log.contains("VM stopped: PowerOff"), "the VM did not end with a power-off:\n{log}");
        let list = self.host.cli(["list", "--json"])?;
        let list: serde_json::Value = serde_json::from_str(&list).context("list --json")?;
        let state = list.as_array().and_then(|l| l.iter().find(|v| v["name"] == self.name.as_str())).map(|v| &v["state"]);
        ensure!(state.is_some_and(|s| s == "Powered off"), "list shows {state:?} after the power-off");
        Ok(())
    }

    pub fn wait_exit(&mut self) -> Result<()> {
        let limit = self.host.limit(POWER_OFF);
        poll(limit, || Ok((!process::process_alive(self.pid)).then_some(())))?
            .with_context(|| format!("the VM is still running {:.0} s after the power-off", limit.as_secs_f64()))?;
        self.disconnect();
        Ok(())
    }

    /// Pulls the plug.
    pub fn kill(&mut self) -> Result<()> {
        self.host.cli(["stop", "--force", &self.name])?;
        self.wait_exit()
    }

    fn disconnect(&mut self) {
        if let Some(tty) = self.tty.take() {
            let _ = tty.shutdown(Shutdown::Both);
        }
    }


    /// `process.log` of the current or last start.
    pub fn process_log(&self) -> String {
        read_lossy(&runtime::process_log_path(&self.bundle))
    }
}

/// Output and exit code of command `id` once both markers are there.
fn parse_command(raw: &str, id: u32) -> Option<((String, i32), usize)> {
    let begin = format!("VCB{id}\r\n");
    let end = format!("VCE{id}=");
    let from = raw.find(&begin)? + begin.len();
    let to = from + raw[from..].find(&end)?;
    let code_at = to + end.len();
    // The dot ends the number: without it the rest is still on its way.
    let code_len = raw[code_at..].find('.')?;
    let code = raw[code_at..code_at + code_len].parse().ok()?;
    Some(((clean(&raw[from..to]).trim().to_string(), code), code_at + code_len + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_output_is_cut_out() {
        let raw = "\r\n# echo VC''B7; uname; echo VC''E7=$?.\r\nVCB7\r\n\x1b[1mLinux\x1b[0m\r\nVCE7=0.\r\n# ";
        let ((out, code), used) = parse_command(raw, 7).unwrap();
        assert_eq!((out.as_str(), code), ("Linux", 0));
        assert_eq!(&raw[used..], "\r\n# ");
        assert_eq!(parse_command(raw, 8), None);
        // Still arriving.
        assert_eq!(parse_command("VCB7\r\nx\r\nVCE7=12", 7), None);
    }

    #[test]
    fn capabilities_from_the_host_command() {
        let ready = "[ready] VirtualCraft native (KVM) 0.1.0\n    KVM API 12\n    ✔ KVM: Intel, TSC 2.61 GHz; \
                     Hyper-V enlightenments: reference TSC page, SynIC\n\nCPU models (native backend):\n    \
                     ✔ host       Host\n    ✔ x86-64-v3  AVX2\n    ✘ x86-64-v4  lacks avx512f\n";
        let c = Capabilities::parse(ready);
        assert!(c.unavailable.is_none() && c.enlightenments);
        assert!(c.runs_cpu_model("x86-64-v3") && !c.runs_cpu_model("x86-64-v4"));
        let c = Capabilities::parse("[unavailable] VirtualCraft native (KVM) 0.1.0\n    /dev/kvm: permission denied\n");
        assert_eq!(c.unavailable.as_deref(), Some("/dev/kvm: permission denied"));
        assert!(Capabilities::parse("").unavailable.is_some());
    }
}
