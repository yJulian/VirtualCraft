//! The test cases. Each one creates its VMs, the runner removes them.

use std::ffi::OsStr;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use vc_core::control::{AuthError, Channel};
use vc_core::monitor::Monitor;
use vc_core::runtime::{Credential, RuntimeInfo};
use vc_core::{DiskInterface, NicModel};

use crate::image::{self, Images};
use crate::vm::{poll, Capabilities, Host, Vm};

pub struct Env<'a> {
    pub host: &'a Host,
    pub caps: &'a Capabilities,
    pub images: &'a Images,
}

pub enum Outcome {
    Passed,
    Skipped(String),
}
use Outcome::{Passed, Skipped};

type Test = fn(&Env) -> Result<Outcome>;

pub struct Case {
    pub name: &'static str,
    pub about: &'static str,
    /// Uses Hyper-V enlightenments; skipped where the host offers none.
    pub enlightened: bool,
    pub run: Test,
}

const fn case(name: &'static str, about: &'static str, run: Test) -> Case {
    Case { name, about, enlightened: false, run }
}

const fn enlightened(name: &'static str, run: Test) -> Case {
    Case { name, about: "the same with Hyper-V enlightenments", enlightened: true, run }
}

pub const CASES: &[Case] = &[
    case("direct-boot", "kernel + initramfs to a serial shell, poweroff", |e| direct_boot(e, false)),
    enlightened("direct-boot+hv", |e| direct_boot(e, true)),
    case("smp", "4 vCPUs, all of them run code", |e| smp(e, false)),
    enlightened("smp+hv", |e| smp(e, true)),
    case("cpu-model-v2", "x86-64-v2 hides AVX and XSAVE", |e| cpu_model(e, "x86-64-v2", &["sse4_2", "popcnt"], &["avx", "xsave"])),
    case("cpu-model-v3", "x86-64-v3 has AVX2 but not PCID", |e| cpu_model(e, "x86-64-v3", &["avx2", "bmi2"], &["avx512f", "pcid"])),
    case("disks", "virtio, NVMe, SATA: write, read back, cold boot, check from the host", disks),
    case("reboot", "reboot in the guest, reset from the host", reboot),
    case("halt", "a halted guest counts as powered off", halt),
    case("nat", "virtio-net: DHCP, DNS, TCP to the host and through a port forward", nat_virtio),
    case("control", "monitor, session and console take nobody without the VM's key: host programs, its guest, other guests", control),
    case("snapshot", "live snapshot round trip: RAM, processes, disk", |e| snapshot(e, false)),
    enlightened("snapshot+hv", |e| snapshot(e, true)),
    case("snapshot-crypt", "encrypted VM: no guest memory readable in its files, conversion, restore, damaged and replaced states", encrypted_snapshot),
    case("cpu-limit", "CPU limit: slower as asked, changed while running, guest healthy, snapshot and power-off stay prompt", cpu_limit),
    case("disk-limit", "disk limits on virtio, NVMe, SATA and IDE; a snapshot does not wait for the queue or lose it", disk_limit),
    case("large-pages", "large pages: visible fallback, require, balloon, free page reporting, snapshot", large_pages),
    case("uefi-iso", "UEFI boot of the ISO, DVD, e1000 NAT, reboot, ACPI shutdown", |e| iso(e, "uefi", false)),
    enlightened("uefi-iso+hv", |e| iso(e, "uefi", true)),
    case("bios-iso", "the same through SeaBIOS", |e| iso(e, "bios", false)),
    case("sandbox", "what needs the host: shares, CD change, TPM, vsock, VNC, screenshot, saving, VM network", sandbox),
    case("tpm-encrypted", "TPM state encrypted from the creation: never plain, found by the firmware, starts again", tpm_encrypted),
];

fn on_off(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

/// The guest sees the hypervisor interface the VM is set to.
fn check_hypervisor(vm: &mut Vm, hv: bool) -> Result<()> {
    let found = vm.sh("dmesg | grep 'Hypervisor detected'")?;
    let expected = if hv { "Microsoft Hyper-V" } else { "VMware" };
    ensure!(found.contains(expected), "expected {expected}, the guest says: {found}");
    if hv {
        let clocks = vm.sh("cat /sys/devices/system/clocksource/clocksource0/available_clocksource")?;
        ensure!(clocks.contains("hyperv_clocksource_tsc_page"), "no Hyper-V clock source: {clocks}");
    }
    Ok(())
}

fn power_off(vm: &mut Vm) -> Result<Outcome> {
    vm.sh_last("poweroff -f")?;
    vm.wait_power_off()?;
    Ok(Passed)
}

fn direct_boot(e: &Env, hv: bool) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "direct", &["--cpus", "1"])?;
    vm.set(&["--enlightenments", on_off(hv)])?;
    vm.boot()?;
    check_hypervisor(&mut vm, hv)?;
    // The clock runs, and at about the right speed.
    let slept = vm.sh("a=$(cut -d. -f1 /proc/uptime); sleep 3; b=$(cut -d. -f1 /proc/uptime); echo $((b-a))")?;
    ensure!(matches!(slept.as_str(), "3" | "4" | "5"), "sleep 3 took {slept} s of uptime");
    power_off(&mut vm)
}

fn smp(e: &Env, hv: bool) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "smp", &["--cpus", "4"])?;
    vm.set(&["--enlightenments", on_off(hv)])?;
    vm.boot()?;
    let online = vm.sh("cat /sys/devices/system/cpu/online")?;
    ensure!(online == "0-3", "CPUs online: {online}");
    // Two jobs per CPU, with a result that can be compared.
    let sums = vm.sh("for i in 1 2 3 4 5 6 7 8; do (seq 1 2000000 | md5sum) & done | sort | uniq -c | xargs")?;
    ensure!(sums.starts_with("8 ") && sums.split_whitespace().count() == 3, "parallel results differ: {sums}");
    // User time in ticks; all the work before was a few shell commands.
    let busy = vm.sh("awk '/^cpu[0-9]/ && $2 > 10' /proc/stat | wc -l")?;
    ensure!(busy == "4", "only {busy} of 4 CPUs did any work");
    power_off(&mut vm)
}

fn cpu_model(e: &Env, model: &str, has: &[&str], lacks: &[&str]) -> Result<Outcome> {
    if !e.caps.runs_cpu_model(model) {
        return Ok(Skipped(format!("this host cannot run {model}")));
    }
    let mut vm = e.host.direct_vm(e.images, "cpu", &["--cpus", "2", "--cpu-model", model])?;
    vm.boot()?;
    let flags = vm.sh("grep -m1 ^flags /proc/cpuinfo")?;
    let flag = |f: &str| flags.split_whitespace().any(|x| x == f);
    for f in has {
        ensure!(flag(f), "{model} without {f}: {flags}");
    }
    for f in lacks {
        ensure!(!flag(f), "{model} shows {f}: {flags}");
    }
    power_off(&mut vm)
}

const MIB: u64 = 1 << 20;

fn disks(e: &Env) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "disks", &["--cpus", "2", "--memory", "1G", "--disk-size", "256M"])?;
    e.host.cli(["disk", "add", "disks", "--size", "256M"])?;
    e.host.cli(["disk", "add", "disks", "--size", "256M", "--format", "raw"])?;
    vm.configure(|c| {
        c.disks[1].interface = DiskInterface::Nvme;
        c.disks[2].interface = DiskInterface::Sata;
    })?;
    let files: Vec<PathBuf> = vm.bundle.config.disks.iter().map(|d| vm.bundle.resolve(&d.file)).collect();
    // Data from the host: only the raw image can be written directly.
    let from_host = image::pattern(1, 8 << 20);
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(&files[2])?;
        f.seek(SeekFrom::Start(200 * MIB))?;
        f.write_all(&from_host)?;
    }

    let devices = ["/dev/vda", "/dev/nvme0n1", "/dev/sda"];
    let read_back = |dev: &str| {
        format!("echo 3 > /proc/sys/vm/drop_caches; dd if={dev} bs=1M skip=3 count=32 2>/dev/null | sha256sum | cut -c1-64")
    };
    vm.boot()?;
    let host_sum = vm.sh("dd if=/dev/sda bs=1M skip=200 count=8 2>/dev/null | sha256sum | cut -c1-64")?;
    ensure!(host_sum == image::sha256(&from_host[..])?, "the guest reads other data than the host wrote");
    let mut sums = Vec::new();
    for dev in devices {
        let size = vm.sh(&format!("cat /sys/block/{}/size", dev.trim_start_matches("/dev/")))?;
        ensure!(size == (256 * MIB / 512).to_string(), "{dev} has {size} sectors");
        // The same data in a file and on the disk: large blocks through the
        // page cache, then small ones past it on top.
        vm.sh("dd if=/dev/urandom of=/tmp/a bs=1M count=32 2>/dev/null; dd if=/dev/urandom of=/tmp/b bs=4k count=500 2>/dev/null")?;
        vm.sh(&format!("dd if=/tmp/a of={dev} bs=1M seek=3 conv=fsync 2>/dev/null"))?;
        vm.sh(&format!("dd if=/tmp/b of={dev} bs=4k seek=1000 oflag=direct conv=fsync 2>/dev/null"))?;
        vm.sh("dd if=/tmp/b of=/tmp/a bs=4k seek=232 conv=notrunc 2>/dev/null")?;
        let written = vm.sh("sha256sum /tmp/a | cut -c1-64")?;
        let read = vm.sh(&read_back(dev))?;
        ensure!(read == written, "{dev}: read {read}, written {written}");
        sums.push(read);
    }
    power_off(&mut vm)?;

    vm.boot().context("second boot")?;
    for (dev, sum) in devices.iter().zip(&sums) {
        ensure!(vm.sh(&read_back(dev))? == *sum, "{dev}: other data after a cold boot");
    }
    power_off(&mut vm)?;

    for ((file, dev), sum) in files.iter().zip(devices).zip(&sums) {
        let mut raw = file.clone();
        if file.extension() == Some(OsStr::new("vhdx")) {
            raw.set_extension("check.img");
            let args = ["disk", "convert", "--to", "raw", "--output"].map(OsStr::new);
            e.host.cli(args.into_iter().chain([raw.as_os_str(), file.as_os_str()]))?;
        }
        ensure!(image::sha256_range(&raw, 3 * MIB, 32 * MIB)? == *sum, "{dev}: {} holds other data", file.display());
    }
    Ok(Passed)
}

fn reboot(e: &Env) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "reboot", &["--cpus", "2"])?;
    vm.boot()?;
    vm.sh("echo 1 > /tmp/old")?;
    vm.sh_last("reboot -f")?;
    vm.wait_boot().context("after reboot -f")?;
    vm.sh("test ! -e /tmp/old; echo 1 > /tmp/old").context("the guest did not reboot")?;
    e.host.cli(["reset", "reboot"])?;
    vm.wait_boot().context("after a reset from the host")?;
    vm.sh("test ! -e /tmp/old").context("the guest was not reset")?;
    power_off(&mut vm)
}

fn halt(e: &Env) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "halt", &["--cpus", "2"])?;
    vm.boot()?;
    vm.sh_last("halt -f")?;
    vm.wait_power_off()?;
    Ok(Passed)
}

fn nat_virtio(e: &Env) -> Result<Outcome> {
    let port = free_port()?;
    let forward = format!("{port}:7777");
    let mut vm = e.host.direct_vm(e.images, "nat", &["--cpus", "2", "--network", "user", "--forward", &forward])?;
    vm.boot()?;
    nat(e, &mut vm, port)?;
    power_off(&mut vm)
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn set_timeouts(s: &TcpStream, limit: Duration) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(limit))?;
    s.set_write_timeout(Some(limit))?;
    Ok(())
}

/// DHCP, DNS and TCP in both directions. `port` on the host is forwarded to
/// 7777 in the guest.
fn nat(e: &Env, vm: &mut Vm, port: u16) -> Result<()> {
    vm.sh("ip link set lo up; ip link set eth0 up && udhcpc -i eth0 -n -q -t 10")?;
    let lease = vm.sh("ip -4 addr show dev eth0; ip route")?;
    ensure!(lease.contains("inet 10.0.2.15/24") && lease.contains("default via 10.0.2.2"), "unexpected lease:\n{lease}");

    // Only names that the host itself can resolve (it may be offline).
    let name = "dl-cdn.alpinelinux.org";
    if (name, 80).to_socket_addrs().is_ok() {
        vm.sh(&format!("nslookup {name} 10.0.2.3")).context("DNS through the NAT")?;
    } else {
        println!("    DNS not tested: the host cannot resolve {name}");
    }

    // Guest to host: everything comes back once the guest has finished
    // sending, which also covers half-closed connections.
    let limit = e.host.limit(Duration::from_secs(60));
    let server = TcpListener::bind("127.0.0.1:0")?;
    server.set_nonblocking(true)?;
    let host_port = server.local_addr()?.port();
    let echo = std::thread::spawn(move || -> Result<usize> {
        let accepted = poll(limit, || match server.accept() {
            Ok((stream, _)) => Ok(Some(stream)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        })?;
        let mut s = accepted.context("no connection from the guest")?;
        set_timeouts(&s, limit)?;
        let mut data = Vec::new();
        s.read_to_end(&mut data)?;
        s.write_all(&data)?;
        s.shutdown(Shutdown::Write)?;
        Ok(data.len())
    });
    vm.sh("dd if=/dev/urandom of=/tmp/up bs=1M count=8 2>/dev/null")?;
    let sent = vm.sh(&format!("nc 10.0.2.2 {host_port} </tmp/up >/tmp/down"));
    let echoed = echo.join().map_err(|_| anyhow!("the echo server panicked"))?.context("echo server on the host")?;
    sent?;
    ensure!(echoed == 8 << 20, "the host got {echoed} bytes instead of 8 MiB");
    vm.sh("cmp /tmp/up /tmp/down").context("data echoed by the host")?;

    // Host to guest through the forwarded port, both directions at once.
    let up = image::pattern(2, 3 << 20);
    vm.sh("(nc -l -p 7777 </tmp/up >/tmp/in; echo done >/tmp/in.done) >/dev/null 2>&1 & true")?;
    vm.sh("for i in 1 2 3 4 5 6 7 8 9 10; do netstat -ltn | grep -q :7777 && break; sleep 1; done")?;
    let mut s = TcpStream::connect(("127.0.0.1", port)).context("connect to the forwarded port")?;
    set_timeouts(&s, limit)?;
    let mut sender = s.try_clone()?;
    let data = up.clone();
    let send = std::thread::spawn(move || sender.write_all(&data).and_then(|_| sender.shutdown(Shutdown::Write)));
    let mut down = Vec::new();
    s.read_to_end(&mut down).context("read from the guest's server")?;
    send.join().map_err(|_| anyhow!("the sender panicked"))?.context("send to the guest's server")?;
    let guest = vm.sh("for i in 1 2 3 4 5 6 7 8 9 10; do test -e /tmp/in.done && break; sleep 1; done; sha256sum /tmp/up /tmp/in | cut -c1-64")?;
    let host = format!("{}\n{}", image::sha256(&down[..])?, image::sha256(&up[..])?);
    ensure!(guest == host, "data through the port forward differs (down, up):\nguest {guest}\nhost  {host}");
    Ok(())
}

/// The control ports of two VMs, tried from the host and from inside a guest.
fn control(e: &Env) -> Result<Outcome> {
    const QUERY: &str = r#"{"execute":"query-status"}"#;
    let mut vm = e.host.direct_vm(e.images, "control", &["--network", "user"])?;
    let mut other = e.host.direct_vm(e.images, "control2", &[])?;
    vm.boot()?;
    other.boot()?;
    vm.sh("ip link set lo up; ip link set eth0 up && udhcpc -i eth0 -n -q -t 10")?;
    let load = |vm: &Vm| vc_core::runtime::load(&vm.bundle).context("no runtime file");
    let ports = |i: &RuntimeInfo| [(Channel::Monitor, i.monitor_port), (Channel::Session, i.session_port), (Channel::Serial, i.serial_port)];
    let (own, others) = (load(&vm)?, load(&other)?);
    // What a stranger may see: a greeting without anything about the VM.
    let harmless = |text: &str| {
        let lines: Vec<_> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let greeting = lines.first().is_some_and(|l| l.starts_with(r#"{"VirtualCraft-Auth":1,"nonce":""#));
        greeting && lines[1..].iter().all(|l| *l == r#"{"error":"not authenticated"}"#)
    };

    // A program on the host: without a key, and with that of another VM.
    let wrong = RuntimeInfo { credential: own.credential.clone(), ..others.clone() };
    for (channel, port) in ports(&others) {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        set_timeouts(&s, Duration::from_secs(20))?;
        s.write_all(format!("{QUERY}\n").as_bytes())?;
        let mut text = Vec::new();
        let _ = s.read_to_end(&mut text);
        let text = String::from_utf8_lossy(&text).into_owned();
        ensure!(harmless(&text), "{} without a key: {text}", channel.name());
        let Err(refusal) = wrong.connect(channel, Duration::from_secs(5)) else { bail!("{} takes another VM's key", channel.name()) };
        ensure!(AuthError::caused(&refusal), "{} with another VM's key: {refusal:#}", channel.name());
        others.connect(channel, Duration::from_secs(5)).with_context(|| format!("{} with the right key", channel.name()))?;
    }

    // The guest: its own VM's ports are closed to it ...
    for (channel, port) in ports(&own) {
        let out = vm.sh(&format!("(echo '{QUERY}'; sleep 1) | nc -w 5 10.0.2.2 {port}; echo rc=$?"))?;
        ensure!(out.contains("rc=1") && !out.contains("VirtualCraft"), "the guest got through to its own {}: {out}", channel.name());
    }
    // ... and it can connect to another VM's, as to any service of the host, but not use them.
    for (channel, port) in ports(&others) {
        let out = vm.sh(&format!("(echo '{QUERY}'; echo '{{\"execute\":\"stop\"}}'; sleep 1) | nc -w 5 10.0.2.2 {port} >/tmp/out 2>/dev/null; cat /tmp/out"))?;
        ensure!(harmless(&out), "another guest got through to the {}: {out}", channel.name());
    }
    ensure!(vc_core::runtime::state(&other.bundle) == vc_core::VmState::Running, "the other VM was paused");
    other.sh("true").context("the other VM's console")?;
    ensure!(!other.process_log().contains(&*key_text(&others)?), "the key is in the log");
    other.kill()?;
    ensure!(!other.bundle.control_dir().exists(), "the key outlives the VM");

    // Opened on purpose: a plain byte stream, only for the console.
    other.set(&["--serial-open", "true"])?;
    other.boot()?;
    let others = load(&other)?;
    let mut s = TcpStream::connect(("127.0.0.1", others.serial_port))?;
    set_timeouts(&s, e.host.limit(Duration::from_secs(20)))?;
    s.write_all(b"echo open-$((40+2))\n")?;
    let mut text = String::new();
    while !text.contains("open-42") {
        let mut buf = [0; 256];
        let n = s.read(&mut buf).with_context(|| format!("open console, so far: {text}"))?;
        ensure!(n > 0, "the open console was closed after: {text}");
        text += &String::from_utf8_lossy(&buf[..n]);
    }
    let bare = RuntimeInfo { credential: Credential::Legacy, ..others };
    ensure!(Monitor::connect(&bare, Channel::Monitor, Duration::from_secs(5)).is_err(), "the monitor is open as well");
    power_off(&mut other)?;
    power_off(&mut vm)
}

/// The key of a running VM as it would show up in a file.
fn key_text(info: &RuntimeInfo) -> Result<String> {
    match &info.credential {
        Credential::Key(key) => Ok(key.to_hex().to_string()),
        other => bail!("the VM runs without a key: {other:?}"),
    }
}

fn snapshot(e: &Env, hv: bool) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "snap", &["--cpus", "2", "--disk-size", "256M"])?;
    vm.set(&["--enlightenments", on_off(hv)])?;
    vm.boot()?;
    const RAM: &str = "sha256sum /tmp/ram | cut -c1-64";
    const DISK: &str = "echo 3 > /proc/sys/vm/drop_caches; dd if=/dev/vda bs=1M count=16 2>/dev/null | sha256sum | cut -c1-64";
    vm.sh("echo before > /tmp/marker; dd if=/dev/urandom of=/tmp/ram bs=1M count=64 2>/dev/null")?;
    vm.sh("dd if=/dev/urandom of=/dev/vda bs=1M count=16 conv=fsync 2>/dev/null")?;
    let (ram, disk) = (vm.sh(RAM)?, vm.sh(DISK)?);
    // A process that has to go on after the restore.
    vm.sh("(n=0; while :; do n=$((n+1)); echo $n > /tmp/count; sleep 1; done) >/dev/null 2>&1 & true")?;

    e.host.cli_within(Duration::from_secs(180), ["snapshot", "create", "snap", "one"])?;
    vm.sh("echo after > /tmp/marker; rm /tmp/ram; dd if=/dev/zero of=/dev/vda bs=1M count=16 conv=fsync 2>/dev/null")
        .context("the VM has to go on after the snapshot")?;
    ensure!(vm.sh(DISK)? != disk, "the disk was not overwritten");
    vm.kill()?;

    e.host.cli(["snapshot", "restore", "snap", "one"])?;
    vm.start()?;
    let marker = vm.sh("cat /tmp/marker").context("first command after the restore")?;
    let log = vm.process_log();
    ensure!(log.contains("Resumed from snapshot state"), "the VM did not resume:\n{log}");
    ensure!(marker == "before", "the marker in RAM says: {marker}");
    ensure!(vm.sh(RAM)? == ram, "64 MiB of guest memory differ after the restore");
    ensure!(vm.sh(DISK)? == disk, "the disk differs after the restore");
    vm.sh("a=$(cat /tmp/count); sleep 4; test $(cat /tmp/count) -gt $a").context("the background process stopped")?;
    check_hypervisor(&mut vm, hv)?;
    power_off(&mut vm)
}

/// The files of the VM that contain `text`.
fn files_with(vm: &Vm, text: &str) -> Result<Vec<PathBuf>> {
    fn walk(dir: &std::path::Path, text: &[u8], out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                walk(&entry.path(), text, out)?;
                continue;
            }
            // Empty, and held by the running VM.
            if entry.path().extension().is_some_and(|e| e == "lock") {
                continue;
            }
            let mut f = std::fs::File::open(entry.path()).with_context(|| format!("read {}", entry.path().display()))?;
            // Overlapping pieces, so that none cuts the text in two.
            let mut buf = Vec::new();
            loop {
                let n = (&mut f).take(4 << 20).read_to_end(&mut buf)?;
                if n > 0 && buf.windows(text.len()).any(|w| w == text) {
                    out.push(entry.path());
                    break;
                }
                if n == 0 {
                    break;
                }
                buf.drain(..buf.len().saturating_sub(text.len()));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(&vm.bundle.root, text.as_bytes(), &mut out)?;
    Ok(out)
}

/// A VM with an encrypted TPM state: its live snapshots are too.
fn encrypted_snapshot(e: &Env) -> Result<Outcome> {
    const PASS: &str = "fake guest test passphrase";
    let snapshot = |args: &[&str]| e.host.cli_within(Duration::from_secs(180), ["snapshot"].iter().chain(args));
    let mut vm = e.host.direct_vm(e.images, "crypt", &["--cpus", "2", "--disk-size", "64M", "--tpm"])?;
    vm.boot()?;
    // The guest puts the marker together itself: what goes over the console,
    // and into its log in the bundle, is something else.
    let id = vc_core::Uuid::new_v4().simple().to_string();
    let marker = format!("vcmarker{}", id.replace(|c: char| c.is_ascii_digit(), "x").to_uppercase());
    let typed = marker.to_lowercase();
    let make = format!("echo {} | tr a-z A-Z | sed s/VCMARKER/vcmarker/", typed);
    vm.sh(&format!("m=$({make}); for i in $(seq 1 2000); do echo $m; done > /tmp/marker; dd if=/dev/urandom of=/tmp/ram bs=1M count=64 2>/dev/null"))?;
    const RAM: &str = "cat /tmp/marker /tmp/ram | sha256sum | cut -c1-64";
    let ram = vm.sh(RAM)?;
    vm.sh("(n=0; while :; do n=$((n+1)); echo $n > /tmp/count; sleep 1; done) >/dev/null 2>&1 & true")?;
    let goes_on = |vm: &mut Vm, what: &str| -> Result<()> {
        ensure!(vm.process_log().contains("Resumed from snapshot state"), "{what}: the VM did not resume:\n{}", vm.process_log());
        ensure!(vm.sh(RAM)? == ram, "{what}: guest memory differs");
        vm.sh("a=$(cat /tmp/count); sleep 3; test $(cat /tmp/count) -gt $a").with_context(|| format!("{what}: the background process stopped"))?;
        Ok(())
    };

    // Without encryption the search finds the marker, in the state file.
    snapshot(&["create", "crypt", "plain"])?;
    vm.kill()?;
    let found = files_with(&vm, &marker)?;
    ensure!(
        found.len() == 1 && found[0].extension().is_some_and(|e| e == "vmstate"),
        "the marker was expected in the machine state, but is in {found:?}"
    );

    // Encryption converts that snapshot.
    let out = vm.tpm(&["tpm", "encrypt", "crypt", "--no-account", "--passphrase-stdin"], PASS)?;
    ensure!(!out.contains("Not encrypted"), "not everything was encrypted:\n{out}");
    vm.passphrase = Some(PASS);
    ensure!(files_with(&vm, &marker)?.is_empty(), "guest memory is readable after the conversion");
    snapshot(&["restore", "crypt", "plain"])?;
    vm.start()?;
    goes_on(&mut vm, "converted snapshot")?;

    // One made with encryption, by the VM process.
    snapshot(&["create", "crypt", "sealed"])?;
    vm.sh("true").context("the VM has to go on after the snapshot")?;
    let found = files_with(&vm, &marker)?;
    ensure!(found.is_empty(), "guest memory is readable in {found:?}");
    vm.kill()?;
    snapshot(&["restore", "crypt", "sealed"])?;
    vm.start()?;
    goes_on(&mut vm, "encrypted snapshot")?;
    vm.kill()?;

    // Damaged in the middle: the VM does not start, and nothing is lost.
    snapshot(&["restore", "crypt", "sealed"])?;
    let pending = vc_core::snapshot::pending_resume_state(&vm.bundle)?.context("nothing to resume")?;
    let good = std::fs::read(&pending.path)?;
    let mut bad = good.clone();
    bad[good.len() / 2] ^= 1;
    let sealed_tpm = std::fs::read(vm.bundle.tpm_state_path())?;
    let plain = vc_core::snapshot::load(&vm.bundle)?.find("plain")?.state.clone().map(|p| vm.bundle.resolve(&p)).context("no state")?;
    for (what, data, says) in [
        ("changed", bad, "damaged"),
        ("cut off", good[..good.len() - (1 << 20) - 16].to_vec(), "damaged"),
        ("of another snapshot", std::fs::read(plain)?, "another snapshot"),
    ] {
        std::fs::write(&pending.path, data)?;
        let error = match vm.start() {
            Ok(()) => bail!("{what}: the VM started"),
            Err(e) => format!("{e:#}"),
        };
        ensure!(error.contains("cannot be used") && error.contains(says), "{what}: unclear error: {error}");
        ensure!(vc_core::snapshot::pending_resume_state(&vm.bundle)?.as_ref() == Some(&pending), "{what}: the VM forgot its state");
        ensure!(std::fs::read(vm.bundle.tpm_state_path())? == sealed_tpm, "{what}: the TPM state changed");
    }
    std::fs::write(&pending.path, good)?;
    vm.start().context("with the good state again")?;
    goes_on(&mut vm, "after the damage was repaired")?;

    // What a shutdown of the host saves.
    let info = vc_core::runtime::load(&vm.bundle).context("no runtime file")?;
    let mut monitor = Monitor::connect(&info, Channel::Monitor, Duration::from_secs(5))?;
    monitor.set_timeout(Duration::from_secs(120))?;
    monitor.execute("vc-host-shutdown", Some(serde_json::json!({ "action": "save" })))?;
    vm.wait_exit()?;
    ensure!(files_with(&vm, &marker)?.is_empty(), "guest memory is readable after saving at host shutdown");

    // And back: the pending state is a plain one that still works.
    vm.tpm(&["tpm", "decrypt", "crypt", "--passphrase-stdin"], PASS)?;
    vm.passphrase = None;
    ensure!(files_with(&vm, &marker)?.len() == 3, "three states should be plain again");
    vm.start()?;
    goes_on(&mut vm, "decrypted state")?;
    vm.kill()?;
    Ok(Passed)
}

/// Times live snapshots and restores of a VM with 2 GiB of random data in
/// its memory, without and with an encrypted TPM state.
pub fn snapshot_benchmark(e: &Env, rounds: usize) -> Result<()> {
    const PASS: &str = "fake guest test passphrase";
    let slow = Duration::from_secs(600);
    let snapshot = |action: &str, name: &str| e.host.cli_within(slow, ["snapshot", action, "bench", name]);
    // A number the VM process logged.
    let logged = |vm: &Vm, text: &str| -> Result<f64> {
        let log = vm.process_log();
        let at = log.rfind(text).with_context(|| format!("no “{text}” in the log:\n{log}"))? + text.len();
        Ok(log[at..].split_whitespace().next().context("no number")?.parse()?)
    };
    let mut vm = e.host.direct_vm(e.images, "bench", &["--cpus", "2", "--memory", "2600M", "--disk-size", "64M", "--tpm"])?;
    println!("{:<10} {:>8} {:>10} {:>10} {:>10}", "state", "MiB", "pause s", "load s", "start s");
    for kind in ["plain", "encrypted"] {
        if kind == "encrypted" {
            let t = Instant::now();
            vm.tpm(&["tpm", "encrypt", "bench", "--no-account", "--passphrase-stdin"], PASS)?;
            println!("encrypting the last state: {:.1} s", t.elapsed().as_secs_f64());
            vm.passphrase = Some(PASS);
        }
        vm.boot()?;
        vm.sh_within(slow, "mkdir /tmp/big; mount -t tmpfs -o size=2200M x /tmp/big; dd if=/dev/urandom of=/tmp/big/x bs=1M count=2048 2>/dev/null")?;
        for round in 0..rounds {
            let name = format!("{kind}{round}");
            snapshot("create", &name)?;
            let pause = logged(&vm, &format!("“{name}” taken in "))?;
            vm.kill()?;
            snapshot("restore", &name)?;
            let size = vc_core::snapshot::pending_resume_state(&vm.bundle)?.context("no state")?.path.metadata()?.len();
            // Everything until the guest runs again; the file is still cached.
            let t = Instant::now();
            vm.start()?;
            let start = t.elapsed().as_secs_f64();
            let load = logged(&vm, "Resumed from snapshot state in ")?;
            println!("{kind:<10} {:>8} {pause:>10.1} {load:>10.1} {start:>10.1}", size >> 20);
        }
        vm.kill()?;
        for round in 0..rounds - 1 {
            snapshot("delete", &format!("{kind}{round}"))?;
        }
    }
    Ok(())
}

/// Kernel messages of a guest that lost time or an I/O request.
fn check_kernel_log(vm: &mut Vm) -> Result<()> {
    let bad = vm.sh("dmesg | grep -iE 'lockup|rcu.*stall|hung_task|blocked for more|marked.*unstable|I/O error|timeout|timed out|frozen' || true")?;
    ensure!(bad.is_empty(), "the guest's kernel complains:\n{bad}");
    Ok(())
}

/// Seconds the guest needs for `cmd`, by its own clock.
fn timed(vm: &mut Vm, cmd: &str) -> Result<f64> {
    let limit = Duration::from_secs(180);
    let out = vm.sh_within(limit, &format!("a=$(cut -d' ' -f1 /proc/uptime); {cmd}; b=$(cut -d' ' -f1 /proc/uptime); echo $a $b"))?;
    let times: Vec<f64> = out.split_whitespace().filter_map(|t| t.parse().ok()).collect();
    ensure!(times.len() == 2, "unexpected output: {out}");
    Ok(times[1] - times[0])
}

fn cpu_limit(e: &Env) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "cpulimit", &["--cpus", "2", "--cpu-limit", "20", "--disk-size", "64M"])?;
    vm.boot().context("boot with a CPU limit")?;
    let info = e.host.cli(["info", "cpulimit"])?;
    ensure!(info.contains("20 % of 2 vCPU"), "info does not show the limit:\n{info}");
    // The same work on both CPUs with and without the limit.
    let work = "for i in 1 2; do (seq 1 3000000 | md5sum) & done | wc -l >/dev/null";
    let slow = timed(&mut vm, work)?;
    vm.set(&["--cpu-limit", "100"])?;
    let fast = timed(&mut vm, work)?;
    // Five times as long; a busy host slows the fast run down.
    ensure!(slow > fast * 2.0, "20 % took {slow:.1} s, no limit {fast:.1} s");

    // Both CPUs busy at the lowest limit: the host still gets everything done.
    vm.set(&["--cpu-limit", "10"])?;
    vm.sh("for i in 1 2; do (while :; do :; done) & done; sleep 5")?;
    let slept = timed(&mut vm, "sleep 3")?;
    ensure!((2.9..8.0).contains(&slept), "sleep 3 took {slept} s");
    e.host.cli_within(Duration::from_secs(120), ["snapshot", "create", "cpulimit", "busy"])?;
    vm.sh("true").context("after a snapshot at the lowest limit")?;
    check_kernel_log(&mut vm)?;
    vm.kill()?;
    e.host.cli(["snapshot", "restore", "cpulimit", "busy"])?;
    vm.start()?;
    vm.sh("sleep 1").context("after the restore")?;
    check_kernel_log(&mut vm)?;
    power_off(&mut vm)
}

fn disk_limit(e: &Env) -> Result<Outcome> {
    let args = ["--cpus", "2", "--memory", "1G", "--disk-size", "128M", "--disk-limit", "bps=8M"];
    let mut vm = e.host.direct_vm(e.images, "disklimit", &args)?;
    for _ in 0..3 {
        e.host.cli(["disk", "add", "disklimit", "--size", "128M"])?;
    }
    vm.configure(|c| {
        c.disks[1].interface = DiskInterface::Nvme;
        c.disks[2].interface = DiskInterface::Sata;
        c.disks[3].interface = DiskInterface::Ide;
    })?;
    vm.set(&["--disk-limit", "1:bps=8M", "--disk-limit", "2:bps=8M", "--disk-limit", "3:bps=8M"])?;
    vm.boot()?;
    let info = e.host.cli(["info", "disklimit"])?;
    ensure!(info.matches("at most").count() == 4, "info does not show the limits:\n{info}");
    // Firmware enables the IDE channels; without one Linux ignores them.
    vm.sh(
        "for d in /sys/bus/pci/drivers/ata_piix/0*; do for r in 65 67; do printf '\\200' | dd of=$d/config bs=1 seek=$r conv=notrunc 2>/dev/null; done; \
         n=${d##*/}; echo $n > /sys/bus/pci/drivers/ata_piix/unbind; echo $n > /sys/bus/pci/drivers/ata_piix/bind; done; \
         for i in $(seq 1 20); do test -b /dev/sdb && break; sleep 1; done; test -b /dev/sdb",
    )
    .context("no IDE disk")?;
    vm.sh("dd if=/dev/urandom of=/tmp/a bs=1M count=24 2>/dev/null")?;
    let written = vm.sh("sha256sum /tmp/a | cut -c1-64")?;
    let read_back = |dev: &str| format!("dd if={dev} bs=1M count=24 iflag=direct 2>/dev/null | sha256sum | cut -c1-64");
    // The IDE disk was found last.
    for dev in ["/dev/vda", "/dev/nvme0n1", "/dev/sda", "/dev/sdb"] {
        // 24 MiB at 8 MiB/s. Upper bounds are for slow hosts.
        let time = timed(&mut vm, &format!("dd if=/tmp/a of={dev} bs=1M oflag=direct conv=fsync 2>/dev/null"))?;
        ensure!((2.0..30.0).contains(&time), "{dev}: 24 MiB written in {time:.1} s at 8 MiB/s");
        let time = timed(&mut vm, &format!("dd if={dev} of=/dev/null bs=1M count=24 iflag=direct 2>/dev/null"))?;
        ensure!((2.0..30.0).contains(&time), "{dev}: 24 MiB read in {time:.1} s at 8 MiB/s");
        ensure!(vm.sh(&read_back(dev))? == written, "{dev}: other data read back");
    }
    check_kernel_log(&mut vm)?;
    power_off(&mut vm)?;

    // Writes that need 40 s are on their way when the snapshot is taken.
    vm.set(&["--disk-limit", "0:iops=10", "--disk-limit", "1:iops=10", "--disk-limit", "2:iops=10"])?;
    vm.boot()?;
    let devices = ["/dev/vda", "/dev/nvme0n1", "/dev/sda"];
    vm.sh("dd if=/dev/urandom of=/tmp/b bs=4k count=400 2>/dev/null")?;
    let written = vm.sh("sha256sum /tmp/b | cut -c1-64")?;
    let queue: String = devices
        .iter()
        .enumerate()
        .map(|(i, dev)| {
            // Many writers, so that the device holds a queue.
            format!("(for n in 0 1 2 3 4 5 6 7; do dd if=/tmp/b of={dev} bs=4k skip=$((n*50)) seek=$((n*50)) count=50 oflag=direct 2>/dev/null & done; wait; echo ok > /tmp/done{i}) & ")
        })
        .collect();
    vm.sh(&format!("({queue}) >/dev/null 2>&1; sleep 3"))?;
    let start = std::time::Instant::now();
    e.host.cli_within(Duration::from_secs(120), ["snapshot", "create", "disklimit", "queue"])?;
    let time = start.elapsed().as_secs_f64();
    ensure!(time < 25.0, "the snapshot took {time:.1} s, as if it waited for the disk limit");
    ensure!(vm.sh("ls /tmp/done* 2>/dev/null | wc -l")? == "0", "the writes ended too early for this test");
    vm.kill()?;
    e.host.cli(["snapshot", "restore", "disklimit", "queue"])?;
    vm.start()?;
    vm.sh_within(Duration::from_secs(180), "while [ $(ls /tmp/done* 2>/dev/null | wc -l) != 3 ]; do sleep 1; done")
        .context("writes in flight at the snapshot never ended")?;
    for dev in devices {
        let read = vm.sh(&format!("dd if={dev} bs=1600k count=1 iflag=direct 2>/dev/null | sha256sum | cut -c1-64"))?;
        ensure!(read == written, "{dev}: writes in flight at the snapshot were lost");
    }
    check_kernel_log(&mut vm)?;
    // Neither a reset nor powering off waits for the queue.
    let fill = format!("dd if=/dev/urandom of=/tmp/b bs=4k count=400 2>/dev/null; ({queue}) >/dev/null 2>&1; sleep 2");
    vm.sh(&fill)?;
    e.host.cli(["reset", "disklimit"])?;
    vm.wait_boot().context("after a reset with a queue")?;
    vm.sh(&fill)?;
    power_off(&mut vm)
}

fn large_pages(e: &Env) -> Result<Outcome> {
    let mut vm = e.host.direct_vm(e.images, "large", &["--cpus", "2", "--memory", "1G", "--disk-size", "64M", "--large-pages", "auto"])?;
    vm.set(&["--balloon", "true"])?;
    vm.boot()?;
    let info = e.host.cli(["info", "large"])?;
    let line = info.lines().find(|l| l.starts_with("Large pages: auto: ")).with_context(|| format!("info shows no large pages:\n{info}"))?;
    let active = line.contains("transparent huge pages (2 MiB)");
    ensure!(active || line.contains("using 4 KiB pages: "), "unclear state: {line}");
    ensure!(vm.process_log().contains("Large pages (auto): "), "the log says nothing:\n{}", vm.process_log());

    // Memory in use next to memory that goes back to the host, in pieces.
    vm.sh("modprobe virtio_balloon; mkdir /tmp/x; dd if=/dev/urandom of=/tmp/ram bs=1M count=64 2>/dev/null")?;
    vm.sh("for i in $(seq 1 200); do dd if=/dev/urandom of=/tmp/x/$i bs=1M count=1 2>/dev/null; done; for i in $(seq 1 2 200); do rm /tmp/x/$i; done")?;
    const SUM: &str = "cat /tmp/ram /tmp/x/* | sha256sum | cut -c1-64";
    let sum = vm.sh(SUM)?;
    e.host.cli(["balloon", "large", "600M"])?;
    let shrunk = poll(e.host.limit(Duration::from_secs(60)), || {
        let has = vc_core::runtime::balloon_info(&vm.bundle)?.actual_bytes;
        Ok((has <= 610 * MIB).then_some(()))
    })?;
    ensure!(shrunk.is_some(), "the balloon did not take the memory");
    ensure!(vm.sh(SUM)? == sum, "memory in use changed when the balloon took the rest");
    e.host.cli_within(Duration::from_secs(120), ["snapshot", "create", "large", "one"])?;
    e.host.cli(["balloon", "large", "1G"])?;
    vm.sh("dd if=/dev/urandom of=/tmp/y bs=1M count=300 2>/dev/null").context("use memory the balloon had")?;
    ensure!(vm.sh(SUM)? == sum, "memory in use changed when the balloon gave the rest back");
    vm.kill()?;
    e.host.cli(["snapshot", "restore", "large", "one"])?;
    vm.start()?;
    ensure!(vm.sh(SUM)? == sum, "guest memory differs after the restore");
    check_kernel_log(&mut vm)?;
    power_off(&mut vm)?;

    // Required: starts with them or says why not.
    vm.set(&["--large-pages", "require"])?;
    match e.host.cli(["start", "large"]) {
        Ok(_) => ensure!(active, "started although large pages are required and not there"),
        Err(why) => ensure!(!active && format!("{why:#}").contains("Large pages are required"), "unclear refusal: {why:#}"),
    }
    Ok(Passed)
}

fn iso(e: &Env, firmware: &str, hv: bool) -> Result<Outcome> {
    let port = free_port()?;
    let forward = format!("{port}:7777");
    let args = ["--firmware", firmware, "--cpus", "2", "--memory", "1G", "--network", "user", "--forward", &forward];
    let mut vm = e.host.iso_vm(e.images, "iso", &args)?;
    vm.set(&["--enlightenments", on_off(hv)])?;
    vm.configure(|c| c.network.model = NicModel::E1000)?;
    vm.boot()?;
    let booted = vm.sh("test -d /sys/firmware/efi && echo uefi || echo bios")?;
    ensure!(booted == firmware, "booted through {booted}");
    check_hypervisor(&mut vm, hv)?;
    // The DVD drive delivers what is in the image.
    let file = "boot/modloop-virt";
    let read = vm.sh(&format!("echo 3 > /proc/sys/vm/drop_caches; sha256sum /media/cdrom/{file} | cut -c1-64"))?;
    ensure!(read == image::sha256(&image::iso_file(&e.images.iso, file)?[..])?, "/media/cdrom/{file} differs from the ISO");
    let nic = vm.sh("basename $(readlink /sys/class/net/eth0/device/driver)")?;
    ensure!(nic == "e1000", "eth0 is a {nic}");
    nat(e, &mut vm, port)?;

    vm.sh_last("reboot")?;
    vm.wait_boot().context("after a reboot")?;
    vm.sh("test ! -e /tmp/up").context("the guest did not reboot")?;
    // The live system runs acpid, which reacts to the power button.
    e.host.cli(["stop", "iso"])?;
    vm.wait_power_off().context("after an ACPI shutdown")?;
    Ok(Passed)
}

/// A VM whose TPM state is encrypted from its creation on: the state on disk
/// is never plain, the guest finds the TPM, and the VM starts again. Only the
/// passphrase opens it (the account's store of the user is not touched).
fn tpm_encrypted(e: &Env) -> Result<Outcome> {
    const PASS: &str = "guest-test-passphrase";
    let line = format!("{PASS}\n");
    let args = ["--cpus", "2", "--memory", "1G", "--tpm", "--tpm-encrypt", "--tpm-passphrase-stdin", "--tpm-no-account"];
    let mut vm = e.host.iso_vm_input(e.images, "tpmenc", &args, &line)?;
    let bundle = vm.bundle.clone();
    let state = bundle.tpm_state_path();
    // The state on disk is encrypted, and the passphrase opens it.
    let sealed = |what: &str| -> Result<usize> {
        let data = std::fs::read(&state).with_context(|| format!("{what}: the TPM state is missing"))?;
        ensure!(!data.windows(5).any(|w| w == b"\"sps\""), "{what}: the TPM state is not encrypted");
        let key = vc_core::tpmkey::unlock(&bundle, Some(PASS)).with_context(|| format!("{what}: unlock"))?;
        Ok(key.open(vc_core::tpmkey::Purpose::State, &data).with_context(|| format!("{what}: open the state"))?.len())
    };
    let created = sealed("after the creation")?;
    let status = e.host.cli(["tpm", "status", "tpmenc"])?;
    ensure!(status.contains("encrypted (passphrase)"), "tpm status: {status}");
    // Without the passphrase the VM does not start, and the state stays as it is.
    let refused = e.host.cli(["start", "tpmenc"]).err().context("the VM started without the TPM passphrase")?;
    ensure!(format!("{refused:#}").contains("passphrase"), "unexpected: {refused:#}");
    sealed("after a refused start")?;

    vm.boot_with(&line)?;
    // Alpine's kernel has no TPM driver, but the firmware uses the TPM.
    vm.sh("test -e /sys/firmware/acpi/tables/TPM2").context("no TPM")?;
    sealed("while the VM runs")?;
    power_off(&mut vm)?;
    let first = sealed("after the first start")?;
    ensure!(first > 1000 && first > created, "the firmware's TPM use was not saved: {created} bytes before, {first} after\n{}", vm.process_log());

    // Again, and through a reboot of the guest.
    vm.boot_with(&line)?;
    vm.sh("test -e /sys/firmware/acpi/tables/TPM2").context("no TPM at the second start")?;
    vm.sh_last("reboot")?;
    vm.wait_boot().context("after a reboot")?;
    vm.sh("test -e /sys/firmware/acpi/tables/TPM2").context("no TPM after the reboot")?;
    sealed("after the reboot")?;
    power_off(&mut vm)?;
    ensure!(sealed("at the end")? >= first, "the TPM state shrank");
    let files = std::fs::read_dir(bundle.nvram_dir())?.map(|f| f.map(|f| f.file_name())).collect::<std::io::Result<Vec<_>>>()?;
    ensure!(files.iter().all(|f| !f.to_string_lossy().starts_with("tpm") || f.to_string_lossy().ends_with(".json")), "left over in nvram: {files:?}");
    Ok(Passed)
}

/// Everything for which the VM process needs files and objects of the host
/// after its start, which the sandbox has to let through.
fn sandbox(e: &Env) -> Result<Outcome> {
    let outside = e.host.home.join("outside");
    let (rw, ro) = (outside.join("rw"), outside.join("ro"));
    std::fs::create_dir_all(rw.join("sub"))?;
    std::fs::create_dir_all(&ro)?;
    std::fs::write(rw.join("sub/hello"), "from the host")?;
    std::fs::write(ro.join("hello"), "read-only")?;
    let args = ["--cpus", "2", "--memory", "1G", "--disk-size", "256M", "--tpm", "--network", "internal", "--network-name", "vc-guest-test"];
    let mut vm = e.host.iso_vm(e.images, "sandbox", &args)?;
    vm.set(&["--vnc", "true", "--vsock", "true", "--balloon", "true"])?;
    vm.configure(|c| {
        let share = |tag: &str, path: &PathBuf, readonly| vc_core::SharedFolder { tag: tag.into(), path: path.clone(), readonly };
        c.shares = vec![share("rw", &rw, false), share("ro", &ro, true)];
        c.hardware.audio = true;
    })?;
    vm.boot()?;
    let info = e.host.cli(["info", "sandbox"])?;
    ensure!(info.contains("Sandbox:     auto: ") && !info.contains("missing: "), "not all of the sandbox is active:\n{info}");

    vm.sh("mkdir /mnt/rw /mnt/ro; modprobe virtiofs; mount -t virtiofs rw /mnt/rw && mount -t virtiofs ro /mnt/ro")?;
    ensure!(vm.sh("cat /mnt/rw/sub/hello /mnt/ro/hello")? == "from the hostread-only", "the shares hold other files");
    vm.sh("cd /mnt/rw && mkdir new && echo guest > new/a && cat new/a >> sub/hello && mv new/a sub/b && mv sub/b new/c && rm sub/hello && touch -d 2001-01-01 new/c && df . >/dev/null; cd")?;
    ensure!(vm.sh("ls -R /mnt/rw | xargs")? == "/mnt/rw: new sub /mnt/rw/new: c /mnt/rw/sub:", "unexpected files in the share");
    ensure!(std::fs::read_to_string(rw.join("new/c"))? == "guest\n" && !rw.join("sub/hello").exists(), "the host sees other files");
    vm.sh("rm /mnt/rw/new/c && rmdir /mnt/rw/new /mnt/rw/sub; ! echo x > /mnt/ro/x 2>/dev/null")?;
    ensure!(std::fs::read_dir(&rw)?.count() == 0 && std::fs::read_dir(&ro)?.count() == 1, "the shares changed otherwise");

    // Alpine's kernel has no TPM driver, but the firmware uses it.
    vm.sh("test -e /sys/firmware/acpi/tables/TPM2").context("no TPM")?;
    let state = std::fs::read_to_string(vm.bundle.tpm_state_path()).context("the TPM's state was not saved")?;
    ensure!(state.len() > 1000 && e.host.home.join("tpm-ca.json").exists(), "the TPM has no certificates:\n{}", vm.process_log());
    let picture = outside.join("screen.png");
    e.host.cli([OsStr::new("screenshot"), OsStr::new("sandbox"), OsStr::new("--output"), picture.as_os_str()])?;
    ensure!(std::fs::read(&picture)?.starts_with(b"\x89PNG"), "the screenshot is no PNG");
    let vnc = vc_core::runtime::load(&vm.bundle).and_then(|i| i.vnc_port).context("no VNC port")?;
    let mut greeting = [0; 4];
    TcpStream::connect(("127.0.0.1", vnc))?.read_exact(&mut greeting)?;
    ensure!(&greeting == b"RFB ", "VNC says {greeting:?}");
    // Twice: on Windows the second needs another instance of the pipe.
    for _ in 0..2 {
        let answer = vsock_answer(&vc_core::runtime::vsock_endpoint(&vm.bundle)).context("vsock endpoint")?;
        ensure!(answer.starts_with("ERR "), "the vsock endpoint says {answer:?}");
    }

    // A second VM on the same network, whose switch is a program of its own.
    let mut other = e.host.direct_vm(e.images, "sandbox2", &["--network", "internal", "--network-name", "vc-guest-test"])?;
    other.boot()?;
    other.sh("ip addr add 10.9.8.2/24 dev eth0; ip link set eth0 up")?;
    vm.sh("ip addr add 10.9.8.1/24 dev eth0; ip link set eth0 up; ping -c 3 -w 20 10.9.8.2").context("ping the other VM")?;
    power_off(&mut other)?;

    // What Windows' shutdown does: save and resume, then again by hand.
    vm.sh("echo saved > /tmp/marker; echo 1 > /mnt/rw/before")?;
    let info = vc_core::runtime::load(&vm.bundle).context("no runtime file")?;
    let mut monitor = Monitor::connect(&info, Channel::Monitor, Duration::from_secs(5))?;
    monitor.set_timeout(Duration::from_secs(120))?;
    monitor.execute("vc-host-shutdown", Some(serde_json::json!({ "action": "save" })))?;
    vm.wait_exit()?;
    vm.start()?;
    ensure!(vm.sh("cat /tmp/marker")? == "saved", "the VM did not resume");
    let log = vm.process_log();
    ensure!(log.contains("Resumed from snapshot state"), "the VM did not resume:\n{log}");
    let list = e.host.cli(["snapshot", "list", "sandbox"])?;
    ensure!(!list.trim().is_empty(), "the snapshot is not listed");

    // Another CD, from a place the VM did not know at its start. Last, the
    // system runs from the one it takes out.
    let cd = image::pattern(3, 4 << 20);
    let file = outside.join("other.iso");
    std::fs::write(&file, &cd)?;
    vc_core::runtime::change_media(&vm.bundle, Some(&file))?;
    let read = vm.sh("dd if=/dev/sr0 bs=1M count=4 2>/dev/null | sha256sum | cut -c1-64")?;
    ensure!(read == image::sha256(&cd[..])?, "the new CD holds other data");
    let missing = vc_core::runtime::change_media(&vm.bundle, Some(&outside.join("missing.iso")));
    ensure!(missing.is_err(), "a CD that does not exist was inserted");
    vm.kill()?;
    Ok(Passed)
}

/// The answer to a command the vsock endpoint does not know.
fn vsock_answer(path: &std::path::Path) -> Result<String> {
    #[cfg(windows)]
    let mut s = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
    #[cfg(unix)]
    let mut s = std::os::unix::net::UnixStream::connect(path)?;
    s.write_all(b"HELLO\n")?;
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer);
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

/// fio on virtio, NVMe and SATA disks. fio comes from the Alpine
/// repository (signed packages), so this needs internet access.
pub fn benchmark(e: &Env) -> Result<()> {
    let args = ["--cpus", "4", "--memory", "2G", "--network", "user", "--disk-size", "2G"];
    let mut vm = e.host.iso_vm(e.images, "bench", &args)?;
    for _ in 0..2 {
        e.host.cli(["disk", "add", "bench", "--size", "2G"])?;
    }
    vm.configure(|c| {
        c.disks[1].interface = DiskInterface::Nvme;
        c.disks[2].interface = DiskInterface::Sata;
    })?;
    vm.boot()?;
    let repo = format!("https://dl-cdn.alpinelinux.org/alpine/{}", image::ALPINE_BRANCH);
    vm.sh("ip link set eth0 up && udhcpc -i eth0 -n -q -t 10")?;
    vm.sh(&format!("printf '{repo}/main\\n{repo}/community\\n' >> /etc/apk/repositories"))?;
    let slow = Duration::from_secs(180);
    vm.sh_within(slow, "apk add fio >/dev/null").context("install fio")?;
    println!("{:<8} {:<16} {:>10} {:>10}", "disk", "job", "IOPS", "MiB/s");
    for (disk, dev) in [("virtio", "/dev/vda"), ("nvme", "/dev/nvme0n1"), ("sata", "/dev/sda")] {
        for (job, rw, options) in [
            // First, so that the reads find allocated blocks.
            ("seq write 1M", "write", "--bs=1M --iodepth=16"),
            ("seq read 1M", "read", "--bs=1M --iodepth=16 --runtime=8 --time_based"),
            ("rand read qd1", "randread", "--bs=4k --iodepth=1 --runtime=8 --time_based"),
            ("rand read qd32", "randread", "--bs=4k --iodepth=32 --runtime=8 --time_based"),
            ("rand write qd32", "randwrite", "--bs=4k --iodepth=32 --runtime=8 --time_based"),
        ] {
            let fio = format!("fio --name=x --filename={dev} --direct=1 --ioengine=libaio --size=1G --rw={rw} {options}");
            let out = vm.sh_within(slow, &format!("{fio} --output-format=terse --terse-version=3"))?;
            let fields: Vec<&str> = out.lines().find(|l| l.starts_with("3;")).context("no fio result")?.split(';').collect();
            // Terse v3: read bandwidth (KiB/s) and IOPS at 6 and 7, write at 47 and 48.
            let at = if rw.ends_with("read") { 6 } else { 47 };
            let value = |i: usize| fields.get(i).and_then(|v| v.parse::<f64>().ok()).context("unexpected fio output");
            println!("{disk:<8} {job:<16} {:>10.0} {:>10.0}", value(at + 1)?, value(at)? / 1024.0);
        }
    }
    vm.sh_last("poweroff")?;
    vm.wait_power_off()
}
