//! Linux: the VM process restricts itself while it still has a single thread
//! and has seen nothing of the guest: `no_new_privs`, no capabilities, no
//! core dumps, Landlock for files and TCP, and the system call filter in
//! [`super::seccomp`]. None of it needs rights or installs anything.

use std::ffi::{c_void, CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

use super::broker::{Broker, Reply, Request, Setup, MAX_MESSAGE};
use super::policy::{Access, Policy, Scope};
use super::{Layer, Spawn, Verdict};
use crate::netswitch::NetId;

// ---------------------------------------------------------------- channel

/// One end of the connection between supervisor and VM process.
pub struct Channel(UnixStream);

impl Channel {
    /// `file` travels with the first byte.
    fn send(&mut self, message: &impl Serialize, file: Option<&File>) -> io::Result<()> {
        let data = serde_json::to_vec(message)?;
        let len = (data.len() as u32).to_le_bytes();
        match file {
            Some(f) => send_with_fd(&self.0, &len, f.as_raw_fd())?,
            None => self.0.write_all(&len)?,
        }
        self.0.write_all(&data)
    }

    /// The next message; an error once the other end is gone.
    fn receive<T: for<'a> Deserialize<'a>>(&mut self) -> io::Result<(T, Option<OwnedFd>)> {
        let mut len = [0; 4];
        let (n, fd) = receive_with_fd(&self.0, &mut len)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.0.read_exact(&mut len[n..])?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_MESSAGE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
        }
        let mut data = vec![0; len];
        self.0.read_exact(&mut data)?;
        Ok((serde_json::from_slice(&data)?, fd))
    }

    /// The VM process asks the supervisor.
    pub fn ask(&mut self, request: &Request) -> io::Result<Reply> {
        self.send(request, None)?;
        let (mut reply, fd) = self.receive::<Reply>()?;
        reply.fd = fd;
        Ok(reply)
    }

    /// The end that was handed to this process (`--sandbox-worker`).
    pub fn inherited(arg: &str) -> Result<Channel> {
        let fd: RawFd = arg.parse().context("invalid channel")?;
        // SAFETY: the supervisor left this descriptor open for us.
        let socket = unsafe {
            ensure!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == 0, "invalid channel");
            UnixStream::from_raw_fd(fd)
        };
        Ok(Channel(socket))
    }
}

/// Room for one descriptor, aligned for `cmsghdr`.
type Control = [u64; 4];

fn message(data: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    // SAFETY: an all-zero msghdr is valid.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    (m.msg_iov, m.msg_iovlen) = (data, 1);
    (m.msg_control, m.msg_controllen) = (control.as_mut_ptr().cast(), size_of::<Control>() as _);
    m
}

fn send_with_fd(socket: &UnixStream, data: &[u8; 4], fd: RawFd) -> io::Result<()> {
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut c_void, iov_len: data.len() };
    let mut control: Control = Default::default();
    let mut m = message(&mut iov, &mut control);
    // SAFETY: all buffers live across the calls and `control` holds one
    // message with one descriptor.
    unsafe {
        const LEN: u32 = size_of::<RawFd>() as u32;
        m.msg_controllen = libc::CMSG_SPACE(LEN) as _;
        let c = libc::CMSG_FIRSTHDR(&m);
        ((*c).cmsg_level, (*c).cmsg_type, (*c).cmsg_len) = (libc::SOL_SOCKET, libc::SCM_RIGHTS, libc::CMSG_LEN(LEN) as _);
        libc::CMSG_DATA(c).cast::<RawFd>().write_unaligned(fd);
        match libc::sendmsg(socket.as_raw_fd(), &m, libc::MSG_NOSIGNAL) {
            4 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            _ => Err(io::ErrorKind::WriteZero.into()),
        }
    }
}

fn receive_with_fd(socket: &UnixStream, data: &mut [u8; 4]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
    let mut control: Control = Default::default();
    let mut m = message(&mut iov, &mut control);
    // SAFETY: as above; a received descriptor is ours.
    unsafe {
        let n = libc::recvmsg(socket.as_raw_fd(), &mut m, libc::MSG_CMSG_CLOEXEC);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let c = libc::CMSG_FIRSTHDR(&m);
        let has_fd = !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS;
        let fd = has_fd.then(|| OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned()));
        Ok((n as usize, fd))
    }
}

// ------------------------------------------------------------- supervisor

/// Starts the VM process and serves it until it ends.
pub fn supervise(broker: &Broker, s: &Spawn) -> Result<Verdict> {
    let (ours, theirs) = UnixStream::pair()?;
    let fd = theirs.as_raw_fd();
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(&s.args).arg("--sandbox-worker").arg(fd.to_string());
    cmd.stdin(if s.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let me = std::process::id();
    // SAFETY: only async-signal-safe calls. The VM process ends with the
    // supervisor, whatever ends that.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != me {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("start the VM process")?;
    drop(theirs);
    if let (Some(secret), Some(mut pipe)) = (&s.stdin, child.stdin.take()) {
        let _ = pipe.write_all(secret.as_bytes());
    }
    let mut channel = Channel(ours);
    let mut ready = false;
    while let Ok((request, _)) = channel.receive::<Request>() {
        let mut file = None;
        let reply = match request {
            // The process can always work here and leaves out what fails.
            Request::Hello { .. } if !ready => {
                ready = true;
                Reply { setup: Some(Setup { policy: broker.policy(), layers: Vec::new(), reduced: None }), ..Default::default() }
            }
            Request::Open(r) => match open(broker, &r) {
                Ok(f) => {
                    file = Some(f);
                    Reply::default()
                }
                Err(e) => Reply::failed(&e),
            },
            other => broker.handle(other),
        };
        if channel.send(&reply, file.as_ref()).is_err() {
            break;
        }
    }
    drop(channel);
    let status = child.wait()?;
    if !ready {
        return Ok(Verdict::Unusable(format!("the VM process ended before it was ready ({status})")));
    }
    if let Some(signal) = status.signal() {
        eprintln!("The VM process was ended by signal {signal}");
    }
    Ok(Verdict::Ended(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0))))
}

/// Reading a file or folder is all the VM process needs to ask for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenRequest {
    pub path: PathBuf,
}

impl OpenRequest {
    pub fn read(path: &Path) -> OpenRequest {
        OpenRequest { path: path.into() }
    }
}

fn denied() -> io::Error {
    io::Error::from_raw_os_error(libc::EACCES)
}

fn open(broker: &Broker, r: &OpenRequest) -> io::Result<File> {
    let path = r.path.canonicalize()?;
    if !broker.allows(&path, Access::Read) {
        return Err(denied());
    }
    // Not blocking: it might be a pipe.
    let file = File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)?;
    let kind = file.metadata()?.file_type();
    // Still the file that was checked, with no link on the way?
    let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    if opened != path || !(kind.is_file() || kind.is_dir()) {
        return Err(denied());
    }
    Ok(file)
}

/// The VM process renames what it may on its own.
pub fn rename(_: &Broker, _: &Path, _: &Path, _: bool) -> io::Result<()> {
    Err(denied())
}

/// Starts the switch of a named network, which confines itself. It outlives
/// this VM.
pub fn spawn_switch(net: &NetId) -> Result<()> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("--net-switch").arg(net.key()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd.process_group(0).spawn().context("start the network switch")?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

// ------------------------------------------------------------- VM process

pub fn usable(_hypervisor: bool) -> std::result::Result<(), String> {
    Ok(())
}

pub fn open_brokered(path: &Path) -> io::Result<File> {
    let reply = super::ask(Request::Open(OpenRequest::read(&std::path::absolute(path)?)))?;
    match (reply.fd, reply.code) {
        (Some(fd), _) => Ok(fd.into()),
        (None, 0) => Err(denied()),
        (None, code) => Err(io::Error::from_raw_os_error(code)),
    }
}

pub fn list_brokered(path: &Path) -> io::Result<Vec<OsString>> {
    let folder = open_brokered(path)?;
    let mut names = Vec::new();
    // SAFETY: the stream takes over the descriptor and is closed once; an
    // entry is used before the next call.
    unsafe {
        let dir = libc::fdopendir(folder.as_raw_fd());
        if dir.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = folder.into_raw_fd();
        loop {
            let entry = libc::readdir(dir);
            if entry.is_null() {
                break;
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name.to_vec()));
            }
        }
        libc::closedir(dir);
    }
    Ok(names)
}

/// Restricts this process for good. What the kernel does not offer is left
/// out and reported.
pub fn confine(setup: &Setup) -> Result<Vec<Layer>> {
    restrict(&setup.policy)
}

/// The switch of a named network needs no files and no TCP.
pub fn confine_switch() {
    if let Err(e) = restrict(&Policy::default()) {
        eprintln!("Sandbox: the network switch runs without restrictions: {e:#}");
    }
}

fn restrict(policy: &Policy) -> Result<Vec<Layer>> {
    let mut status = File::open("/proc/self/status")?;
    let threads = field(&mut status, "Threads")?;
    ensure!(threads == "1", "the restrictions have to be set before there are threads ({threads})");
    preload_resolver();

    let privileges = drop_privileges();
    let dumps = hide_memory();
    let landlock = landlock(policy);
    let filter = super::seccomp::install();

    // What the kernel says about it, not what was asked for.
    let no_new = field(&mut status, "NoNewPrivs")? == "1";
    let no_caps = u64::from_str_radix(&field(&mut status, "CapPrm")?, 16) == Ok(0);
    let filtered = field(&mut status, "Seccomp")? == "2";
    let closed = File::open("/").is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
    let why = |r: &io::Result<()>| r.as_ref().map_or_else(|e| e.to_string(), |()| "not in effect".into());
    let abi = *landlock.as_ref().unwrap_or(&0);
    let missing = landlock.map(drop).map_err(|e| match e.raw_os_error() {
        Some(libc::ENOSYS | libc::EOPNOTSUPP) => io::Error::other("this kernel has no Landlock"),
        _ => e,
    });
    let ports = if policy.tcp_connect { "listens only on the VM's ports" } else { "no connections, listens only on the VM's ports" };
    Ok(vec![
        Layer::new("privileges", no_new && no_caps, "no capabilities, no_new_privs", why(&privileges)),
        Layer::new("files", closed, format!("only this VM's, Landlock ABI {abi}"), why(&missing)),
        Layer::new("tcp", closed && abi >= 4, ports, "needs Landlock ABI 4 (Linux 6.7)"),
        Layer::new("system calls", filtered, "seccomp allowlist, no programs, no other processes", why(&filter)),
        // SAFETY: a plain query.
        Layer::new("memory", unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } == 0, "no core dumps, no debugger", why(&dumps)),
    ])
}

/// A line of `/proc/self/status`. The file is opened before Landlock.
fn field(status: &mut File, name: &str) -> io::Result<String> {
    use std::io::Seek;
    status.rewind()?;
    let mut text = String::new();
    status.read_to_string(&mut text)?;
    let line = text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
    Ok(line.unwrap_or_default().trim().to_string())
}

fn check(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Loads the modules glibc looks up host names with (nsswitch.conf) while
/// code can still be loaded; missing ones do not matter.
fn preload_resolver() {
    let text = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    let hosts = text.lines().find_map(|l| l.trim().strip_prefix("hosts:")).unwrap_or("files dns");
    for service in hosts.split(|c: char| c.is_whitespace() || c == '[' || c == ']') {
        if !service.is_empty() && service.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            let name = CString::new(format!("libnss_{service}.so.2")).expect("no NUL");
            // SAFETY: loads a system library, as getaddrinfo would do.
            unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW) };
        }
    }
}

fn drop_privileges() -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header { version: VERSION_3, pid: 0 };
    let none = [[0u32; 3]; 2];
    // SAFETY: plain calls; `none` is the array version 3 expects.
    unsafe {
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
        check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0).into())?;
        check(libc::syscall(libc::SYS_capset, &header, none.as_ptr())).map(drop)
    }
}

/// Guest memory and the TPM key neither end up in a core file nor can
/// programs of the same user read them.
fn hide_memory() -> io::Result<()> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain calls.
    unsafe {
        check(libc::setrlimit(libc::RLIMIT_CORE, &none).into())?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0).into()).map(drop)
    }
}

// --------------------------------------------------------------- Landlock

/// Access rights of <linux/landlock.h>.
mod right {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    /// Everything of ABI 1, links, sockets and devices included.
    pub const ABI_1: u64 = (1 << 13) - 1;
    pub const REFER: u64 = 1 << 13;
    pub const TRUNCATE: u64 = 1 << 14;
    pub const IOCTL_DEV: u64 = 1 << 15;
    /// What makes sense for something that is not a folder.
    pub const FILE: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

    pub const READ: u64 = READ_FILE | READ_DIR;
    pub const WRITE: u64 = READ | WRITE_FILE | TRUNCATE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG | REFER;

    pub const BIND_TCP: u64 = 1 << 0;
    pub const CONNECT_TCP: u64 = 1 << 1;

    /// Abstract Unix sockets and signals to processes outside.
    pub const SCOPES: u64 = 0b11;
}

#[repr(C)]
#[derive(Default)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathAttr {
    allowed: u64,
    parent: RawFd,
}

#[repr(C)]
struct PortAttr {
    allowed: u64,
    port: u64,
}

const RULE_PATH: u32 = 1;
const RULE_PORT: u32 = 2;

/// Applies the policy as far as this kernel knows Landlock; returns its ABI.
fn landlock(policy: &Policy) -> io::Result<i64> {
    const VERSION: u32 = 1;
    // SAFETY: asks for the ABI version.
    let abi = check(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<c_void>(), 0usize, VERSION) })?;
    let mut fs = right::ABI_1;
    for (since, right) in [(2, right::REFER), (3, right::TRUNCATE), (5, right::IOCTL_DEV)] {
        if abi >= since {
            fs |= right;
        }
    }
    let attr = RulesetAttr {
        fs,
        net: match (abi >= 4, policy.tcp_connect) {
            (false, _) => 0,
            (true, true) => right::BIND_TCP,
            (true, false) => right::BIND_TCP | right::CONNECT_TCP,
        },
        scoped: if abi >= 6 { right::SCOPES } else { 0 },
    };
    // Older kernels only take the fields they know.
    let size = match abi {
        ..=3 => 8,
        4 | 5 => 16,
        _ => size_of_val(&attr),
    };
    // SAFETY: `attr` is valid for `size` bytes; the result is a new descriptor.
    let ruleset = unsafe { OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_landlock_create_ruleset, &attr, size, 0u32))? as RawFd) };

    let add = |path: &Path, rights: u64| -> io::Result<()> {
        let file = match File::options().read(true).custom_flags(libc::O_PATH).open(path) {
            Ok(f) => f,
            // Then it cannot be used either.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let dir = file.metadata()?.is_dir();
        let rule = PathAttr { allowed: rights & fs & if dir { u64::MAX } else { right::FILE }, parent: file.as_raw_fd() };
        // SAFETY: `rule` lives across the call.
        check(unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PATH, &rule, 0u32) }).map(drop)
    };
    for rule in &policy.rules {
        // Folders of single files are not opened up, `Scope::Layers` is for Windows.
        if matches!(rule.scope, Scope::File | Scope::Tree) {
            add(&rule.path, if rule.access == Access::Write { right::WRITE } else { right::READ })?;
        }
    }
    // The host: processors, memory, name resolution, time zone.
    for path in ["/etc", "/usr/share/zoneinfo", "/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/sys/devices/system", "/dev/urandom"] {
        add(Path::new(path), right::READ)?;
    }
    for module in ["kvm", "kvm_intel", "kvm_amd"] {
        add(&Path::new("/sys/module").join(module).join("parameters"), right::READ)?;
    }
    // Replaced as a whole when the network changes, hence its folder.
    if let Some(dir) = Path::new("/etc/resolv.conf").canonicalize().ok().as_deref().and_then(Path::parent) {
        add(dir, right::READ)?;
    }
    add(Path::new("/dev/null"), right::WRITE)?;
    add(Path::new("/dev/kvm"), right::WRITE | right::IOCTL_DEV)?;
    if abi >= 4 {
        for port in &policy.tcp_listen {
            let rule = PortAttr { allowed: right::BIND_TCP, port: u64::from(*port) };
            // SAFETY: as above.
            check(unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PORT, &rule, 0u32) })?;
        }
    }
    // SAFETY: a plain call on our descriptor.
    check(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) })?;
    Ok(abi)
}

/// Tries to get at the memory of another process (self-test).
pub fn open_process(pid: u32) -> Result<()> {
    File::open(OsStr::from_bytes(format!("/proc/{pid}/mem").as_bytes()))?;
    Ok(())
}
