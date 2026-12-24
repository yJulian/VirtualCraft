//! Windows: the VM process runs with a restricted token at low integrity,
//! without privileges, in a job, and gets its files from the supervisor.
//!
//! The token keeps the user's identity (the user's other programs can still
//! open what the process creates) but adds *restricting* SIDs: every access
//! check has to succeed a second time with only these, and files of the user
//! do not mention them. What they do allow is what every account may read
//! (Windows, programs) and the hypervisor device.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val};
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::sync::OnceLock;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use windows::core::{BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::*;

use super::broker::{Broker, Reply, Request, Setup, MAX_MESSAGE};
use super::{Layer, Spawn, Verdict};
use crate::netswitch::NetId;

pub use super::files::{rename, OpenRequest};

const LOW_INTEGRITY: u32 = 0x1000;
const LOW_LABEL: &str = "S-1-16-4096";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
/// Everyone, Users, RESTRICTED, Authenticated Users. The last one is what
/// the hypervisor's device asks for.
const RESTRICTING: [&str; 4] = ["S-1-1-0", "S-1-5-32-545", "S-1-5-12", "S-1-5-11"];

/// "Resource manager" authority: SIDs that a program makes up for itself.
const OWN_SID: &str = "S-1-9-";

// PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY bits (macros in winbase.h).
const STRICT_HANDLES: u64 = 1 << 24;
const NO_EXTENSION_POINTS: u64 = 1 << 32;
const NO_DYNAMIC_CODE: u64 = 1 << 36;
const NO_CUSTOM_FONTS: u64 = 1 << 48;
const NO_REMOTE_IMAGES: u64 = 1 << 52;
const NO_LOW_LABEL_IMAGES: u64 = 1 << 56;
const PREFER_SYSTEM32: u64 = 1 << 60;

pub fn win_error(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

pub fn raw(h: &impl AsRawHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

pub fn owned(h: HANDLE) -> OwnedHandle {
    // SAFETY: only called with handles that were just created for us.
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

fn parse_handle(s: &str) -> Result<OwnedHandle> {
    Ok(owned(HANDLE(s.parse::<usize>()? as *mut c_void)))
}

// ---------------------------------------------------------------- channel

/// One end of the connection between supervisor and VM process.
pub struct Channel {
    read: File,
    write: File,
}

impl Channel {
    fn send(&mut self, message: &impl Serialize) -> io::Result<()> {
        let data = serde_json::to_vec(message)?;
        self.write.write_all(&(data.len() as u32).to_le_bytes())?;
        self.write.write_all(&data)
    }

    /// The next message; an error once the other end is gone.
    fn receive<T: for<'a> Deserialize<'a>>(&mut self) -> io::Result<T> {
        let mut len = [0; 4];
        self.read.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_MESSAGE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
        }
        let mut data = vec![0; len];
        self.read.read_exact(&mut data)?;
        Ok(serde_json::from_slice(&data)?)
    }

    /// The VM process asks the supervisor.
    pub fn ask(&mut self, request: &Request) -> io::Result<Reply> {
        self.send(request)?;
        self.receive()
    }

    /// The end that was handed to this process (`--sandbox-worker`).
    pub fn inherited(arg: &str) -> Result<Channel> {
        let (r, w) = arg.split_once(':').context("invalid channel")?;
        Ok(Channel { read: parse_handle(r)?.into(), write: parse_handle(w)?.into() })
    }
}

fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    // SAFETY: both receive a new handle.
    unsafe { CreatePipe(&mut r, &mut w, None, 0) }.context("create a pipe")?;
    Ok((owned(r), owned(w)))
}

// ---------------------------------------------------------------- token

struct Sid(PSID);

impl Sid {
    fn parse(text: &str) -> Result<Sid> {
        let mut sid = PSID::default();
        // SAFETY: receives a LocalAlloc block that `Sid` frees.
        unsafe { ConvertStringSidToSidW(&HSTRING::from(text), &mut sid) }.with_context(|| format!("SID {text}"))?;
        Ok(Sid(sid))
    }

    fn with(&self, attributes: u32) -> SID_AND_ATTRIBUTES {
        SID_AND_ATTRIBUTES { Sid: self.0, Attributes: attributes }
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion function.
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

/// A variable-length token property, aligned for any of its structures.
fn token_info(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>> {
    let mut len = 0;
    // SAFETY: the second call gets a buffer of the size the first asked for.
    unsafe {
        let _ = GetTokenInformation(raw(token), class, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(8)];
        let size = size_of_val(&buf[..]) as u32;
        GetTokenInformation(raw(token), class, Some(buf.as_mut_ptr().cast()), size, &mut len)?;
        Ok(buf)
    }
}

fn own_token(access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: receives a new handle.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }?;
    Ok(owned(token))
}

/// A SID nobody else has: the objects of one VM process name it, so that
/// process can open them, but not those of other VMs.
fn random_sid() -> Result<Sid> {
    let mut r = [0u8; 16];
    getrandom::getrandom(&mut r)?;
    let parts: Vec<String> = r.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()).to_string()).collect();
    Sid::parse(&format!("{OWN_SID}{}", parts.join("-")))
}

/// The SID made up for this process (as text), if it is confined: what it
/// creates with an access list of its own has to name it.
pub fn own_sid() -> Option<String> {
    let sids = token_info(&own_token(TOKEN_QUERY).ok()?, TokenRestrictedSids).ok()?;
    // SAFETY: the buffer holds TOKEN_GROUPS with GroupCount entries; the
    // text is freed after it was copied.
    unsafe {
        let g = &*sids.as_ptr().cast::<TOKEN_GROUPS>();
        std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize).iter().find_map(|g| {
            let mut text = PWSTR::null();
            ConvertSidToStringSidW(g.Sid, &mut text).ok()?;
            let sid = text.to_string();
            LocalFree(Some(HLOCAL(text.0.cast())));
            sid.ok().filter(|s| s.starts_with(OWN_SID))
        })
    }
}

/// This user's token without administrator rights and privileges, at low
/// integrity, and restricted as described at the top.
fn restricted_token() -> Result<OwnedHandle> {
    let own = own_token(TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT)?;
    let user = token_info(&own, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER; its SID points into it.
    let user = unsafe { &*user.as_ptr().cast::<TOKEN_USER>() }.User.Sid;
    let vm = random_sid()?;
    let admins = Sid::parse(ADMINISTRATORS)?;
    let common = RESTRICTING.iter().map(|s| Sid::parse(s)).collect::<Result<Vec<_>>>()?;
    let mut restricting: Vec<_> = common.iter().chain([&vm]).map(|s| s.with(0)).collect();
    // Named objects (the shared picture) live in a folder of the logon session.
    let groups = token_info(&own, TokenGroups)?;
    // SAFETY: the buffer holds TOKEN_GROUPS with GroupCount entries.
    let groups = unsafe {
        let g = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize)
    };
    const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;
    let logon = groups.iter().find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID);
    restricting.extend(logon.map(|g| SID_AND_ATTRIBUTES { Sid: g.Sid, Attributes: 0 }));

    let mut token = HANDLE::default();
    // SAFETY: all SIDs live across the calls; sizes match the structures.
    unsafe {
        CreateRestrictedToken(raw(&own), DISABLE_MAX_PRIVILEGE, Some(&[admins.with(0)]), None, Some(&restricting), &mut token)
            .context("restrict the token")?;
        let token = owned(token);
        // Default access to what the process creates: the user, the system
        // and (for the second check) the process itself.
        let system = Sid::parse(SYSTEM)?;
        let entries = [user, system.0, vm.0].map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL.0,
            grfAccessMode: GRANT_ACCESS,
            Trustee: TRUSTEE_W { TrusteeForm: TRUSTEE_IS_SID, ptstrName: PWSTR(sid.0.cast()), ..Default::default() },
            ..Default::default()
        });
        let mut acl = std::ptr::null_mut();
        SetEntriesInAclW(Some(&entries), None, &mut acl).ok().context("default access list")?;
        let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
        let set = SetTokenInformation(raw(&token), TokenDefaultDacl, (&raw const dacl).cast(), size_of_val(&dacl) as u32);
        LocalFree(Some(HLOCAL(acl.cast())));
        set.context("default access list")?;

        let low = Sid::parse(LOW_LABEL)?;
        const SE_GROUP_INTEGRITY: u32 = 0x20;
        let label = TOKEN_MANDATORY_LABEL { Label: low.with(SE_GROUP_INTEGRITY) };
        let size = size_of_val(&label) as u32 + GetLengthSid(low.0);
        SetTokenInformation(raw(&token), TokenIntegrityLevel, (&raw const label).cast(), size).context("lower the integrity level")?;
        Ok(token)
    }
}

// ---------------------------------------------------------------- process

/// Ends its processes with the last handle to it, i.e. with the supervisor.
/// `confining`: a single process that keeps to its own windows.
fn job(confining: bool) -> Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if confining {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    // SAFETY: plain calls with structures of the right size.
    unsafe {
        let job = owned(CreateJobObjectW(None, None).context("create a job")?);
        SetInformationJobObject(raw(&job), JobObjectExtendedLimitInformation, (&raw const limits).cast(), size_of_val(&limits) as u32)
            .context("job limits")?;
        if confining {
            SetInformationJobObject(raw(&job), JobObjectBasicUIRestrictions, (&raw const ui).cast(), size_of_val(&ui) as u32)
                .context("job UI limits")?;
        }
        Ok(job)
    }
}

/// Attributes of a new process; the values have to live until it is created.
struct Attributes<'a> {
    list: Vec<u64>,
    _values: std::marker::PhantomData<&'a ()>,
}

impl<'a> Attributes<'a> {
    fn new(count: u32) -> Result<Self> {
        let mut size = 0;
        // SAFETY: the first call only asks for the size.
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, count, None, &mut size);
            let mut a = Attributes { list: vec![0u64; size.div_ceil(8)], _values: std::marker::PhantomData };
            InitializeProcThreadAttributeList(Some(a.ptr()), count, None, &mut size)?;
            Ok(a)
        }
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.list.as_mut_ptr().cast())
    }

    fn set<T>(&mut self, attribute: u32, value: &'a [T]) -> Result<()> {
        // SAFETY: `value` outlives the list (lifetime 'a).
        unsafe { UpdateProcThreadAttribute(self.ptr(), 0, attribute as usize, Some(value.as_ptr().cast()), size_of_val(value), None, None) }
            .with_context(|| format!("process attribute {attribute:#x}"))
    }
}

struct Options<'a> {
    args: Vec<String>,
    /// Handles the process gets besides the standard ones.
    inherit: Vec<HANDLE>,
    /// Its standard input; stdout and stderr are ours. `None`: nothing.
    stdin: Option<HANDLE>,
    token: Option<&'a OwnedHandle>,
    job: Option<&'a OwnedHandle>,
    mitigations: u64,
}

/// An inheritable copy, `None` for a standard handle that is not there.
fn inheritable(h: &impl AsRawHandle) -> Result<Option<OwnedHandle>> {
    if h.as_raw_handle().is_null() {
        return Ok(None);
    }
    let mut copy = HANDLE::default();
    // SAFETY: duplicates our own handle.
    unsafe {
        let me = GetCurrentProcess();
        DuplicateHandle(me, raw(h), me, &mut copy, 0, true, DUPLICATE_SAME_ACCESS).context("duplicate a handle")?;
    }
    Ok(Some(owned(copy)))
}

fn spawn(o: Options) -> Result<OwnedHandle> {
    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let line: Vec<String> = [exe].iter().chain(&o.args).map(|a| vc_core::process::quote_arg(a)).collect();
    let mut line: Vec<u16> = line.join(" ").encode_utf16().chain([0]).collect();
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;

    let (mut out, mut err) = (None, None);
    if let Some(stdin) = o.stdin {
        info.StartupInfo.hStdInput = stdin;
        (out, err) = (inheritable(&io::stdout())?, inheritable(&io::stderr())?);
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        info.StartupInfo.hStdOutput = out.as_ref().map(raw).unwrap_or_default();
        info.StartupInfo.hStdError = err.as_ref().map(raw).unwrap_or_default();
    }
    // Exactly these handles are inherited, whatever else is inheritable.
    let inherit: Vec<HANDLE> = o.inherit.iter().copied().chain(o.stdin).chain([&out, &err].into_iter().flatten().map(raw)).collect();
    let mitigations = [o.mitigations];
    const CHILD_PROCESS_RESTRICTED: [u32; 1] = [1];
    let jobs: Vec<HANDLE> = o.job.iter().map(|j| raw(*j)).collect();
    let mut attributes = Attributes::new(4)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigations)?;
    if !inherit.is_empty() {
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherit)?;
    }
    if o.token.is_some() {
        attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &CHILD_PROCESS_RESTRICTED)?;
    }
    if !jobs.is_empty() {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    }
    info.lpAttributeList = attributes.ptr();
    let mut process = PROCESS_INFORMATION::default();
    let flags = EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS;
    let line = Some(PWSTR(line.as_mut_ptr()));
    let inherits = !inherit.is_empty();
    // SAFETY: all buffers live across the call; the new handles are ours.
    unsafe {
        let token = o.token.map(raw);
        let r = match token {
            Some(_) => CreateProcessAsUserW(token, None, line, None, None, inherits, flags, None, None, &info.StartupInfo, &mut process),
            None => CreateProcessW(None, line, None, None, inherits, flags, None, None, &info.StartupInfo, &mut process),
        };
        DeleteProcThreadAttributeList(info.lpAttributeList);
        r.context("start the VM process")?;
        drop(owned(process.hThread));
    }
    Ok(owned(process.hProcess))
}

/// Starts the switch of a named network, confined like a VM if possible
/// (it needs no files at all). It outlives this VM.
pub fn spawn_switch(net: &NetId) -> Result<()> {
    let start = |token: Option<&OwnedHandle>, mitigations| {
        let args = vec!["--net-switch".to_string(), net.key()];
        spawn(Options { args, inherit: Vec::new(), stdin: None, token, job: None, mitigations }).map(drop)
    };
    let full = NO_EXTENSION_POINTS | NO_DYNAMIC_CODE | NO_CUSTOM_FONTS | NO_REMOTE_IMAGES | NO_LOW_LABEL_IMAGES;
    restricted_token().and_then(|t| start(Some(&t), full)).or_else(|e| {
        eprintln!("Sandbox: the network switch runs without restrictions: {e:#}");
        start(None, NO_EXTENSION_POINTS)
    })
}

// ------------------------------------------------------------- supervisor

static WORKER: OnceLock<OwnedHandle> = OnceLock::new();

/// Signing out or shutting down: Windows ends processes in the order of
/// their shutdown level and gives the VM process time to save the VM. The
/// supervisor must not go first, it would take that process with it.
fn outlive_the_worker(process: &OwnedHandle) {
    unsafe extern "system" fn on_event(event: u32) -> BOOL {
        const CTRL_LOGOFF_EVENT: u32 = 5;
        const CTRL_SHUTDOWN_EVENT: u32 = 6;
        if !matches!(event, CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT) {
            return false.into();
        }
        if let Some(p) = WORKER.get() {
            WaitForSingleObject(raw(p), INFINITE);
        }
        true.into()
    }
    if let Ok(p) = process.try_clone() {
        let _ = WORKER.set(p);
    }
    // SAFETY: plain calls; the handler only uses a handle that stays open.
    unsafe {
        let _ = SetProcessShutdownParameters(0x100, 0);
        let _ = SetConsoleCtrlHandler(Some(on_event), true);
    }
}

/// Starts the VM process and serves it until it ends.
pub fn supervise(broker: &Broker, s: &Spawn) -> Result<Verdict> {
    let mut setup = Setup { policy: broker.policy(), layers: Vec::new(), reduced: s.full.clone().err() };
    let full = s.full.is_ok();
    let (their_read, our_write) = pipe()?;
    let (our_read, their_write) = pipe()?;
    let (their_stdin, our_stdin) = pipe()?;
    let token = full.then(restricted_token).transpose()?;
    let job = job(full)?;
    let mut mitigations = NO_EXTENSION_POINTS | NO_REMOTE_IMAGES | NO_LOW_LABEL_IMAGES;
    if full {
        mitigations |= STRICT_HANDLES | NO_CUSTOM_FONTS | PREFER_SYSTEM32;
        // Graphics drivers generate code.
        if s.accel3d {
            setup.layers.push(Layer::off("dynamic code", "allowed, 3D acceleration needs it"));
        } else {
            mitigations |= NO_DYNAMIC_CODE;
        }
    }
    let theirs = [their_read, their_write, their_stdin].map(|h| inheritable(&h).map(|h| h.expect("a pipe")));
    let [their_read, their_write, their_stdin] = theirs;
    let (their_read, their_write, their_stdin) = (their_read?, their_write?, their_stdin?);
    let number = |h: &OwnedHandle| (h.as_raw_handle() as usize).to_string();
    let mut args = s.args.clone();
    args.extend(["--sandbox-worker".into(), format!("{}:{}", number(&their_read), number(&their_write))]);
    let process = spawn(Options {
        args,
        inherit: [&their_read, &their_write].map(raw).to_vec(),
        stdin: Some(raw(&their_stdin)),
        token: token.as_ref(),
        job: Some(&job),
        mitigations,
    })?;
    drop((their_read, their_write, their_stdin));
    outlive_the_worker(&process);
    let mut our_stdin = File::from(our_stdin);
    if let Some(secret) = &s.stdin {
        // A process that failed already is noticed below.
        let _ = our_stdin.write_all(secret.as_bytes());
    }
    drop(our_stdin);

    let mut channel = Channel { read: our_read.into(), write: our_write.into() };
    let mut unusable = Some("it ended before it was ready".to_string());
    // Ends with an error when the process is gone or sends nonsense.
    while let Ok(request) = channel.receive::<Request>() {
        let reply = match request {
            // Only as the first message: later the process may be under the
            // control of the guest, and this answer loosens the sandbox.
            Request::Hello { usable: Err(why) } if unusable.is_some() => {
                unusable = Some(why);
                break;
            }
            Request::Hello { usable: Ok(()) } if unusable.is_some() => {
                unusable = None;
                Reply { setup: Some(setup.clone()), ..Default::default() }
            }
            Request::Open(r) => match super::files::open(broker, &r).and_then(|(f, existed)| Ok((give(f, &process)?, existed))) {
                Ok((handle, existed)) => Reply { handle, existed, ..Default::default() },
                Err(e) => Reply::failed(&e),
            },
            other => broker.handle(other),
        };
        if channel.send(&reply).is_err() {
            break;
        }
    }
    drop(channel);
    // SAFETY: handles of our own.
    let code = unsafe {
        if unusable.is_some() {
            let _ = TerminateJobObject(raw(&job), 1);
        }
        WaitForSingleObject(raw(&process), INFINITE);
        let mut code = 0;
        GetExitCodeProcess(raw(&process), &mut code)?;
        code as i32
    };
    Ok(match unusable {
        Some(why) => Verdict::Unusable(format!("the VM process cannot work with all restrictions: {why} (code {code:#x})")),
        None => Verdict::Ended(code),
    })
}

/// Moves an open file into the VM process.
fn give(file: File, process: &OwnedHandle) -> io::Result<u64> {
    let mut theirs = HANDLE::default();
    let options = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
    // SAFETY: gives our handle away; the source is closed in any case.
    unsafe { DuplicateHandle(GetCurrentProcess(), HANDLE(file.into_raw_handle()), raw(process), &mut theirs, 0, false, options) }
        .map_err(win_error)?;
    Ok(theirs.0 as u64)
}

// ------------------------------------------------------------- VM process

/// Before anything else in the VM process: whether it can work at all.
/// `hypervisor`: it is needed.
pub fn usable(hypervisor: bool) -> std::result::Result<(), String> {
    if hypervisor {
        let probe = crate::probe();
        if !probe.available {
            return Err(format!("the hypervisor does not answer it: {}", probe.detail));
        }
    }
    super::files::install().map_err(|e| format!("{e:#}"))
}

/// Reports the restrictions as this process finds them, not as they were
/// asked for.
pub fn confine(setup: &Setup) -> Result<Vec<Layer>> {
    let token = own_token(TOKEN_QUERY)?;
    let level = token_info(&token, TokenIntegrityLevel)?;
    let privileges = token_info(&token, TokenPrivileges)?;
    // SAFETY: the buffers hold the structures asked for.
    let (level, restricted, privileges) = unsafe {
        let sid = (*level.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let last = u32::from(*GetSidSubAuthorityCount(sid)) - 1;
        let count = (*privileges.as_ptr().cast::<TOKEN_PRIVILEGES>()).PrivilegeCount;
        (*GetSidSubAuthority(sid, last), IsTokenRestricted(raw(&token)).is_ok(), count)
    };
    let confined = restricted && level <= LOW_INTEGRITY;
    let mut layers = vec![
        // One privilege is left to every process: passing through folders.
        Layer::new("token", confined && privileges <= 1, "restricted, low integrity, no privileges", setup.reduced.as_deref().unwrap_or("the user's rights")),
        Layer::new("files", confined && super::files::installed(), "only this VM's, through the supervisor", "all of the user's"),
        job_layer(),
        mitigation_layer(),
    ];
    layers.extend(setup.layers.iter().cloned());
    Ok(layers)
}

fn job_layer() -> Layer {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let size = size_of_val(&limits) as u32;
    // SAFETY: asks about the job of this process; the size matches.
    let known = unsafe { QueryInformationJobObject(None, JobObjectExtendedLimitInformation, (&raw mut limits).cast(), size, None) };
    let limits = limits.BasicLimitInformation;
    let alone = known.is_ok() && limits.LimitFlags.contains(JOB_OBJECT_LIMIT_ACTIVE_PROCESS) && limits.ActiveProcessLimit == 1;
    let policy = policy_flags(ProcessChildProcessPolicy) & 1 != 0;
    Layer::new("processes", alone && policy, "cannot start programs", "can start programs")
}

fn policy_flags(policy: PROCESS_MITIGATION_POLICY) -> u32 {
    let mut flags = 0u32;
    // SAFETY: these policies are one DWORD of flags.
    let known = unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&raw mut flags).cast(), 4) };
    known.map_or(0, |_| flags)
}

fn mitigation_layer() -> Layer {
    let list = [
        (ProcessDynamicCodePolicy, 1, "no dynamic code"),
        (ProcessExtensionPointDisablePolicy, 1, "no extension points"),
        (ProcessImageLoadPolicy, 3, "no remote or low-integrity DLLs"),
        (ProcessStrictHandleCheckPolicy, 1, "strict handles"),
        (ProcessFontDisablePolicy, 1, "no custom fonts"),
    ];
    let on: Vec<_> = list.iter().filter(|(p, bits, _)| policy_flags(*p) & bits == *bits).map(|(_, _, n)| *n).collect();
    Layer { name: "mitigations".into(), active: !on.is_empty(), detail: if on.is_empty() { "none".into() } else { on.join(", ") } }
}

/// The switch process was started with its restrictions.
pub fn confine_switch() {}

/// Tries to get at another process with write access (self-test).
pub fn open_process(pid: u32) -> Result<()> {
    // SAFETY: the handle is closed again.
    let h = unsafe { OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, false, pid) }?;
    ensure!(!h.is_invalid());
    drop(owned(h));
    Ok(())
}
