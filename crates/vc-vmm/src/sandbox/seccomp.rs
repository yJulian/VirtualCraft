//! The system call filter of the VM process (seccomp-BPF, x86-64).
//!
//! An allowlist: what the VMM, the standard library and glibc need while a VM
//! runs. Anything else does not end the VM but fails with ENOSYS and is
//! logged once per call, because C libraries and Rust versions differ in what
//! they try first and mostly fall back. No call starts a program, reaches
//! into another process or creates a Unix socket (D-Bus and systemd would
//! start programs for us).

use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use libc::{c_int, c_long, c_void, sock_filter};

/// Always allowed.
const PLAIN: &[c_long] = &[
    // The ones that run all the time come first.
    libc::SYS_futex,
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    libc::SYS_poll,
    libc::SYS_clock_nanosleep,
    libc::SYS_madvise,
    // Files. Landlock decides which.
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_preadv2,
    libc::SYS_pwritev2,
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_stat,
    libc::SYS_fstat,
    libc::SYS_lstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_lseek,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fadvise64,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_sync_file_range,
    libc::SYS_copy_file_range,
    libc::SYS_sendfile,
    libc::SYS_flock,
    libc::SYS_getdents64,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_getcwd,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_utimensat,
    libc::SYS_dup,
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_pipe2,
    libc::SYS_eventfd2,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    // Network (`socket` itself is checked below).
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    libc::SYS_shutdown,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    // Memory (`mmap` and `mprotect` below).
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_brk,
    libc::SYS_mincore,
    libc::SYS_membarrier,
    // Threads, signals, time.
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_restart_syscall,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_gettimeofday,
    libc::SYS_time,
    libc::SYS_getrusage,
    libc::SYS_sysinfo,
    libc::SYS_uname,
    libc::SYS_getrandom,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
];

const EPERM: u32 = libc::EPERM as u32;
const EACCES: u32 = libc::EACCES as u32;

const ARCH_X86_64: u32 = 0xC000_003E;
/// Calls of the x32 ABI on a 64-bit kernel.
const X32: u32 = 0x4000_0000;

// Offsets in `struct seccomp_data`; the low halves of the arguments.
const NR: u32 = 0;
const ARCH: u32 = 4;
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

fn stmt(code: u32, k: u32) -> sock_filter {
    sock_filter { code: code as u16, jt: 0, jf: 0, k }
}

fn jump(op: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code: (libc::BPF_JMP | op | libc::BPF_K) as u16, jt, jf, k }
}

fn load(offset: u32) -> sock_filter {
    stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset)
}

fn ret(action: u32) -> sock_filter {
    stmt(libc::BPF_RET | libc::BPF_K, action)
}

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

fn errno(code: u32) -> u32 {
    libc::SECCOMP_RET_ERRNO | code
}

/// A call whose arguments decide: `check` ends with a return.
fn checked(program: &mut Vec<sock_filter>, nr: c_long, check: &[sock_filter]) {
    program.push(jump(libc::BPF_JEQ, nr as u32, 0, check.len() as u8));
    program.extend_from_slice(check);
}

/// Allowed if argument `n` is one of `values`, else `otherwise`.
fn one_of(n: u32, values: &[u32], otherwise: u32) -> Vec<sock_filter> {
    let mut p = vec![load(arg(n))];
    for (i, v) in values.iter().enumerate() {
        p.push(jump(libc::BPF_JEQ, *v, (values.len() - i) as u8, 0));
    }
    p.extend([ret(otherwise), ret(ALLOW)]);
    p
}

/// Refused if argument `n` is one of `values`.
fn none_of(n: u32, values: &[u32], refusal: u32) -> Vec<sock_filter> {
    let mut p = vec![load(arg(n))];
    for (i, v) in values.iter().enumerate() {
        p.push(jump(libc::BPF_JEQ, *v, (values.len() - i) as u8, 0));
    }
    p.extend([ret(ALLOW), ret(refusal)]);
    p
}

/// `bits` of argument `n` decide between two results.
fn bits(n: u32, bits: u32, set: u32, clear: u32) -> Vec<sock_filter> {
    vec![load(arg(n)), jump(libc::BPF_JSET, bits, 0, 1), ret(set), ret(clear)]
}

fn program() -> Vec<sock_filter> {
    // SAFETY: no preconditions.
    let pid = unsafe { libc::getpid() } as u32;
    let mut p = vec![
        load(ARCH),
        jump(libc::BPF_JEQ, ARCH_X86_64, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(NR),
        jump(libc::BPF_JGE, X32, 0, 1),
        ret(errno(libc::ENOSYS as u32)),
    ];
    // KVM (0xAE) and the harmless ones for files, sockets and terminals.
    const KVM: u32 = 0xAE00;
    let mut ioctl = vec![
        load(arg(1)),
        stmt(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xFF00),
        jump(libc::BPF_JEQ, KVM, 0, 1),
        ret(ALLOW),
    ];
    let terminal = [libc::FIONBIO, libc::FIONREAD, libc::FIOCLEX, libc::TCGETS, libc::TIOCGWINSZ];
    ioctl.extend(one_of(1, &terminal.map(|r| r as u32), errno(libc::ENOTTY as u32)));
    checked(&mut p, libc::SYS_ioctl, &ioctl);
    for nr in PLAIN {
        checked(&mut p, *nr, &[ret(ALLOW)]);
    }
    let exec = libc::PROT_EXEC as u32;
    checked(&mut p, libc::SYS_mmap, &bits(2, exec, errno(EACCES), ALLOW));
    checked(&mut p, libc::SYS_mprotect, &bits(2, exec, errno(EACCES), ALLOW));
    // Threads, no processes. The flags of `clone3` lie in memory, where a
    // filter cannot look; glibc takes `clone` if it is missing.
    checked(&mut p, libc::SYS_clone, &bits(0, libc::CLONE_THREAD as u32, ALLOW, errno(EPERM)));
    checked(&mut p, libc::SYS_clone3, &[ret(errno(libc::ENOSYS as u32))]);
    // Netlink only to ask for addresses and routes (getaddrinfo).
    let socket = [
        load(arg(0)),
        jump(libc::BPF_JEQ, libc::AF_INET as u32, 5, 0),
        jump(libc::BPF_JEQ, libc::AF_INET6 as u32, 4, 0),
        jump(libc::BPF_JEQ, libc::AF_NETLINK as u32, 0, 2),
        load(arg(2)),
        jump(libc::BPF_JEQ, libc::NETLINK_ROUTE as u32, 1, 0),
        ret(errno(EACCES)),
        ret(ALLOW),
    ];
    checked(&mut p, libc::SYS_socket, &socket);
    // Signals go to this process, and its files do not send any to others.
    checked(&mut p, libc::SYS_tgkill, &one_of(0, &[pid], errno(EPERM)));
    const F_SETSIG: u32 = 10;
    const F_SETOWN_EX: u32 = 15;
    checked(&mut p, libc::SYS_fcntl, &none_of(1, &[libc::F_SETOWN as u32, F_SETSIG, F_SETOWN_EX], errno(EPERM)));
    const PR_SET_VMA: u32 = 0x5356_4D41; // names of memory areas
    let prctl = [libc::PR_GET_DUMPABLE as u32, libc::PR_SET_NAME as u32, libc::PR_GET_NAME as u32, PR_SET_VMA];
    checked(&mut p, libc::SYS_prctl, &one_of(0, &prctl, errno(EPERM)));
    checked(&mut p, libc::SYS_prlimit64, &one_of(0, &[0, pid], errno(EPERM)));
    checked(&mut p, libc::SYS_sched_setaffinity, &one_of(0, &[0, pid], errno(EPERM)));
    // Refused as expected, not worth a line in the log: `kill`, programs.
    for nr in [libc::SYS_kill, libc::SYS_execve, libc::SYS_execveat, libc::SYS_vfork, libc::SYS_fork] {
        checked(&mut p, nr, &[ret(errno(EPERM))]);
    }
    p.push(ret(libc::SECCOMP_RET_TRAP));
    p
}

/// Calls that were logged, one bit each.
static LOGGED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Makes a call that is not on the list fail with ENOSYS. Only what may be
/// called in a signal handler.
extern "C" fn on_refused(_: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    /// The part of `siginfo_t` for SIGSYS.
    #[repr(C)]
    struct SigSys {
        head: [c_int; 4],
        address: *const c_void,
        call: c_int,
        arch: u32,
    }
    // SAFETY: the kernel passes both structures for SA_SIGINFO; the context
    // is what the thread continues with.
    let nr = unsafe {
        let context = &mut *context.cast::<libc::ucontext_t>();
        context.uc_mcontext.gregs[libc::REG_RAX as usize] = -i64::from(libc::ENOSYS);
        (*info.cast::<SigSys>()).call as usize
    };
    let Some(word) = LOGGED.get(nr / 64) else { return };
    if word.fetch_or(1 << (nr % 64), Relaxed) >> (nr % 64) & 1 != 0 {
        return;
    }
    let mut line = *b"Sandbox: system call 000 is not allowed (ENOSYS)\n";
    for (i, d) in [nr / 100, nr / 10 % 10, nr % 10].into_iter().enumerate() {
        line[21 + i] = b'0' + d as u8;
    }
    // SAFETY: writes our own buffer; errno belongs to the interrupted code.
    unsafe {
        let errno = libc::__errno_location();
        let saved = *errno;
        libc::write(2, line.as_ptr().cast(), line.len());
        *errno = saved;
    }
}

/// Applies the filter to this process (for good). Needs `no_new_privs`.
pub fn install() -> io::Result<()> {
    let mut filter = program();
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
    // SAFETY: the handler is async-signal-safe; the program lives across
    // the call, the kernel copies it.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        let handler: extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) = on_refused;
        sa.sa_sigaction = handler as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(libc::SIGSYS, &sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, libc::SECCOMP_FILTER_FLAG_TSYNC, &program);
        match r {
            0 => Ok(()),
            -1 => Err(io::Error::last_os_error()),
            thread => Err(io::Error::other(format!("thread {thread} has another filter"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the filter on a call as the kernel would.
    fn run(nr: c_long, args: [u64; 6]) -> u32 {
        run_arch(ARCH_X86_64, nr as u32, args)
    }

    fn run_arch(arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [nr.to_le_bytes(), arch.to_le_bytes(), [0; 4], [0; 4]].concat();
        args.iter().for_each(|a| data.extend(a.to_le_bytes()));
        let (program, mut a, mut pc) = (program(), 0u32, 0usize);
        loop {
            let i = &program[pc];
            pc += 1;
            let code = u32::from(i.code);
            match code & 7 {
                libc::BPF_LD => a = u32::from_le_bytes(data[i.k as usize..][..4].try_into().unwrap()),
                libc::BPF_ALU => a &= i.k,
                libc::BPF_RET => return i.k,
                _ => {
                    let hit = match code & 0xF0 {
                        libc::BPF_JEQ => a == i.k,
                        libc::BPF_JGE => a >= i.k,
                        _ => a & i.k != 0,
                    };
                    pc += usize::from(if hit { i.jt } else { i.jf });
                }
            }
        }
    }

    #[test]
    fn filter_decides_as_intended() {
        let plain = |nr| run(nr, [0; 6]);
        let with = |nr, n: usize, v: i64| {
            let mut args = [0; 6];
            args[n] = v as u64;
            run(nr, args)
        };
        let refused = |r: u32| r & 0xFFFF_0000 == libc::SECCOMP_RET_ERRNO && r & 0xFFFF != 0;
        for nr in PLAIN {
            assert_eq!(plain(*nr), ALLOW, "{nr}");
        }
        for nr in [libc::SYS_execve, libc::SYS_execveat, libc::SYS_fork, libc::SYS_vfork, libc::SYS_kill, libc::SYS_clone3] {
            assert!(refused(plain(nr)), "{nr}");
        }
        for nr in [libc::SYS_ptrace, libc::SYS_process_vm_writev, libc::SYS_bpf, libc::SYS_io_uring_setup, libc::SYS_mount, 1000] {
            assert_eq!(plain(nr), libc::SECCOMP_RET_TRAP, "{nr}");
        }
        assert_eq!(with(libc::SYS_ioctl, 1, 0xAE80), ALLOW, "KVM_RUN");
        assert_eq!(with(libc::SYS_ioctl, 1, libc::FIONBIO as i64), ALLOW);
        assert!(refused(with(libc::SYS_ioctl, 1, libc::TIOCSTI as i64)));
        for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
            assert_eq!(with(nr, 2, 3), ALLOW);
            assert!(refused(with(nr, 2, 7)));
        }
        assert_eq!(with(libc::SYS_clone, 0, 0x3D_0F00), ALLOW, "a thread");
        assert!(refused(with(libc::SYS_clone, 0, libc::SIGCHLD.into())), "a process");
        let socket = |family: c_int, protocol: c_int| run(libc::SYS_socket, [family as u64, 1, protocol as u64, 0, 0, 0]);
        assert_eq!([socket(libc::AF_INET, 6), socket(libc::AF_INET6, 0), socket(libc::AF_NETLINK, 0)], [ALLOW; 3]);
        assert!(refused(socket(libc::AF_UNIX, 0)) && refused(socket(libc::AF_NETLINK, 15)) && refused(socket(libc::AF_PACKET, 0)));
        let pid = i64::from(std::process::id());
        assert_eq!(with(libc::SYS_tgkill, 0, pid), ALLOW);
        assert!(refused(with(libc::SYS_tgkill, 0, pid + 1)) && refused(with(libc::SYS_sched_setaffinity, 0, pid + 1)));
        assert_eq!(with(libc::SYS_fcntl, 1, libc::F_GETFL.into()), ALLOW);
        assert!(refused(with(libc::SYS_fcntl, 1, libc::F_SETOWN.into())));
        assert!(refused(with(libc::SYS_prctl, 0, libc::PR_SET_DUMPABLE.into())));
        // The numbers of other ABIs mean other calls.
        assert_eq!(run_arch(0x4000_0003, 11, [0; 6]), libc::SECCOMP_RET_KILL_PROCESS);
        assert!(refused(run_arch(ARCH_X86_64, X32, [0; 6])));
    }
}
