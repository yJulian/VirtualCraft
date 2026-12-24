//! Host process helpers (liveness, termination, detached spawning).

use std::process::Command;

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(h: *mut c_void, code: *mut u32) -> i32;
        fn TerminateProcess(h: *mut c_void, code: u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;

    pub fn alive(pid: u32) -> bool {
        // SAFETY: plain Win32 calls with a handle we close again.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }

    /// Also of processes that this user may not even query.
    pub fn exists(pid: u32) -> bool {
        const ERROR_ACCESS_DENIED: i32 = 5;
        // SAFETY: the handle is closed again.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
            }
            CloseHandle(h);
        }
        alive(pid)
    }

    pub fn kill(pid: u32) -> bool {
        // SAFETY: as above.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 1);
            CloseHandle(h);
            ok != 0
        }
    }

    #[repr(C)]
    struct ShellExecuteInfo {
        size: u32,
        mask: u32,
        hwnd: *mut c_void,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        inst_app: *mut c_void,
        id_list: *mut c_void,
        class: *const u16,
        hkey_class: *mut c_void,
        hot_key: u32,
        icon_or_monitor: *mut c_void,
        process: *mut c_void,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcessId(h: *mut c_void) -> u32;
        fn GetLastError() -> u32;
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Starts `program` with administrator rights (UAC prompt), hidden.
    pub fn spawn_elevated(
        program: &std::path::Path,
        args: &[std::ffi::OsString],
        dir: &std::path::Path,
    ) -> std::io::Result<u32> {
        const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
        const SEE_MASK_NO_CONSOLE: u32 = 0x8000;
        let params = args.iter().map(|a| super::quote_arg(&a.to_string_lossy())).collect::<Vec<_>>().join(" ");
        let verb = wide("runas".as_ref());
        let file = wide(program.as_os_str());
        let params = wide(params.as_ref());
        let dir = wide(dir.as_os_str());
        let mut info = ShellExecuteInfo {
            size: std::mem::size_of::<ShellExecuteInfo>() as u32,
            mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
            hwnd: std::ptr::null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: params.as_ptr(),
            directory: dir.as_ptr(),
            show: 0, // SW_HIDE
            inst_app: std::ptr::null_mut(),
            id_list: std::ptr::null_mut(),
            class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            hot_key: 0,
            icon_or_monitor: std::ptr::null_mut(),
            process: std::ptr::null_mut(),
        };
        // SAFETY: all pointers reference live, NUL-terminated buffers.
        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                return Err(std::io::Error::from_raw_os_error(GetLastError() as i32));
            }
            let pid = GetProcessId(info.process);
            CloseHandle(info.process);
            Ok(pid)
        }
    }
}

/// Quotes one argument for a Windows command line (CommandLineToArgvW rules).
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

/// Starts a program with administrator rights (Windows UAC prompt); returns
/// its process id. The program cannot inherit handles, so it has to write
/// its own log.
#[cfg(windows)]
pub fn spawn_elevated(
    program: &std::path::Path,
    args: &[std::ffi::OsString],
    dir: &std::path::Path,
) -> std::io::Result<u32> {
    imp::spawn_elevated(program, args, dir)
}

#[cfg(not(windows))]
pub fn spawn_elevated(
    _program: &std::path::Path,
    _args: &[std::ffi::OsString],
    _dir: &std::path::Path,
) -> std::io::Result<u32> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"))
}

#[cfg(not(windows))]
mod imp {
    pub fn alive(pid: u32) -> bool {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
            || std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                // "No such process" is the expected answer, not an error
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
    }

    pub fn kill(pid: u32) -> bool {
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

pub fn process_alive(pid: u32) -> bool {
    imp::alive(pid)
}

/// [`process_alive`], also for processes of other users.
pub fn process_exists(pid: u32) -> bool {
    #[cfg(windows)]
    return imp::exists(pid);
    #[cfg(not(windows))]
    imp::alive(pid)
}

pub fn kill_process(pid: u32) -> bool {
    imp::kill(pid)
}

/// Keeps processes started from now on from inheriting this process's own
/// standard handles. Windows passes every inheritable handle on, whatever the
/// child's stdio is set to: a VM process would hold the pipe of
/// `virtualcraft-cli start | ...` open and its reader would wait for the VM.
/// (Children with inherited stdio still get it, as an explicit duplicate.)
pub fn keep_stdio_private() {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetHandleInformation(h: *mut std::ffi::c_void, mask: u32, flags: u32) -> i32;
        }
        const HANDLE_FLAG_INHERIT: u32 = 1;
        for h in [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()] {
            // SAFETY: only changes a flag; without a console the handle is
            // null and the call fails harmlessly.
            unsafe { SetHandleInformation(h.cast(), HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

/// Configures a command so the child runs without console window and is not
/// affected by Ctrl+C in, or termination of, the launching terminal.
pub fn detach(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
}

/// Hides the console window of short-lived helper processes on Windows.
pub fn no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let _ = cmd;
}
