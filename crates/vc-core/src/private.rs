//! Files that only the user may read, also in a folder that is open to every
//! account (bundles on data drives): mode 0600 in a 0700 folder on Linux, on
//! Windows an access list of its own (user, SYSTEM, administrators) that takes
//! nothing over from the folder above. The rights are set when the file is
//! created, never afterwards.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

/// Creates a private folder; it must not exist yet.
pub fn create_dir(path: &Path) -> io::Result<()> {
    imp::create_dir(path)
}

/// Creates a private file; it must not exist yet.
pub fn create_file(path: &Path) -> io::Result<File> {
    imp::create_file(path)
}

/// Writes a private file through a temporary one next to it, so that readers
/// see all of it or nothing.
pub fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let result = create_file(&tmp).and_then(|mut f| f.write_all(data)).and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Why others can read this file although it was created here: file systems
/// like exFAT have no permissions, others only pretend to.
pub fn exposed(file: &File) -> io::Result<Option<String>> {
    imp::exposed(file)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    pub fn create_dir(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)
    }

    pub fn create_file(path: &Path) -> io::Result<File> {
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
    }

    pub fn exposed(file: &File) -> io::Result<Option<String>> {
        let m = file.metadata()?;
        // SAFETY: a plain query.
        let me = unsafe { libc::geteuid() };
        Ok((m.mode() & 0o077 != 0 || m.uid() != me)
            .then(|| format!("the file system does not keep permissions (mode {:03o}, owner {})", m.mode() & 0o777, m.uid())))
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;

    type Handle = *mut c_void;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, len: u32, needed: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text: *const u16, revision: u32, sd: *mut *mut c_void, size: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
        fn CreateDirectoryW(path: *const u16, sa: *const SecurityAttributes) -> i32;
        fn CreateFileW(path: *const u16, access: u32, share: u32, sa: *const SecurityAttributes, disposition: u32, flags: u32, template: Handle) -> Handle;
        fn GetVolumeInformationByHandleW(
            file: Handle,
            name: *mut u16,
            name_len: u32,
            serial: *mut u32,
            component_len: *mut u32,
            flags: *mut u32,
            fs: *mut u16,
            fs_len: u32,
        ) -> i32;
    }

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    /// The path in the form without a length limit.
    fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?.canonicalize()?;
        Ok(wide(parent.join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?).as_os_str()))
    }

    /// The SID of the account this process runs as.
    pub(super) fn user_sid() -> io::Result<String> {
        const TOKEN_QUERY: u32 = 8;
        const TOKEN_USER: i32 = 1;
        let mut token = null_mut();
        // SAFETY: the buffer is aligned and larger than any TOKEN_USER; its
        // first field points to the SID inside. The text is freed after it
        // was copied, the token is closed.
        unsafe {
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
            let mut buf = [0u64; 32];
            let mut len = 0;
            let known = check(GetTokenInformation(token, TOKEN_USER, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as u32, &mut len));
            CloseHandle(token);
            known?;
            let mut text = null_mut();
            check(ConvertSidToStringSidW(buf[0] as *const c_void, &mut text))?;
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            Ok(sid)
        }
    }

    /// Calls `f` with the access list; `inherit`: also for what a folder will hold.
    fn with_security<T>(inherit: bool, f: impl FnOnce(&SecurityAttributes) -> io::Result<T>) -> io::Result<T> {
        let flags = if inherit { "OICI" } else { "" };
        let entries: String = [user_sid()?.as_str(), "SY", "BA"].iter().map(|who| format!("(A;{flags};FA;;;{who})")).collect();
        let sddl = wide(format!("D:P{entries}").as_ref());
        let mut sa = SecurityAttributes { length: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: null_mut(), inherit: 0 };
        // SAFETY: the text is NUL-terminated; the descriptor is freed once.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sa.descriptor, null_mut()))?;
            let r = f(&sa);
            LocalFree(sa.descriptor);
            r
        }
    }

    pub fn create_dir(path: &Path) -> io::Result<()> {
        let path = wide_path(path)?;
        // SAFETY: NUL-terminated path, valid attributes.
        with_security(true, |sa| check(unsafe { CreateDirectoryW(path.as_ptr(), sa) }))
    }

    pub fn create_file(path: &Path) -> io::Result<File> {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const READ_ATTRIBUTES: u32 = 0x80;
        const SHARE_ALL: u32 = 7;
        const CREATE_NEW: u32 = 1;
        let path = wide_path(path)?;
        with_security(false, |sa| {
            // SAFETY: as above; the new handle is ours.
            unsafe {
                let h = CreateFileW(path.as_ptr(), GENERIC_WRITE | READ_ATTRIBUTES, SHARE_ALL, sa, CREATE_NEW, 0, null_mut());
                if h as isize == -1 { Err(io::Error::last_os_error()) } else { Ok(File::from_raw_handle(h)) }
            }
        })
    }

    pub fn exposed(file: &File) -> io::Result<Option<String>> {
        const PERSISTENT_ACLS: u32 = 8;
        let (mut flags, mut fs) = (0, [0u16; 32]);
        // SAFETY: the buffers have the given sizes.
        check(unsafe {
            GetVolumeInformationByHandleW(file.as_raw_handle(), null_mut(), 0, null_mut(), null_mut(), &mut flags, fs.as_mut_ptr(), fs.len() as u32)
        })?;
        let name = String::from_utf16_lossy(&fs).trim_end_matches('\0').to_string();
        Ok((flags & PERSISTENT_ACLS == 0).then(|| format!("the file system ({name}) has no permissions")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vc-private-{name}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(windows)]
    fn acl(path: &Path) -> String {
        let out = std::process::Command::new("icacls").arg(path).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn only_the_user_gets_in() {
        let d = dir("acl");
        #[cfg(windows)]
        {
            // As on a data drive: everybody may read and change what is below.
            let ok = std::process::Command::new("icacls").arg(&d).args(["/grant", "*S-1-1-0:(OI)(CI)M"]).output().unwrap();
            assert!(ok.status.success());
        }
        let (sub, file) = (d.join("private"), d.join("private/file"));
        create_dir(&sub).unwrap();
        write(&file, b"secret").unwrap();
        write(&file, b"secret 2").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"secret 2");
        assert_eq!(fs::read_dir(&sub).unwrap().count(), 1, "no temporary file is left");
        assert!(create_file(&file).is_err() && create_dir(&sub).is_err(), "nothing existing is taken over");
        assert_eq!(exposed(&File::open(&file).unwrap()).unwrap(), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&sub), mode(&file)), (0o700, 0o600));
        }
        #[cfg(windows)]
        {
            let outside = d.join("plain");
            fs::write(&outside, "x").unwrap();
            let everyone = |p: &Path| acl(p).lines().filter(|l| l.contains("(I)")).count();
            assert!(everyone(&outside) > 0, "{}", acl(&outside));
            for p in [&sub, &file] {
                let text = acl(p);
                let entries = text.lines().filter(|l| l.contains(":(")).count();
                assert!(everyone(p) == 0 && entries == 3, "{text}");
            }
        }
        fs::remove_dir_all(&d).unwrap();
    }
}
