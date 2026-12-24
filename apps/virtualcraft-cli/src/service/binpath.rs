//! Is the service program (and the directories above it) protected against
//! changes by other users? Whoever can replace it gets the rights of the
//! account the service runs as, at the next boot.

use std::path::Path;

use anyhow::Result;

/// What is wrong with the protection of `exe`, one entry per problem; empty if fine.
pub fn problems(exe: &Path) -> Result<Vec<String>> {
    imp::problems(exe)
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    pub fn problems(exe: &Path) -> Result<Vec<String>> {
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        let mut out = Vec::new();
        let mut cur = Some(exe);
        while let Some(p) = cur {
            let m = std::fs::metadata(p)?;
            out.extend(check(p, m.mode(), m.uid(), m.is_dir(), me));
            cur = p.parent().filter(|p| !p.as_os_str().is_empty());
        }
        Ok(out)
    }

    /// One path element: owner root or the service's user, not writable by group or others
    /// (a sticky directory like /tmp only lets owners replace their own entries).
    pub fn check(path: &Path, mode: u32, owner: u32, is_dir: bool, me: u32) -> Vec<String> {
        let mut out = Vec::new();
        if owner != 0 && owner != me {
            out.push(format!("{} belongs to another user (uid {owner})", path.display()));
        }
        let sticky = is_dir && mode & 0o1000 != 0;
        if mode & 0o022 != 0 && !sticky {
            out.push(format!("{} can be changed by other users (mode {:o})", path.display(), mode & 0o7777));
        }
        out
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(name: *const u16, kind: u32, info: u32, owner: *mut *mut c_void, group: *mut *mut c_void, dacl: *mut *mut c_void, sacl: *mut *mut c_void, sd: *mut *mut c_void) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(sd: *mut c_void, revision: u32, info: u32, out: *mut *mut u16, len: *mut u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(p: *mut c_void) -> *mut c_void;
    }

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const SDDL_REVISION_1: u32 = 1;

    fn sddl(path: &Path) -> Result<String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut sd: *mut c_void = null_mut();
        // SAFETY: wide is NUL-terminated; sd is released with LocalFree below.
        let rc = unsafe { GetNamedSecurityInfoW(wide.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd) };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32).into());
        }
        let mut text: *mut u16 = null_mut();
        // SAFETY: sd is a valid descriptor from the call above.
        let ok = unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, null_mut()) };
        let result = if ok == 0 {
            Err(anyhow::Error::from(std::io::Error::last_os_error()))
        } else {
            // SAFETY: NUL-terminated string from the API.
            let s = unsafe {
                let mut n = 0;
                while *text.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(text, n))
            };
            // SAFETY: allocated by the API.
            unsafe { LocalFree(text.cast()) };
            Ok(s)
        };
        // SAFETY: allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(sd) };
        result
    }

    pub fn problems(exe: &Path) -> Result<Vec<String>> {
        let me = vc_api::transport::current_user_sid()?;
        let mut out = Vec::new();
        let mut cur = Some(exe);
        while let Some(p) = cur {
            for who in sddl_untrusted_writers(&sddl(p)?, &[me.as_str()]) {
                out.push(format!("{} can be changed by {who}", p.display()));
            }
            cur = p.parent().filter(|p| !p.as_os_str().is_empty());
        }
        Ok(out)
    }
}

/// Trustees (as SDDL writes them) that a DACL in SDDL form lets change a file
/// or directory although they are neither the system, administrators nor one of
/// `trusted_sids`. Only allow entries that apply to the object itself count.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn sddl_untrusted_writers(sddl: &str, trusted_sids: &[&str]) -> Vec<String> {
    // SYSTEM, Administrators, creator owner, owner rights, TrustedInstaller.
    const TRUSTED: &[&str] = &["SY", "BA", "CO", "OW", "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
    let mut out = Vec::new();
    // No DACL at all (or a NULL one) means that everybody has full access.
    let Some(dacl) = sddl.split_once("D:").map(|(_, d)| d).filter(|d| !d.contains("NO_ACCESS_CONTROL")) else {
        return vec!["everyone (it has no access control list)".into()];
    };
    // Cut off a SACL part, if any.
    let dacl = dacl.split("S:").next().unwrap_or(dacl);
    for ace in dacl.split('(').skip(1) {
        let ace = ace.split(')').next().unwrap_or("");
        let f: Vec<&str> = ace.split(';').collect();
        if f.len() < 6 || !matches!(f[0], "A" | "OA") {
            continue;
        }
        let (flags, rights, trustee) = (f[1], f[2], f[5]);
        if flags.as_bytes().chunks(2).any(|f| f == b"IO") {
            continue;
        }
        if !grants_write(rights) {
            continue;
        }
        if TRUSTED.contains(&trustee) || trusted_sids.contains(&trustee) {
            continue;
        }
        out.push(trustee.to_string());
    }
    out
}

/// Whether an SDDL rights field allows changing the object (write data, append,
/// delete, delete child, change permissions or owner, or the generic ones).
#[cfg_attr(not(windows), allow(dead_code))]
fn grants_write(rights: &str) -> bool {
    const WRITE_MASK: u64 = 0x0000_0002 // FILE_WRITE_DATA / ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / ADD_SUBDIRECTORY
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x4000_0000 // GENERIC_WRITE
        | 0x1000_0000; // GENERIC_ALL
    if let Some(hex) = rights.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).is_ok_and(|v| v & WRITE_MASK != 0);
    }
    if !rights.is_empty() && rights.bytes().all(|b| b.is_ascii_digit()) {
        return rights.parse::<u64>().is_ok_and(|v| v & WRITE_MASK != 0);
    }
    rights.as_bytes().chunks(2).any(|c| matches!(c, b"FA" | b"FW" | b"GA" | b"GW" | b"WD" | b"WO" | b"SD" | b"DC"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_trusted_and_untrusted() {
        let me = "S-1-5-21-1-2-3-1001";
        // Typical Program Files: only SYSTEM/Admins/TrustedInstaller write, Users read.
        let pf = "D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;AC)";
        assert!(sddl_untrusted_writers(pf, &[me]).is_empty());
        // A data volume root: Authenticated Users may create and change files.
        let root = "D:PAI(A;OICIIO;SDGXGWGR;;;AU)(A;;0x1301bf;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert_eq!(sddl_untrusted_writers(root, &[me]), ["AU"]);
        // The user's own directory.
        let own = format!("D:PAI(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert!(sddl_untrusted_writers(&own, &[me]).is_empty());
        // Everyone with write access; a read-only entry for Users is fine; denies are ignored.
        let bad = "D:(D;;FW;;;BU)(A;;FRFX;;;BU)(A;;GW;;;WD)(A;;0x120089;;;IU)";
        assert_eq!(sddl_untrusted_writers(bad, &[me]), ["WD"]);
        // No access control list: full access for everybody.
        assert_eq!(sddl_untrusted_writers("", &[me]).len(), 1);
        assert_eq!(sddl_untrusted_writers("D:NO_ACCESS_CONTROL", &[me]).len(), 1);
        // An empty one: access for nobody. Flags are pairs of letters ("CI", "OI"), not a substring "IO".
        assert!(sddl_untrusted_writers("D:P", &[me]).is_empty());
        assert_eq!(sddl_untrusted_writers("D:(A;CIOI;FA;;;WD)", &[me]), ["WD"]);
        // Another user's SID.
        assert_eq!(sddl_untrusted_writers("D:(A;;FA;;;S-1-5-21-9-9-9-1000)", &[me]), ["S-1-5-21-9-9-9-1000"]);
    }

    #[test]
    fn rights_parsing() {
        assert!(grants_write("FA"));
        assert!(grants_write("FRFW"));
        assert!(!grants_write("FRFX"));
        assert!(grants_write("0x1301bf"));
        assert!(!grants_write("0x1200a9"));
        assert!(grants_write("1179926"), "decimal masks (0x120116) allow writing");
        assert!(!grants_write("1179817"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_modes() {
        let p = Path::new("/x");
        assert!(imp::check(p, 0o755, 1000, false, 1000).is_empty());
        assert!(imp::check(p, 0o755, 0, true, 1000).is_empty());
        assert_eq!(imp::check(p, 0o775, 1000, false, 1000).len(), 1);
        assert_eq!(imp::check(p, 0o755, 1001, false, 1000).len(), 1);
        assert!(imp::check(p, 0o1777, 0, true, 1000).is_empty(), "sticky directories like /tmp");
        assert_eq!(imp::check(p, 0o777, 0, false, 1000).len(), 1, "a sticky bit on a file means nothing");
    }
}
