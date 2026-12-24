//! What gets registered with the Windows service manager. Kept free of Win32
//! calls so that it can be tested (and printed with `--print`) anywhere.

use std::path::Path;

use anyhow::{bail, Result};

pub const DEFAULT_NAME: &str = "VirtualCraft";
pub const DISPLAY_NAME: &str = "VirtualCraft virtual machines";
pub const DESCRIPTION: &str = "Starts the VirtualCraft VMs marked for autostart when the computer starts, serves the local VirtualCraft API \
                               and shuts the VMs down cleanly with the computer. Runs as the user that installed it.";

/// How long Windows waits for the service at shutdown (pre-shutdown timeout).
pub const PRESHUTDOWN_TIMEOUT_MS: u32 = 300_000;
/// Restart after a crash (the VM processes are not affected by the service dying).
pub const RESTART_DELAY_MS: u32 = 10_000;
/// Failure counter is reset after this many seconds without failure.
pub const RESET_PERIOD_SECS: u32 = 86_400;

/// The command line the service manager runs. The program is always quoted
/// (an unquoted path with spaces lets Windows try `C:\Program.exe` first); other
/// arguments follow the rules of `CommandLineToArgvW`.
pub fn windows_binary_path(exe: &Path, home: Option<&Path>, name: &str) -> Result<String> {
    let exe = exe.to_string_lossy();
    if exe.contains('"') || exe.contains('\0') || exe.contains('\n') {
        bail!("the program path contains characters that cannot be registered safely: {exe}");
    }
    let mut cmd = format!("\"{exe}\"");
    if let Some(h) = home {
        cmd.push_str(" --home ");
        cmd.push_str(&vc_core::process::quote_arg(&h.to_string_lossy()));
    }
    cmd.push_str(" service run");
    if name != DEFAULT_NAME {
        cmd.push_str(" --name ");
        cmd.push_str(&vc_core::process::quote_arg(name));
    }
    Ok(cmd)
}

/// A service name has no slashes and fits the registry key limits.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 80 || name.contains(['/', '\\']) || name.chars().any(char::is_control) {
        bail!("invalid service name “{name}” (no slashes, at most 80 characters)");
    }
    Ok(())
}

/// What `install --print` shows for Windows.
pub fn windows_plan(name: &str, binary_path: &str, account: &str) -> String {
    format!(
        "\
Service name:     {name}
Display name:     {DISPLAY_NAME}
Program:          {binary_path}
Account:          {account}   (never LocalSystem; the password is asked for on the console without echo
                  and handed to the service manager only, it is not stored or logged by VirtualCraft)
Start type:       automatic (at boot, before anybody signs in)
Pre-shutdown:     accepted, timeout {} s (VMs get their host-shutdown policy before Windows shuts down)
On failure:       restart after {} s
Local right:      \"Log on as a service\" (SeServiceLogonRight) is granted to the account
Network:          none (the API is a named pipe that only the account can open)
",
        PRESHUTDOWN_TIMEOUT_MS / 1000,
        RESTART_DELAY_MS / 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_path_is_quoted() {
        let p = windows_binary_path(Path::new(r"C:\Program Files\VirtualCraft\virtualcraft-cli.exe"), None, DEFAULT_NAME).unwrap();
        assert_eq!(p, r#""C:\Program Files\VirtualCraft\virtualcraft-cli.exe" service run"#);
        // Also without spaces: always quoted.
        let p = windows_binary_path(Path::new(r"C:\vc\virtualcraft-cli.exe"), None, DEFAULT_NAME).unwrap();
        assert_eq!(p, r#""C:\vc\virtualcraft-cli.exe" service run"#);
    }

    #[test]
    fn library_and_name_with_special_characters() {
        let p = windows_binary_path(Path::new(r"C:\Prog Files\vc.exe"), Some(Path::new(r"D:\My Library\")), "VC Two").unwrap();
        // A trailing backslash must not swallow the closing quote.
        assert_eq!(p, r#""C:\Prog Files\vc.exe" --home "D:\My Library\\" service run --name "VC Two""#);
        let p = windows_binary_path(Path::new(r"C:\a\vc.exe"), Some(Path::new(r"D:\it's & (odd) 100%\lib")), DEFAULT_NAME).unwrap();
        assert_eq!(p, r#""C:\a\vc.exe" --home "D:\it's & (odd) 100%\lib" service run"#);
    }

    #[test]
    fn dangerous_paths_are_refused() {
        assert!(windows_binary_path(Path::new("C:\\a\"b\\vc.exe"), None, DEFAULT_NAME).is_err());
        assert!(check_name("a/b").is_err());
        assert!(check_name("").is_err());
        assert!(check_name("VirtualCraft-2").is_ok());
    }

    #[test]
    fn plan_names_the_account_and_never_local_system() {
        let t = windows_plan("VirtualCraft", r#""C:\vc.exe" service run"#, r"PC\julian");
        assert!(t.contains(r"PC\julian"));
        assert!(t.contains("never LocalSystem"));
        assert!(!t.contains("Network:          any"));
    }
}
