//! The systemd USER unit of the service (Linux).
//!
//! A user unit runs as the user, with the user's library, keyring and
//! `/dev/kvm` access, and without any root rights. It starts at boot only if
//! the user has lingering enabled (`loginctl enable-linger`), which this
//! program never switches on by itself: it says so.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

pub const UNIT_NAME: &str = "virtualcraft.service";

/// How long systemd waits for a stop before it kills the service process. The
/// service itself stops waiting for the VMs earlier ([`super::SHUTDOWN_BUDGET`])
/// and asks for more time while it waits.
pub const TIMEOUT_STOP_SECS: u64 = 300;

/// One word of an `ExecStart=` line: always quoted; backslash, quote, `%` and
/// `$` (systemd expands specifiers and variables in every word) are escaped.
pub fn quote(word: &str) -> String {
    let mut out = String::from('"');
    for c in word.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The text of the unit for `exe` (absolute path of virtualcraft-cli) and an optional library.
pub fn unit(exe: &Path, home: Option<&Path>) -> String {
    let mut exec = quote(&exe.to_string_lossy());
    if let Some(h) = home {
        exec.push_str(" --home ");
        exec.push_str(&quote(&h.to_string_lossy()));
    }
    exec.push_str(" service run");
    format!(
        "\
# VirtualCraft headless service (written by `virtualcraft-cli service install`).
# Runs as the user; needs lingering (`loginctl enable-linger`) to start at boot
# without a login.
[Unit]
Description=VirtualCraft virtual machines (headless)

[Service]
Type=notify
NotifyAccess=main
ExecStart={exec}
Restart=on-failure
RestartSec=10s

# The VM processes are the service's real payload and are shut down by the
# service itself (each VM's \"when the host stops\" policy: save or shut down the
# guest). systemd must not kill them: only the main process gets SIGTERM; it
# extends its own stop timeout while the guests shut down.
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec={TIMEOUT_STOP_SECS}
OOMPolicy=continue

# Hardening that does not get in the way of /dev/kvm, the library in $HOME and
# the network (no PrivateDevices/ProtectHome/ProtectSystem/PrivateNetwork, no
# RestrictNamespaces: the VM process may build its own sandbox).
NoNewPrivileges=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
UMask=0077

[Install]
WantedBy=default.target
"
    )
}

/// `$XDG_CONFIG_HOME/systemd/user` (default `~/.config/systemd/user`).
pub fn unit_dir() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty()).context("HOME is not set")?).join(".config"),
    };
    Ok(base.join("systemd/user"))
}

fn systemctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("systemctl").arg("--user").args(args).output().context("run systemctl (is systemd installed?)")
}

fn checked(args: &[&str]) -> Result<()> {
    let o = systemctl(args)?;
    if !o.status.success() {
        bail!("systemctl --user {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

fn user_name() -> String {
    std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).unwrap_or_default()
}

/// Whether the user's services can run without a login.
fn lingering() -> Option<bool> {
    let o = Command::new("loginctl").args(["show-user", &user_name(), "--property=Linger", "--value"]).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim() == "yes")
}

pub fn print_install(exe: &Path, home: Option<&Path>) -> Result<()> {
    let dir = unit_dir()?;
    println!("# Would write {}:\n", dir.join(UNIT_NAME).display());
    print!("{}", unit(exe, home));
    println!("\n# and run:\n#   systemctl --user daemon-reload\n#   systemctl --user enable {UNIT_NAME}");
    println!("# Not done by `install`: loginctl enable-linger {}   (needed to start at boot without a login)", user_name());
    Ok(())
}

pub fn install(exe: &Path, home: Option<&Path>, now: bool) -> Result<()> {
    let dir = unit_dir()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join(UNIT_NAME);
    let tmp = dir.join(format!(".{UNIT_NAME}.tmp"));
    std::fs::write(&tmp, unit(exe, home)).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("write {}", path.display()))?;
    checked(&["daemon-reload"])?;
    checked(&["enable", UNIT_NAME])?;
    println!("Unit {} written and enabled.", path.display());
    if now {
        checked(&["start", UNIT_NAME])?;
        println!("Service started.");
    } else {
        println!("Start it with: systemctl --user start {UNIT_NAME}");
    }
    if lingering() != Some(true) {
        println!(
            "Lingering is off: the service starts at your first login and ends with your last logout. For a start at boot \
             without a login run (once, by you):\n    loginctl enable-linger {}",
            user_name()
        );
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let path = unit_dir()?.join(UNIT_NAME);
    let active = systemctl(&["is-active", "--quiet", UNIT_NAME]).map(|o| o.status.success()).unwrap_or(false);
    let _ = systemctl(&["disable", UNIT_NAME]);
    match std::fs::remove_file(&path) {
        Ok(()) => println!("Unit {} removed.", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("There was no unit {}.", path.display()),
        Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
    }
    let _ = systemctl(&["daemon-reload"]);
    if active {
        println!("The service is still running (nothing was stopped). Stop it, which applies each VM's host-shutdown policy, with:\n    systemctl --user stop {UNIT_NAME}");
    }
    Ok(())
}

pub fn status() -> Result<()> {
    let path = unit_dir()?.join(UNIT_NAME);
    println!("Unit file: {} ({})", path.display(), if path.is_file() { "present" } else { "not installed" });
    match systemctl(&["show", UNIT_NAME, "--property=ActiveState,SubState,UnitFileState,MainPID"]) {
        Ok(o) if o.status.success() => {
            for l in String::from_utf8_lossy(&o.stdout).lines() {
                println!("systemd: {l}");
            }
        }
        Ok(o) => println!("systemd: {}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => println!("systemd: {e:#}"),
    }
    match lingering() {
        Some(true) => println!("Lingering: on (starts at boot)"),
        Some(false) => println!("Lingering: off (starts at first login; `loginctl enable-linger {}` for boot)", user_name()),
        None => println!("Lingering: unknown"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote("/usr/bin/virtualcraft-cli"), "\"/usr/bin/virtualcraft-cli\"");
        assert_eq!(quote("/home/a b/c\"d"), "\"/home/a b/c\\\"d\"");
        assert_eq!(quote("/home/100%/$HOME/back\\slash"), "\"/home/100%%/$$HOME/back\\\\slash\"");
        assert_eq!(quote("line\nbreak"), "\"line\\nbreak\"");
    }

    #[test]
    fn unit_has_the_important_settings() {
        let u = unit(Path::new("/opt/virtual craft/virtualcraft-cli"), Some(Path::new("/srv/My Library")));
        assert!(u.contains("ExecStart=\"/opt/virtual craft/virtualcraft-cli\" --home \"/srv/My Library\" service run\n"), "{u}");
        for line in ["Type=notify", "KillMode=process", "TimeoutStopSec=300", "NoNewPrivileges=yes", "WantedBy=default.target"] {
            assert!(u.lines().any(|l| l == line), "missing {line}");
        }
        // Things that would break KVM, the library or the network must not be there.
        for bad in ["PrivateDevices", "ProtectHome", "ProtectSystem", "PrivateNetwork", "RestrictAddressFamilies", "DeviceAllow", "MemoryDenyWriteExecute", "PrivateUsers"] {
            assert!(!u.lines().any(|l| l.starts_with(bad)), "{bad} must not be set");
        }
        let plain = unit(Path::new("/usr/bin/virtualcraft-cli"), None);
        assert!(plain.contains("ExecStart=\"/usr/bin/virtualcraft-cli\" service run\n"));
        assert!(!plain.contains("--home"));
    }

    #[test]
    fn special_characters_in_paths_survive() {
        let u = unit(Path::new("/opt/50%/vc\"cli"), Some(Path::new("/lib/$x")));
        assert!(u.contains("ExecStart=\"/opt/50%%/vc\\\"cli\" --home \"/lib/$$x\" service run"), "{u}");
    }
}
