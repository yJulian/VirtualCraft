//! Starting VMs when the user signs in to Windows.
//!
//! One entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` runs
//! `virtualcraft-cli autostart` (hidden console, no GUI); that command starts
//! the VMs with "Start when I sign in" in [`plan`] order. The entry exists
//! exactly while at least one VM asks for it ([`sync`]). A portable
//! installation (`virtualcraft.portable` next to the programs) is found by the
//! CLI the same way as always; with `VIRTUALCRAFT_HOME` the entry carries the
//! directory as `--home <dir>`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::bundle::VmBundle;
use crate::library::Library;

/// Name of the Run value.
pub const RUN_VALUE: &str = "VirtualCraft";
#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const CLI_NAME: &str = if cfg!(windows) { "virtualcraft-cli.exe" } else { "virtualcraft-cli" };

/// The VMs to start at sign-in, in start order: lower `order` first, then by
/// name (case-insensitive).
pub fn plan(mut bundles: Vec<VmBundle>) -> Vec<VmBundle> {
    bundles.retain(|b| b.config.startup.autostart);
    bundles.sort_by_key(|b| (b.config.startup.order, b.config.name.to_lowercase()));
    bundles
}

/// The command line for the Run entry. `conhost --headless` keeps the
/// console program from flashing a window at sign-in. With `home` (the
/// library from `VIRTUALCRAFT_HOME`) the CLI is told to use that library.
pub fn run_command(cli: &Path, home: Option<&Path>) -> String {
    match home {
        Some(h) => {
            // A trailing backslash would escape the closing quote.
            let h = h.display().to_string();
            format!("conhost.exe --headless \"{}\" --home \"{}\" autostart", cli.display(), h.trim_end_matches('\\'))
        }
        None => format!("conhost.exe --headless \"{}\" autostart", cli.display()),
    }
}

/// The library directory the entry has to carry: `VIRTUALCRAFT_HOME`, if set.
/// (A portable installation is found through its marker next to the programs.)
fn home_from_env() -> Option<PathBuf> {
    std::env::var_os("VIRTUALCRAFT_HOME").filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// `virtualcraft-cli` next to the running program.
pub fn cli_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("locate the running program")?;
    let cli = exe.with_file_name(CLI_NAME);
    if !cli.is_file() {
        bail!("{} not found next to {}", CLI_NAME, exe.display());
    }
    Ok(cli)
}

/// The command currently registered for sign-in, if any.
#[cfg(windows)]
pub fn registered() -> Option<String> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args(["query", RUN_KEY, "/v", RUN_VALUE]);
    crate::process::no_window(&mut cmd);
    let out = cmd.output().ok().filter(|o| o.status.success())?;
    let text = String::from_utf8_lossy(&out.stdout);
    // "    VirtualCraft    REG_SZ    <command>"
    let line = text.lines().find(|l| l.trim_start().starts_with(RUN_VALUE))?;
    Some(line.split_once("REG_SZ")?.1.trim().to_string())
}

#[cfg(not(windows))]
pub fn registered() -> Option<String> {
    None
}

/// Registers (`Some`) or removes (`None`) the sign-in entry.
#[cfg(windows)]
pub fn set_registered(command: Option<&str>) -> Result<()> {
    let mut cmd = std::process::Command::new("reg");
    match command {
        Some(c) => cmd.args(["add", RUN_KEY, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", c, "/f"]),
        None => {
            if registered().is_none() {
                return Ok(());
            }
            cmd.args(["delete", RUN_KEY, "/v", RUN_VALUE, "/f"])
        }
    };
    crate::process::no_window(&mut cmd);
    let out = cmd.output().context("run reg.exe")?;
    if !out.status.success() {
        bail!("Could not change the Windows sign-in entry: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_registered(_command: Option<&str>) -> Result<()> {
    Ok(())
}

/// Brings the sign-in entry in line with the library: present while any VM
/// has autostart enabled. Returns whether an entry exists afterwards.
pub fn sync(lib: &Library) -> Result<bool> {
    apply(!plan(lib.bundles()).is_empty())
}

/// [`sync`] when it is already known whether any VM wants autostart.
pub fn apply(wanted: bool) -> Result<bool> {
    if wanted {
        let command = run_command(&cli_path()?, home_from_env().as_deref());
        if registered().as_deref() != Some(command.as_str()) {
            set_registered(Some(&command))?;
        }
    } else {
        set_registered(None)?;
    }
    Ok(wanted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{OsType, VmConfig};

    fn vm(name: &str, autostart: bool, order: i32) -> VmBundle {
        let mut cfg = VmConfig::new(name, OsType::Linux);
        cfg.startup.autostart = autostart;
        cfg.startup.order = order;
        VmBundle { root: PathBuf::from(name), config: cfg }
    }

    #[test]
    fn plan_filters_and_orders() {
        let list = vec![vm("zeta", true, 0), vm("Alpha", true, 0), vm("off", false, -5), vm("first", true, -1), vm("late", true, 10)];
        let names: Vec<_> = plan(list).into_iter().map(|b| b.config.name).collect();
        assert_eq!(names, ["first", "Alpha", "zeta", "late"]);
    }

    #[test]
    fn run_command_is_quoted() {
        let cli = Path::new(r"C:\Program Files\VC\virtualcraft-cli.exe");
        let c = run_command(cli, None);
        assert_eq!(c, r#"conhost.exe --headless "C:\Program Files\VC\virtualcraft-cli.exe" autostart"#);
    }

    #[test]
    fn run_command_carries_the_library() {
        let cli = Path::new(r"C:\VC\virtualcraft-cli.exe");
        let c = run_command(cli, Some(Path::new(r"D:\My Library")));
        assert_eq!(c, r#"conhost.exe --headless "C:\VC\virtualcraft-cli.exe" --home "D:\My Library" autostart"#);
    }
}
