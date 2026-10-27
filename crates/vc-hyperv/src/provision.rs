//! Creates/updates the Hyper-V VM of a bundle with the Hyper-V PowerShell
//! module (`provision.ps1`) and starts it.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use vc_core::{BootOrder, GpuMode, NetworkMode, OsType, VmBundle};

const SCRIPT: &str = include_str!("provision.ps1");

/// Share of the host GPU (VRAM, compute, en-/decode) a partition gets;
/// 0 keeps Hyper-V's defaults for the partition.
const GPU_SHARE_PERCENT: u32 = 0;

/// Named pipe of the VM's COM1 (bridged to the serial console port).
pub fn serial_pipe(vm: &VmBundle) -> String {
    format!(r"\\.\pipe\virtualcraft-{}", vm.config.id)
}

#[derive(Debug)]
pub struct Provisioned {
    /// Hyper-V VM id (`Msvm_ComputerSystem.Name`).
    pub vm_id: String,
    /// False if the VM was already running.
    pub started: bool,
}

/// Runs a PowerShell script (UTF-8 with BOM, so Windows PowerShell 5.1 reads
/// it correctly) with `env`; stderr lines go to `log`, stdout is returned.
pub fn run_powershell(script: &str, dir: &Path, env: &[(&str, String)], log: &mut dyn FnMut(&str)) -> Result<String> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("vc-{}.ps1", std::process::id()));
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(script.as_bytes());
    std::fs::write(&path, bytes)?;
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    vc_core::process::no_window(&mut cmd);
    let mut child = cmd.spawn().context("powershell.exe starten")?;
    let mut stdout = child.stdout.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let mut errors = Vec::new();
    for line in BufReader::new(child.stderr.take().unwrap()).lines() {
        let line = line.unwrap_or_default();
        if !line.trim().is_empty() {
            log(&line);
            errors.push(line);
        }
    }
    let status = child.wait()?;
    let out = out_thread.join().unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    if !status.success() {
        // PowerShell prints the error record over several lines; show the gist.
        let msg: Vec<&str> = errors.iter().map(String::as_str).filter(|l| !l.trim_start().starts_with('+')).collect();
        bail!("{}", msg.join("\n"));
    }
    Ok(out)
}

pub fn provision(vm: &VmBundle, log: &mut dyn FnMut(&str)) -> Result<Provisioned> {
    let cfg = &vm.config;
    let paths = |cdrom: bool| -> std::io::Result<Vec<String>> {
        cfg.disks
            .iter()
            .filter(|d| d.cdrom == cdrom)
            .map(|d| std::path::absolute(vm.resolve(&d.file)).map(|p| p.display().to_string()))
            .collect()
    };
    let disks = paths(false)?;
    let dvds = paths(true)?;
    let iso = match &cfg.boot.iso {
        Some(p) => std::path::absolute(vm.resolve(p))?.display().to_string(),
        None => String::new(),
    };
    let flag = |b: bool| if b { "1" } else { "0" }.to_string();
    let env = [
        ("VC_ID", cfg.id.to_string()),
        ("VC_NAME", cfg.name.clone()),
        ("VC_CPUS", cfg.hardware.cpus.max(1).to_string()),
        ("VC_MEMORY_MB", cfg.hardware.memory_mib.max(512).to_string()),
        ("VC_DISKS", disks.join("\n")),
        ("VC_ISO", iso),
        ("VC_DVDS", dvds.join("\n")),
        ("VC_CD_FIRST", flag(cfg.boot.order == BootOrder::CdromFirst || cfg.disks.is_empty())),
        ("VC_GPU", flag(cfg.hardware.gpu == GpuMode::Partition)),
        ("VC_GPU_SHARE", GPU_SHARE_PERCENT.to_string()),
        ("VC_WINDOWS", flag(cfg.os == OsType::Windows)),
        ("VC_NETWORK", flag(cfg.network.mode != NetworkMode::None)),
        ("VC_PIPE", serial_pipe(vm)),
        ("VC_VM_DIR", std::path::absolute(vm.runtime_dir().join("hyperv"))?.display().to_string()),
    ];
    let out = run_powershell(SCRIPT, &vm.runtime_dir(), &env, log)?;
    let line = out.lines().rev().find(|l| l.trim_start().starts_with('{')).context("no response from the Hyper-V script")?;
    let v: serde_json::Value = serde_json::from_str(line.trim())?;
    Ok(Provisioned {
        vm_id: v["id"].as_str().context("VM-Id fehlt")?.to_string(),
        started: v["started"].as_bool().unwrap_or(true),
    })
}
