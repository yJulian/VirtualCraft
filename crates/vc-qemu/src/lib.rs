//! Optional QEMU backend. QEMU provides a full PC (BIOS/UEFI, AHCI, VGA,
//! networking), so it can boot installation ISOs and Windows guests. On
//! Windows it is accelerated by WHPX, on Linux by KVM and on macOS by HVF –
//! this is the path for supporting non-Windows hosts.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use vc_core::runtime::{self, Launch, Ports};
use vc_core::{
    Accelerator, AcceleratorStatus, Backend, BackendInfo, BackendKind, BootOrder, DiskFormat,
    DiskInterface, DisplayMode, Firmware, NetworkMode, NicModel, OsType, StartOptions,
    VideoAdapter, VmBundle,
};

#[derive(Debug, Clone)]
pub struct QemuInstall {
    pub dir: PathBuf,
    pub system: PathBuf,
    pub img: PathBuf,
    pub version: String,
    pub accelerators: Vec<String>,
}

pub struct QemuBackend {
    install: Option<QemuInstall>,
}

fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

fn run_capture(program: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    vc_core::process::no_window(&mut cmd);
    let out = cmd.output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Searches for a QEMU installation.
pub fn locate(override_dir: Option<&Path>) -> Option<QemuInstall> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(d) = override_dir {
        candidates.push(d.to_path_buf());
    }
    if let Some(d) = std::env::var_os("VIRTUALCRAFT_QEMU_DIR") {
        candidates.push(d.into());
    }
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("qemu"))) {
        candidates.push(d);
    }
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path));
    }
    if cfg!(windows) {
        candidates.push(PathBuf::from(r"C:\Program Files\qemu"));
    } else {
        candidates.extend(["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"].map(PathBuf::from));
    }
    let dir = candidates
        .into_iter()
        .find(|d| d.join(exe("qemu-system-x86_64")).is_file())?;
    let system = dir.join(exe("qemu-system-x86_64"));
    let img = dir.join(exe("qemu-img"));
    let version = run_capture(&system, &["--version"])
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .unwrap_or_else(|| "QEMU (unknown version)".into());
    let accelerators = run_capture(&system, &["-accel", "help"])
        .map(|s| {
            s.lines()
                .skip(1)
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Some(QemuInstall {
        dir,
        system,
        img,
        version,
        accelerators,
    })
}

impl QemuBackend {
    pub fn new(qemu_dir: Option<&Path>) -> Self {
        QemuBackend {
            install: locate(qemu_dir),
        }
    }

    pub fn install(&self) -> Option<&QemuInstall> {
        self.install.as_ref()
    }

    fn host_supports(&self, accel: Accelerator) -> (bool, String) {
        let in_qemu = |name: &str| {
            self.install
                .as_ref()
                .is_some_and(|i| i.accelerators.iter().any(|a| a == name))
        };
        match accel {
            Accelerator::Whpx => {
                let probe = vc_whpx::probe();
                (probe.available && in_qemu("whpx"), probe.detail)
            }
            Accelerator::Kvm => {
                let dev = Path::new("/dev/kvm");
                let ok = dev.exists() && fs::OpenOptions::new().read(true).write(true).open(dev).is_ok();
                (ok && in_qemu("kvm"), if ok { "/dev/kvm available".into() } else { "/dev/kvm unavailable".into() })
            }
            Accelerator::Hvf => (cfg!(target_os = "macos") && in_qemu("hvf"), "macOS Hypervisor.framework".into()),
            Accelerator::Tcg => (in_qemu("tcg"), "Software-Emulation".into()),
            Accelerator::Auto => (true, String::new()),
        }
    }

    /// Resolves `Auto` to the best accelerator available on this host.
    pub fn resolve_accelerator(&self, wanted: Accelerator) -> Result<Accelerator> {
        if wanted != Accelerator::Auto {
            let (ok, detail) = self.host_supports(wanted);
            if !ok {
                bail!("{} unavailable: {detail}", wanted.label());
            }
            return Ok(wanted);
        }
        let order: &[Accelerator] = if cfg!(windows) {
            &[Accelerator::Whpx]
        } else if cfg!(target_os = "macos") {
            &[Accelerator::Hvf]
        } else {
            &[Accelerator::Kvm]
        };
        Ok(order
            .iter()
            .copied()
            .find(|a| self.host_supports(*a).0)
            .unwrap_or(Accelerator::Tcg))
    }

    /// Creates a disk image with `qemu-img` (for formats `vc-disk` lacks).
    pub fn create_disk(&self, path: &Path, format: DiskFormat, size: u64) -> Result<()> {
        let install = self.install.as_ref().context("QEMU is not installed")?;
        let mut cmd = Command::new(&install.img);
        cmd.args(["create", "-q", "-f", qemu_format(format)]);
        cmd.arg(path).arg(size.to_string());
        vc_core::process::no_window(&mut cmd);
        let out = cmd.output().context("start qemu-img")?;
        if !out.status.success() {
            bail!("qemu-img: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    fn firmware(&self, install: &QemuInstall) -> Result<(PathBuf, PathBuf)> {
        let dirs = [
            install.dir.join("share"),
            install.dir.join("../share/qemu"),
            PathBuf::from("/usr/share/qemu"),
            PathBuf::from("/usr/share/OVMF"),
            PathBuf::from("/usr/share/edk2/x64"),
        ];
        let find = |names: &[&str]| {
            dirs.iter()
                .flat_map(|d| names.iter().map(move |n| d.join(n)))
                .find(|p| p.is_file())
        };
        let code = find(&["edk2-x86_64-code.fd", "OVMF_CODE.fd", "OVMF_CODE_4M.fd"])
            .context("UEFI firmware (edk2-x86_64-code.fd) not found")?;
        let vars = find(&["edk2-i386-vars.fd", "OVMF_VARS.fd", "OVMF_VARS_4M.fd"])
            .context("UEFI variable template (edk2-i386-vars.fd) not found")?;
        Ok((code, vars))
    }
}

pub fn qemu_format(f: DiskFormat) -> &'static str {
    match f {
        DiskFormat::Vhdx => "vhdx",
        DiskFormat::Qcow2 => "qcow2",
        DiskFormat::Raw => "raw",
        DiskFormat::Vmdk => "vmdk",
        DiskFormat::Vdi => "vdi",
        DiskFormat::Vhd => "vpc",
    }
}

/// QEMU option values must escape `,` by doubling it.
fn esc(p: &Path) -> String {
    p.to_string_lossy().replace(',', ",,")
}

fn nic_model(m: NicModel) -> &'static str {
    match m {
        NicModel::VirtioNet => "virtio-net-pci",
        NicModel::E1000 => "e1000",
        NicModel::E1000e => "e1000e",
        NicModel::Rtl8139 => "rtl8139",
    }
}

impl Backend for QemuBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Qemu
    }

    fn info(&self) -> BackendInfo {
        let accelerators = [Accelerator::Whpx, Accelerator::Kvm, Accelerator::Hvf, Accelerator::Tcg]
            .into_iter()
            .filter(|a| match a {
                Accelerator::Whpx => cfg!(windows),
                Accelerator::Kvm => cfg!(target_os = "linux"),
                Accelerator::Hvf => cfg!(target_os = "macos"),
                _ => true,
            })
            .map(|a| {
                let (available, detail) = self.host_supports(a);
                AcceleratorStatus {
                    name: a.label().into(),
                    available,
                    detail,
                }
            })
            .collect();
        match &self.install {
            Some(i) => BackendInfo {
                kind: BackendKind::Qemu,
                name: "QEMU".into(),
                version: Some(i.version.clone()),
                ready: true,
                detail: i.dir.display().to_string(),
                accelerators,
            },
            None => BackendInfo {
                kind: BackendKind::Qemu,
                name: "QEMU".into(),
                version: None,
                ready: false,
                detail: "QEMU not found (optional; e.g. install from qemu.org)".into(),
                accelerators,
            },
        }
    }

    fn check(&self, vm: &VmBundle) -> Vec<String> {
        let mut problems = Vec::new();
        if self.install.is_none() {
            problems.push(self.info().detail);
        }
        let sata = vm
            .config
            .disks
            .iter()
            .filter(|d| matches!(d.interface, DiskInterface::Sata | DiskInterface::Ide) || d.cdrom)
            .count()
            + vm.config.boot.iso.is_some() as usize;
        if sata > 6 {
            problems.push("At most 6 SATA devices (incl. CD-ROM)".into());
        }
        // QEMU's VHDX driver cannot open differencing disks.
        if vc_core::snapshot::load(vm).is_ok_and(|t| !t.is_empty()) {
            problems.push("QEMU cannot run VMs with snapshots (differencing VHDX)".into());
        }
        if vm.config.network.mode == NetworkMode::Bridged {
            problems.push("Bridged networking needs the native backend".into());
        }
        if vm.config.hardware.tpm {
            problems.push("QEMU has no TPM here – use the native backend or turn the TPM off".into());
        }
        problems
    }

    fn start(&self, vm: &VmBundle, opts: &StartOptions) -> Result<()> {
        let install = self.install.as_ref().context("QEMU is not installed")?;
        let cfg = &vm.config;
        anyhow::ensure!(cfg.network.mode != NetworkMode::Bridged, "Bridged networking needs the native backend");
        let accel = self.resolve_accelerator(cfg.backend.accelerator)?;
        let graphical = cfg.display.mode == DisplayMode::Graphical;
        let ports = Ports::allocate(graphical)?;
        fs::create_dir_all(vm.runtime_dir())?;

        let mut a: Vec<OsString> = Vec::new();
        let mut push = |s: String| a.push(s.into());

        push("-name".into());
        push(cfg.name.replace(',', ",,"));
        push("-uuid".into());
        push(cfg.id.to_string());
        push("-machine".into());
        push(cfg.hardware.machine.clone());
        push("-accel".into());
        push(match accel {
            Accelerator::Whpx => "whpx,kernel-irqchip=off".into(),
            other => other.id().into(),
        });
        push("-cpu".into());
        push(cfg.hardware.cpu_model.clone().unwrap_or_else(|| match accel {
            Accelerator::Kvm | Accelerator::Hvf => "host".into(),
            _ => "max".into(),
        }));
        push("-smp".into());
        push(cfg.hardware.cpus.to_string());
        push("-m".into());
        push(format!("{}M", cfg.hardware.memory_mib));
        if cfg.os == OsType::Windows {
            push("-rtc".into());
            push("base=localtime".into());
        }

        // Monitors and serial console
        for port in [ports.qmp, ports.session] {
            push("-qmp".into());
            push(format!("tcp:127.0.0.1:{port},server=on,wait=off"));
        }
        push("-chardev".into());
        push(format!(
            "socket,id=vcserial0,host=127.0.0.1,port={},server=on,wait=off,logfile={},logappend=on",
            ports.serial,
            esc(&runtime::serial_log_path(vm))
        ));
        push("-serial".into());
        push("chardev:vcserial0".into());

        // Display
        if graphical {
            push("-vga".into());
            push(match cfg.display.adapter {
                VideoAdapter::Std => "std",
                VideoAdapter::Virtio => "virtio",
                VideoAdapter::Vmware => "vmware",
                VideoAdapter::Cirrus => "cirrus",
            }
            .into());
            push("-display".into());
            push(if opts.window { "sdl".into() } else { "none".into() });
            if let Some(vnc) = ports.vnc {
                push("-vnc".into());
                push(format!("127.0.0.1:{}", vnc - 5900));
            }
            push("-device".into());
            push("qemu-xhci,id=vcxhci".into());
            push("-device".into());
            push("usb-tablet,bus=vcxhci.0".into());
        } else {
            push("-vga".into());
            push("none".into());
            push("-display".into());
            push("none".into());
        }

        // Firmware
        if cfg.hardware.firmware == Firmware::Uefi {
            let (code, vars_template) = self.firmware(install)?;
            let vars = vm.nvram_dir().join("efivars.fd");
            if !vars.exists() {
                fs::create_dir_all(vm.nvram_dir())?;
                fs::copy(&vars_template, &vars).context("create UEFI variable store")?;
            }
            push("-drive".into());
            push(format!("if=pflash,format=raw,readonly=on,file={}", esc(&code)));
            push("-drive".into());
            push(format!("if=pflash,format=raw,file={}", esc(&vars)));
        }

        // Direct kernel boot
        if let Some(kernel) = &cfg.boot.kernel {
            push("-kernel".into());
            push(vm.resolve(kernel).to_string_lossy().into_owned());
            if let Some(initrd) = &cfg.boot.initrd {
                push("-initrd".into());
                push(vm.resolve(initrd).to_string_lossy().into_owned());
            }
            let mut cmdline = cfg.boot.cmdline.clone();
            if !cmdline.contains("console=") {
                cmdline = format!("console=ttyS0 {cmdline}");
            }
            push("-append".into());
            push(cmdline.trim().to_string());
        }

        // Storage
        let cdrom_first = cfg.boot.order == BootOrder::CdromFirst || cfg.disks.is_empty();
        let mut boot_index = 1;
        let mut ahci_port = 0;
        if let Some(iso) = &cfg.boot.iso {
            if cdrom_first {
                push("-drive".into());
                push(format!(
                    "file={},format=raw,media=cdrom,if=none,id=vccd0,readonly=on",
                    esc(&vm.resolve(iso))
                ));
                push("-device".into());
                push(format!("ide-cd,drive=vccd0,bus=ide.{ahci_port},bootindex={boot_index}"));
                ahci_port += 1;
                boot_index += 1;
            }
        }
        for (i, disk) in cfg.disks.iter().enumerate() {
            push("-drive".into());
            if disk.cdrom {
                push(format!(
                    "file={},format=raw,media=cdrom,if=none,id=vcdisk{i},readonly=on",
                    esc(&vm.resolve(&disk.file))
                ));
                push("-device".into());
                push(format!("ide-cd,drive=vcdisk{i},bus=ide.{ahci_port}"));
                ahci_port += 1;
                continue;
            }
            push(format!(
                "file={},format={},if=none,id=vcdisk{i}{}",
                esc(&vm.resolve(&disk.file)),
                qemu_format(disk.format),
                if disk.readonly { ",readonly=on" } else { "" }
            ));
            push("-device".into());
            let boot = if i == 0 { format!(",bootindex={boot_index}") } else { String::new() };
            push(match disk.interface {
                DiskInterface::Virtio => format!("virtio-blk-pci,drive=vcdisk{i}{boot}"),
                DiskInterface::Nvme => format!("nvme,drive=vcdisk{i},serial=vcraft{i}{boot}"),
                // q35 has no PIIX IDE: IDE disks go to the AHCI controller.
                DiskInterface::Sata | DiskInterface::Ide => {
                    let s = format!("ide-hd,drive=vcdisk{i},bus=ide.{ahci_port}{boot}");
                    ahci_port += 1;
                    s
                }
            });
        }
        if !cfg.disks.is_empty() {
            boot_index += 1;
        }
        if let Some(iso) = &cfg.boot.iso {
            if !cdrom_first {
                push("-drive".into());
                push(format!(
                    "file={},format=raw,media=cdrom,if=none,id=vccd0,readonly=on",
                    esc(&vm.resolve(iso))
                ));
                push("-device".into());
                push(format!("ide-cd,drive=vccd0,bus=ide.{ahci_port},bootindex={boot_index}"));
            }
        }

        // Network
        match cfg.network.mode {
            NetworkMode::None => {
                push("-nic".into());
                push("none".into());
            }
            NetworkMode::User | NetworkMode::Bridged => {
                let mut netdev = "user,id=vcnet0".to_string();
                for f in &cfg.network.forwards {
                    netdev.push_str(&format!(
                        ",hostfwd={}:127.0.0.1:{}-:{}",
                        f.protocol.id(),
                        f.host_port,
                        f.guest_port
                    ));
                }
                push("-netdev".into());
                push(netdev);
                push("-device".into());
                push(format!("{},netdev=vcnet0", nic_model(cfg.network.model)));
            }
        }
        for extra in &cfg.backend.extra_args {
            push(extra.clone());
        }

        runtime::launch(
            vm,
            Launch {
                backend: BackendKind::Qemu,
                program: install.system.clone(),
                args: a,
                ports,
                accelerator: accel.label().into(),
                elevated: false,
                start_timeout: None,
            },
        )
    }
}
