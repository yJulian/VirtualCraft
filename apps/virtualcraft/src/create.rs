//! "New VM" dialog.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use eframe::egui::{self, RichText};
use vc_backends::Backends;
use vc_core::{
    BackendKind, Disk, DiskFormat, DisplayMode, Firmware, GpuMode, NetworkMode, OsType, VmBundle, VmConfig,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Linux kernel + initrd, runs natively on WHPX without QEMU.
    Kernel,
    /// UEFI/BIOS boot from ISO or an existing disk.
    Firmware,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DiskChoice {
    New,
    Existing,
    None,
}

#[derive(Clone)]
pub struct CreateRequest {
    pub name: String,
    pub os: OsType,
    pub mode: BootMode,
    pub backend: BackendKind,
    pub cpus: u32,
    pub memory_mib: u64,
    pub headless: bool,
    pub disk: DiskChoice,
    pub disk_size_gib: u64,
    pub disk_format: DiskFormat,
    pub existing: String,
    pub copy_existing: bool,
    pub kernel: String,
    pub initrd: String,
    pub cmdline: String,
    pub copy_boot: bool,
    pub iso: String,
    pub firmware: Firmware,
    pub gpu: GpuMode,
    pub network: NetworkMode,
    pub location: String,
}

pub struct CreateDialog {
    pub req: CreateRequest,
    pub error: Option<String>,
}

fn path_field(ui: &mut egui::Ui, value: &mut String, filter: Option<(&str, &[&str])>) {
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(value).desired_width(300.0));
        if ui.button("…").clicked() {
            let mut d = rfd::FileDialog::new();
            if let Some((name, ext)) = filter {
                d = d.add_filter(name, ext).add_filter("All files", &["*"]);
            }
            if let Some(p) = d.pick_file() {
                *value = p.display().to_string();
            }
        }
    });
}

impl CreateDialog {
    pub fn new(vm_dir: &Path) -> Self {
        CreateDialog {
            req: CreateRequest {
                name: "New VM".into(),
                os: OsType::Linux,
                mode: BootMode::Kernel,
                backend: BackendKind::Auto,
                cpus: 2,
                memory_mib: 2048,
                headless: true,
                disk: DiskChoice::New,
                disk_size_gib: 16,
                disk_format: DiskFormat::Vhdx,
                existing: String::new(),
                copy_existing: false,
                kernel: String::new(),
                initrd: String::new(),
                cmdline: "root=/dev/vda rw".into(),
                copy_boot: true,
                iso: String::new(),
                firmware: Firmware::Uefi,
                gpu: GpuMode::None,
                network: NetworkMode::User,
                location: vm_dir.display().to_string(),
            },
            error: None,
        }
    }

    /// Shows the dialog; returns a request when the user clicked "Create".
    pub fn show(&mut self, ctx: &egui::Context, open: &mut bool) -> Option<CreateRequest> {
        let mut result = None;
        let r = &mut self.req;
        egui::Window::new("New virtual machine")
            .collapsible(false)
            .resizable(false)
            .default_width(560.0)
            .open(open)
            .show(ctx, |ui| {
                egui::Grid::new("create-grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                    ui.label("Name");
                    ui.text_edit_singleline(&mut r.name);
                    ui.end_row();

                    ui.label("Guest OS");
                    let before = r.os;
                    egui::ComboBox::from_id_salt("create-os").selected_text(r.os.label()).show_ui(ui, |ui| {
                        for os in OsType::ALL {
                            ui.selectable_value(&mut r.os, *os, os.label());
                        }
                    });
                    if r.os != before && r.os == OsType::Windows {
                        r.mode = BootMode::Firmware;
                        r.memory_mib = r.memory_mib.max(4096);
                        r.firmware = Firmware::Uefi;
                        r.headless = false;
                        r.disk_size_gib = r.disk_size_gib.max(64);
                    }
                    ui.end_row();

                    ui.label("Start");
                    ui.vertical(|ui| {
                        ui.radio_value(&mut r.mode, BootMode::Kernel, "Boot a Linux kernel directly – native on WHPX, without QEMU");
                        ui.radio_value(&mut r.mode, BootMode::Firmware, "UEFI/BIOS: install from an ISO or boot an existing disk");
                    });
                    ui.end_row();

                    ui.label("Backend");
                    egui::ComboBox::from_id_salt("create-backend").selected_text(r.backend.label()).show_ui(ui, |ui| {
                        for b in BackendKind::ALL {
                            ui.selectable_value(&mut r.backend, *b, b.label());
                        }
                    });
                    ui.end_row();

                    ui.label("CPUs");
                    ui.add(egui::Slider::new(&mut r.cpus, 1..=32));
                    ui.end_row();

                    ui.label("Memory");
                    ui.add(egui::DragValue::new(&mut r.memory_mib).range(64..=262_144).speed(64).suffix(" MiB"));
                    ui.end_row();

                    ui.label("Display");
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut r.headless, false, "Graphical");
                        ui.radio_value(&mut r.headless, true, "Console only (CLI)");
                    });
                    ui.end_row();

                    if r.mode == BootMode::Kernel {
                        ui.label("Kernel (bzImage)");
                        path_field(ui, &mut r.kernel, None);
                        ui.end_row();
                        ui.label("Initrd (optional)");
                        path_field(ui, &mut r.initrd, None);
                        ui.end_row();
                        ui.label("Kernel parameters");
                        ui.add(egui::TextEdit::singleline(&mut r.cmdline).desired_width(330.0));
                        ui.end_row();
                        ui.label("");
                        ui.checkbox(&mut r.copy_boot, "Copy kernel/initrd into the VM bundle (portable)");
                        ui.end_row();
                    } else {
                        ui.label("ISO image");
                        path_field(ui, &mut r.iso, Some(("ISO image", &["iso", "img"])));
                        ui.end_row();
                        ui.label("Firmware");
                        ui.horizontal(|ui| {
                            for f in Firmware::ALL {
                                ui.radio_value(&mut r.firmware, *f, f.label());
                            }
                        });
                        ui.end_row();
                        ui.label("GPU");
                        let mut gpu = r.gpu == GpuMode::Partition;
                        if ui.checkbox(&mut gpu, "Share host GPU (GPU partitioning, runs on Hyper-V)").changed() {
                            r.gpu = if gpu { GpuMode::Partition } else { GpuMode::None };
                            if gpu {
                                r.backend = BackendKind::HyperV;
                                r.firmware = Firmware::Uefi;
                                r.disk_format = DiskFormat::Vhdx;
                            } else if r.backend == BackendKind::HyperV {
                                r.backend = BackendKind::Auto;
                            }
                        }
                        ui.end_row();
                    }

                    ui.label("Network");
                    egui::ComboBox::from_id_salt("create-net").selected_text(r.network.label()).show_ui(ui, |ui| {
                        for n in NetworkMode::ALL {
                            ui.selectable_value(&mut r.network, *n, n.label());
                        }
                    });
                    ui.end_row();

                    ui.label("Disk");
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut r.disk, DiskChoice::New, "New");
                            ui.radio_value(&mut r.disk, DiskChoice::Existing, "Existing image");
                            ui.radio_value(&mut r.disk, DiskChoice::None, "None");
                        });
                        match r.disk {
                            DiskChoice::New => {
                                ui.horizontal(|ui| {
                                    ui.add(egui::DragValue::new(&mut r.disk_size_gib).range(1..=65_536).suffix(" GiB"));
                                    egui::ComboBox::from_id_salt("create-fmt").selected_text(r.disk_format.label()).show_ui(ui, |ui| {
                                        for f in DiskFormat::ALL {
                                            ui.selectable_value(&mut r.disk_format, *f, f.label());
                                        }
                                    });
                                });
                            }
                            DiskChoice::Existing => {
                                path_field(ui, &mut r.existing, Some(("Disk images", &["vhdx", "vhd", "qcow2", "img", "raw", "vmdk", "vdi"])));
                                ui.checkbox(&mut r.copy_existing, "Copy image into the VM bundle (portable)");
                            }
                            DiskChoice::None => {}
                        }
                    });
                    ui.end_row();

                    ui.label("Location");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut r.location).desired_width(300.0));
                        if ui.button("…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                r.location = p.display().to_string();
                            }
                        }
                    });
                    ui.end_row();
                });

                ui.add_space(6.0);
                let hint = match r.mode {
                    BootMode::Kernel => "Runs natively on the Windows Hypervisor Platform. Disks (VHDX/RAW) appear as /dev/vda…, console on ttyS0, networking via NAT (DHCP, guest 10.0.2.15).",
                    BootMode::Firmware if r.backend == BackendKind::HyperV => "Runs as a Hyper-V VM (generation 2): Windows guests with Secure Boot and TPM, optionally with a shared host GPU. Networking via the “Default Switch”.",
                    BootMode::Firmware => "The VM runs natively (built-in OVMF or SeaBIOS firmware, ISO as DVD drive, NAT networking) – for Linux and Windows. Choose BIOS for systems from before UEFI such as Windows XP (IDE disks and legacy VGA).",
                };
                ui.label(RichText::new(hint).weak());
                if let Some(e) = &self.error {
                    ui.colored_label(egui::Color32::from_rgb(220, 80, 80), e);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Create").strong()).clicked() {
                        result = Some(r.clone());
                    }
                });
            });
        result
    }
}

fn opt_path(s: &str) -> Option<PathBuf> {
    let t = s.trim().trim_matches('"');
    (!t.is_empty()).then(|| PathBuf::from(t))
}

fn copy_into(bundle: &VmBundle, src: &Path, dir: &str) -> Result<PathBuf> {
    let name = src.file_name().context("invalid file name")?;
    let target = bundle.root.join(dir).join(name);
    std::fs::create_dir_all(target.parent().unwrap())?;
    std::fs::copy(src, &target).with_context(|| format!("copy {}", src.display()))?;
    Ok(bundle.relativize(&target))
}

/// Creates the VM described by `req` (runs in a background job).
pub fn execute(req: &CreateRequest, backends: &Backends) -> Result<PathBuf> {
    if req.name.trim().is_empty() {
        bail!("Please enter a name");
    }
    let kernel = opt_path(&req.kernel);
    if req.mode == BootMode::Kernel && kernel.is_none() {
        bail!("Please select a Linux kernel (bzImage)");
    }
    let mut cfg = VmConfig::new(req.name.trim(), req.os);
    cfg.hardware.cpus = req.cpus;
    cfg.hardware.memory_mib = req.memory_mib;
    cfg.display.mode = if req.headless { DisplayMode::Headless } else { DisplayMode::Graphical };
    // "Auto" picks the native backend whenever it can run the VM.
    cfg.backend.kind = req.backend;
    cfg.network.mode = req.network;
    match req.mode {
        BootMode::Kernel => {
            cfg.boot.cmdline = req.cmdline.trim().to_string();
        }
        BootMode::Firmware => {
            cfg.hardware.firmware = req.firmware;
            cfg.hardware.gpu = req.gpu;
            cfg.boot.iso = opt_path(&req.iso).map(|p| std::path::absolute(p)).transpose()?;
            if cfg.boot.iso.is_some() {
                cfg.boot.order = vc_core::BootOrder::CdromFirst;
            }
        }
    }
    let mut bundle = VmBundle::create(Path::new(req.location.trim()), cfg)?;
    let result = (|| -> Result<()> {
        if req.mode == BootMode::Kernel {
            let k = kernel.as_ref().unwrap();
            bundle.config.boot.kernel = Some(if req.copy_boot { copy_into(&bundle, k, "boot")? } else { std::path::absolute(k)? });
            if let Some(i) = opt_path(&req.initrd) {
                bundle.config.boot.initrd =
                    Some(if req.copy_boot { copy_into(&bundle, &i, "boot")? } else { std::path::absolute(i)? });
            }
        }
        let interface = if req.mode == BootMode::Kernel {
            vc_core::DiskInterface::Virtio
        } else {
            bundle.config.default_disk_interface()
        };
        match req.disk {
            DiskChoice::New => {
                let rel = bundle.next_disk_path(req.disk_format);
                backends.create_disk(&bundle.resolve(&rel), req.disk_format, req.disk_size_gib << 30)?;
                bundle.config.disks.push(Disk { file: rel, format: req.disk_format, interface, readonly: false, cdrom: false });
            }
            DiskChoice::Existing => {
                let src = opt_path(&req.existing).context("Please select a disk image")?;
                let format = DiskFormat::from_path(&src).unwrap_or(DiskFormat::Raw);
                let file = if req.copy_existing { copy_into(&bundle, &src, "disks")? } else { std::path::absolute(&src)? };
                bundle.config.disks.push(Disk { file, format, interface, readonly: false, cdrom: false });
            }
            DiskChoice::None => {}
        }
        bundle.save()
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&bundle.root);
        return Err(e);
    }
    Ok(bundle.root)
}
