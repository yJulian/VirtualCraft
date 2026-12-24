//! Settings editor for a stopped VM.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use vc_core::disktools::{self, DiskOp};
use vc_core::{
    BackendKind, BootOrder, ClipboardMode, DiskFormat, DiskInterface, DisplayMode, Firmware, GpuMode,
    GuestCrashAction, HostShutdown, NetworkMode, NicModel, PortForward, Protocol, SandboxMode, VideoAdapter, VmBundle, VmConfig,
};

pub enum SettingsAction {
    Save(VmConfig),
    AddDisk { size_gib: u64, format: DiskFormat },
    /// Resize, compact or convert the saved disk `index` (runs as a job).
    DiskTool { index: usize, op: DiskOp },
    /// Encrypt, decrypt, ... the TPM state (opens a dialog).
    Tpm(crate::tpm_dialog::Action),
}

pub struct SettingsEditor {
    cfg: VmConfig,
    original: VmConfig,
    new_disk_gib: u64,
    new_disk_format: DiskFormat,
    bundle: VmBundle,
    /// Per saved disk: why the disk tools are unavailable (checked now and then).
    tool_blockers: Vec<Option<String>>,
    blockers_checked: Instant,
    /// Inline resize dialog: disk index, its current size, the wanted size in GiB.
    resize: Option<(usize, u64, u64)>,
    /// Existing VM groups to pick from (set by the caller).
    pub groups: Vec<String>,
    /// The tags field as typed (the list is parsed from it).
    tags_text: String,
    /// Automatic snapshots beyond "Keep" that wait for the next start.
    auto_pending: usize,
    /// The CPU pinning field as typed (the setting is parsed from it).
    pinning_text: String,
}

/// How the pinning field shows a setting (empty: off).
fn pinning_text(p: &vc_core::CpuPinning) -> String {
    if p.is_off() { String::new() } else { p.to_string() }
}

const GIB: u64 = 1 << 30;

/// Menu entry that is disabled (with the reason as hover text) when `reason` is set.
fn tool_item(ui: &mut egui::Ui, label: &str, reason: Option<&str>) -> bool {
    let r = ui.add_enabled(reason.is_none(), egui::Button::new(label));
    match reason {
        Some(text) => r.on_disabled_hover_text(text),
        None => r,
    }
    .clicked()
}

/// Limits of a disk, in a menu whose button shows whether there are any.
fn disk_limit_menu(ui: &mut egui::Ui, limit: &mut vc_core::DiskLimit) {
    const MIB: u64 = 1 << 20;
    let title = if limit.is_none() { "Limits".to_string() } else { limit.effective().to_string() };
    ui.menu_button(title, |ui| {
        ui.label("At most, reads and writes together (native backend)");
        let off = |v: f64, _: std::ops::RangeInclusive<usize>| if v == 0.0 { "no limit".to_string() } else { format!("{v}") };
        ui.horizontal(|ui| {
            // Keeps a value from vm.toml that is not whole MiB unless it is edited.
            let mut mib = limit.bytes_per_sec.div_ceil(MIB);
            let max = vc_core::DiskLimit::MAX_BYTES_PER_SEC / MIB;
            if ui.add(egui::DragValue::new(&mut mib).range(0..=max).custom_formatter(off)).changed() {
                limit.bytes_per_sec = mib * MIB;
            }
            ui.label("MiB per second");
        });
        ui.horizontal(|ui| {
            let mut iops = limit.iops;
            if ui.add(egui::DragValue::new(&mut iops).range(0..=vc_core::DiskLimit::MAX_IOPS).custom_formatter(off)).changed() {
                // Between 0 and the minimum: the minimum.
                limit.iops = if iops == 0 { 0 } else { iops.max(vc_core::DiskLimit::MIN_IOPS) };
            }
            ui.label("operations per second");
        });
    });
}

fn show_in_folder(path: &std::path::Path) {
    let native: PathBuf = path.components().collect();
    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", native.display())).spawn();
}

/// VNC server of the native VMM: enable, listen address, port, password.
fn vnc_settings(ui: &mut egui::Ui, vnc: &mut vc_core::Vnc) {
    let was_enabled = vnc.enabled;
    ui.checkbox(&mut vnc.enabled, "VNC server (native backend, any VNC viewer)")
        .on_hover_text("Use the VM without VirtualCraft, e.g. from another machine. The keyboard layout of the guest applies to typed keys.");
    if vnc.enabled && !was_enabled && vnc.password.is_empty() {
        vnc.password = vc_core::Vnc::generate_password();
    }
    if !vnc.enabled {
        return;
    }
    egui::Grid::new("set-vnc").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
        ui.label("Listen on");
        let all = vnc.listen_addr() == "0.0.0.0";
        let text = if all { "All interfaces (0.0.0.0)".to_string() } else if vnc.is_loopback() { "This computer only".to_string() } else { vnc.listen_addr().to_string() };
        egui::ComboBox::from_id_salt("set-vnc-listen").selected_text(text).show_ui(ui, |ui| {
            if ui.selectable_label(vnc.is_loopback(), "This computer only (127.0.0.1)").clicked() {
                vnc.listen.clear();
            }
            if ui.selectable_label(all, "All interfaces (0.0.0.0)").clicked() {
                vnc.listen = "0.0.0.0".into();
            }
        });
        ui.end_row();
        ui.label("Port");
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut vnc.port).range(0..=65535).custom_formatter(|v, _| {
                if v == 0.0 { "automatic".to_string() } else { format!("{v}") }
            }));
            ui.label(RichText::new("automatic = first free port from 5900").weak());
        });
        ui.end_row();
        ui.label("Password");
        let show_id = ui.id().with("vnc-show-password");
        let mut show = ui.data(|d| d.get_temp::<bool>(show_id)).unwrap_or(false);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut vnc.password).password(!show).desired_width(140.0));
            ui.checkbox(&mut show, "Show");
            if ui.button("Generate").clicked() {
                vnc.password = vc_core::Vnc::generate_password();
            }
        });
        ui.data_mut(|d| d.insert_temp(show_id, show));
        ui.end_row();
    });
    if vnc.password.chars().count() > 8 {
        ui.label(RichText::new("VNC only uses the first 8 characters of the password.").weak());
    }
    if !vnc.is_loopback() {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            if vnc.password.is_empty() {
                "A password is required when listening on the network."
            } else {
                "Reachable from the network. VNC traffic is not encrypted: use it only in trusted networks or through a tunnel."
            },
        );
    } else if vnc.password.is_empty() {
        if let Some(w) = vnc.no_password_warning() {
            ui.colored_label(ui.visuals().warn_fg_color, w);
        }
    }
}

fn opt_path_edit(ui: &mut egui::Ui, value: &mut Option<PathBuf>, enabled: bool) {
    let mut text = value.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    ui.horizontal(|ui| {
        let changed = ui
            .add_enabled(enabled, egui::TextEdit::singleline(&mut text).desired_width(320.0))
            .changed();
        if ui.add_enabled(enabled, egui::Button::new("…")).clicked() {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                text = p.display().to_string();
                *value = Some(p);
                return;
            }
        }
        if ui.add_enabled(enabled && value.is_some(), egui::Button::new("✖")).clicked() {
            *value = None;
            return;
        }
        if changed {
            *value = (!text.trim().is_empty()).then(|| PathBuf::from(text.trim()));
        }
    });
}

macro_rules! combo {
    ($ui:expr, $id:expr, $value:expr, $ty:ty) => {
        egui::ComboBox::from_id_salt($id)
            .selected_text($value.label())
            .show_ui($ui, |ui| {
                for v in <$ty>::ALL {
                    ui.selectable_value(&mut $value, *v, v.label());
                }
            })
    };
}

impl SettingsEditor {
    pub fn new(vm: &VmBundle) -> Self {
        let mut e = SettingsEditor {
            cfg: vm.config.clone(),
            original: vm.config.clone(),
            new_disk_gib: 16,
            new_disk_format: DiskFormat::Vhdx,
            bundle: vm.clone(),
            tool_blockers: Vec::new(),
            blockers_checked: Instant::now(),
            resize: None,
            groups: Vec::new(),
            tags_text: vc_core::config::join_tags(&vm.config.tags),
            auto_pending: 0,
            pinning_text: pinning_text(&vm.config.hardware.cpu_pinning),
        };
        e.check_tools();
        e
    }

    fn check_tools(&mut self) {
        self.tool_blockers = (0..self.bundle.config.disks.len())
            .map(|i| disktools::blocker(&self.bundle, i).unwrap_or_else(|e| Some(format!("{e:#}"))))
            .collect();
        self.blockers_checked = Instant::now();
        self.auto_pending = if self.bundle.config.auto_snapshot.is_enabled() { vc_core::autosnap::pending_prune(&self.bundle) } else { 0 };
    }

    /// Picks up external changes (e.g. from the CLI) when nothing was edited.
    pub fn sync(&mut self, vm: &VmBundle) {
        if vm.config != self.original {
            if self.cfg == self.original {
                self.cfg = vm.config.clone();
            } else if let Ok(merged) = vc_core::config::merge_edits(&self.original, &self.cfg, &vm.config) {
                // Keep the draft, but show what changed meanwhile (group by
                // drag and drop, `virtualcraft-cli set`) in the untouched fields.
                self.cfg = merged;
            }
            self.original = vm.config.clone();
        }
        if vm.config != self.bundle.config || self.blockers_checked.elapsed() > Duration::from_secs(3) {
            self.bundle = vm.clone();
            self.check_tools();
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, running: bool) -> Option<SettingsAction> {
        let mut action = None;
        let editable = !running;
        if running {
            ui.label(RichText::new("The VM is running – settings can only be changed while it is powered off.").weak());
        }
        // The pinning field follows the setting unless it holds a draft that
        // does not parse yet (changes from the CLI, Discard).
        if vc_core::CpuPinning::parse(&self.pinning_text).is_ok_and(|p| p != self.cfg.hardware.cpu_pinning) {
            self.pinning_text = pinning_text(&self.cfg.hardware.cpu_pinning);
        }
        let pinning_error = vc_core::CpuPinning::parse(&self.pinning_text)
            .and_then(|p| p.validate(self.cfg.hardware.cpus, vc_backends::host_cpu_count()))
            .err();
        // Save and Discard stay visible at the bottom, however far the page scrolls.
        let dirty = self.cfg != self.original;
        egui::TopBottomPanel::bottom("settings-actions")
            .frame(egui::Frame::new().inner_margin(egui::Margin { left: 0, right: 0, top: 8, bottom: 0 }))
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    let save = crate::chrome::primary_button("Save").min_size(egui::vec2(90.0, 30.0));
                    let save = ui.add_enabled(editable && dirty && pinning_error.is_none(), save);
                    if let Some(e) = &pinning_error {
                        save.clone().on_disabled_hover_text(format!("CPU pinning: {e}"));
                    }
                    if save.clicked() {
                        action = Some(SettingsAction::Save(self.cfg.clone()));
                    }
                    let discard = egui::Button::new("Discard").min_size(egui::vec2(90.0, 30.0));
                    if ui.add_enabled(dirty || pinning_error.is_some(), discard).clicked() {
                        self.cfg = self.original.clone();
                        self.pinning_text = pinning_text(&self.cfg.hardware.cpu_pinning);
                    }
                    if dirty {
                        ui.label(RichText::new("Unsaved changes").color(egui::Color32::from_rgb(230, 180, 60)));
                    }
                });
            });
        let c = &mut self.cfg;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_enabled_ui(editable, |ui| {
                ui.heading("General");
                egui::Grid::new("set-general").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.label("Name");
                    ui.text_edit_singleline(&mut c.name);
                    ui.end_row();
                    ui.label("Description");
                    ui.text_edit_multiline(&mut c.description);
                    ui.end_row();
                    ui.label("Guest OS");
                    combo!(ui, "set-os", c.os, vc_core::OsType);
                    ui.end_row();
                    ui.label("Backend");
                    ui.vertical(|ui| {
                        egui::ComboBox::from_id_salt("set-backend").selected_text(c.backend.kind.label()).show_ui(ui, |ui| {
                            for v in BackendKind::SELECTABLE {
                                ui.selectable_value(&mut c.backend.kind, *v, v.label());
                            }
                        });
                        if c.backend.kind == BackendKind::HyperV && c.hardware.gpu != GpuMode::Partition {
                            ui.label(RichText::new(vc_backends::HYPERV_DEPRECATED).color(ui.visuals().warn_fg_color));
                        }
                    });
                    ui.end_row();
                    ui.label("Group");
                    ui.horizontal(|ui| {
                        let mut text = c.group.clone().unwrap_or_default();
                        let known = &self.groups;
                        egui::ComboBox::from_id_salt("set-group")
                            .selected_text(if text.is_empty() { "No group" } else { text.as_str() })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut text, String::new(), "No group");
                                for g in known {
                                    ui.selectable_value(&mut text, g.clone(), g);
                                }
                            });
                        ui.add(egui::TextEdit::singleline(&mut text).hint_text("or a new group").desired_width(140.0));
                        c.group = (!text.trim().is_empty()).then(|| text.trim().to_string());
                    });
                    ui.end_row();
                    ui.label("Tags").on_hover_text("Comma separated; search with tag:name");
                    // Re-read the field when the config changed elsewhere (discard, reload).
                    if vc_core::config::parse_tags(&self.tags_text) != c.tags {
                        self.tags_text = vc_core::config::join_tags(&c.tags);
                    }
                    if ui.add(egui::TextEdit::singleline(&mut self.tags_text).hint_text("linux, work").desired_width(320.0)).changed() {
                        c.tags = vc_core::config::parse_tags(&self.tags_text);
                    }
                    ui.end_row();
                });

                ui.add_space(8.0);
                ui.heading("Hardware");
                egui::Grid::new("set-hw").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.label("CPUs");
                    ui.add(egui::Slider::new(&mut c.hardware.cpus, 1..=vc_core::config::MAX_CPUS).logarithmic(true));
                    ui.end_row();
                    ui.label("CPU model").on_hover_text(
                        "The processor features the guest sees (native backend). Host passes everything through; the \
                         x86-64 levels hide newer features so that live snapshots also continue on other hosts with a \
                         processor of the same vendor.",
                    );
                    ui.horizontal(|ui| {
                        combo!(ui, "set-cpu-model", c.hardware.cpu_model, vc_core::CpuModel);
                        if let Ok(models) = vc_backends::cpu_models() {
                            if let Some((_, missing)) = models.iter().find(|(m, l)| *m == c.hardware.cpu_model && !l.is_empty()) {
                                ui.label(
                                    RichText::new(format!("this host lacks {}", missing.join(", ")))
                                        .color(egui::Color32::from_rgb(230, 180, 60)),
                                );
                            }
                        }
                    });
                    ui.end_row();
                    let host_cpus = vc_backends::host_cpu_count();
                    ui.label("CPU pinning").on_hover_text(format!(
                        "Host logical CPU of each vCPU (native backend): empty for none, \"auto\" (separate cores first), \
                         or one number per vCPU such as 0,2,4,6 or 0-3. This host has CPUs 0 to {}.",
                        host_cpus - 1
                    ));
                    ui.horizontal(|ui| {
                        let edit = egui::TextEdit::singleline(&mut self.pinning_text).hint_text("off").desired_width(160.0);
                        if ui.add(edit).changed() {
                            if let Ok(p) = vc_core::CpuPinning::parse(&self.pinning_text) {
                                c.hardware.cpu_pinning = p;
                            }
                        }
                        if let Some(e) = &pinning_error {
                            ui.label(RichText::new(e).color(egui::Color32::from_rgb(230, 90, 80)));
                        }
                    });
                    ui.end_row();
                    ui.label("Nested virtualization").on_hover_text(
                        "The guest sees VT-x/AMD-V and can run its own hypervisor: KVM in Linux, Hyper-V and WSL2 in \
                         Windows. Off, the guest sees no virtualization extensions. The host has to support it.",
                    );
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut c.hardware.nested, "VT-x/AMD-V for the guest (native backend)");
                        if c.hardware.nested {
                            if let Err(e) = vc_backends::nested_support() {
                                ui.label(RichText::new(format!("not possible on this host: {e}")).color(egui::Color32::from_rgb(230, 180, 60)));
                            }
                        }
                    });
                    ui.end_row();
                    ui.label("CPU limit").on_hover_text(
                        "Most CPU time the VM may use, in percent of its CPUs: with 4 CPUs, 50 % is as much as two processors \
                         of this computer give. A running VM is changed with virtualcraft-cli set --cpu-limit.",
                    );
                    ui.horizontal(|ui| {
                        let mut percent = c.hardware.effective_cpu_limit().unwrap_or(100);
                        let slider = egui::Slider::new(&mut percent, vc_core::MIN_CPU_LIMIT..=100).suffix(" %");
                        if ui.add(slider).changed() {
                            c.hardware.cpu_limit = percent;
                        }
                        ui.label(RichText::new(if percent == 100 { "no limit" } else { "(native backend)" }).weak());
                    });
                    ui.end_row();
                    ui.label("Memory");
                    ui.add(egui::DragValue::new(&mut c.hardware.memory_mib).range(64..=1_048_576).speed(64).suffix(" MiB"));
                    ui.end_row();
                    ui.label("Large pages").on_hover_text(
                        "2 MiB pages for the VM's memory (native backend, Linux hosts): faster for programs that use much memory, \
                         but the VM can take more memory from the host.",
                    );
                    ui.horizontal(|ui| {
                        combo!(ui, "set-large-pages", c.hardware.large_pages, vc_core::LargePages);
                        if c.hardware.large_pages != vc_core::LargePages::Off {
                            if let Err(e) = vc_backends::large_page_support() {
                                ui.label(RichText::new("not available on this computer").color(egui::Color32::from_rgb(230, 180, 60)))
                                    .on_hover_text(e);
                            }
                        }
                    });
                    ui.end_row();
                    ui.label("Firmware");
                    combo!(ui, "set-fw", c.hardware.firmware, Firmware);
                    ui.end_row();
                    ui.label("GPU acceleration");
                    ui.horizontal(|ui| {
                        combo!(ui, "set-gpu", c.hardware.gpu, GpuMode);
                        if c.hardware.gpu == GpuMode::Partition {
                            ui.label(RichText::new("runs on the deprecated Hyper-V backend").weak());
                        }
                    });
                    ui.end_row();
                    ui.label("TPM");
                    ui.vertical(|ui| {
                        ui.checkbox(&mut c.hardware.tpm, "TPM 2.0 (state kept in the VM bundle)");
                        // Hyper-V keeps the TPM of its VMs itself.
                        let hyperv = self.original.hardware.gpu == GpuMode::Partition || self.original.backend.kind == BackendKind::HyperV;
                        if self.original.hardware.tpm && !hyperv {
                            if let Some(a) = crate::tpm_dialog::settings_row(ui, &self.bundle, editable) {
                                action = Some(SettingsAction::Tpm(a));
                            }
                        }
                    });
                    ui.end_row();
                    ui.label("Secure Boot");
                    ui.add_enabled(
                        c.hardware.firmware == Firmware::Uefi,
                        egui::Checkbox::new(&mut c.hardware.secure_boot, "UEFI Secure Boot (native backend; changing it resets the UEFI boot entries)"),
                    );
                    ui.end_row();
                    ui.label("Enlightenments").on_hover_text(
                        "Hyper-V paravirtual interfaces of the hypervisor: reference TSC clock, synthetic timers, APIC assist, \
                         PV spinlocks, TLB flush and IPI. Windows uses them natively; Linux guests then detect Hyper-V instead \
                         of VMware (open-vm-tools and the VMware mouse/balloon drivers stay off).",
                    );
                    ui.checkbox(&mut c.hardware.enlightenments, "Hyper-V enlightenments (native backend; recommended for Windows)");
                    ui.end_row();
                    ui.label("vsock").on_hover_text(
                        "virtio-vsock: programs of your user on the host connect to programs in the guest and the other way round, \
                         without a network. Linux has the driver built in; Windows needs viosock from virtio-win.",
                    );
                    ui.checkbox(&mut c.hardware.vsock, "Host-guest connections (native backend)");
                    ui.end_row();
                    ui.label("Guest crash").on_hover_text(
                        "pvpanic: the guest system tells VirtualCraft about a kernel panic or blue screen. Linux has the driver \
                         built in; Windows needs pvpanic from virtio-win.",
                    );
                    combo!(ui, "set-guestcrash", c.hardware.guest_crash, GuestCrashAction);
                    ui.end_row();
                    ui.label("Random numbers").on_hover_text(
                        "virtio-rng: random bytes of the host for the guest, so it has good random numbers right after booting. \
                         Linux has the driver built in; Windows needs viorng from virtio-win and ignores the device without it.",
                    );
                    ui.checkbox(&mut c.hardware.rng, "Random number generator fed by the host (native backend)");
                    ui.end_row();
                    ui.label("Sound");
                    ui.checkbox(&mut c.hardware.audio, "Intel HD Audio, output (native backend)");
                    ui.end_row();
                    ui.label("Microphone");
                    ui.add_enabled(
                        c.hardware.audio,
                        egui::Checkbox::new(&mut c.hardware.audio_input, "Pass the host microphone to the guest (off by default for privacy)"),
                    );
                    ui.end_row();
                    ui.label("Memory balloon").on_hover_text(
                        "virtio-balloon: the guest can give memory back to Windows (Linux has the driver built in; Windows needs the virtio-win balloon driver)",
                    );
                    ui.vertical(|ui| {
                        ui.checkbox(&mut c.hardware.balloon, "Return unused guest memory to the host (native backend)");
                        ui.add_enabled(
                            c.hardware.balloon,
                            egui::Checkbox::new(&mut c.hardware.free_page_reporting, "Free page reporting (the guest reports free memory by itself)"),
                        );
                        ui.add_enabled(
                            c.hardware.balloon,
                            egui::Checkbox::new(&mut c.hardware.balloon_auto, "Automatic: shrink the guest while Windows is short of memory, grow it when the guest needs it"),
                        );
                        ui.add_enabled_ui(c.hardware.balloon && c.hardware.balloon_auto, |ui| {
                            ui.horizontal(|ui| {
                                ui.label("Minimum memory");
                                let mut mib = if c.hardware.balloon_min_mib == 0 { (c.hardware.memory_mib / 4).max(1024).min(c.hardware.memory_mib) } else { c.hardware.balloon_min_mib as u64 };
                                if ui.add(egui::DragValue::new(&mut mib).range(256..=c.hardware.memory_mib.max(256)).speed(64).suffix(" MiB")).changed() {
                                    c.hardware.balloon_min_mib = mib as u32;
                                }
                            });
                        });
                    });
                    ui.end_row();
                    ui.label("Display");
                    combo!(ui, "set-display", c.display.mode, DisplayMode);
                    ui.end_row();
                    ui.label("Graphics adapter").on_hover_text(
                        "Standard VGA, or VMware SVGA (Linux vmwgfx driver, VMware tools in the guest)",
                    );
                    combo!(ui, "set-vga", c.display.adapter, VideoAdapter);
                    ui.end_row();
                    ui.label("3D acceleration").on_hover_text(
                        "Experimental: SVGA3D (DX10) rendered with Direct3D 11 on the host GPU. Native backend with the VMware SVGA adapter only.",
                    );
                    ui.add_enabled(
                        c.display.adapter == VideoAdapter::Vmware,
                        egui::Checkbox::new(&mut c.display.accel3d, "Host GPU (experimental)"),
                    );
                    ui.end_row();
                    ui.label("Monitors").on_hover_text(
                        "Displays of the VMware SVGA adapter, each shown in its own tab of the VM display. Linux guests with open-vm-tools switch the extra monitors on by themselves; the Windows driver uses only the first.",
                    );
                    ui.add_enabled_ui(c.display.adapter == VideoAdapter::Vmware, |ui| {
                        ui.horizontal(|ui| {
                            for n in 1..=vc_core::MAX_MONITORS {
                                ui.radio_value(&mut c.display.monitors, n, n.to_string());
                            }
                        });
                    });
                    ui.end_row();
                    ui.label("Clipboard").on_hover_text("Text clipboard sharing while the display is open (open-vm-tools or the VirtualCraft agent in the guest)");
                    combo!(ui, "set-clip", c.display.clipboard, ClipboardMode);
                    ui.end_row();
                });

                ui.add_space(8.0);
                ui.heading("USB");
                ui.checkbox(&mut c.hardware.usb_xhci, "USB 3 (xHCI) controller for pass-through devices (native backend)")
                    .on_hover_text("Always on while devices are listed below. Devices are passed through with UsbDk from the USB menu above the VM display.");
                if c.usb.is_empty() {
                    ui.label(RichText::new("No devices are attached automatically. Use USB > Always in the VM window.").weak());
                }
                let mut remove = None;
                for (i, f) in c.usb.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let serial = f.serial.as_deref().map(|s| format!(" serial {s}")).unwrap_or_default();
                        ui.label(format!("{:04x}:{:04x}{serial}", f.vendor, f.product));
                        ui.label(RichText::new(if f.auto_attach { "attach at start" } else { "not attached automatically" }).weak());
                        if ui.small_button("Remove").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    c.usb.remove(i);
                }
                ui.add_space(8.0);
                ui.heading("Remote access");
                vnc_settings(ui, &mut c.vnc);
                ui.add_space(8.0);
                ui.heading("Boot");
                egui::Grid::new("set-boot").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.label("Kernel (native)");
                    opt_path_edit(ui, &mut c.boot.kernel, editable);
                    ui.end_row();
                    ui.label("Initrd");
                    opt_path_edit(ui, &mut c.boot.initrd, editable);
                    ui.end_row();
                    ui.label("Kernel parameters");
                    ui.add(egui::TextEdit::singleline(&mut c.boot.cmdline).desired_width(320.0));
                    ui.end_row();
                    ui.label("ISO image");
                    opt_path_edit(ui, &mut c.boot.iso, editable);
                    ui.end_row();
                    ui.label("Boot order");
                    combo!(ui, "set-order", c.boot.order, BootOrder);
                    ui.end_row();
                });

                ui.add_space(8.0);
                ui.heading("Disks");
                let mut remove = None;
                let mut tool: Option<(usize, DiskOp)> = None;
                egui::Grid::new("set-disks").num_columns(4).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
                    for (i, d) in c.disks.iter_mut().enumerate() {
                        ui.label(d.file.display().to_string());
                        ui.label(d.format.id());
                        combo!(ui, format!("set-disk-if-{i}"), d.interface, DiskInterface);
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut d.cdrom, "CD/DVD");
                            ui.add_enabled(!d.cdrom, egui::Checkbox::new(&mut d.readonly, "read-only"));
                            if ui.button("Detach").on_hover_text(if d.file.to_string_lossy().contains("unattend") { "Easy-install setup disc (holds the password): it is ejected and deleted automatically when the guest reports that the installation is done. Detach it yourself if that does not happen. The file is kept in the unattend folder." } else { "The file is kept" }).clicked() {
                                remove = Some(i);
                            }
                            if !d.cdrom {
                                disk_limit_menu(ui, &mut d.limit);
                            }
                            let reason = if dirty {
                                Some("Save or discard your changes first".to_string())
                            } else {
                                self.tool_blockers.get(i).cloned().flatten()
                            };
                            ui.menu_button("Tools", |ui| {
                                let is_vhdx = d.format == DiskFormat::Vhdx;
                                if tool_item(ui, "Resize …", reason.as_deref()) {
                                    let cur = disktools::virtual_size(&self.bundle, i).unwrap_or(0);
                                    self.resize = Some((i, cur, cur / GIB + 1));
                                    ui.close_menu();
                                }
                                let compact_reason = reason.as_deref().or((!is_vhdx).then_some("Only VHDX images can be compacted"));
                                if tool_item(ui, "Compact", compact_reason) {
                                    tool = Some((i, DiskOp::Compact));
                                    ui.close_menu();
                                }
                                let to = if is_vhdx { DiskFormat::Raw } else { DiskFormat::Vhdx };
                                if tool_item(ui, &format!("Convert to {}", to.id().to_uppercase()), reason.as_deref()) {
                                    tool = Some((i, DiskOp::Convert { to }));
                                    ui.close_menu();
                                }
                                ui.separator();
                                if ui.button("Show in folder").clicked() {
                                    show_in_folder(&self.bundle.resolve(&d.file));
                                    ui.close_menu();
                                }
                            });
                        });
                        ui.end_row();
                    }
                });
                if let Some(i) = remove {
                    c.disks.remove(i);
                }
                if let Some((index, current, gib)) = &mut self.resize {
                    let min = *current / GIB + 1;
                    *gib = (*gib).max(min);
                    let mut close = false;
                    ui.horizontal(|ui| {
                        ui.label(format!("Resize disk {index} (now {}) to", vc_core::units::format_size(*current)));
                        ui.add(egui::DragValue::new(gib).range(min..=1_048_576).suffix(" GiB"));
                        if ui.button("Resize").on_hover_text("Growing only; the guest must extend its partitions").clicked() {
                            tool = Some((*index, DiskOp::Resize { new_bytes: *gib * GIB }));
                            close = true;
                        }
                        close |= ui.button("Cancel").clicked();
                    });
                    if close {
                        self.resize = None;
                    }
                }
                if let Some((index, op)) = tool {
                    action = Some(SettingsAction::DiskTool { index, op });
                    self.resize = None;
                }
                ui.horizontal(|ui| {
                    ui.label("New disk:");
                    ui.add(egui::DragValue::new(&mut self.new_disk_gib).range(1..=65_536).suffix(" GiB"));
                    // Only the formats new images can be created in.
                    egui::ComboBox::from_id_salt("set-newdisk-fmt").selected_text(self.new_disk_format.label()).show_ui(ui, |ui| {
                        for f in [DiskFormat::Vhdx, DiskFormat::Raw] {
                            ui.selectable_value(&mut self.new_disk_format, f, f.label());
                        }
                    });
                    if ui.button("Create and attach").clicked() {
                        action = Some(SettingsAction::AddDisk {
                            size_gib: self.new_disk_gib,
                            format: self.new_disk_format,
                        });
                    }
                    if ui.button("Existing image …").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Disk and CD images", &["vhdx", "vhd", "img", "raw", "iso"])
                            .pick_file()
                        {
                            let format = DiskFormat::from_path(&p).unwrap_or(DiskFormat::Raw);
                            let interface = c.default_disk_interface();
                            let cdrom = p.extension().is_some_and(|e| e.eq_ignore_ascii_case("iso"));
                            c.disks.push(vc_core::Disk { file: p, format, interface, readonly: false, cdrom, limit: Default::default() });
                        }
                    }
                });

                ui.add_space(8.0);
                ui.heading("Network");
                egui::Grid::new("set-net").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.label("Mode");
                    combo!(ui, "set-netmode", c.network.mode, NetworkMode);
                    ui.end_row();
                    ui.label("Network card");
                    combo!(ui, "set-nic", c.network.model, NicModel);
                    ui.end_row();
                    if c.network.mode == NetworkMode::Bridged {
                        ui.label("Host adapter");
                        crate::bridge_ui::adapter_picker(ui, "set-bridge", &mut c.network.bridge_adapter);
                        ui.end_row();
                        if c.backend.kind != BackendKind::Native && c.backend.kind != BackendKind::Auto {
                            ui.label("");
                            ui.label(RichText::new("Bridged networking runs on the native backend only.").weak());
                            ui.end_row();
                        }
                    }
                    if c.network.mode.is_named() {
                        ui.label("Network name");
                        ui.vertical(|ui| {
                            let mut name = c.network.name.clone().unwrap_or_default();
                            if ui.add(egui::TextEdit::singleline(&mut name).hint_text("e.g. lab").desired_width(180.0)).changed() {
                                c.network.name = Some(name.clone());
                            }
                            match c.network.name_problem() {
                                Some(p) => {
                                    ui.colored_label(egui::Color32::from_rgb(0xE0, 0x60, 0x50), p);
                                }
                                None => {
                                    ui.label(RichText::new(crate::create::named_network_hint(c.network.mode, &name)).small().weak());
                                }
                            }
                        });
                        ui.end_row();
                        if c.backend.kind != BackendKind::Native && c.backend.kind != BackendKind::Auto {
                            ui.label("");
                            ui.label(RichText::new("Internal and host-only networks run on the native backend only.").weak());
                            ui.end_row();
                        }
                    }
                    if c.network.mode.has_forwards() {
                        ui.label(if c.network.mode == NetworkMode::HostOnly { "Port forwards (127.0.0.1)" } else { "Port forwards" });
                        ui.vertical(|ui| {
                            let mut remove = None;
                            let all = c.network.forwards.clone();
                            for (i, f) in c.network.forwards.iter_mut().enumerate() {
                                let duplicate = all.iter().enumerate().any(|(j, o)| j != i && o.protocol == f.protocol && o.host_port == f.host_port);
                                ui.horizontal(|ui| {
                                    combo!(ui, format!("set-fwd-proto-{i}"), f.protocol, Protocol);
                                    ui.label("Host");
                                    ui.add(egui::DragValue::new(&mut f.host_port).range(1..=65535));
                                    ui.label("to guest");
                                    ui.add(egui::DragValue::new(&mut f.guest_port).range(1..=65535));
                                    if ui.button("✖").clicked() {
                                        remove = Some(i);
                                    }
                                    if duplicate {
                                        ui.colored_label(egui::Color32::from_rgb(0xE0, 0x60, 0x50), "Host port already used");
                                    }
                                });
                            }
                            if let Some(i) = remove {
                                c.network.forwards.remove(i);
                            }
                            if ui.button("+ Forward").clicked() {
                                c.network.forwards.push(PortForward { protocol: Protocol::Tcp, host_port: 2222, guest_port: 22 });
                            }
                        });
                        ui.end_row();
                    }
                });

                ui.add_space(8.0);
                ui.heading("Shared folders (native)");
                let mut remove = None;
                for (i, s) in c.shares.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut s.tag).desired_width(90.0));
                        ui.label(s.path.display().to_string());
                        ui.checkbox(&mut s.readonly, "Read-only");
                        if ui.button("Remove").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    c.shares.remove(i);
                }
                if ui.button("Add folder …").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        let tag: String = p
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default()
                            .chars()
                            .map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' { ch } else { '_' })
                            .take(36)
                            .collect();
                        let tag = if tag.is_empty() { "share".to_string() } else { tag };
                        c.shares.push(vc_core::SharedFolder { tag, path: p, readonly: false });
                    }
                }
                ui.weak("Linux guest: sudo mount -t virtiofs <tag> /mnt/<tag>. Windows guests need the virtio-win \"viofs\" driver and WinFsp.");

                ui.add_space(8.0);
                ui.heading("Start and stop");
                egui::Grid::new("set-startstop").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    let s = &mut c.startup;
                    ui.label("Windows sign-in");
                    ui.checkbox(&mut s.autostart, "Start when I sign in to Windows")
                        .on_hover_text("Runs virtualcraft-cli autostart at sign-in: no window, the VMs start one after the other");
                    ui.end_row();
                    if s.autostart {
                        ui.label("Delay");
                        ui.add(egui::DragValue::new(&mut s.delay_secs).range(0..=3600).suffix(" s"))
                            .on_hover_text("Wait this long before this VM is started (after the one before it)");
                        ui.end_row();
                        ui.label("Order");
                        ui.add(egui::DragValue::new(&mut s.order).range(-99..=99))
                            .on_hover_text("Lower numbers start first, then by name");
                        ui.end_row();
                    }
                    ui.label("When Windows shuts down");
                    combo!(ui, "set-hostshutdown", s.on_host_shutdown, HostShutdown);
                    ui.end_row();
                });
                if c.startup.on_host_shutdown != HostShutdown::Nothing {
                    ui.weak("Native backend only. Saving the state keeps the VM's memory; it resumes at its next start. A guest shutdown that takes too long is cut off.");
                }

                ui.add_space(8.0);
                ui.heading("Sandbox");
                egui::Grid::new("set-sandbox").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.label("VM process");
                    combo!(ui, "set-sandbox-mode", c.sandbox, SandboxMode);
                    ui.end_row();
                });
                ui.weak("Native backend only. Keeps a guest that breaks out of its VM away from your files and programs. Turn it off only to find a problem.");
                ui.add_space(4.0);
                ui.checkbox(&mut c.serial_open, "Serial console for other programs (PuTTY, telnet)")
                    .on_hover_text("Without authentication: every program on this computer can use the console, also those of other users and the guests of other VMs. This program needs no such permission.");

                ui.add_space(8.0);
                ui.heading("Automatic snapshots");
                egui::Grid::new("set-autosnap").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    let a = &mut c.auto_snapshot;
                    ui.label("Before start");
                    ui.checkbox(&mut a.before_start, "Take a snapshot before each start");
                    ui.end_row();
                    ui.label("While running");
                    ui.horizontal(|ui| {
                        ui.label("every");
                        ui.add(egui::DragValue::new(&mut a.interval_hours).range(0..=720).custom_formatter(|v, _| if v == 0.0 { "off".into() } else { format!("{v}") }));
                        ui.label("hours (native backend)");
                    });
                    ui.end_row();
                    ui.label("Keep");
                    ui.add(egui::DragValue::new(&mut a.keep).range(0..=100).suffix(" automatic snapshots"))
                        .on_hover_text("Older automatic snapshots are deleted at the next start; your own snapshots and snapshots that linked clones build on are never deleted");
                    ui.end_row();
                });
                if c.auto_snapshot.is_enabled() {
                    ui.weak("Needs VHDX disks inside the VM bundle. Automatic snapshots are marked \"automatic\" in the Snapshots tab.");
                }
                if self.auto_pending > 0 {
                    let n = self.auto_pending;
                    ui.label(
                        RichText::new(format!(
                            "{n} automatic snapshot{} waiting to be pruned at the next start (more than \"Keep\"{}).",
                            if n == 1 { "" } else { "s" },
                            if running { "; a running VM cannot delete snapshots" } else { "" }
                        ))
                        .color(egui::Color32::from_rgb(230, 180, 60)),
                    );
                }
            });
            ui.add_space(10.0);
        });
        action
    }

    /// The configuration the draft started from (for merging on save).
    pub fn original(&self) -> &VmConfig {
        &self.original
    }

    pub fn saved(&mut self, cfg: VmConfig) {
        self.cfg = cfg.clone();
        self.original = cfg;
    }

    pub fn is_dirty(&self) -> bool {
        self.cfg != self.original
    }
}
