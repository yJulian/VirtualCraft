//! The "Clone …" dialog: name, full or linked, snapshot to build on.

use eframe::egui::{self, RichText};
use uuid::Uuid;
use vc_core::clone::{default_clone_name, CloneMode};
use vc_core::{snapshot, DiskFormat, VmBundle};

use crate::chrome;

pub struct CloneRequest {
    pub source: VmBundle,
    pub name: String,
    pub mode: CloneMode,
}

pub enum Outcome {
    Clone(CloneRequest),
    Cancel,
}

pub struct CloneDialog {
    source: VmBundle,
    name: String,
    linked: bool,
    /// Snapshot a linked clone builds on (`None`: the current state).
    pick: Option<Uuid>,
    snapshots: Vec<(Uuid, String)>,
    running: bool,
    /// Why a linked clone is impossible.
    no_link: Option<String>,
    taken: Vec<String>,
}

impl CloneDialog {
    pub fn new(source: VmBundle, running: bool, taken: Vec<String>) -> Self {
        let snapshots = snapshot::load(&source)
            .map(|t| t.ordered().into_iter().map(|(d, s)| (s.id, format!("{}{}", "  ".repeat(d), s.name))).collect())
            .unwrap_or_default();
        let no_link = source
            .config
            .disks
            .iter()
            .find(|d| !d.cdrom && !d.readonly && d.format != DiskFormat::Vhdx)
            .map(|d| format!("{} is {}; linked clones need VHDX disks.", d.file.display(), d.format.label()));
        CloneDialog {
            name: default_clone_name(&source.config.name, &taken),
            linked: (running || source.config.template) && no_link.is_none(),
            pick: None,
            snapshots,
            running,
            no_link,
            taken,
            source,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<Outcome> {
        let mut outcome = None;
        let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("clone")).frame(frame).show(ctx, |ui| {
            ui.set_width(440.0);
            let template = self.source.config.template;
            ui.label(RichText::new(format!("{} “{}”", if template { "Clone template" } else { "Clone" }, self.source.config.name)).size(17.0).strong());
            ui.add_space(8.0);
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(f32::INFINITY));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let full = ui.add_enabled(!self.running, crate::chrome::toggle_button("Full clone", !self.linked));
                if full.on_disabled_hover_text("Shut the VM down first").clicked() {
                    self.linked = false;
                }
                let linked = ui.add_enabled(self.no_link.is_none(), crate::chrome::toggle_button("Linked clone", self.linked));
                if let Some(why) = &self.no_link {
                    linked.on_disabled_hover_text(why);
                } else if linked.clicked() {
                    self.linked = true;
                }
            });
            ui.add_space(4.0);
            if self.linked && template {
                ui.label(RichText::new("Starts instantly: its disks are differencing files on the template's disks, which stay write-protected until the last clone is deleted. It gets its own network identity, EFI variables and TPM.").weak());
            } else if self.linked {
                ui.label(
                    RichText::new("Starts instantly and shares the unchanged disk data with a snapshot of the original, which stays until the clone is deleted.")
                        .weak(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Based on");
                    let text = match self.pick.and_then(|id| self.snapshots.iter().find(|s| s.0 == id)) {
                        Some((_, name)) => name.trim_start().to_string(),
                        None => "Current state (takes a snapshot first)".to_string(),
                    };
                    egui::ComboBox::from_id_salt("clone-snapshot").selected_text(text).width(280.0).show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.pick, None, "Current state (takes a snapshot first)");
                        for (id, name) in &self.snapshots {
                            ui.selectable_value(&mut self.pick, Some(*id), name);
                        }
                    });
                });
            } else {
                ui.label(RichText::new("An independent copy of the current state; the disk files are copied.").weak());
            }
            ui.add_space(4.0);
            ui.label(RichText::new("The clone gets a new network identity and a fresh TPM (it does not share the original's keys and is not encrypted).").weak());

            let name = self.name.trim().to_string();
            let duplicate = self.taken.contains(&name);
            if duplicate {
                ui.add_space(4.0);
                ui.label(RichText::new("A VM with this name already exists.").color(egui::Color32::from_rgb(220, 120, 60)));
            }
            ui.add_space(14.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!name.is_empty(), chrome::primary_button("Clone").min_size(egui::vec2(100.0, 30.0))).clicked() {
                    let mode = if self.linked { CloneMode::Linked { snapshot: self.pick } } else { CloneMode::Full };
                    outcome = Some(Outcome::Clone(CloneRequest { source: self.source.clone(), name, mode }));
                }
                if ui.add(egui::Button::new("Cancel").min_size(egui::vec2(90.0, 30.0))).clicked() {
                    outcome = Some(Outcome::Cancel);
                }
            });
        });
        if resp.should_close() {
            outcome = Some(Outcome::Cancel);
        }
        outcome
    }
}
