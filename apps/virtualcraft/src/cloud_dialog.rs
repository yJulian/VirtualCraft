//! "New VM from a cloud image": official Linux cloud image, user, SSH key and
//! password (stored only as a hash), host name, locale and disk size.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, RichText};
use vc_core::cloudimg::{CloudInit, CloudVmRequest};
use vc_core::catalog::Entry;
use vc_core::imagelist::ImageLists;
use vc_core::unattend::{sanitize_computer_name, validate_linux_user, HostDefaults, UbuntuSetup};

use crate::chrome;

pub struct CloudRequest {
    pub entry: Arc<Entry>,
    pub vm: CloudVmRequest,
    /// Where downloaded images are kept.
    pub cache: PathBuf,
}

pub enum Outcome {
    Create(Box<CloudRequest>),
    Cancel,
}

pub struct CloudDialog {
    images: Vec<Arc<Entry>>,
    image: usize,
    name: String,
    user: String,
    password: String,
    ssh_keys: String,
    hostname: String,
    hostname_edited: bool,
    locale: String,
    time_zone: String,
    disk_gib: u64,
    cpus: u32,
    memory_mib: u64,
    forward_ssh: bool,
    ssh_port: u16,
    graphical: bool,
    taken: Vec<String>,
    dest_dir: PathBuf,
    cache: PathBuf,
    error: Option<String>,
}

impl CloudDialog {
    pub fn new(dest_dir: PathBuf, cache: PathBuf, taken: Vec<String>, used_ports: &[u16], lists: &ImageLists) -> Self {
        let (locale, _, time_zone) = UbuntuSetup::from_host(&HostDefaults::detect());
        let ssh_port = (2222..2300).find(|p| !used_ports.contains(p)).unwrap_or(2222);
        let name = (1..).map(|i| if i == 1 { "Cloud VM".to_string() } else { format!("Cloud VM {i}") }).find(|n| !taken.contains(n)).unwrap();
        CloudDialog {
            images: lists.cloud().cloned().collect(),
            image: 0,
            hostname: sanitize_computer_name(&name, 63),
            name,
            user: "user".into(),
            password: String::new(),
            ssh_keys: String::new(),
            hostname_edited: false,
            locale,
            time_zone: time_zone.unwrap_or_default(),
            disk_gib: 20,
            cpus: 2,
            memory_mib: 2048,
            forward_ssh: true,
            ssh_port,
            graphical: false,
            taken,
            dest_dir,
            cache,
            error: None,
        }
    }

    /// Newer image lists have arrived; the choice stays, if it is still there.
    pub fn set_lists(&mut self, lists: &ImageLists) {
        let id = self.images.get(self.image).map(|e| e.id.clone());
        self.images = lists.cloud().cloned().collect();
        self.image = self.images.iter().position(|e| Some(&e.id) == id.as_ref()).unwrap_or(0);
    }

    fn build(&self) -> Result<CloudRequest, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Please enter a name".into());
        }
        if self.taken.iter().any(|n| n == name) {
            return Err("A VM with this name already exists".into());
        }
        validate_linux_user(self.user.trim())?;
        let keys: Vec<String> = self.ssh_keys.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect();
        let mut cloud = CloudInit::new(self.user.trim(), Some(self.password.as_str()), keys, self.hostname.trim());
        cloud.locale = self.locale.trim().to_string();
        cloud.time_zone = Some(self.time_zone.trim().to_string()).filter(|t| !t.is_empty());
        cloud.validate().map_err(|e| e.to_string())?;
        let entry = self.images.get(self.image).ok_or("The image lists have no cloud images (see File > Image lists)")?;
        let min_gib = entry.size.div_ceil(1 << 30).max(4);
        if self.disk_gib < min_gib {
            return Err(format!("The disk needs at least {min_gib} GiB for this image"));
        }
        Ok(CloudRequest {
            entry: entry.clone(),
            cache: self.cache.clone(),
            vm: CloudVmRequest {
                name: name.to_string(),
                dest_dir: self.dest_dir.clone(),
                cpus: self.cpus,
                memory_mib: self.memory_mib,
                disk_bytes: self.disk_gib << 30,
                cloud,
                ssh_host_port: self.forward_ssh.then_some(self.ssh_port),
                image_label: format!("{} {}", entry.name, entry.version),
                headless: !self.graphical,
            },
        })
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<Outcome> {
        let mut outcome = None;
        let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("cloud")).frame(frame).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.label(RichText::new("New VM from a cloud image").size(17.0).strong());
            ui.label(
                RichText::new("Image from the distribution's server, verified against its published checksum. cloud-init sets the VM up at the first boot.")
                    .weak(),
            );
            ui.add_space(8.0);
            egui::Grid::new("cloud-grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Image");
                let label = |e: &Entry| {
                    let list = e.list.as_ref().map(|l| format!(" · {l}")).unwrap_or_default();
                    format!("{} {} (~{} MB){list}", e.name, e.version, e.size / 1_000_000)
                };
                egui::ComboBox::from_id_salt("cloud-image")
                    .selected_text(self.images.get(self.image).map_or_else(|| "none".to_string(), |e| label(e)))
                    .width(360.0)
                    .show_ui(ui, |ui| {
                        for (i, e) in self.images.iter().enumerate() {
                            ui.selectable_value(&mut self.image, i, label(e));
                        }
                    });
                ui.end_row();

                ui.label("Name");
                if ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(360.0)).changed() && !self.hostname_edited {
                    self.hostname = sanitize_computer_name(&self.name, 63);
                }
                ui.end_row();

                ui.label("User");
                ui.add(egui::TextEdit::singleline(&mut self.user).desired_width(160.0));
                ui.end_row();

                ui.label("Password");
                ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(160.0).hint_text("optional with an SSH key"));
                ui.end_row();

                ui.label("SSH public key");
                ui.vertical(|ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.ssh_keys)
                            .desired_rows(2)
                            .desired_width(360.0)
                            .hint_text("ssh-ed25519 AAAA… (one per line)"),
                    );
                    if ui.small_button("Load from file …").clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("Public key", &["pub"]).pick_file() {
                            if let Ok(t) = std::fs::read_to_string(p) {
                                if !self.ssh_keys.is_empty() && !self.ssh_keys.ends_with('\n') {
                                    self.ssh_keys.push('\n');
                                }
                                self.ssh_keys.push_str(t.trim());
                            }
                        }
                    }
                });
                ui.end_row();

                ui.label("Host name");
                if ui.add(egui::TextEdit::singleline(&mut self.hostname).desired_width(200.0)).changed() {
                    self.hostname_edited = true;
                }
                ui.end_row();

                ui.label("Locale / time zone");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.locale).desired_width(130.0));
                    ui.add(egui::TextEdit::singleline(&mut self.time_zone).desired_width(160.0).hint_text("Europe/Berlin"));
                });
                ui.end_row();

                ui.label("Disk");
                ui.add(egui::DragValue::new(&mut self.disk_gib).range(4..=2048).suffix(" GiB"));
                ui.end_row();

                ui.label("CPUs / memory");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut self.cpus).range(1..=64));
                    ui.add(egui::DragValue::new(&mut self.memory_mib).range(512..=262_144).speed(64.0).suffix(" MiB"));
                });
                ui.end_row();

                ui.label("SSH");
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.forward_ssh, "Forward host port");
                    ui.add_enabled(self.forward_ssh, egui::DragValue::new(&mut self.ssh_port).range(1024..=65535));
                });
                ui.end_row();

                ui.label("Console");
                ui.checkbox(&mut self.graphical, "Graphical display (default: serial console only)");
                ui.end_row();
            });
            ui.add_space(4.0);
            ui.label(RichText::new("The password is stored only as a SHA-512 hash in the seed disc. The disk grows to the chosen size; the guest enlarges its root file system itself.").weak());
            if let Some(e) = &self.error {
                ui.add_space(4.0);
                ui.label(RichText::new(e).color(egui::Color32::from_rgb(220, 120, 60)));
            }
            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(chrome::primary_button("Create").min_size(egui::vec2(100.0, 30.0))).clicked() {
                    match self.build() {
                        Ok(r) => outcome = Some(Outcome::Create(Box::new(r))),
                        Err(e) => self.error = Some(e),
                    }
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
