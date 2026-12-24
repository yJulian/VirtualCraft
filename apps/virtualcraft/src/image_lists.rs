//! The lists of downloadable images in the app: kept up to date in the
//! background, and the window to add, turn off and remove them.

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;

use eframe::egui::{self, RichText};
use vc_core::imagelist::{self, ImageLists, ListSetting};
use vc_core::Library;

use crate::chrome;

/// What is known about the lists, and the thread that fetches them.
#[derive(Default)]
pub struct Lists {
    pub current: Arc<ImageLists>,
    errors: HashMap<String, String>,
    fetching: Option<Receiver<HashMap<String, String>>>,
}

impl Lists {
    /// Reads what is there and, if it is due (or with `force`), fetches the
    /// lists in the background. [`Lists::poll`] tells when they are there.
    pub fn update(&mut self, ctx: &egui::Context, lib: &Library, force: bool) {
        self.reload(lib);
        if self.fetching.is_some() || !(force || imagelist::needs_refresh(lib.base_dir(), &lib.config)) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let (base, cfg, ctx) = (lib.base_dir().to_path_buf(), lib.config.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(imagelist::refresh(&base, &cfg, force));
            ctx.request_repaint();
        });
        self.fetching = Some(rx);
    }

    fn reload(&mut self, lib: &Library) {
        self.current = Arc::new(imagelist::load(lib.base_dir(), &lib.config, &self.errors));
    }

    /// True once after new lists have arrived.
    pub fn poll(&mut self, lib: &Library) -> bool {
        match self.fetching.as_ref().map(|rx| rx.try_recv()) {
            None | Some(Err(TryRecvError::Empty)) => return false,
            Some(Ok(errors)) => self.errors = errors,
            Some(Err(TryRecvError::Disconnected)) => {}
        }
        self.fetching = None;
        // With the settings of now: they may have changed meanwhile.
        self.reload(lib);
        true
    }
}

/// The "Image lists" window.
#[derive(Default)]
pub struct ListsDialog {
    location: String,
    error: Option<String>,
}

enum Change {
    Enable(usize, bool),
    Remove(usize),
    Add,
}

impl ListsDialog {
    /// Shows it; false when it was closed.
    pub fn show(&mut self, ctx: &egui::Context, lib: &mut Library, lists: &mut Lists) -> bool {
        let mut open = true;
        let mut change = None;
        let mut fetch = false;
        let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("image-lists")).frame(frame).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.label(RichText::new("Image lists").size(17.0).strong());
            ui.label(RichText::new("They say which systems the wizard offers for download. VirtualCraft looks for new versions once a day when you create a VM.").weak());
            ui.add_space(8.0);
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for (i, l) in lists.current.lists.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let mut on = l.source.enabled;
                        if ui.checkbox(&mut on, RichText::new(&l.name).strong()).changed() {
                            change = Some(Change::Enable(i, on));
                        }
                        if !l.source.official {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Remove").on_hover_text("Downloaded ISOs stay").clicked() {
                                    change = Some(Change::Remove(i));
                                }
                            });
                        }
                    });
                    ui.indent(("image-list", i), |ui| {
                        ui.add(egui::Label::new(RichText::new(&l.source.location).small().weak()).truncate());
                        let status = ui.label(RichText::new(l.status()).small());
                        if !l.skipped.is_empty() {
                            status.on_hover_text(l.skipped.join("\n"));
                        }
                        if let Some(e) = &l.error {
                            ui.label(RichText::new(e).small().color(ui.visuals().warn_fg_color));
                        }
                    });
                    ui.add_space(6.0);
                }
            });
            ui.separator();
            ui.label("Add a list");
            ui.horizontal(|ui| {
                let field = egui::TextEdit::singleline(&mut self.location).desired_width(360.0).hint_text("https://…/images.toml");
                let entered = ui.add(field).lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("File …").clicked() {
                    if let Some(p) = rfd::FileDialog::new().add_filter("Image list", &["toml"]).pick_file() {
                        self.location = p.display().to_string();
                    }
                }
                if ui.add_enabled(!self.location.trim().is_empty(), egui::Button::new("Add")).clicked() || entered {
                    change = Some(Change::Add);
                }
            });
            ui.label(RichText::new("Only add lists you trust: whoever writes a list decides what is downloaded and which checksum counts.").small().weak());
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(ui.visuals().warn_fg_color));
            }
            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(chrome::primary_button("Close").min_size(egui::vec2(90.0, 30.0))).clicked() {
                    open = false;
                }
                let busy = lists.fetching.is_some();
                let text = if busy { "Updating …" } else { "Update now" };
                if ui.add_enabled(!busy, egui::Button::new(text).min_size(egui::vec2(110.0, 30.0))).clicked() {
                    fetch = true;
                }
            });
        });
        if let Some(change) = change {
            self.error = self.apply(change, lib).err().map(|e| format!("{e:#}"));
            lists.update(ctx, lib, false);
        }
        if fetch {
            lists.update(ctx, lib, true);
        }
        open && !resp.should_close()
    }

    fn apply(&mut self, change: Change, lib: &mut Library) -> anyhow::Result<()> {
        match change {
            Change::Enable(0, on) => lib.config.official_images_off = !on,
            Change::Enable(i, on) => lib.config.image_lists[i - 1].enabled = on,
            Change::Remove(i) => {
                let gone = lib.config.image_lists.remove(i - 1);
                imagelist::forget(lib.base_dir(), &gone.location);
            }
            Change::Add => {
                let location = imagelist::check_location(&lib.config, &self.location)?;
                lib.config.image_lists.push(ListSetting { location, enabled: true });
                self.location.clear();
            }
        }
        lib.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_saved() {
        let dir = std::env::temp_dir().join(format!("vc-lists-dialog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut lib = Library::open_home(dir.clone()).unwrap();
        let mut d = ListsDialog { location: "http://example.org/a.toml".into(), error: None };
        assert!(d.apply(Change::Add, &mut lib).is_err());
        assert!(!d.location.is_empty(), "to correct it");
        d.location = "https://example.org/a.toml".into();
        d.apply(Change::Add, &mut lib).unwrap();
        d.apply(Change::Enable(0, false), &mut lib).unwrap();
        d.apply(Change::Enable(1, false), &mut lib).unwrap();
        let saved = Library::open_home(dir.clone()).unwrap().config;
        assert!(saved.official_images_off && saved.image_lists.len() == 1 && !saved.image_lists[0].enabled);
        d.apply(Change::Remove(1), &mut lib).unwrap();
        assert!(Library::open_home(dir.clone()).unwrap().config.image_lists.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
