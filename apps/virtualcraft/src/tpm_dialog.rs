//! Dialogs around the encrypted TPM state: the passphrase prompt at a start,
//! and encrypting, decrypting, new passphrase and "remember" from the
//! settings. The work itself runs as a job (see `vc_core::tpmkey`).

use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use vc_core::tpmkey::{self, Passphrase, Status, UnlockError, MIN_PASSPHRASE, OS_STORE};
use vc_core::VmBundle;

use crate::chrome;

/// The TPM state's status, read from disk at most once a second.
pub fn status(ctx: &egui::Context, vm: &VmBundle) -> Result<Status, String> {
    type Cached = (Instant, Result<Status, String>);
    let id = egui::Id::new(("tpm-status", &vm.root));
    if let Some((at, status)) = ctx.data(|d| d.get_temp::<Cached>(id)) {
        if at.elapsed() < Duration::from_secs(1) {
            return status;
        }
    }
    let status = tpmkey::status(vm).map_err(|e| format!("{e:#}"));
    ctx.data_mut(|d| d.insert_temp::<Cached>(id, (Instant::now(), status.clone())));
    status
}

/// Whether live snapshots from before they were encrypted still hold guest
/// memory in plain; looked up like [`status`].
fn plain_memory(ctx: &egui::Context, vm: &VmBundle) -> bool {
    let id = egui::Id::new(("tpm-plain-memory", &vm.root));
    if let Some((at, plain)) = ctx.data(|d| d.get_temp::<(Instant, bool)>(id)) {
        if at.elapsed() < Duration::from_secs(1) {
            return plain;
        }
    }
    let plain = tpmkey::plain_machine_states(vm).is_ok_and(|p| !p.is_empty());
    ctx.data_mut(|d| d.insert_temp(id, (Instant::now(), plain)));
    plain
}

/// What to do with a VM's TPM state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Start the VM.
    Start,
    Encrypt,
    /// Finish an interrupted conversion, or encrypt what is still plain,
    /// with the passphrase it has.
    Resume,
    Decrypt,
    ChangePassphrase,
    Remember,
    Forget,
}

impl Action {
    fn title(self, vm: &str) -> String {
        match self {
            Action::Start => format!("Unlock the TPM of “{vm}”"),
            Action::Encrypt => format!("Encrypt the TPM state of “{vm}”"),
            Action::Resume => format!("Finish encrypting the TPM state of “{vm}”"),
            Action::Decrypt => format!("Decrypt the TPM state of “{vm}”"),
            Action::ChangePassphrase => format!("New TPM passphrase for “{vm}”"),
            Action::Remember => format!("Start “{vm}” without the passphrase"),
            Action::Forget => format!("Always ask for the passphrase of “{vm}”"),
        }
    }

    fn button(self) -> &'static str {
        match self {
            Action::Start => "Start",
            Action::Encrypt | Action::Resume => "Encrypt",
            Action::Decrypt => "Decrypt",
            Action::ChangePassphrase => "Change",
            Action::Remember => "Remember",
            Action::Forget => "Always ask",
        }
    }

    fn sets_passphrase(self) -> bool {
        matches!(self, Action::Encrypt | Action::ChangePassphrase)
    }
}

/// What the user confirmed, for the job.
pub struct Request {
    pub vm: VmBundle,
    pub action: Action,
    /// Passphrase that opens the state (`None`: the user account does).
    pub current: Option<Passphrase>,
    new: Passphrase,
    os_store: bool,
}

impl Request {
    /// Runs everything but [`Action::Start`]; returns the message for the user.
    pub fn run(&self) -> anyhow::Result<String> {
        let (vm, name) = (&self.vm, &self.vm.config.name);
        let current = self.current.as_ref().map(|p| p.as_str());
        Ok(match self.action {
            Action::Start => anyhow::bail!("starting is not a TPM job"),
            Action::Encrypt | Action::Resume => {
                let passphrase = if self.action == Action::Encrypt { &*self.new } else { current.unwrap_or_default() };
                match tpmkey::encrypt(vm, passphrase, self.os_store)? {
                    None => format!("The TPM state of “{name}” is encrypted"),
                    Some(why) => format!(
                        "The TPM state of “{name}” is encrypted. Every start asks for the passphrase, because {OS_STORE} cannot hold the key: {why}"
                    ),
                }
            }
            Action::Decrypt => {
                tpmkey::decrypt(vm, current)?;
                format!("The TPM state of “{name}” is no longer encrypted")
            }
            Action::ChangePassphrase => {
                tpmkey::change_passphrase(vm, current, &self.new)?;
                format!("“{name}” has a new TPM passphrase")
            }
            Action::Remember => {
                tpmkey::remember(vm, current)?;
                format!("“{name}” starts without the passphrase for {OS_STORE}")
            }
            Action::Forget => {
                tpmkey::forget(vm)?;
                format!("“{name}” asks for the passphrase at every start")
            }
        })
    }

    /// The dialog to show again if `e` says that a (better) passphrase helps.
    pub fn retry(&self, e: &anyhow::Error) -> Option<Box<TpmDialog>> {
        let note = match e.downcast_ref::<UnlockError>()? {
            UnlockError::WrongPassphrase => "Wrong passphrase.".to_string(),
            UnlockError::NeedsPassphrase(why) => why.clone(),
        };
        let mut d = TpmDialog::new(self.vm.clone(), self.action, false);
        d.ask_current = true;
        d.note = note;
        d.new = self.new.clone();
        d.repeat = self.new.clone();
        d.os_store = self.os_store;
        Some(Box::new(d))
    }
}

pub enum Outcome {
    Go(Request),
    Cancel,
}

pub struct TpmDialog {
    vm: VmBundle,
    action: Action,
    /// Ask for the passphrase the state has now.
    ask_current: bool,
    current: Passphrase,
    new: Passphrase,
    repeat: Passphrase,
    os_store: bool,
    note: String,
    /// The first field gets the focus once.
    focused: bool,
}

fn secret_field(ui: &mut egui::Ui, label: &str, value: &mut Passphrase) -> egui::Response {
    ui.label(label);
    let field = ui.add(egui::TextEdit::singleline(&mut **value).password(true).desired_width(f32::INFINITY));
    ui.add_space(6.0);
    field
}

impl TpmDialog {
    /// `portable`: a portable installation does not tie VMs to this computer.
    pub fn new(vm: VmBundle, action: Action, portable: bool) -> Self {
        let os_store = matches!(tpmkey::status(&vm), Ok(Status::Encrypted { os_store: true, .. }));
        TpmDialog {
            ask_current: match action {
                Action::Encrypt | Action::Forget => false,
                Action::Start | Action::Resume | Action::Remember => true,
                // Asked for if the account turns out not to open the state.
                Action::Decrypt | Action::ChangePassphrase => !os_store,
            },
            vm,
            action,
            current: Passphrase::default(),
            new: Passphrase::default(),
            repeat: Passphrase::default(),
            os_store: matches!(action, Action::Encrypt | Action::Resume) && !portable,
            note: String::new(),
            focused: false,
        }
    }

    fn explanation(&self) -> &'static str {
        match self.action {
            Action::Start => "The keys of this VM's TPM are encrypted. Enter the TPM passphrase to start it.",
            Action::Encrypt => {
                "Whoever gets a copy of the VM then cannot read the keys in its TPM (BitLocker, for example) without the \
                 passphrase. Live snapshots, which contain the guest's memory, are encrypted too (this can take a while). \
                 Disks are not, and copies made earlier stay as they are."
            }
            Action::Resume => {
                "Something of this VM is not encrypted yet: a conversion was interrupted, or there are older live snapshots \
                 with guest memory. Enter its TPM passphrase to finish."
            }
            Action::Decrypt => {
                "The TPM state and live snapshots are stored as plain files again: whoever copies the VM also gets the keys \
                 in its TPM and the guest's memory."
            }
            Action::ChangePassphrase => "Copies of the VM made earlier still open with the old passphrase.",
            Action::Remember => {
                "Your user account on this computer then opens the TPM state by itself. The passphrase stays valid; \
                 you need it on other computers and after reinstalling the system."
            }
            Action::Forget => "Your user account no longer opens the TPM state; every start asks for the passphrase.",
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<Outcome> {
        let mut outcome = None;
        let frame = egui::Frame::popup(&ctx.style()).inner_margin(20).corner_radius(12.0);
        let resp = egui::Modal::new(egui::Id::new("tpm")).frame(frame).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.label(RichText::new(self.action.title(&self.vm.config.name)).size(17.0).strong());
            ui.add_space(6.0);
            ui.label(RichText::new(self.explanation()).weak());
            ui.add_space(10.0);
            if !self.note.is_empty() {
                ui.label(RichText::new(&self.note).color(egui::Color32::from_rgb(220, 120, 60)));
                ui.add_space(6.0);
            }
            let mut fields = Vec::new();
            if self.ask_current {
                let label = if self.action == Action::ChangePassphrase { "Current passphrase" } else { "Passphrase" };
                fields.push(secret_field(ui, label, &mut self.current));
            }
            let mut problem = None;
            if self.action.sets_passphrase() {
                fields.push(secret_field(ui, "New passphrase", &mut self.new));
                fields.push(secret_field(ui, "Repeat the passphrase", &mut self.repeat));
                if self.new.chars().count() < MIN_PASSPHRASE {
                    problem = Some(format!("At least {MIN_PASSPHRASE} characters."));
                } else if *self.new != *self.repeat {
                    problem = Some("The passphrases do not match.".into());
                }
                if let Some(p) = problem.as_ref().filter(|_| !self.new.is_empty()) {
                    ui.label(RichText::new(p).weak());
                }
            }
            if self.action == Action::Encrypt {
                ui.label(
                    RichText::new(
                        "Keep the passphrase safe. Without it, a reinstalled system or another computer cannot open the TPM, \
                         and what the guest keeps in it is lost.",
                    )
                    .color(egui::Color32::from_rgb(220, 120, 60)),
                );
                ui.add_space(6.0);
            }
            if matches!(self.action, Action::Encrypt | Action::Resume) {
                ui.checkbox(&mut self.os_store, format!("Start without asking: {OS_STORE} also opens it"));
            }
            if let (false, Some(first)) = (self.focused, fields.first()) {
                first.request_focus();
                self.focused = true;
            }
            let ready = problem.is_none() && (!self.ask_current || !self.current.is_empty());
            let enter = fields.last().is_some_and(|f| f.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(14.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let button = chrome::primary_button(self.action.button()).min_size(egui::vec2(100.0, 30.0));
                if ui.add_enabled(ready, button).clicked() || (enter && ready) {
                    outcome = Some(Outcome::Go(Request {
                        vm: self.vm.clone(),
                        action: self.action,
                        current: self.ask_current.then(|| std::mem::take(&mut self.current)),
                        new: std::mem::take(&mut self.new),
                        os_store: self.os_store,
                    }));
                }
                if ui.add(egui::Button::new("Cancel").min_size(egui::vec2(90.0, 30.0))).clicked() {
                    outcome = Some(Outcome::Cancel);
                }
            });
        });
        if outcome.is_none() && resp.should_close() {
            outcome = Some(Outcome::Cancel);
        }
        outcome
    }

    /// The prompt at a start that needs the passphrase.
    pub fn for_start(vm: VmBundle, e: &anyhow::Error) -> Option<Box<TpmDialog>> {
        Request { vm, action: Action::Start, current: None, new: Passphrase::default(), os_store: false }.retry(e)
    }
}

/// The TPM row of the settings: status and what can be done.
pub fn settings_row(ui: &mut egui::Ui, vm: &VmBundle, editable: bool) -> Option<Action> {
    let status = match status(ui.ctx(), vm) {
        Ok(s) => s,
        Err(e) => {
            ui.label(RichText::new(e).color(egui::Color32::from_rgb(220, 120, 60)));
            return None;
        }
    };
    let actions: &[(&str, Action)] = match status {
        Status::Plain => &[("Encrypt…", Action::Encrypt)],
        Status::Interrupted => &[("Finish encrypting…", Action::Resume), ("Decrypt…", Action::Decrypt)],
        Status::Encrypted { os_store: true, .. } => {
            &[("Passphrase…", Action::ChangePassphrase), ("Always ask…", Action::Forget), ("Decrypt…", Action::Decrypt)]
        }
        Status::Encrypted { .. } => {
            &[("Passphrase…", Action::ChangePassphrase), ("Remember…", Action::Remember), ("Decrypt…", Action::Decrypt)]
        }
    };
    let unfinished = matches!(status, Status::Encrypted { .. }) && plain_memory(ui.ctx(), vm);
    let finish = [("Encrypt live snapshots…", Action::Resume)];
    let mut picked = None;
    ui.horizontal(|ui| {
        ui.label(status.label());
        for (text, action) in finish.iter().filter(|_| unfinished).chain(actions) {
            let b = ui.add_enabled(editable, egui::Button::new(*text));
            if b.on_disabled_hover_text("Shut the VM down first").clicked() {
                picked = Some(*action);
            }
        }
    });
    picked
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_core::{OsType, VmConfig};

    /// One frame of the dialog with `events`.
    fn frame(ctx: &egui::Context, d: &mut TpmDialog, events: Vec<egui::Event>) -> Option<Outcome> {
        let mut outcome = None;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 800.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| outcome = d.show(ctx));
        outcome
    }

    fn key(key: egui::Key) -> Vec<egui::Event> {
        [true, false]
            .map(|pressed| egui::Event::Key { key, physical_key: None, pressed, repeat: false, modifiers: Default::default() })
            .to_vec()
    }

    fn text(s: &str) -> Vec<egui::Event> {
        vec![egui::Event::Text(s.into())]
    }

    fn go(o: Option<Outcome>) -> Request {
        match o {
            Some(Outcome::Go(r)) => r,
            Some(Outcome::Cancel) => panic!("cancelled"),
            None => panic!("not confirmed"),
        }
    }

    /// Encrypt, a start that asks, a wrong passphrase, decrypt: by keyboard.
    #[test]
    fn dialogs_from_encrypting_to_decrypting() {
        let tmp = std::env::temp_dir().join(format!("vc-tpm-dialog-{}", std::process::id()));
        let mut cfg = VmConfig::new("Dialog", OsType::Linux);
        cfg.hardware.tpm = true;
        let vm = VmBundle::create(&tmp, cfg).unwrap();
        let ctx = egui::Context::default();

        // Portable: this account is not offered by default.
        let mut d = TpmDialog::new(vm.clone(), Action::Encrypt, true);
        frame(&ctx, &mut d, vec![]);
        frame(&ctx, &mut d, text("fake-pass-123"));
        // Enter in the first field does not confirm an unrepeated passphrase.
        assert!(frame(&ctx, &mut d, key(egui::Key::Enter)).is_none());
        d.focused = false;
        frame(&ctx, &mut d, vec![]);
        frame(&ctx, &mut d, key(egui::Key::Tab));
        frame(&ctx, &mut d, text("fake-pass-123"));
        let req = go(frame(&ctx, &mut d, key(egui::Key::Enter)));
        assert!(d.new.is_empty() && req.current.is_none());
        assert!(req.run().unwrap().contains("encrypted"));
        assert_eq!(tpmkey::status(&vm).unwrap(), Status::Encrypted { passphrase: true, os_store: false });

        let e = tpmkey::key_for_start(&vm, None).map(|_| ()).unwrap_err();
        let mut d = *TpmDialog::for_start(vm.clone(), &e).expect("asks for the passphrase");
        frame(&ctx, &mut d, vec![]);
        frame(&ctx, &mut d, text("fake-wrong"));
        let req = go(frame(&ctx, &mut d, key(egui::Key::Enter)));
        assert!(req.action == Action::Start);
        let e = tpmkey::key_for_start(&vm, req.current.as_ref().map(|p| p.as_str())).map(|_| ()).unwrap_err();
        assert_eq!(TpmDialog::for_start(vm.clone(), &e).unwrap().note, "Wrong passphrase.");
        assert!(TpmDialog::for_start(vm.clone(), &anyhow::anyhow!("disk missing")).is_none());

        let mut d = TpmDialog::new(vm.clone(), Action::Decrypt, false);
        frame(&ctx, &mut d, vec![]);
        frame(&ctx, &mut d, text("fake-pass-123"));
        go(frame(&ctx, &mut d, key(egui::Key::Enter))).run().unwrap();
        assert_eq!(tpmkey::status(&vm).unwrap(), Status::Plain);

        let mut d = TpmDialog::new(vm, Action::Encrypt, false);
        frame(&ctx, &mut d, vec![]);
        assert!(matches!(frame(&ctx, &mut d, key(egui::Key::Escape)), Some(Outcome::Cancel)));
        std::fs::remove_dir_all(tmp).unwrap();
    }
}
