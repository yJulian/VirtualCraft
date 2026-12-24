//! `virtualcraft-cli tpm …`: encryption of the TPM state, and asking for its
//! passphrase. Passphrases are only read from the terminal (without echo)
//! or from standard input, never from arguments or the environment.

use std::io::{IsTerminal, Write};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use vc_core::tpmkey::{self, Passphrase, Status, UnlockError, OS_STORE};
use vc_core::{Library, VmBundle};

#[derive(Subcommand)]
pub enum TpmCommand {
    /// Shows whether the TPM state is encrypted and what opens it
    Status { vm: String },
    /// Encrypts the TPM state, its snapshot copies and the guest memory in
    /// live snapshots with a passphrase; also finishes an interrupted
    /// conversion
    Encrypt {
        vm: String,
        /// Always ask for the passphrase: do not let this user account open
        /// the state (default in portable mode)
        #[arg(long)]
        no_account: bool,
        /// Read the passphrase from standard input (one line)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Turns the encryption off again: the state and the memory in live
    /// snapshots are plain files afterwards
    Decrypt {
        vm: String,
        /// Read the passphrase from standard input (one line)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Changes the passphrase (the current one is not asked for where this
    /// user account opens the state)
    Passphrase {
        vm: String,
        /// Read from standard input: the current passphrase if it is needed,
        /// then the new one (one line each)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Lets this user account on this computer start the VM without the
    /// passphrase (e.g. after moving the VM here)
    Remember {
        vm: String,
        /// Read the passphrase from standard input (one line)
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Takes this right away again: every start needs the passphrase
    Forget { vm: String },
}

/// Leaves raw mode also on errors.
struct RawMode;

impl RawMode {
    fn enter() -> Result<RawMode> {
        terminal::enable_raw_mode().context("read from the terminal")?;
        Ok(RawMode)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

fn prompt(text: &str) -> Result<Passphrase> {
    eprint!("{text}: ");
    std::io::stderr().flush()?;
    // Reserved, so that no copies stay behind when it grows.
    let mut line = Passphrase::new(String::with_capacity(1024));
    let raw = RawMode::enter()?;
    loop {
        let Event::Key(k) = event::read()? else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL) && !k.modifiers.contains(KeyModifiers::ALT);
        match k.code {
            KeyCode::Enter => break,
            KeyCode::Esc => {
                drop(raw);
                eprintln!();
                bail!("cancelled");
            }
            KeyCode::Char('c' | 'd') if ctrl => {
                drop(raw);
                eprintln!();
                bail!("cancelled");
            }
            KeyCode::Backspace => drop(line.pop()),
            KeyCode::Char(c) if !ctrl => line.push(c),
            _ => {}
        }
    }
    drop(raw);
    eprintln!();
    Ok(line)
}

/// One line from standard input, without the line end (and without the byte
/// order mark some shells put in front).
fn stdin_line() -> Result<Passphrase> {
    let mut line = Passphrase::new(String::with_capacity(1024));
    std::io::stdin().read_line(&mut line).context("read the passphrase from standard input")?;
    let text = line.trim_end_matches(['\r', '\n']);
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.is_empty() {
        bail!("no passphrase on standard input");
    }
    Ok(Passphrase::new(text.to_string()))
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Asks for a secret on the terminal without echo (for the service password); never from a pipe.
pub fn prompt_secret(text: &str) -> Result<Passphrase> {
    if !std::io::stdin().is_terminal() {
        bail!("{text} is needed, but there is no terminal to ask on");
    }
    prompt(text)
}

fn ask(text: &str, stdin: bool) -> Result<Passphrase> {
    if stdin {
        return stdin_line();
    }
    if !std::io::stdin().is_terminal() {
        bail!("{text} needed, but there is no terminal to ask on (use --passphrase-stdin)");
    }
    prompt(text)
}

fn ask_new(stdin: bool) -> Result<Passphrase> {
    let first = ask("New passphrase", stdin)?;
    tpmkey::check_new_passphrase(&first)?;
    if !stdin && *prompt("Repeat the passphrase")? != *first {
        bail!("the passphrases do not match");
    }
    Ok(first)
}

/// Runs `f` without a passphrase and, if it needs one, asks and repeats it
/// (three attempts on a terminal, one from standard input).
pub fn with_passphrase<T>(vm: &VmBundle, stdin: bool, mut f: impl FnMut(Option<&str>) -> Result<T>) -> Result<T> {
    let mut result = f(None);
    for attempt in 1..=3 {
        let Err(e) = &result else { return result };
        match e.downcast_ref::<UnlockError>() {
            Some(UnlockError::NeedsPassphrase(why)) if !why.is_empty() => eprintln!("Note: {why}"),
            Some(UnlockError::WrongPassphrase) => {
                if stdin {
                    return result;
                }
                eprintln!("Wrong passphrase.");
            }
            Some(_) => {}
            None => return result,
        }
        let p = ask(&format!("TPM passphrase of “{}”", vm.config.name), stdin)
            .with_context(|| e.to_string())?;
        result = f(Some(&p));
        if attempt == 3 {
            break;
        }
    }
    result
}

/// What `create` was told about encrypting the TPM state.
pub struct CreateOptions {
    pub encrypt: bool,
    pub decline: bool,
    pub passphrase_stdin: bool,
    pub no_account: bool,
}

/// Whether `create` asks about encryption by itself.
pub fn can_ask() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// The passphrase for a new VM's TPM state, or `None` (plain). Asked before
/// anything is created. Without `--tpm-encrypt` only a Windows VM on a
/// terminal asks (the question can be declined); anything else, scripts
/// included, creates the VM as before.
pub fn for_create(lib: &Library, spec: &vc_backends::ops::CreateSpec, o: &CreateOptions) -> Result<Option<vc_backends::ops::TpmEncryption>> {
    use vc_backends::ops::{tpm_encryption_default, TpmEncryptionDefault as Default};
    let tpm = spec.tpm.unwrap_or_else(|| vc_core::VmConfig::new(&spec.name, spec.os).hardware.tpm);
    // The CLI only knows "Windows": that is the Windows 11 case.
    let offer = tpm_encryption_default(tpm, spec.backend, spec.gpu.unwrap_or_default(), spec.os == vc_core::OsType::Windows);
    if o.encrypt && offer == Default::Unavailable {
        bail!("--tpm-encrypt needs a VM with a TPM on the native backend");
    }
    let terminal = can_ask();
    if o.encrypt && !o.passphrase_stdin && !terminal {
        bail!("--tpm-encrypt needs a terminal to ask for the passphrase (or --tpm-passphrase-stdin)");
    }
    if !o.encrypt {
        if offer != Default::Preselected || o.decline || !terminal {
            return Ok(None);
        }
        eprint!("The TPM state of this Windows VM can be encrypted from the start (it will hold BitLocker keys). Encrypt it? [Y/n] ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).context("read the answer")?;
        if answer.trim().to_lowercase().starts_with('n') {
            return Ok(None);
        }
    }
    if !o.passphrase_stdin {
        eprintln!(
            "The passphrase is needed to use the VM on another computer or after reinstalling the system. Nobody can \
             recover it, and without it and without this user account the TPM's keys (BitLocker, ...) are lost: keep it safe."
        );
    }
    let passphrase = ask_new(o.passphrase_stdin)?;
    Ok(Some(vc_backends::ops::TpmEncryption { passphrase, account_store: !o.no_account && !lib.is_portable() }))
}

pub fn run(lib: &Library, cmd: TpmCommand) -> Result<()> {
    match cmd {
        TpmCommand::Status { vm } => {
            let b = lib.find(&vm)?;
            let state = if b.config.hardware.tpm { "TPM 2.0" } else { "TPM off" };
            println!("“{}”: {state}, {}", b.config.name, tpmkey::status(&b)?.label());
            for plain in tpmkey::plain_machine_states(&b)? {
                println!("Not encrypted, with guest memory: {plain}");
            }
        }
        TpmCommand::Encrypt { vm, no_account, passphrase_stdin } => {
            let b = lib.find(&vm)?;
            let question = match tpmkey::status(&b)? {
                Status::Interrupted => Some("TPM passphrase chosen before the interruption"),
                // For live snapshots from before they were encrypted.
                Status::Encrypted { .. } => Some("TPM passphrase"),
                Status::Plain => {
                    if !passphrase_stdin {
                        eprintln!(
                            "The passphrase is needed to use the VM on another computer or after reinstalling the system. \
                             Without it and without this user account the TPM's keys (BitLocker, ...) are lost: keep it safe."
                        );
                    }
                    None
                }
            };
            let p = match question {
                Some(text) => ask(text, passphrase_stdin)?,
                None => ask_new(passphrase_stdin)?,
            };
            let account = !no_account && !lib.is_portable();
            let failed = tpmkey::encrypt(&b, &p, account)?;
            println!("“{}”: {}.", b.config.name, tpmkey::status(&b)?.label());
            if let Some(why) = failed {
                eprintln!("Note: every start needs the passphrase, {OS_STORE} cannot hold the key: {why}");
            } else if !account && !no_account {
                println!("Portable mode: every start asks for the passphrase (tpm remember binds it to this computer too).");
            }
            for plain in tpmkey::plain_machine_states(&b)? {
                println!("Not encrypted, with guest memory: {plain}");
            }
            println!("Copies of the VM made earlier (packages, backups) still hold the unencrypted state.");
        }
        TpmCommand::Decrypt { vm, passphrase_stdin } => {
            let b = lib.find(&vm)?;
            with_passphrase(&b, passphrase_stdin, |p| tpmkey::decrypt(&b, p))?;
            println!("“{}”: the TPM state is no longer encrypted.", b.config.name);
        }
        TpmCommand::Passphrase { vm, passphrase_stdin } => {
            let b = lib.find(&vm)?;
            let mut old: Option<Passphrase> = None;
            with_passphrase(&b, passphrase_stdin, |p| {
                tpmkey::unlock(&b, p)?;
                old = p.map(|p| Passphrase::new(p.to_string()));
                Ok(())
            })?;
            let new = ask_new(passphrase_stdin)?;
            tpmkey::change_passphrase(&b, old.as_ref().map(|p| p.as_str()), &new)?;
            println!("“{}”: the passphrase was changed. Older copies of the VM still open with the old one.", b.config.name);
        }
        TpmCommand::Remember { vm, passphrase_stdin } => {
            let b = lib.find(&vm)?;
            with_passphrase(&b, passphrase_stdin, |p| tpmkey::remember(&b, p))?;
            println!("“{}” starts without the passphrase for {OS_STORE}.", b.config.name);
        }
        TpmCommand::Forget { vm } => {
            let b = lib.find(&vm)?;
            tpmkey::forget(&b)?;
            println!("“{}” needs the passphrase at every start.", b.config.name);
        }
    }
    Ok(())
}
