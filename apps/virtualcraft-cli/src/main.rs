//! `virtualcraft-cli` – manage, run, pack and transport VirtualCraft VMs.

mod console;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use vc_backends::Backends;
use vc_core::package::{self, PackOptions};
use vc_core::units::{format_size, parse_size};
use vc_core::{
    runtime, Accelerator, BackendKind, Disk, DiskFormat, DisplayMode, Firmware, GpuMode, Library,
    NetworkMode, OsType, StartOptions, VmBundle, VmConfig, VmState,
};

#[derive(Parser)]
#[command(name = "virtualcraft-cli", version, about = "VirtualCraft – VM-Verwaltung auf der Kommandozeile")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Zeigt Hypervisor-/Backend-Informationen des Hosts
    Host,
    /// Listet alle VMs der Bibliothek
    List {
        #[arg(long)]
        json: bool,
    },
    /// Erstellt eine neue VM
    Create(CreateArgs),
    /// Zeigt Details einer VM
    Info { vm: String },
    /// Ändert Einstellungen einer (ausgeschalteten) VM
    Set(SetArgs),
    /// Startet eine VM
    Start {
        vm: String,
        /// Eigenes Anzeigefenster öffnen (nur QEMU-Backend)
        #[arg(long)]
        window: bool,
        /// Danach direkt mit der seriellen Konsole verbinden
        #[arg(long, short)]
        console: bool,
    },
    /// Fährt eine VM herunter (mit --force: sofort ausschalten)
    Stop {
        vm: String,
        #[arg(long, short)]
        force: bool,
    },
    Pause { vm: String },
    Resume { vm: String },
    Reset { vm: String },
    /// Verbindet mit der seriellen Konsole (Beenden: Strg+] oder F12)
    Console { vm: String },
    /// Speichert einen Screenshot der Anzeige (.png oder .ppm)
    Screenshot {
        vm: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Zeigt die Logs einer VM
    Log {
        vm: String,
        /// Serielle Ausgabe statt Prozess-Log
        #[arg(long)]
        serial: bool,
    },
    /// Disk-Verwaltung
    #[command(subcommand)]
    Disk(DiskCommand),
    /// Packt eine VM in eine portable .vcraft-Datei
    Pack {
        vm: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// gzip-Kompression (kleiner, langsamer)
        #[arg(long)]
        compress: bool,
    },
    /// Zeigt den Inhalt einer .vcraft-Datei
    Inspect { package: PathBuf },
    /// Importiert eine .vcraft-Datei in die Bibliothek
    Import {
        package: PathBuf,
        /// Zielverzeichnis (Standard: VM-Verzeichnis der Bibliothek)
        #[arg(long)]
        dest: Option<PathBuf>,
        /// VM-ID beibehalten (Standard: neue ID, falls schon vorhanden)
        #[arg(long)]
        keep_id: bool,
    },
    /// Startet eine .vcraft-Datei oder ein .vcvm-Bundle direkt (importiert bei Bedarf)
    Run {
        path: PathBuf,
        #[arg(long, short)]
        console: bool,
    },
    /// Registriert ein vorhandenes VM-Bundle (*.vcvm) in der Bibliothek
    Add { bundle: PathBuf },
    /// Nimmt das Konto in die Gruppe „Hyper-V-Administratoren“ auf (einmalig,
    /// mit Administrator-Abfrage), damit Hyper-V-VMs ohne Abfrage starten
    HypervSetup,
    /// Entfernt eine VM aus der Bibliothek
    Remove {
        vm: String,
        /// Dateien ebenfalls löschen
        #[arg(long)]
        delete_files: bool,
    },
}

#[derive(Args)]
struct CreateArgs {
    name: String,
    #[arg(long, default_value = "linux")]
    os: OsType,
    #[arg(long)]
    cpus: Option<u32>,
    /// Arbeitsspeicher, z.B. 2G oder 512M
    #[arg(long)]
    memory: Option<String>,
    /// Größe einer neuen Disk, z.B. 32G (0 = keine Disk)
    #[arg(long, default_value = "16G")]
    disk_size: String,
    #[arg(long, default_value = "vhdx")]
    disk_format: DiskFormat,
    /// Vorhandenes Disk-Image einbinden statt eine neue Disk zu erstellen
    #[arg(long)]
    attach: Option<PathBuf>,
    /// Eingebundenes Image ins Bundle kopieren (portabel)
    #[arg(long)]
    copy: bool,
    #[arg(long)]
    iso: Option<PathBuf>,
    /// Linux-Kernel für Direktstart (nativer Backend)
    #[arg(long)]
    kernel: Option<PathBuf>,
    #[arg(long)]
    initrd: Option<PathBuf>,
    #[arg(long)]
    cmdline: Option<String>,
    /// Kernel/Initrd ins Bundle kopieren
    #[arg(long)]
    copy_boot: bool,
    #[arg(long)]
    firmware: Option<Firmware>,
    /// Nur serielle Konsole, keine Grafik
    #[arg(long)]
    headless: bool,
    #[arg(long, default_value = "auto")]
    backend: BackendKind,
    /// GPU-Beschleunigung: none oder partition (GPU-P, startet mit Hyper-V)
    #[arg(long)]
    gpu: Option<GpuMode>,
    /// Kein Netzwerk (Standard: NAT mit DHCP, Gast 10.0.2.15)
    #[arg(long)]
    no_network: bool,
    /// Portweiterleitung Host→Gast, z.B. 2222:22 oder udp:5353:53 (mehrfach möglich)
    #[arg(long)]
    forward: Vec<String>,
    /// Zielverzeichnis (Standard: VM-Verzeichnis der Bibliothek)
    #[arg(long)]
    dir: Option<PathBuf>,
}

/// Parses `[tcp:|udp:]HOST:GUEST`.
fn parse_forward(s: &str) -> Result<vc_core::PortForward> {
    let (protocol, rest) = match s.split_once(':') {
        Some((p, rest)) if p.eq_ignore_ascii_case("tcp") || p.eq_ignore_ascii_case("udp") => {
            (p.parse().map_err(anyhow::Error::msg)?, rest)
        }
        _ => (vc_core::Protocol::Tcp, s),
    };
    let (host, guest) = rest.split_once(':').with_context(|| format!("ungültige Weiterleitung „{s}“ (HOST:GAST)"))?;
    Ok(vc_core::PortForward {
        protocol,
        host_port: host.parse().with_context(|| format!("ungültiger Port „{host}“"))?,
        guest_port: guest.parse().with_context(|| format!("ungültiger Port „{guest}“"))?,
    })
}

#[derive(Args)]
struct SetArgs {
    vm: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    cpus: Option<u32>,
    #[arg(long)]
    memory: Option<String>,
    #[arg(long)]
    iso: Option<PathBuf>,
    #[arg(long)]
    no_iso: bool,
    #[arg(long)]
    kernel: Option<PathBuf>,
    #[arg(long)]
    initrd: Option<PathBuf>,
    #[arg(long)]
    cmdline: Option<String>,
    #[arg(long)]
    backend: Option<BackendKind>,
    /// GPU-Beschleunigung: none oder partition (GPU-P, Hyper-V)
    #[arg(long)]
    gpu: Option<GpuMode>,
    #[arg(long)]
    accelerator: Option<Accelerator>,
    #[arg(long)]
    headless: bool,
    #[arg(long)]
    graphical: bool,
    #[arg(long)]
    network: Option<NetworkMode>,
}

#[derive(Subcommand)]
enum DiskCommand {
    /// Erstellt eine neue Disk und hängt sie an
    Add {
        vm: String,
        #[arg(long)]
        size: String,
        #[arg(long, default_value = "vhdx")]
        format: DiskFormat,
    },
    /// Hängt ein vorhandenes Image an
    Attach {
        vm: String,
        image: PathBuf,
        #[arg(long)]
        copy: bool,
        /// Als CD/DVD-Laufwerk anhängen (Standard bei .iso)
        #[arg(long)]
        cdrom: bool,
    },
    /// Hängt eine Disk ab (Datei bleibt erhalten)
    Detach { vm: String, index: usize },
    /// Erstellt ein leeres Image ohne VM
    Create {
        path: PathBuf,
        #[arg(long)]
        size: String,
        #[arg(long)]
        format: Option<DiskFormat>,
    },
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("Fehler: {e:#}");
        std::process::exit(1);
    }
}

fn parse_memory_mib(s: &str) -> Result<u64> {
    let bytes = parse_size(s).map_err(anyhow::Error::msg)?;
    // Plain numbers are interpreted as MiB.
    Ok(if s.trim().chars().all(|c| c.is_ascii_digit()) { bytes } else { bytes >> 20 })
}

fn progress_printer(label: &str) -> impl FnMut(u64, u64) + '_ {
    let mut last = Instant::now();
    move |done, total| {
        if last.elapsed().as_millis() >= 200 || done == total {
            last = Instant::now();
            let pct = if total == 0 { 100.0 } else { done as f64 * 100.0 / total as f64 };
            eprint!("\r{label}: {pct:5.1}% ({} / {})   ", format_size(done), format_size(total));
            let _ = std::io::stderr().flush();
        }
    }
}

fn ensure_stopped(vm: &VmBundle) -> Result<()> {
    if runtime::state(vm).is_active() {
        bail!("„{}“ läuft – bitte zuerst stoppen", vm.config.name);
    }
    Ok(())
}

/// Copies `src` into the bundle's `dir` folder and returns the relative path.
fn copy_into_bundle(bundle: &VmBundle, src: &Path, dir: &str) -> Result<PathBuf> {
    let name = src.file_name().context("ungültiger Dateiname")?;
    let target_dir = bundle.root.join(dir);
    std::fs::create_dir_all(&target_dir)?;
    let target = target_dir.join(name);
    if target.exists() {
        bail!("{} existiert bereits", target.display());
    }
    eprintln!("Kopiere {} …", src.display());
    std::fs::copy(src, &target).with_context(|| format!("{} kopieren", src.display()))?;
    Ok(bundle.relativize(&target))
}

fn absolute(p: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(p)?)
}

fn run(cli: Cli) -> Result<()> {
    let mut lib = Library::open_default()?;
    let backends = Backends::new(&lib);

    match cli.command {
        Command::Host => {
            println!("VirtualCraft {}", vc_core::VERSION);
            println!(
                "Bibliothek: {}{}",
                lib.base_dir().display(),
                if lib.is_portable() { " (portabel)" } else { "" }
            );
            println!("VM-Verzeichnis: {}\n", lib.vm_dir().display());
            for b in backends.all() {
                let info = b.info();
                println!(
                    "[{}] {} {}",
                    if info.ready { "bereit" } else { "nicht verfügbar" },
                    info.name,
                    info.version.unwrap_or_default()
                );
                println!("    {}", info.detail);
                for a in info.accelerators {
                    println!("    {} {}: {}", if a.available { "✔" } else { "✘" }, a.name, a.detail);
                }
            }
        }

        Command::List { json } => {
            let entries = lib.entries();
            if json {
                let list: Vec<_> = entries
                    .iter()
                    .map(|e| match &e.bundle {
                        Ok(b) => serde_json::json!({
                            "name": b.config.name, "id": b.config.id, "path": b.root,
                            "state": runtime::state(b).label(), "os": b.config.os.id(),
                            "cpus": b.config.hardware.cpus, "memory_mib": b.config.hardware.memory_mib,
                        }),
                        Err(err) => serde_json::json!({ "path": e.path, "error": err }),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if entries.is_empty() {
                println!("Keine VMs. Neue VM: virtualcraft-cli create <name> …");
            } else {
                println!("{:<24} {:<14} {:<9} {:>4} {:>8}  {}", "NAME", "STATUS", "OS", "CPU", "RAM", "ID");
                for e in entries {
                    match e.bundle {
                        Ok(b) => println!(
                            "{:<24} {:<14} {:<9} {:>4} {:>8}  {}",
                            b.config.name,
                            runtime::state(&b).label(),
                            b.config.os.id(),
                            b.config.hardware.cpus,
                            format_size(b.config.hardware.memory_mib << 20),
                            &b.config.id.to_string()[..8]
                        ),
                        Err(err) => println!("{:<24} FEHLT          {}", e.path.display(), err),
                    }
                }
            }
        }

        Command::Create(a) => {
            let mut cfg = VmConfig::new(&a.name, a.os);
            if let Some(c) = a.cpus {
                cfg.hardware.cpus = c;
            }
            if let Some(m) = &a.memory {
                cfg.hardware.memory_mib = parse_memory_mib(m)?;
            }
            if let Some(f) = a.firmware {
                cfg.hardware.firmware = f;
            }
            if a.headless {
                cfg.display.mode = DisplayMode::Headless;
            }
            cfg.backend.kind = a.backend;
            if let Some(g) = a.gpu {
                cfg.hardware.gpu = g;
            }
            if a.no_network {
                cfg.network.mode = NetworkMode::None;
            }
            for f in &a.forward {
                cfg.network.forwards.push(parse_forward(f)?);
            }
            cfg.boot.iso = a.iso.as_deref().map(absolute).transpose()?;
            if cfg.boot.iso.is_some() {
                cfg.boot.order = vc_core::BootOrder::CdromFirst;
            }
            cfg.boot.cmdline = a.cmdline.clone().unwrap_or_default();
            let dir = a.dir.clone().unwrap_or_else(|| lib.vm_dir());
            let mut bundle = VmBundle::create(&dir, cfg)?;

            let setup = (|| -> Result<()> {
                for (src, slot) in [(&a.kernel, 0), (&a.initrd, 1)] {
                    if let Some(src) = src {
                        let p = if a.copy_boot { copy_into_bundle(&bundle, src, "boot")? } else { absolute(src)? };
                        if slot == 0 {
                            bundle.config.boot.kernel = Some(p);
                        } else {
                            bundle.config.boot.initrd = Some(p);
                        }
                    }
                }
                let interface = bundle.config.default_disk_interface();
                if let Some(image) = &a.attach {
                    let format = DiskFormat::from_path(image).unwrap_or(DiskFormat::Raw);
                    let file = if a.copy { copy_into_bundle(&bundle, image, "disks")? } else { absolute(image)? };
                    bundle.config.disks.push(Disk { file, format, interface, readonly: false, cdrom: false });
                } else {
                    let size = parse_size(&a.disk_size).map_err(anyhow::Error::msg)?;
                    if size > 0 {
                        let rel = bundle.next_disk_path(a.disk_format);
                        backends.create_disk(&bundle.resolve(&rel), a.disk_format, size)?;
                        bundle.config.disks.push(Disk { file: rel, format: a.disk_format, interface, readonly: false, cdrom: false });
                    }
                }
                bundle.save()?;
                lib.add(&bundle.root)
            })();
            if let Err(e) = setup {
                let _ = std::fs::remove_dir_all(&bundle.root);
                return Err(e);
            }
            println!("VM „{}“ erstellt: {}", bundle.config.name, bundle.root.display());
        }

        Command::Info { vm } => {
            let b = lib.find(&vm)?;
            let c = &b.config;
            println!("Name:        {}", c.name);
            println!("ID:          {}", c.id);
            println!("Bundle:      {}", b.root.display());
            println!("Status:      {}", runtime::state(&b).label());
            if let Some(s) = runtime::summary(&b) {
                println!("Backend:     {} ({}), PID {}", s.backend.label(), s.accelerator, s.pid);
                println!("Konsole:     {}", s.serial);
                if let Some(v) = s.vnc {
                    println!("VNC:         {v}");
                }
            }
            println!("OS:          {}", c.os.label());
            println!("CPUs/RAM:    {} / {}", c.hardware.cpus, format_size(c.hardware.memory_mib << 20));
            println!("Firmware:    {}", c.hardware.firmware.label());
            println!("Anzeige:     {}", c.display.mode.label());
            println!("Backend:     {}", c.backend.kind.label());
            if c.hardware.gpu != GpuMode::None {
                println!("GPU:         {}", c.hardware.gpu.label());
            }
            if let Some(k) = &c.boot.kernel {
                println!("Kernel:      {}", k.display());
            }
            if let Some(i) = &c.boot.initrd {
                println!("Initrd:      {}", i.display());
            }
            if !c.boot.cmdline.is_empty() {
                println!("Cmdline:     {}", c.boot.cmdline);
            }
            if let Some(iso) = &c.boot.iso {
                println!("ISO:         {}", iso.display());
            }
            println!("Netzwerk:    {}", c.network.mode.label());
            for (i, d) in c.disks.iter().enumerate() {
                let size = std::fs::metadata(b.resolve(&d.file)).map(|m| format_size(m.len())).unwrap_or("fehlt".into());
                let kind = if d.cdrom { "CD/DVD" } else { d.interface.id() };
                println!("Disk {i}:      {} ({}, {kind}, {size})", d.file.display(), d.format.id());
            }
            for p in b.validate() {
                println!("Problem:     {p}");
            }
            if let Err(e) = backends.select(&b) {
                println!("Hinweis:     {e:#}");
            }
            for n in backends.notes(&b) {
                println!("Hinweis:     {n}");
            }
        }

        Command::Set(a) => {
            let mut b = lib.find(&a.vm)?;
            ensure_stopped(&b)?;
            let c = &mut b.config;
            if let Some(n) = a.name {
                c.name = n;
            }
            if let Some(v) = a.cpus {
                c.hardware.cpus = v;
            }
            if let Some(m) = &a.memory {
                c.hardware.memory_mib = parse_memory_mib(m)?;
            }
            if let Some(iso) = &a.iso {
                c.boot.iso = Some(absolute(iso)?);
            }
            if a.no_iso {
                c.boot.iso = None;
            }
            if let Some(k) = &a.kernel {
                c.boot.kernel = Some(absolute(k)?);
            }
            if let Some(i) = &a.initrd {
                c.boot.initrd = Some(absolute(i)?);
            }
            if let Some(cl) = a.cmdline {
                c.boot.cmdline = cl;
            }
            if let Some(k) = a.backend {
                c.backend.kind = k;
            }
            if let Some(acc) = a.accelerator {
                c.backend.accelerator = acc;
            }
            if let Some(g) = a.gpu {
                c.hardware.gpu = g;
            }
            if a.headless {
                c.display.mode = DisplayMode::Headless;
            }
            if a.graphical {
                c.display.mode = DisplayMode::Graphical;
            }
            if let Some(n) = a.network {
                c.network.mode = n;
            }
            b.save()?;
            println!("Gespeichert.");
        }

        Command::Start { vm, window, console } => {
            let b = lib.find(&vm)?;
            let kind = backends.start(&b, &StartOptions { window })?;
            println!("„{}“ gestartet ({}).", b.config.name, kind.label());
            if console {
                console::attach(&b)?;
            }
        }

        Command::Stop { vm, force } => {
            let b = lib.find(&vm)?;
            if force {
                runtime::power_off(&b)?;
                println!("Ausgeschaltet.");
            } else {
                runtime::shutdown(&b)?;
                println!("Herunterfahren angefordert (mit --force sofort ausschalten).");
            }
        }
        Command::Pause { vm } => runtime::pause(&lib.find(&vm)?)?,
        Command::Resume { vm } => runtime::resume(&lib.find(&vm)?)?,
        Command::Reset { vm } => runtime::reset(&lib.find(&vm)?)?,
        Command::Console { vm } => console::attach(&lib.find(&vm)?)?,
        Command::Screenshot { vm, output } => {
            runtime::screenshot(&lib.find(&vm)?, &output)?;
            println!("Gespeichert: {}", output.display());
        }
        Command::Log { vm, serial } => {
            let b = lib.find(&vm)?;
            let path = if serial { runtime::serial_log_path(&b) } else { runtime::process_log_path(&b) };
            print!("{}", runtime::tail(&path, 64 * 1024));
        }

        Command::Disk(cmd) => match cmd {
            DiskCommand::Add { vm, size, format } => {
                let mut b = lib.find(&vm)?;
                ensure_stopped(&b)?;
                let rel = b.next_disk_path(format);
                let bytes = parse_size(&size).map_err(anyhow::Error::msg)?;
                backends.create_disk(&b.resolve(&rel), format, bytes)?;
                let interface = b.config.default_disk_interface();
                b.config.disks.push(Disk { file: rel.clone(), format, interface, readonly: false, cdrom: false });
                b.save()?;
                println!("Disk {} ({}) hinzugefügt.", rel.display(), format_size(bytes));
            }
            DiskCommand::Attach { vm, image, copy, cdrom } => {
                let mut b = lib.find(&vm)?;
                ensure_stopped(&b)?;
                let format = DiskFormat::from_path(&image).unwrap_or(DiskFormat::Raw);
                let cdrom = cdrom || image.extension().is_some_and(|e| e.eq_ignore_ascii_case("iso"));
                let file = if copy { copy_into_bundle(&b, &image, "disks")? } else { absolute(&image)? };
                let interface = b.config.default_disk_interface();
                b.config.disks.push(Disk { file, format, interface, readonly: false, cdrom });
                b.save()?;
                println!("{} angehängt.", if cdrom { "CD/DVD-Image" } else { "Image" });
            }
            DiskCommand::Detach { vm, index } => {
                let mut b = lib.find(&vm)?;
                ensure_stopped(&b)?;
                if index >= b.config.disks.len() {
                    bail!("Disk {index} existiert nicht");
                }
                let d = b.config.disks.remove(index);
                b.save()?;
                println!("{} abgehängt (Datei bleibt erhalten).", d.file.display());
            }
            DiskCommand::Create { path, size, format } => {
                let format = format.or_else(|| DiskFormat::from_path(&path)).unwrap_or(DiskFormat::Vhdx);
                let bytes = parse_size(&size).map_err(anyhow::Error::msg)?;
                backends.create_disk(&path, format, bytes)?;
                println!("{} erstellt ({}, {}).", path.display(), format.id(), format_size(bytes));
            }
        },

        Command::Pack { vm, output, compress } => {
            let b = lib.find(&vm)?;
            ensure_stopped(&b)?;
            let output = output.unwrap_or_else(|| {
                PathBuf::from(format!("{}.{}", vc_core::sanitize_file_name(&b.config.name), package::PACKAGE_EXTENSION))
            });
            let mut progress = progress_printer("Packen");
            let m = package::pack(&b, &output, &PackOptions { compress }, &mut progress)?;
            eprintln!();
            println!("Paket erstellt: {} ({} Dateien, {})", output.display(), m.files.len(), format_size(m.total_size));
        }

        Command::Inspect { package: p } => {
            let m = package::inspect(&p)?;
            println!("VM:        {} ({})", m.vm_name, m.vm_id);
            println!("Erstellt:  {} mit {}", m.created.format("%Y-%m-%d %H:%M"), m.creator);
            println!("Format:    {} v{}{}", m.format, m.format_version, if m.compressed { ", gzip" } else { "" });
            println!("Größe:     {}", format_size(m.total_size));
            for f in &m.files {
                println!("  {:>10}  {}", format_size(f.size), f.path);
            }
        }

        Command::Import { package: p, dest, keep_id } => {
            let b = import(&mut lib, &p, dest, keep_id)?;
            println!("Importiert: „{}“ → {}", b.config.name, b.root.display());
        }

        Command::Run { path, console } => {
            let bundle = if path.extension().is_some_and(|e| e == package::PACKAGE_EXTENSION) {
                let m = package::inspect(&path)?;
                match lib.bundles().into_iter().find(|b| b.config.id == m.vm_id) {
                    Some(existing) => {
                        println!("Bereits importiert: {}", existing.root.display());
                        existing
                    }
                    None => import(&mut lib, &path, None, true)?,
                }
            } else {
                let b = VmBundle::open(&path)?;
                lib.add(&b.root)?;
                b
            };
            if runtime::state(&bundle) == VmState::Stopped {
                let kind = backends.start(&bundle, &StartOptions::default())?;
                println!("„{}“ gestartet ({}).", bundle.config.name, kind.label());
            }
            if console {
                console::attach(&bundle)?;
            }
        }

        Command::Add { bundle } => {
            let b = VmBundle::open(&bundle)?;
            lib.add(&b.root)?;
            println!("„{}“ hinzugefügt.", b.config.name);
        }

        Command::HypervSetup => {
            #[cfg(windows)]
            {
                vc_backends::grant_hyperv_access()?;
                println!("Konto ist jetzt in der Gruppe „Hyper-V-Administratoren“.");
                println!("Nach dem nächsten Abmelden/Anmelden starten Hyper-V-VMs ohne Administrator-Abfrage.");
            }
            #[cfg(not(windows))]
            bail!("Hyper-V gibt es nur unter Windows");
        }

        Command::Remove { vm, delete_files } => {
            let b = lib.find(&vm)?;
            ensure_stopped(&b)?;
            lib.remove(&b.root)?;
            if delete_files {
                std::fs::remove_dir_all(&b.root)?;
                println!("„{}“ entfernt und Dateien gelöscht.", b.config.name);
            } else {
                println!("„{}“ aus der Bibliothek entfernt (Dateien bleiben: {}).", b.config.name, b.root.display());
            }
        }
    }
    Ok(())
}

fn import(lib: &mut Library, pkg: &Path, dest: Option<PathBuf>, keep_id: bool) -> Result<VmBundle> {
    let m = package::inspect(pkg)?;
    let new_identity = !keep_id || lib.contains_id(m.vm_id);
    let dest = dest.unwrap_or_else(|| lib.vm_dir());
    let mut progress = progress_printer("Entpacken");
    let result = package::unpack(pkg, &dest, new_identity, &mut progress)?;
    eprintln!();
    lib.add(&result.bundle.root)?;
    Ok(result.bundle)
}
