//! `virtualcraft-cli` – manage, run, pack and transport VirtualCraft VMs.

mod console;
mod tpm;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use vc_backends::Backends;
use vc_core::package::{self, PackOptions};
use vc_core::snapshot;
use vc_core::units::{format_size, parse_size};
use vc_core::{
    runtime, BackendKind, Disk, DiskFormat, DisplayMode, Firmware, GpuMode, HostShutdown, Library, VideoAdapter,
    NetworkMode, OsType, VmBundle, VmConfig, VmState, CpuModel, CpuPinning,
};

#[derive(Parser)]
#[command(name = "virtualcraft-cli", version, about = "VirtualCraft – VM management on the command line")]
struct Cli {
    /// Use the library in this directory (like the VIRTUALCRAFT_HOME variable)
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum MicAction {
    On,
    Off,
    Status,
}

#[derive(Subcommand)]
enum Command {
    /// Shows hypervisor/backend information of the host
    Host,
    /// Lists all VMs in the library
    List {
        #[arg(long)]
        json: bool,
        /// Only VMs of this group
        #[arg(long)]
        group: Option<String>,
        /// Only VMs with this tag
        #[arg(long)]
        tag: Option<String>,
    },
    /// Manages the groups of the VM list
    #[command(subcommand)]
    Group(GroupCommand),
    /// Starts the VMs marked "Start when I sign in to Windows" (what the
    /// sign-in entry runs; headless, without the GUI)
    Autostart {
        /// Only show what would be started, in order
        #[arg(long)]
        dry_run: bool,
        /// Only bring the Windows sign-in entry in line with the VMs' settings
        #[arg(long)]
        sync: bool,
    },
    /// Creates a new VM
    Create(CreateArgs),
    /// Shows details of a VM
    Info { vm: String },
    /// Changes settings of a (powered-off) VM
    Set(SetArgs),
    /// Starts a VM
    Start {
        vm: String,
        /// Connect to the serial console right afterwards
        #[arg(long, short)]
        console: bool,
        /// Read the passphrase of an encrypted TPM state from standard input
        /// (one line) if it is needed, instead of asking on the terminal
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Shuts a VM down (with --force: power off immediately)
    Stop {
        vm: String,
        #[arg(long, short)]
        force: bool,
    },
    Pause { vm: String },
    Resume { vm: String },
    Reset { vm: String },
    /// Shows the memory balloon of a running VM, or asks its guest to shrink
    /// to a size (e.g. 1G); max gives all memory back to the guest
    Balloon {
        vm: String,
        size: Option<String>,
    },
    /// Shows or sets the host microphone of a running VM: on = the guest gets
    /// the microphone, off = silence and the host device is closed (not saved)
    Mic {
        vm: String,
        /// on, off or status
        #[arg(value_enum, default_value = "status")]
        action: MicAction,
    },
    /// Copies files and folders of this PC into a running guest (same as
    /// dropping them on the display; needs the guest agent / open-vm-tools)
    Drop {
        vm: String,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Connects to the serial console (exit: Ctrl+] or F12)
    Console { vm: String },
    /// Saves a screenshot of the display (.png or .ppm)
    Screenshot {
        vm: String,
        #[arg(short, long)]
        output: PathBuf,
        /// Monitor to capture (1 = the first)
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=4))]
        monitor: u32,
    },
    /// Shows the logs of a VM
    Log {
        vm: String,
        /// Serial output instead of the process log
        #[arg(long)]
        serial: bool,
    },
    /// Disk management
    #[command(subcommand)]
    Disk(DiskCommand),
    /// Snapshots: VHDX disks, UEFI variables and TPM; of a running VM (native
    /// backend) also its memory
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    /// Clones a VM into the library: a full copy, or (--linked) differencing
    /// disks on one of its snapshots. The clone gets a new ID and a fresh TPM.
    Clone {
        vm: String,
        /// Name of the clone
        #[arg(long)]
        name: String,
        /// Linked clone: shares the unchanged disk data with a snapshot of the
        /// source (VHDX disks only; the snapshot cannot be deleted meanwhile)
        #[arg(long)]
        linked: bool,
        /// Snapshot (name or ID) a linked clone builds on (default: takes a
        /// new snapshot of the current state)
        #[arg(long, requires = "linked")]
        snapshot: Option<String>,
        /// Target directory (default: the library's VM directory)
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Packs a VM into a portable .vcraft file
    Pack {
        vm: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// gzip compression (smaller, slower)
        #[arg(long)]
        compress: bool,
    },
    /// Shows the contents of a .vcraft file
    Inspect { package: PathBuf },
    /// Imports a .vcraft file into the library
    Import {
        package: PathBuf,
        /// Target directory (default: the library's VM directory)
        #[arg(long)]
        dest: Option<PathBuf>,
        /// Keep the VM ID (default: new ID if it already exists)
        #[arg(long)]
        keep_id: bool,
    },
    /// Starts a .vcraft file or a .vcvm bundle directly (imports if necessary)
    Run {
        path: PathBuf,
        #[arg(long, short)]
        console: bool,
        /// Read the passphrase of an encrypted TPM state from standard input
        /// (one line) if it is needed, instead of asking on the terminal
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Registers an existing VM bundle (*.vcvm) in the library
    Add { bundle: PathBuf },
    /// Adds the account to the “Hyper-V Administrators” group (one-time,
    /// with an elevation prompt) so Hyper-V VMs start without a prompt
    HypervSetup,
    /// Opens .vcraft packages with the VirtualCraft GUI on double-click (the
    /// GUI also sets this up itself unless another program handles them)
    Associate {
        /// Remove the association instead
        #[arg(long)]
        remove: bool,
    },
    /// Encryption of the TPM state (keys of the guest, e.g. BitLocker's), so
    /// that a copied VM does not give them away
    #[command(subcommand)]
    Tpm(tpm::TpmCommand),
    /// Shows the CA certificate that signs the EK certificates of native
    /// TPMs (for attestation verifiers that should trust them)
    TpmCa,
    /// Catalog of installation images (Fedora, Ubuntu, Debian, ...)
    #[command(subcommand)]
    Iso(IsoCommand),
    /// Official cloud images (Ubuntu, Debian, Fedora, Alpine): download and create VMs with cloud-init
    #[command(subcommand)]
    Cloud(CloudCommand),
    /// Templates and linked clones: mark a stopped VM as a template, create clones that share its disks
    #[command(subcommand)]
    Template(TemplateCommand),
    /// Removes a VM from the library
    Remove {
        vm: String,
        /// Also delete the files
        #[arg(long)]
        delete_files: bool,
    },
}

#[derive(Args)]
struct CreateArgs {
    name: String,
    #[arg(long, default_value = "linux")]
    os: OsType,
    /// vCPUs (1 to 256; more than 255 need x2APIC)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=vc_core::config::MAX_CPUS as i64))]
    cpus: Option<u32>,
    /// CPU model (native backend): host, x86-64-v2, x86-64-v3 or x86-64-v4
    #[arg(long)]
    cpu_model: Option<CpuModel>,
    /// Pin the vCPUs to host logical CPUs (native backend): off, auto or a list such as 0,2,4,6
    #[arg(long)]
    cpu_pinning: Option<CpuPinning>,
    /// Memory, e.g. 2G or 512M
    #[arg(long)]
    memory: Option<String>,
    /// Size of a new disk, e.g. 32G (0 = no disk)
    #[arg(long, default_value = "16G")]
    disk_size: String,
    #[arg(long, default_value = "vhdx")]
    disk_format: DiskFormat,
    /// Attach an existing disk image instead of creating a new disk
    #[arg(long)]
    attach: Option<PathBuf>,
    /// Copy the attached image into the bundle (portable)
    #[arg(long)]
    copy: bool,
    #[arg(long)]
    iso: Option<PathBuf>,
    /// Linux kernel for direct boot (native backend)
    #[arg(long)]
    kernel: Option<PathBuf>,
    #[arg(long)]
    initrd: Option<PathBuf>,
    #[arg(long)]
    cmdline: Option<String>,
    /// Copy kernel/initrd into the bundle
    #[arg(long)]
    copy_boot: bool,
    #[arg(long)]
    firmware: Option<Firmware>,
    /// Serial console only, no graphics
    #[arg(long)]
    headless: bool,
    #[arg(long, default_value = "auto")]
    backend: BackendKind,
    /// GPU acceleration: none or partition (GPU-P, runs on the deprecated Hyper-V backend)
    #[arg(long)]
    gpu: Option<GpuMode>,
    /// Graphics adapter: std or vmware (VMware SVGA, Linux vmwgfx)
    #[arg(long)]
    video: Option<VideoAdapter>,
    /// 3D acceleration on the host GPU (native backend, --video vmware; experimental)
    #[arg(long)]
    accel3d: bool,
    /// Monitors of the VMware SVGA adapter, 1 to 4 (native backend, --video vmware)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=4))]
    monitors: Option<u32>,
    /// TPM 2.0 for the guest (default: on for Windows guests)
    #[arg(long, conflicts_with = "no_tpm")]
    tpm: bool,
    /// No TPM
    #[arg(long)]
    no_tpm: bool,
    /// No network (default: NAT with DHCP, guest 10.0.2.15)
    #[arg(long, conflicts_with = "network")]
    no_network: bool,
    /// Network mode: user (NAT), bridged, internal, host-only or none
    #[arg(long)]
    network: Option<NetworkMode>,
    /// Name of the internal or host-only network (VMs with the same name share it)
    #[arg(long)]
    network_name: Option<String>,
    /// Port forwarding host→guest, e.g. 2222:22 or udp:5353:53 (can be repeated)
    #[arg(long)]
    forward: Vec<String>,
    /// Target directory (default: the library's VM directory)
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
    let (host, guest) = rest.split_once(':').with_context(|| format!("invalid forward “{s}” (HOST:GUEST)"))?;
    Ok(vc_core::PortForward {
        protocol,
        host_port: host.parse().with_context(|| format!("invalid port “{host}”"))?,
        guest_port: guest.parse().with_context(|| format!("invalid port “{guest}”"))?,
    })
}

#[derive(Args)]
struct SetArgs {
    vm: String,
    #[arg(long)]
    name: Option<String>,
    /// vCPUs (1 to 256; more than 255 need x2APIC)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=vc_core::config::MAX_CPUS as i64))]
    cpus: Option<u32>,
    /// CPU model (native backend): host, x86-64-v2, x86-64-v3 or x86-64-v4
    #[arg(long)]
    cpu_model: Option<CpuModel>,
    /// Pin the vCPUs to host logical CPUs (native backend): off, auto or a list such as 0,2,4,6
    #[arg(long)]
    cpu_pinning: Option<CpuPinning>,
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
    /// GPU acceleration: none or partition (GPU-P, deprecated Hyper-V backend)
    #[arg(long)]
    gpu: Option<GpuMode>,
    /// Graphics adapter: std or vmware (VMware SVGA, Linux vmwgfx)
    #[arg(long)]
    video: Option<VideoAdapter>,
    /// 3D acceleration on the host GPU on or off (native backend, VMware SVGA; experimental)
    #[arg(long)]
    accel3d: Option<bool>,
    /// Monitors of the VMware SVGA adapter, 1 to 4 (native backend)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=4))]
    monitors: Option<u32>,
    /// TPM 2.0 on or off
    #[arg(long)]
    tpm: Option<bool>,
    /// Pass the host microphone to the guest (needs the HD Audio device): on or off
    #[arg(long, value_parser = clap::builder::BoolishValueParser::new())]
    audio_input: Option<bool>,
    /// Hyper-V enlightenments on or off (native backend: paravirtual clock, timers, APIC assist; default on for Windows)
    #[arg(long, value_parser = parse_on_off)]
    enlightenments: Option<bool>,
    /// UEFI Secure Boot on or off (native backend; recreates the UEFI variables, boot entries are reset)
    #[arg(long, value_parser = parse_on_off)]
    secure_boot: Option<bool>,
    /// Memory balloon (the guest returns unused memory to the host) on or off
    #[arg(long, value_parser = parse_on_off)]
    balloon: Option<bool>,
    /// Automatic ballooning: shrink/grow the guest memory by itself (needs the balloon)
    #[arg(long, value_parser = parse_on_off)]
    balloon_auto: Option<bool>,
    /// Lower limit of automatic ballooning (e.g. 2G; 0 = a quarter of the RAM, at least 1 GiB)
    #[arg(long)]
    balloon_min: Option<String>,
    #[arg(long)]
    headless: bool,
    #[arg(long)]
    graphical: bool,
    /// Network mode: user (NAT), bridged, internal, host-only or none
    #[arg(long)]
    network: Option<NetworkMode>,
    /// Name of the internal or host-only network (VMs with the same name share it)
    #[arg(long)]
    network_name: Option<String>,
    /// VNC server of the native backend on or off (a password is generated when enabling)
    #[arg(long)]
    vnc: Option<bool>,
    /// VNC listen address: 127.0.0.1 (default) or e.g. 0.0.0.0 (needs a password)
    #[arg(long)]
    vnc_listen: Option<String>,
    /// VNC port (0 = first free port from 5900)
    #[arg(long)]
    vnc_port: Option<u16>,
    /// VNC password (VNC only uses the first 8 characters; empty = none, loopback only)
    #[arg(long)]
    vnc_password: Option<String>,
    /// Group in the VM list (empty: no group); also works while the VM runs
    #[arg(long)]
    group: Option<String>,
    /// Comma separated tags, replacing the current ones (empty: none)
    #[arg(long)]
    tag: Option<String>,
    /// Start the VM when the user signs in to Windows
    #[arg(long)]
    autostart: Option<bool>,
    /// Seconds to wait before this VM is started at sign-in
    #[arg(long)]
    autostart_delay: Option<u32>,
    /// Start order at sign-in (lower first)
    #[arg(long, allow_hyphen_values = true)]
    autostart_order: Option<i32>,
    /// What the VM process does when Windows shuts down: nothing, save or shutdown
    #[arg(long)]
    on_host_shutdown: Option<HostShutdown>,
    /// Automatic snapshot before each start on or off
    #[arg(long)]
    auto_snapshot: Option<bool>,
    /// Automatic snapshot every N hours while running (0: off)
    #[arg(long)]
    auto_snapshot_hours: Option<u32>,
    /// How many automatic snapshots to keep
    #[arg(long)]
    auto_snapshot_keep: Option<u32>,
}

impl SetArgs {
    /// Only labels and policies, nothing that needs a powered-off VM.
    fn only_management(&self) -> bool {
        self.name.is_none()
            && self.cpus.is_none()
            && self.cpu_model.is_none()
            && self.cpu_pinning.is_none()
            && self.memory.is_none()
            && self.iso.is_none()
            && !self.no_iso
            && self.kernel.is_none()
            && self.initrd.is_none()
            && self.cmdline.is_none()
            && self.backend.is_none()
            && self.gpu.is_none()
            && self.video.is_none()
            && self.accel3d.is_none()
            && self.monitors.is_none()
            && self.tpm.is_none()
            && self.audio_input.is_none()
            && self.secure_boot.is_none()
            && self.enlightenments.is_none()
            && self.balloon.is_none()
            && self.balloon_auto.is_none()
            && self.balloon_min.is_none()
            && self.vnc.is_none()
            && self.vnc_listen.is_none()
            && self.vnc_port.is_none()
            && self.vnc_password.is_none()
            && !self.headless
            && !self.graphical
            && self.network.is_none()
            && self.network_name.is_none()
    }
}

#[derive(Subcommand)]
enum GroupCommand {
    /// Lists the groups with their VMs
    List,
    /// Renames a group
    Rename { old: String, new: String },
    /// Deletes a group (its VMs are kept, ungrouped)
    Delete { name: String },
}

#[derive(Subcommand)]
enum IsoCommand {
    /// Lists the catalog and which images are already downloaded
    List,
    /// Downloads an image into <library>/ISOs (resumable, checksum-verified)
    Download {
        /// Catalog id (see `iso list`)
        id: String,
    },
}

#[derive(Subcommand)]
enum TemplateCommand {
    /// Marks a stopped VM as a template (it cannot be started or changed; its disks are write-protected)
    Mark { vm: String },
    /// Turns a template without clones back into a normal VM
    Unmark { vm: String },
    /// Creates a linked clone: differencing disks on the template's disks, with its own ID, MAC address, EFI variables and TPM
    Clone {
        template: String,
        name: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Lists the linked clones of a template
    Clones { template: String },
    /// Turns a linked clone into an independent VM (copies the shared data into its disks)
    Full { vm: String },
    /// Drops the record of a clone that is gone for good (its drive is destroyed, ...). Unreachable clones keep protecting the template until then
    ForgetClone { template: String, clone_id: String },
    /// Rebuilds a lost or damaged template.json from the disks and the clones in the library
    Rescan { template: String },
}

#[derive(Subcommand)]
enum CloudCommand {
    /// Lists the cloud images
    List,
    /// Downloads an image into <library>/CloudImages (resumable, checksum-verified)
    Download { id: String },
    /// Creates a VM from a cloud image: import, grow the disk, attach a cloud-init seed disc
    Create {
        name: String,
        /// Catalog id (see `cloud list`; downloaded if needed) or a qcow2/raw/vhdx file
        #[arg(long)]
        image: String,
        /// Virtual disk size, at least the image's size
        #[arg(long, default_value = "20G")]
        disk_size: String,
        #[arg(long, default_value_t = 2)]
        cpus: u32,
        #[arg(long, default_value = "1G")]
        memory: String,
        /// Account created in the guest
        #[arg(long, default_value = "user")]
        user: String,
        /// Password of the account (visible in the process list; stored only as a SHA-512 hash)
        #[arg(long)]
        password: Option<String>,
        /// Ready-made `$6$` hash instead of --password
        #[arg(long)]
        password_hash: Option<String>,
        /// SSH public key (the line itself or a .pub file); repeatable
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        /// Host name (default: derived from the VM name)
        #[arg(long)]
        hostname: Option<String>,
        /// e.g. de_DE.UTF-8
        #[arg(long)]
        locale: Option<String>,
        /// e.g. Europe/Berlin
        #[arg(long)]
        time_zone: Option<String>,
        /// Forward this host port to the guest's SSH port
        #[arg(long)]
        ssh_port: Option<u16>,
        /// Show a graphical console instead of serial only
        #[arg(long)]
        graphical: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DiskCommand {
    /// Creates a new disk and attaches it
    Add {
        vm: String,
        #[arg(long)]
        size: String,
        #[arg(long, default_value = "vhdx")]
        format: DiskFormat,
    },
    /// Attaches an existing image
    Attach {
        vm: String,
        image: PathBuf,
        #[arg(long)]
        copy: bool,
        /// Attach as a CD/DVD drive (default for .iso)
        #[arg(long)]
        cdrom: bool,
    },
    /// Detaches a disk (the file is kept)
    Detach { vm: String, index: usize },
    /// Creates an empty image without a VM
    Create {
        path: PathBuf,
        #[arg(long)]
        size: String,
        #[arg(long)]
        format: Option<DiskFormat>,
    },
    /// Shows format, sizes and parent of a disk (a VM disk by index, or an image file)
    Info {
        /// VM name/ID or path of an image file
        target: String,
        /// Disk index when `target` is a VM (default: all disks)
        index: Option<usize>,
    },
    /// Grows a disk (VM powered off; shrinking is not supported)
    Resize {
        /// VM name/ID or path of an image file
        target: String,
        /// Disk index when `target` is a VM
        index: Option<usize>,
        /// New size, e.g. 80G
        #[arg(long)]
        size: String,
    },
    /// Rewrites a VHDX without unused and all-zero blocks
    Compact {
        /// VM name/ID or path of an image file
        target: String,
        /// Disk index when `target` is a VM
        index: Option<usize>,
    },
    /// Converts between RAW and VHDX (the old image is kept)
    Convert {
        /// VM name/ID or path of an image file
        target: String,
        /// Disk index when `target` is a VM
        index: Option<usize>,
        /// Target format: vhdx or raw
        #[arg(long)]
        to: DiskFormat,
        /// Output file (image files only; default: same name with the new extension)
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Merges a differencing chain into a standalone dynamic VHDX
    Flatten { source: PathBuf, output: PathBuf },
    /// Imports a qcow2 image as a sparse VHDX or RAW file (backing files, external data and encryption are refused)
    ImportQcow2 {
        source: PathBuf,
        output: PathBuf,
        /// Write a RAW image instead of a VHDX
        #[arg(long)]
        raw: bool,
    },
}

/// What a `disk` tool command works on.
enum DiskTarget {
    Vm(Box<VmBundle>, usize),
    Image(PathBuf),
}

fn disk_target(lib: &Library, target: &str, index: Option<usize>) -> Result<DiskTarget> {
    match index {
        Some(i) => {
            let b = lib.find(target)?;
            ensure_stopped(&b)?;
            Ok(DiskTarget::Vm(Box::new(b), i))
        }
        None if Path::new(target).is_file() => Ok(DiskTarget::Image(PathBuf::from(target))),
        None => bail!("“{target}” is not an image file; for a VM give the disk index too (see `disk info <vm>`)"),
    }
}

fn print_disk_info(label: &str, path: &Path) -> Result<()> {
    let i = vc_disk::tools::info(path)?;
    println!("{label}");
    println!("  File:        {}", path.display());
    println!("  Format:      {}", if i.format == vc_disk::NativeFormat::Vhdx { "VHDX" } else { "RAW" });
    println!("  Virtual:     {}", format_size(i.virtual_size));
    println!("  On host:     {}", format_size(i.file_size));
    if let (Some(b), Some(n)) = (i.block_size, i.allocated_blocks) {
        println!("  Blocks:      {n} allocated ({} each)", format_size(b));
    }
    if let Some(p) = i.parent {
        println!("  Parent:      {}", p.display());
    }
    Ok(())
}

fn disk_tool(lib: &Library, target: &str, index: Option<usize>, op: vc_core::disktools::DiskOp, output: Option<PathBuf>) -> Result<()> {
    use vc_core::disktools::DiskOp;
    let mut progress = progress_printer("Working");
    match disk_target(lib, target, index)? {
        DiskTarget::Vm(mut b, i) => {
            let msg = vc_core::disktools::run(&mut b, i, &op, &mut progress)?;
            println!("{msg}");
        }
        DiskTarget::Image(path) => match op {
            DiskOp::Resize { new_bytes } => {
                let size = vc_disk::tools::resize(&path, new_bytes)?;
                println!("{} is now {}.", path.display(), format_size(size));
            }
            DiskOp::Compact => {
                let r = vc_disk::tools::compact(&path, &mut progress)?;
                println!("{}: {} to {}", path.display(), format_size(r.before), format_size(r.after));
            }
            DiskOp::Convert { to } => {
                let out = output.unwrap_or_else(|| path.with_extension(to.extension()));
                match to {
                    DiskFormat::Vhdx => vc_disk::tools::raw_to_vhdx(&path, &out, &mut progress)?,
                    DiskFormat::Raw => vc_disk::tools::vhdx_to_raw(&path, &out, &mut progress)?,
                    other => bail!("Conversion to {} is not supported", other.label()),
                }
                println!("{} written.", out.display());
            }
        },
    }
    Ok(())
}

#[derive(Subcommand)]
enum SnapshotCommand {
    /// Lists the snapshots of a VM as a tree
    List { vm: String },
    /// Takes a snapshot of the current state
    Create {
        vm: String,
        /// Name of the snapshot (default: date and time)
        name: Option<String>,
    },
    /// Returns to a snapshot (the current state is discarded)
    Restore { vm: String, snapshot: String },
    /// Deletes a snapshot (its data is merged into the states built on it)
    Delete { vm: String, snapshot: String },
    /// Deletes the automatic snapshots beyond the VM's "keep" setting (done at
    /// each start anyway; the VM must be stopped)
    Prune { vm: String },
}

/// "on"/"off" (also true/false, yes/no, 1/0) for switches.
/// CPU pinning must fit the vCPUs and this host; a CPU model this host
/// lacks is only a warning (the VM may move to another host).
fn check_cpu_settings(cfg: &VmConfig) -> Result<()> {
    if let Err(e) = cfg.hardware.cpu_pinning.validate(cfg.hardware.cpus, vc_backends::host_cpu_count()) {
        bail!("CPU pinning: {e}");
    }
    if let Ok(models) = vc_backends::cpu_models() {
        if let Some((_, missing)) = models.iter().find(|(m, missing)| *m == cfg.hardware.cpu_model && !missing.is_empty()) {
            eprintln!(
                "warning: this host cannot run CPU model {} (lacks {})",
                cfg.hardware.cpu_model.id(),
                missing.join(", ")
            );
        }
    }
    Ok(())
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err(format!("expected on or off, got \"{s}\"")),
    }
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

/// `Group [tag, tag]` for the list and `info`.
fn group_and_tags(c: &VmConfig) -> String {
    let group = c.group.clone().unwrap_or_default();
    match (group.is_empty(), c.tags.is_empty()) {
        (_, true) => group,
        (true, false) => format!("[{}]", c.tags.join(", ")),
        (false, false) => format!("{group} [{}]", c.tags.join(", ")),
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

/// The Hyper-V backend is deprecated and only runs VMs with GPU partitioning.
fn warn_hyperv_deprecated(c: &VmConfig) {
    if c.backend.kind == BackendKind::HyperV {
        if c.hardware.gpu == GpuMode::Partition {
            eprintln!("Note: the Hyper-V backend is deprecated; --gpu partition alone selects it (--backend auto)");
        } else {
            eprintln!("Warning: {}", vc_backends::HYPERV_DEPRECATED);
        }
    }
}

fn ensure_stopped(vm: &VmBundle) -> Result<()> {
    if runtime::state(vm).is_active() {
        bail!("“{}” is running – stop it first", vm.config.name);
    }
    Ok(())
}

fn encrypted_tpm(vm: &VmBundle) -> bool {
    matches!(vc_core::tpmkey::status(vm), Ok(vc_core::tpmkey::Status::Encrypted { .. }))
}

/// Copies `src` into the bundle's `dir` folder and returns the relative path.
fn copy_into_bundle(bundle: &VmBundle, src: &Path, dir: &str) -> Result<PathBuf> {
    let name = src.file_name().context("invalid file name")?;
    let target_dir = bundle.root.join(dir);
    std::fs::create_dir_all(&target_dir)?;
    let target = target_dir.join(name);
    if target.exists() {
        bail!("{} already exists", target.display());
    }
    eprintln!("Copying {} …", src.display());
    std::fs::copy(src, &target).with_context(|| format!("copy {}", src.display()))?;
    Ok(bundle.relativize(&target))
}

fn absolute(p: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(p)?)
}

fn run(cli: Cli) -> Result<()> {
    if let Some(home) = &cli.home {
        // Before anything reads the library location (and for child processes).
        std::env::set_var("VIRTUALCRAFT_HOME", absolute(home)?);
    }
    let mut lib = Library::open_default()?;
    let backends = Backends::new();

    match cli.command {
        Command::Host => {
            println!("VirtualCraft {}", vc_core::VERSION);
            println!(
                "Library: {}{}",
                lib.base_dir().display(),
                if lib.is_portable() { " (portable)" } else { "" }
            );
            println!("VM directory: {}\n", lib.vm_dir().display());
            for b in backends.all() {
                let info = b.info();
                println!(
                    "[{}] {} {}",
                    if info.ready { "ready" } else { "unavailable" },
                    info.name,
                    info.version.unwrap_or_default()
                );
                println!("    {}", info.detail);
                for a in info.accelerators {
                    println!("    {} {}: {}", if a.available { "✔" } else { "✘" }, a.name, a.detail);
                }
            }
            println!("\nHost logical CPUs: {}", vc_backends::host_cpu_count());
            match vc_backends::cpu_models() {
                Ok(models) => {
                    println!("CPU models (native backend):");
                    for (m, missing) in models {
                        if missing.is_empty() {
                            println!("    ✔ {:10} {}", m.id(), m.label());
                        } else {
                            println!("    ✘ {:10} lacks {}", m.id(), missing.join(", "));
                        }
                    }
                }
                Err(e) => println!("CPU models: unknown ({e})"),
            }
        }

        Command::List { json, group, tag } => {
            let filtered = group.is_some() || tag.is_some();
            let entries: Vec<_> = lib
                .entries()
                .into_iter()
                .filter(|e| match &e.bundle {
                    Ok(b) => {
                        let c = &b.config;
                        group.as_deref().map_or(true, |g| c.group.as_deref().unwrap_or("").eq_ignore_ascii_case(g.trim()))
                            && tag.as_deref().map_or(true, |t| c.tags.iter().any(|x| x.eq_ignore_ascii_case(t.trim())))
                    }
                    Err(_) => !filtered,
                })
                .collect();
            if json {
                let list: Vec<_> = entries
                    .iter()
                    .map(|e| match &e.bundle {
                        Ok(b) => serde_json::json!({
                            "name": b.config.name, "id": b.config.id, "path": b.root,
                            "state": runtime::state(b).label(), "os": b.config.os.id(),
                            "cpus": b.config.hardware.cpus, "memory_mib": b.config.hardware.memory_mib,
                            "group": b.config.group, "tags": b.config.tags,
                        }),
                        Err(err) => serde_json::json!({ "path": e.path, "error": err }),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if entries.is_empty() {
                if filtered {
                    println!("No VM matches.");
                } else {
                    println!("No VMs. New VM: virtualcraft-cli create <name> …");
                }
            } else {
                println!("{:<24} {:<14} {:<9} {:>4} {:>8}  {:<8}  {}", "NAME", "STATUS", "OS", "CPU", "RAM", "ID", "GROUP / TAGS");
                for e in entries {
                    match e.bundle {
                        Ok(b) => println!(
                            "{:<24} {:<14} {:<9} {:>4} {:>8}  {:<8}  {}",
                            b.config.name,
                            runtime::state(&b).label(),
                            b.config.os.id(),
                            b.config.hardware.cpus,
                            format_size(b.config.hardware.memory_mib << 20),
                            &b.config.id.to_string()[..8],
                            group_and_tags(&b.config)
                        ),
                        Err(err) => println!("{:<24} MISSING        {}", e.path.display(), err),
                    }
                }
            }
        }

        Command::Group(cmd) => match cmd {
            GroupCommand::List => {
                let bundles = lib.bundles();
                let groups = lib.groups();
                for g in &groups {
                    println!("{g}");
                    for b in bundles.iter().filter(|b| b.config.group.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(g))) {
                        println!("    {}", b.config.name);
                    }
                }
                let loose: Vec<_> = bundles.iter().filter(|b| b.config.group.is_none()).collect();
                if !loose.is_empty() {
                    println!("(no group)");
                    for b in loose {
                        println!("    {}", b.config.name);
                    }
                }
            }
            GroupCommand::Rename { old, new } => {
                lib.rename_group(&old, &new)?;
                println!("Group “{old}” is now “{}”.", new.trim());
            }
            GroupCommand::Delete { name } => {
                lib.delete_group(&name)?;
                println!("Group “{name}” deleted; its VMs are kept.");
            }
        },

        Command::Autostart { dry_run, sync } => {
            if sync {
                let on = vc_core::autostart::sync(&lib)?;
                println!("{}", if on { "Sign-in entry is set." } else { "No VM starts at sign-in; the sign-in entry is removed." });
                return Ok(());
            }
            let plan = vc_core::autostart::plan(lib.bundles());
            if plan.is_empty() {
                println!("No VM is set to start when you sign in (virtualcraft-cli set <vm> --autostart true).");
            }
            for b in plan {
                let s = &b.config.startup;
                if dry_run {
                    println!("{:>4}  {}  (after {} s)", s.order, b.config.name, s.delay_secs);
                    continue;
                }
                if s.delay_secs > 0 {
                    std::thread::sleep(std::time::Duration::from_secs(u64::from(s.delay_secs)));
                }
                if runtime::state(&b).is_active() {
                    println!("“{}” is already running.", b.config.name);
                    continue;
                }
                // One VM failing must not keep the others from starting.
                match backends.start_noted(&b, None) {
                    Ok((kind, warning)) => {
                        println!("“{}” started ({}).", b.config.name, kind.label());
                        if let Some(w) = warning {
                            eprintln!("{w}");
                        }
                    }
                    Err(e) => eprintln!("“{}” could not be started: {e:#}", b.config.name),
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
            warn_hyperv_deprecated(&cfg);
            if let Some(m) = a.cpu_model {
                cfg.hardware.cpu_model = m;
            }
            if let Some(p) = &a.cpu_pinning {
                cfg.hardware.cpu_pinning = p.clone();
            }
            check_cpu_settings(&cfg)?;
            if let Some(v) = a.video {
                cfg.display.adapter = v;
            }
            cfg.display.accel3d = a.accel3d;
            if let Some(n) = a.monitors {
                cfg.display.monitors = n;
            }
            if a.tpm || a.no_tpm {
                cfg.hardware.tpm = a.tpm;
            }
            if a.no_network {
                cfg.network.mode = NetworkMode::None;
            }
            if let Some(n) = a.network {
                cfg.network.mode = n;
            }
            if let Some(name) = &a.network_name {
                cfg.network.name = Some(name.trim().to_string());
            }
            if let Some(problem) = cfg.network.name_problem() {
                bail!("{problem} (--network-name)");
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
            println!("VM “{}” created: {}", bundle.config.name, bundle.root.display());
        }

        Command::Info { vm } => {
            let b = lib.find(&vm)?;
            let c = &b.config;
            println!("Name:        {}", c.name);
            println!("ID:          {}", c.id);
            println!("Bundle:      {}", b.root.display());
            println!("Status:      {}", runtime::state(&b).label());
            if c.template {
                println!("Template:    yes ({} linked clone(s))", vc_core::template::clones(&b).map_or_else(|e| format!("list unavailable: {e}"), |c| c.len().to_string()));
            }
            if let Some(l) = &c.linked_base {
                println!("Linked to:   template “{}” ({})", l.template_name, l.template_root.display());
            }
            if let Some(s) = runtime::summary(&b) {
                println!("Backend:     {} ({}), PID {}", s.backend.label(), s.accelerator, s.pid);
                println!("Console:     {}", s.serial);
                if let Some(v) = s.vnc {
                    println!("VNC:         {v}");
                }
            }
            println!("OS:          {}", c.os.label());
            println!("CPUs/RAM:    {} / {}", c.hardware.cpus, format_size(c.hardware.memory_mib << 20));
            println!("CPU model:   {}", c.hardware.cpu_model.id());
            if !c.hardware.cpu_pinning.is_off() {
                println!("CPU pinning: {}", c.hardware.cpu_pinning);
            }
            println!("Firmware:    {}", c.hardware.firmware.label());
            let accel = if c.display.accel3d { ", 3D" } else { "" };
            let n = c.display.effective_monitors();
            let monitors = if n > 1 { format!(", {n} monitors") } else { String::new() };
            println!("Display:     {} ({}{accel}{monitors})", c.display.mode.label(), c.display.adapter.label());
            println!("Backend:     {}", c.backend.kind.label());
            if c.hardware.gpu != GpuMode::None {
                println!("GPU:         {}", c.hardware.gpu.label());
            }
            let tpm_state = vc_core::tpmkey::status(&b);
            let tpm_state = tpm_state.map_or_else(|e| format!("{e:#}"), |s| s.label());
            println!("TPM:         {}", if c.hardware.tpm { format!("TPM 2.0, {tpm_state}") } else { "off".into() });
            println!("Secure Boot: {}", if c.hardware.secure_boot { "on" } else { "off" });
            println!("Hyper-V PV:  {}", if c.hardware.enlightenments { "enlightenments on" } else { "off" });
            if c.hardware.audio {
                println!("Sound:       HD Audio{}", if c.hardware.audio_input { " (microphone on)" } else { "" });
            }
            if c.vnc.enabled {
                let port = if c.vnc.port == 0 { "auto".to_string() } else { c.vnc.port.to_string() };
                let pw = if c.vnc.password.is_empty() { "no password".to_string() } else { format!("password {}", c.vnc.password) };
                println!("VNC server:  {}:{port}, {pw}", c.vnc.listen_addr());
            }
            println!("Balloon:     {}", match (c.hardware.balloon, c.hardware.free_page_reporting) {
                (false, _) => "off",
                (true, true) => "on, free page reporting",
                (true, false) => "on",
            });
            if c.hardware.balloon_auto {
                let min = match c.hardware.balloon_min_mib {
                    0 => "a quarter of the RAM, at least 1 GiB".to_string(),
                    m => format_size((m as u64) << 20),
                };
                println!("Auto balloon: on, minimum {min}");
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
            match (c.network.mode, c.network.name.as_deref()) {
                (NetworkMode::HostOnly, Some(name)) => {
                    let s = vc_core::Network::host_only_subnet(name);
                    println!("Network:     {} \"{name}\" ({}.{}.{}.0/24, host .1)", c.network.mode.label(), s[0], s[1], s[2]);
                }
                (NetworkMode::Internal, Some(name)) => println!("Network:     {} \"{name}\"", c.network.mode.label()),
                (mode, _) => println!("Network:     {}", mode.label()),
            }
            if c.group.is_some() || !c.tags.is_empty() {
                println!("Group/tags:  {}", group_and_tags(c));
            }
            if c.startup.autostart {
                println!("Autostart:   at sign-in, order {}, after {} s", c.startup.order, c.startup.delay_secs);
            }
            if c.startup.on_host_shutdown != HostShutdown::Nothing {
                println!("Host stops:  {}", c.startup.on_host_shutdown.label());
            }
            if c.auto_snapshot.is_enabled() {
                let a = &c.auto_snapshot;
                let every = if a.interval_hours > 0 { format!(", every {} h while running", a.interval_hours) } else { String::new() };
                let start = if a.before_start { "before each start" } else { "no snapshot at start" };
                println!("Auto snap:   {start}{every}, keep {}", a.keep);
            }
            for (i, d) in c.disks.iter().enumerate() {
                let size = std::fs::metadata(b.resolve(&d.file)).map(|m| format_size(m.len())).unwrap_or("missing".into());
                let kind = if d.cdrom { "CD/DVD" } else { d.interface.id() };
                println!("Disk {i}:      {} ({}, {kind}, {size})", d.file.display(), d.format.id());
            }
            for p in b.validate() {
                println!("Problem:     {p}");
            }
            if let Err(e) = backends.select(&b) {
                println!("Note:        {e:#}");
            }
            for n in backends.notes(&b) {
                println!("Note:        {n}");
            }
        }

        Command::Set(a) => {
            let mut b = lib.find(&a.vm)?;
            if !a.only_management() {
                ensure_stopped(&b)?;
            }
            let c = &mut b.config;
            if let Some(g) = &a.group {
                let g = g.trim();
                let known = lib.groups();
                // Keeps the spelling of an existing group; a new one is added to the list.
                c.group = (!g.is_empty()).then(|| known.iter().find(|k| k.eq_ignore_ascii_case(g)).cloned().unwrap_or_else(|| g.to_string()));
            }
            if let Some(t) = &a.tag {
                c.tags = vc_core::parse_tags(t);
            }
            if let Some(v) = a.autostart {
                c.startup.autostart = v;
            }
            if let Some(v) = a.autostart_delay {
                c.startup.delay_secs = v;
            }
            if let Some(v) = a.autostart_order {
                c.startup.order = v;
            }
            if let Some(v) = a.on_host_shutdown {
                c.startup.on_host_shutdown = v;
            }
            if let Some(v) = a.auto_snapshot {
                c.auto_snapshot.before_start = v;
            }
            if let Some(v) = a.auto_snapshot_hours {
                c.auto_snapshot.interval_hours = v;
            }
            if let Some(v) = a.auto_snapshot_keep {
                c.auto_snapshot.keep = v;
            }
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
            if let Some(g) = a.gpu {
                c.hardware.gpu = g;
            }
            if a.backend.is_some() || a.gpu.is_some() {
                warn_hyperv_deprecated(c);
            }
            if let Some(v) = a.video {
                c.display.adapter = v;
            }
            if let Some(on) = a.accel3d {
                c.display.accel3d = on;
            }
            if let Some(n) = a.monitors {
                c.display.monitors = n;
            }
            if let Some(t) = a.tpm {
                c.hardware.tpm = t;
            }
            if let Some(on) = a.audio_input {
                c.hardware.audio_input = on;
            }
            if let Some(on) = a.enlightenments {
                c.hardware.enlightenments = on;
            }
            if let Some(m) = a.cpu_model {
                c.hardware.cpu_model = m;
            }
            if let Some(p) = &a.cpu_pinning {
                c.hardware.cpu_pinning = p.clone();
            }
            if a.cpu_model.is_some() || a.cpu_pinning.is_some() || a.cpus.is_some() {
                check_cpu_settings(c)?;
            }
            if let Some(on) = a.secure_boot {
                c.hardware.secure_boot = on;
                if on && c.hardware.firmware != Firmware::Uefi {
                    bail!("Secure Boot needs UEFI firmware");
                }
                if on && c.hardware.firmware == Firmware::Uefi {
                    eprintln!("note: the UEFI variables are recreated at the next start (boot entries reset)");
                }
            }
            if let Some(on) = a.balloon {
                c.hardware.balloon = on;
            }
            if let Some(on) = a.balloon_auto {
                c.hardware.balloon_auto = on;
            }
            if let Some(m) = &a.balloon_min {
                c.hardware.balloon_min_mib = parse_memory_mib(m)?.try_into().context("balloon minimum too large")?;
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
            if let Some(name) = a.network_name {
                c.network.name = Some(name.trim().to_string()).filter(|n| !n.is_empty());
            }
            if let Some(problem) = c.network.name_problem() {
                bail!("{problem} (--network-name)");
            }
            if let Some(on) = a.vnc {
                c.vnc.enabled = on;
            }
            if let Some(l) = a.vnc_listen {
                c.vnc.listen = if l == "127.0.0.1" { String::new() } else { l };
            }
            if let Some(p) = a.vnc_port {
                c.vnc.port = p;
            }
            if let Some(p) = &a.vnc_password {
                c.vnc.password = p.clone();
            }
            if c.vnc.enabled && c.vnc.password.is_empty() && a.vnc_password.is_none() {
                c.vnc.password = vc_core::Vnc::generate_password();
                println!("VNC password: {}", c.vnc.password);
            }
            if let Some(problem) = c.vnc.problem() {
                bail!("{problem}");
            }
            b.save()?;
            if let Some(g) = &b.config.group {
                lib.add_group(g)?;
            }
            println!("Saved.");
            if a.autostart.is_some() {
                if let Err(e) = vc_core::autostart::sync(&lib) {
                    eprintln!("Warning: the Windows sign-in entry could not be updated: {e:#}");
                }
            }
        }

        Command::Start { vm, console, passphrase_stdin } => {
            let b = lib.find(&vm)?;
            let (kind, warning) = tpm::with_passphrase(&b, passphrase_stdin, |p| backends.start_noted(&b, p))?;
            if let Some(w) = warning {
                eprintln!("{w}");
            }
            println!("“{}” started ({}).", b.config.name, kind.label());
            if let Some(v) = runtime::summary(&b).and_then(|s| s.vnc) {
                println!("VNC: {v}");
            }
            if console {
                console::attach(&b)?;
            }
        }

        Command::Stop { vm, force } => {
            let b = lib.find(&vm)?;
            if force {
                runtime::power_off(&b)?;
                println!("Powered off.");
            } else {
                runtime::shutdown(&b)?;
                println!("Shutdown requested (use --force to power off immediately).");
            }
        }
        Command::Pause { vm } => runtime::pause(&lib.find(&vm)?)?,
        Command::Resume { vm } => runtime::resume(&lib.find(&vm)?)?,
        Command::Reset { vm } => runtime::reset(&lib.find(&vm)?)?,
        Command::Balloon { vm, size } => {
            let b = lib.find(&vm)?;
            if let Some(size) = size {
                let bytes = if size.eq_ignore_ascii_case("max") {
                    b.config.hardware.memory_mib << 20
                } else {
                    parse_size(&size).map_err(anyhow::Error::msg)?
                };
                runtime::set_balloon(&b, bytes)?;
            }
            let info = runtime::balloon_info(&b)?;
            println!("Assigned:    {}", format_size(b.config.hardware.memory_mib << 20));
            println!("Target:      {}", format_size(info.target_bytes));
            println!("Guest has:   {}  (the guest follows the target within a few seconds)", format_size(info.actual_bytes));
            println!("Given back:  {}  (total released to Windows)", format_size(info.released_bytes));
            match info.guest_used() {
                Some(used) => println!("Guest uses:  {} of {}", format_size(used), format_size(info.mem_total.unwrap_or_default())),
                None => println!("Guest uses:  unknown (no statistics from the guest driver yet)"),
            }
        }
        Command::Mic { vm, action } => {
            let b = lib.find(&vm)?;
            let muted = match action {
                MicAction::On => Some(false),
                MicAction::Off => Some(true),
                MicAction::Status => None,
            };
            let s = runtime::mic_state(&b, muted)?;
            if !s.available {
                bail!("“{}” has no microphone input (enable it in the VM settings and restart)", b.config.name);
            }
            println!("Microphone:  {}", if s.muted { "off (muted: the guest gets silence, the host device is closed)" } else { "on" });
            println!("Guest:       {}", if s.recording { "is recording" } else { "is not recording" });
            println!("Host device: {}", if s.host_in_use() { "in use" } else { "closed" });
        }
        Command::Drop { vm, paths } => {
            let b = lib.find(&vm)?;
            for p in &paths {
                if !p.exists() {
                    bail!("{} does not exist", p.display());
                }
            }
            let mut link = runtime::DropLink::open(&b)?;
            let mut status = link.drop_files(&paths).map_err(|e| anyhow::anyhow!("Dropping into the VM failed: {e:#}"))?;
            let mut last = 0usize;
            while status.running() {
                let text = status.progress_text();
                eprint!("\r{text}{}", " ".repeat(last.saturating_sub(text.chars().count())));
                last = text.chars().count();
                std::io::stderr().flush().ok();
                std::thread::sleep(std::time::Duration::from_millis(250));
                status = link.status()?;
            }
            if last > 0 {
                eprint!("\r{}\r", " ".repeat(last));
            }
            match status.outcome() {
                Ok(note) => println!("{note}"),
                Err(e) => bail!("Dropping into the VM failed: {e}"),
            }
        }
        Command::Console { vm } => console::attach(&lib.find(&vm)?)?,
        Command::Screenshot { vm, output, monitor } => {
            runtime::screenshot_screen(&lib.find(&vm)?, monitor as usize - 1, &output)?;
            println!("Saved: {}", output.display());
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
                println!("Disk {} ({}) added.", rel.display(), format_size(bytes));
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
                println!("{} attached.", if cdrom { "CD/DVD image" } else { "Image" });
            }
            DiskCommand::Detach { vm, index } => {
                let mut b = lib.find(&vm)?;
                ensure_stopped(&b)?;
                if index >= b.config.disks.len() {
                    bail!("Disk {index} does not exist");
                }
                let d = b.config.disks.remove(index);
                b.save()?;
                println!("{} detached (file kept).", d.file.display());
            }
            DiskCommand::Create { path, size, format } => {
                let format = format.or_else(|| DiskFormat::from_path(&path)).unwrap_or(DiskFormat::Vhdx);
                let bytes = parse_size(&size).map_err(anyhow::Error::msg)?;
                backends.create_disk(&path, format, bytes)?;
                println!("{} created ({}, {}).", path.display(), format.id(), format_size(bytes));
            }
            DiskCommand::Info { target, index } => match (Path::new(&target).is_file() && index.is_none(), index) {
                (true, _) => print_disk_info(&target, Path::new(&target))?,
                (false, i) => {
                    let b = lib.find(&target)?;
                    for (n, d) in b.config.disks.iter().enumerate().filter(|(n, _)| i.is_none_or(|i| i == *n)) {
                        let label = format!("Disk {n} ({}, {})", d.interface.id(), if d.cdrom { "CD/DVD" } else { d.format.id() });
                        let path = b.resolve(&d.file);
                        if !d.cdrom && path.is_file() && matches!(d.format, DiskFormat::Vhdx | DiskFormat::Raw) {
                            print_disk_info(&label, &path)?;
                            if let Some(why) = vc_core::disktools::blocker(&b, n)? {
                                println!("  Tools:       unavailable ({why})");
                            }
                        } else {
                            println!("{label}\n  File:        {}", path.display());
                        }
                    }
                }
            },
            DiskCommand::Resize { target, index, size } => {
                let new_bytes = parse_size(&size).map_err(anyhow::Error::msg)?;
                disk_tool(&lib, &target, index, vc_core::disktools::DiskOp::Resize { new_bytes }, None)?
            }
            DiskCommand::Compact { target, index } => disk_tool(&lib, &target, index, vc_core::disktools::DiskOp::Compact, None)?,
            DiskCommand::Convert { target, index, to, output } => {
                disk_tool(&lib, &target, index, vc_core::disktools::DiskOp::Convert { to }, output)?
            }
            DiskCommand::ImportQcow2 { source, output, raw } => {
                let target = if raw { vc_disk::tools::ImportTarget::Raw } else { vc_disk::tools::ImportTarget::Vhdx };
                vc_disk::tools::import_qcow2(&source, &output, target, &mut progress_printer("Importing"))?;
                eprintln!();
                println!("{} written.", output.display());
            }
            DiskCommand::Flatten { source, output } => {
                vc_disk::tools::flatten(&source, &output, &mut progress_printer("Flattening"))?;
                eprintln!();
                println!("{} written.", output.display());
            }
        },

        Command::Snapshot(cmd) => match cmd {
            SnapshotCommand::List { vm } => {
                let b = lib.find(&vm)?;
                let tree = snapshot::load(&b)?;
                if tree.is_empty() {
                    println!("No snapshots. New snapshot: virtualcraft-cli snapshot create {vm} <name>");
                }
                for (depth, s) in tree.ordered() {
                    let here = if tree.current == Some(s.id) { "  ← current state" } else { "" };
                    let live = match (s.is_live(), s.auto) {
                        (true, true) => "  (with memory, automatic)",
                        (true, false) => "  (with memory)",
                        (false, true) => "  (automatic)",
                        (false, false) => "",
                    };
                    println!(
                        "{}{}  {}  {}{live}{here}",
                        "  ".repeat(depth),
                        &s.id.to_string()[..8],
                        s.created.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"),
                        s.name
                    );
                }
            }
            SnapshotCommand::Create { vm, name } => {
                let b = lib.find(&vm)?;
                let name = name.unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d %H:%M").to_string());
                let s = snapshot::create(&b, &name)?;
                let live = if s.is_live() { ", with memory – the VM kept running" } else { "" };
                println!("Snapshot “{}” created ({}{live}).", s.name, &s.id.to_string()[..8]);
            }
            SnapshotCommand::Restore { vm, snapshot: query } => {
                let b = lib.find(&vm)?;
                let s = snapshot::load(&b)?.find(&query)?.clone();
                snapshot::restore(&b, s.id)?;
                println!("“{}” is back at snapshot “{}”.", b.config.name, s.name);
                if s.is_live() {
                    println!("The next start resumes the VM where the snapshot was taken.");
                }
            }
            SnapshotCommand::Delete { vm, snapshot: query } => {
                let b = lib.find(&vm)?;
                let s = snapshot::load(&b)?.find(&query)?.clone();
                snapshot::delete(&b, s.id)?;
                println!("Snapshot “{}” deleted.", s.name);
            }
            SnapshotCommand::Prune { vm } => {
                let b = lib.find(&vm)?;
                let gone = vc_core::autosnap::prune(&b)?;
                println!("{} automatic snapshot{} deleted (keeping {}).", gone.len(), if gone.len() == 1 { "" } else { "s" }, b.config.auto_snapshot.keep);
            }
        },

        Command::Clone { vm, name, linked, snapshot: query, dest } => {
            let b = lib.find(&vm)?;
            let mode = if linked {
                let snapshot = query.map(|q| snapshot::load(&b)?.find(&q).map(|s| s.id)).transpose()?;
                vc_core::clone::CloneMode::Linked { snapshot }
            } else {
                vc_core::clone::CloneMode::Full
            };
            let dest = dest.unwrap_or_else(|| lib.vm_dir());
            let mut progress = progress_printer("Cloning");
            let c = vc_core::clone::clone_vm(&b, &name, mode, &dest, &mut progress)?;
            eprintln!();
            lib.add(&c.root)?;
            println!("Cloned “{}” → “{}” ({})", b.config.name, c.config.name, c.root.display());
            if c.config.hardware.tpm && encrypted_tpm(&b) {
                println!("The clone has a new, unencrypted TPM (virtualcraft-cli tpm encrypt “{}”).", c.config.name);
            }
        }

        Command::Pack { vm, output, compress } => {
            let b = lib.find(&vm)?;
            ensure_stopped(&b)?;
            let output = output.unwrap_or_else(|| {
                PathBuf::from(format!("{}.{}", vc_core::sanitize_file_name(&b.config.name), package::PACKAGE_EXTENSION))
            });
            let mut progress = progress_printer("Packing");
            let m = package::pack(&b, &output, &PackOptions { compress }, &mut progress)?;
            eprintln!();
            println!("Package created: {} ({} files, {})", output.display(), m.files.len(), format_size(m.total_size));
            if b.tpm_state_path().is_file() && !encrypted_tpm(&b) {
                println!("Note: the package contains the VM's TPM keys unencrypted (see virtualcraft-cli tpm encrypt).");
            }
        }

        Command::Inspect { package: p } => {
            let m = package::inspect(&p)?;
            println!("VM:        {} ({})", m.vm_name, m.vm_id);
            println!("Created:   {} with {}", m.created.format("%Y-%m-%d %H:%M"), m.creator);
            println!("Format:    {} v{}{}", m.format, m.format_version, if m.compressed { ", gzip" } else { "" });
            println!("Size:      {}", format_size(m.total_size));
            for f in &m.files {
                println!("  {:>10}  {}", format_size(f.size), f.path);
            }
        }

        Command::Import { package: p, dest, keep_id } => {
            let b = import(&mut lib, &p, dest, keep_id)?;
            println!("Imported: “{}” → {}", b.config.name, b.root.display());
        }

        Command::Run { path, console, passphrase_stdin } => {
            let bundle = if path.extension().is_some_and(|e| e == package::PACKAGE_EXTENSION) {
                let m = package::inspect(&path)?;
                match lib.bundles().into_iter().find(|b| b.config.id == m.vm_id) {
                    Some(existing) => {
                        println!("Already imported: {}", existing.root.display());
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
                let (kind, warning) = tpm::with_passphrase(&bundle, passphrase_stdin, |p| backends.start_noted(&bundle, p))?;
                if let Some(w) = warning {
                    eprintln!("{w}");
                }
                println!("“{}” started ({}).", bundle.config.name, kind.label());
            }
            if console {
                console::attach(&bundle)?;
            }
        }

        Command::Add { bundle } => {
            let b = VmBundle::open(&bundle)?;
            lib.add(&b.root)?;
            println!("“{}” added.", b.config.name);
        }

        Command::HypervSetup => {
            #[cfg(windows)]
            {
                vc_backends::grant_hyperv_access()?;
                println!("Account is now in the “Hyper-V Administrators” group.");
                println!("After the next sign-out/sign-in, Hyper-V VMs start without an elevation prompt.");
            }
            #[cfg(not(windows))]
            bail!("Hyper-V is only available on Windows");
        }

        Command::Associate { remove } => {
            if remove {
                vc_core::assoc::unregister()?;
                println!(".vcraft files are no longer opened by VirtualCraft.");
            } else {
                let gui = std::env::current_exe()?.with_file_name(if cfg!(windows) { "virtualcraft.exe" } else { "virtualcraft" });
                if !gui.is_file() {
                    bail!("VirtualCraft GUI not found next to the CLI ({})", gui.display());
                }
                vc_core::assoc::register(&gui)?;
                println!(".vcraft files now open with {}.", gui.display());
            }
        }

        Command::Tpm(cmd) => tpm::run(&lib, cmd)?,

        Command::TpmCa => {
            let ca = vc_tpm::EkCa::load_or_create(lib.base_dir())?;
            println!("{}", lib.base_dir().join(vc_tpm::CA_CERT_FILE).display());
            print!("{}", ca.certificate_pem());
        }

        Command::Iso(cmd) => {
            let dir = vc_core::catalog::iso_dir(lib.base_dir());
            match cmd {
                IsoCommand::List => {
                    println!("{:<20} {:<26} {:<10} {:>9}  Status", "ID", "Name", "Version", "Size");
                    for (e, have) in vc_core::catalog::list(&dir) {
                        let status = have.map_or_else(|| "-".to_string(), |p| format!("downloaded: {}", p.display()));
                        println!("{:<20} {:<26} {:<10} {:>9}  {status}", e.id, e.name, e.version, format_size(e.size));
                    }
                }
                IsoCommand::Download { id } => {
                    let entry = vc_core::catalog::find(&id)
                        .with_context(|| format!("unknown image “{id}” – see `virtualcraft-cli iso list`"))?;
                    let cancel = std::sync::atomic::AtomicBool::new(false);
                    let mut print = progress_printer(entry.name);
                    let path = vc_core::catalog::download(entry, &dir, &cancel, &mut print)?;
                    eprintln!();
                    println!("{}", path.display());
                }
            }
        }

        Command::Cloud(cmd) => {
            let cache = vc_core::cloudimg::cache_dir(lib.base_dir());
            match cmd {
                CloudCommand::List => {
                    println!("{:<14} {:<38} {:<10} {:>9}", "ID", "Name", "Version", "Size");
                    for e in vc_core::cloudimg::CLOUD_IMAGES {
                        println!("{:<14} {:<38} {:<10} {:>9}", e.id, e.name, e.version, format_size(e.size));
                    }
                }
                CloudCommand::Download { id } => {
                    let entry = vc_core::cloudimg::find(&id).with_context(|| format!("unknown image “{id}” – see `virtualcraft-cli cloud list`"))?;
                    let cancel = std::sync::atomic::AtomicBool::new(false);
                    let path = vc_core::cloudimg::fetch(entry, &cache, &cancel, &mut progress_printer(entry.name))?;
                    eprintln!();
                    println!("{}", path.display());
                }
                CloudCommand::Create { name, image, disk_size, cpus, memory, user, password, password_hash, ssh_keys, hostname, locale, time_zone, ssh_port, graphical, dir } => {
                    let source = match vc_core::cloudimg::find(&image) {
                        Some(entry) => {
                            let cancel = std::sync::atomic::AtomicBool::new(false);
                            let p = vc_core::cloudimg::fetch(entry, &cache, &cancel, &mut progress_printer(entry.name))?;
                            eprintln!();
                            p
                        }
                        None => PathBuf::from(&image),
                    };
                    if !source.is_file() {
                        bail!("“{image}” is neither a catalog id (see `cloud list`) nor an image file");
                    }
                    let mut keys = Vec::new();
                    for k in &ssh_keys {
                        let text = if Path::new(k).is_file() { std::fs::read_to_string(k)? } else { k.clone() };
                        keys.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from));
                    }
                    let host = hostname.unwrap_or_else(|| vc_core::unattend::sanitize_computer_name(&name, 63));
                    let mut cloud = vc_core::cloudimg::CloudInit::new(&user, password.as_deref(), keys, &host);
                    if password_hash.is_some() {
                        cloud.password_hash = password_hash;
                    }
                    cloud.locale = locale.unwrap_or_default();
                    cloud.time_zone = time_zone;
                    let req = vc_core::cloudimg::CloudVmRequest {
                        name,
                        dest_dir: dir.unwrap_or_else(|| lib.vm_dir()),
                        cpus,
                        memory_mib: parse_memory_mib(&memory)?,
                        disk_bytes: parse_size(&disk_size).map_err(anyhow::Error::msg)?,
                        cloud,
                        ssh_host_port: ssh_port,
                        image_label: vc_core::cloudimg::find(&image).map_or_else(|| image.clone(), |e| format!("{} {}", e.name, e.version)),
                        headless: !graphical,
                    };
                    let bundle = vc_core::cloudimg::create_vm(&req, &source, &mut progress_printer("Importing"))?;
                    eprintln!();
                    lib.add(&bundle.root)?;
                    println!("VM “{}” created: {}", bundle.config.name, bundle.root.display());
                    println!("Start it with `virtualcraft-cli start \"{}\"`; the first boot configures it with cloud-init.", bundle.config.name);
                }
            }
        }

        Command::Template(cmd) => match cmd {
            TemplateCommand::Mark { vm } => {
                let mut b = lib.find(&vm)?;
                vc_core::template::mark(&mut b)?;
                println!("“{}” is now a template. Create clones with `virtualcraft-cli template clone \"{}\" <name>`.", b.config.name, b.config.name);
            }
            TemplateCommand::Unmark { vm } => {
                let mut b = lib.find(&vm)?;
                vc_core::template::unmark_in(&mut b, &lib.bundles())?;
                println!("“{}” is a normal VM again.", b.config.name);
            }
            TemplateCommand::Clone { template, name, dir } => {
                let t = lib.find(&template)?;
                let dest = dir.unwrap_or_else(|| lib.vm_dir());
                let c = vc_core::template::create_linked(&t, &name, &dest, &mut |_, _| {})?;
                lib.add(&c.root)?;
                println!("Linked clone “{}” created: {}", c.config.name, c.root.display());
            }
            TemplateCommand::Clones { template } => {
                let t = lib.find(&template)?;
                if !t.config.template {
                    bail!("“{}” is not a template", t.config.name);
                }
                let list = vc_core::template::clones(&t)?;
                if list.is_empty() {
                    println!("No linked clones.");
                }
                for s in list {
                    let note = s.unreachable.map(|w| format!("  [unreachable: {w}]")).unwrap_or_default();
                    println!("{}  {}  {}{note}", &s.clone.vm.to_string()[..8], s.clone.name, s.clone.root.display());
                }
            }
            TemplateCommand::ForgetClone { template, clone_id } => {
                let t = lib.find(&template)?;
                eprintln!("Warning: if this clone still exists somewhere (unplugged drive, offline share), the template is no longer protected against it.");
                let c = vc_core::template::forget_clone(&t, &clone_id)?;
                println!("Forgot the clone “{}” ({}).", c.name, c.root.display());
            }
            TemplateCommand::Rescan { template } => {
                let mut t = lib.find(&template)?;
                let n = vc_core::template::rescan(&mut t, &lib.bundles())?;
                println!("Rebuilt the clone list of “{}” from the library: {n} clone(s). Clones outside the library are not recorded.", t.config.name);
            }
            TemplateCommand::Full { vm } => {
                let mut b = lib.find(&vm)?;
                vc_core::template::make_full(&mut b, &mut progress_printer("Copying"))?;
                eprintln!();
                println!("“{}” is an independent VM now.", b.config.name);
            }
        },

        Command::Remove { vm, delete_files } => {
            let b = lib.find(&vm)?;
            ensure_stopped(&b)?;
            lib.remove_vm(&b.root, delete_files)?;
            if delete_files {
                println!("“{}” removed and files deleted.", b.config.name);
            } else {
                println!("“{}” removed from the library (files kept: {}).", b.config.name, b.root.display());
            }
        }
    }
    Ok(())
}

fn import(lib: &mut Library, pkg: &Path, dest: Option<PathBuf>, keep_id: bool) -> Result<VmBundle> {
    let m = package::inspect(pkg)?;
    let new_identity = !keep_id || lib.contains_id(m.vm_id);
    let dest = dest.unwrap_or_else(|| lib.vm_dir());
    let mut progress = progress_printer("Unpacking");
    let result = package::unpack(pkg, &dest, new_identity, &mut progress)?;
    eprintln!();
    lib.add(&result.bundle.root)?;
    Ok(result.bundle)
}
