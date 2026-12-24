//! The VM configuration model, stored as `vm.toml` inside a bundle.

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Highest `vm.toml` format version this build understands.
pub const CONFIG_FORMAT_VERSION: u32 = 1;

fn default_format_version() -> u32 {
    CONFIG_FORMAT_VERSION
}

/// Declares a simple enum with a stable serialized name and a UI label.
/// Optional aliases (`| "old-id"`) are accepted when reading config files
/// and command lines, e.g. ids of options that were removed.
macro_rules! labeled_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident { $( $variant:ident => ($ser:literal, $label:literal) $(| $alias:literal)* ),+ $(,)? }
        default = $default:ident
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $( #[serde(rename = $ser $(, alias = $alias)*)] $variant ),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// Stable identifier used in config files and on the command line.
            pub fn id(self) -> &'static str {
                match self { $($name::$variant => $ser),+ }
            }

            /// Human readable label for the GUI.
            pub fn label(self) -> &'static str {
                match self { $($name::$variant => $label),+ }
            }
        }

        impl Default for $name {
            fn default() -> Self { $name::$default }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.label())
            }
        }

        impl std::str::FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let s = s.trim().to_ascii_lowercase();
                $(
                    if s == $ser $(|| s == $alias)* {
                        return Ok($name::$variant);
                    }
                )+
                Err(format!(
                    "invalid value '{s}', allowed: {}",
                    $name::ALL.iter().map(|v| v.id()).collect::<Vec<_>>().join(", ")
                ))
            }
        }
    };
}

labeled_enum! {
    /// Guest operating system family. Drives sensible hardware defaults.
    pub enum OsType {
        Linux => ("linux", "Linux"),
        Windows => ("windows", "Windows"),
        Bsd => ("bsd", "BSD"),
        Other => ("other", "Other"),
    }
    default = Linux
}

labeled_enum! {
    pub enum Firmware {
        Bios => ("bios", "BIOS (SeaBIOS)"),
        Uefi => ("uefi", "UEFI (OVMF/EDK2)"),
    }
    default = Uefi
}

labeled_enum! {
    /// Whether the VM has a graphical display or only a serial console.
    pub enum DisplayMode {
        Graphical => ("graphical", "Graphical"),
        Headless => ("headless", "Console only (CLI)"),
    }
    default = Graphical
}

labeled_enum! {
    /// How far the VM process is cut off from the host (native backend, see
    /// "Sandbox" in docs/technical.md). `auto` uses what is proven to work
    /// with the VM's devices and logs what the host cannot do; `strict`
    /// wants every layer or the VM does not start.
    pub enum SandboxMode {
        Auto => ("auto", "Automatic"),
        Strict => ("strict", "Strict (or do not start)"),
        Off => ("off", "Off"),
    }
    default = Auto
}

labeled_enum! {
    /// Text clipboard sharing between host and guest.
    pub enum ClipboardMode {
        Off => ("off", "Off"),
        HostToGuest => ("host-to-guest", "Host to guest"),
        Both => ("both", "Both directions"),
    }
    default = Both
}

labeled_enum! {
    pub enum VideoAdapter {
        // VirtIO GPU and Cirrus Logic were QEMU-only adapters.
        Std => ("std", "Standard VGA") | "virtio" | "cirrus",
        Vmware => ("vmware", "VMware SVGA"),
    }
    default = Std
}

labeled_enum! {
    pub enum DiskFormat {
        Vhdx => ("vhdx", "VHDX"),
        Raw => ("raw", "RAW"),
        Vhd => ("vhd", "VHD (Legacy, Hyper-V)"),
    }
    default = Vhdx
}

impl DiskFormat {
    /// File extension used for new disk images.
    pub fn extension(self) -> &'static str {
        match self {
            DiskFormat::Raw => "img",
            other => other.id(),
        }
    }

    /// Guesses the format from a file extension.
    pub fn from_path(path: &std::path::Path) -> Option<DiskFormat> {
        let ext = path.extension()?.to_string_lossy().to_ascii_lowercase();
        Some(match ext.as_str() {
            "vhdx" => DiskFormat::Vhdx,
            "img" | "raw" | "bin" => DiskFormat::Raw,
            "vhd" => DiskFormat::Vhd,
            _ => return None,
        })
    }
}

labeled_enum! {
    pub enum DiskInterface {
        Virtio => ("virtio", "VirtIO (fast, needs drivers)"),
        Sata => ("sata", "SATA/AHCI (compatible)"),
        Nvme => ("nvme", "NVMe"),
        Ide => ("ide", "IDE (legacy, e.g. Windows XP)"),
    }
    default = Virtio
}

labeled_enum! {
    pub enum BootOrder {
        DiskFirst => ("disk-first", "Disk first"),
        CdromFirst => ("cdrom-first", "CD/DVD first"),
    }
    default = DiskFirst
}

labeled_enum! {
    pub enum NetworkMode {
        User => ("user", "NAT (User-Mode)"),
        Bridged => ("bridged", "Bridged (host adapter)"),
        Internal => ("internal", "Internal network (VMs only)"),
        HostOnly => ("host-only", "Host-only network (VMs and host)") | "hostonly",
        None => ("none", "No network"),
    }
    default = User
}

labeled_enum! {
    pub enum NicModel {
        VirtioNet => ("virtio-net", "VirtIO Net"),
        // e1000e and RTL8139 were QEMU-only models; the 82540EM has drivers
        // in the same systems.
        E1000 => ("e1000", "Intel E1000") | "e1000e" | "rtl8139",
    }
    default = VirtioNet
}

labeled_enum! {
    pub enum Protocol {
        Tcp => ("tcp", "TCP"),
        Udp => ("udp", "UDP"),
    }
    default = Tcp
}

labeled_enum! {
    /// Which hypervisor backend runs the VM.
    pub enum BackendKind {
        // "qemu": the QEMU backend was removed, its VMs run natively.
        Auto => ("auto", "Automatic") | "qemu",
        Native => ("native", "Native (VirtualCraft VMM)"),
        HyperV => ("hyperv", "Hyper-V (deprecated, GPU partitioning only)"),
    }
    default = Auto
}

impl BackendKind {
    /// Backends offered for selection. Hyper-V is deprecated and only runs
    /// VMs with GPU partitioning, which `Auto` sends there by itself.
    pub const SELECTABLE: &'static [BackendKind] = &[BackendKind::Auto, BackendKind::Native];
}

labeled_enum! {
    /// Graphics acceleration for the guest.
    pub enum GpuMode {
        None => ("none", "None (emulated graphics)"),
        Partition => ("partition", "GPU partition (GPU-P, Hyper-V only)"),
    }
    default = None
}

labeled_enum! {
    /// The processor a VM sees (native VMM): the host's own feature set or a
    /// baseline of the x86-64 psABI microarchitecture levels, which hides
    /// newer features so that live snapshots restore on other hosts with
    /// the same processor vendor.
    pub enum CpuModel {
        Host => ("host", "Host (all features of this processor)") | "max" | "passthrough",
        X86_64V2 => ("x86-64-v2", "x86-64-v2 (SSE4.2, POPCNT; most portable)"),
        X86_64V3 => ("x86-64-v3", "x86-64-v3 (AVX2, BMI2, FMA)"),
        X86_64V4 => ("x86-64-v4", "x86-64-v4 (AVX-512)"),
    }
    default = Host
}

impl CpuModel {
    pub fn is_host(&self) -> bool {
        *self == CpuModel::Host
    }
}

/// Which host logical processors run the vCPUs (native VMM).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CpuPinning {
    /// The host scheduler decides (default).
    #[default]
    Off,
    /// One host logical processor per vCPU, picked by the VMM: separate
    /// cores first, SMT siblings last.
    Auto,
    /// Host logical processor of each vCPU, in vCPU order (numbered across
    /// all processor groups on Windows).
    Cpus(Vec<u32>),
}

impl CpuPinning {
    pub fn is_off(&self) -> bool {
        *self == CpuPinning::Off
    }

    /// Parses `off`, `auto` or a list such as `0,2,4,6` or `0-3,8-11`.
    pub fn parse(s: &str) -> Result<CpuPinning, String> {
        let s = s.trim();
        match s.to_ascii_lowercase().as_str() {
            "" | "off" | "none" => return Ok(CpuPinning::Off),
            "auto" => return Ok(CpuPinning::Auto),
            _ => {}
        }
        let mut cpus = Vec::new();
        for part in s.split(',').map(str::trim) {
            let num = |t: &str| t.trim().parse::<u32>().map_err(|_| format!("'{}' is not a host CPU number", t.trim()));
            match part.split_once('-') {
                Some((a, b)) => {
                    let (a, b) = (num(a)?, num(b)?);
                    if a > b || b - a >= MAX_CPUS {
                        return Err(format!("invalid range '{part}'"));
                    }
                    cpus.extend(a..=b);
                }
                None => cpus.push(num(part)?),
            }
            if cpus.len() > MAX_CPUS as usize {
                return Err(format!("more than {MAX_CPUS} host CPUs listed"));
            }
        }
        Ok(CpuPinning::Cpus(cpus))
    }

    /// Checks the pinning against the VM's vCPU count and the number of
    /// host logical processors.
    pub fn validate(&self, vcpus: u32, host_cpus: u32) -> Result<(), String> {
        match self {
            CpuPinning::Off => Ok(()),
            CpuPinning::Auto if vcpus > host_cpus => {
                Err(format!("{vcpus} vCPUs cannot be pinned to {host_cpus} host logical processors"))
            }
            CpuPinning::Auto => Ok(()),
            CpuPinning::Cpus(list) => {
                if list.len() != vcpus as usize {
                    return Err(format!("{} host CPUs listed for {vcpus} vCPUs (one per vCPU)", list.len()));
                }
                if let Some(c) = list.iter().find(|&&c| c >= host_cpus) {
                    return Err(format!(
                        "host CPU {c} does not exist (this host has 0 to {})",
                        host_cpus.saturating_sub(1)
                    ));
                }
                let mut sorted = list.clone();
                sorted.sort_unstable();
                if let Some(w) = sorted.windows(2).find(|w| w[0] == w[1]) {
                    return Err(format!("host CPU {} is listed twice", w[0]));
                }
                Ok(())
            }
        }
    }
}

impl std::fmt::Display for CpuPinning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CpuPinning::Off => f.write_str("off"),
            CpuPinning::Auto => f.write_str("auto"),
            CpuPinning::Cpus(l) => f.write_str(&l.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")),
        }
    }
}

impl std::str::FromStr for CpuPinning {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CpuPinning::parse(s)
    }
}

/// `"auto"` or a list of host CPU numbers in `vm.toml`.
impl Serialize for CpuPinning {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            CpuPinning::Cpus(l) => l.serialize(s),
            other => s.serialize_str(&other.to_string()),
        }
    }
}

impl<'de> Deserialize<'de> for CpuPinning {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            List(Vec<u32>),
            Text(String),
        }
        match Repr::deserialize(d)? {
            Repr::List(l) => Ok(CpuPinning::Cpus(l)),
            Repr::Text(t) => CpuPinning::parse(&t).map_err(serde::de::Error::custom),
        }
    }
}

/// Complete description of a virtual machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VmConfig {
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub os: OsType,
    #[serde(default = "Utc::now")]
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub hardware: Hardware,
    #[serde(default)]
    pub display: Display,
    #[serde(default)]
    pub boot: Boot,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub backend: BackendSettings,
    #[serde(default, rename = "disk")]
    pub disks: Vec<Disk>,
    /// Host folders shared with the guest (virtio-fs).
    #[serde(default, rename = "share", skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<SharedFolder>,
    /// USB devices of the host that are passed through (see [UsbFilter]).
    #[serde(default, rename = "usb", skip_serializing_if = "Vec::is_empty")]
    pub usb: Vec<UsbFilter>,
    /// Easy-install setup disc handling.
    #[serde(default, skip_serializing_if = "UnattendSettings::is_default")]
    pub unattend: UnattendSettings,
    /// Built-in VNC (RFB) server of the native VMM for remote access.
    #[serde(default, skip_serializing_if = "Vnc::is_default")]
    pub vnc: Vnc,
    /// Group (folder) in the VM list; `None` = ungrouped. Travels with
    /// `.vcraft` packages, the order of the groups lives in the library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Free-form labels for searching and filtering (`tag:linux`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Start with Windows and what to do when Windows shuts down.
    #[serde(default, skip_serializing_if = "Startup::is_default")]
    pub startup: Startup,
    /// Automatic snapshots (before each start, periodically while running).
    #[serde(default, skip_serializing_if = "AutoSnapshot::is_default")]
    pub auto_snapshot: AutoSnapshot,
    /// Template: stopped for good and immutable, linked clones build on its
    /// disks (see [`crate::template`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template: bool,
    /// Set on a linked clone: the template whose disks it is built on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_base: Option<LinkedBase>,
    /// Restrictions of the VM process on the host.
    #[serde(default, skip_serializing_if = "SandboxMode::is_default")]
    pub sandbox: SandboxMode,
    /// The serial console's port takes every program (PuTTY, telnet) without
    /// authentication, also those of other users and other VMs' guests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub serial_open: bool,
}

impl SandboxMode {
    pub fn is_default(&self) -> bool {
        *self == SandboxMode::default()
    }
}

/// Where a linked clone's base disks come from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinkedBase {
    pub template_id: Uuid,
    pub template_name: String,
    /// Bundle directory of the template (absolute).
    pub template_root: PathBuf,
}

/// Remote access over VNC (native backend). The password is the VNC
/// password; the protocol only uses its first 8 characters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Vnc {
    #[serde(default)]
    pub enabled: bool,
    /// Address to listen on; empty means loopback only (`127.0.0.1`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    /// TCP port; 0 picks a free one starting at 5900.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Without a password the server only starts on a loopback address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

impl Vnc {
    pub fn is_default(&self) -> bool {
        *self == Vnc::default()
    }

    /// The configured listen address, loopback if empty.
    pub fn listen_addr(&self) -> &str {
        if self.listen.trim().is_empty() { "127.0.0.1" } else { self.listen.trim() }
    }

    /// True if only this machine can connect.
    pub fn is_loopback(&self) -> bool {
        self.listen_addr().parse::<std::net::IpAddr>().map(|a| a.is_loopback()).unwrap_or(false)
    }

    /// A fresh 8-character password (the most a VNC client sends).
    pub fn generate_password() -> String {
        const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        random_bytes().iter().take(8).map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char).collect()
    }

    /// Checks the settings; returns the reason a VNC server would not start.
    pub fn problem(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        if self.listen_addr().parse::<std::net::IpAddr>().is_err() {
            return Some(format!("VNC listen address '{}' is not an IP address", self.listen_addr()));
        }
        if !self.is_loopback() && self.password.is_empty() {
            return Some("VNC on a non-loopback address needs a password".into());
        }
        None
    }

    /// Set when VNC listens on this computer without a password. That is
    /// allowed, but everybody here gets in. Guests of other VMs reach the
    /// host's 127.0.0.1 through the NAT gateway (only a VM's own VNC port is
    /// closed to its own guest, see `nat::protect_ports`), other loopback
    /// addresses they do not reach.
    pub fn no_password_warning(&self) -> Option<String> {
        if !self.enabled || !self.password.is_empty() || self.problem().is_some() {
            return None;
        }
        let guests = if self.listen_addr().parse::<std::net::IpAddr>() == Ok(std::net::Ipv4Addr::LOCALHOST.into()) {
            ", and so can the guests of other VMs with NAT (through 10.0.2.2)"
        } else {
            ""
        };
        Some(format!(
            "VNC has no password: every program and every user of this computer can see and control the VM{guests}. Set a password if others use this computer or run untrusted guests."
        ))
    }
}

/// 16 random bytes from the operating system (for passwords and challenges).
pub fn random_bytes() -> [u8; 16] {
    *Uuid::new_v4().as_bytes()
}

labeled_enum! {
    /// What the VM process does when the guest system reports a crash
    /// (pvpanic). It is logged and shown in any case but `Off`.
    pub enum GuestCrashAction {
        Report => ("report", "Report it and keep the VM running"),
        Pause => ("pause", "Report it and pause the VM"),
        PowerOff => ("power-off", "Report it and power the VM off") | "poweroff",
        Off => ("off", "Nothing (no pvpanic device)"),
    }
    default = Report
}

fn is_default_guest_crash(a: &GuestCrashAction) -> bool {
    *a == GuestCrashAction::default()
}

labeled_enum! {
    /// Whether the guest's memory uses 2 MiB pages of the host.
    pub enum LargePages {
        Off => ("off", "Off"),
        Auto => ("auto", "If the host has them"),
        Require => ("require", "Always (do not start without them)"),
    }
    default = Off
}

labeled_enum! {
    /// What the VM process does when the host shuts down or signs out.
    pub enum HostShutdown {
        Nothing => ("nothing", "Do nothing (the VM stops with Windows)"),
        Save => ("save", "Save the state (resume at the next start)"),
        Shutdown => ("shutdown", "Shut down the guest"),
    }
    default = Nothing
}

/// Autostart with the user's Windows session and behaviour at host shutdown.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Startup {
    /// Start the VM when the user signs in to Windows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub autostart: bool,
    /// Seconds to wait before this VM is started (after the one before it).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub delay_secs: u32,
    /// Autostart order: lower numbers first, then by name.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub order: i32,
    #[serde(default, skip_serializing_if = "is_default_host_shutdown")]
    pub on_host_shutdown: HostShutdown,
}

impl Startup {
    pub fn is_default(&self) -> bool {
        *self == Startup::default()
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_default_host_shutdown(v: &HostShutdown) -> bool {
    *v == HostShutdown::default()
}

fn default_keep() -> u32 {
    5
}

fn is_default_keep(v: &u32) -> bool {
    *v == default_keep()
}

/// Policy for automatic snapshots (see [`crate::autosnap`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoSnapshot {
    /// Snapshot a stopped VM right before it is started.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub before_start: bool,
    /// While running: snapshot every N hours (0 = never).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub interval_hours: u32,
    /// How many automatic snapshots to keep (oldest ones are pruned).
    #[serde(default = "default_keep", skip_serializing_if = "is_default_keep")]
    pub keep: u32,
}

impl Default for AutoSnapshot {
    fn default() -> Self {
        AutoSnapshot { before_start: false, interval_hours: 0, keep: default_keep() }
    }
}

impl AutoSnapshot {
    pub fn is_default(&self) -> bool {
        *self == AutoSnapshot::default()
    }

    /// Any automatic snapshot is configured.
    pub fn is_enabled(&self) -> bool {
        self.before_start || self.interval_hours > 0
    }
}

fn merge_values(base: &serde_json::Value, edited: &serde_json::Value, current: &serde_json::Value) -> Option<serde_json::Value> {
    use serde_json::Value;
    if edited == base {
        return Some(current.clone());
    }
    match (base, edited, current) {
        (Value::Object(b), Value::Object(e), Value::Object(c)) => {
            let mut out = c.clone();
            for key in b.keys().chain(e.keys()) {
                let null = Value::Null;
                let merged = match (b.get(key), e.get(key), c.get(key)) {
                    (b, Some(e), c) => merge_values(b.unwrap_or(&null), e, c.unwrap_or(&null)),
                    // Reset to its default by the edit (field skipped then).
                    (Some(_), None, _) => None,
                    (None, None, c) => c.cloned(),
                };
                match merged {
                    Some(Value::Null) | None => out.remove(key),
                    Some(v) => out.insert(key.clone(), v),
                };
            }
            Some(Value::Object(out))
        }
        _ => Some(edited.clone()),
    }
}

/// Applies the changes the user made in an editor (`base` to `edited`) onto
/// the configuration as it is on disk now (`current`): fields the editor did
/// not touch keep their current value, so changes made meanwhile elsewhere
/// (dragging the VM into a group, `virtualcraft-cli set`) are not lost.
/// Where both changed the same field, the editor wins.
pub fn merge_edits(base: &VmConfig, edited: &VmConfig, current: &VmConfig) -> anyhow::Result<VmConfig> {
    let v = |c: &VmConfig| serde_json::to_value(c);
    let merged = merge_values(&v(base)?, &v(edited)?, &v(current)?).unwrap_or_default();
    Ok(serde_json::from_value(merged)?)
}

/// Splits a comma separated tag list: trimmed, empty and duplicate (case
/// insensitive) entries dropped, order kept.
pub fn parse_tags(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in text.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    out
}

/// Inverse of [`parse_tags`].
pub fn join_tags(tags: &[String]) -> String {
    tags.join(", ")
}

/// What happens to the Easy-install setup disc once the guest reports that
/// the installation is done.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnattendSettings {
    /// Keep the setup disc attached (default: eject it and delete the file,
    /// because it holds the password).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_media: bool,
}

impl UnattendSettings {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A host directory exposed to the guest as a virtio-fs file system.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SharedFolder {
    /// Mount tag (`mount -t virtiofs <tag> /mnt/x`).
    pub tag: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readonly: bool,
}

impl VmConfig {
    /// Creates a configuration with defaults appropriate for the guest OS.
    pub fn new(name: impl Into<String>, os: OsType) -> Self {
        let mut cfg = VmConfig {
            format_version: CONFIG_FORMAT_VERSION,
            id: Uuid::new_v4(),
            name: name.into(),
            description: String::new(),
            os,
            created: Utc::now(),
            hardware: Hardware::default(),
            display: Display::default(),
            boot: Boot::default(),
            network: Network::default(),
            backend: BackendSettings::default(),
            disks: Vec::new(),
            shares: Vec::new(),
            usb: Vec::new(),
            unattend: UnattendSettings::default(),
            vnc: Vnc::default(),
            group: None,
            tags: Vec::new(),
            startup: Startup::default(),
            auto_snapshot: AutoSnapshot::default(),
            template: false,
            linked_base: None,
            sandbox: SandboxMode::default(),
            serial_open: false,
        };
        if os == OsType::Windows {
            cfg.hardware.memory_mib = 4096;
            cfg.hardware.firmware = Firmware::Uefi;
            // Windows 11 requires a TPM 2.0.
            cfg.hardware.tpm = true;
            cfg.hardware.secure_boot = true;
            // Paravirtual clock and timers of Hyper-V, which Windows uses natively.
            cfg.hardware.enlightenments = true;
            // Inbox driver in every Windows version, emulated by both backends.
            cfg.network.model = NicModel::E1000;
        }
        cfg
    }

    /// Default disk interface for new disks of this guest (Windows has no
    /// VirtIO drivers out of the box; BIOS-era Windows not even AHCI).
    pub fn default_disk_interface(&self) -> DiskInterface {
        match (self.os, self.hardware.firmware) {
            (OsType::Windows, Firmware::Bios) => DiskInterface::Ide,
            (OsType::Windows, _) => DiskInterface::Sata,
            _ => DiskInterface::Virtio,
        }
    }

    pub fn is_headless(&self) -> bool {
        self.display.mode == DisplayMode::Headless
    }

    /// Whether the VM matches a search query: whitespace separated words that
    /// must all match. `tag:x` / `group:x` look at tags / group only, plain
    /// words at name, tags and group; everything case-insensitive substring.
    pub fn matches_query(&self, query: &str) -> bool {
        let tag_hit = |w: &str| self.tags.iter().any(|t| t.to_lowercase().contains(w));
        let group_hit = |w: &str| self.group.as_ref().is_some_and(|g| g.to_lowercase().contains(w));
        query.to_lowercase().split_whitespace().all(|w| {
            if let Some(t) = w.strip_prefix("tag:") {
                tag_hit(t)
            } else if let Some(g) = w.strip_prefix("group:") {
                group_hit(g)
            } else {
                self.name.to_lowercase().contains(w) || tag_hit(w) || group_hit(w)
            }
        })
    }
}

/// A host USB device that is passed through to the guest: matched by vendor
/// and product ID (and the serial number, if given).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsbFilter {
    pub vendor: u16,
    pub product: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Attach at VM start and whenever the device is plugged in.
    #[serde(default)]
    pub auto_attach: bool,
}

impl UsbFilter {
    pub fn matches(&self, vendor: u16, product: u16, serial: Option<&str>) -> bool {
        self.vendor == vendor
            && self.product == product
            && self.serial.as_deref().map_or(true, |s| serial.is_some_and(|d| d.eq_ignore_ascii_case(s)))
    }
}

/// Most vCPUs a VM can have: x2APIC IDs 0..=255, the largest set that IOAPIC
/// and MSI interrupts can address without interrupt remapping (both
/// hypervisor backends support it; see `vc_vmm::hv::MAX_VCPUS`).
pub const MAX_CPUS: u32 = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hardware {
    pub cpus: u32,
    pub memory_mib: u64,
    #[serde(default)]
    pub firmware: Firmware,
    /// Machine type passed to the backend (e.g. `q35`).
    #[serde(default = "default_machine")]
    pub machine: String,
    /// Processor model the guest sees (native VMM); `host` passes the
    /// host's features through.
    #[serde(default, skip_serializing_if = "CpuModel::is_host")]
    pub cpu_model: CpuModel,
    /// vCPU-to-host-processor pinning (native VMM); off by default.
    #[serde(default, skip_serializing_if = "CpuPinning::is_off")]
    pub cpu_pinning: CpuPinning,
    /// Host GPU share for the guest (Hyper-V GPU partitioning).
    #[serde(default, skip_serializing_if = "is_default_gpu")]
    pub gpu: GpuMode,
    /// TPM 2.0 for the guest (state in `nvram/tpm2.json`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tpm: bool,
    /// VM ID an encrypted TPM state is bound to if it is not this VM's own
    /// (imported as a copy with a new ID; see [`crate::tpmkey`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_key_vm: Option<Uuid>,
    /// UEFI Secure Boot (native backend: OVMF with Microsoft keys enrolled; Hyper-V decides by guest OS).
    /// Changing it recreates the UEFI variables (boot entries are reset).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secure_boot: bool,
    /// Intel HD Audio with a line-out codec (native VMM; output only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub audio: bool,
    /// Pass the host's default microphone to the guest (needs `audio`; off by
    /// default for privacy).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub audio_input: bool,
    /// xHCI (USB 3) controller for passthrough devices; implied by [[usb]].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub usb_xhci: bool,
    /// virtio-balloon (native VMM): the guest gives memory back to the host on
    /// request. Off for VMs saved before it existed, on for new ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub balloon: bool,
    /// Free page reporting of the balloon: the guest tells the host which
    /// pages are free, so they leave the host working set by themselves.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub free_page_reporting: bool,
    /// Automatic ballooning: the VM process shrinks and grows the guest's
    /// memory between `balloon_min_mib` and the full RAM, following the
    /// guest's free memory and the host's memory pressure.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub balloon_auto: bool,
    /// Lower limit of automatic ballooning in MiB; 0 = a quarter of the RAM, at least 1 GiB.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub balloon_min_mib: u32,
    /// virtio-rng (native VMM): random bytes of the host for the guest. Off for
    /// VMs saved before it existed, on for new ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rng: bool,
    /// virtio-vsock (native VMM): connections between programs on the host and
    /// in the guest without a network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vsock: bool,
    /// What happens when the guest system crashes (native VMM, pvpanic device).
    #[serde(default, skip_serializing_if = "is_default_guest_crash")]
    pub guest_crash: GuestCrashAction,
    /// Hyper-V enlightenments for the guest (native VMM): reference TSC page,
    /// synthetic timers, APIC assist, PV spinlocks/TLB flush/IPI. On for new
    /// Windows VMs; Linux guests then see Hyper-V instead of VMware.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enlightenments: bool,
    /// Nested virtualization (native VMM): the guest sees VT-x/AMD-V and can
    /// run its own hypervisor (KVM, Hyper-V, WSL2). Off by default; hosts
    /// that cannot nest refuse to start the VM.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested: bool,
    /// CPU time the VM may use, in percent of its vCPUs (native VMM):
    /// with 4 vCPUs, 50 allows as much as two host CPUs give. 100 is no limit.
    /// Read it through [`Hardware::effective_cpu_limit`].
    #[serde(default = "no_cpu_limit", skip_serializing_if = "is_no_cpu_limit")]
    pub cpu_limit: u32,
    /// Large pages (2 MiB) for the guest's memory (native VMM).
    #[serde(default, skip_serializing_if = "is_default_large_pages")]
    pub large_pages: LargePages,
}

/// The lowest CPU limit. Below it the guest stands still for so long at a time
/// that its timers and watchdogs suffer.
pub const MIN_CPU_LIMIT: u32 = 10;

fn no_cpu_limit() -> u32 {
    100
}

fn is_no_cpu_limit(v: &u32) -> bool {
    *v == 100
}

fn is_default_large_pages(v: &LargePages) -> bool {
    *v == LargePages::default()
}

impl Hardware {
    /// The CPU limit in percent, whatever `vm.toml` says; `None` is no limit.
    pub fn effective_cpu_limit(&self) -> Option<u32> {
        (1..100).contains(&self.cpu_limit).then(|| self.cpu_limit.max(MIN_CPU_LIMIT))
    }
}

/// Checks a CPU limit a user asks for.
pub fn check_cpu_limit(percent: u32) -> Result<(), String> {
    if (MIN_CPU_LIMIT..=100).contains(&percent) {
        Ok(())
    } else {
        Err(format!("the CPU limit must be between {MIN_CPU_LIMIT} and 100 percent (100: no limit)"))
    }
}

fn default_true() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn is_default_gpu(g: &GpuMode) -> bool {
    *g == GpuMode::None
}

fn default_machine() -> String {
    "q35".to_string()
}

impl Default for Hardware {
    fn default() -> Self {
        Hardware {
            cpus: 2,
            memory_mib: 2048,
            firmware: Firmware::default(),
            machine: default_machine(),
            cpu_model: CpuModel::Host,
            cpu_pinning: CpuPinning::Off,
            tpm_key_vm: None,
            gpu: GpuMode::None,
            tpm: false,
            secure_boot: false,
            audio: false,
            audio_input: false,
            usb_xhci: false,
            balloon: true,
            free_page_reporting: true,
            balloon_auto: false,
            balloon_min_mib: 0,
            rng: true,
            vsock: false,
            guest_crash: GuestCrashAction::default(),
            enlightenments: false,
            nested: false,
            cpu_limit: 100,
            large_pages: LargePages::Off,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Display {
    #[serde(default)]
    pub mode: DisplayMode,
    #[serde(default)]
    pub adapter: VideoAdapter,
    /// 3D acceleration on the host GPU (native backend, VMware SVGA adapter;
    /// experimental).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accel3d: bool,
    /// Monitors of the VMware SVGA adapter (native backend, 1 to
    /// [`MAX_MONITORS`]; the guest needs open-vm-tools to use more than one).
    #[serde(default = "one_monitor", skip_serializing_if = "is_one_monitor")]
    pub monitors: u32,
    /// Clipboard sharing while the display is open (needs open-vm-tools or vc-agent in the guest).
    #[serde(default, skip_serializing_if = "is_default_clipboard")]
    pub clipboard: ClipboardMode,
}

/// Most monitors of one VM (`display.monitors`).
pub const MAX_MONITORS: u32 = 4;

fn one_monitor() -> u32 {
    1
}

fn is_one_monitor(n: &u32) -> bool {
    *n == 1
}

impl Default for Display {
    fn default() -> Self {
        Display {
            mode: DisplayMode::default(),
            adapter: VideoAdapter::default(),
            accel3d: false,
            monitors: 1,
            clipboard: ClipboardMode::default(),
        }
    }
}

impl Display {
    /// The monitors the VM gets: more than one only on the VMware SVGA adapter.
    pub fn effective_monitors(&self) -> u32 {
        if self.adapter == VideoAdapter::Vmware {
            self.monitors.clamp(1, MAX_MONITORS)
        } else {
            1
        }
    }
}

fn is_default_clipboard(m: &ClipboardMode) -> bool {
    *m == ClipboardMode::default()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Boot {
    #[serde(default)]
    pub order: BootOrder,
    /// Installation medium / ISO image attached as CD-ROM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<PathBuf>,
    /// Linux kernel for direct boot (required by the native backend).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<PathBuf>,
    /// Kernel command line (e.g. `root=/dev/vda rw`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
}

impl Boot {
    pub fn is_direct_kernel(&self) -> bool {
        self.kernel.is_some()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Network {
    #[serde(default)]
    pub mode: NetworkMode,
    #[serde(default)]
    pub model: NicModel,
    #[serde(default, rename = "forward")]
    pub forwards: Vec<PortForward>,
    /// Host adapter for `Bridged` (Npcap device name, e.g. `\Device\NPF_{GUID}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_adapter: Option<String>,
    /// MAC address translation for bridging (None: automatic, on for Wi-Fi adapters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_mac_translation: Option<bool>,
    /// Network name for `Internal` and `HostOnly`: VMs with the same name
    /// (and mode) share one network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl NetworkMode {
    /// Modes that join a named VM-to-VM network.
    pub fn is_named(self) -> bool {
        matches!(self, NetworkMode::Internal | NetworkMode::HostOnly)
    }

    /// Port forwards apply (NAT, and the host side of host-only networks).
    pub fn has_forwards(self) -> bool {
        matches!(self, NetworkMode::User | NetworkMode::HostOnly)
    }
}

impl Network {
    /// Longest network name (it travels in every switch handshake).
    pub const MAX_NAME: usize = 64;

    /// Subnet `192.168.N.0/24` of the host-only network `name` (N = 100–199,
    /// from a hash of the name): the host is `.1`, guests get `.10`–`.250`.
    pub fn host_only_subnet(name: &str) -> [u8; 3] {
        let mut h = 0xCBF2_9CE4_8422_2325u64; // FNV-1a
        for b in name.trim().as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        [192, 168, 100 + (h % 100) as u8]
    }

    /// Why the network name of a named mode is not usable, if it is not.
    pub fn name_problem(&self) -> Option<String> {
        if !self.mode.is_named() {
            return None;
        }
        let name = self.name.as_deref().unwrap_or("").trim();
        if name.is_empty() {
            Some(format!("{} needs a network name", self.mode.label()))
        } else if name.len() > Self::MAX_NAME {
            Some(format!("Network names have at most {} bytes", Self::MAX_NAME))
        } else if name.chars().any(char::is_control) {
            Some("Network names cannot contain control characters".into())
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortForward {
    #[serde(default)]
    pub protocol: Protocol,
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BackendSettings {
    // Older files may also hold `accelerator` and `extra_args` (settings of
    // the removed QEMU backend); they are ignored.
    #[serde(default)]
    pub kind: BackendKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Disk {
    /// Path of the image, relative to the bundle root (portable) or absolute.
    pub file: PathBuf,
    #[serde(default)]
    pub format: DiskFormat,
    #[serde(default)]
    pub interface: DiskInterface,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readonly: bool,
    /// Attach as CD/DVD drive (ISO image, read-only) instead of a disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cdrom: bool,
    /// Most the disk may do per second (native VMM; not for CD/DVD drives).
    #[serde(default, skip_serializing_if = "DiskLimit::is_none")]
    pub limit: DiskLimit,
}

/// Limits of a disk, reads and writes together; 0 is no limit.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DiskLimit {
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub bytes_per_sec: u64,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub iops: u32,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl DiskLimit {
    /// The lowest limits: slower than this, guests give up on requests (they
    /// wait about 30 s).
    pub const MIN_BYTES_PER_SEC: u64 = 1 << 20;
    pub const MIN_IOPS: u32 = 10;
    /// The highest: beyond any disk.
    pub const MAX_BYTES_PER_SEC: u64 = 1 << 40;
    pub const MAX_IOPS: u32 = 100_000_000;

    pub fn is_none(&self) -> bool {
        self.bytes_per_sec == 0 && self.iops == 0
    }

    /// Why these limits cannot be set.
    pub fn problem(&self) -> Option<String> {
        if self.bytes_per_sec != 0 && !(Self::MIN_BYTES_PER_SEC..=Self::MAX_BYTES_PER_SEC).contains(&self.bytes_per_sec) {
            return Some("the bytes per second of a disk must be between 1M and 1T (0: no limit)".into());
        }
        if self.iops != 0 && !(Self::MIN_IOPS..=Self::MAX_IOPS).contains(&self.iops) {
            return Some(format!(
                "the operations per second of a disk must be between {} and {} (0: no limit)",
                Self::MIN_IOPS,
                Self::MAX_IOPS
            ));
        }
        None
    }

    /// The limits in effect, whatever `vm.toml` says.
    pub fn effective(&self) -> DiskLimit {
        let bytes_per_sec = match self.bytes_per_sec {
            0 => 0,
            v => v.clamp(Self::MIN_BYTES_PER_SEC, Self::MAX_BYTES_PER_SEC),
        };
        let iops = match self.iops {
            0 => 0,
            v => v.clamp(Self::MIN_IOPS, Self::MAX_IOPS),
        };
        DiskLimit { bytes_per_sec, iops }
    }

    /// Parses `off`, or `bps=50M`, `iops=500` or both with a comma. What is
    /// not mentioned has no limit.
    pub fn parse(s: &str) -> Result<DiskLimit, String> {
        let mut limit = DiskLimit::default();
        if s.trim().eq_ignore_ascii_case("off") {
            return Ok(limit);
        }
        for part in s.split(',') {
            let (key, value) = part.split_once('=').ok_or_else(|| format!("\"{part}\": expected bps=<size>, iops=<number> or off"))?;
            match key.trim().to_ascii_lowercase().as_str() {
                "bps" => limit.bytes_per_sec = crate::units::parse_size(value)?,
                "iops" => limit.iops = value.trim().parse().map_err(|_| format!("invalid number of operations: '{value}'"))?,
                other => return Err(format!("unknown limit \"{other}\" (bps, iops)")),
            }
        }
        match limit.problem() {
            Some(p) => Err(p),
            None => Ok(limit),
        }
    }
}

impl std::fmt::Display for DiskLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        if self.bytes_per_sec > 0 {
            parts.push(format!("{}/s", crate::units::format_size(self.bytes_per_sec)));
        }
        if self.iops > 0 {
            parts.push(format!("{} IOPS", self.iops));
        }
        f.write_str(&if parts.is_empty() { "no limit".to_string() } else { parts.join(", ") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_limits_default_and_clamp() {
        // Files from before these settings: no limits, no large pages, and
        // nothing about them is written back.
        let cfg = VmConfig::new("Test", OsType::Linux);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(!text.contains("cpu_limit") && !text.contains("large_pages"), "{text}");
        let old: VmConfig = toml::from_str(&text).unwrap();
        assert_eq!((old.hardware.effective_cpu_limit(), old.hardware.large_pages), (None, LargePages::Off));
        let disk: Disk = toml::from_str("file = \"a.vhdx\"").unwrap();
        assert!(disk.limit.is_none());

        // Whatever a file says ends up in the allowed range.
        for (file, effective) in [(0, None), (1, Some(10)), (10, Some(10)), (99, Some(99)), (100, None), (u32::MAX, None)] {
            let hw = Hardware { cpu_limit: file, ..Default::default() };
            assert_eq!(hw.effective_cpu_limit(), effective, "{file}");
        }
        let l = DiskLimit { bytes_per_sec: 1, iops: 1 }.effective();
        assert_eq!((l.bytes_per_sec, l.iops), (1 << 20, 10));
        let l = DiskLimit { bytes_per_sec: u64::MAX, iops: u32::MAX }.effective();
        assert_eq!((l.bytes_per_sec, l.iops), (1 << 40, 100_000_000));
        assert!(DiskLimit::default().effective().is_none());
    }

    #[test]
    fn disk_limits_roundtrip_and_parse() {
        let limit = DiskLimit { bytes_per_sec: 50 << 20, iops: 500 };
        let mut cfg = VmConfig::new("Test", OsType::Linux);
        for limit in [limit, DiskLimit::default()] {
            cfg.disks.push(Disk { file: "a".into(), format: DiskFormat::Raw, interface: DiskInterface::Nvme, readonly: false, cdrom: false, limit });
        }
        cfg.hardware.cpu_limit = 50;
        cfg.hardware.large_pages = LargePages::Require;
        let back: VmConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(back, cfg);

        assert_eq!(DiskLimit::parse("bps=50M,iops=500"), Ok(limit));
        assert_eq!(DiskLimit::parse("iops = 500, bps = 50M"), Ok(limit));
        assert_eq!(DiskLimit::parse("off"), Ok(DiskLimit::default()));
        for bad in ["", "50M", "bps=", "bps=1K", "bps=2T", "iops=5", "iops=-1", "iops=1e9", "speed=3", "bps=50M;iops=5"] {
            assert!(DiskLimit::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(limit.to_string(), "50.0 MiB/s, 500 IOPS");
    }

    #[test]
    fn roundtrip_toml() {
        let mut cfg = VmConfig::new("Test", OsType::Windows);
        cfg.disks.push(Disk {
            file: "disks/disk0.vhdx".into(),
            format: DiskFormat::Vhdx,
            interface: DiskInterface::Sata,
            readonly: false, cdrom: false,
            limit: Default::default(),
        });
        cfg.network.forwards.push(PortForward {
            protocol: Protocol::Tcp,
            host_port: 3389,
            guest_port: 3389,
        });
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: VmConfig = toml::from_str(&text).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn cpu_model_and_pinning_are_skipped_by_default_and_roundtrip() {
        let mut cfg = VmConfig::new("C", OsType::Linux);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(!text.contains("cpu_model") && !text.contains("cpu_pinning"));
        cfg.hardware.cpu_model = CpuModel::X86_64V3;
        cfg.hardware.cpu_pinning = CpuPinning::Cpus(vec![0, 2]);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(text.contains("cpu_model = \"x86-64-v3\""), "{text}");
        assert_eq!(toml::from_str::<VmConfig>(&text).unwrap(), cfg);
        cfg.hardware.cpu_pinning = CpuPinning::Auto;
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(text.contains("cpu_pinning = \"auto\""), "{text}");
        assert_eq!(toml::from_str::<VmConfig>(&text).unwrap(), cfg);
        assert_eq!("max".parse::<CpuModel>().unwrap(), CpuModel::Host);
        assert!("skylake".parse::<CpuModel>().is_err());
    }

    #[test]
    fn cpu_pinning_parsing_and_validation() {
        assert_eq!(CpuPinning::parse(" ").unwrap(), CpuPinning::Off);
        assert_eq!(CpuPinning::parse("AUTO").unwrap(), CpuPinning::Auto);
        assert_eq!(CpuPinning::parse("0, 2,4,6").unwrap(), CpuPinning::Cpus(vec![0, 2, 4, 6]));
        assert_eq!(CpuPinning::parse("0-2,8").unwrap(), CpuPinning::Cpus(vec![0, 1, 2, 8]));
        assert!(CpuPinning::parse("1,x").is_err());
        assert!(CpuPinning::parse("3-1").is_err());
        assert!(CpuPinning::parse("0-4000000000").is_err());
        assert_eq!(CpuPinning::Cpus(vec![0, 2, 4, 6]).to_string(), "0,2,4,6");

        let list = CpuPinning::Cpus(vec![0, 2, 4, 6]);
        assert!(list.validate(4, 8).is_ok());
        assert!(list.validate(4, 6).unwrap_err().contains("host CPU 6 does not exist"));
        assert!(list.validate(2, 8).unwrap_err().contains("one per vCPU"));
        assert!(CpuPinning::Cpus(vec![1, 1]).validate(2, 8).unwrap_err().contains("twice"));
        assert!(CpuPinning::Auto.validate(8, 8).is_ok());
        assert!(CpuPinning::Auto.validate(9, 8).is_err());
        assert!(CpuPinning::Off.validate(300, 1).is_ok());
    }

    #[test]
    fn rng_is_on_for_new_vms_and_off_for_older_files() {
        let new = VmConfig::new("L", OsType::Linux);
        let text = toml::to_string_pretty(&new).unwrap();
        assert!(new.hardware.rng && text.contains("rng = true"));
        let old: VmConfig = toml::from_str(&text.replace("rng = true\n", "")).unwrap();
        assert!(!old.hardware.rng);
    }

    #[test]
    fn enlightenments_default_on_for_windows_only() {
        let win = VmConfig::new("W", OsType::Windows);
        assert!(win.hardware.enlightenments);
        let linux = VmConfig::new("L", OsType::Linux);
        assert!(!linux.hardware.enlightenments);
        let text = toml::to_string_pretty(&linux).unwrap();
        assert!(!text.contains("enlightenments"), "skipped when off");
        // Bundles from before the setting load with it off.
        let old: VmConfig = toml::from_str(&toml::to_string_pretty(&win).unwrap().replace("enlightenments = true\n", "")).unwrap();
        assert!(!old.hardware.enlightenments);
    }

    #[test]
    fn nested_is_off_and_skipped_by_default() {
        for os in [OsType::Linux, OsType::Windows] {
            let mut cfg = VmConfig::new("N", os);
            assert!(!cfg.hardware.nested);
            assert!(!toml::to_string_pretty(&cfg).unwrap().contains("nested"));
            cfg.hardware.nested = true;
            let text = toml::to_string_pretty(&cfg).unwrap();
            assert!(text.contains("nested = true"), "{text}");
            assert_eq!(toml::from_str::<VmConfig>(&text).unwrap(), cfg);
        }
    }

    #[test]
    fn vnc_section_is_skipped_by_default_and_validated() {
        let mut cfg = VmConfig::new("Test", OsType::Linux);
        assert!(!toml::to_string_pretty(&cfg).unwrap().contains("vnc"));
        cfg.vnc = Vnc { enabled: true, listen: "0.0.0.0".into(), port: 5905, password: "pw".into() };
        let back: VmConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(back.vnc, cfg.vnc);
        assert_eq!(cfg.vnc.problem(), None);
        cfg.vnc.password.clear();
        assert!(cfg.vnc.problem().is_some(), "no password on the network");
        cfg.vnc.listen.clear();
        assert_eq!(cfg.vnc.problem(), None, "loopback may go without");
        assert!(cfg.vnc.no_password_warning().unwrap().contains("10.0.2.2"));
        cfg.vnc.listen = "::1".into();
        assert_eq!(cfg.vnc.problem(), None);
        let w = cfg.vnc.no_password_warning().unwrap();
        assert!(w.contains("every user") && !w.contains("10.0.2.2"), "{w}");
        cfg.vnc.password = "pw".into();
        assert_eq!(cfg.vnc.no_password_warning(), None);
        cfg.vnc.password.clear();
        cfg.vnc.enabled = false;
        assert_eq!(cfg.vnc.no_password_warning(), None);
        cfg.vnc.enabled = true;
        // Not loopback, or not an address: refused, so no warning either. Mapped
        // IPv4 addresses count as not loopback (the safe side).
        for l in ["0.0.0.0", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "192.168.1.5", "localhost", " ::ffff:0.0.0.0 ", "fe80::1%1"] {
            cfg.vnc.listen = l.into();
            assert!(cfg.vnc.problem().is_some(), "{l}");
            assert_eq!(cfg.vnc.no_password_warning(), None, "{l}");
        }
        for l in ["127.0.0.1", "127.0.0.2", " ::1 "] {
            cfg.vnc.listen = l.into();
            assert_eq!(cfg.vnc.problem(), None, "{l}");
        }
        cfg.vnc.listen.clear();
        assert_eq!(Vnc::generate_password().len(), 8);
    }

    #[test]
    fn merge_edits_keeps_changes_made_meanwhile() {
        let base = VmConfig::new("VM", OsType::Linux);
        // The dialog edits memory and the name ...
        let mut edited = base.clone();
        edited.hardware.memory_mib = 6144;
        edited.name = "Renamed".into();
        // ... while the VM was dragged into a group and tagged elsewhere.
        let mut current = base.clone();
        current.group = Some("Work".into());
        current.tags = parse_tags("a, b");
        current.hardware.cpus = 7;
        let merged = merge_edits(&base, &edited, &current).unwrap();
        assert_eq!(merged.group.as_deref(), Some("Work"));
        assert_eq!(merged.tags, ["a", "b"]);
        assert_eq!(merged.hardware.cpus, 7, "untouched sibling field keeps the current value");
        assert_eq!(merged.hardware.memory_mib, 6144);
        assert_eq!(merged.name, "Renamed");

        // An edited field wins over a concurrent change; resetting works.
        let mut edited = current.clone();
        edited.group = None;
        edited.tags = vec!["x".into()];
        let mut now = current.clone();
        now.group = Some("Other".into());
        let merged = merge_edits(&current, &edited, &now).unwrap();
        assert_eq!(merged.group, None);
        assert_eq!(merged.tags, ["x"]);

        // Nothing edited: the current config is kept as is.
        assert_eq!(merge_edits(&base, &base, &current).unwrap(), current);
    }

    #[test]
    fn management_fields_roundtrip_and_stay_out_of_defaults() {
        let plain = toml::to_string_pretty(&VmConfig::new("Plain", OsType::Linux)).unwrap();
        for key in ["group", "tags", "startup", "auto_snapshot"] {
            assert!(!plain.contains(key), "{key} must be skipped when default:\n{plain}");
        }
        let mut cfg = VmConfig::new("Managed", OsType::Linux);
        cfg.group = Some("Work".into());
        cfg.tags = parse_tags("linux, Dev,linux , ,test");
        assert_eq!(cfg.tags, ["linux", "Dev", "test"]);
        cfg.startup = Startup { autostart: true, delay_secs: 30, order: -1, on_host_shutdown: HostShutdown::Save };
        cfg.auto_snapshot = AutoSnapshot { before_start: true, interval_hours: 6, keep: 3 };
        let back: VmConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(cfg, back);
        // Partial tables fall back to defaults.
        let back: VmConfig = toml::from_str(&format!(
            "{}\n[auto_snapshot]\nbefore_start = true\n",
            toml::to_string_pretty(&VmConfig::new("P", OsType::Linux)).unwrap()
        ))
        .unwrap();
        assert_eq!(back.auto_snapshot, AutoSnapshot { before_start: true, interval_hours: 0, keep: 5 });
    }

    #[test]
    fn search_matches_name_tags_and_group() {
        let mut cfg = VmConfig::new("Build Server", OsType::Linux);
        cfg.tags = vec!["Linux".into(), "ci".into()];
        cfg.group = Some("Work".into());
        assert!(cfg.matches_query(""));
        assert!(cfg.matches_query("build"));
        assert!(cfg.matches_query("tag:linux"));
        assert!(cfg.matches_query("tag:linux ci"));
        assert!(cfg.matches_query("linux")); // plain text also looks at tags
        assert!(cfg.matches_query("group:work"));
        assert!(!cfg.matches_query("tag:build"), "tag: looks at tags only");
        assert!(!cfg.matches_query("tag:win"));
        assert!(!cfg.matches_query("build windows"));
    }

    #[test]
    fn named_networks() {
        let mut cfg = VmConfig::new("N", OsType::Linux);
        let plain = toml::to_string_pretty(&cfg).unwrap();
        let net_section = plain.split("[network]").nth(1).unwrap().split("\n[").next().unwrap();
        assert!(!net_section.contains("name"), "no network name by default: {net_section}");
        cfg.network.mode = NetworkMode::HostOnly;
        assert!(cfg.network.name_problem().is_some());
        cfg.network.name = Some("lab".into());
        assert_eq!(cfg.network.name_problem(), None);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(text.contains("mode = \"host-only\""), "{text}");
        let back: VmConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.network, cfg.network);
        assert_eq!("internal".parse::<NetworkMode>().unwrap(), NetworkMode::Internal);
        assert_eq!("hostonly".parse::<NetworkMode>().unwrap(), NetworkMode::HostOnly);
        cfg.network.name = Some("x".repeat(Network::MAX_NAME + 1));
        assert!(cfg.network.name_problem().is_some());
        cfg.network.mode = NetworkMode::User;
        assert_eq!(cfg.network.name_problem(), None, "only named modes need a name");
    }

    #[test]
    fn parses_enum_ids() {
        assert_eq!("Native".parse::<BackendKind>().unwrap(), BackendKind::Native);
        assert!("foo".parse::<DiskFormat>().is_err());
    }

    /// Configurations written while the QEMU backend existed still load,
    /// its options mapped to what the native VMM emulates.
    #[test]
    fn loads_configs_with_qemu_options() {
        let mut cfg = VmConfig::new("Old", OsType::Linux);
        cfg.display.adapter = VideoAdapter::Vmware;
        let text = toml::to_string_pretty(&cfg)
            .unwrap()
            .replace("adapter = \"vmware\"", "adapter = \"cirrus\"")
            .replace("model = \"virtio-net\"", "model = \"rtl8139\"")
            .replace("[backend]\nkind = \"auto\"", "[backend]\nkind = \"qemu\"\naccelerator = \"tcg\"\nextra_args = [\"-s\"]");
        assert!(text.contains("\"qemu\"") && text.contains("\"cirrus\"") && text.contains("\"rtl8139\""), "{text}");
        let back: VmConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.backend.kind, BackendKind::Auto);
        assert_eq!(back.display.adapter, VideoAdapter::Std);
        assert_eq!(back.network.model, NicModel::E1000);
        assert_eq!("qemu".parse::<BackendKind>().unwrap(), BackendKind::Auto);
        assert_eq!("e1000e".parse::<NicModel>().unwrap(), NicModel::E1000);
    }

    #[test]
    fn monitors_default_to_one_and_stay_out_of_the_file() {
        let mut cfg = VmConfig::new("Multi", OsType::Linux);
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(!text.contains("monitors"), "{text}");
        let back: VmConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.display.monitors, 1);
        cfg.display.monitors = 3;
        let back: VmConfig = toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
        assert_eq!(back.display.monitors, 3);
        // Only the VMware SVGA adapter has several.
        assert_eq!(back.display.effective_monitors(), 1);
        cfg.display.adapter = VideoAdapter::Vmware;
        cfg.display.monitors = 9;
        assert_eq!(cfg.display.effective_monitors(), MAX_MONITORS);
    }
}
