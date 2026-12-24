//! Cloud images: official qcow2 images of Linux distributions, imported into
//! a new VM together with a cloud-init NoCloud seed disc.
//!
//! * [`CLOUD_IMAGES`] lists images on the distributions' own HTTPS servers.
//!   They are downloaded with the machinery of [`crate::catalog`] and verified
//!   against the checksum file the distribution publishes (SHA-256 or SHA-512)
//!   before they are used. The cache file name contains the hash, so a newer
//!   image is fetched again and a cached file is never trusted by name alone.
//! * [`create_vm`] imports the image (see `vc_disk::qcow2`) into a sparse VHDX,
//!   grows the disk to the requested size (cloud-init grows the root file
//!   system at the first boot) and attaches the seed disc (`CIDATA`) with user,
//!   SSH keys, a password **hash**, host name and locale.
//! * The settings (without any plain-text password) stay in the bundle
//!   (`cloud/cloud-init.json`), so [`reseed`] can write a fresh seed with a new
//!   instance ID and host name for a clone of the VM.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::catalog::{self, Checksum, Entry, Kind};
use crate::config::{Disk, DiskFormat, DisplayMode, OsType, PortForward, Protocol, VmConfig};
use crate::unattend::{self, sanitize_computer_name, validate_computer_name, validate_linux_user, yaml};
use crate::VmBundle;

const MB: u64 = 1_000_000;

/// Official cloud images (x86-64, qcow2). Edit here when a release changes.
pub const CLOUD_IMAGES: &[Entry] = &[
    Entry {
        id: "ubuntu-cloud",
        name: "Ubuntu Server cloud image",
        version: "24.04 LTS",
        kind: Kind::Linux,
        base: "https://cloud-images.ubuntu.com/noble/current/",
        file: "noble-server-cloudimg-amd64.img",
        size: 608 * MB,
        checksum: Checksum::File("SHA256SUMS"),
    },
    Entry {
        id: "debian-cloud",
        name: "Debian cloud image (genericcloud)",
        version: "13",
        kind: Kind::Linux,
        base: "https://cloud.debian.org/images/cloud/trixie/latest/",
        file: "debian-13-genericcloud-amd64.qcow2",
        size: 342 * MB,
        checksum: Checksum::File("SHA512SUMS"),
    },
    Entry {
        id: "fedora-cloud",
        name: "Fedora Cloud Base",
        version: "45",
        kind: Kind::Linux,
        base: "https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/",
        file: "Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2",
        size: 607 * MB,
        checksum: Checksum::File("Fedora-Cloud-45-1.4-x86_64-CHECKSUM"),
    },
];

pub fn find(id: &str) -> Option<&'static Entry> {
    CLOUD_IMAGES.iter().find(|e| e.id.eq_ignore_ascii_case(id))
}

/// `<library>/CloudImages`.
pub fn cache_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("CloudImages")
}

/// File name in the cache: the distribution's name behind the start of the
/// verified hash.
fn cache_name(hash: &str, file: &str) -> String {
    format!("{}-{file}", &hash[..16.min(hash.len())])
}

/// The cached, already verified image of `entry`, if the distribution's
/// current checksum is known and the file for it exists.
pub fn cached(entry: &Entry, dir: &Path) -> Option<PathBuf> {
    let r = catalog::resolve(entry).ok()?;
    let p = dir.join(cache_name(&r.hash, &r.file));
    p.is_file().then_some(p)
}

/// Downloads `entry` into `dir` (resumable) and returns the path of the image
/// whose checksum matches the one the distribution publishes right now.
pub fn fetch(entry: &Entry, dir: &Path, cancel: &AtomicBool, progress: &mut dyn FnMut(u64, u64)) -> Result<PathBuf> {
    let mut r = catalog::resolve(entry)?;
    r.file = cache_name(&r.hash, &r.file);
    // The URL keeps the distribution's name; only the local name changes.
    r.url = format!("{}{}", entry.base, entry.file);
    catalog::download_resolved(&r, dir, cancel, progress)
}

// ---------------------------------------------------------------- cloud-init

/// What the guest is configured with at its first boot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CloudInit {
    pub user: String,
    /// `$6$…` hash; `None` locks the password login (SSH keys only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    pub hostname: String,
    /// `en_US.UTF-8`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub locale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
}

impl CloudInit {
    /// Builds the settings from a plain password, which is hashed at once.
    pub fn new(user: &str, password: Option<&str>, ssh_keys: Vec<String>, hostname: &str) -> Self {
        CloudInit {
            user: user.to_string(),
            password_hash: password.filter(|p| !p.is_empty()).map(unattend::sha512_crypt),
            ssh_keys,
            hostname: hostname.to_string(),
            locale: String::new(),
            time_zone: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_linux_user(&self.user).map_err(anyhow::Error::msg)?;
        validate_computer_name(&self.hostname, 63).map_err(anyhow::Error::msg)?;
        if self.password_hash.is_none() && self.ssh_keys.is_empty() {
            bail!("Give a password or an SSH public key, otherwise nobody could log in");
        }
        if let Some(h) = &self.password_hash {
            if !h.starts_with("$6$") || h.contains(['\n', '"', ' ']) {
                bail!("The password must be given as a SHA-512 crypt hash ($6$…)");
            }
        }
        for k in &self.ssh_keys {
            check_ssh_key(k)?;
        }
        if !self.locale.is_empty() && !self.locale.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c)) {
            bail!("Invalid locale “{}”", self.locale);
        }
        if let Some(tz) = &self.time_zone {
            if tz.is_empty() || !tz.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c)) {
                bail!("Invalid time zone “{tz}”");
            }
        }
        Ok(())
    }
}

/// One line `<type> <base64> [comment]`; a private key is refused.
pub fn check_ssh_key(key: &str) -> Result<()> {
    let k = key.trim();
    let mut parts = k.split_whitespace();
    let ty = parts.next().unwrap_or_default();
    let data = parts.next().unwrap_or_default();
    let known = ty.starts_with("ssh-") || ty.starts_with("ecdsa-") || ty.starts_with("sk-");
    if k.contains('\n') || !known || data.len() < 16 || !data.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) {
        bail!("“{}” is not an SSH public key (one line “ssh-ed25519 AAAA… comment”)", k.chars().take(24).collect::<String>());
    }
    Ok(())
}

/// The cloud-init `user-data` (cloud-config).
pub fn user_data(c: &CloudInit) -> String {
    let mut s = String::from("#cloud-config\n");
    s += &format!("hostname: {}\nmanage_etc_hosts: true\n", yaml(&c.hostname));
    if !c.locale.is_empty() {
        s += &format!("locale: {}\n", yaml(&c.locale));
    }
    if let Some(tz) = &c.time_zone {
        s += &format!("timezone: {}\n", yaml(tz));
    }
    s += &format!("users:\n  - name: {}\n    shell: /bin/bash\n    sudo: \"ALL=(ALL) NOPASSWD:ALL\"\n", yaml(&c.user));
    match &c.password_hash {
        Some(h) => s += &format!("    lock_passwd: false\n    passwd: {}\n", yaml(h)),
        None => s += "    lock_passwd: true\n",
    }
    if !c.ssh_keys.is_empty() {
        s += "    ssh_authorized_keys:\n";
        for k in &c.ssh_keys {
            s += &format!("      - {}\n", yaml(k.trim()));
        }
    }
    s += &format!("ssh_pwauth: {}\n", c.password_hash.is_some());
    // The root file system grows into the enlarged disk at the first boot.
    s += "growpart:\n  mode: auto\n  devices: [\"/\"]\nresize_rootfs: true\n";
    s
}

/// The NoCloud `meta-data`; a new `instance_id` makes cloud-init configure
/// the guest again (host name, SSH host keys, user).
pub fn meta_data(instance_id: &str, hostname: &str) -> String {
    format!("instance-id: {}\nlocal-hostname: {}\n", yaml(instance_id), yaml(hostname))
}

/// The NoCloud seed disc (volume label `CIDATA`).
pub fn seed_iso(c: &CloudInit, instance_id: &str) -> Result<Vec<u8>> {
    c.validate()?;
    unattend::build_iso(
        "CIDATA",
        vec![
            ("user-data".to_string(), user_data(c).into_bytes()),
            ("meta-data".to_string(), meta_data(instance_id, &c.hostname).into_bytes()),
        ],
    )
}

pub const SEED_FILE: &str = "cloud/cidata.iso";
pub const PARAMS_FILE: &str = "cloud/cloud-init.json";

fn write_seed(bundle: &VmBundle, c: &CloudInit) -> Result<()> {
    let iso = seed_iso(c, &bundle.config.id.to_string())?;
    let dir = bundle.root.join("cloud");
    fs::create_dir_all(&dir)?;
    fs::write(bundle.root.join(SEED_FILE), iso).context("write the cloud-init seed disc")?;
    fs::write(bundle.root.join(PARAMS_FILE), serde_json::to_string_pretty(c)?).context("write cloud-init.json")?;
    Ok(())
}

/// Settings of the VM's seed disc, if it was created from a cloud image.
pub fn params(bundle: &VmBundle) -> Option<CloudInit> {
    serde_json::from_slice(&fs::read(bundle.root.join(PARAMS_FILE)).ok()?).ok()
}

/// Writes a new seed disc for `bundle` from the settings of `from` with the
/// bundle's own ID as instance ID and a host name derived from its name, so a
/// clone configures itself as a new machine. Does nothing when `from` has no
/// cloud-init settings.
pub fn reseed(bundle: &VmBundle, from: &CloudInit) -> Result<()> {
    let mut c = from.clone();
    c.hostname = sanitize_computer_name(&bundle.config.name, 63);
    write_seed(bundle, &c)
}

// ----------------------------------------------------------------- creation

#[derive(Debug, Clone)]
pub struct CloudVmRequest {
    pub name: String,
    /// Directory the bundle is created in.
    pub dest_dir: PathBuf,
    pub cpus: u32,
    pub memory_mib: u64,
    /// Virtual size of the disk; must not be smaller than the image.
    pub disk_bytes: u64,
    pub cloud: CloudInit,
    /// Host port forwarded to the guest's SSH port 22.
    pub ssh_host_port: Option<u16>,
    /// Which image it is made of (shown in the description).
    pub image_label: String,
    /// Serial console only (cloud images have no desktop).
    pub headless: bool,
}

/// Imports `image` (qcow2 or a plain disk image) into a new VM bundle. The
/// caller registers it in the library. `progress` gets `(done, total)` of the
/// import.
pub fn create_vm(req: &CloudVmRequest, image: &Path, progress: &mut dyn FnMut(u64, u64)) -> Result<VmBundle> {
    let name = req.name.trim();
    if name.is_empty() {
        bail!("Please enter a name");
    }
    req.cloud.validate()?;
    if !(1..=crate::config::MAX_CPUS).contains(&req.cpus) || req.memory_mib < 256 {
        bail!("Give at least 1 CPU and 256 MiB of memory");
    }
    let mut cfg = VmConfig::new(name, OsType::Linux);
    cfg.hardware.cpus = req.cpus;
    cfg.hardware.memory_mib = req.memory_mib;
    cfg.description = format!("Cloud image: {}", req.image_label);
    if req.headless {
        cfg.display.mode = DisplayMode::Headless;
    }
    if let Some(p) = req.ssh_host_port {
        cfg.network.forwards.push(PortForward { protocol: Protocol::Tcp, host_port: p, guest_port: 22 });
    }
    let mut bundle = VmBundle::create(&req.dest_dir, cfg)?;
    let result = (|| -> Result<()> {
        let rel = bundle.next_disk_path(DiskFormat::Vhdx);
        let disk = bundle.resolve(&rel);
        if vc_disk::qcow2::is_qcow2(image) {
            vc_disk::tools::import_qcow2(image, &disk, vc_disk::tools::ImportTarget::Vhdx, progress)?;
        } else {
            match vc_disk::tools::detect_format(image)? {
                vc_disk::NativeFormat::Vhdx => vc_disk::tools::flatten(image, &disk, progress)?,
                vc_disk::NativeFormat::Raw => vc_disk::tools::raw_to_vhdx(image, &disk, progress)?,
            }
        }
        let have = vc_disk::tools::info(&disk)?.virtual_size;
        if req.disk_bytes < have {
            bail!(
                "The image is {} large; the disk must be at least that big",
                crate::units::format_size(have)
            );
        }
        if req.disk_bytes > have {
            vc_disk::tools::resize(&disk, req.disk_bytes)?;
        }
        let interface = bundle.config.default_disk_interface();
        bundle.config.disks.push(Disk { file: rel, format: DiskFormat::Vhdx, interface, readonly: false, cdrom: false, limit: Default::default() });
        write_seed(&bundle, &req.cloud)?;
        bundle.config.disks.push(Disk {
            file: PathBuf::from(SEED_FILE),
            format: DiskFormat::Raw,
            interface,
            readonly: true,
            cdrom: true,
            limit: Default::default(),
        });
        bundle.save()
    })();
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&bundle.root);
        return Err(e);
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init() -> CloudInit {
        let mut c = CloudInit::new(
            "tester",
            Some("fake-password-1"),
            vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake test@host".into()],
            "vm-one",
        );
        c.locale = "de_DE.UTF-8".into();
        c.time_zone = Some("Europe/Berlin".into());
        c
    }

    #[test]
    fn password_is_only_stored_as_hash() {
        let c = init();
        let h = c.password_hash.clone().unwrap();
        assert!(h.starts_with("$6$"));
        let ud = user_data(&c);
        assert!(!ud.contains("fake-password-1"));
        assert!(ud.contains(&h) && ud.contains("ssh_pwauth: true") && ud.contains("de_DE.UTF-8"));
        assert!(ud.starts_with("#cloud-config\n") && ud.contains("ssh-ed25519") && ud.contains("resize_rootfs"));
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("fake-password-1"));
        let mut keys_only = c.clone();
        keys_only.password_hash = None;
        let ud = user_data(&keys_only);
        assert!(ud.contains("lock_passwd: true") && ud.contains("ssh_pwauth: false"));
    }

    #[test]
    fn validation_rejects_bad_input() {
        let mut c = init();
        assert!(c.validate().is_ok());
        c.user = "root".into();
        assert!(c.validate().is_err());
        c = init();
        c.hostname = "bad host!".into();
        assert!(c.validate().is_err());
        c = init();
        c.ssh_keys = vec!["-----BEGIN OPENSSH PRIVATE KEY-----".into()];
        assert!(c.validate().is_err());
        c.ssh_keys = vec!["ssh-ed25519 AAAA\nrunme: x".into()];
        assert!(c.validate().is_err());
        c = init();
        c.password_hash = None;
        c.ssh_keys.clear();
        assert!(c.validate().is_err());
        c = init();
        c.password_hash = Some("plain".into());
        assert!(c.validate().is_err());
        c = init();
        c.locale = "x\ny".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn seed_iso_has_the_nocloud_files() {
        let iso = seed_iso(&init(), "11111111-2222-3333-4444-555555555555").unwrap();
        let text = String::from_utf8_lossy(&iso).into_owned();
        assert!(text.contains("CIDATA") && text.contains("instance-id") && text.contains("#cloud-config"));
    }

    #[test]
    fn catalog_entries_are_wellformed() {
        let mut ids = std::collections::HashSet::new();
        for e in CLOUD_IMAGES {
            assert!(ids.insert(e.id));
            assert!(e.base.starts_with("https://") && e.base.ends_with('/'), "{}", e.id);
            assert!(!e.file.contains('*'));
            assert!(matches!(e.checksum, Checksum::File(_)), "{} must be verified against the published checksums", e.id);
        }
        assert!(find("UBUNTU-CLOUD").is_some() && find("nope").is_none());
        assert!(cache_name("0123456789abcdef0123", "x.img").starts_with("0123456789abcdef-"));
    }

    #[test]
    fn creates_a_vm_from_an_image_and_reseeds() {
        let dir = std::env::temp_dir().join(format!("vc-cloud-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let img = dir.join("base.vhdx");
        vc_disk::vhdx::create_dynamic(&img, 8 << 20, vc_disk::vhdx::DEFAULT_BLOCK_SIZE).unwrap();
        let mut req = CloudVmRequest {
            name: "Cloud test".into(),
            dest_dir: dir.join("lib"),
            cpus: 1,
            memory_mib: 512,
            disk_bytes: 4 << 20,
            cloud: init(),
            ssh_host_port: Some(2222),
            image_label: "test".into(),
            headless: true,
        };
        assert!(create_vm(&req, &img, &mut |_, _| {}).unwrap_err().to_string().contains("at least"));
        assert!(!dir.join("lib").join("Cloud test.vcvm").exists(), "nothing left behind");
        req.disk_bytes = 32 << 20;
        let b = create_vm(&req, &img, &mut |_, _| {}).unwrap();
        assert_eq!(vc_disk::tools::info(&b.resolve(&b.config.disks[0].file)).unwrap().virtual_size, 32 << 20);
        assert!(b.config.disks[1].cdrom && b.root.join(SEED_FILE).is_file());
        assert_eq!(b.config.network.forwards[0].guest_port, 22);
        let saved = params(&b).unwrap();
        assert_eq!(saved, req.cloud);
        // A clone gets its own instance ID and host name.
        let mut other = b.clone();
        other.config.id = uuid::Uuid::new_v4();
        other.config.name = "Second VM".into();
        reseed(&other, &saved).unwrap();
        assert_eq!(params(&other).unwrap().hostname, "Second-VM");
        assert_eq!(params(&other).unwrap().password_hash, saved.password_hash);
        // An imported copy (new ID, new MAC) gets a new instance ID too.
        let pkg = dir.join("c.vcraft");
        crate::package::pack(&b, &pkg, &crate::package::PackOptions::default(), &mut |_, _| {}).unwrap();
        let copy = crate::package::unpack(&pkg, &dir.join("copy"), true, &mut |_, _| {}).unwrap().bundle;
        assert_ne!(fs::read(copy.root.join(SEED_FILE)).unwrap(), fs::read(b.root.join(SEED_FILE)).unwrap());
        assert_eq!(params(&copy).unwrap().password_hash, saved.password_hash);
        fs::remove_dir_all(dir).unwrap();
    }
}
