//! VM bundles: a self-contained, portable directory (`Name.vcvm/`) holding
//! the configuration (`vm.toml`), disk images and firmware variables.
//!
//! ```text
//! MyVM.vcvm/
//! ├── vm.toml          configuration
//! ├── disks/           disk images (vhdx, raw)
//! ├── nvram/           UEFI variable store, TPM state (and its key, if encrypted)
//! ├── snapshots/       machine state (memory, devices) of live snapshots
//! ├── .runtime/        transient state of a running VM (never packaged)
//! └── .control/        ports and key of the running VM, only for its user (never packaged)
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::{DiskFormat, VmConfig, CONFIG_FORMAT_VERSION};
use crate::util::{sanitize_file_name, to_portable_string, unique_path};

pub const BUNDLE_EXTENSION: &str = "vcvm";
pub const CONFIG_FILE: &str = "vm.toml";
pub const RUNTIME_DIR: &str = ".runtime";
/// See [`crate::runtime::record`]. The VM process cannot write here.
pub const CONTROL_DIR: &str = ".control";
pub const DISKS_DIR: &str = "disks";
pub const NVRAM_DIR: &str = "nvram";
pub const SNAPSHOTS_DIR: &str = "snapshots";
pub const TPM_STATE_FILE: &str = "tpm2.json";

#[derive(Debug, Clone)]
pub struct VmBundle {
    /// Absolute path of the bundle directory.
    pub root: PathBuf,
    pub config: VmConfig,
}

impl VmBundle {
    /// Creates a new bundle directory below `parent` and writes the config.
    pub fn create(parent: &Path, config: VmConfig) -> Result<Self> {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
        let dir_name = format!("{}.{BUNDLE_EXTENSION}", sanitize_file_name(&config.name));
        let root = std::path::absolute(unique_path(parent, &dir_name))?;
        fs::create_dir_all(root.join(DISKS_DIR))?;
        let bundle = VmBundle { root, config };
        bundle.save()?;
        Ok(bundle)
    }

    /// Opens a bundle given its directory or its `vm.toml`.
    pub fn open(path: &Path) -> Result<Self> {
        let root = if path.is_file() {
            path.parent().unwrap_or(Path::new(".")).to_path_buf()
        } else {
            path.to_path_buf()
        };
        let cfg_path = root.join(CONFIG_FILE);
        let text = fs::read_to_string(&cfg_path)
            .with_context(|| format!("read {}", cfg_path.display()))?;
        let config: VmConfig =
            toml::from_str(&text).with_context(|| format!("{} is invalid", cfg_path.display()))?;
        if config.format_version > CONFIG_FORMAT_VERSION {
            bail!(
                "{} requires a newer VirtualCraft version (format {})",
                cfg_path.display(),
                config.format_version
            );
        }
        Ok(VmBundle {
            root: std::path::absolute(root)?,
            config,
        })
    }

    /// Writes `vm.toml` atomically.
    pub fn save(&self) -> Result<()> {
        crate::template::check_save_allowed(self)?;
        let text = toml::to_string_pretty(&self.config)?;
        let tmp = self.root.join(format!("{CONFIG_FILE}.tmp"));
        fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
        fs::rename(&tmp, self.config_path())?;
        Ok(())
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE)
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.root.join(RUNTIME_DIR)
    }

    pub fn control_dir(&self) -> PathBuf {
        self.root.join(CONTROL_DIR)
    }

    pub fn disks_dir(&self) -> PathBuf {
        self.root.join(DISKS_DIR)
    }

    pub fn nvram_dir(&self) -> PathBuf {
        self.root.join(NVRAM_DIR)
    }

    /// Machine states of live snapshots.
    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join(SNAPSHOTS_DIR)
    }

    /// Persistent state of the VM's TPM 2.0.
    pub fn tpm_state_path(&self) -> PathBuf {
        self.nvram_dir().join(TPM_STATE_FILE)
    }

    /// Resolves a path from the config (relative paths are bundle-relative).
    pub fn resolve(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.root.join(path)
        }
    }

    /// Makes `path` bundle-relative if it lies inside the bundle.
    pub fn relativize(&self, path: &Path) -> PathBuf {
        let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        match abs.strip_prefix(&self.root) {
            Ok(rel) => PathBuf::from(to_portable_string(rel)),
            Err(_) => abs,
        }
    }

    /// Whether `path` (from the config) points inside the bundle.
    pub fn contains(&self, path: &Path) -> bool {
        let abs = std::path::absolute(self.resolve(path)).unwrap_or_default();
        abs.starts_with(&self.root)
    }

    /// Bundle-relative path for the next new disk image.
    pub fn next_disk_path(&self, format: DiskFormat) -> PathBuf {
        let ext = format.extension();
        (0..)
            .map(|i| PathBuf::from(format!("{DISKS_DIR}/disk{i}.{ext}")))
            .find(|p| {
                !self.root.join(p).exists() && !self.config.disks.iter().any(|d| &d.file == p)
            })
            .expect("infinite iterator")
    }

    /// Total size of all disk images on the host.
    pub fn disk_usage(&self) -> u64 {
        self.config
            .disks
            .iter()
            .filter_map(|d| fs::metadata(self.resolve(&d.file)).ok())
            .map(|m| m.len())
            .sum()
    }

    /// Lists problems that would prevent the VM from starting.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for disk in &self.config.disks {
            let p = self.resolve(&disk.file);
            if !p.is_file() {
                problems.push(format!("Disk image missing: {}", p.display()));
            }
        }
        let boot = &self.config.boot;
        for (label, path) in [("ISO-Image", &boot.iso), ("Kernel", &boot.kernel), ("Initrd", &boot.initrd)] {
            if let Some(path) = path {
                let p = self.resolve(path);
                if !p.is_file() {
                    problems.push(format!("{label} missing: {}", p.display()));
                }
            }
        }
        if self.config.disks.is_empty() && boot.iso.is_none() && boot.kernel.is_none() {
            problems.push("Neither a disk, an ISO image nor a kernel is configured".into());
        }
        if self.config.hardware.cpus == 0 {
            problems.push("At least one CPU is required".into());
        }
        if self.config.hardware.cpus > crate::config::MAX_CPUS {
            problems.push(format!("At most {} CPUs are supported", crate::config::MAX_CPUS));
        }
        if self.config.hardware.memory_mib < 16 {
            problems.push("Not enough memory".into());
        }
        problems
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OsType;

    #[test]
    fn create_and_open() {
        let tmp = std::env::temp_dir().join(format!("vc-bundle-test-{}", uuid::Uuid::new_v4()));
        let bundle = VmBundle::create(&tmp, VmConfig::new("My: VM", OsType::Linux)).unwrap();
        assert!(bundle.root.ends_with("My_ VM.vcvm"));
        let again = VmBundle::open(&bundle.root).unwrap();
        assert_eq!(again.config, bundle.config);
        let second = VmBundle::create(&tmp, VmConfig::new("My: VM", OsType::Linux)).unwrap();
        assert!(second.root.ends_with("My_ VM (2).vcvm"));
        fs::remove_dir_all(tmp).unwrap();
    }
}
