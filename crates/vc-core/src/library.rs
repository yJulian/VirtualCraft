//! The VM library: application settings plus the list of registered bundles.
//!
//! Location of `library.toml`:
//! * `VIRTUALCRAFT_HOME` environment variable, if set;
//! * portable mode: next to the executable when a file named
//!   `virtualcraft.portable` exists there (VMs then live in `<exe dir>/VMs`);
//! * otherwise the user's config directory (`%APPDATA%\VirtualCraft`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::bundle::VmBundle;

pub const PORTABLE_MARKER: &str = "virtualcraft.portable";
const LIBRARY_FILE: &str = "library.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppConfig {
    /// Directory with `qemu-system-*` binaries (optional QEMU backend).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_dir: Option<PathBuf>,
    /// Where new VMs are created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_dir: Option<PathBuf>,
    /// Registered bundle directories (relative paths are relative to the
    /// library directory, which keeps portable installations relocatable).
    #[serde(default)]
    pub vms: Vec<PathBuf>,
}

pub struct LibraryEntry {
    pub path: PathBuf,
    pub bundle: Result<VmBundle, String>,
}

pub struct Library {
    base_dir: PathBuf,
    portable: bool,
    /// VMs default to `<base_dir>/VMs` (portable mode or `VIRTUALCRAFT_HOME`).
    self_contained: bool,
    pub config: AppConfig,
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

impl Library {
    /// Opens the library at its default location (see module docs).
    pub fn open_default() -> Result<Self> {
        if let Some(home) = std::env::var_os("VIRTUALCRAFT_HOME") {
            let mut lib = Self::open_at(PathBuf::from(home), false)?;
            lib.self_contained = true;
            return Ok(lib);
        }
        if let Some(dir) = exe_dir().filter(|d| d.join(PORTABLE_MARKER).exists()) {
            return Self::open_at(dir, true);
        }
        let base = directories::BaseDirs::new()
            .context("Benutzerverzeichnis nicht gefunden")?
            .config_dir()
            .join("VirtualCraft");
        Self::open_at(base, false)
    }

    /// Opens a library in `base_dir`; in portable mode VMs live next to it.
    pub fn open_at(base_dir: PathBuf, portable: bool) -> Result<Self> {
        fs::create_dir_all(&base_dir)
            .with_context(|| format!("{} anlegen", base_dir.display()))?;
        let path = base_dir.join(LIBRARY_FILE);
        let config = if path.exists() {
            let text = fs::read_to_string(&path)?;
            toml::from_str(&text).with_context(|| format!("{} ungültig", path.display()))?
        } else {
            AppConfig::default()
        };
        Ok(Library {
            base_dir,
            portable,
            self_contained: portable,
            config,
        })
    }

    pub fn save(&self) -> Result<()> {
        let path = self.base_dir.join(LIBRARY_FILE);
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, toml::to_string_pretty(&self.config)?)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn is_portable(&self) -> bool {
        self.portable
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Directory for new VMs.
    pub fn vm_dir(&self) -> PathBuf {
        if let Some(dir) = &self.config.vm_dir {
            return self.resolve(dir);
        }
        if self.self_contained {
            return self.base_dir.join("VMs");
        }
        directories::UserDirs::new()
            .map(|u| u.home_dir().join("VirtualCraft").join("VMs"))
            .unwrap_or_else(|| self.base_dir.join("VMs"))
    }

    fn resolve(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    fn store_path(&self, p: &Path) -> PathBuf {
        let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        match abs.strip_prefix(&self.base_dir) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => abs,
        }
    }

    /// All registered VMs; bundles that cannot be opened are reported.
    pub fn entries(&self) -> Vec<LibraryEntry> {
        self.config
            .vms
            .iter()
            .map(|p| {
                let path = self.resolve(p);
                let bundle = VmBundle::open(&path).map_err(|e| format!("{e:#}"));
                LibraryEntry { path, bundle }
            })
            .collect()
    }

    pub fn bundles(&self) -> Vec<VmBundle> {
        self.entries().into_iter().filter_map(|e| e.bundle.ok()).collect()
    }

    pub fn contains(&self, root: &Path) -> bool {
        self.config.vms.iter().any(|p| same_path(&self.resolve(p), root))
    }

    /// Registers a bundle directory (no-op if already present).
    pub fn add(&mut self, root: &Path) -> Result<()> {
        VmBundle::open(root)?;
        if !self.contains(root) {
            let stored = self.store_path(root);
            self.config.vms.push(stored);
            self.save()?;
        }
        Ok(())
    }

    /// Unregisters a bundle (files are kept).
    pub fn remove(&mut self, root: &Path) -> Result<()> {
        let before = self.config.vms.len();
        let base = self.base_dir.clone();
        self.config.vms.retain(|p| {
            let abs = if p.is_absolute() { p.clone() } else { base.join(p) };
            !same_path(&abs, root)
        });
        if self.config.vms.len() != before {
            self.save()?;
        }
        Ok(())
    }

    /// Finds a VM by name (case-insensitive), id (prefix) or bundle path.
    pub fn find(&self, query: &str) -> Result<VmBundle> {
        let as_path = Path::new(query);
        if as_path.join(crate::bundle::CONFIG_FILE).is_file() || as_path.is_file() {
            return VmBundle::open(as_path);
        }
        let bundles = self.bundles();
        let q = query.to_lowercase();
        let by_name: Vec<_> = bundles.iter().filter(|b| b.config.name.to_lowercase() == q).collect();
        match by_name.as_slice() {
            [one] => return Ok((*one).clone()),
            [] => {}
            _ => bail!("Mehrere VMs heißen „{query}“ – bitte die ID (oder einen Präfix davon) angeben"),
        }
        let by_id: Vec<_> = bundles
            .iter()
            .filter(|b| q.len() >= 4 && b.config.id.to_string().starts_with(&q))
            .collect();
        match by_id.as_slice() {
            [one] => Ok((*one).clone()),
            [] => bail!("Keine VM „{query}“ gefunden"),
            _ => bail!("„{query}“ ist nicht eindeutig"),
        }
    }

    pub fn contains_id(&self, id: uuid::Uuid) -> bool {
        self.bundles().iter().any(|b| b.config.id == id)
    }
}
