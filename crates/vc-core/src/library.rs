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
    // Older files may also hold `qemu_dir` (removed QEMU backend), ignored.
    /// Where new VMs are created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_dir: Option<PathBuf>,
    /// Registered bundle directories (relative paths are relative to the
    /// library directory, which keeps portable installations relocatable).
    #[serde(default)]
    pub vms: Vec<PathBuf>,
    /// Display order of the VM groups (a VM's group itself is in its
    /// `vm.toml`); groups in use but missing here follow alphabetically,
    /// empty groups stay as long as they are listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Groups that are folded in the VM list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collapsed_groups: Vec<String>,
    /// VirtualCraft's own list of downloadable images is not used.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub official_images_off: bool,
    /// More lists of downloadable images (see [`crate::imagelist`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_lists: Vec<crate::imagelist::ListSetting>,
}

/// Order of the groups in the VM list: the stored order, then groups only
/// used by VMs (e.g. from imported packages) alphabetically.
pub fn ordered_groups<'a>(stored: &[String], in_use: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in stored {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(g)) {
            out.push(g.clone());
        }
    }
    let mut extra: Vec<String> = Vec::new();
    for g in in_use {
        if !out.iter().chain(&extra).any(|o| o.eq_ignore_ascii_case(g)) {
            extra.push(g.to_string());
        }
    }
    extra.sort_by_key(|g| g.to_lowercase());
    out.extend(extra);
    out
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
            return Self::open_home(PathBuf::from(home));
        }
        if let Some(dir) = exe_dir().filter(|d| d.join(PORTABLE_MARKER).exists()) {
            return Self::open_at(dir, true);
        }
        let base = directories::BaseDirs::new()
            .context("user directory not found")?
            .config_dir()
            .join("VirtualCraft");
        Self::open_at(base, false)
    }

    /// Opens a self-contained library in `home` (what `VIRTUALCRAFT_HOME` selects).
    pub fn open_home(home: PathBuf) -> Result<Self> {
        let mut lib = Self::open_at(home, false)?;
        lib.self_contained = true;
        Ok(lib)
    }

    /// Opens a library in `base_dir`; in portable mode VMs live next to it.
    pub fn open_at(base_dir: PathBuf, portable: bool) -> Result<Self> {
        fs::create_dir_all(&base_dir)
            .with_context(|| format!("create {}", base_dir.display()))?;
        let path = base_dir.join(LIBRARY_FILE);
        let config = if path.exists() {
            let text = fs::read_to_string(&path)?;
            toml::from_str(&text).with_context(|| format!("{} is invalid", path.display()))?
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

    /// Unregisters a bundle (files are kept). A template with linked clones
    /// stays (see [`crate::template::guard_removal_in`]).
    pub fn remove(&mut self, root: &Path) -> Result<()> {
        self.check_removable(root, false)?;
        self.unregister(root)
    }

    /// Removes a VM from the library and, with `delete_files`, deletes its
    /// folder. The one place that does this: it refuses a template that
    /// linked clones depend on, so no caller can forget the check.
    pub fn remove_vm(&mut self, root: &Path, delete_files: bool) -> Result<()> {
        self.check_removable(root, delete_files)?;
        self.unregister(root)?;
        if delete_files {
            std::fs::remove_dir_all(root).with_context(|| format!("delete {}", root.display()))?;
        }
        Ok(())
    }

    fn check_removable(&self, root: &Path, delete_files: bool) -> Result<()> {
        match VmBundle::open(root) {
            Ok(b) => {
                let known = self.bundles();
                if delete_files {
                    crate::template::release_for_removal_in(&b, &known)
                } else {
                    crate::template::guard_removal_in(&b, &known)
                }
            }
            // Unreadable but with a clone list: it may well be a template.
            Err(_) if root.join(crate::template::TEMPLATE_FILE).exists() => {
                bail!("{} looks like a template but its vm.toml cannot be read; not removing it", root.display())
            }
            Err(_) => Ok(()),
        }
    }

    fn unregister(&mut self, root: &Path) -> Result<()> {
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
            _ => bail!("Multiple VMs are named “{query}” – please specify the ID (or a prefix of it)"),
        }
        let by_id: Vec<_> = bundles
            .iter()
            .filter(|b| q.len() >= 4 && b.config.id.to_string().starts_with(&q))
            .collect();
        match by_id.as_slice() {
            [one] => Ok((*one).clone()),
            [] => bail!("No VM “{query}” found"),
            _ => bail!("“{query}” is ambiguous"),
        }
    }

    pub fn contains_id(&self, id: uuid::Uuid) -> bool {
        self.bundles().iter().any(|b| b.config.id == id)
    }

    /// All groups in display order (see [`ordered_groups`]).
    pub fn groups(&self) -> Vec<String> {
        let bundles = self.bundles();
        ordered_groups(&self.config.groups, bundles.iter().filter_map(|b| b.config.group.as_deref()))
    }

    pub fn is_group_collapsed(&self, group: &str) -> bool {
        self.config.collapsed_groups.iter().any(|g| g.eq_ignore_ascii_case(group))
    }

    pub fn set_group_collapsed(&mut self, group: &str, collapsed: bool) -> Result<()> {
        self.config.collapsed_groups.retain(|g| !g.eq_ignore_ascii_case(group));
        if collapsed {
            self.config.collapsed_groups.push(group.to_string());
        }
        self.save()
    }

    /// Makes sure a group is in the stored order (new groups go last).
    pub fn add_group(&mut self, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            bail!("The group needs a name");
        }
        if !self.config.groups.iter().any(|g| g.eq_ignore_ascii_case(name)) {
            self.config.groups.push(name.to_string());
            self.save()?;
        }
        Ok(())
    }

    /// Puts a VM into a group (`None`: out of any group); the group is
    /// created if needed. Spelling follows an existing group of that name.
    pub fn set_vm_group(&mut self, vm: &VmBundle, group: Option<&str>) -> Result<()> {
        let mut vm = VmBundle::open(&vm.root)?;
        let group = group.map(str::trim).filter(|g| !g.is_empty());
        let known = self.groups();
        vm.config.group = group.map(|g| known.iter().find(|s| s.eq_ignore_ascii_case(g)).cloned().unwrap_or_else(|| g.to_string()));
        if let Some(g) = &vm.config.group {
            self.add_group(g)?;
        }
        vm.save()
    }

    /// Renames a group everywhere: stored order, folded state and the VMs.
    pub fn rename_group(&mut self, old: &str, new: &str) -> Result<()> {
        let new = new.trim();
        if new.is_empty() {
            bail!("The group needs a name");
        }
        let taken = self.groups().iter().any(|g| g.eq_ignore_ascii_case(new) && !g.eq_ignore_ascii_case(old));
        if taken {
            bail!("There is already a group “{new}”");
        }
        for b in self.bundles() {
            if b.config.group.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(old)) {
                let mut b = b;
                b.config.group = Some(new.to_string());
                b.save()?;
            }
        }
        let mut found = false;
        for g in &mut self.config.groups {
            if g.eq_ignore_ascii_case(old) {
                *g = new.to_string();
                found = true;
            }
        }
        if !found {
            self.config.groups.push(new.to_string());
        }
        for g in &mut self.config.collapsed_groups {
            if g.eq_ignore_ascii_case(old) {
                *g = new.to_string();
            }
        }
        self.save()
    }

    /// Deletes a group; its VMs are kept and become ungrouped.
    pub fn delete_group(&mut self, name: &str) -> Result<()> {
        for b in self.bundles() {
            if b.config.group.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(name)) {
                let mut b = b;
                b.config.group = None;
                b.save()?;
            }
        }
        self.config.groups.retain(|g| !g.eq_ignore_ascii_case(name));
        self.config.collapsed_groups.retain(|g| !g.eq_ignore_ascii_case(name));
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{OsType, VmConfig};

    fn temp_library() -> (PathBuf, Library) {
        let dir = std::env::temp_dir().join(format!("vc-lib-test-{}", uuid::Uuid::new_v4()));
        let lib = Library::open_at(dir.clone(), false).unwrap();
        (dir, lib)
    }

    fn add_vm(lib: &mut Library, dir: &Path, name: &str, group: Option<&str>) -> VmBundle {
        let mut cfg = VmConfig::new(name, OsType::Linux);
        cfg.group = group.map(str::to_string);
        let b = VmBundle::create(&dir.join("VMs"), cfg).unwrap();
        lib.add(&b.root).unwrap();
        b
    }

    #[test]
    fn group_order_and_lifecycle() {
        let (dir, mut lib) = temp_library();
        let a = add_vm(&mut lib, &dir, "A", Some("Zed"));
        let b = add_vm(&mut lib, &dir, "B", None);
        // Groups only used by VMs come after the stored ones, alphabetically.
        lib.add_group("Work").unwrap();
        lib.add_group("work").unwrap();
        assert_eq!(lib.groups(), ["Work", "Zed"]);

        lib.set_vm_group(&b, Some("zed")).unwrap();
        assert_eq!(lib.find("B").unwrap().config.group.as_deref(), Some("Zed"), "spelling of the existing group is kept");
        lib.set_vm_group(&b, Some("Lab")).unwrap();
        assert_eq!(lib.groups(), ["Work", "Zed", "Lab"]);

        lib.set_group_collapsed("Work", true).unwrap();
        assert!(lib.is_group_collapsed("work"));
        lib.rename_group("Work", "Office").unwrap();
        assert!(lib.is_group_collapsed("Office"));
        assert!(lib.rename_group("Office", "lab").is_err());
        assert_eq!(lib.groups(), ["Office", "Zed", "Lab"]);

        // Deleting a group never deletes VMs.
        lib.delete_group("Zed").unwrap();
        assert_eq!(lib.groups(), ["Office", "Lab"]);
        assert_eq!(lib.bundles().len(), 2);
        assert_eq!(lib.find("A").unwrap().config.group, None);
        assert!(a.root.exists());

        // Survives a reload.
        let again = Library::open_at(dir.clone(), false).unwrap();
        assert_eq!(again.config.groups, ["Office", "Lab"]);
        assert_eq!(again.config.collapsed_groups, ["Office"]);
        let _ = fs::remove_dir_all(dir);
    }
}
