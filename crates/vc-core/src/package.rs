//! The portable VirtualCraft package format (`*.vcraft`).
//!
//! A package is a tar archive (optionally gzip compressed) with this layout:
//!
//! ```text
//! virtualcraft-package.toml      manifest (always the first entry)
//! <Name>.vcvm/vm.toml            VM configuration (paths bundle-relative)
//! <Name>.vcvm/disks/...          disk images (VHDX, ...)
//! <Name>.vcvm/boot/...           kernel/initrd for direct boot
//! <Name>.vcvm/...                any other bundle file (NVRAM, ...)
//! checksums.sha256               SHA-256 of every file (always the last entry)
//! ```
//!
//! Disks, kernels and initrds referenced from outside the bundle are embedded
//! into the package, so a package always contains everything the VM needs.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::bundle::{VmBundle, CONFIG_FILE, CONTROL_DIR, RUNTIME_DIR};
use crate::util::{safe_relative_path, sanitize_file_name, to_portable_string, unique_path};

pub const PACKAGE_EXTENSION: &str = "vcraft";
pub const PACKAGE_FORMAT: &str = "virtualcraft-package";
pub const PACKAGE_FORMAT_VERSION: u32 = 1;
const MANIFEST_NAME: &str = "virtualcraft-package.toml";
const CHECKSUMS_NAME: &str = "checksums.sha256";
const BUF_SIZE: usize = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    pub format: String,
    pub format_version: u32,
    pub created: DateTime<Utc>,
    pub creator: String,
    pub vm_id: Uuid,
    pub vm_name: String,
    pub bundle_dir: String,
    pub compressed: bool,
    pub total_size: u64,
    #[serde(rename = "file")]
    pub files: Vec<PackageFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageFile {
    /// Bundle-relative path with `/` separators.
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PackOptions {
    pub compress: bool,
}

/// Progress callback: `(bytes_done, bytes_total)`.
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64);

struct Source {
    rel: String,
    abs: PathBuf,
    size: u64,
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<Source>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap();
        let rel_str = to_portable_string(rel);
        if rel_str == RUNTIME_DIR || rel_str == CONTROL_DIR || rel_str == CONFIG_FILE || rel_str.ends_with(".tmp") {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk(root, &path, out)?;
        } else if ft.is_file() {
            out.push(Source {
                rel: rel_str,
                abs: path.clone(),
                size: entry.metadata()?.len(),
            });
        }
    }
    Ok(())
}

/// Picks a free `dir/name` inside the package for an embedded external file.
fn embed_name(dir: &str, path: &Path, taken: &[Source]) -> String {
    let name = sanitize_file_name(
        &path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into()),
    );
    let mut candidate = format!("{dir}/{name}");
    let mut i = 2;
    while taken.iter().any(|s| s.rel == candidate) {
        candidate = format!("{dir}/{i}-{name}");
        i += 1;
    }
    candidate
}

/// Packs a (stopped) VM bundle into a `.vcraft` file.
pub fn pack(bundle: &VmBundle, output: &Path, opts: &PackOptions, progress: Progress) -> Result<PackageManifest> {
    crate::tpmkey::check_portable(bundle)?;
    let mut sources = Vec::new();
    walk(&bundle.root, &bundle.root, &mut sources)?;
    // A linked clone is packed as a standalone VM: its disks are flattened.
    let mut temp = crate::template::TempFiles::default();
    let flattened = crate::template::flatten_for_pack(bundle, output, &mut temp, &mut |_, _| {})?;
    for (rel, flat) in &flattened {
        if let Some(s) = sources.iter_mut().find(|s| &s.rel == rel) {
            s.size = fs::metadata(flat)?.len();
            s.abs = flat.clone();
        }
    }

    // Embed external files and rewrite the config to bundle-relative paths.
    let mut config = bundle.config.clone();
    if !flattened.is_empty() {
        config.linked_base = None;
    }
    let embed = |path: &mut PathBuf, dir: &str, sources: &mut Vec<Source>| -> Result<()> {
        if bundle.contains(path) {
            *path = bundle.relativize(&bundle.resolve(path));
            return Ok(());
        }
        let abs = bundle.resolve(path);
        let meta = fs::metadata(&abs).with_context(|| format!("{} is missing", abs.display()))?;
        let rel = embed_name(dir, &abs, sources);
        sources.push(Source {
            rel: rel.clone(),
            abs,
            size: meta.len(),
        });
        *path = PathBuf::from(rel);
        Ok(())
    };
    for disk in &mut config.disks {
        embed(&mut disk.file, "disks", &mut sources)?;
    }
    for p in [&mut config.boot.kernel, &mut config.boot.initrd].into_iter().flatten() {
        embed(p, "boot", &mut sources)?;
    }
    if let Some(iso) = &config.boot.iso {
        if bundle.contains(iso) {
            config.boot.iso = Some(bundle.relativize(&bundle.resolve(iso)));
        }
    }
    let config_bytes = toml::to_string_pretty(&config)?.into_bytes();

    let bundle_dir = format!("{}.{}", sanitize_file_name(&config.name), crate::bundle::BUNDLE_EXTENSION);
    let mut files = vec![PackageFile {
        path: CONFIG_FILE.to_string(),
        size: config_bytes.len() as u64,
    }];
    files.extend(sources.iter().map(|s| PackageFile {
        path: s.rel.clone(),
        size: s.size,
    }));
    let manifest = PackageManifest {
        format: PACKAGE_FORMAT.into(),
        format_version: PACKAGE_FORMAT_VERSION,
        created: Utc::now(),
        creator: format!("VirtualCraft {}", crate::VERSION),
        vm_id: config.id,
        vm_name: config.name.clone(),
        bundle_dir: bundle_dir.clone(),
        compressed: opts.compress,
        total_size: files.iter().map(|f| f.size).sum(),
        files,
    };

    let tmp = output.with_extension(format!("{PACKAGE_EXTENSION}.partial"));
    let result = (|| -> Result<()> {
        let file = BufWriter::new(File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?);
        if opts.compress {
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);
            write_entries(&mut builder, &manifest, &config_bytes, &sources, progress)?;
            builder.into_inner()?.finish()?.flush()?;
        } else {
            let mut builder = tar::Builder::new(file);
            write_entries(&mut builder, &manifest, &config_bytes, &sources, progress)?;
            builder.into_inner()?.flush()?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, output)?;
    Ok(manifest)
}

fn header(size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_size(size);
    h.set_mode(0o644);
    h.set_mtime(Utc::now().timestamp().max(0) as u64);
    h.set_entry_type(tar::EntryType::Regular);
    h
}

struct HashingReader<'a, R> {
    inner: R,
    hasher: Sha256,
    done: &'a mut u64,
    total: u64,
    progress: &'a mut dyn FnMut(u64, u64),
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        *self.done += n as u64;
        (self.progress)(*self.done, self.total);
        Ok(n)
    }
}

fn write_entries<W: Write>(
    builder: &mut tar::Builder<W>,
    manifest: &PackageManifest,
    config_bytes: &[u8],
    sources: &[Source],
    progress: Progress,
) -> Result<()> {
    let manifest_bytes = toml::to_string_pretty(manifest)?.into_bytes();
    builder.append_data(&mut header(manifest_bytes.len() as u64), MANIFEST_NAME, &manifest_bytes[..])?;

    let mut checksums = String::new();
    let dir = &manifest.bundle_dir;
    builder.append_data(
        &mut header(config_bytes.len() as u64),
        format!("{dir}/{CONFIG_FILE}"),
        config_bytes,
    )?;
    checksums.push_str(&format!("{:x}  {CONFIG_FILE}\n", Sha256::digest(config_bytes)));

    let mut done = config_bytes.len() as u64;
    for src in sources {
        let file = File::open(&src.abs).with_context(|| format!("read {}", src.abs.display()))?;
        let mut reader = HashingReader {
            inner: BufReader::with_capacity(BUF_SIZE, file),
            hasher: Sha256::new(),
            done: &mut done,
            total: manifest.total_size,
            progress: &mut *progress,
        };
        builder
            .append_data(&mut header(src.size), format!("{dir}/{}", src.rel), &mut reader)
            .with_context(|| format!("pack {}", src.abs.display()))?;
        checksums.push_str(&format!("{:x}  {}\n", reader.hasher.finalize(), src.rel));
    }
    builder.append_data(&mut header(checksums.len() as u64), CHECKSUMS_NAME, checksums.as_bytes())?;
    Ok(())
}

fn open_archive(package: &Path) -> Result<tar::Archive<Box<dyn Read>>> {
    let mut file = File::open(package).with_context(|| format!("open {}", package.display()))?;
    let mut magic = [0u8; 2];
    let gz = file.read_exact(&mut magic).is_ok() && magic == [0x1F, 0x8B];
    drop(file);
    let file = BufReader::with_capacity(BUF_SIZE, File::open(package)?);
    let reader: Box<dyn Read> = if gz {
        Box::new(flate2::read::GzDecoder::new(file))
    } else {
        Box::new(file)
    };
    Ok(tar::Archive::new(reader))
}

fn read_manifest(entry: &mut tar::Entry<Box<dyn Read>>) -> Result<PackageManifest> {
    if entry.path_bytes().as_ref() != MANIFEST_NAME.as_bytes() {
        bail!("not a VirtualCraft package file (manifest missing)");
    }
    let mut text = String::new();
    entry.take(1 << 20).read_to_string(&mut text)?;
    let m: PackageManifest = toml::from_str(&text).context("package manifest is invalid")?;
    if m.format != PACKAGE_FORMAT {
        bail!("unknown package format “{}”", m.format);
    }
    if m.format_version > PACKAGE_FORMAT_VERSION {
        bail!("package requires a newer VirtualCraft version (format {})", m.format_version);
    }
    Ok(m)
}

/// Reads only the manifest of a package.
pub fn inspect(package: &Path) -> Result<PackageManifest> {
    let mut archive = open_archive(package)?;
    let mut entries = archive.entries()?;
    let mut first = entries.next().context("package is empty")??;
    read_manifest(&mut first)
}

/// A package comes from somewhere else: its `vm.toml` must not point the VM at files
/// or folders of this computer. Disks and boot files have to lie inside the
/// package (as `pack` makes them), and so do the files of its snapshots, which
/// are deleted and overwritten with the snapshots. What gives a VM access to
/// this computer (shared folders, USB devices, VNC, an open serial console, no sandbox, autostart) is
/// for this user to decide and is reset. Returns what was reset, for the user.
fn vet_config(staging: &Path) -> Result<Vec<String>> {
    let path = staging.join(CONFIG_FILE);
    let text = fs::read_to_string(&path).with_context(|| format!("package has no {CONFIG_FILE}"))?;
    let mut config: crate::config::VmConfig = toml::from_str(&text).context("the VM configuration in the package is invalid")?;
    let inside = |p: &Path| {
        p.components().all(|c| matches!(c, std::path::Component::Normal(_))) && safe_relative_path(&to_portable_string(p)).is_some()
    };
    let files = config.disks.iter().map(|d| &d.file).chain(config.boot.kernel.iter()).chain(config.boot.initrd.iter());
    for file in files {
        if !inside(file) {
            bail!("the package refers to a file outside of itself: {}", file.display());
        }
    }
    let snapshots = staging.join(crate::snapshot::SNAPSHOTS_FILE);
    if snapshots.exists() {
        let text = fs::read_to_string(&snapshots)?;
        let tree: crate::snapshot::SnapshotTree = toml::from_str(&text).context("the snapshot list in the package is invalid")?;
        for s in &tree.snapshots {
            let files = s.disks.iter().flat_map(|d| [&d.disk, &d.layer]).chain(&s.nvram).chain(&s.tpm).chain(&s.state);
            if let Some(file) = files.into_iter().find(|f| !inside(f)) {
                bail!("a snapshot in the package refers to a file outside of it: {}", file.display());
            }
        }
    }
    // State of a running VM (process ID, ports, dropped files) never comes from a package.
    for dir in [RUNTIME_DIR, CONTROL_DIR].map(|d| staging.join(d)) {
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
    }
    crate::runtime::set_dropped_files(staging, &[])?;

    let mut notes = Vec::new();
    if !config.shares.is_empty() {
        notes.push(format!("{} shared folder(s) removed", config.shares.len()));
        config.shares.clear();
    }
    if config.boot.iso.as_deref().is_some_and(|p| !inside(p)) {
        notes.push("installation ISO outside the package removed".into());
        config.boot.iso = None;
    }
    if !config.usb.is_empty() {
        notes.push("USB devices no longer passed through".into());
        config.usb.clear();
    }
    if std::mem::take(&mut config.vnc.enabled) {
        notes.push("VNC server turned off".into());
    }
    if std::mem::take(&mut config.serial_open) {
        notes.push("serial console closed to other programs".into());
    }
    if std::mem::take(&mut config.startup.autostart) {
        notes.push("automatic start turned off".into());
    }
    if config.sandbox == crate::config::SandboxMode::Off {
        notes.push("sandbox turned on again".into());
        config.sandbox = Default::default();
    }
    if config.hardware.large_pages == crate::config::LargePages::Require {
        // This computer may not have them, and the VM would not start.
        notes.push("large pages no longer required, only used if this computer has them".into());
        config.hardware.large_pages = crate::config::LargePages::Auto;
    }
    config.linked_base = None;
    fs::write(&path, toml::to_string_pretty(&config)?).with_context(|| format!("write {}", path.display()))?;
    Ok(notes)
}

pub struct UnpackResult {
    /// Settings of the package that were reset (see `vet_config`).
    pub notes: Vec<String>,
    pub manifest: PackageManifest,
    pub bundle: VmBundle,
}

/// Extracts a package below `dest_parent` and verifies all checksums.
/// If `new_identity` is set, the VM gets a fresh id (import as copy).
pub fn unpack(package: &Path, dest_parent: &Path, new_identity: bool, progress: Progress) -> Result<UnpackResult> {
    let mut archive = open_archive(package)?;
    let mut entries = archive.entries()?;
    let mut first = entries.next().context("package is empty")??;
    let manifest = read_manifest(&mut first)?;
    drop(first);

    fs::create_dir_all(dest_parent)?;
    let dir_name = sanitize_file_name(&manifest.bundle_dir);
    let target = unique_path(dest_parent, &dir_name);
    let staging = dest_parent.join(format!(".{}.importing-{}", dir_name, Uuid::new_v4().simple()));
    fs::create_dir_all(&staging)?;

    let result = (|| -> Result<Vec<String>> {
        let prefix = format!("{}/", manifest.bundle_dir);
        let mut actual: BTreeMap<String, String> = BTreeMap::new();
        let mut expected: Option<BTreeMap<String, String>> = None;
        let mut done = 0u64;
        let mut buf = vec![0u8; BUF_SIZE];

        for entry in entries {
            let mut entry = entry?;
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            if name == CHECKSUMS_NAME {
                let mut text = String::new();
                entry.read_to_string(&mut text)?;
                expected = Some(
                    text.lines()
                        .filter_map(|l| l.split_once("  "))
                        .map(|(h, p)| (p.to_string(), h.to_string()))
                        .collect(),
                );
                continue;
            }
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                continue;
            }
            if !kind.is_file() {
                bail!("package contains an unsupported entry: {name}");
            }
            let rel = name
                .strip_prefix(&prefix)
                .with_context(|| format!("unexpected path in package: {name}"))?;
            let rel_path = safe_relative_path(rel).with_context(|| format!("unsafe path in package: {name}"))?;
            let out_path = staging.join(&rel_path);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::with_capacity(BUF_SIZE, File::create(&out_path)?);
            let mut hasher = Sha256::new();
            loop {
                let n = entry.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                done += n as u64;
                progress(done, manifest.total_size);
            }
            out.flush()?;
            actual.insert(to_portable_string(&rel_path), format!("{:x}", hasher.finalize()));
        }

        let expected = expected.context("package incomplete (checksums missing)")?;
        for (path, hash) in &expected {
            match actual.get(path) {
                Some(h) if h == hash => {}
                Some(_) => bail!("wrong checksum: {path} (package corrupted)"),
                None => bail!("file missing from package: {path}"),
            }
        }
        if let Some(extra) = actual.keys().find(|k| !expected.contains_key(*k)) {
            bail!("file without checksum in package: {extra}");
        }
        vet_config(&staging)
    })();

    let notes = match result {
        Ok(notes) => notes,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    fs::rename(&staging, &target)?;
    let mut bundle = VmBundle::open(&target)?;
    if new_identity {
        // An encrypted TPM state stays bound to the ID it was encrypted for.
        bundle.config.hardware.tpm_key_vm = crate::tpmkey::origin_for_copy(&bundle)?;
        bundle.config.id = Uuid::new_v4();
        // A copy of a template is a normal VM; its clones belong to the original.
        bundle.config.template = false;
        let _ = fs::remove_file(bundle.root.join(crate::template::TEMPLATE_FILE));
        // New ID, new MAC address: a cloud-init guest must configure itself again (its
        // network config matches the old MAC), so the seed gets a new instance ID.
        if let Some(c) = crate::cloudimg::params(&bundle) {
            crate::cloudimg::reseed(&bundle, &c)?;
        }
        bundle.save()?;
    }
    Ok(UnpackResult { notes, manifest, bundle })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Disk, DiskFormat, DiskInterface, OsType, VmConfig};

    /// A package that claims to be a running VM: its process ID would be ended by “power off”.
    #[test]
    fn packages_cannot_bring_runtime_files() {
        let dir = std::env::temp_dir().join(format!("vc-pack-runtime-{}", Uuid::new_v4()));
        let vm = VmBundle::create(&dir, VmConfig { serial_open: true, ..VmConfig::new("x", OsType::Linux) }).unwrap();
        // As names the packer lets through; they are put right in the archive.
        for name in ["_runtime", "_control"] {
            fs::create_dir_all(vm.root.join(name)).unwrap();
            fs::write(vm.root.join(name).join("runtime.json"), "{}").unwrap();
        }
        let file = dir.join("x.vcraft");
        pack(&vm, &file, &PackOptions::default(), &mut |_, _| {}).unwrap();
        let mut out = tar::Builder::new(Vec::new());
        for entry in open_archive(&file).unwrap().entries().unwrap() {
            let mut entry = entry.unwrap();
            let fix = |s: &str| s.replace("_runtime/", ".runtime/").replace("_control/", ".control/");
            let name = fix(&String::from_utf8_lossy(&entry.path_bytes()));
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            if !name.contains("runtime.json") {
                data = fix(&String::from_utf8(data).unwrap()).into_bytes();
            }
            out.append_data(&mut header(data.len() as u64), name, &data[..]).unwrap();
        }
        fs::write(&file, out.into_inner().unwrap()).unwrap();
        let got = unpack(&file, &dir.join("in"), true, &mut |_, _| {}).unwrap().bundle;
        assert!(!got.runtime_dir().exists() && !got.control_dir().exists() && !got.config.serial_open);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pack_unpack_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("vc-pkg-test-{}", Uuid::new_v4()));
        let external = tmp.join("external.vhdx");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&external, vec![7u8; 300_000]).unwrap();

        let mut cfg = VmConfig::new("Package Test", OsType::Linux);
        cfg.disks.push(Disk {
            file: external.clone(),
            format: DiskFormat::Vhdx,
            interface: DiskInterface::Virtio,
            readonly: false, cdrom: false,
            limit: Default::default(),
        });
        let bundle = VmBundle::create(&tmp.join("src"), cfg).unwrap();
        fs::write(bundle.root.join("nvram.fd"), b"nv").unwrap();

        for compress in [false, true] {
            let pkg = tmp.join(format!("test-{compress}.vcraft"));
            let mut calls = 0;
            let m = pack(&bundle, &pkg, &PackOptions { compress }, &mut |_, _| calls += 1).unwrap();
            assert!(calls > 0);
            assert_eq!(inspect(&pkg).unwrap().vm_id, m.vm_id);

            let out = unpack(&pkg, &tmp.join(format!("dst-{compress}")), true, &mut |_, _| {}).unwrap();
            let disk = &out.bundle.config.disks[0];
            assert!(disk.file.is_relative());
            assert_eq!(fs::read(out.bundle.resolve(&disk.file)).unwrap().len(), 300_000);
            assert_eq!(fs::read(out.bundle.root.join("nvram.fd")).unwrap(), b"nv");
            assert_ne!(out.bundle.config.id, bundle.config.id);
        }

        // Corruption is detected.
        let pkg = tmp.join("test-false.vcraft");
        let mut data = fs::read(&pkg).unwrap();
        let pos = data.windows(4).position(|w| w == [7, 7, 7, 7]).unwrap();
        data[pos] = 8;
        fs::write(&pkg, data).unwrap();
        assert!(unpack(&pkg, &tmp.join("dst-bad"), false, &mut |_, _| {}).is_err());

        fs::remove_dir_all(tmp).unwrap();
    }

    /// Builds a package around `vm.toml` text (with valid checksums).
    fn forged(path: &Path, config: &str, more: &[(&str, &str)]) {
        let manifest = PackageManifest {
            format: PACKAGE_FORMAT.into(),
            format_version: 1,
            created: Utc::now(),
            creator: "test".into(),
            vm_id: Uuid::new_v4(),
            vm_name: "Forged".into(),
            bundle_dir: "Forged.vcvm".into(),
            compressed: false,
            total_size: config.len() as u64,
            files: Vec::new(),
        };
        let mut b = tar::Builder::new(File::create(path).unwrap());
        let m = toml::to_string_pretty(&manifest).unwrap();
        b.append_data(&mut header(m.len() as u64), MANIFEST_NAME, m.as_bytes()).unwrap();
        b.append_data(&mut header(config.len() as u64), format!("Forged.vcvm/{CONFIG_FILE}"), config.as_bytes()).unwrap();
        let mut sums = format!("{:x}  {CONFIG_FILE}\n", Sha256::digest(config.as_bytes()));
        for (name, text) in more {
            b.append_data(&mut header(text.len() as u64), format!("Forged.vcvm/{name}"), text.as_bytes()).unwrap();
            sums += &format!("{:x}  {name}\n", Sha256::digest(text.as_bytes()));
        }
        b.append_data(&mut header(sums.len() as u64), CHECKSUMS_NAME, sums.as_bytes()).unwrap();
        b.finish().unwrap();
    }

    #[test]
    fn a_package_cannot_point_the_vm_at_files_of_this_computer() {
        use crate::config::{Boot, SharedFolder};
        let tmp = std::env::temp_dir().join(format!("vc-pkg-forged-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let outside = std::env::temp_dir().join("secret.vhdx");
        let base = |disk: PathBuf| {
            let mut cfg = VmConfig::new("Forged", OsType::Linux);
            cfg.disks.push(Disk { file: disk, format: DiskFormat::Vhdx, interface: DiskInterface::Virtio, readonly: false, cdrom: false, limit: Default::default() });
            cfg.shares.push(SharedFolder { tag: "host".into(), path: std::env::temp_dir(), readonly: false });
            cfg.usb.push(toml::from_str("vendor = 1\nproduct = 2").unwrap());
            cfg.vnc.enabled = true;
            cfg.startup.autostart = true;
            cfg.sandbox = crate::config::SandboxMode::Off;
            cfg.hardware.large_pages = crate::config::LargePages::Require;
            cfg.hardware.cpu_limit = 50;
            cfg.boot = Boot { iso: Some(outside.clone()), ..Boot::default() };
            cfg
        };
        // Disks outside of the package: absolute and `..`.
        for disk in [outside.clone(), PathBuf::from("../../secret.vhdx"), PathBuf::from("disks/../../x")] {
            let pkg = tmp.join("bad.vcraft");
            forged(&pkg, &toml::to_string_pretty(&base(disk)).unwrap(), &[]);
            let dest = tmp.join("dest-bad");
            assert!(unpack(&pkg, &dest, false, &mut |_, _| {}).is_err());
            // Nothing was left behind.
            assert!(fs::read_dir(&dest).unwrap().next().is_none());
        }
        let config = toml::to_string_pretty(&base(PathBuf::from("disks/disk0.vhdx"))).unwrap();
        // Deleting this snapshot would delete the file.
        let snapshot = |state: &Path| {
            let s = crate::snapshot::Snapshot {
                id: Uuid::new_v4(),
                name: "s".into(),
                created: Utc::now(),
                parent: None,
                disks: Vec::new(),
                nvram: None,
                tpm: None,
                state: Some(state.into()),
                dependents: Vec::new(),
                auto: true,
            };
            toml::to_string(&crate::snapshot::SnapshotTree { current: None, resume: None, snapshots: vec![s] }).unwrap()
        };
        let pkg = tmp.join("snapshot.vcraft");
        forged(&pkg, &config, &[(crate::snapshot::SNAPSHOTS_FILE, &snapshot(&outside))]);
        assert!(unpack(&pkg, &tmp.join("dest-snapshot"), false, &mut |_, _| {}).is_err());
        // What reaches this computer is reset, the VM is imported.
        let pkg = tmp.join("ok.vcraft");
        let more = [
            (crate::snapshot::SNAPSHOTS_FILE, snapshot(Path::new("snapshots/1.vmstate"))),
            (".runtime/runtime.json", "{}".to_string()),
            ("dropped-files.tmp", "[\"/etc/passwd\"]".to_string()),
        ];
        forged(&pkg, &config, &more.each_ref().map(|(n, t)| (*n, t.as_str())));
        let out = unpack(&pkg, &tmp.join("dest-ok"), false, &mut |_, _| {}).unwrap();
        assert!(out.bundle.config.shares.is_empty());
        let cfg = &out.bundle.config;
        assert!(cfg.boot.iso.is_none() && cfg.usb.is_empty() && !cfg.vnc.enabled && !cfg.startup.autostart);
        assert_eq!((cfg.sandbox, out.notes.len()), (Default::default(), 7), "{:?}", out.notes);
        assert_eq!((cfg.hardware.large_pages, cfg.hardware.cpu_limit), (crate::config::LargePages::Auto, 50));
        assert!(!out.bundle.runtime_dir().join("runtime.json").exists());
        assert!(crate::runtime::dropped_files(&out.bundle.root).is_empty());
        assert_eq!(crate::snapshot::load(&out.bundle).unwrap().snapshots.len(), 1);
        assert_eq!(out.bundle.config.disks[0].file, PathBuf::from("disks/disk0.vhdx"));
        fs::remove_dir_all(tmp).unwrap();
    }
}
