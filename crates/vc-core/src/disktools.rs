//! Disk tools on the disks of a VM bundle (resize, compact, convert), shared
//! by the GUI and the CLI. The VM must be off; callers check that.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use vc_disk::{tools, vhdx};

use crate::units::format_size;
use crate::{snapshot, Disk, DiskFormat, VmBundle};

/// A tool run on one disk of a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskOp {
    /// Grow the virtual size to this many bytes.
    Resize { new_bytes: u64 },
    Compact,
    /// RAW to VHDX or VHDX to RAW; the disk entry points to the new file.
    Convert { to: DiskFormat },
}

impl DiskOp {
    pub fn title(&self) -> &'static str {
        match self {
            DiskOp::Resize { .. } => "Resize disk",
            DiskOp::Compact => "Compact disk",
            DiskOp::Convert { .. } => "Convert disk",
        }
    }
}

/// Free bytes the user may take on the volume of `dir` (`None`: unknown).
#[cfg(windows)]
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(dir: *const u16, available: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut available = 0;
    let none = std::ptr::null_mut();
    // SAFETY: the path is NUL-terminated, the output lives through the call.
    (unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, none, none) } != 0).then_some(available)
}

#[cfg(unix)]
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: a plain structure for the output, a NUL-terminated path.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(path.as_ptr(), &mut s) } == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64)
}

fn disk(vm: &VmBundle, index: usize) -> Result<&Disk> {
    vm.config.disks.get(index).with_context(|| format!("Disk {index} does not exist"))
}

/// Why the tools cannot be used on disk `index` (`None`: they can).
pub fn blocker(vm: &VmBundle, index: usize) -> Result<Option<String>> {
    if vm.config.template {
        return Ok(Some("A template is write-protected; turn template mode off first".into()));
    }
    let d = disk(vm, index)?;
    if d.cdrom {
        return Ok(Some("CD/DVD images are read-only media".into()));
    }
    if !matches!(d.format, DiskFormat::Vhdx | DiskFormat::Raw) {
        return Ok(Some(format!("The disk tools support VHDX and RAW images, not {}", d.format.label())));
    }
    let path = vm.resolve(&d.file);
    if !path.is_file() {
        return Ok(Some("The image file does not exist".into()));
    }
    if snapshot::load(vm)?.snapshots.iter().any(|s| s.disks.iter().any(|sd| sd.disk == d.file)) {
        return Ok(Some(
            "This disk is part of a snapshot chain. Delete the snapshots of the VM first (their data is merged into the disk)."
                .into(),
        ));
    }
    if d.format == DiskFormat::Vhdx && vhdx::parent_of(&path)?.is_some() {
        return Ok(Some("This is a differencing disk that depends on a parent image".into()));
    }
    Ok(None)
}

/// Current virtual size of disk `index` in bytes.
pub fn virtual_size(vm: &VmBundle, index: usize) -> Result<u64> {
    Ok(tools::info(&vm.resolve(&disk(vm, index)?.file))?.virtual_size)
}

/// Unused file name next to `file` with the extension of `format`.
fn converted_path(vm: &VmBundle, file: &Path, format: DiskFormat) -> PathBuf {
    let ext = format.extension();
    let mut candidate = file.with_extension(ext);
    for n in 2.. {
        if !vm.resolve(&candidate).exists() && !vm.config.disks.iter().any(|d| d.file == candidate) {
            break;
        }
        candidate = file.with_extension(format!("{n}.{ext}"));
    }
    candidate
}

/// Runs `op` on disk `index` and returns a message for the user.
pub fn run(vm: &mut VmBundle, index: usize, op: &DiskOp, progress: &mut dyn FnMut(u64, u64)) -> Result<String> {
    crate::template::refuse_if_template(vm, "change the disks of")?;
    if let Some(reason) = blocker(vm, index)? {
        bail!("{reason}");
    }
    let d = disk(vm, index)?.clone();
    let path = vm.resolve(&d.file);
    let name = d.file.display();
    match op {
        DiskOp::Resize { new_bytes } => {
            let old = tools::info(&path)?.virtual_size;
            if *new_bytes <= old {
                bail!("The new size must be larger than the current {} (shrinking is not supported)", format_size(old));
            }
            let size = tools::resize(&path, *new_bytes)?;
            Ok(format!(
                "{name} is now {}. Extend the partition and file system inside the guest to use the space.",
                format_size(size)
            ))
        }
        DiskOp::Compact => {
            if d.format != DiskFormat::Vhdx {
                bail!("Only VHDX images can be compacted");
            }
            let r = tools::compact(&path, progress)?;
            Ok(if r.after < r.before {
                format!("{name} compacted: {} to {}", format_size(r.before), format_size(r.after))
            } else {
                format!("{name} is already compact ({})", format_size(r.before))
            })
        }
        DiskOp::Convert { to } => {
            let new_file = converted_path(vm, &d.file, *to);
            let target = vm.resolve(&new_file);
            match (d.format, to) {
                (DiskFormat::Raw, DiskFormat::Vhdx) => tools::raw_to_vhdx(&path, &target, progress)?,
                (DiskFormat::Vhdx, DiskFormat::Raw) => tools::vhdx_to_raw(&path, &target, progress)?,
                _ => bail!("Conversion from {} to {} is not supported", d.format.label(), to.label()),
            }
            let saved = vm.config.disks[index].clone();
            vm.config.disks[index].file = new_file.clone();
            vm.config.disks[index].format = *to;
            if let Err(e) = vm.save() {
                vm.config.disks[index] = saved;
                let _ = std::fs::remove_file(&target);
                return Err(e).context("save the VM configuration");
            }
            Ok(format!("{name} converted to {}. The old image was kept.", new_file.display()))
        }
    }
}
