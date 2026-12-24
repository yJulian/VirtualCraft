//! Live snapshots of the native VM: saving the complete machine state of a
//! paused VM (devices, processors, memory) and restoring it into a freshly
//! built VM of the same configuration before it starts.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use vc_core::Uuid;
use vc_core::tpmkey::StateAccess;
use vc_disk::DiskImage;
use vc_tpm::statefile;

use crate::bus::MmioDevice;
use crate::devices::ioapic::IOAPIC_BASE;
use crate::devices::pvpanic::PVPANIC_PORT;
use crate::state::{StateReader, StateWriter};
use crate::vm::Vm;
use crate::hv::cpumodel::{self, CpuFingerprint, CpuModel};

/// The processor a saved state was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedCpu {
    pub model: CpuModel,
    /// Absent in states from before CPU models.
    pub features: Option<CpuFingerprint>,
    /// The guest saw VT-x/AMD-V. KVM showed it to every `host` guest before
    /// the setting existed: such states continue with it.
    pub nested: bool,
}

impl SavedCpu {
    fn from_machine(machine: &Value) -> Result<SavedCpu> {
        let cpu = &machine["cpu"];
        let model = match cpu["model"].as_str() {
            Some(m) => m.parse().map_err(|e: String| anyhow::anyhow!("saved state: {e}"))?,
            None => CpuModel::Host,
        };
        let features = match cpu.get("features") {
            Some(f) => Some(serde_json::from_value(f.clone()).context("saved state: CPU features")?),
            None => None,
        };
        let nested = cpu["nested"].as_bool().unwrap_or(false) || features.as_ref().is_some_and(CpuFingerprint::nested);
        Ok(SavedCpu { model, features, nested })
    }

    /// Reads the processor of the state at `path` (cheap: one section). An
    /// encrypted state says it without a key; whether that is true shows
    /// when the VM starts.
    pub fn read(path: &Path) -> Result<SavedCpu> {
        match statefile::probe(path)? {
            Some(header) => SavedCpu::from_machine(&header.info),
            None => SavedCpu::from_state(&mut StateReader::open(path)?),
        }
    }

    pub(crate) fn from_state(state: &mut StateReader) -> Result<SavedCpu> {
        SavedCpu::from_machine(&state.json("machine")?)
    }
}

/// Checks the whole state at `path` before a VM starts from it, if it is
/// encrypted: damage shows here, while nothing has changed yet, and not when
/// half of the memory is loaded.
pub fn verify(path: &Path, access: &StateAccess) -> Result<()> {
    match access.open(path)? {
        Some(mut r) => r.verify(0..r.len()),
        None => Ok(()),
    }
}

/// A saved state needs CPU features this host cannot give the guest: the
/// VM must not start from it (a cold boot would lose it).
#[derive(Debug)]
pub struct CpuMismatch(pub String);

impl std::fmt::Display for CpuMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CpuMismatch {}

/// Checks before a start whether this host can continue the state at
/// `path` with a VM of these settings (CPU model from the state).
pub fn check_resume_cpu(path: &Path, cpus: u32, enlightenments: bool) -> Result<()> {
    let saved = SavedCpu::read(path)?;
    let Some(features) = saved.features else { return Ok(()) };
    if saved.nested {
        if let Err(e) = crate::probe().nested {
            return Err(CpuMismatch(format!("the guest was saved with nested virtualization: {e}")).into());
        }
    }
    let now = crate::vm::cpu_fingerprint(cpus, enlightenments, saved.model, saved.nested)?;
    cpumodel::compatible(&features, &now).map_err(|e| CpuMismatch(e).into())
}

/// A disk image the VMM can close and reopen while the VM is paused: a
/// live snapshot renames the file underneath.
#[derive(Clone)]
pub(crate) struct DiskSlot {
    image: Arc<Mutex<Option<Box<dyn DiskImage>>>>,
    size: u64,
    read_only: bool,
    granularity: u64,
    discard_writes: bool,
}

impl DiskSlot {
    pub fn new(image: Box<dyn DiskImage>) -> Self {
        DiskSlot {
            size: image.size(),
            read_only: image.is_read_only(),
            granularity: image.discard_granularity(),
            discard_writes: image.discard_writes_zeros(),
            image: Arc::new(Mutex::new(Some(image))),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut dyn DiskImage) -> Result<T>) -> Result<T> {
        match self.image.lock().unwrap().as_mut() {
            Some(d) => f(d.as_mut()),
            None => bail!("disk is detached for a snapshot"),
        }
    }
}

impl DiskImage for DiskSlot {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.with(|d| d.read_at(offset, buf))
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.with(|d| d.write_at(offset, data))
    }

    fn flush(&mut self) -> Result<()> {
        self.with(|d| d.flush())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.with(|d| d.discard(offset, len))
    }

    fn write_zeroes(&mut self, offset: u64, len: u64) -> Result<()> {
        self.with(|d| d.write_zeroes(offset, len))
    }

    fn discard_granularity(&self) -> u64 {
        self.granularity
    }

    fn discard_writes_zeros(&self) -> bool {
        self.discard_writes
    }
}

/// Devices that a VM may have although the saved state does not know them:
/// the guest never saw them and looks for them at its next boot. (The other
/// way round, a missing device, is a hardware change.)
fn may_be_added(device: &str) -> bool {
    use crate::vm::{DEVFN_RNG, DEVFN_VSOCK, SLOT_BALLOON};
    device == format!("pio:{PVPANIC_PORT:x}")
        || [SLOT_BALLOON << 3, DEVFN_RNG, DEVFN_VSOCK].iter().any(|devfn| device == format!("pci:{devfn:x}"))
}

/// Takes such devices out of the description of this machine.
fn forget_added_devices(saved: &Value, now: &mut Value) {
    let (Some(old), Some(devices)) = (saved["devices"].as_array(), now["devices"].as_array_mut()) else { return };
    devices.retain(|n| old.contains(n) || !n.as_str().is_some_and(may_be_added));
}

impl Vm {
    /// Description of the machine a state belongs to: CPUs, memory layout
    /// and the device state sections.
    fn machine(&self) -> Value {
        let s = &self.shared;
        let mut devices: Vec<String> = Vec::new();
        for (base, d) in s.bus.pio_devices() {
            if d.lock().unwrap().save_state().is_some() {
                devices.push(format!("pio:{base:x}"));
            }
        }
        for (base, d) in s.bus.mmio_devices().filter(|(b, _)| *b != IOAPIC_BASE) {
            if d.lock().unwrap().save_state().is_some() {
                devices.push(format!("mmio:{base:x}"));
            }
        }
        if let Some(pci) = s.bus.pci() {
            devices.extend(pci.slots().iter().map(|slot| format!("pci:{:x}", slot.devfn)));
        }
        let ram: Vec<(u64, u64)> = s.mem.regions().map(|(gpa, size, _)| (gpa, size)).collect();
        // Processor state is in the hypervisor's own format.
        let mut machine = json!({ "hypervisor": s.hv.hypervisor(), "cpus": s.cpus, "ram": ram, "devices": devices });
        if s.enlightened {
            // Different CPUID and synthetic processor state (absent in
            // older states, which never had it).
            machine["enlightenments"] = json!(true);
        }
        // The processor model (part of the hardware) and the feature set the
        // guest saw (compared by `compatible`, not equality). Older states
        // have neither: `host`, unchecked.
        machine["cpu"] = json!({ "model": s.cpu_model.id(), "features": s.cpu_fingerprint });
        if s.nested {
            machine["cpu"]["nested"] = json!(true);
        }
        machine
    }

    /// Writes devices, processors and memory to `path`, for the snapshot
    /// with this ID; encrypted if the TPM state is. The VM must be paused
    /// with [`Vm::pause_sync`].
    pub fn save_state(&self, path: &Path, snapshot: Uuid) -> Result<()> {
        // Normally drained by pause_sync already; no request may be in
        // flight while the device locks are held below.
        self.drain_disks();
        let s = &self.shared;
        // Before a file exists: a state without all of the processor is no state.
        s.hv.check_save()?;
        if let Some(f) = &self.flash {
            f.lock().unwrap().persist();
        }
        let machine = self.machine();
        // Holding every device lock (the IOAPIC last, as interrupt sources
        // lock it after their own) stops timers and the network thread
        // from changing device state or guest memory meanwhile.
        let pio: Vec<_> = s.bus.pio_devices().map(|(base, d)| (base, d.lock().unwrap())).collect();
        let mmio: Vec<_> =
            s.bus.mmio_devices().filter(|(b, _)| *b != IOAPIC_BASE).map(|(base, d)| (base, d.lock().unwrap())).collect();
        let pci: Vec<_> = match s.bus.pci() {
            Some(p) => p.slots().iter().map(|slot| (slot.devfn, slot.dev.lock().unwrap())).collect(),
            None => Vec::new(),
        };
        let ioapic = s.ioapic.lock().unwrap();

        let mut w = match &self.state_key {
            Some(key) => StateWriter::create_sealed(path, key, snapshot.into_bytes(), &machine)?,
            None => StateWriter::create(path)?,
        };
        w.json("machine", &machine)?;
        for (base, d) in &pio {
            if let Some(state) = d.save_state() {
                w.json(&format!("pio:{base:x}"), &state)?;
            }
        }
        for (base, d) in &mmio {
            if let Some(state) = d.save_state() {
                w.json(&format!("mmio:{base:x}"), &state)?;
            }
            if let Some(blob) = d.save_blob() {
                w.bytes(&format!("mmio:{base:x}:data"), &blob)?;
            }
        }
        for (devfn, d) in &pci {
            w.json(&format!("pci:{devfn:x}"), &d.save_state())?;
            if let Some(blob) = d.save_blob() {
                w.bytes(&format!("pci:{devfn:x}:data"), &blob)?;
            }
        }
        if let Some(crash) = self.guest_crash() {
            w.json("guest-crash", &serde_json::to_value(crash)?)?;
        }
        w.json("ioapic", &ioapic.save_state().expect("IOAPIC state"))?;
        s.hv.save_vm(&mut w).context("hypervisor")?;
        for vp in 0..s.cpus {
            s.hv.save_cpu(vp, &mut w).with_context(|| format!("vCPU {vp}"))?;
        }
        for (gpa, size, _) in s.mem.regions() {
            w.pages(&format!("ram:{gpa:x}"), size, |off, buf| s.mem.read(gpa + off, buf))?;
        }
        w.finish()
    }

    /// Loads a state saved by [`Vm::save_state`] into this VM, which must be
    /// built from the same configuration and not started yet.
    pub fn restore_state(&self, r: &mut StateReader) -> Result<()> {
        let s = &self.shared;
        let mut now = self.machine();
        let mut saved = r.json("machine")?;
        if saved.get("hypervisor").is_none() {
            // States from before the hypervisor abstraction are all WHPX.
            saved["hypervisor"] = json!("WHPX");
        }
        if saved["hypervisor"] != now["hypervisor"] {
            bail!(
                "the saved state was made on {}, this VM runs on {}",
                saved["hypervisor"].as_str().unwrap_or("?"),
                s.hv.hypervisor()
            );
        }
        let saved_cpu = SavedCpu::from_machine(&saved)?;
        if saved_cpu.model != s.cpu_model {
            bail!(
                "the saved state has CPU model {}, this VM was built with {}",
                saved_cpu.model.id(),
                s.cpu_model.id()
            );
        }
        if saved_cpu.nested != s.nested {
            bail!("the saved state and this VM differ in nested virtualization");
        }
        if let Some(features) = &saved_cpu.features {
            cpumodel::compatible(features, &s.cpu_fingerprint).map_err(CpuMismatch)?;
        }
        for m in [&mut saved, &mut now] {
            if let Some(o) = m.as_object_mut() {
                o.remove("cpu");
            }
        }
        forget_added_devices(&saved, &mut now);
        if saved != now {
            bail!("the saved state belongs to a different hardware configuration");
        }
        // Devices write to disk what they get (UEFI variables). They only do
        // if all of it is genuine; the memory shows that while it is loaded.
        r.verify(false)?;
        for (gpa, size, _) in s.mem.regions() {
            r.pages(
                &format!("ram:{gpa:x}"),
                size,
                |off, buf| s.mem.read(gpa + off, buf),
                |off, data| s.mem.write(gpa + off, data),
            )?;
        }
        for (base, d) in s.bus.pio_devices() {
            let name = format!("pio:{base:x}");
            if r.has(&name) {
                d.lock().unwrap().restore_state(&r.json(&name)?).with_context(|| name.clone())?;
            }
        }
        for (base, d) in s.bus.mmio_devices().filter(|(b, _)| *b != IOAPIC_BASE) {
            let name = format!("mmio:{base:x}");
            let mut d = d.lock().unwrap();
            if r.has(&format!("{name}:data")) {
                d.restore_blob(&r.bytes(&format!("{name}:data"))?).with_context(|| name.clone())?;
            }
            if r.has(&name) {
                d.restore_state(&r.json(&name)?).with_context(|| name.clone())?;
            }
        }
        if let Some(pci) = s.bus.pci() {
            for slot in pci.slots() {
                let name = format!("pci:{:x}", slot.devfn);
                let mut d = slot.dev.lock().unwrap();
                if !r.has(&name) {
                    // Added since the snapshot (see `forget_added_devices`):
                    // it must not decode addresses the guest uses otherwise.
                    d.config_mut().set_u16(0x04, 0);
                    continue;
                }
                if r.has(&format!("{name}:data")) {
                    d.restore_blob(&r.bytes(&format!("{name}:data"))?).with_context(|| name.clone())?;
                }
                d.restore_state(&r.json(&name)?).with_context(|| name.clone())?;
            }
            pci.refresh_windows();
        }
        // Devices may have raised interrupt lines while restoring; the
        // IOAPIC and the local APICs get their exact saved state last.
        s.ioapic.lock().unwrap().restore_state(&r.json("ioapic")?).context("IOAPIC")?;
        s.hv.restore_vm(r).context("hypervisor")?;
        for vp in 0..s.cpus {
            s.hv.restore_cpu(vp, r).with_context(|| format!("vCPU {vp}"))?;
        }
        if r.has("guest-crash") {
            self.set_guest_crash(serde_json::from_value(r.json("guest-crash")?).ok());
        }
        // The TSC continues where it was saved (the guest's monotonic clock
        // must not jump), so the wall clock is as old as the snapshot.
        self.sync_guest_clock(true);
        Ok(())
    }

    /// Debugging aid: RIP, RFLAGS, TSC, TSC deadline and activity state of
    /// every vCPU (pauses the VM briefly).
    pub fn debug_cpus(&self) -> String {
        let was_running = self.pause_sync().unwrap_or(false);
        let mut out = String::new();
        for vp in 0..self.shared.cpus {
            out += &format!("vCPU {vp}: {}\n", self.shared.hv.debug_cpu(vp));
        }
        if was_running {
            self.resume();
        }
        out
    }

    /// Flushes and closes the writable disk images (the VM must be paused).
    pub fn release_disks(&self) -> Result<()> {
        self.drain_disks();
        for (spec, slot) in &self.disks {
            let mut image = slot.image.lock().unwrap();
            if let Some(d) = image.as_mut() {
                d.flush().with_context(|| format!("flush {}", spec.path.display()))?;
            }
            *image = None;
        }
        Ok(())
    }

    /// Reopens disks closed by [`Vm::release_disks`] from their paths.
    pub fn reopen_disks(&self) -> Result<()> {
        for (spec, slot) in &self.disks {
            let mut image = slot.image.lock().unwrap();
            if image.is_none() {
                let d = vc_disk::open(&spec.path, spec.format, spec.read_only)
                    .with_context(|| format!("reopen disk {}", spec.path.display()))?;
                if d.size() != slot.size {
                    bail!("{} changed its size", spec.path.display());
                }
                *image = Some(d);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_from_before_a_device_still_fit() {
        let saved = json!({ "cpus": 2, "devices": ["pio:70", "pci:0", "pci:20"] });
        let mut now = json!({ "cpus": 2, "devices": ["pio:70", "pci:0", "pci:20", "pci:a8", "pci:c", "pci:e", "pio:505"] });
        forget_added_devices(&saved, &mut now);
        assert_eq!(saved, now);
        // Known to the state: compared as before.
        let with_rng = json!({ "cpus": 2, "devices": ["pio:70", "pci:0", "pci:c"] });
        let mut same = with_rng.clone();
        forget_added_devices(&with_rng, &mut same);
        assert_eq!(with_rng, same);
        let mut without = json!({ "cpus": 2, "devices": ["pio:70", "pci:0"] });
        forget_added_devices(&with_rng, &mut without);
        assert_ne!(with_rng, without, "a device the guest uses is gone");
        let mut disk = json!({ "cpus": 2, "devices": ["pio:70", "pci:0", "pci:20", "pci:28"] });
        forget_added_devices(&saved, &mut disk);
        assert_ne!(saved, disk, "another disk is a hardware change");
    }

    #[test]
    fn saved_cpu_defaults_to_host_for_old_states() {
        let old = json!({ "hypervisor": "WHPX", "cpus": 2 });
        assert_eq!(SavedCpu::from_machine(&old).unwrap(), SavedCpu { model: CpuModel::Host, features: None, nested: false });

        let fp = cpumodel::fingerprint(|leaf, _| if leaf == 7 { [0, 1 << 5, 0, 0] } else { [0; 4] });
        let new = json!({ "cpu": { "model": "x86-64-v3", "features": fp } });
        let saved = SavedCpu::from_machine(&new).unwrap();
        assert_eq!(saved, SavedCpu { model: CpuModel::X86_64V3, features: Some(fp), nested: false });

        let nested = SavedCpu::from_machine(&json!({ "cpu": { "model": "host", "nested": true } })).unwrap();
        assert!(nested.nested);
        // KVM states from before the setting: the guest saw VT-x.
        let vmx = cpumodel::fingerprint(|leaf, _| if leaf == 1 { [0, 0, cpumodel::VMX_BIT, 0] } else { [0; 4] });
        let old_kvm = json!({ "cpu": { "model": "host", "features": vmx } });
        assert!(SavedCpu::from_machine(&old_kvm).unwrap().nested);

        assert!(SavedCpu::from_machine(&json!({ "cpu": { "model": "pentium" } })).is_err());
    }
}
