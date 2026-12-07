//! Live snapshots of the native VM: saving the complete machine state of a
//! paused VM (devices, processors, memory) and restoring it into a freshly
//! built VM of the same configuration before it starts.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use vc_disk::DiskImage;

use crate::bus::MmioDevice;
use crate::devices::ioapic::IOAPIC_BASE;
use crate::partition::Partition;
use crate::state::{StateReader, StateWriter};
use crate::sys::{vp_state, RegisterValue};
use crate::vm::Vm;

/// Processor registers saved per vCPU. Registers the host does not support
/// are skipped; FPU/SSE/AVX state comes with the XSAVE area.
const REGISTERS: &[u32] = &[
    // general purpose, RIP, RFLAGS
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11,
    // segments, LDTR, TR, IDTR, GDTR
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
    // CR0, CR2, CR3, CR4, CR8, DR0-DR3, DR6, DR7, XCR0
    0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    // TSC, EFER, KernelGsBase, APIC base, PAT, SYSENTER, STAR/LSTAR/CSTAR/SFMASK
    0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200B,
    // MTRR default type, variable and fixed MTRRs
    0x200E, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2016, 0x2017, 0x2040, 0x2041, 0x2042, 0x2043, 0x2044,
    0x2045, 0x2046, 0x2047, 0x2070, 0x2071, 0x2072, 0x2073, 0x2074, 0x2075, 0x2076, 0x2077, 0x2078, 0x2079, 0x207A,
    // TSC_AUX, SPEC_CTRL, XSS, TSC_DEADLINE, TSC_ADJUST
    0x207D, 0x2084, 0x208B, 0x2095, 0x2096,
    // pending interruption, interrupt shadow, pending event, internal activity
    // state (a new AP waits for SIPI until this is restored)
    0x8000_0000, 0x8000_0001, 0x8000_0002, 0x8000_0005,
];

const TSC_DEADLINE: u32 = 0x2095;

/// A disk image the VMM can close and reopen while the VM is paused: a
/// live snapshot renames the file underneath.
#[derive(Clone)]
pub(crate) struct DiskSlot {
    image: Arc<Mutex<Option<Box<dyn DiskImage>>>>,
    size: u64,
    read_only: bool,
}

impl DiskSlot {
    pub fn new(image: Box<dyn DiskImage>) -> Self {
        DiskSlot { size: image.size(), read_only: image.is_read_only(), image: Arc::new(Mutex::new(Some(image))) }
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
}

fn save_cpu(p: &Partition, vp: u32, w: &mut StateWriter) -> Result<()> {
    let regs: Vec<(u32, u64, u64)> =
        REGISTERS.iter().filter_map(|&name| p.get_register(vp, name).ok().map(|v| (name, v.low, v.high))).collect();
    if std::env::var_os("VC_TRACE_STATE").is_some() {
        let missing: Vec<String> =
            REGISTERS.iter().filter(|n| !regs.iter().any(|r| r.0 == **n)).map(|n| format!("{n:#x}")).collect();
        eprintln!("[state] vCPU {vp}: {} registers, not available: {}", regs.len(), missing.join(" "));
        for r in &regs {
            eprintln!("[state]   {:#x} = {:#x} {:#x}", r.0, r.1, r.2);
        }
    }
    w.json(&format!("cpu:{vp}"), &json!(regs))?;
    w.bytes(&format!("xsave:{vp}"), &p.get_state(vp, vp_state::XSAVE)?)?;
    w.bytes(&format!("lapic:{vp}"), &p.get_state(vp, vp_state::INTERRUPT_CONTROLLER)?)?;
    Ok(())
}

fn restore_cpu(p: &Partition, vp: u32, r: &mut StateReader) -> Result<()> {
    let regs: Vec<(u32, u64, u64)> = serde_json::from_value(r.json(&format!("cpu:{vp}"))?)?;

    let names: Vec<u32> = regs.iter().map(|r| r.0).collect();
    let values: Vec<RegisterValue> = regs.iter().map(|r| RegisterValue { low: r.1, high: r.2 }).collect();
    if p.set_registers(vp, &names, &values).is_err() {
        // One register the host refuses must not lose all the others.
        for (name, value) in names.iter().zip(&values) {
            if let Err(e) = p.set_register(vp, *name, *value) {
                eprintln!("VM state: vCPU {vp} register {name:#x} not restored: {e:#}");
            }
        }
    }
    p.set_state(vp, vp_state::XSAVE, &r.bytes(&format!("xsave:{vp}"))?)?;
    p.set_state(vp, vp_state::INTERRUPT_CONTROLLER, &r.bytes(&format!("lapic:{vp}"))?)?;
    // Loading the local APIC resets its timer: arm the TSC deadline again.
    if let Some(&(_, deadline, _)) = regs.iter().find(|r| r.0 == TSC_DEADLINE) {
        p.set_register(vp, TSC_DEADLINE, RegisterValue::u64(deadline))?;
    }
    if std::env::var_os("VC_TRACE_STATE").is_some() {
        let tsc = p.get_register(vp, 0x2000).map(|v| v.low);
        let dl = p.get_register(vp, TSC_DEADLINE).map(|v| v.low);
        eprintln!("[state] vCPU {vp} restored: TSC {tsc:x?}, deadline {dl:x?}");
    }
    Ok(())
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
        json!({ "cpus": s.cpus, "ram": ram, "devices": devices })
    }

    /// Writes devices, processors and memory to `path`. The VM must be
    /// paused with [`Vm::pause_sync`].
    pub fn save_state(&self, path: &Path) -> Result<()> {
        let s = &self.shared;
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

        let mut w = StateWriter::create(path)?;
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
        w.json("ioapic", &ioapic.save_state().expect("IOAPIC state"))?;
        for vp in 0..s.cpus {
            save_cpu(&s.partition, vp, &mut w).with_context(|| format!("vCPU {vp}"))?;
        }
        for (gpa, size, _) in s.mem.regions() {
            w.pages(&format!("ram:{gpa:x}"), size, |off, buf| s.mem.read(gpa + off, buf))?;
        }
        w.finish()
    }

    /// Loads a state saved by [`Vm::save_state`] into this VM, which must be
    /// built from the same configuration and not started yet.
    pub fn restore_state(&self, path: &Path) -> Result<()> {
        let s = &self.shared;
        let mut r = StateReader::open(path)?;
        // A balloon added after the snapshot was taken is harmless: the guest
        // never saw it. The other way round is a hardware change.
        let mut now = self.machine();
        let balloon = format!("pci:{:x}", crate::vm::SLOT_BALLOON << 3);
        let saved = r.json("machine")?;
        if let Some(devices) = now["devices"].as_array_mut() {
            if saved["devices"].as_array().is_some_and(|d| !d.iter().any(|n| n == &balloon)) {
                devices.retain(|n| n != &balloon);
            }
        }
        if saved != now {
            bail!("the saved state belongs to a different hardware configuration");
        }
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
                if !r.has(&name) {
                    continue; // balloon added since the snapshot
                }
                let mut d = slot.dev.lock().unwrap();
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
        for vp in 0..s.cpus {
            restore_cpu(&s.partition, vp, &mut r).with_context(|| format!("vCPU {vp}"))?;
        }
        Ok(())
    }

    /// Debugging aid: RIP, RFLAGS, TSC, TSC deadline and activity state of
    /// every vCPU (pauses the VM briefly).
    pub fn debug_cpus(&self) -> String {
        let was_running = self.pause_sync().unwrap_or(false);
        let mut out = String::new();
        for vp in 0..self.shared.cpus {
            let r = |n: u32| self.shared.partition.get_register(vp, n).map_or(u64::MAX, |v| v.low);
            out += &format!(
                "vCPU {vp}: RIP {:#x} RFLAGS {:#x} TSC {:#x} deadline {:#x} activity {:#x} pending {:#x}\n",
                r(0x10),
                r(0x11),
                r(0x2000),
                r(TSC_DEADLINE),
                r(0x8000_0005),
                r(0x8000_0000)
            );
        }
        if was_running {
            self.resume();
        }
        out
    }

    /// Flushes and closes the writable disk images (the VM must be paused).
    pub fn release_disks(&self) -> Result<()> {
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
