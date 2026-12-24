//! [`Hypervisor`] on the Windows Hypervisor Platform (`WinHvPlatform.dll`).
//!
//! WHPX reports device accesses as raw exits; MMIO and string I/O go
//! through Microsoft's instruction emulator (`WinHvEmulation.dll`), whose
//! callbacks end in the [`ExitHandler`]. The local APIC is emulated by the
//! hypervisor – in x2APIC mode (`WHvX64LocalApicEmulationModeX2Apic`; the
//! x2APIC MSRs never reach the VMM), or xAPIC on hosts that refuse it, with
//! the CPUID bit cleared; the 8259 PIC reaches vCPU 0 as ExtINT events.
//! Hyper-V enlightenments ([`hyperv`]) are the partition's synthetic
//! processor features: the Windows hypervisor implements them itself.

pub mod features;
pub mod partition;
pub mod sys;

use std::ffi::c_void;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::json;

use self::partition::{Partition, PartitionOptions};
use self::sys::{exit_reason, reg, Hresult, RegisterValue, RunVpExitContext};
use super::cpumodel::{self, vmx, CpuModel, CpuidTable};
use super::hyperv::{self, HvFeatures};
use super::{
    BackdoorRegs, CpuidChange, CpuidPatch, DeliveryMode, ExitHandler, HvProbe, HvVcpu, HvVm, Hypervisor, Interrupt,
    MapFlags, Reg, RegValue, VcpuExit, VmOptions, VMWARE_BACKDOOR_PORT,
};
use crate::state::{StateReader, StateWriter};

/// The Windows Hypervisor Platform.
pub struct Whpx;

impl Hypervisor for Whpx {
    fn probe(&self) -> HvProbe {
        probe()
    }

    fn create_vm(&self, opts: &VmOptions) -> Result<Arc<dyn HvVm>> {
        if opts.nested {
            let api = sys::api().map_err(anyhow::Error::msg)?;
            nested_support(api).map_err(|e| anyhow::anyhow!("nested virtualization: {e}"))?;
        }
        let mut cpuid = opts.cpuid.clone();
        let processor_features = model_features(opts.cpu_model)?;
        let synthetic = if opts.enlightenments {
            let bank = sys::api().ok().map_or(0, supported_synthetic_features) & WANTED_SYNTHETIC;
            if bank & sys::synthetic::HV1 == 0 {
                anyhow::bail!("this Windows version offers no Hyper-V enlightenments for WHPX guests");
            }
            cpuid.push(recommendations(bank));
            bank
        } else {
            0
        };
        // x2APIC emulation where the host has it; older hosts refuse the
        // mode, then the partition is built again with xAPIC.
        let (partition, x2apic) = match create_partition(opts, &cpuid, synthetic, processor_features, true) {
            Ok(p) => (p, true),
            Err(e) if opts.cpus <= super::MAX_XAPIC_VCPUS => {
                eprintln!("WHPX: no x2APIC emulation ({e:#}), using xAPIC");
                (create_partition(opts, &cpuid, synthetic, processor_features, false)?, false)
            }
            Err(e) => return Err(e.context(format!("{} vCPUs need the x2APIC emulation", opts.cpus))),
        };
        let partition = Arc::new(partition);
        for vp in 0..opts.cpus {
            partition.create_vcpu(vp)?;
        }
        cpuid.push(super::x2apic_cpuid(x2apic));
        spawn_halt_watch(Arc::downgrade(&partition));
        Ok(Arc::new(WhpxVm {
            partition,
            cpuid: cpuid.into(),
            x2apic,
            enlightened: synthetic != 0,
            model: opts.cpu_model,
            nested: opts.nested,
            cpus: opts.cpus,
        }))
    }

    fn host_cpuid(&self) -> Result<CpuidTable> {
        // A scratch partition with one vCPU and all features asks the
        // hypervisor what a guest would see.
        let p = Partition::new(&PartitionOptions {
            cpus: 1,
            local_apic: None,
            extended_exits: 0,
            exception_bitmap: 0,
            cpuid_exit_leaves: Vec::new(),
            synthetic_features: 0,
            processor_features: None,
            nested: false,
        })?;
        p.create_vcpu(0)?;
        let leaves = cpumodel::HOST_LEAVES.iter().copied().chain((2..19).map(|i| (0xD, i)));
        let mut entries = Vec::new();
        for (leaf, subleaf) in leaves {
            if !entries.iter().any(|e: &(u32, u32, [u32; 4])| e.0 == leaf && e.1 == subleaf) {
                entries.push((leaf, subleaf, p.cpuid_output(0, leaf, subleaf)?));
            }
        }
        Ok(CpuidTable { entries })
    }
}

/// The partition's processor features for a CPU model (`None`: the
/// host's, as without a model).
fn model_features(model: CpuModel) -> Result<Option<(sys::ProcessorFeaturesBanks, u64)>> {
    if model.is_host() {
        return Ok(None);
    }
    let api = sys::api().map_err(anyhow::Error::msg)?;
    let mut banks = sys::ProcessorFeaturesBanks { banks_count: 2, ..Default::default() };
    let mut written = 0u32;
    // SAFETY: buffer of the documented size with BanksCount filled in.
    let hr = unsafe {
        (api.get_capability)(
            sys::capability::PROCESSOR_FEATURES_BANKS,
            &mut banks as *mut _ as *mut c_void,
            std::mem::size_of::<sys::ProcessorFeaturesBanks>() as u32,
            &mut written,
        )
    };
    sys::check(hr, "WHvGetCapability(ProcessorFeaturesBanks)").context("CPU models need Windows 10 2004 or later")?;
    let xsave = capability::<u64>(api, sys::capability::PROCESSOR_XSAVE_FEATURES).unwrap_or(0);
    let ([bank0, bank1], xsave) = features::for_model(model, [banks.bank0, banks.bank1], xsave);
    Ok(Some((sys::ProcessorFeaturesBanks { banks_count: 2, reserved: 0, bank0, bank1 }, xsave)))
}

/// The Hyper-V interfaces a VM asks the Windows hypervisor for. Not
/// included: guest idle and debug registers, VSM, nested virtualization.
const WANTED_SYNTHETIC: u64 = {
    use sys::synthetic::*;
    HYPERVISOR_PRESENT
        | HV1
        | ACCESS_VP_RUNTIME_REG
        | ACCESS_PARTITION_REFERENCE_COUNTER
        | ACCESS_SYNIC_REGS
        | ACCESS_SYNTHETIC_TIMER_REGS
        | ACCESS_INTR_CTRL_REGS
        | ACCESS_HYPERCALL_REGS
        | ACCESS_VP_INDEX
        | ACCESS_PARTITION_REFERENCE_TSC
        | ACCESS_FREQUENCY_REGS
        | DIRECT_SYNTHETIC_TIMERS
        | EXTENDED_PROCESSOR_MASKS
        | TB_FLUSH_HYPERCALLS
        | SYNTHETIC_CLUSTER_IPI
        | NOTIFY_LONG_SPIN_WAIT
};

/// Bank 0 of `WHvCapabilityCodeSyntheticProcessorFeaturesBanks`; 0 on
/// Windows versions without it (before Windows 11 / Server 2022).
fn supported_synthetic_features(api: &sys::Api) -> u64 {
    match capability::<sys::SyntheticFeaturesBanks>(api, sys::capability::SYNTHETIC_PROCESSOR_FEATURES_BANKS) {
        Some(b) if b.banks_count >= 1 => b.bank0,
        _ => 0,
    }
}

/// What a partition with these synthetic features gives the guest.
fn features_of(bank: u64) -> HvFeatures {
    use sys::synthetic::*;
    let has = |bits: u64| bank & bits == bits;
    if !has(HYPERVISOR_PRESENT | HV1) {
        return HvFeatures::default();
    }
    HvFeatures {
        reference_tsc: has(ACCESS_PARTITION_REFERENCE_TSC),
        synic: has(ACCESS_SYNIC_REGS),
        synthetic_timers: has(ACCESS_SYNIC_REGS | ACCESS_SYNTHETIC_TIMER_REGS),
        direct_timers: has(ACCESS_SYNTHETIC_TIMER_REGS | DIRECT_SYNTHETIC_TIMERS),
        apic_assist: has(ACCESS_INTR_CTRL_REGS),
        frequency_msrs: has(ACCESS_FREQUENCY_REGS),
        // No TSC invariant control in WHPX's synthetic features.
        invariant_tsc: false,
        relaxed_timing: true,
        spinlocks: has(NOTIFY_LONG_SPIN_WAIT),
        tlb_flush: has(TB_FLUSH_HYPERCALLS),
        ipi: has(SYNTHETIC_CLUSTER_IPI | ACCESS_VP_INDEX),
    }
}

/// The hypervisor builds the Hyper-V CPUID leaves from the synthetic
/// features; the recommendation leaf gets what the VMM wants the guest to
/// use on top (relaxed timing: no watchdog on a preempted vCPU, APIC MSRs,
/// the hypercalls, a spinlock retry count).
fn recommendations(bank: u64) -> CpuidPatch {
    use hyperv::recommend::*;
    let f = features_of(bank);
    let mut eax = RELAXED_TIMING;
    if f.apic_assist {
        eax |= APIC_ACCESS;
    }
    if f.tlb_flush {
        eax |= REMOTE_TLB_FLUSH;
    }
    if f.ipi {
        eax |= CLUSTER_IPI;
    }
    if bank & sys::synthetic::EXTENDED_PROCESSOR_MASKS != 0 && (f.ipi || f.tlb_flush) {
        eax |= EX_PROCESSOR_MASKS;
    }
    let spin = if f.spinlocks { hyperv::SPIN_RETRIES } else { hyperv::SPIN_NEVER };
    CpuidPatch {
        leaf: hyperv::LEAF_RECOMMENDATIONS,
        change: CpuidChange::Modify { set: [eax, spin, 0, 0], clear: [0, !spin, 0, 0] },
    }
}

fn create_partition(
    opts: &VmOptions,
    cpuid: &[CpuidPatch],
    synthetic: u64,
    processor_features: Option<(sys::ProcessorFeaturesBanks, u64)>,
    x2apic: bool,
) -> Result<Partition> {
    let model_leaves = if opts.cpu_model.is_host() { &[][..] } else { features::MASKED_LEAVES };
    let mut cpuid_exit_leaves: Vec<u32> =
        cpuid.iter().map(|p| p.leaf).chain([1]).chain(model_leaves.iter().copied()).collect();
    cpuid_exit_leaves.sort_unstable();
    cpuid_exit_leaves.dedup();
    Partition::new(&PartitionOptions {
        cpus: opts.cpus,
        local_apic: Some(if x2apic { sys::LOCAL_APIC_EMULATION_X2APIC } else { sys::LOCAL_APIC_EMULATION_XAPIC }),
        // #GP exits let user-mode tools reach the VMware backdoor port
        // (an IN from ring 3 faults before the hypervisor sees it).
        extended_exits: sys::extended_exits::X64_CPUID | sys::extended_exits::X64_MSR | sys::extended_exits::EXCEPTION,
        exception_bitmap: 1 << sys::VECTOR_GP,
        cpuid_exit_leaves,
        synthetic_features: synthetic,
        processor_features,
        nested: opts.nested,
    })
}

const NAME: &str = "WHPX";
const LONG_NAME: &str = "Windows Hypervisor Platform";

fn capability<T: Default>(api: &sys::Api, code: u32) -> Option<T> {
    let mut value = T::default();
    let mut written = 0u32;
    // SAFETY: buffer has size_of::<T>() bytes.
    let hr = unsafe {
        (api.get_capability)(
            code,
            &mut value as *mut T as *mut c_void,
            std::mem::size_of::<T>() as u32,
            &mut written,
        )
    };
    (hr >= 0).then_some(value)
}

/// Nested virtualization: a processor feature the hypervisor reports only
/// where it can nest.
fn nested_support(api: &sys::Api) -> Result<String, String> {
    const NESTED_VIRT: u64 = 1 << 6; // WHV_X64_PROCESSOR_FEATURES1.NestedVirtSupport
    match capability::<sys::ProcessorFeaturesBanks>(api, sys::capability::PROCESSOR_FEATURES_BANKS) {
        Some(b) if b.banks_count >= 2 && b.bank1 & NESTED_VIRT != 0 => {}
        _ => return Err("this Windows version or processor offers no nested virtualization to WHPX guests".into()),
    }
    Ok(match capability::<u64>(api, sys::capability::VMX_PROCBASED_CTLS2) {
        Some(ctls2) => vmx::summary(ctls2),
        None => "AMD-V".into(),
    })
}

fn probe() -> HvProbe {
    let api = match sys::api() {
        Ok(api) => api,
        Err(e) => return HvProbe::unavailable(NAME, LONG_NAME, e),
    };
    let present = capability::<i32>(api, sys::capability::HYPERVISOR_PRESENT).unwrap_or(0) != 0;
    let vendor = capability::<u32>(api, sys::capability::PROCESSOR_VENDOR).map(|v| match v {
        0 => "AMD",
        1 => "Intel",
        2 => "Hygon",
        _ => "unknown",
    });
    let tsc = capability::<u64>(api, sys::capability::PROCESSOR_CLOCK_FREQUENCY).filter(|&f| f > 0);
    let apic = capability::<u64>(api, sys::capability::INTERRUPT_CLOCK_FREQUENCY).filter(|&f| f > 0);
    HvProbe {
        name: NAME,
        long_name: LONG_NAME,
        available: present,
        detail: if present {
            format!("Windows Hypervisor Platform active ({})", vendor.unwrap_or("?"))
        } else {
            "WinHvPlatform.dll present, but no hypervisor is active (enable virtualization in the BIOS/UEFI?)".into()
        },
        processor_vendor: vendor,
        tsc_frequency_hz: tsc,
        apic_frequency_hz: apic,
        enlightenments: features_of(supported_synthetic_features(api) & WANTED_SYNTHETIC),
        nested: nested_support(api),
    }
}

struct WhpxVm {
    partition: Arc<Partition>,
    cpuid: Arc<[CpuidPatch]>,
    /// The local APIC runs in the x2APIC emulation mode.
    x2apic: bool,
    /// The partition has Hyper-V synthetic processor features.
    enlightened: bool,
    model: CpuModel,
    nested: bool,
    cpus: u32,
}

/// The guest's hypervisor is active on this vCPU (VMXON, EFER.SVME).
fn nested_in_use(p: &Partition, vp: u32) -> bool {
    p.get_register(vp, reg::NESTED_GUEST_STATE).is_ok_and(|s| s.low & sys::NESTED_VIRT_ACTIVE != 0)
}

/// The vCPU is executing its nested guest.
fn in_nested_guest(p: &Partition, vp: u32) -> bool {
    p.get_register(vp, reg::NESTED_GUEST_STATE).is_ok_and(|s| s.low & sys::NESTED_GUEST_MODE != 0)
}

/// Sets the TSC of a vCPU that is executing its nested guest so that it
/// reads `saved` again. Reading gives the nested guest's TSC (with the
/// offset and scale its hypervisor chose), writing sets the guest's own –
/// the one its other vCPUs share. The partition time is suspended.
fn restore_nested_tsc(p: &Partition, vp: u32, saved: u64) -> Result<()> {
    let own = invert_tsc(saved, |own| {
        p.set_register(vp, TSC, RegisterValue::u64(own))?;
        Ok(p.get_register(vp, TSC)?.low)
    })?;
    if own.is_none() {
        eprintln!("VM state: vCPU {vp}: no TSC found that gives the nested guest {saved:#x}");
    }
    Ok(())
}

/// Finds the argument for which `view` (linear, wrapping) returns `target`,
/// up to the time a few calls take; `view` was last called with it.
fn invert_tsc(target: u64, mut view: impl FnMut(u64) -> Result<u64>) -> Result<Option<u64>> {
    const TOLERANCE: u64 = 1 << 20; // under a millisecond
    let mut own = target;
    let mut scale = 1.0;
    let mut last: Option<(u64, u64)> = None;
    for _ in 0..6 {
        let seen = view(own)?;
        let error = target.wrapping_sub(seen) as i64;
        if error.unsigned_abs() < TOLERANCE {
            return Ok(Some(own));
        }
        if let Some((own0, seen0)) = last {
            let slope = seen.wrapping_sub(seen0) as i64 as f64 / own.wrapping_sub(own0) as i64 as f64;
            if slope.is_finite() && slope > 0.0 {
                scale = slope;
            }
        }
        last = Some((own, seen));
        own = own.wrapping_add((error as f64 / scale) as i64 as u64);
    }
    Ok(None)
}

/// Synthetic registers of an enlightened vCPU, in restore order (guest OS
/// ID before the hypercall page, SynIC control and pages before the SINTs).
/// The synthetic timers and the SynIC message/event pages are opaque
/// processor state ([`SYNIC_STATES`]).
const HV_REGISTERS: &[u32] = &[
    reg::GUEST_OS_ID,
    reg::HYPERCALL,
    reg::VP_RUNTIME,
    reg::REFERENCE_TSC,
    reg::VP_ASSIST_PAGE,
    reg::SCONTROL,
    reg::SIEFP,
    reg::SIMP,
    reg::SINT0,
    reg::SINT0 + 1,
    reg::SINT0 + 2,
    reg::SINT0 + 3,
    reg::SINT0 + 4,
    reg::SINT0 + 5,
    reg::SINT0 + 6,
    reg::SINT0 + 7,
    reg::SINT0 + 8,
    reg::SINT0 + 9,
    reg::SINT0 + 10,
    reg::SINT0 + 11,
    reg::SINT0 + 12,
    reg::SINT0 + 13,
    reg::SINT0 + 14,
    reg::SINT0 + 15,
];

/// SynIC message and event flag pages (overlays the hypervisor owns, not
/// guest RAM) and the synthetic timers.
const SYNIC_STATES: &[(u32, &str)] = &[
    (sys::vp_state::SYNIC_MESSAGE_PAGE, "synic-msg"),
    (sys::vp_state::SYNIC_EVENT_FLAG_PAGE, "synic-evt"),
    (sys::vp_state::SYNIC_TIMER_STATE, "stimer"),
];

fn reg_name(r: Reg) -> u32 {
    match r {
        Reg::Rax => reg::RAX,
        Reg::Rbx => reg::RBX,
        Reg::Rcx => reg::RCX,
        Reg::Rdx => reg::RDX,
        Reg::Rsi => reg::RSI,
        Reg::Rdi => reg::RDI,
        Reg::Rsp => reg::RSP,
        Reg::Rbp => reg::RBP,
        Reg::Rip => reg::RIP,
        Reg::Rflags => reg::RFLAGS,
        Reg::Cs => reg::CS,
        Reg::Ds => reg::DS,
        Reg::Es => reg::ES,
        Reg::Fs => reg::FS,
        Reg::Gs => reg::GS,
        Reg::Ss => reg::SS,
        Reg::Tr => reg::TR,
        Reg::Ldtr => reg::LDTR,
        Reg::Gdtr => reg::GDTR,
        Reg::Idtr => reg::IDTR,
        Reg::Cr0 => reg::CR0,
        Reg::Cr3 => reg::CR3,
        Reg::Cr4 => reg::CR4,
        Reg::Efer => reg::EFER,
        Reg::ApicBase => reg::APIC_BASE,
    }
}

fn reg_value(v: RegValue) -> RegisterValue {
    match v {
        RegValue::U64(v) => RegisterValue::u64(v),
        RegValue::Segment(s) => RegisterValue::segment(s.base, s.limit, s.selector, s.attributes),
        RegValue::Table { base, limit } => RegisterValue::table(base, limit),
    }
}

/// Processor registers saved per vCPU. Registers the host does not support
/// are skipped; FPU/SSE/AVX state comes with the XSAVE area.
const SAVED_REGISTERS: &[u32] = &[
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

/// How often vCPU 0 is kicked to look for a final halt.
const HALT_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// With the hypervisor's local APIC, a `CLI; HLT` stays inside
/// `WHvRunVirtualProcessor` for good (no `X64_HALT` exit). vCPU 0 is
/// therefore kicked once a second; [`HvVcpu::run`] then checks whether it
/// sits halted with interrupts off. Ends with the VM.
fn spawn_halt_watch(partition: std::sync::Weak<Partition>) {
    let _ = std::thread::Builder::new().name("whpx-halt-watch".into()).spawn(move || loop {
        std::thread::sleep(HALT_WATCH_INTERVAL);
        let Some(partition) = partition.upgrade() else { return };
        // A running guest only loses one exit's worth of time; for a paused
        // one the next run returns at once.
        partition.cancel_run(0);
    });
}

/// HLT with interrupts disabled: only an NMI or INIT could wake the vCPU,
/// which the device model never sends to the boot CPU. A halted nested guest
/// is different: interrupts wake its hypervisor whatever its own RFLAGS say.
fn halted_for_good(p: &Partition, vp: u32, nested: bool, rflags: u64) -> bool {
    const RFLAGS_IF: u64 = 1 << 9;
    rflags & RFLAGS_IF == 0
        && p.get_register(vp, INTERNAL_ACTIVITY_STATE).is_ok_and(|a| a.low & HALT_SUSPEND != 0)
        && !(nested && in_nested_guest(p, vp))
}

/// Registers of nested virtualization besides the nested state (Intel and
/// AMD; the host has one or the other).
const NESTED_REGISTERS: &[u32] = &[reg::FEATURE_CONTROL, reg::AMD_VM_HSAVE_PA, reg::AMD_VM_CR];

/// The VMX capability registers, in the order of the MSRs from
/// `IA32_VMX_BASIC` to `IA32_VMX_TRUE_ENTRY_CTLS`.
const VMX_REGISTERS: u32 = vmx::TRUE_ENTRY_CTLS - vmx::BASIC + 1;

const TSC: u32 = 0x2000;
const TSC_DEADLINE: u32 = 0x2095;
const INTERNAL_ACTIVITY_STATE: u32 = 0x8000_0005;
/// The vCPU waits in HLT (`WHV_INTERNAL_ACTIVITY_REGISTER.HaltSuspend`).
const HALT_SUSPEND: u64 = 1 << 1;

impl HvVm for WhpxVm {
    fn hypervisor(&self) -> &'static str {
        NAME
    }

    unsafe fn map(&self, host: *mut u8, gpa: u64, size: u64, flags: MapFlags) -> Result<()> {
        let mut f = sys::map_flags::ROM;
        if flags.writable {
            f |= sys::map_flags::WRITE;
        }
        if flags.track_dirty {
            f |= sys::map_flags::TRACK_DIRTY_PAGES;
        }
        self.partition.map_range(host, gpa, size, f)
    }

    fn unmap(&self, gpa: u64, size: u64) -> Result<()> {
        self.partition.unmap_range(gpa, size)
    }

    fn dirty_tracking(&self) -> bool {
        self.partition.api().query_gpa_range_dirty_bitmap.is_some()
    }

    fn query_dirty(&self, gpa: u64, size: u64, bitmap: &mut [u64]) -> Result<()> {
        self.partition.query_dirty(gpa, size, bitmap)
    }

    fn x2apic(&self) -> bool {
        self.x2apic
    }

    fn cpuid(&self, leaf: u32, subleaf: u32) -> Result<[u32; 4]> {
        let host = self.partition.cpuid_output(0, leaf, subleaf)?;
        Ok(guest_cpuid(self.model, self.nested, &self.cpuid, leaf, subleaf, host))
    }

    fn vmx_capabilities(&self) -> Vec<(u32, u64)> {
        if !self.nested {
            return Vec::new();
        }
        (0..VMX_REGISTERS)
            .filter_map(|i| self.partition.get_register(0, reg::VMX_BASIC + i).ok().map(|v| (vmx::BASIC + i, v.low)))
            .collect()
    }

    fn check_save(&self) -> Result<()> {
        if !self.nested {
            return Ok(());
        }
        for vp in 0..self.cpus {
            let state = self.partition.get_state(vp, sys::vp_state::NESTED).context(
                "this Windows version cannot save the state of nested virtualization; shut the VM down for a snapshot",
            )?;
            // SVM's global interrupt flag is not part of it: a hypervisor
            // stopped between CLGI and STGI would come back broken.
            if state.starts_with(&sys::NESTED_STATE_SVM.to_le_bytes()) && nested_in_use(&self.partition, vp) {
                anyhow::bail!(
                    "the guest is using AMD-V, whose state WHPX does not hand out completely; \
                     shut the VM down for a snapshot (or stop the hypervisor in it)"
                );
            }
        }
        Ok(())
    }

    fn interrupt(&self, irq: &Interrupt) -> Result<()> {
        // WHV_INTERRUPT_TYPE (the destination is a full 32-bit APIC ID)
        let kind = match irq.mode {
            DeliveryMode::Fixed => 0,
            DeliveryMode::LowestPriority => 1,
            DeliveryMode::Nmi => 4,
        };
        self.partition.request_interrupt_ex(kind, irq.logical, irq.level_triggered, irq.destination, irq.vector)
    }

    fn kick(&self, vp: u32) {
        self.partition.cancel_run(vp);
    }

    fn set_registers(&self, vp: u32, regs: &[(Reg, RegValue)]) -> Result<()> {
        let names: Vec<u32> = regs.iter().map(|r| reg_name(r.0)).collect();
        let values: Vec<RegisterValue> = regs.iter().map(|r| reg_value(r.1)).collect();
        self.partition.set_registers(vp, &names, &values)
    }

    fn save_cpu(&self, vp: u32, w: &mut StateWriter) -> Result<()> {
        let p = &self.partition;
        let regs: Vec<(u32, u64, u64)> = SAVED_REGISTERS
            .iter()
            // Without XSAVE (CPU model x86-64-v2) XCR0 reads as 1 but cannot be set.
            .filter(|&&name| name != reg::XCR0 || cpumodel::xcr0_mask(self.model) != 0)
            .filter_map(|&name| p.get_register(vp, name).ok().map(|v| (name, v.low, v.high)))
            .collect();
        if std::env::var_os("VC_TRACE_STATE").is_some() {
            let missing: Vec<String> = SAVED_REGISTERS
                .iter()
                .filter(|n| !regs.iter().any(|r| r.0 == **n))
                .map(|n| format!("{n:#x}"))
                .collect();
            eprintln!("[state] vCPU {vp}: {} registers, not available: {}", regs.len(), missing.join(" "));
            if self.nested {
                eprintln!("[state]   nested: in use {}, guest running {}", nested_in_use(p, vp), in_nested_guest(p, vp));
            }
            for r in &regs {
                eprintln!("[state]   {:#x} = {:#x} {:#x}", r.0, r.1, r.2);
            }
        }
        w.json(&format!("cpu:{vp}"), &json!(regs))?;
        w.bytes(&format!("xsave:{vp}"), &p.get_state(vp, sys::vp_state::XSAVE)?)?;
        if self.nested {
            let regs: Vec<(u32, u64)> = NESTED_REGISTERS
                .iter()
                .filter_map(|&name| p.get_register(vp, name).ok().map(|v| (name, v.low)))
                .collect();
            w.json(&format!("nested-regs:{vp}"), &json!(regs))?;
            w.bytes(&format!("nested:{vp}"), &p.get_state(vp, sys::vp_state::NESTED)?)?;
        }
        w.bytes(&format!("lapic:{vp}"), &p.get_state(vp, sys::vp_state::INTERRUPT_CONTROLLER)?)?;
        if self.enlightened {
            let hv: Vec<(u32, u64, u64)> = HV_REGISTERS
                .iter()
                .filter_map(|&name| p.get_register(vp, name).ok().map(|v| (name, v.low, v.high)))
                .collect();
            w.json(&format!("hv:{vp}"), &json!(hv))?;
            for &(kind, name) in SYNIC_STATES {
                // Missing while the guest has not enabled the page.
                if let Ok(data) = p.get_state(vp, kind) {
                    w.bytes(&format!("{name}:{vp}"), &data)?;
                }
            }
        }
        if vp + 1 == self.cpus {
            p.resume_time(); // stopped by `save_vm`
        }
        Ok(())
    }

    fn save_vm(&self, w: &mut StateWriter) -> Result<()> {
        // The TSCs stand still until all vCPUs are saved: read one after the
        // other they would come back apart.
        self.partition.suspend_time();
        if self.enlightened {
            let time: u64 = self.partition.get_property(sys::property::REFERENCE_TIME)?;
            w.json("hv-reference-time", &json!(time))?;
        }
        Ok(())
    }

    fn restore_vm(&self, r: &mut StateReader) -> Result<()> {
        if self.enlightened && r.has("hv-reference-time") {
            let time: u64 = serde_json::from_value(r.json("hv-reference-time")?)?;
            // The guest's clock (reference TSC page, timers) continues
            // where it stopped instead of at the new partition's zero.
            self.partition.set_reference_time(time).context("reference time")?;
        }
        // The TSCs stand still while they are set and start together with
        // the first vCPU.
        self.partition.suspend_time();
        Ok(())
    }

    fn restore_cpu(&self, vp: u32, r: &mut StateReader) -> Result<()> {
        let p = &self.partition;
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
        if self.nested && r.has(&format!("nested:{vp}")) {
            // Not a reason for a cold boot, which would lose the state.
            let refused = |e: anyhow::Error| {
                crate::vmstate::CpuMismatch(format!("WHPX refuses the nested virtualization state ({e:#})"))
            };
            let nested: Vec<(u32, u64)> = serde_json::from_value(r.json(&format!("nested-regs:{vp}"))?)?;
            for (name, value) in nested {
                // IA32_FEATURE_CONTROL is locked: only written if it differs.
                if p.get_register(vp, name).is_ok_and(|now| now.low == value) {
                    continue;
                }
                p.set_register(vp, name, RegisterValue::u64(value)).map_err(refused)?;
            }
            // Needs CR4.VMXE, so after the registers.
            p.set_state(vp, sys::vp_state::NESTED, &r.bytes(&format!("nested:{vp}"))?).map_err(refused)?;
            if in_nested_guest(p, vp) {
                if let Some(tsc) = regs.iter().find(|r| r.0 == TSC) {
                    restore_nested_tsc(p, vp, tsc.1)?;
                }
            }
        }
        p.set_state(vp, sys::vp_state::XSAVE, &r.bytes(&format!("xsave:{vp}"))?)?;
        p.set_state(vp, sys::vp_state::INTERRUPT_CONTROLLER, &r.bytes(&format!("lapic:{vp}"))?)?;
        if self.enlightened && r.has(&format!("hv:{vp}")) {
            let hv: Vec<(u32, u64, u64)> = serde_json::from_value(r.json(&format!("hv:{vp}"))?)?;
            for &(name, low, high) in &hv {
                if let Err(e) = p.set_register(vp, name, RegisterValue { low, high }) {
                    eprintln!("VM state: vCPU {vp} synthetic register {name:#x} not restored: {e:#}");
                }
            }
            // After SIMP/SIEFP: the pages exist once those are enabled.
            for &(kind, name) in SYNIC_STATES {
                let section = format!("{name}:{vp}");
                if r.has(&section) {
                    let data = r.bytes(&section)?;
                    p.set_state(vp, kind, &data).with_context(|| section.clone())?;
                }
            }
        }
        // Loading the local APIC resets its timer: arm the TSC deadline again.
        if let Some(&(_, deadline, _)) = regs.iter().find(|r| r.0 == TSC_DEADLINE) {
            p.set_register(vp, TSC_DEADLINE, RegisterValue::u64(deadline))?;
        }
        if std::env::var_os("VC_TRACE_STATE").is_some() {
            let tsc = p.get_register(vp, TSC).map(|v| v.low);
            let dl = p.get_register(vp, TSC_DEADLINE).map(|v| v.low);
            eprintln!("[state] vCPU {vp} restored: TSC {tsc:x?}, deadline {dl:x?}");
        }
        Ok(())
    }

    fn debug_cpu(&self, vp: u32) -> String {
        let r = |n: u32| self.partition.get_register(vp, n).map_or(u64::MAX, |v| v.low);
        format!(
            "RIP {:#x} RFLAGS {:#x} TSC {:#x} deadline {:#x} activity {:#x} pending {:#x}",
            r(reg::RIP),
            r(reg::RFLAGS),
            r(TSC),
            r(TSC_DEADLINE),
            r(INTERNAL_ACTIVITY_STATE),
            r(reg::PENDING_INTERRUPTION)
        )
    }

    fn vcpu(&self, vp: u32) -> Result<Box<dyn HvVcpu>> {
        Ok(Box::new(WhpxVcpu {
            emulator: Emulator::new(self.partition.api())?,
            partition: self.partition.clone(),
            cpuid: self.cpuid.clone(),
            vp,
            model: self.model,
            nested: self.nested,
            exit: RunVpExitContext::default(),
            pic: PicDelivery::default(),
            trace: trace_limit(),
            traced: 0,
        }))
    }
}

// ---------------------------------------------------------------------------
// vCPU
// ---------------------------------------------------------------------------

const VMWARE_MAGIC: u64 = 0x564D_5868;

struct WhpxVcpu {
    partition: Arc<Partition>,
    cpuid: Arc<[CpuidPatch]>,
    model: CpuModel,
    nested: bool,
    vp: u32,
    emulator: Emulator,
    exit: RunVpExitContext,
    pic: PicDelivery,
    /// Number of VM exits to log to stderr (`VC_TRACE=<n>`, debugging aid).
    trace: u64,
    traced: u64,
}

impl HvVcpu for WhpxVcpu {
    fn run(&mut self, exits: &dyn ExitHandler) -> Result<VcpuExit> {
        let p = &*self.partition;
        let vp = self.vp;
        // The 8259 PIC is wired to the boot CPU's LINT0 (virtual wire mode).
        // Application processors start in "wait for SIPI"; the hypervisor's
        // local APIC emulation handles INIT/SIPI from the boot CPU.
        if vp == 0 {
            self.pic.deliver(p, exits)?;
        }
        let start = std::time::Instant::now();
        p.run(vp, &mut self.exit)?;
        exits.guest_time(start.elapsed().as_nanos() as u64);
        let exit = &self.exit;
        self.pic.interruptible =
            exit.exit_reason == exit_reason::X64_INTERRUPT_WINDOW || exit.vp_context.interruptible();
        if self.traced < self.trace {
            self.traced += 1;
            trace_exit(vp, exit);
        }
        match exit.exit_reason {
            exit_reason::X64_IO_PORT_ACCESS => {
                let io = *exit.io_port();
                let is_string = io.access_info & 0x10 != 0;
                if is_string {
                    emulate(&self.emulator, &mut EmuContext { partition: p, vp, exits }, exit, true)?;
                } else {
                    handle_simple_io(p, vp, exits, exit, &io)?;
                }
            }
            exit_reason::MEMORY_ACCESS => {
                emulate(&self.emulator, &mut EmuContext { partition: p, vp, exits }, exit, false)?
            }
            exit_reason::X64_CPUID => handle_cpuid(p, vp, self.model, self.nested, &self.cpuid, exit)?,
            exit_reason::EXCEPTION => handle_exception(p, vp, self.nested, exits, exit)?,
            exit_reason::X64_MSR_ACCESS => {
                // Unknown MSRs read as 0, writes are ignored.
                let msr = *exit.msr();
                if msr.access_info & 1 == 0 {
                    p.set_registers(vp, &[reg::RAX, reg::RDX], &[RegisterValue::u64(0), RegisterValue::u64(0)])?;
                }
                advance_rip(p, vp, exit)?;
            }
            exit_reason::X64_HALT => {
                // Only without the hypervisor's local APIC, which the VMM
                // always uses; kept for completeness.
                if exit.vp_context.rflags & (1 << 9) == 0 && !(self.nested && in_nested_guest(p, vp)) {
                    return Ok(VcpuExit::Halted);
                }
            }
            exit_reason::X64_APIC_EOI => exits.eoi(exit.first_u32() as u8),
            exit_reason::X64_INTERRUPT_WINDOW => self.pic.window_requested = false,
            // The kick of `spawn_halt_watch` (or any other).
            exit_reason::CANCELED => {
                if vp == 0 && halted_for_good(p, vp, self.nested, exit.vp_context.rflags) {
                    return Ok(VcpuExit::Halted);
                }
            }
            exit_reason::UNRECOVERABLE_EXCEPTION => return Ok(VcpuExit::Shutdown),
            exit_reason::INVALID_VP_REGISTER_VALUE => {
                anyhow::bail!("invalid register state (RIP {:#x})", exit.vp_context.rip)
            }
            exit_reason::UNSUPPORTED_FEATURE => {
                anyhow::bail!("function not supported by the hypervisor ({:#x})", exit.first_u32())
            }
            other => anyhow::bail!("unknown VM exit {other:#x} at RIP {:#x}", exit.vp_context.rip),
        }
        Ok(VcpuExit::Continue)
    }
}

/// Hands interrupts of the 8259 PIC to the boot CPU as ExtINT events. An
/// event can only be injected where the guest accepts interrupts; otherwise
/// the hypervisor is asked for an exit once it does (interrupt window).
#[derive(Default)]
struct PicDelivery {
    /// The last exit happened at an interruptible point.
    interruptible: bool,
    window_requested: bool,
}

impl PicDelivery {
    fn deliver(&mut self, partition: &Partition, exits: &dyn ExitHandler) -> Result<()> {
        if !exits.ext_int_pending() {
            return Ok(());
        }
        if self.interruptible {
            let vector = exits.ext_int_acknowledge();
            self.interruptible = false;
            // An injected ExtINT does not end a HLT by itself: the vCPU would
            // sleep on, and the interrupt with it.
            let activity = partition.get_register(0, INTERNAL_ACTIVITY_STATE)?.low;
            if activity & HALT_SUSPEND != 0 {
                partition.set_register(0, INTERNAL_ACTIVITY_STATE, RegisterValue::u64(activity & !HALT_SUSPEND))?;
            }
            partition.set_register(0, reg::PENDING_EVENT, sys::ext_int_event(vector))
        } else if !self.window_requested {
            self.window_requested = true;
            partition.set_register(
                0,
                reg::DELIVERABILITY_NOTIFICATIONS,
                RegisterValue::u64(sys::NOTIFY_INTERRUPT_WINDOW),
            )
        } else {
            Ok(())
        }
    }
}

fn trace_limit() -> u64 {
    std::env::var("VC_TRACE").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn trace_exit(vp: u32, exit: &RunVpExitContext) {
    let rip = exit.vp_context.rip;
    let cs = exit.vp_context.cs.base;
    match exit.exit_reason {
        exit_reason::X64_IO_PORT_ACCESS => {
            let io = exit.io_port();
            let write = io.access_info & 1 != 0;
            eprintln!(
                "[trace] vp{vp} io {} {:#06x} size {} rax {:#x} rip {cs:#x}:{rip:#x}",
                if write { "out" } else { "in " },
                io.port_number,
                (io.access_info >> 1) & 7,
                io.rax
            );
        }
        exit_reason::MEMORY_ACCESS => {
            let m = exit.memory_access();
            eprintln!("[trace] vp{vp} mmio {:#x} type {} rip {cs:#x}:{rip:#x}", m.gpa, m.access_info & 3);
        }
        other => eprintln!("[trace] vp{vp} exit {other:#x} rip {cs:#x}:{rip:#x}"),
    }
}

fn next_rip(exit: &RunVpExitContext) -> u64 {
    exit.vp_context.rip + exit.vp_context.instruction_length()
}

fn advance_rip(p: &Partition, vp: u32, exit: &RunVpExitContext) -> Result<()> {
    p.set_register(vp, reg::RIP, RegisterValue::u64(next_rip(exit)))
}

fn handle_simple_io(
    p: &Partition,
    vp: u32,
    exits: &dyn ExitHandler,
    exit: &RunVpExitContext,
    io: &sys::IoPortAccessContext,
) -> Result<()> {
    let size = (((io.access_info >> 1) & 0x7) as usize).clamp(1, 4);
    let is_write = io.access_info & 1 != 0;
    let port = io.port_number;

    if port == VMWARE_BACKDOOR_PORT && !is_write && io.rax & 0xFFFF_FFFF == VMWARE_MAGIC {
        if backdoor(p, vp, exits, io.rax, next_rip(exit))? {
            return Ok(());
        }
    }

    if is_write {
        exits.pio_write(port, &io.rax.to_le_bytes()[..size]);
        advance_rip(p, vp, exit)
    } else {
        let mut buf = [0xFFu8; 4];
        exits.pio_read(port, &mut buf[..size]);
        let value = u32::from_le_bytes(buf) as u64;
        let rax = match size {
            1 => (io.rax & !0xFF) | (value & 0xFF),
            2 => (io.rax & !0xFFFF) | (value & 0xFFFF),
            _ => value & 0xFFFF_FFFF,
        };
        p.set_registers(vp, &[reg::RAX, reg::RIP], &[RegisterValue::u64(rax), RegisterValue::u64(next_rip(exit))])
    }
}

/// Runs a VMware backdoor call; on success the registers carry the result
/// and RIP is `rip`. Returns false if the handler did not take the call.
fn backdoor(p: &Partition, vp: u32, exits: &dyn ExitHandler, rax: u64, rip: u64) -> Result<bool> {
    let names = [reg::RBX, reg::RCX, reg::RDX, reg::RSI, reg::RDI];
    let mut v = [RegisterValue::default(); 5];
    p.get_registers(vp, &names, &mut v)?;
    let mut regs = BackdoorRegs { rax, rbx: v[0].low, rcx: v[1].low, rdx: v[2].low, rsi: v[3].low, rdi: v[4].low };
    if !exits.backdoor(&mut regs) {
        return Ok(false);
    }
    p.set_registers(
        vp,
        &[reg::RAX, reg::RBX, reg::RCX, reg::RDX, reg::RSI, reg::RDI, reg::RIP],
        &[
            RegisterValue::u64(regs.rax),
            RegisterValue::u64(regs.rbx),
            RegisterValue::u64(regs.rcx),
            RegisterValue::u64(regs.rdx),
            RegisterValue::u64(regs.rsi),
            RegisterValue::u64(regs.rdi),
            RegisterValue::u64(rip),
        ],
    )?;
    Ok(true)
}

/// A #GP exit: an `IN` from user mode to the backdoor port is executed as
/// VMware does; everything else goes back to the guest. The exit also comes
/// for a nested guest, which must not reach this VMM's backdoor (clipboard,
/// guest tools channels of the VM around it): its #GP belongs to its own
/// hypervisor.
fn handle_exception(p: &Partition, vp: u32, nested: bool, exits: &dyn ExitHandler, exit: &RunVpExitContext) -> Result<()> {
    let e = exit.exception();
    let error_code = (e.exception_info & 1 != 0).then_some(e.error_code);
    if nested && in_nested_guest(p, vp) {
        return p.set_register(vp, reg::PENDING_EVENT, sys::exception_event(e.exception_type, error_code));
    }
    if e.exception_type == sys::VECTOR_GP {
        let bytes = &e.instruction_bytes[..(e.instruction_byte_count as usize).min(16)];
        // Operand/address size and REX prefixes, then IN EAX, DX.
        let prefixes = bytes.iter().take_while(|&&b| b == 0x66 || b == 0x67 || b & 0xF0 == 0x40).count();
        if bytes.get(prefixes) == Some(&0xED) {
            let mut v = [RegisterValue::default(); 2];
            p.get_registers(vp, &[reg::RAX, reg::RDX], &mut v)?;
            if v[0].low & 0xFFFF_FFFF == VMWARE_MAGIC
                && v[1].low as u16 == VMWARE_BACKDOOR_PORT
                && backdoor(p, vp, exits, v[0].low, exit.vp_context.rip + prefixes as u64 + 1)?
            {
                return Ok(());
            }
        }
    }
    p.set_register(vp, reg::PENDING_INTERRUPTION, sys::pending_exception(e.exception_type, error_code))
}

/// The guest's CPUID result from the hypervisor's: the CPU model's mask
/// with VT-x/AMD-V shown or hidden, then every change of the leaf in order
/// (the VMM's, then the backend's own).
fn guest_cpuid(model: CpuModel, nested: bool, patches: &[CpuidPatch], leaf: u32, subleaf: u32, host: [u32; 4]) -> [u32; 4] {
    let masked = cpumodel::apply_nested(nested, leaf, host, cpumodel::mask(model, leaf, subleaf, host));
    patches.iter().filter(|patch| patch.leaf == leaf).fold(masked, |r, patch| patch.change.apply(r))
}

fn handle_cpuid(
    p: &Partition,
    vp: u32,
    model: CpuModel,
    nested: bool,
    patches: &[CpuidPatch],
    exit: &RunVpExitContext,
) -> Result<()> {
    let c = *exit.cpuid();
    let host = [c.default_result_rax, c.default_result_rbx, c.default_result_rcx, c.default_result_rdx].map(|v| v as u32);
    let result = guest_cpuid(model, nested, patches, c.rax as u32, c.rcx as u32, host);
    p.set_registers(
        vp,
        &[reg::RAX, reg::RBX, reg::RCX, reg::RDX, reg::RIP],
        &[
            RegisterValue::u64(result[0] as u64),
            RegisterValue::u64(result[1] as u64),
            RegisterValue::u64(result[2] as u64),
            RegisterValue::u64(result[3] as u64),
            RegisterValue::u64(next_rip(exit)),
        ],
    )
}

// ---------------------------------------------------------------------------
// Instruction emulation (WinHvEmulation.dll)
// ---------------------------------------------------------------------------

struct Emulator {
    handle: sys::Handle,
    api: &'static sys::Api,
}

// SAFETY: the emulator handle is only used by the vCPU thread that owns it.
unsafe impl Send for Emulator {}

impl Emulator {
    fn new(api: &'static sys::Api) -> Result<Self> {
        let callbacks = sys::EmulatorCallbacks {
            size: std::mem::size_of::<sys::EmulatorCallbacks>() as u32,
            reserved: 0,
            io_port: emu_io_port,
            memory: emu_memory,
            get_registers: emu_get_registers,
            set_registers: emu_set_registers,
            translate_gva_page: emu_translate_gva,
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: valid callback table and out pointer.
        sys::check(unsafe { (api.emulator_create)(&callbacks, &mut handle) }, "WHvEmulatorCreateEmulator")?;
        Ok(Emulator { handle, api })
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        // SAFETY: handle created by WHvEmulatorCreateEmulator.
        unsafe { (self.api.emulator_destroy)(self.handle) };
    }
}

/// What the emulator callbacks reach (passed through as `void*`).
struct EmuContext<'a> {
    partition: &'a Partition,
    vp: u32,
    exits: &'a dyn ExitHandler,
}

fn emulate(emulator: &Emulator, ctx: &mut EmuContext, exit: &RunVpExitContext, io: bool) -> Result<()> {
    let mut status = 0u32;
    let ctx_ptr = ctx as *mut EmuContext as *mut c_void;
    // SAFETY: exit payload matches the exit reason; ctx outlives the call.
    let hr = unsafe {
        if io {
            (emulator.api.emulator_try_io)(emulator.handle, ctx_ptr, &exit.vp_context, exit.io_port(), &mut status)
        } else {
            (emulator.api.emulator_try_mmio)(
                emulator.handle,
                ctx_ptr,
                &exit.vp_context,
                exit.memory_access(),
                &mut status,
            )
        }
    };
    sys::check(hr, "WHvEmulatorTry*Emulation")?;
    if status & sys::EMULATOR_STATUS_SUCCESS == 0 {
        let gpa = if io { 0 } else { exit.memory_access().gpa };
        anyhow::bail!(
            "instruction emulation failed (status {status:#x}, RIP {:#x}, GPA {gpa:#x})",
            exit.vp_context.rip
        );
    }
    Ok(())
}

const S_OK: Hresult = 0;
const E_FAIL: Hresult = 0x8000_4005u32 as i32;

unsafe extern "system" fn emu_io_port(ctx: *mut c_void, io: *mut sys::EmulatorIoAccessInfo) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let io = &mut *io;
    let size = (io.access_size as usize).clamp(1, 4);
    if io.direction == 0 {
        let mut buf = [0xFFu8; 4];
        ctx.exits.pio_read(io.port, &mut buf[..size]);
        io.data = u32::from_le_bytes(buf);
    } else {
        ctx.exits.pio_write(io.port, &io.data.to_le_bytes()[..size]);
    }
    S_OK
}

unsafe extern "system" fn emu_memory(ctx: *mut c_void, access: *mut sys::EmulatorMemoryAccessInfo) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let m = &mut *access;
    let size = (m.access_size as usize).min(8);
    let ok = if m.direction == 0 {
        ctx.exits.mmio_read(m.gpa, &mut m.data[..size])
    } else {
        ctx.exits.mmio_write(m.gpa, &m.data[..size])
    };
    if ok {
        S_OK
    } else {
        E_FAIL
    }
}

unsafe extern "system" fn emu_get_registers(
    ctx: *mut c_void,
    names: *const u32,
    count: u32,
    values: *mut RegisterValue,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let names = std::slice::from_raw_parts(names, count as usize);
    let values = std::slice::from_raw_parts_mut(values, count as usize);
    match ctx.partition.get_registers(ctx.vp, names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn emu_set_registers(
    ctx: *mut c_void,
    names: *const u32,
    count: u32,
    values: *const RegisterValue,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let names = std::slice::from_raw_parts(names, count as usize);
    let values = std::slice::from_raw_parts(values, count as usize);
    match ctx.partition.set_registers(ctx.vp, names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn emu_translate_gva(
    ctx: *mut c_void,
    gva: u64,
    flags: u32,
    result: *mut u32,
    gpa: *mut u64,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    match ctx.partition.translate_gva(ctx.vp, gva, flags) {
        Ok((code, addr)) => {
            *result = code;
            *gpa = addr;
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A nested guest's TSC: its own offset and scale on top of the guest's.
    fn found(target: u64, scale: f64, offset: u64) -> Option<u64> {
        let view = |own: u64| Ok(((own as f64 * scale) as u64).wrapping_add(offset));
        invert_tsc(target, view).unwrap()
    }

    #[test]
    fn nested_tsc_is_inverted() {
        let saved = 0x22_2b1e_f106;
        assert_eq!(found(saved, 1.0, 0), Some(saved));
        // The usual case: a TSC that began at 0 when the nested guest started.
        assert_eq!(found(saved, 1.0, 0u64.wrapping_sub(40_000_000_000)), Some(saved + 40_000_000_000));
        let own = found(saved, 0.5, 0u64.wrapping_sub(1 << 30)).unwrap();
        assert!(own.abs_diff((saved + (1 << 30)) * 2) < 1 << 22, "{own:#x}");
        // Writes without effect.
        assert_eq!(invert_tsc(saved, |_| Ok(0)).unwrap(), None);
    }
}
