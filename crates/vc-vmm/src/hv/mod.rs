//! Hypervisor abstraction.
//!
//! The VM logic and the device model reach the host's virtualization API
//! only through the traits in this module:
//!
//! * [`Hypervisor`] – one per host API: probing and creating VMs,
//! * [`HvVm`] – one per VM: guest memory mappings, interrupts, processor
//!   registers and state, waking vCPUs,
//! * [`HvVcpu`] – one per vCPU, owned by that vCPU's thread: running the
//!   guest until it needs the device model, which it reaches through an
//!   [`ExitHandler`].
//!
//! The VMM uses the local APIC emulation of the hypervisor (WHPX's x2APIC
//! mode, or xAPIC where the host lacks it; KVM's in-kernel LAPIC); the
//! IOAPIC, the 8259 PIC and every other device are emulated in user space.
//! Each backend sets the x2APIC bit of CPUID leaf 1 to what its local APIC
//! offers ([`HvVm::x2apic`]), not to the host's bit.
//!
//! Implementations: [`whpx`] (Windows Hypervisor Platform) and [`kvm`]
//! (Linux KVM); [`host`] picks the one of the host.

use anyhow::Result;

use crate::state::{StateReader, StateWriter};

pub mod cpumodel;
pub mod hyperv;

#[cfg(windows)]
pub mod whpx;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;

/// What a host's hypervisor offers.
#[derive(Debug, Clone)]
pub struct HvProbe {
    /// Short name of the hypervisor API, e.g. `WHPX`.
    pub name: &'static str,
    /// Long name for the UI, e.g. `Windows Hypervisor Platform`.
    pub long_name: &'static str,
    pub available: bool,
    pub detail: String,
    pub processor_vendor: Option<&'static str>,
    pub tsc_frequency_hz: Option<u64>,
    pub apic_frequency_hz: Option<u64>,
    /// Hyper-V enlightenments the host can give guests ([`VmOptions::enlightenments`]).
    pub enlightenments: hyperv::HvFeatures,
    /// Nested virtualization ([`VmOptions::nested`]): what a guest
    /// hypervisor gets, or why this host cannot offer it.
    pub nested: Result<String, String>,
}

impl HvProbe {
    /// A probe result for a host without any usable hypervisor.
    pub fn unavailable(name: &'static str, long_name: &'static str, detail: impl Into<String>) -> Self {
        HvProbe {
            name,
            long_name,
            available: false,
            detail: detail.into(),
            processor_vendor: None,
            tsc_frequency_hz: None,
            apic_frequency_hz: None,
            enlightenments: hyperv::HvFeatures::default(),
            nested: Err("no hypervisor".into()),
        }
    }
}

/// A host virtualization API.
pub trait Hypervisor: Sync {
    /// Checks whether the API is present and usable on this host.
    fn probe(&self) -> HvProbe;

    /// Creates an empty VM: no memory, vCPUs in their reset state.
    fn create_vm(&self, opts: &VmOptions) -> Result<std::sync::Arc<dyn HvVm>>;

    /// The CPUID results the hypervisor gives a guest before the VMM changes
    /// them (at least [`cpumodel::HOST_LEAVES`]), for checking CPU models
    /// before a VM exists.
    fn host_cpuid(&self) -> Result<cpumodel::CpuidTable>;
}

/// The hypervisor of this host.
pub fn host() -> &'static dyn Hypervisor {
    #[cfg(windows)]
    {
        &whpx::Whpx
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        &kvm::Kvm
    }
    #[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
    {
        &Unsupported
    }
}

/// Stand-in on hosts without an implementation (yet).
#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
struct Unsupported;

#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
impl Hypervisor for Unsupported {
    fn probe(&self) -> HvProbe {
        HvProbe::unavailable("none", "no hypervisor", "no hypervisor backend for this host yet")
    }

    fn create_vm(&self, _opts: &VmOptions) -> Result<std::sync::Arc<dyn HvVm>> {
        anyhow::bail!("no hypervisor backend for this host yet")
    }

    fn host_cpuid(&self) -> Result<cpumodel::CpuidTable> {
        anyhow::bail!("no hypervisor backend for this host yet")
    }
}

/// Most vCPUs a VM can have with x2APIC: APIC IDs 0..=255. IOAPIC and MSI
/// interrupts carry an 8-bit destination; higher APIC IDs would need
/// interrupt remapping or a paravirtual extended destination ID, neither of
/// which the guest is offered (Linux then refuses CPUs above APIC ID 255).
pub const MAX_VCPUS: u32 = vc_core::config::MAX_CPUS;

/// Most vCPUs without x2APIC: APIC ID 255 is the xAPIC broadcast address.
pub const MAX_XAPIC_VCPUS: u32 = 255;

/// The CPUID change that announces x2APIC (leaf 1 ECX bit 21) or hides it.
pub fn x2apic_cpuid(x2apic: bool) -> CpuidPatch {
    let bit = [0, 0, 1 << 21, 0];
    let change = if x2apic {
        CpuidChange::Modify { set: bit, clear: [0; 4] }
    } else {
        CpuidChange::Modify { set: [0; 4], clear: bit }
    };
    CpuidPatch { leaf: 1, change }
}

/// Settings fixed when a VM is created.
#[derive(Debug, Clone, Default)]
pub struct VmOptions {
    pub cpus: u32,
    /// Changes to the CPUID results the host reports to the guest.
    pub cpuid: Vec<CpuidPatch>,
    /// Hyper-V enlightenments ([`hyperv`]): the backend then owns CPUID
    /// 0x4000_0000-0x4000_00FF (`cpuid` must not patch that range) and
    /// turns on what [`HvProbe::enlightenments`] reports.
    pub enlightenments: bool,
    /// Feature set of the guest processor ([`cpumodel`]): the backend masks
    /// CPUID and keeps the guest from turning on what the model hides.
    pub cpu_model: cpumodel::CpuModel,
    /// Show the guest VT-x/AMD-V and let it run its own hypervisor; fails
    /// where [`HvProbe::nested`] is an error. Off, the guest sees neither.
    pub nested: bool,
}

/// One CPUID leaf (subleaf 0 and every other) as the guest sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidPatch {
    pub leaf: u32,
    pub change: CpuidChange,
}

/// Registers in `[eax, ebx, ecx, edx]` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuidChange {
    /// These values instead of the host's.
    Replace([u32; 4]),
    /// The host's values with bits set and cleared.
    Modify { set: [u32; 4], clear: [u32; 4] },
}

impl CpuidChange {
    pub fn apply(self, host: [u32; 4]) -> [u32; 4] {
        match self {
            CpuidChange::Replace(v) => v,
            CpuidChange::Modify { set, clear } => std::array::from_fn(|i| (host[i] | set[i]) & !clear[i]),
        }
    }
}

/// How a host buffer appears in guest physical memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapFlags {
    pub writable: bool,
    /// Record guest writes for [`HvVm::query_dirty`].
    pub track_dirty: bool,
}

impl MapFlags {
    pub const RAM: MapFlags = MapFlags { writable: true, track_dirty: false };
    /// Read-only and executable: guest writes become MMIO exits.
    pub const ROM: MapFlags = MapFlags { writable: false, track_dirty: false };
    pub const RAM_DIRTY_TRACKED: MapFlags = MapFlags { writable: true, track_dirty: true };
}

/// How the local APIC delivers an interrupt message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    Fixed,
    LowestPriority,
    Nmi,
}

/// An interrupt message for the local APICs (from the IOAPIC or an MSI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interrupt {
    pub mode: DeliveryMode,
    /// Destination is a logical APIC ID set instead of a physical ID.
    pub logical: bool,
    pub level_triggered: bool,
    pub destination: u32,
    pub vector: u8,
}

impl Interrupt {
    /// Decodes a PCI MSI message (address 0xFEExxxxx); `None` for other addresses.
    pub fn from_msi(addr: u64, data: u32) -> Option<Interrupt> {
        if addr >> 20 != 0xFEE {
            return None;
        }
        Some(Interrupt {
            mode: match (data >> 8) & 0x7 {
                1 => DeliveryMode::LowestPriority,
                4 => DeliveryMode::Nmi,
                _ => DeliveryMode::Fixed,
            },
            logical: (addr >> 2) & 1 == 1,
            level_triggered: (data >> 15) & 1 == 1,
            destination: ((addr >> 12) & 0xFF) as u32,
            vector: data as u8,
        })
    }
}

/// Processor registers the VMM sets directly (boot entry state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reg {
    Rax,
    Rbx,
    Rcx,
    Rdx,
    Rsi,
    Rdi,
    Rsp,
    Rbp,
    Rip,
    Rflags,
    Cs,
    Ds,
    Es,
    Fs,
    Gs,
    Ss,
    Tr,
    Ldtr,
    Gdtr,
    Idtr,
    Cr0,
    Cr3,
    Cr4,
    Efer,
    /// IA32_APIC_BASE (global enable and x2APIC enable bits).
    ApicBase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    /// Access rights as in a descriptor: type, S, DPL, P (bits 0-7),
    /// AVL, L, D/B, G (bits 12-15).
    pub attributes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegValue {
    U64(u64),
    Segment(Segment),
    /// Descriptor table register (GDTR, IDTR).
    Table { base: u64, limit: u16 },
}

/// A VM of the host hypervisor. All methods may be called from any thread.
pub trait HvVm: Send + Sync {
    /// Name of the hypervisor API (for messages and saved states).
    fn hypervisor(&self) -> &'static str;

    /// Maps host memory into the guest.
    ///
    /// # Safety
    /// `host` must point to `size` bytes that stay valid until the range is
    /// unmapped or the VM is dropped.
    unsafe fn map(&self, host: *mut u8, gpa: u64, size: u64, flags: MapFlags) -> Result<()>;

    fn unmap(&self, gpa: u64, size: u64) -> Result<()>;

    /// Whether [`MapFlags::track_dirty`] mappings are supported.
    fn dirty_tracking(&self) -> bool;

    /// Fetches and clears the dirty bits (one per 4 KiB page) of a range
    /// mapped with [`MapFlags::track_dirty`].
    fn query_dirty(&self, gpa: u64, size: u64, bitmap: &mut [u64]) -> Result<()>;

    /// The local APICs offer x2APIC mode (and CPUID says so).
    fn x2apic(&self) -> bool;

    /// What CPUID returns to vCPU 0 for a leaf and subleaf, with every
    /// change of the VMM and the backend applied.
    fn cpuid(&self, leaf: u32, subleaf: u32) -> Result<[u32; 4]>;

    /// The VMX capability MSRs a nested hypervisor sees (`(index, value)`);
    /// empty without nested virtualization and on AMD, where CPUID has it all.
    fn vmx_capabilities(&self) -> Vec<(u32, u64)> {
        Vec::new()
    }

    /// Whether the current processor state can be saved completely; the
    /// error says why not. No vCPU is running.
    fn check_save(&self) -> Result<()> {
        Ok(())
    }

    /// Sends an interrupt message to the local APICs.
    fn interrupt(&self, irq: &Interrupt) -> Result<()>;

    /// Makes vCPU `vp` leave the guest soon: its [`HvVcpu::run`] returns
    /// [`VcpuExit::Continue`] (harmless if it is not running).
    fn kick(&self, vp: u32);

    /// Sets registers of a vCPU that is not running.
    fn set_registers(&self, vp: u32, regs: &[(Reg, RegValue)]) -> Result<()>;

    /// Saves the complete state of a vCPU that is not running (registers,
    /// FPU/XSAVE, local APIC) into `w`.
    fn save_cpu(&self, vp: u32, w: &mut StateWriter) -> Result<()>;

    /// Restores what [`HvVm::save_cpu`] saved (the vCPU is not running).
    fn restore_cpu(&self, vp: u32, r: &mut StateReader) -> Result<()>;

    /// Saves VM-wide hypervisor state (the guest's reference clock); no
    /// vCPU is running.
    fn save_vm(&self, _w: &mut StateWriter) -> Result<()> {
        Ok(())
    }

    /// Restores what [`HvVm::save_vm`] saved, before the vCPUs. Sections may
    /// be missing in states of older versions.
    fn restore_vm(&self, _r: &mut StateReader) -> Result<()> {
        Ok(())
    }

    /// One line of the most telling processor state (debugging aid).
    fn debug_cpu(&self, vp: u32) -> String;

    /// The runner of vCPU `vp`, to be used on that vCPU's thread only.
    fn vcpu(&self, vp: u32) -> Result<Box<dyn HvVcpu>>;
}

/// A VM without a hypervisor behind it, for device tests: mappings and
/// interrupts go nowhere, vCPUs cannot run.
#[cfg(any(test, feature = "fuzzing"))]
pub struct NullVm;

#[cfg(any(test, feature = "fuzzing"))]
impl HvVm for NullVm {
    fn hypervisor(&self) -> &'static str {
        "none"
    }
    unsafe fn map(&self, _host: *mut u8, _gpa: u64, _size: u64, _flags: MapFlags) -> Result<()> {
        Ok(())
    }
    fn unmap(&self, _gpa: u64, _size: u64) -> Result<()> {
        Ok(())
    }
    fn dirty_tracking(&self) -> bool {
        false
    }
    fn query_dirty(&self, _gpa: u64, _size: u64, _bitmap: &mut [u64]) -> Result<()> {
        anyhow::bail!("no dirty tracking")
    }
    fn x2apic(&self) -> bool {
        false
    }
    fn cpuid(&self, _leaf: u32, _subleaf: u32) -> Result<[u32; 4]> {
        Ok([0; 4])
    }
    fn interrupt(&self, _irq: &Interrupt) -> Result<()> {
        Ok(())
    }
    fn kick(&self, _vp: u32) {}
    fn set_registers(&self, _vp: u32, _regs: &[(Reg, RegValue)]) -> Result<()> {
        Ok(())
    }
    fn save_cpu(&self, _vp: u32, _w: &mut StateWriter) -> Result<()> {
        Ok(())
    }
    fn restore_cpu(&self, _vp: u32, _r: &mut StateReader) -> Result<()> {
        Ok(())
    }
    fn debug_cpu(&self, _vp: u32) -> String {
        String::new()
    }
    fn vcpu(&self, _vp: u32) -> Result<Box<dyn HvVcpu>> {
        anyhow::bail!("NullVm cannot run vCPUs")
    }
}

/// Why [`HvVcpu::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuExit {
    /// Nothing for the VM loop to do (handled exit or [`HvVm::kick`]).
    Continue,
    /// HLT with interrupts disabled: the vCPU can never wake up again.
    Halted,
    /// Triple fault (real hardware resets).
    Shutdown,
}

/// Runs one vCPU.
pub trait HvVcpu: Send {
    /// Runs the guest until it needs something the hypervisor does not
    /// handle; device accesses go to `exits` before this returns.
    fn run(&mut self, exits: &dyn ExitHandler) -> Result<VcpuExit>;
}

/// General purpose registers handed to the VMware backdoor (port 0x5658).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackdoorRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
}

/// I/O port of the VMware backdoor (`IN EAX, DX` with EAX = magic).
pub const VMWARE_BACKDOOR_PORT: u16 = 0x5658;

/// The device model as a vCPU sees it. One handler per vCPU thread.
pub trait ExitHandler {
    fn pio_read(&self, port: u16, data: &mut [u8]);
    fn pio_write(&self, port: u16, data: &[u8]);
    /// Guest physical access outside the directly mapped memory (or one the
    /// hypervisor could not complete itself); false on an invalid address.
    fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> bool;
    fn mmio_write(&self, gpa: u64, data: &[u8]) -> bool;
    /// `IN EAX, DX` on [`VMWARE_BACKDOOR_PORT`], also from user mode. Returns
    /// false if it is no backdoor call (a plain port read then).
    fn backdoor(&self, regs: &mut BackdoorRegs) -> bool;
    /// End of interrupt for a level-triggered vector (IOAPIC remote IRR).
    fn eoi(&self, vector: u8);
    /// The 8259 PIC (wired to the boot CPU's LINT0) has an interrupt.
    fn ext_int_pending(&self) -> bool;
    /// Acknowledges the PIC's interrupt and returns its vector.
    fn ext_int_acknowledge(&self) -> u8;
    /// Time spent running guest code (statistics).
    fn guest_time(&self, nanos: u64);
}
