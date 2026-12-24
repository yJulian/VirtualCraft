//! [`Hypervisor`] on Linux KVM (`/dev/kvm`).
//!
//! The VM runs with KVM's *split* interrupt controller: the local APICs are
//! emulated in the kernel, the IOAPIC and the 8259 PIC stay in user space –
//! the same division as on WHPX, so the device model does not change.
//!
//! * The in-kernel local APIC offers x2APIC (CPUID says so). With
//!   `KVM_CAP_X2APIC_API` (32-bit IDs, no 0xFF broadcast quirk) the local APIC
//!   state in snapshots carries the full x2APIC ID and MSI destinations above
//!   255 go into `address_hi`; without it a VM is limited to 255 vCPUs. The
//!   x2APIC registers are part of `KVM_GET_LAPIC`, the APIC base (x2APIC
//!   enable bit) of the special registers, so snapshots need no extra MSRs.
//! * IOAPIC and MSI messages are injected with `KVM_SIGNAL_MSI`. For a
//!   level-triggered vector the backend also installs an MSI route on one of
//!   the GSIs reserved for the IOAPIC: KVM only reports the EOI of vectors it
//!   finds there (`KVM_EXIT_IOAPIC_EOI`).
//! * The PIC's interrupt reaches vCPU 0 with `KVM_INTERRUPT` (ExtINT) once
//!   the guest can take it; until then an interrupt-window exit is requested.
//! * [`HvVm::kick`] sets `immediate_exit` and signals the vCPU thread.
//! * KVM decodes MMIO and string I/O itself (no instruction emulator here).
//!   An I/O exit is only complete once KVM_RUN is entered again, so
//!   [`HvVcpu::run`] re-enters right away after one; a kick then makes that
//!   KVM_RUN finish the instruction and return before running the guest.
//! * `CLI; HLT` never leaves KVM_RUN (in-kernel local APIC); a once-a-second
//!   kick of vCPU 0 finds it and reports [`VcpuExit::Halted`] like WHPX.
//! * Hyper-V enlightenments ([`hyperv`]) are KVM's own emulation: the
//!   leaves of `KVM_GET_SUPPORTED_HV_CPUID` (filtered) replace KVM's
//!   kvmclock leaves, SynIC v2 is enabled on every vCPU, and snapshots
//!   carry the synthetic MSRs and the VM clock (`KVM_GET_CLOCK`).
//! * Nested virtualization ([`VmOptions::nested`]): KVM offers VMX/SVM in its
//!   supported CPUID when its module parameter `nested` is on; the bit is
//!   hidden unless the VM asks for it (KVM then refuses CR4.VMXE and
//!   EFER.SVME as well). Snapshots carry the VMX/SVM MSRs and
//!   `KVM_GET_NESTED_STATE`, a running nested guest included.
//! * User-mode calls of the VMware backdoor (guest tools) are an `IN` from
//!   ring 3, which faults before KVM sees it unless the module parameter
//!   `kvm.enable_vmware_backdoor=1` is set; kernel-mode calls always work.

mod sys;

use std::fs::File;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;

use self::sys::{ioctl_ptr, ioctl_val, CpuidEntry2};
use super::cpumodel::{self, vmx, CpuModel, CpuidTable};
use super::hyperv::{self, HvFeatures};
use super::{
    BackdoorRegs, CpuidChange, CpuidPatch, DeliveryMode, ExitHandler, HvProbe, HvVcpu, HvVm, Hypervisor, Interrupt,
    MapFlags, Reg, RegValue, Segment, VcpuExit, VmOptions, VMWARE_BACKDOOR_PORT,
};
use crate::state::{StateReader, StateWriter};

const NAME: &str = "KVM";
const LONG_NAME: &str = "Linux KVM";

/// Interrupts `KVM_RUN` of a vCPU thread (no-op handler, no `SA_RESTART`).
const KICK_SIGNAL: i32 = libc::SIGUSR1;

/// Guest-physical pages KVM needs for real mode on Intel without
/// unrestricted guest support: identity-mapped page table and TSS (three
/// pages). The defaults (just below 4 GiB) would collide with the firmware
/// flash; this spot sits between the APIC area and the flash.
const IDENTITY_MAP_ADDR: u64 = 0xFEFF_C000;
const TSS_ADDR: u64 = 0xFEFF_D000;

/// The local APIC timer of KVM counts at 1 GHz (one bus cycle per ns).
const APIC_HZ: u64 = 1_000_000_000;

/// Linux KVM.
pub struct Kvm;

impl Hypervisor for Kvm {
    fn probe(&self) -> HvProbe {
        probe()
    }

    fn create_vm(&self, opts: &VmOptions) -> Result<Arc<dyn HvVm>> {
        let inner = Arc::new(Inner::create(opts)?);
        spawn_halt_watch(Arc::downgrade(&inner));
        Ok(Arc::new(KvmVm { inner }))
    }

    fn host_cpuid(&self) -> Result<CpuidTable> {
        let kvm = open_kvm().context("/dev/kvm")?;
        let entries = supported_cpuid(&kvm)?.iter().map(|e| (e.function, e.index, [e.eax, e.ebx, e.ecx, e.edx])).collect();
        Ok(CpuidTable { entries })
    }
}

/// How often vCPU 0 is kicked to look for a final halt.
const HALT_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// With the in-kernel local APIC, a `CLI; HLT` blocks inside `KVM_RUN` for
/// good (no exit). WHPX reports it, and the VM loop powers off. To match,
/// vCPU 0 is kicked once a second; [`HvVcpu::run`] then checks whether it
/// sits halted with interrupts off. Ends with the VM.
fn spawn_halt_watch(inner: std::sync::Weak<Inner>) {
    let _ = std::thread::Builder::new().name("kvm-halt-watch".into()).spawn(move || loop {
        std::thread::sleep(HALT_WATCH_INTERVAL);
        let Some(vm) = inner.upgrade() else { return };
        let Some(v) = vm.vcpus.first() else { return };
        // Under the lock the thread cannot leave run() and end meanwhile.
        let thread = v.thread.lock().unwrap();
        if let Some(thread) = *thread {
            // A plain signal, no immediate_exit: a running guest only loses
            // one exit's worth of time; a halted one returns EINTR.
            // SAFETY: the thread is alive while it is registered.
            unsafe { libc::pthread_kill(thread, KICK_SIGNAL) };
        }
        drop(thread);
    });
}

fn open_kvm() -> std::io::Result<File> {
    std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm")
}

/// Capabilities the backend cannot do without.
const REQUIRED: &[(i32, &str)] = &[
    (sys::CAP_USER_MEMORY, "user memory regions"),
    (sys::CAP_SET_TSS_ADDR, "KVM_SET_TSS_ADDR"),
    (sys::CAP_SET_IDENTITY_MAP_ADDR, "KVM_SET_IDENTITY_MAP_ADDR"),
    (sys::CAP_SPLIT_IRQCHIP, "split IRQ chip"),
    (sys::CAP_IRQ_ROUTING, "IRQ routing"),
    (sys::CAP_SIGNAL_MSI, "KVM_SIGNAL_MSI"),
    (sys::CAP_READONLY_MEM, "read-only memory slots"),
    (sys::CAP_IMMEDIATE_EXIT, "immediate exit"),
    (sys::CAP_MP_STATE, "MP state"),
    (sys::CAP_VCPU_EVENTS, "vCPU events"),
    (sys::CAP_DEBUGREGS, "debug registers"),
    (sys::CAP_XSAVE, "XSAVE state"),
    (sys::CAP_XCRS, "XCRs"),
    (sys::CAP_GET_TSC_KHZ, "KVM_GET_TSC_KHZ"),
];

fn check_kvm(kvm: &File) -> Result<(), String> {
    let version = ioctl_val(kvm, sys::GET_API_VERSION, 0).map_err(|e| format!("KVM_GET_API_VERSION: {e}"))?;
    if version != sys::API_VERSION {
        return Err(format!("unsupported KVM API version {version}"));
    }
    let missing: Vec<&str> =
        REQUIRED.iter().filter(|(cap, _)| sys::check_extension(kvm, *cap) <= 0).map(|(_, name)| *name).collect();
    if !missing.is_empty() {
        return Err(format!("the kernel's KVM lacks: {} (kernel too old?)", missing.join(", ")));
    }
    Ok(())
}

fn processor_vendor() -> Option<&'static str> {
    // SAFETY: CPUID leaf 0 exists on every x86-64 processor (the intrinsic
    // is only unsafe on older Rust versions).
    #[allow(unused_unsafe)]
    let r = unsafe { std::arch::x86_64::__cpuid(0) };
    let mut v = [0u8; 12];
    v[..4].copy_from_slice(&r.ebx.to_le_bytes());
    v[4..8].copy_from_slice(&r.edx.to_le_bytes());
    v[8..].copy_from_slice(&r.ecx.to_le_bytes());
    Some(match &v {
        b"GenuineIntel" => "Intel",
        b"AuthenticAMD" => "AMD",
        b"HygonGenuine" => "Hygon",
        _ => "unknown",
    })
}

/// Nested virtualization: VMX or SVM in the supported CPUID (KVM leaves
/// them out if its `nested` parameter is off).
fn nested_support(kvm: &File) -> Result<String, String> {
    let cpuid = supported_cpuid(kvm).map_err(|e| format!("{e:#}"))?;
    if lookup(&cpuid, 1, 0)[cpumodel::ECX] & cpumodel::VMX_BIT != 0 {
        // The system ioctl reads feature MSRs as a new vCPU would see them.
        let mut m = sys::Msrs::new(&[sys::MsrEntry { index: vmx::PROCBASED_CTLS2, reserved: 0, data: 0 }]);
        let read = sys::check_extension(kvm, sys::CAP_GET_MSR_FEATURES) > 0
            && ioctl_ptr(kvm, sys::GET_MSRS, &mut m).is_ok_and(|n| n == 1);
        return Ok(if read { vmx::summary(m.entries[0].data) } else { "VT-x".into() });
    }
    if lookup(&cpuid, cpumodel::EXT_FEATURES, 0)[cpumodel::ECX] & cpumodel::SVM_BIT != 0 {
        let npt = lookup(&cpuid, cpumodel::SVM_FEATURES, 0)[cpumodel::EDX] & 1 != 0;
        return Ok(if npt { "AMD-V with NPT" } else { "AMD-V" }.into());
    }
    for module in ["kvm_intel", "kvm_amd"] {
        if let Ok(v) = std::fs::read_to_string(format!("/sys/module/{module}/parameters/nested")) {
            if matches!(v.trim(), "N" | "n" | "0") {
                return Err(format!(
                    "it is turned off in the {module} module (load it with nested=1, e.g. \
                     \"options {module} nested=1\" in /etc/modprobe.d/kvm.conf)"
                ));
            }
        }
    }
    Err("KVM offers neither VMX nor SVM to guests".into())
}

/// The guest TSC frequency KVM uses by default (that of the host).
fn tsc_hz(kvm: &File) -> Option<u64> {
    let vm = create_vm_fd(kvm).ok()?;
    let vcpu = owned(ioctl_val(&vm, sys::CREATE_VCPU, 0).ok()?);
    let khz = ioctl_val(&vcpu, sys::GET_TSC_KHZ, 0).ok()?;
    (khz > 0).then_some(khz as u64 * 1000)
}

fn vmware_backdoor_enabled() -> bool {
    std::fs::read_to_string("/sys/module/kvm/parameters/enable_vmware_backdoor")
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("y") || v.trim() == "1")
}

fn probe() -> HvProbe {
    let kvm = match open_kvm() {
        Ok(f) => f,
        Err(e) => {
            let detail = match e.kind() {
                std::io::ErrorKind::NotFound => {
                    "/dev/kvm not found: load the kvm_intel or kvm_amd module and enable virtualization in the BIOS/UEFI"
                        .to_string()
                }
                std::io::ErrorKind::PermissionDenied => {
                    "no access to /dev/kvm: add your user to the \"kvm\" group and sign in again".to_string()
                }
                _ => format!("/dev/kvm: {e}"),
            };
            return HvProbe::unavailable(NAME, LONG_NAME, detail);
        }
    };
    if let Err(e) = check_kvm(&kvm) {
        return HvProbe::unavailable(NAME, LONG_NAME, e);
    }
    let vendor = processor_vendor();
    let mut detail = format!("KVM active ({})", vendor.unwrap_or("?"));
    if !vmware_backdoor_enabled() {
        detail.push_str(
            "; guest tools need kvm.enable_vmware_backdoor=1 for resolution and clipboard sync (kernel-mode calls work)",
        );
    }
    HvProbe {
        name: NAME,
        long_name: LONG_NAME,
        available: true,
        detail,
        processor_vendor: vendor,
        tsc_frequency_hz: tsc_hz(&kvm),
        enlightenments: hyperv_leaves(&kvm).map_or_else(HvFeatures::default, |l| features_of(&l)),
        apic_frequency_hz: Some(APIC_HZ),
        nested: nested_support(&kvm),
    }
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: `fd` was just returned by a successful ioctl and is ours.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn create_vm_fd(kvm: &File) -> Result<OwnedFd> {
    // EINTR happens when a signal arrives while KVM sets up the VM.
    loop {
        match ioctl_val(kvm, sys::CREATE_VM, 0) {
            Ok(fd) => return Ok(owned(fd)),
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
            Err(e) => return Err(e).context("KVM_CREATE_VM"),
        }
    }
}

fn install_kick_handler() {
    static ONCE: Once = Once::new();
    extern "C" fn on_kick(_: libc::c_int) {}
    ONCE.call_once(|| {
        // SAFETY: installs a handler that does nothing (async-signal-safe);
        // without SA_RESTART a blocked KVM_RUN returns EINTR.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_kick as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(KICK_SIGNAL, &sa, std::ptr::null_mut());
        }
    });
}

// ---------------------------------------------------------------------------
// VM
// ---------------------------------------------------------------------------

struct KvmVm {
    inner: Arc<Inner>,
}

struct Inner {
    vm: OwnedFd,
    vcpus: Vec<VcpuFd>,
    slots: Mutex<Slots>,
    /// MSI routes of level-triggered vectors: `(vector, message)`,
    /// GSI = index.
    level_routes: Mutex<Vec<(u8, MsiMessage)>>,
    xsave_size: usize,
    /// Hyper-V enlightenments are on (synthetic MSRs in snapshots).
    hyperv: bool,
    /// Nested virtualization is on: which MSRs it brings, and the size of
    /// KVM's nested state (0: this kernel cannot save it).
    nested: Option<Nested>,
    /// CPUID table of vCPU 0 as set with KVM_SET_CPUID2.
    cpuid: Vec<CpuidEntry2>,
}

/// Nested virtualization of a VM.
#[derive(Debug, Clone, Copy)]
struct Nested {
    vmx: bool,
    state_size: usize,
}

/// A vCPU's file descriptor and its shared `kvm_run` page.
struct VcpuFd {
    fd: OwnedFd,
    run: *mut sys::KvmRun,
    run_size: usize,
    /// The thread inside [`HvVcpu::run`] (target of kicks).
    thread: Mutex<Option<libc::pthread_t>>,
}

// SAFETY: `run` is a shared mapping; the vCPU thread owns everything but
// `immediate_exit`, which other threads only touch atomically.
unsafe impl Send for VcpuFd {}
unsafe impl Sync for VcpuFd {}

impl Drop for VcpuFd {
    fn drop(&mut self) {
        // SAFETY: mapped in `Inner::create` with this size.
        unsafe { libc::munmap(self.run as *mut libc::c_void, self.run_size) };
    }
}

impl VcpuFd {
    fn immediate_exit(&self) -> &AtomicU8 {
        // SAFETY: the field lives as long as the mapping; all concurrent
        // accesses go through this atomic.
        unsafe { AtomicU8::from_ptr(std::ptr::addr_of_mut!((*self.run).immediate_exit)) }
    }

    fn get<T: Default>(&self, request: u64, what: &str) -> Result<T> {
        let mut v = T::default();
        ioctl_ptr(&self.fd, request, &mut v).with_context(|| what.to_string())?;
        Ok(v)
    }

    fn set<T>(&self, request: u64, mut v: T, what: &str) -> Result<()> {
        ioctl_ptr(&self.fd, request, &mut v).with_context(|| what.to_string())?;
        Ok(())
    }

    fn get_bytes(&self, request: u64, size: usize, what: &str) -> Result<Vec<u8>> {
        // u64 backing keeps the buffer aligned for the kernel's structures.
        let mut buf = vec![0u64; size.div_ceil(8)];
        ioctl_ptr(&self.fd, request, buf.as_mut_ptr()).with_context(|| what.to_string())?;
        Ok(words_to_bytes(&buf, size))
    }

    fn set_bytes(&self, request: u64, size: usize, data: &[u8], what: &str) -> Result<()> {
        let mut buf = bytes_to_words(data, size);
        ioctl_ptr(&self.fd, request, buf.as_mut_ptr()).with_context(|| what.to_string())?;
        Ok(())
    }

    fn regs(&self) -> Result<sys::Regs> {
        self.get(sys::GET_REGS, "KVM_GET_REGS")
    }

    fn set_regs(&self, r: sys::Regs) -> Result<()> {
        self.set(sys::SET_REGS, r, "KVM_SET_REGS")
    }

    fn sregs(&self) -> Result<sys::Sregs> {
        self.get(sys::GET_SREGS, "KVM_GET_SREGS")
    }

    fn set_sregs(&self, s: sys::Sregs) -> Result<()> {
        self.set(sys::SET_SREGS, s, "KVM_SET_SREGS")
    }

    fn msr(&self, index: u32) -> Result<u64> {
        let mut m = sys::Msrs::new(&[sys::MsrEntry { index, reserved: 0, data: 0 }]);
        let n = ioctl_ptr(&self.fd, sys::GET_MSRS, &mut m).context("KVM_GET_MSRS")?;
        if n != 1 {
            bail!("MSR {index:#x} not readable");
        }
        Ok(m.entries[0].data)
    }

    fn set_msr(&self, index: u32, data: u64) -> Result<()> {
        let mut m = sys::Msrs::new(&[sys::MsrEntry { index, reserved: 0, data }]);
        let n = ioctl_ptr(&self.fd, sys::SET_MSRS, &mut m).context("KVM_SET_MSRS")?;
        if n != 1 {
            bail!("MSR {index:#x} not writable");
        }
        Ok(())
    }

    /// KVM's nested state, cut to the size it reports.
    fn nested_state(&self, max: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u64; max.max(sys::NESTED_STATE_HEADER).div_ceil(8)];
        // flags (u16), format (u16), size (u32): the size of the buffer goes in.
        buf[0] = (max as u64) << 32;
        ioctl_ptr(&self.fd, sys::GET_NESTED_STATE, buf.as_mut_ptr()).context("KVM_GET_NESTED_STATE")?;
        let size = (buf[0] >> 32) as usize;
        if size < sys::NESTED_STATE_HEADER || size > max {
            bail!("KVM_GET_NESTED_STATE returned {size} bytes");
        }
        Ok(words_to_bytes(&buf, size))
    }

    /// The vCPU is executing its nested guest.
    fn in_nested_guest(&self, max: usize) -> bool {
        self.nested_state(max)
            .is_ok_and(|s| u16::from_le_bytes([s[0], s[1]]) & sys::NESTED_GUEST_MODE != 0)
    }

    fn mp_state(&self) -> Result<u32> {
        self.get(sys::GET_MP_STATE, "KVM_GET_MP_STATE")
    }
}

fn words_to_bytes(words: &[u64], size: usize) -> Vec<u8> {
    let mut out: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    out.truncate(size);
    out
}

/// `size` bytes (zero padded or cut) in an aligned buffer.
fn bytes_to_words(data: &[u8], size: usize) -> Vec<u64> {
    let mut words = vec![0u64; size.div_ceil(8)];
    for (i, chunk) in data[..data.len().min(size)].chunks(8).enumerate() {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        words[i] = u64::from_le_bytes(b);
    }
    words
}

impl Inner {
    fn create(opts: &VmOptions) -> Result<Inner> {
        let kvm = open_kvm().context("/dev/kvm")?;
        check_kvm(&kvm).map_err(|e| anyhow!(e))?;
        install_kick_handler();
        let vm = create_vm_fd(&kvm)?;
        let mut identity = IDENTITY_MAP_ADDR;
        ioctl_ptr(&vm, sys::SET_IDENTITY_MAP_ADDR, &mut identity).context("KVM_SET_IDENTITY_MAP_ADDR")?;
        ioctl_val(&vm, sys::SET_TSS_ADDR, TSS_ADDR).context("KVM_SET_TSS_ADDR")?;
        sys::enable_cap(&vm, sys::CAP_SPLIT_IRQCHIP, sys::IOAPIC_PINS as u64).context("KVM_CAP_SPLIT_IRQCHIP")?;
        // Unknown MSRs read as 0 and ignore writes (as on WHPX) instead of
        // raising #GP; older kernels without the capability keep the #GP.
        let _ = sys::enable_cap(&vm, sys::CAP_X86_USER_SPACE_MSR, sys::MSR_EXIT_REASON_UNKNOWN);
        // 32-bit x2APIC IDs (local APIC state, MSI destinations) and APIC ID
        // 255 as a normal destination. Needs to happen before the vCPUs
        // exist; without it the in-kernel x2APIC is limited to 255 vCPUs.
        let flags = sys::X2APIC_API_USE_32BIT_IDS | sys::X2APIC_API_DISABLE_BROADCAST_QUIRK;
        let x2apic_api = sys::check_extension(&vm, sys::CAP_X2APIC_API) as u64 & flags == flags
            && sys::enable_cap(&vm, sys::CAP_X2APIC_API, flags).is_ok();
        let max_vcpus = sys::check_extension(&vm, sys::CAP_MAX_VCPUS).max(sys::check_extension(&vm, sys::CAP_NR_VCPUS));
        let limit = if x2apic_api { super::MAX_VCPUS } else { super::MAX_XAPIC_VCPUS }.min(max_vcpus.max(1) as u32);
        if opts.cpus > limit {
            bail!(
                "KVM supports at most {limit} vCPUs here{}",
                if x2apic_api { "" } else { " (no KVM_CAP_X2APIC_API)" }
            );
        }

        let run_size = ioctl_val(&kvm, sys::GET_VCPU_MMAP_SIZE, 0).context("KVM_GET_VCPU_MMAP_SIZE")? as usize;
        let max_slots = sys::check_extension(&vm, sys::CAP_NR_MEMSLOTS).max(32) as u32;
        let xsave_size = (sys::check_extension(&vm, sys::CAP_XSAVE2).max(0) as usize).max(sys::XSAVE_SIZE);

        let mut cpuid = supported_cpuid(&kvm)?;
        if sys::check_extension(&kvm, sys::CAP_TSC_DEADLINE_TIMER) > 0 {
            // The in-kernel LAPIC has TSC deadline mode; KVM leaves it to
            // user space to announce it.
            for e in cpuid.iter_mut().filter(|e| e.function == 1) {
                e.ecx |= 1 << 24;
            }
        }
        let (hyperv, synic) = if opts.enlightenments {
            let leaves = hyperv_leaves(&kvm).context("the kernel's KVM offers no Hyper-V enlightenments")?;
            let synic = leaves.iter().any(|l| l.0 == hyperv::LEAF_FEATURES && l.1[0] & hyperv::privilege::SYNIC != 0);
            // KVM's own leaves (kvmclock) give way to Hyper-V.
            cpuid.retain(|e| !(0x4000_0000..0x4000_0100).contains(&e.function));
            cpuid.extend(leaves.into_iter().map(|(leaf, regs)| cpuid_entry(leaf, 0, 0, regs)));
            (true, synic)
        } else {
            (false, false)
        };
        let nested = if opts.nested {
            nested_support(&kvm).map_err(|e| anyhow!("nested virtualization: {e}"))?;
            Some(Nested {
                vmx: lookup(&cpuid, 1, 0)[cpumodel::ECX] & cpumodel::VMX_BIT != 0,
                state_size: sys::check_extension(&kvm, sys::CAP_NESTED_STATE).max(0) as usize,
            })
        } else {
            None
        };
        apply_model(&mut cpuid, opts.cpu_model, opts.nested);
        apply_patches(&mut cpuid, &opts.cpuid);
        // The in-kernel local APIC always has x2APIC mode.
        apply_patches(&mut cpuid, &[super::x2apic_cpuid(true)]);

        let mut vcpus = Vec::new();
        for vp in 0..opts.cpus {
            let fd = owned(ioctl_val(&vm, sys::CREATE_VCPU, vp as u64).with_context(|| format!("KVM_CREATE_VCPU {vp}"))?);
            let mut c = sys::Cpuid2::new(&vcpu_cpuid(&cpuid, vp, opts.cpus));
            ioctl_ptr(&fd, sys::SET_CPUID2, &mut *c).with_context(|| format!("KVM_SET_CPUID2 (vCPU {vp})"))?;
            if synic {
                // SynIC (version 2: KVM leaves the guest pages alone on
                // enable); synthetic timers need it, also in direct mode.
                sys::enable_cap(&fd, sys::CAP_HYPERV_SYNIC2, 0)
                    .with_context(|| format!("KVM_CAP_HYPERV_SYNIC2 (vCPU {vp})"))?;
            }
            // SAFETY: maps the vCPU's kvm_run page as KVM documents.
            let run = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    run_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    std::os::fd::AsRawFd::as_raw_fd(&fd),
                    0,
                )
            };
            if run == libc::MAP_FAILED {
                bail!("mmap of kvm_run failed: {}", std::io::Error::last_os_error());
            }
            let v = VcpuFd { fd, run: run as *mut sys::KvmRun, run_size, thread: Mutex::new(None) };
            if nested.is_some_and(|n| n.vmx) {
                // Firmware allows VMX and locks the setting (Windows insists
                // on it); without firmware the VMM does.
                v.set_msr(MSR_FEATURE_CONTROL, FEATURE_CONTROL_LOCKED | FEATURE_CONTROL_VMX)
                    .context("IA32_FEATURE_CONTROL")?;
            }
            vcpus.push(v);
        }
        Ok(Inner {
            vm,
            vcpus,
            slots: Mutex::new(Slots { list: Vec::new(), free: Vec::new(), next: 0, max: max_slots }),
            level_routes: Mutex::new(Vec::new()),
            xsave_size,
            hyperv,
            nested,
            cpuid: vcpu_cpuid(&cpuid, 0, opts.cpus),
        })
    }

    fn vcpu(&self, vp: u32) -> Result<&VcpuFd> {
        self.vcpus.get(vp as usize).ok_or_else(|| anyhow!("no vCPU {vp}"))
    }

    /// Makes sure KVM reports the EOI of `vector` (see the module docs).
    fn route_level(&self, vector: u8, msg: MsiMessage) -> Result<()> {
        let mut routes = self.level_routes.lock().unwrap();
        match routes.iter().position(|r| r.0 == vector) {
            Some(i) if routes[i] == (vector, msg) => return Ok(()),
            Some(i) => routes[i] = (vector, msg),
            None => {
                if routes.len() == sys::IOAPIC_PINS {
                    routes.remove(0);
                }
                routes.push((vector, msg));
            }
        }
        let mut table = sys::IrqRouting {
            nr: routes.len() as u32,
            flags: 0,
            entries: [sys::IrqRoutingEntry::default(); sys::IOAPIC_PINS],
        };
        for (i, &(_, m)) in routes.iter().enumerate() {
            table.entries[i] = sys::IrqRoutingEntry {
                gsi: i as u32,
                kind: sys::IRQ_ROUTING_MSI,
                flags: 0,
                pad: 0,
                u: [m.address_lo, m.address_hi, m.data, 0, 0, 0, 0, 0],
            };
        }
        ioctl_ptr(&self.vm, sys::SET_GSI_ROUTING, &mut table).context("KVM_SET_GSI_ROUTING")?;
        Ok(())
    }
}

fn supported_cpuid(kvm: &File) -> Result<Vec<CpuidEntry2>> {
    let mut c = sys::Cpuid2::new(&[]);
    ioctl_ptr(kvm, sys::GET_SUPPORTED_CPUID, &mut *c).context("KVM_GET_SUPPORTED_CPUID")?;
    Ok(c.entries().to_vec())
}

/// The Hyper-V leaves KVM can emulate, from the system ioctl or (older
/// kernels) a scratch vCPU; `None` without Hyper-V support.
fn supported_hv_cpuid(kvm: &File) -> Option<Vec<CpuidEntry2>> {
    let mut c = sys::Cpuid2::new(&[]);
    if sys::check_extension(kvm, sys::CAP_SYS_HYPERV_CPUID) > 0 {
        ioctl_ptr(kvm, sys::GET_SUPPORTED_HV_CPUID, &mut *c).ok()?;
    } else if sys::check_extension(kvm, sys::CAP_HYPERV_CPUID) > 0 {
        let vm = create_vm_fd(kvm).ok()?;
        let vcpu = owned(ioctl_val(&vm, sys::CREATE_VCPU, 0).ok()?);
        ioctl_ptr(&vcpu, sys::GET_SUPPORTED_HV_CPUID, &mut *c).ok()?;
    } else {
        return None;
    }
    Some(c.entries().to_vec())
}

/// The Hyper-V leaves a guest gets on this host ([`hyperv::guest_leaves`]);
/// without SynIC v2 there are no SynIC and no synthetic timers.
fn hyperv_leaves(kvm: &File) -> Option<Vec<(u32, [u32; 4])>> {
    if sys::check_extension(kvm, sys::CAP_HYPERV) <= 0 {
        return None;
    }
    let host = supported_hv_cpuid(kvm)?;
    let mut leaves = hyperv::guest_leaves(|leaf| {
        host.iter().find(|e| e.function == leaf).map(|e| [e.eax, e.ebx, e.ecx, e.edx])
    });
    if sys::check_extension(kvm, sys::CAP_HYPERV_SYNIC2) <= 0 {
        for (leaf, regs) in &mut leaves {
            if *leaf == hyperv::LEAF_FEATURES {
                regs[0] &= !(hyperv::privilege::SYNIC | hyperv::privilege::SYNTIMER);
                regs[3] &= !hyperv::misc::STIMER_DIRECT_MODE;
            }
        }
    }
    let f = features_of(&leaves);
    f.available().then_some(leaves)
}

fn features_of(leaves: &[(u32, [u32; 4])]) -> HvFeatures {
    let get = |l: u32| leaves.iter().find(|e| e.0 == l).map_or([0; 4], |e| e.1);
    HvFeatures::from_leaves(get(hyperv::LEAF_FEATURES), get(hyperv::LEAF_RECOMMENDATIONS))
}

fn cpuid_entry(function: u32, index: u32, flags: u32, [eax, ebx, ecx, edx]: [u32; 4]) -> CpuidEntry2 {
    CpuidEntry2 { function, index, flags, eax, ebx, ecx, edx, padding: [0; 3] }
}

/// Masks KVM's table to a CPU model and hides VMX/SVM unless the VM is to
/// nest; leaf 0xD gets the XSAVE area size of
/// the remaining components (KVM keeps EBX current with XCR0 itself, and
/// derives the XCR0 bits XSETBV and KVM_SET_XSAVE accept from this leaf).
fn apply_model(entries: &mut [CpuidEntry2], model: CpuModel, nested: bool) {
    for e in entries.iter_mut() {
        let host = [e.eax, e.ebx, e.ecx, e.edx];
        let masked = cpumodel::mask(model, e.function, e.index, host);
        [e.eax, e.ebx, e.ecx, e.edx] = cpumodel::apply_nested(nested, e.function, host, masked);
    }
    if model.is_host() {
        return;
    }
    let component = |i: u32| lookup(entries, 0xD, i);
    let xsave = component(0);
    let size = cpumodel::xsave_max_size(xsave[0] as u64 | (xsave[3] as u64) << 32, component);
    if let Some(e) = entries.iter_mut().find(|e| e.function == 0xD && e.index == 0 && e.eax != 0) {
        e.ebx = size;
        e.ecx = size;
    }
}

/// The entry CPUID would return for a leaf and subleaf (0 where KVM has
/// none).
fn lookup(entries: &[CpuidEntry2], leaf: u32, subleaf: u32) -> [u32; 4] {
    entries
        .iter()
        .find(|e| {
            e.function == leaf && (e.flags & sys::CPUID_FLAG_SIGNIFICANT_INDEX == 0 || e.index == subleaf)
        })
        .map_or([0; 4], |e| [e.eax, e.ebx, e.ecx, e.edx])
}

/// Applies the VMM's CPUID changes to every subleaf of their leaves; a
/// replaced leaf the host does not have is added.
fn apply_patches(entries: &mut Vec<CpuidEntry2>, patches: &[CpuidPatch]) {
    for p in patches {
        let mut found = false;
        for e in entries.iter_mut().filter(|e| e.function == p.leaf) {
            found = true;
            [e.eax, e.ebx, e.ecx, e.edx] = p.change.apply([e.eax, e.ebx, e.ecx, e.edx]);
        }
        if let (false, CpuidChange::Replace(v)) = (found, p.change) {
            entries.push(cpuid_entry(p.leaf, 0, 0, v));
        }
    }
}

/// The CPUID table of one vCPU: KVM leaves the topology to user space. Every
/// vCPU is one core of a single package, its APIC ID is its index.
fn vcpu_cpuid(base: &[CpuidEntry2], vp: u32, cpus: u32) -> Vec<CpuidEntry2> {
    let cpus = cpus.max(1);
    let n = cpus.next_power_of_two();
    let shift = n.trailing_zeros();
    let max_basic = base.iter().find(|e| e.function == 0).map_or(0, |e| e.eax);
    let mut out: Vec<CpuidEntry2> = base.iter().filter(|e| e.function != 0xB && e.function != 0x1F).copied().collect();
    for e in &mut out {
        match e.function {
            1 => {
                // initial APIC ID, addressable logical processors, HTT
                e.ebx = (e.ebx & 0xFFFF) | (n.min(255) << 16) | (vp << 24);
                if cpus > 1 {
                    e.edx |= 1 << 28;
                } else {
                    e.edx &= !(1 << 28);
                }
            }
            4 if e.eax & 0x1F != 0 => {
                // cores per package; only the last level cache is shared
                let level = (e.eax >> 5) & 7;
                let sharing = if level >= 3 { n - 1 } else { 0 };
                e.eax = (e.eax & 0x3FFF) | ((sharing & 0xFFF) << 14) | ((n - 1).min(63) << 26);
            }
            // AMD: core count and APIC ID size (reserved, i.e. 0, on Intel)
            0x8000_0008 if e.ecx & 0xF0FF != 0 => e.ecx = (e.ecx & !0xF0FF) | (shift << 12) | (cpus - 1),
            0x8000_001E => {
                e.eax = vp;
                e.ebx = (e.ebx & !0xFFFF) | vp;
            }
            _ => {}
        }
    }
    for leaf in [0xB, 0x1F] {
        if max_basic >= leaf && base.iter().any(|e| e.function == leaf) {
            let f = sys::CPUID_FLAG_SIGNIFICANT_INDEX;
            out.push(cpuid_entry(leaf, 0, f, [0, 1, 0x100, vp])); // SMT: one thread per core
            out.push(cpuid_entry(leaf, 1, f, [shift, cpus, 0x201, vp])); // cores
            out.push(cpuid_entry(leaf, 2, f, [0, 0, 2, vp])); // end of the list
        }
    }
    out
}

/// An MSI message as KVM takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MsiMessage {
    address_lo: u32,
    /// Destination bits 31:8 (KVM's x2APIC API), otherwise 0.
    address_hi: u32,
    data: u32,
}

/// The MSI message of an interrupt (what the IOAPIC would send).
fn msi_message(irq: &Interrupt) -> MsiMessage {
    let mode = match irq.mode {
        DeliveryMode::Fixed => 0,
        DeliveryMode::LowestPriority => 1,
        DeliveryMode::Nmi => 4,
    };
    let address_lo = 0xFEE0_0000
        | ((irq.destination & 0xFF) << 12)
        | ((irq.mode == DeliveryMode::LowestPriority) as u32) << 3
        | (irq.logical as u32) << 2;
    let data = irq.vector as u32 | (mode << 8) | (1 << 14) | (irq.level_triggered as u32) << 15;
    MsiMessage { address_lo, address_hi: irq.destination & 0xFFFF_FF00, data }
}

// ------------------------------------------------------------ memory slots

struct Slot {
    id: u32,
    gpa: u64,
    size: u64,
    host: u64,
    flags: u32,
    /// Dirty bits fetched from KVM but not yet handed out (KVM clears the
    /// whole slot's log on every fetch).
    pending: Vec<u64>,
}

struct Slots {
    list: Vec<Slot>,
    free: Vec<u32>,
    next: u32,
    max: u32,
}

const PAGE: u64 = 4096;

fn set_region(vm: &OwnedFd, id: u32, flags: u32, gpa: u64, size: u64, host: u64) -> Result<()> {
    let mut r = sys::UserspaceMemoryRegion { slot: id, flags, guest_phys_addr: gpa, memory_size: size, userspace_addr: host };
    ioctl_ptr(vm, sys::SET_USER_MEMORY_REGION, &mut r)
        .with_context(|| format!("KVM_SET_USER_MEMORY_REGION {gpa:#x}+{size:#x}"))?;
    Ok(())
}

impl Slots {
    fn add(&mut self, vm: &OwnedFd, gpa: u64, size: u64, host: u64, flags: u32) -> Result<()> {
        if size == 0 || !gpa.is_multiple_of(PAGE) || !size.is_multiple_of(PAGE) || !host.is_multiple_of(PAGE) {
            bail!("unaligned guest mapping {gpa:#x}+{size:#x}");
        }
        if let Some(s) = self.list.iter().find(|s| gpa < s.gpa + s.size && s.gpa < gpa + size) {
            bail!("guest mapping {gpa:#x}+{size:#x} overlaps {:#x}+{:#x}", s.gpa, s.size);
        }
        let id = match self.free.pop() {
            Some(id) => id,
            None if self.next < self.max => {
                self.next += 1;
                self.next - 1
            }
            None => bail!("out of KVM memory slots ({})", self.max),
        };
        if let Err(e) = set_region(vm, id, flags, gpa, size, host) {
            self.free.push(id);
            return Err(e);
        }
        self.list.push(Slot { id, gpa, size, host, flags, pending: Vec::new() });
        Ok(())
    }

    /// Unmaps `gpa..gpa + size`; slots that reach beyond it keep the rest.
    fn remove(&mut self, vm: &OwnedFd, gpa: u64, size: u64) -> Result<()> {
        let end = gpa.saturating_add(size);
        let hit: Vec<usize> =
            (0..self.list.len()).filter(|&i| gpa < self.list[i].gpa + self.list[i].size && self.list[i].gpa < end).collect();
        for &i in hit.iter().rev() {
            let s = self.list.remove(i);
            set_region(vm, s.id, 0, s.gpa, 0, 0)?;
            self.free.push(s.id);
            let s_end = s.gpa + s.size;
            if s.gpa < gpa {
                self.add(vm, s.gpa, gpa - s.gpa, s.host, s.flags)?;
            }
            if end < s_end {
                self.add(vm, end, s_end - end, s.host + (end - s.gpa), s.flags)?;
            }
        }
        Ok(())
    }

    fn query_dirty(&mut self, vm: &OwnedFd, gpa: u64, size: u64, bitmap: &mut [u64]) -> Result<()> {
        bitmap.fill(0);
        let end = gpa + size;
        let mut covered = 0;
        for s in self.list.iter_mut().filter(|s| gpa < s.gpa + s.size && s.gpa < end) {
            if s.flags & sys::MEM_LOG_DIRTY_PAGES == 0 {
                bail!("{:#x}+{:#x} is not dirty-tracked", s.gpa, s.size);
            }
            let pages = (s.size / PAGE) as usize;
            let mut log = vec![0u64; pages.div_ceil(64)];
            let mut d = sys::DirtyLog { slot: s.id, padding: 0, dirty_bitmap: log.as_mut_ptr() as u64 };
            ioctl_ptr(vm, sys::GET_DIRTY_LOG, &mut d).context("KVM_GET_DIRTY_LOG")?;
            s.pending.resize(log.len(), 0);
            for (p, l) in s.pending.iter_mut().zip(&log) {
                *p |= l;
            }
            let from = gpa.max(s.gpa);
            let to = end.min(s.gpa + s.size);
            for addr in (from..to).step_by(PAGE as usize) {
                let j = ((addr - s.gpa) / PAGE) as usize;
                if s.pending[j / 64] >> (j % 64) & 1 != 0 {
                    s.pending[j / 64] &= !(1 << (j % 64));
                    let k = ((addr - gpa) / PAGE) as usize;
                    if let Some(w) = bitmap.get_mut(k / 64) {
                        *w |= 1 << (k % 64);
                    }
                }
            }
            covered += to - from;
        }
        if covered < size {
            bail!("{gpa:#x}+{size:#x} is not completely mapped");
        }
        Ok(())
    }
}

// ------------------------------------------------------------ saved state

const MSR_TSC: u32 = 0x10;
const MSR_TSC_DEADLINE: u32 = 0x6E0;

/// MSRs saved per vCPU (those the host does not have are skipped). The TSC
/// deadline comes last: it only sticks once the local APIC is loaded. With
/// Hyper-V enlightenments the synthetic MSRs (hypercall page, reference TSC,
/// VP assist page, SynIC, synthetic timers) come after the TSC.
fn saved_msrs(hyperv: bool) -> impl Iterator<Item = u32> {
    [MSR_TSC, 0x3B, 0x48, 0x174, 0x175, 0x176, 0x1A0, 0x277, 0x2FF]
        .into_iter()
        .chain(0x200..=0x20F) // variable MTRRs
        .chain([0x250, 0x258, 0x259])
        .chain(0x268..=0x26F) // fixed MTRRs
        .chain([0xDA0, 0xC000_0081, 0xC000_0082, 0xC000_0083, 0xC000_0084, 0xC000_0102, 0xC000_0103])
        .chain(hyperv::saved_msrs().filter(move |_| hyperv))
        .chain([MSR_TSC_DEADLINE])
}

const MSR_FEATURE_CONTROL: u32 = 0x3A;
const FEATURE_CONTROL_LOCKED: u64 = 1 << 0;
/// VMXON outside SMX.
const FEATURE_CONTROL_VMX: u64 = 1 << 2;
/// AMD: VM_CR, the host save area and the TSC ratio.
const SVM_MSRS: [u32; 3] = [0xC001_0114, 0xC001_0117, 0xC000_0104];

/// VMX capability MSRs in snapshots, set before anything else so that the
/// nested hypervisor finds the controls it started with. Left out are the
/// ones KVM derives itself and does not let user space write: the non-"true"
/// controls and the CR0/CR4 bits that may be 1.
fn vmx_capability_msrs() -> impl Iterator<Item = u32> {
    (vmx::BASIC..=vmx::VMFUNC).filter(|m| {
        !(vmx::PINBASED_CTLS..=vmx::ENTRY_CTLS).contains(m) && ![vmx::CR0_FIXED1, vmx::CR4_FIXED1].contains(m)
    })
}

fn pod_bytes<T: Copy>(v: &T) -> Vec<u8> {
    // SAFETY: T is a plain #[repr(C)] kernel structure without padding
    // that matters (bytes are only stored and given back to KVM).
    unsafe { std::slice::from_raw_parts(v as *const T as *const u8, std::mem::size_of::<T>()) }.to_vec()
}

fn pod_from<T: Copy + Default>(b: &[u8]) -> Result<T> {
    if b.len() != std::mem::size_of::<T>() {
        bail!("saved structure has {} bytes, expected {}", b.len(), std::mem::size_of::<T>());
    }
    let mut v = T::default();
    // SAFETY: sizes checked; every bit pattern is valid for these structures.
    unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), &mut v as *mut T as *mut u8, b.len()) };
    Ok(v)
}

fn to_kvm_segment(s: &Segment) -> sys::Segment {
    let a = s.attributes;
    let bit = |n: u16| ((a >> n) & 1) as u8;
    sys::Segment {
        base: s.base,
        limit: s.limit,
        selector: s.selector,
        type_: (a & 0xF) as u8,
        s: bit(4),
        dpl: ((a >> 5) & 3) as u8,
        present: bit(7),
        avl: bit(12),
        l: bit(13),
        db: bit(14),
        g: bit(15),
        unusable: (bit(7) == 0) as u8,
        padding: 0,
    }
}

impl HvVm for KvmVm {
    fn hypervisor(&self) -> &'static str {
        NAME
    }

    unsafe fn map(&self, host: *mut u8, gpa: u64, size: u64, flags: MapFlags) -> Result<()> {
        let mut f = 0;
        if !flags.writable {
            f |= sys::MEM_READONLY;
        }
        if flags.track_dirty {
            f |= sys::MEM_LOG_DIRTY_PAGES;
        }
        self.inner.slots.lock().unwrap().add(&self.inner.vm, gpa, size, host as u64, f)
    }

    fn unmap(&self, gpa: u64, size: u64) -> Result<()> {
        self.inner.slots.lock().unwrap().remove(&self.inner.vm, gpa, size)
    }

    fn dirty_tracking(&self) -> bool {
        true
    }

    fn query_dirty(&self, gpa: u64, size: u64, bitmap: &mut [u64]) -> Result<()> {
        self.inner.slots.lock().unwrap().query_dirty(&self.inner.vm, gpa, size, bitmap)
    }

    fn x2apic(&self) -> bool {
        true
    }

    fn cpuid(&self, leaf: u32, subleaf: u32) -> Result<[u32; 4]> {
        Ok(lookup(&self.inner.cpuid, leaf, subleaf))
    }

    fn vmx_capabilities(&self) -> Vec<(u32, u64)> {
        match (self.inner.nested, self.inner.vcpus.first()) {
            (Some(Nested { vmx: true, .. }), Some(v)) => {
                (vmx::BASIC..=vmx::VMFUNC).filter_map(|m| v.msr(m).ok().map(|d| (m, d))).collect()
            }
            _ => Vec::new(),
        }
    }

    fn check_save(&self) -> Result<()> {
        if self.inner.nested.is_some_and(|n| n.state_size == 0) {
            bail!(
                "live snapshots of a VM with nested virtualization need Linux 4.20 or newer \
                 (KVM_CAP_NESTED_STATE); shut the VM down first"
            );
        }
        Ok(())
    }

    fn interrupt(&self, irq: &Interrupt) -> Result<()> {
        let m = msi_message(irq);
        if irq.level_triggered && irq.mode != DeliveryMode::Nmi {
            self.inner.route_level(irq.vector, m)?;
        }
        let mut msi = sys::Msi { address_lo: m.address_lo, address_hi: m.address_hi, data: m.data, ..Default::default() };
        ioctl_ptr(&self.inner.vm, sys::SIGNAL_MSI, &mut msi).context("KVM_SIGNAL_MSI")?;
        Ok(())
    }

    fn kick(&self, vp: u32) {
        let Some(v) = self.inner.vcpus.get(vp as usize) else { return };
        v.immediate_exit().store(1, Ordering::SeqCst);
        // Under the lock the thread cannot leave run() and end meanwhile.
        if let Some(thread) = *v.thread.lock().unwrap() {
            // SAFETY: the thread is alive while it is registered.
            unsafe { libc::pthread_kill(thread, KICK_SIGNAL) };
        }
    }

    fn set_registers(&self, vp: u32, regs: &[(Reg, RegValue)]) -> Result<()> {
        let v = self.inner.vcpu(vp)?;
        let mut r = v.regs()?;
        let mut s = v.sregs()?;
        let (mut r_dirty, mut s_dirty) = (false, false);
        for &(reg, value) in regs {
            match (reg, value) {
                (Reg::Cs | Reg::Ds | Reg::Es | Reg::Fs | Reg::Gs | Reg::Ss | Reg::Tr | Reg::Ldtr, RegValue::Segment(seg)) => {
                    let k = to_kvm_segment(&seg);
                    match reg {
                        Reg::Cs => s.cs = k,
                        Reg::Ds => s.ds = k,
                        Reg::Es => s.es = k,
                        Reg::Fs => s.fs = k,
                        Reg::Gs => s.gs = k,
                        Reg::Ss => s.ss = k,
                        Reg::Tr => s.tr = k,
                        _ => s.ldt = k,
                    }
                    s_dirty = true;
                }
                (Reg::Gdtr | Reg::Idtr, RegValue::Table { base, limit }) => {
                    let t = sys::Dtable { base, limit, padding: [0; 3] };
                    if reg == Reg::Gdtr {
                        s.gdt = t;
                    } else {
                        s.idt = t;
                    }
                    s_dirty = true;
                }
                (_, RegValue::U64(x)) => {
                    let slot = match reg {
                        Reg::Rax => &mut r.rax,
                        Reg::Rbx => &mut r.rbx,
                        Reg::Rcx => &mut r.rcx,
                        Reg::Rdx => &mut r.rdx,
                        Reg::Rsi => &mut r.rsi,
                        Reg::Rdi => &mut r.rdi,
                        Reg::Rsp => &mut r.rsp,
                        Reg::Rbp => &mut r.rbp,
                        Reg::Rip => &mut r.rip,
                        Reg::Rflags => &mut r.rflags,
                        Reg::Cr0 => &mut s.cr0,
                        Reg::Cr3 => &mut s.cr3,
                        Reg::Cr4 => &mut s.cr4,
                        Reg::Efer => &mut s.efer,
                        Reg::ApicBase => &mut s.apic_base,
                        _ => bail!("{reg:?} needs a segment or table value"),
                    };
                    *slot = x;
                    match reg {
                        Reg::Cr0 | Reg::Cr3 | Reg::Cr4 | Reg::Efer | Reg::ApicBase => s_dirty = true,
                        _ => r_dirty = true,
                    }
                }
                _ => bail!("{reg:?} cannot take {value:?}"),
            }
        }
        if s_dirty {
            v.set_sregs(s)?;
        }
        if r_dirty {
            v.set_regs(r)?;
        }
        Ok(())
    }

    fn save_cpu(&self, vp: u32, w: &mut StateWriter) -> Result<()> {
        let v = self.inner.vcpu(vp)?;
        let msrs: Vec<(u32, u64)> = saved_msrs(self.inner.hyperv).filter_map(|i| v.msr(i).ok().map(|d| (i, d))).collect();
        w.bytes(&format!("kvm-regs:{vp}"), &pod_bytes(&v.regs()?))?;
        w.bytes(&format!("kvm-sregs:{vp}"), &pod_bytes(&v.sregs()?))?;
        let xsave_request = if self.inner.xsave_size > sys::XSAVE_SIZE { sys::GET_XSAVE2 } else { sys::GET_XSAVE };
        w.bytes(&format!("kvm-xsave:{vp}"), &v.get_bytes(xsave_request, self.inner.xsave_size, "KVM_GET_XSAVE")?)?;
        w.bytes(&format!("kvm-xcrs:{vp}"), &v.get_bytes(sys::GET_XCRS, sys::XCRS_SIZE, "KVM_GET_XCRS")?)?;
        w.bytes(&format!("kvm-lapic:{vp}"), &v.get_bytes(sys::GET_LAPIC, sys::LAPIC_SIZE, "KVM_GET_LAPIC")?)?;
        w.bytes(&format!("kvm-events:{vp}"), &v.get_bytes(sys::GET_VCPU_EVENTS, sys::EVENTS_SIZE, "KVM_GET_VCPU_EVENTS")?)?;
        w.bytes(&format!("kvm-debugregs:{vp}"), &v.get_bytes(sys::GET_DEBUGREGS, sys::DEBUGREGS_SIZE, "KVM_GET_DEBUGREGS")?)?;
        if let Some(n) = self.inner.nested {
            let msrs: Vec<(u32, u64)> = if n.vmx {
                vmx_capability_msrs().chain([MSR_FEATURE_CONTROL]).filter_map(|i| v.msr(i).ok().map(|d| (i, d))).collect()
            } else {
                SVM_MSRS.into_iter().filter_map(|i| v.msr(i).ok().map(|d| (i, d))).collect()
            };
            w.json(&format!("kvm-nested-msrs:{vp}"), &json!(msrs))?;
            w.bytes(&format!("kvm-nested:{vp}"), &v.nested_state(n.state_size)?)?;
        }
        w.json(&format!("kvm-cpu:{vp}"), &json!({ "msrs": msrs, "mp_state": v.mp_state()? }))?;
        if std::env::var_os("VC_TRACE_STATE").is_some() {
            eprintln!("[state] vCPU {vp}: {} MSRs, {}", msrs.len(), self.debug_cpu(vp));
        }
        Ok(())
    }

    fn restore_cpu(&self, vp: u32, r: &mut StateReader) -> Result<()> {
        let v = self.inner.vcpu(vp)?;
        let cpu = r.json(&format!("kvm-cpu:{vp}"))?;
        let msrs: Vec<(u32, u64)> = serde_json::from_value(cpu["msrs"].clone())?;
        let mp_state: u32 = serde_json::from_value(cpu["mp_state"].clone())?;
        // The order follows what KVM needs: the APIC base (in the special
        // registers) before the local APIC, the TSC deadline after it. The
        // VMX capabilities can only change outside VMX operation; entering
        // it (or the nested guest) needs them, IA32_FEATURE_CONTROL and
        // CR4.VMXE/EFER.SVME, and replaces the general registers.
        let nested = r.has(&format!("kvm-nested:{vp}"));
        if nested {
            let msrs: Vec<(u32, u64)> = serde_json::from_value(r.json(&format!("kvm-nested-msrs:{vp}"))?)?;
            for &(index, data) in &msrs {
                v.set_msr(index, data).map_err(|e| {
                    crate::vmstate::CpuMismatch(format!("KVM refuses the nested virtualization state ({e:#}, value {data:#x})"))
                })?;
            }
        }
        v.set_sregs(pod_from(&r.bytes(&format!("kvm-sregs:{vp}"))?)?)?;
        if nested {
            let state = r.bytes(&format!("kvm-nested:{vp}"))?;
            v.set_bytes(sys::SET_NESTED_STATE, state.len(), &state, "KVM_SET_NESTED_STATE")?;
        }
        v.set_regs(pod_from(&r.bytes(&format!("kvm-regs:{vp}"))?)?)?;
        v.set_bytes(sys::SET_XSAVE, self.inner.xsave_size, &r.bytes(&format!("kvm-xsave:{vp}"))?, "KVM_SET_XSAVE")?;
        v.set_bytes(sys::SET_XCRS, sys::XCRS_SIZE, &r.bytes(&format!("kvm-xcrs:{vp}"))?, "KVM_SET_XCRS")?;
        for &(index, data) in msrs.iter().filter(|m| m.0 != MSR_TSC_DEADLINE) {
            if let Err(e) = v.set_msr(index, data) {
                eprintln!("VM state: vCPU {vp}: {e:#}");
            }
        }
        v.set_bytes(sys::SET_LAPIC, sys::LAPIC_SIZE, &r.bytes(&format!("kvm-lapic:{vp}"))?, "KVM_SET_LAPIC")?;
        v.set(sys::SET_MP_STATE, mp_state, "KVM_SET_MP_STATE")?;
        v.set_bytes(sys::SET_VCPU_EVENTS, sys::EVENTS_SIZE, &r.bytes(&format!("kvm-events:{vp}"))?, "KVM_SET_VCPU_EVENTS")?;
        if let Some(&(_, deadline)) = msrs.iter().find(|m| m.0 == MSR_TSC_DEADLINE) {
            v.set_msr(MSR_TSC_DEADLINE, deadline)?;
        }
        v.set_bytes(sys::SET_DEBUGREGS, sys::DEBUGREGS_SIZE, &r.bytes(&format!("kvm-debugregs:{vp}"))?, "KVM_SET_DEBUGREGS")?;
        if std::env::var_os("VC_TRACE_STATE").is_some() {
            eprintln!("[state] vCPU {vp} restored: {}", self.debug_cpu(vp));
        }
        Ok(())
    }

    fn save_vm(&self, w: &mut StateWriter) -> Result<()> {
        if !self.inner.hyperv {
            return Ok(()); // the guest does not see the VM clock
        }
        let mut clock = sys::ClockData::default();
        ioctl_ptr(&self.inner.vm, sys::GET_CLOCK, &mut clock).context("KVM_GET_CLOCK")?;
        w.json("kvm-clock", &json!(clock.clock))
    }

    fn restore_vm(&self, r: &mut StateReader) -> Result<()> {
        if self.inner.hyperv && r.has("kvm-clock") {
            // The VM clock (Hyper-V reference time, timer expirations)
            // continues where it stopped.
            let mut clock = sys::ClockData { clock: serde_json::from_value(r.json("kvm-clock")?)?, ..Default::default() };
            ioctl_ptr(&self.inner.vm, sys::SET_CLOCK, &mut clock).context("KVM_SET_CLOCK")?;
        }
        Ok(())
    }

    fn debug_cpu(&self, vp: u32) -> String {
        let Ok(v) = self.inner.vcpu(vp) else { return String::new() };
        let regs = v.regs().ok();
        let events = v.get_bytes(sys::GET_VCPU_EVENTS, sys::EVENTS_SIZE, "").unwrap_or_default();
        format!(
            "RIP {:#x} RFLAGS {:#x} TSC {:#x} deadline {:#x} mp_state {} pending interrupt {}",
            regs.map_or(u64::MAX, |r| r.rip),
            regs.map_or(u64::MAX, |r| r.rflags),
            v.msr(MSR_TSC).unwrap_or(u64::MAX),
            v.msr(MSR_TSC_DEADLINE).unwrap_or(u64::MAX),
            v.mp_state().unwrap_or(u32::MAX),
            // kvm_vcpu_events: interrupt.injected at byte 8, its vector at 9
            match events.get(8..10) {
                Some([1, vector]) => format!("{vector:#x}"),
                _ => "none".into(),
            }
        )
    }

    fn vcpu(&self, vp: u32) -> Result<Box<dyn HvVcpu>> {
        self.inner.vcpu(vp)?;
        Ok(Box::new(KvmVcpu {
            inner: self.inner.clone(),
            vp,
            registered: false,
            ext_int: None,
            trace: std::env::var("VC_TRACE").ok().and_then(|v| v.parse().ok()).unwrap_or(0),
            traced: 0,
        }))
    }
}

// ---------------------------------------------------------------------------
// vCPU
// ---------------------------------------------------------------------------

const VMWARE_MAGIC: u64 = 0x564D_5868;

struct KvmVcpu {
    inner: Arc<Inner>,
    vp: u32,
    /// The thread is registered as the target of kicks.
    registered: bool,
    /// A PIC vector acknowledged but not yet accepted by KVM.
    ext_int: Option<u8>,
    /// Number of exits to log (`VC_TRACE=<n>`).
    trace: u64,
    traced: u64,
}

impl Drop for KvmVcpu {
    fn drop(&mut self) {
        if self.registered {
            *self.inner.vcpus[self.vp as usize].thread.lock().unwrap() = None;
        }
    }
}

/// What the loop in [`HvVcpu::run`] does after an exit.
enum Next {
    /// Enter the guest again right away (completes the instruction).
    Reenter,
    Return(VcpuExit),
}

impl HvVcpu for KvmVcpu {
    fn run(&mut self, exits: &dyn ExitHandler) -> Result<VcpuExit> {
        let inner = self.inner.clone();
        let v = &inner.vcpus[self.vp as usize];
        if !self.registered {
            // SAFETY: plain query of the calling thread.
            *v.thread.lock().unwrap() = Some(unsafe { libc::pthread_self() });
            self.registered = true;
        }
        loop {
            if self.vp == 0 {
                self.deliver_pic(v, exits)?;
            }
            let start = Instant::now();
            let result = ioctl_val(&v.fd, sys::RUN, 0);
            exits.guest_time(start.elapsed().as_nanos() as u64);
            if let Err(e) = result {
                return match e.raw_os_error() {
                    // kicked (signal or immediate_exit); EAGAIN: an AP left
                    // wait-for-SIPI
                    Some(libc::EINTR) | Some(libc::EAGAIN) => {
                        v.immediate_exit().store(0, Ordering::SeqCst);
                        if self.vp == 0 && halted_for_good(v, inner.nested) {
                            return Ok(VcpuExit::Halted);
                        }
                        Ok(VcpuExit::Continue)
                    }
                    _ => Err(anyhow!("KVM_RUN on vCPU {}: {e}", self.vp)),
                };
            }
            match self.handle_exit(v, exits)? {
                Next::Reenter => continue,
                Next::Return(exit) => return Ok(exit),
            }
        }
    }
}

/// HLT with interrupts disabled: only an NMI or INIT could wake the vCPU,
/// which the device model never sends to the boot CPU (see
/// [`spawn_halt_watch`]). A halted nested guest is different: interrupts
/// wake its hypervisor whatever its own RFLAGS say.
fn halted_for_good(v: &VcpuFd, nested: Option<Nested>) -> bool {
    const RFLAGS_IF: u64 = 1 << 9;
    v.mp_state().is_ok_and(|s| s == sys::MP_STATE_HALTED)
        && v.regs().is_ok_and(|r| r.rflags & RFLAGS_IF == 0)
        && !nested.is_some_and(|n| v.in_nested_guest(n.state_size))
}

impl KvmVcpu {
    /// Hands the 8259 PIC's interrupt to KVM as ExtINT once vCPU 0 can take
    /// it; otherwise asks KVM for an exit when it can (interrupt window).
    fn deliver_pic(&mut self, v: &VcpuFd, exits: &dyn ExitHandler) -> Result<()> {
        let run = v.run;
        // SAFETY: fields of our kvm_run page, only touched by this thread.
        let (ready, if_flag) = unsafe {
            (
                std::ptr::read_volatile(std::ptr::addr_of!((*run).ready_for_interrupt_injection)),
                std::ptr::read_volatile(std::ptr::addr_of!((*run).if_flag)),
            )
        };
        if self.ext_int.is_none() && exits.ext_int_pending() && ready != 0 && if_flag != 0 {
            self.ext_int = Some(exits.ext_int_acknowledge());
        }
        if let Some(vector) = self.ext_int {
            let mut irq = vector as u32;
            match ioctl_ptr(&v.fd, sys::INTERRUPT, &mut irq) {
                Ok(_) => self.ext_int = None,
                // still busy with the previous one: next time
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => return Err(e).context("KVM_INTERRUPT"),
            }
        }
        let want_window = (self.ext_int.is_some() || exits.ext_int_pending()) as u8;
        // SAFETY: as above.
        unsafe { std::ptr::write_volatile(std::ptr::addr_of_mut!((*run).request_interrupt_window), want_window) };
        Ok(())
    }

    fn handle_exit(&mut self, v: &VcpuFd, exits: &dyn ExitHandler) -> Result<Next> {
        let run = v.run;
        // SAFETY: the kvm_run page belongs to this vCPU thread while it is
        // outside KVM_RUN; `exit` points at the union, `base` at the page.
        let (reason, exit, base) = unsafe {
            (
                std::ptr::read_volatile(std::ptr::addr_of!((*run).exit_reason)),
                std::ptr::addr_of_mut!((*run).exit) as *mut u8,
                run as *mut u8,
            )
        };
        if self.traced < self.trace {
            self.traced += 1;
            self.trace_exit(v, reason, exit);
        }
        match reason {
            sys::EXIT_IO => {
                // SAFETY: the union holds `io` for this exit reason; the data
                // lies inside the mapped page at `data_offset`.
                let io = unsafe { *(exit as *const sys::ExitIo) };
                let size = io.size as usize;
                let data = unsafe {
                    std::slice::from_raw_parts_mut(base.add(io.data_offset as usize), size * io.count as usize)
                };
                if io.direction == sys::EXIT_IO_OUT {
                    for chunk in data.chunks(size) {
                        exits.pio_write(io.port, chunk);
                    }
                } else if !(io.port == VMWARE_BACKDOOR_PORT && size == 4 && io.count == 1 && self.backdoor(v, exits, data)?) {
                    for chunk in data.chunks_mut(size) {
                        chunk.fill(0xFF);
                        exits.pio_read(io.port, chunk);
                    }
                }
                Ok(Next::Reenter)
            }
            sys::EXIT_MMIO => {
                // SAFETY: the union holds `mmio` for this exit reason.
                let m = unsafe { &mut *(exit as *mut sys::ExitMmio) };
                let len = (m.len as usize).min(8);
                if m.is_write != 0 {
                    exits.mmio_write(m.phys_addr, &m.data[..len]);
                } else {
                    m.data[..len].fill(0xFF);
                    if !exits.mmio_read(m.phys_addr, &mut m.data[..len]) {
                        m.data[..len].fill(0xFF);
                    }
                }
                Ok(Next::Reenter)
            }
            sys::EXIT_X86_RDMSR | sys::EXIT_X86_WRMSR => {
                // Unknown MSRs read as 0, writes are ignored.
                // SAFETY: the union holds `msr` for these exit reasons.
                let m = unsafe { &mut *(exit as *mut sys::ExitMsr) };
                m.error = 0;
                if reason == sys::EXIT_X86_RDMSR {
                    m.data = 0;
                }
                Ok(Next::Reenter)
            }
            sys::EXIT_IOAPIC_EOI => {
                // SAFETY: the union holds `eoi { u8 vector }`.
                exits.eoi(unsafe { *exit });
                Ok(Next::Return(VcpuExit::Continue))
            }
            sys::EXIT_IRQ_WINDOW_OPEN | sys::EXIT_INTR => Ok(Next::Return(VcpuExit::Continue)),
            sys::EXIT_HLT => {
                // Only without an in-kernel local APIC; kept for completeness.
                // SAFETY: field of our page.
                let if_flag = unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*run).if_flag)) };
                Ok(Next::Return(if if_flag == 0 { VcpuExit::Halted } else { VcpuExit::Continue }))
            }
            sys::EXIT_SHUTDOWN => Ok(Next::Return(VcpuExit::Shutdown)),
            sys::EXIT_SYSTEM_EVENT => {
                // SAFETY: the union holds `system_event`.
                let e = unsafe { *(exit as *const sys::ExitSystemEvent) };
                match e.kind {
                    sys::SYSTEM_EVENT_SHUTDOWN | sys::SYSTEM_EVENT_RESET => Ok(Next::Return(VcpuExit::Shutdown)),
                    other => bail!("unexpected KVM system event {other}"),
                }
            }
            sys::EXIT_FAIL_ENTRY => {
                // SAFETY: the union holds `fail_entry`.
                let f = unsafe { *(exit as *const sys::ExitFailEntry) };
                bail!(
                    "KVM could not enter the guest (hardware reason {:#x}, {})",
                    f.hardware_entry_failure_reason,
                    self.where_()
                )
            }
            sys::EXIT_INTERNAL_ERROR => {
                // SAFETY: the union holds `internal`.
                let i = unsafe { *(exit as *const sys::ExitInternal) };
                let what = match i.suberror {
                    1 => "instruction emulation failed",
                    2 => "simultaneous exceptions",
                    3 => "delivery event failed",
                    _ => "internal error",
                };
                let data = &i.data[..(i.ndata as usize).min(16)];
                bail!("KVM: {what} (suberror {}, data {data:x?}, {})", i.suberror, self.where_())
            }
            other => bail!("unexpected KVM exit {other} ({})", self.where_()),
        }
    }

    /// RIP of this vCPU, for error messages.
    fn where_(&self) -> String {
        match self.inner.vcpus[self.vp as usize].regs() {
            Ok(r) => format!("RIP {:#x}", r.rip),
            Err(_) => "RIP unknown".into(),
        }
    }

    /// `IN EAX, DX` on the backdoor port: runs the call with all registers.
    /// The result for EAX goes into the I/O data, which KVM writes back
    /// when it completes the instruction.
    fn backdoor(&self, v: &VcpuFd, exits: &dyn ExitHandler, data: &mut [u8]) -> Result<bool> {
        let mut r = v.regs()?;
        if r.rax & 0xFFFF_FFFF != VMWARE_MAGIC {
            return Ok(false);
        }
        let mut b = BackdoorRegs { rax: r.rax, rbx: r.rbx, rcx: r.rcx, rdx: r.rdx, rsi: r.rsi, rdi: r.rdi };
        if !exits.backdoor(&mut b) {
            return Ok(false);
        }
        (r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi) = (b.rax, b.rbx, b.rcx, b.rdx, b.rsi, b.rdi);
        v.set_regs(r)?;
        data.copy_from_slice(&(b.rax as u32).to_le_bytes());
        Ok(true)
    }

    fn trace_exit(&self, v: &VcpuFd, reason: u32, exit: *mut u8) {
        let vp = self.vp;
        let rip = v.regs().map_or(u64::MAX, |r| r.rip);
        match reason {
            sys::EXIT_IO => {
                // SAFETY: the union holds `io` for this exit reason.
                let io = unsafe { *(exit as *const sys::ExitIo) };
                let dir = if io.direction == sys::EXIT_IO_OUT { "out" } else { "in " };
                eprintln!("[trace] vp{vp} io {dir} {:#06x} size {} count {} rip {rip:#x}", io.port, io.size, io.count);
            }
            sys::EXIT_MMIO => {
                // SAFETY: the union holds `mmio` for this exit reason.
                let m = unsafe { *(exit as *const sys::ExitMmio) };
                let dir = if m.is_write != 0 { "write" } else { "read" };
                eprintln!("[trace] vp{vp} mmio {dir} {:#x} len {} rip {rip:#x}", m.phys_addr, m.len);
            }
            other => eprintln!("[trace] vp{vp} exit {other} rip {rip:#x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(function: u32, index: u32, regs: [u32; 4]) -> CpuidEntry2 {
        cpuid_entry(function, index, 0, regs)
    }

    #[test]
    fn msi_messages_match_the_ioapic_format() {
        let irq = Interrupt { mode: DeliveryMode::Fixed, logical: false, level_triggered: true, destination: 3, vector: 0x31 };
        let m = msi_message(&irq);
        assert_eq!((m.address_lo, m.address_hi), (0xFEE0_3000, 0));
        assert_eq!(m.data, 0xC031); // level, assert, fixed
        assert_eq!(Interrupt::from_msi(m.address_lo as u64, m.data), Some(irq));

        let irq = Interrupt { mode: DeliveryMode::LowestPriority, logical: true, level_triggered: false, destination: 0xFF, vector: 0x40 };
        let m = msi_message(&irq);
        assert_eq!((m.address_lo, m.address_hi), (0xFEEF_F00C, 0));
        assert_eq!(Interrupt::from_msi(m.address_lo as u64, m.data), Some(irq));
    }

    #[test]
    fn x2apic_destinations_use_the_high_address_word() {
        let irq = Interrupt { mode: DeliveryMode::Fixed, logical: false, level_triggered: false, destination: 0x1_2345, vector: 0x50 };
        let m = msi_message(&irq);
        assert_eq!((m.address_lo, m.address_hi), (0xFEE4_5000, 0x1_2300));
    }

    #[test]
    fn cpu_models_mask_the_table_and_size_the_xsave_area() {
        let sig = sys::CPUID_FLAG_SIGNIFICANT_INDEX;
        let host = || {
            vec![
                leaf(1, 0, [0x906EA, 0, u32::MAX, u32::MAX]),
                cpuid_entry(7, 0, sig, [1, u32::MAX, u32::MAX, u32::MAX]),
                cpuid_entry(7, 1, sig, [u32::MAX; 4]),
                cpuid_entry(0xD, 0, sig, [0x2E7, 2696, 2696, 0]),
                cpuid_entry(0xD, 1, sig, [0xF, 2700, 0x1800, 0]),
                cpuid_entry(0xD, 2, sig, [256, 576, 0, 0]),
                cpuid_entry(0xD, 5, sig, [64, 1088, 0, 0]),
                cpuid_entry(0xD, 6, sig, [512, 1152, 0, 0]),
                cpuid_entry(0xD, 7, sig, [1024, 1664, 0, 0]),
                cpuid_entry(0xD, 9, sig, [8, 2688, 0, 0]),
                leaf(0x8000_0001, 0, [0, 0, u32::MAX, u32::MAX]),
            ]
        };
        let mut t = host();
        apply_model(&mut t, CpuModel::Host, true);
        assert_eq!(t, host());
        apply_model(&mut t, CpuModel::Host, false);
        assert_eq!(lookup(&t, 1, 0)[2], !cpumodel::VMX_BIT, "no VT-x unless asked for");
        assert_eq!(lookup(&t, 0x8000_0001, 0)[2], !cpumodel::SVM_BIT);
        assert_eq!(lookup(&t, 7, 0), lookup(&host(), 7, 0));

        let mut v3 = host();
        apply_model(&mut v3, CpuModel::X86_64V3, false);
        assert_eq!(lookup(&v3, 0xD, 0), [0x7, 832, 832, 0]);
        assert_eq!(lookup(&v3, 0xD, 1), [1, 0, 0, 0]);
        assert_eq!(lookup(&v3, 0xD, 5), [0; 4]);
        assert_eq!(lookup(&v3, 7, 0)[1] & (1 << 16), 0, "no AVX-512 in v3");
        assert_ne!(lookup(&v3, 7, 0)[1] & (1 << 5), 0, "AVX2 in v3");
        assert_eq!(lookup(&v3, 7, 1), [0; 4]);
        assert_eq!(lookup(&v3, 1, 7), lookup(&v3, 1, 0), "leaf 1 has no subleaves");

        let mut v4 = host();
        apply_model(&mut v4, CpuModel::X86_64V4, false);
        assert_eq!(lookup(&v4, 0xD, 0), [0xE7, 2688, 2688, 0]);

        let mut v2 = host();
        apply_model(&mut v2, CpuModel::X86_64V2, true);
        assert_ne!(lookup(&v2, 1, 0)[2] & cpumodel::VMX_BIT, 0, "nesting works with every model");
        assert_eq!(lookup(&v2, 0xD, 0), [0; 4], "no XSAVE: XSETBV and KVM_SET_XSAVE take x87/SSE only");
        assert_eq!(lookup(&v2, 1, 0)[2] & (1 << 26 | 1 << 28), 0);
    }

    #[test]
    fn restored_vmx_msrs_leave_out_what_kvm_derives() {
        let msrs: Vec<u32> = vmx_capability_msrs().collect();
        assert_eq!(msrs, [0x480, 0x485, 0x486, 0x488, 0x48A, 0x48B, 0x48C, 0x48D, 0x48E, 0x48F, 0x490, 0x491]);
        assert_eq!((sys::GET_NESTED_STATE, sys::SET_NESTED_STATE), (0xC080_AEBE, 0x4080_AEBF));
    }

    #[test]
    fn the_cpuid_announces_x2apic() {
        let mut t = vec![leaf(1, 0, [0, 0, 0, 0])];
        apply_patches(&mut t, &[super::super::x2apic_cpuid(true)]);
        assert_eq!(t[0].ecx, 1 << 21);
    }

    #[test]
    fn patches_change_every_subleaf_and_add_missing_leaves() {
        let mut t = vec![leaf(1, 0, [1, 2, 3, 4]), leaf(0x4000_0000, 0, [0x4000_0001, 7, 7, 7])];
        apply_patches(
            &mut t,
            &[
                CpuidPatch { leaf: 1, change: CpuidChange::Modify { set: [0, 0, 1 << 31, 0], clear: [0, 0, 2, 0] } },
                CpuidPatch { leaf: 0x4000_0000, change: CpuidChange::Replace([9, 9, 9, 9]) },
                CpuidPatch { leaf: 0x4000_0010, change: CpuidChange::Replace([5, 6, 0, 0]) },
                CpuidPatch { leaf: 0x4000_0011, change: CpuidChange::Modify { set: [1; 4], clear: [0; 4] } },
            ],
        );
        assert_eq!([t[0].eax, t[0].ebx, t[0].ecx, t[0].edx], [1, 2, (1 << 31) | 1, 4]);
        assert_eq!([t[1].eax, t[1].ebx], [9, 9]);
        assert_eq!(t.len(), 3, "a modified leaf the host lacks is not invented");
        assert_eq!((t[2].function, t[2].eax, t[2].ebx), (0x4000_0010, 5, 6));
    }

    #[test]
    fn every_vcpu_gets_its_apic_id_and_a_flat_topology() {
        let base = vec![
            leaf(0, 0, [0x1F, 0, 0, 0]),
            leaf(1, 0, [0x906E9, 0xFF00_0800, 0, 0]),
            leaf(4, 0, [0x121, 0, 0, 0]), // L1 data
            leaf(4, 3, [0x163, 0, 0, 0]), // L3
            leaf(0xB, 0, [1, 2, 0x100, 9]),
            leaf(0xB, 1, [4, 8, 0x201, 9]),
            leaf(0x1F, 0, [1, 2, 0x100, 9]),
        ];
        let t = vcpu_cpuid(&base, 2, 3);
        let get = |f: u32, i: u32| *t.iter().find(|e| e.function == f && e.index == i).unwrap();
        let l1 = get(1, 0);
        assert_eq!(l1.ebx, 0x0204_0800, "APIC ID 2, 4 addressable IDs");
        assert_ne!(l1.edx & (1 << 28), 0);
        assert_eq!(get(4, 0).eax >> 26, 3);
        assert_eq!((get(4, 0).eax >> 14) & 0xFFF, 0, "L1 is per core");
        assert_eq!((get(4, 3).eax >> 14) & 0xFFF, 3, "L3 is shared");
        for f in [0xB, 0x1F] {
            assert_eq!(get(f, 0), cpuid_entry(f, 0, 1, [0, 1, 0x100, 2]));
            assert_eq!(get(f, 1), cpuid_entry(f, 1, 1, [2, 3, 0x201, 2]));
            assert_eq!(get(f, 2).ecx, 2);
        }
        assert_eq!(t.iter().filter(|e| e.function == 0xB).count(), 3);

        let single = vcpu_cpuid(&base, 0, 1);
        assert_eq!(single.iter().find(|e| e.function == 1).unwrap().edx & (1 << 28), 0);
    }

    #[test]
    fn segment_attributes_map_to_kvm_fields() {
        let cs64 = to_kvm_segment(&Segment { base: 0, limit: 0xFFFF_FFFF, selector: 0x10, attributes: 0xA09B });
        assert_eq!((cs64.type_, cs64.s, cs64.dpl, cs64.present, cs64.l, cs64.db, cs64.g, cs64.unusable), (0xB, 1, 0, 1, 1, 0, 1, 0));
        let null = to_kvm_segment(&Segment { base: 0, limit: 0, selector: 0, attributes: 0 });
        assert_eq!(null.unusable, 1);
    }

    #[test]
    fn opaque_state_keeps_its_size() {
        let words = bytes_to_words(&[1, 2, 3], 16);
        assert_eq!(words_to_bytes(&words, 16), [1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes_to_words(&[0xAA; 20], 8).len(), 1);
    }
}
