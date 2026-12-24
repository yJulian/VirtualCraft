//! The parts of the KVM API (`linux/kvm.h`, x86-64) the backend uses.
//!
//! Structures whose contents the VMM never looks into (local APIC page,
//! vCPU events, XCRs, debug registers) are handled as opaque byte blocks;
//! every layout is checked against the kernel's size at compile time.

#![allow(dead_code)]

use std::io;
use std::mem::size_of;
use std::os::fd::AsRawFd;

pub const API_VERSION: i32 = 12;

// ----------------------------------------------------------------- ioctls

const KVMIO: u64 = 0xAE;

const fn io(nr: u64) -> u64 {
    (KVMIO << 8) | nr
}
const fn iow(nr: u64, size: usize) -> u64 {
    (1 << 30) | ((size as u64) << 16) | (KVMIO << 8) | nr
}
const fn ior(nr: u64, size: usize) -> u64 {
    (2 << 30) | ((size as u64) << 16) | (KVMIO << 8) | nr
}
const fn iowr(nr: u64, size: usize) -> u64 {
    (3 << 30) | ((size as u64) << 16) | (KVMIO << 8) | nr
}

/// Size of the fixed header of the variable-length structures
/// (`kvm_cpuid2`, `kvm_msrs`, `kvm_irq_routing`), as the ioctl numbers encode it.
const FLEX_HEADER: usize = 8;

// /dev/kvm
pub const GET_API_VERSION: u64 = io(0x00);
pub const CREATE_VM: u64 = io(0x01);
pub const CHECK_EXTENSION: u64 = io(0x03);
pub const GET_VCPU_MMAP_SIZE: u64 = io(0x04);
pub const GET_SUPPORTED_CPUID: u64 = iowr(0x05, FLEX_HEADER);
/// Hyper-V CPUID leaves KVM can emulate (system ioctl with
/// `CAP_SYS_HYPERV_CPUID`, otherwise on a vCPU with `CAP_HYPERV_CPUID`).
pub const GET_SUPPORTED_HV_CPUID: u64 = iowr(0xC1, FLEX_HEADER);

// VM
pub const CREATE_VCPU: u64 = io(0x41);
pub const GET_DIRTY_LOG: u64 = iow(0x42, size_of::<DirtyLog>());
pub const SET_USER_MEMORY_REGION: u64 = iow(0x46, size_of::<UserspaceMemoryRegion>());
pub const SET_TSS_ADDR: u64 = io(0x47);
pub const SET_IDENTITY_MAP_ADDR: u64 = iow(0x48, 8);
pub const SET_GSI_ROUTING: u64 = iow(0x6A, FLEX_HEADER);
pub const ENABLE_CAP: u64 = iow(0xA3, size_of::<EnableCap>());
pub const SIGNAL_MSI: u64 = iow(0xA5, size_of::<Msi>());
pub const SET_CLOCK: u64 = iow(0x7B, size_of::<ClockData>());
pub const GET_CLOCK: u64 = ior(0x7C, size_of::<ClockData>());

// vCPU
pub const RUN: u64 = io(0x80);
pub const GET_REGS: u64 = ior(0x81, size_of::<Regs>());
pub const SET_REGS: u64 = iow(0x82, size_of::<Regs>());
pub const GET_SREGS: u64 = ior(0x83, size_of::<Sregs>());
pub const SET_SREGS: u64 = iow(0x84, size_of::<Sregs>());
pub const INTERRUPT: u64 = iow(0x86, 4);
pub const GET_MSRS: u64 = iowr(0x88, FLEX_HEADER);
pub const SET_MSRS: u64 = iow(0x89, FLEX_HEADER);
pub const GET_LAPIC: u64 = ior(0x8E, LAPIC_SIZE);
pub const SET_LAPIC: u64 = iow(0x8F, LAPIC_SIZE);
pub const SET_CPUID2: u64 = iow(0x90, FLEX_HEADER);
pub const GET_MP_STATE: u64 = ior(0x98, 4);
pub const SET_MP_STATE: u64 = iow(0x99, 4);
pub const GET_VCPU_EVENTS: u64 = ior(0x9F, EVENTS_SIZE);
pub const SET_VCPU_EVENTS: u64 = iow(0xA0, EVENTS_SIZE);
pub const GET_DEBUGREGS: u64 = ior(0xA1, DEBUGREGS_SIZE);
pub const SET_DEBUGREGS: u64 = iow(0xA2, DEBUGREGS_SIZE);
pub const GET_TSC_KHZ: u64 = io(0xA3);
pub const GET_XSAVE: u64 = ior(0xA4, XSAVE_SIZE);
pub const SET_XSAVE: u64 = iow(0xA5, XSAVE_SIZE);
pub const GET_XCRS: u64 = ior(0xA6, XCRS_SIZE);
pub const SET_XCRS: u64 = iow(0xA7, XCRS_SIZE);
/// Like GET_XSAVE, for areas larger than 4 KiB (`KVM_CAP_XSAVE2`).
pub const GET_XSAVE2: u64 = ior(0xCF, XSAVE_SIZE);

/// Nested VMX/SVM state (`struct kvm_nested_state`: 128 bytes of header,
/// then the VMCS12 pages or the VMCB12).
pub const GET_NESTED_STATE: u64 = iowr(0xBE, NESTED_STATE_HEADER);
pub const SET_NESTED_STATE: u64 = iow(0xBF, NESTED_STATE_HEADER);
pub const NESTED_STATE_HEADER: usize = 128;
/// `flags`: the vCPU runs the nested guest.
pub const NESTED_GUEST_MODE: u16 = 1 << 0;

// ----------------------------------------------------------- capabilities

pub const CAP_USER_MEMORY: i32 = 3;
pub const CAP_SET_TSS_ADDR: i32 = 4;
pub const CAP_NR_MEMSLOTS: i32 = 10;
pub const CAP_MP_STATE: i32 = 14;
pub const CAP_IRQ_ROUTING: i32 = 25;
pub const CAP_SET_IDENTITY_MAP_ADDR: i32 = 37;
pub const CAP_VCPU_EVENTS: i32 = 41;
pub const CAP_DEBUGREGS: i32 = 50;
pub const CAP_XSAVE: i32 = 55;
pub const CAP_XCRS: i32 = 56;
pub const CAP_GET_TSC_KHZ: i32 = 61;
pub const CAP_TSC_DEADLINE_TIMER: i32 = 72;
pub const CAP_SIGNAL_MSI: i32 = 77;
pub const CAP_READONLY_MEM: i32 = 81;
pub const CAP_SPLIT_IRQCHIP: i32 = 121;
pub const CAP_IMMEDIATE_EXIT: i32 = 136;
pub const CAP_NR_VCPUS: i32 = 9;
pub const CAP_MAX_VCPUS: i32 = 66;
pub const CAP_X2APIC_API: i32 = 129;
pub const CAP_X86_USER_SPACE_MSR: i32 = 188;
pub const CAP_XSAVE2: i32 = 208;
pub const CAP_HYPERV: i32 = 44;
pub const CAP_GET_MSR_FEATURES: i32 = 153;
/// The size of the largest nested state.
pub const CAP_NESTED_STATE: i32 = 157;
pub const CAP_HYPERV_SYNIC2: i32 = 148;
pub const CAP_HYPERV_CPUID: i32 = 167;
pub const CAP_SYS_HYPERV_CPUID: i32 = 191;

/// `KVM_CAP_X86_USER_SPACE_MSR`: exit to user space for MSRs KVM does not know.
pub const MSR_EXIT_REASON_UNKNOWN: u64 = 1 << 1;

/// `KVM_CAP_X2APIC_API`: full 32-bit x2APIC IDs in `KVM_GET/SET_LAPIC` and
/// in MSI messages (`address_hi` carries destination bits 31:8).
pub const X2APIC_API_USE_32BIT_IDS: u64 = 1 << 0;
/// Destination 0xFF is APIC ID 255 for x2APIC targets, not a broadcast.
pub const X2APIC_API_DISABLE_BROADCAST_QUIRK: u64 = 1 << 1;

// ------------------------------------------------------------ exit codes

pub const EXIT_UNKNOWN: u32 = 0;
pub const EXIT_EXCEPTION: u32 = 1;
pub const EXIT_IO: u32 = 2;
pub const EXIT_DEBUG: u32 = 4;
pub const EXIT_HLT: u32 = 5;
pub const EXIT_MMIO: u32 = 6;
pub const EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const EXIT_SHUTDOWN: u32 = 8;
pub const EXIT_FAIL_ENTRY: u32 = 9;
pub const EXIT_INTR: u32 = 10;
pub const EXIT_INTERNAL_ERROR: u32 = 17;
pub const EXIT_SYSTEM_EVENT: u32 = 24;
pub const EXIT_IOAPIC_EOI: u32 = 26;
pub const EXIT_X86_RDMSR: u32 = 29;
pub const EXIT_X86_WRMSR: u32 = 30;

pub const EXIT_IO_IN: u8 = 0;
pub const EXIT_IO_OUT: u8 = 1;

pub const SYSTEM_EVENT_SHUTDOWN: u32 = 1;
pub const SYSTEM_EVENT_RESET: u32 = 2;

// ------------------------------------------------------------- structures

pub const MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const MEM_READONLY: u32 = 1 << 1;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserspaceMemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    /// 0 deletes the slot.
    pub memory_size: u64,
    pub userspace_addr: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DirtyLog {
    pub slot: u32,
    pub padding: u32,
    /// Pointer to one bit per page of the slot, in u64 words.
    pub dirty_bitmap: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Msi {
    pub address_lo: u32,
    pub address_hi: u32,
    pub data: u32,
    pub flags: u32,
    pub devid: u32,
    pub pad: [u8; 12],
}

/// `kvm_clock_data`: the VM's kvmclock, which also drives KVM's Hyper-V
/// reference time.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ClockData {
    pub clock: u64,
    pub flags: u32,
    pub pad0: u32,
    pub realtime: u64,
    pub host_tsc: u64,
    pub pad: [u32; 4],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EnableCap {
    pub cap: u32,
    pub flags: u32,
    pub args: [u64; 4],
    pub pad: [u8; 64],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuidEntry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

/// `CpuidEntry2::flags`: the subleaf (ECX input) selects the entry.
pub const CPUID_FLAG_SIGNIFICANT_INDEX: u32 = 1;

/// KVM's own limit for `KVM_GET_SUPPORTED_CPUID` / `KVM_SET_CPUID2`.
pub const MAX_CPUID_ENTRIES: usize = 256;

#[repr(C)]
pub struct Cpuid2 {
    pub nent: u32,
    pub padding: u32,
    pub entries: [CpuidEntry2; MAX_CPUID_ENTRIES],
}

impl Cpuid2 {
    pub fn new(entries: &[CpuidEntry2]) -> Box<Cpuid2> {
        let mut c = Box::new(Cpuid2 {
            nent: MAX_CPUID_ENTRIES as u32,
            padding: 0,
            entries: [CpuidEntry2::default(); MAX_CPUID_ENTRIES],
        });
        let n = entries.len().min(MAX_CPUID_ENTRIES);
        c.entries[..n].copy_from_slice(&entries[..n]);
        if !entries.is_empty() {
            c.nent = n as u32;
        }
        c
    }

    pub fn entries(&self) -> &[CpuidEntry2] {
        &self.entries[..(self.nent as usize).min(MAX_CPUID_ENTRIES)]
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct MsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

pub const MAX_MSRS: usize = 64;

#[repr(C)]
pub struct Msrs {
    pub nmsrs: u32,
    pub pad: u32,
    pub entries: [MsrEntry; MAX_MSRS],
}

impl Msrs {
    pub fn new(entries: &[MsrEntry]) -> Msrs {
        let mut m = Msrs { nmsrs: 0, pad: 0, entries: [MsrEntry::default(); MAX_MSRS] };
        let n = entries.len().min(MAX_MSRS);
        m.entries[..n].copy_from_slice(&entries[..n]);
        m.nmsrs = n as u32;
        m
    }
}

pub const IRQ_ROUTING_MSI: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IrqRoutingEntry {
    pub gsi: u32,
    pub kind: u32,
    pub flags: u32,
    pub pad: u32,
    /// For MSI routes: address_lo, address_hi, data, devid.
    pub u: [u32; 8],
}

/// GSIs reserved for the user-space IOAPIC (`KVM_CAP_SPLIT_IRQCHIP`).
pub const IOAPIC_PINS: usize = 24;

#[repr(C)]
pub struct IrqRouting {
    pub nr: u32,
    pub flags: u32,
    pub entries: [IrqRoutingEntry; IOAPIC_PINS],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Dtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Sregs {
    pub cs: Segment,
    pub ds: Segment,
    pub es: Segment,
    pub fs: Segment,
    pub gs: Segment,
    pub ss: Segment,
    pub tr: Segment,
    pub ldt: Segment,
    pub gdt: Dtable,
    pub idt: Dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

pub const LAPIC_SIZE: usize = 1024;
pub const EVENTS_SIZE: usize = 64;
pub const DEBUGREGS_SIZE: usize = 128;
pub const XCRS_SIZE: usize = 392;
pub const XSAVE_SIZE: usize = 4096;

/// `kvm_mp_state::mp_state` values.
pub const MP_STATE_RUNNABLE: u32 = 0;
pub const MP_STATE_UNINITIALIZED: u32 = 1;
pub const MP_STATE_INIT_RECEIVED: u32 = 2;
pub const MP_STATE_HALTED: u32 = 3;

/// The shared page of a vCPU (`struct kvm_run`), up to the exit union.
#[repr(C)]
pub struct KvmRun {
    pub request_interrupt_window: u8,
    pub immediate_exit: u8,
    pub padding1: [u8; 6],
    pub exit_reason: u32,
    pub ready_for_interrupt_injection: u8,
    pub if_flag: u8,
    pub flags: u16,
    pub cr8: u64,
    pub apic_base: u64,
    /// The 256-byte union with the exit details.
    pub exit: [u64; 32],
    pub kvm_valid_regs: u64,
    pub kvm_dirty_regs: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitIo {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    /// Offset of the data from the start of the `kvm_run` page.
    pub data_offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitMmio {
    pub phys_addr: u64,
    pub data: [u8; 8],
    pub len: u32,
    pub is_write: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitMsr {
    /// Set to 1 by user space to inject #GP.
    pub error: u8,
    pub pad: [u8; 7],
    pub reason: u32,
    pub index: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitFailEntry {
    pub hardware_entry_failure_reason: u64,
    pub cpu: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitInternal {
    pub suberror: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExitSystemEvent {
    pub kind: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

// The kernel's sizes (x86-64).
const _: () = {
    assert!(size_of::<UserspaceMemoryRegion>() == 32);
    assert!(size_of::<DirtyLog>() == 16);
    assert!(size_of::<Msi>() == 32);
    assert!(size_of::<EnableCap>() == 104);
    assert!(size_of::<CpuidEntry2>() == 40);
    assert!(size_of::<MsrEntry>() == 16);
    assert!(size_of::<IrqRoutingEntry>() == 48);
    assert!(size_of::<Regs>() == 144);
    assert!(size_of::<Segment>() == 24);
    assert!(size_of::<Dtable>() == 16);
    assert!(size_of::<Sregs>() == 312);
    assert!(std::mem::offset_of!(KvmRun, exit) == 32);
    assert!(std::mem::offset_of!(KvmRun, kvm_valid_regs) == 288);
    assert!(size_of::<ExitIo>() == 16);
    assert!(size_of::<ExitMsr>() == 24);
    assert!(size_of::<ClockData>() == 48);
    assert!(size_of::<ExitInternal>() <= 256);
    assert!(size_of::<ExitSystemEvent>() <= 256);
};

// ---------------------------------------------------------------- helpers

/// `ioctl` with a pointer argument; `arg` must be what `request` expects
/// (this module is private to the backend, which pairs them).
pub fn ioctl_ptr<T>(fd: &impl AsRawFd, request: u64, arg: *mut T) -> io::Result<i32> {
    // SAFETY: the caller passes a request whose argument type is `T`.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), request as _, arg) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `ioctl` with an integer argument (or none).
pub fn ioctl_val(fd: &impl AsRawFd, request: u64, arg: u64) -> io::Result<i32> {
    // SAFETY: requests of this kind take no pointer.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), request as _, arg as libc::c_ulong) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// `KVM_CHECK_EXTENSION`: 0 if missing, else a capability-specific value.
pub fn check_extension(fd: &impl AsRawFd, cap: i32) -> i32 {
    ioctl_val(fd, CHECK_EXTENSION, cap as u64).unwrap_or(0)
}

pub fn enable_cap(fd: &impl AsRawFd, cap: i32, arg0: u64) -> io::Result<()> {
    let mut c = EnableCap { cap: cap as u32, flags: 0, args: [arg0, 0, 0, 0], pad: [0; 64] };
    ioctl_ptr(fd, ENABLE_CAP, &mut c).map(drop)
}
