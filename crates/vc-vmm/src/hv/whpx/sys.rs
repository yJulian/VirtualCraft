//! Raw bindings to the Windows Hypervisor Platform (`WinHvPlatform.dll`) and
//! its instruction emulator (`WinHvEmulation.dll`).
//!
//! The DLLs are loaded at runtime so that VirtualCraft still starts on hosts
//! where the optional Windows feature "Windows Hypervisor Platform" is not
//! installed; [`api()`] then returns a descriptive error instead.
//!
//! Layouts follow `WinHvPlatformDefs.h` / `WinHvEmulation.h` of the Windows SDK.

#![allow(dead_code)]

use std::ffi::c_void;
use std::sync::OnceLock;

pub type Hresult = i32;
pub type Handle = *mut c_void;

// ---------------------------------------------------------------------------
// kernel32
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub mod capability {
    pub const HYPERVISOR_PRESENT: u32 = 0x0000_0000;
    pub const FEATURES: u32 = 0x0000_0001;
    pub const EXTENDED_VM_EXITS: u32 = 0x0000_0002;
    pub const PROCESSOR_VENDOR: u32 = 0x0000_1000;
    pub const PROCESSOR_FEATURES: u32 = 0x0000_1001;
    pub const PROCESSOR_XSAVE_FEATURES: u32 = 0x0000_1003;
    pub const PROCESSOR_CLOCK_FREQUENCY: u32 = 0x0000_1004;
    pub const INTERRUPT_CLOCK_FREQUENCY: u32 = 0x0000_1005;
    pub const PROCESSOR_FEATURES_BANKS: u32 = 0x0000_1006;
    pub const SYNTHETIC_PROCESSOR_FEATURES_BANKS: u32 = 0x0000_1008;
    /// `IA32_VMX_PROCBASED_CTLS2` as a nested hypervisor sees it (Intel).
    pub const VMX_PROCBASED_CTLS2: u32 = 0x0000_200B;
}

pub mod property {
    pub const EXTENDED_VM_EXITS: u32 = 0x0000_0001;
    /// Bitmap of exception vectors that cause an `EXCEPTION` exit.
    pub const EXCEPTION_EXIT_BITMAP: u32 = 0x0000_0002;
    /// BOOL: the guest gets VT-x/AMD-V (needs the hypervisor's local APIC).
    pub const NESTED_VIRTUALIZATION: u32 = 0x0000_0004;
    pub const PROCESSOR_FEATURES: u32 = 0x0000_1001;
    pub const CPUID_EXIT_LIST: u32 = 0x0000_1003;
    pub const CPUID_RESULT_LIST: u32 = 0x0000_1004;
    pub const LOCAL_APIC_EMULATION_MODE: u32 = 0x0000_1005;
    pub const PROCESSOR_XSAVE_FEATURES: u32 = 0x0000_1006;
    pub const PROCESSOR_FEATURES_BANKS: u32 = 0x0000_100A;
    pub const REFERENCE_TIME: u32 = 0x0000_100B;
    pub const SYNTHETIC_PROCESSOR_FEATURES_BANKS: u32 = 0x0000_100C;
    pub const PROCESSOR_COUNT: u32 = 0x0000_1FFF;
}

/// Bits of `WHV_EXTENDED_VM_EXITS`.
pub mod extended_exits {
    pub const X64_CPUID: u64 = 1 << 0;
    pub const X64_MSR: u64 = 1 << 1;
    pub const EXCEPTION: u64 = 1 << 2;
    pub const X64_RDTSC: u64 = 1 << 3;
    pub const X64_APIC_INIT_SIPI_TRAP: u64 = 1 << 6;
}

/// Bits of `WHV_SYNTHETIC_PROCESSOR_FEATURES` (bank 0): the Hyper-V
/// interfaces the Windows hypervisor implements for the partition.
pub mod synthetic {
    pub const HYPERVISOR_PRESENT: u64 = 1 << 0;
    pub const HV1: u64 = 1 << 1;
    pub const ACCESS_VP_RUNTIME_REG: u64 = 1 << 2;
    pub const ACCESS_PARTITION_REFERENCE_COUNTER: u64 = 1 << 3;
    pub const ACCESS_SYNIC_REGS: u64 = 1 << 4;
    pub const ACCESS_SYNTHETIC_TIMER_REGS: u64 = 1 << 5;
    pub const ACCESS_INTR_CTRL_REGS: u64 = 1 << 6;
    pub const ACCESS_HYPERCALL_REGS: u64 = 1 << 7;
    pub const ACCESS_VP_INDEX: u64 = 1 << 8;
    pub const ACCESS_PARTITION_REFERENCE_TSC: u64 = 1 << 9;
    pub const ACCESS_GUEST_IDLE_REG: u64 = 1 << 10;
    pub const ACCESS_FREQUENCY_REGS: u64 = 1 << 11;
    pub const EXTENDED_GVA_RANGES_FOR_FLUSH: u64 = 1 << 15;
    pub const FAST_HYPERCALL_OUTPUT: u64 = 1 << 18;
    pub const DIRECT_SYNTHETIC_TIMERS: u64 = 1 << 22;
    pub const EXTENDED_PROCESSOR_MASKS: u64 = 1 << 24;
    pub const TB_FLUSH_HYPERCALLS: u64 = 1 << 25;
    pub const SYNTHETIC_CLUSTER_IPI: u64 = 1 << 26;
    pub const NOTIFY_LONG_SPIN_WAIT: u64 = 1 << 27;
}

/// `WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS` with one bank.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SyntheticFeaturesBanks {
    pub banks_count: u32,
    pub reserved: u32,
    pub bank0: u64,
}

/// `WHV_PROCESSOR_FEATURES_BANKS` with both banks (`WHV_X64_PROCESSOR_FEATURES`
/// and `..._FEATURES1`): the processor features of a partition.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessorFeaturesBanks {
    pub banks_count: u32,
    pub reserved: u32,
    pub bank0: u64,
    pub bank1: u64,
}

/// `WHV_X64_LOCAL_APIC_EMULATION_MODE`: xAPIC only (MMIO page).
pub const LOCAL_APIC_EMULATION_XAPIC: u32 = 1;
/// xAPIC plus x2APIC (MSRs 0x800-0x8FF once the guest enables it).
pub const LOCAL_APIC_EMULATION_X2APIC: u32 = 2;

pub mod map_flags {
    pub const READ: u32 = 0x1;
    pub const WRITE: u32 = 0x2;
    pub const EXECUTE: u32 = 0x4;
    pub const RWX: u32 = READ | WRITE | EXECUTE;
    /// ROM: reads/execution direct, writes cause a memory access exit.
    pub const ROM: u32 = READ | EXECUTE;
    /// Record guest writes for `WHvQueryGpaRangeDirtyBitmap`.
    pub const TRACK_DIRTY_PAGES: u32 = 0x8;
}

pub mod exit_reason {
    pub const NONE: u32 = 0x0000_0000;
    pub const MEMORY_ACCESS: u32 = 0x0000_0001;
    pub const X64_IO_PORT_ACCESS: u32 = 0x0000_0002;
    pub const UNRECOVERABLE_EXCEPTION: u32 = 0x0000_0004;
    pub const INVALID_VP_REGISTER_VALUE: u32 = 0x0000_0005;
    pub const UNSUPPORTED_FEATURE: u32 = 0x0000_0006;
    pub const X64_INTERRUPT_WINDOW: u32 = 0x0000_0007;
    pub const X64_HALT: u32 = 0x0000_0008;
    pub const X64_APIC_EOI: u32 = 0x0000_0009;
    pub const X64_MSR_ACCESS: u32 = 0x0000_1000;
    pub const X64_CPUID: u32 = 0x0000_1001;
    pub const EXCEPTION: u32 = 0x0000_1002;
    pub const X64_RDTSC: u32 = 0x0000_1003;
    pub const X64_APIC_INIT_SIPI_TRAP: u32 = 0x0000_1006;
    pub const CANCELED: u32 = 0x0000_2001;
}

/// `WHV_REGISTER_NAME` values used by the VMM.
pub mod reg {
    pub const RAX: u32 = 0x00;
    pub const RCX: u32 = 0x01;
    pub const RDX: u32 = 0x02;
    pub const RBX: u32 = 0x03;
    pub const RSP: u32 = 0x04;
    pub const RBP: u32 = 0x05;
    pub const RSI: u32 = 0x06;
    pub const RDI: u32 = 0x07;
    pub const R8: u32 = 0x08;
    pub const R15: u32 = 0x0F;
    pub const RIP: u32 = 0x10;
    pub const RFLAGS: u32 = 0x11;
    pub const ES: u32 = 0x12;
    pub const CS: u32 = 0x13;
    pub const SS: u32 = 0x14;
    pub const DS: u32 = 0x15;
    pub const FS: u32 = 0x16;
    pub const GS: u32 = 0x17;
    pub const LDTR: u32 = 0x18;
    pub const TR: u32 = 0x19;
    pub const IDTR: u32 = 0x1A;
    pub const GDTR: u32 = 0x1B;
    pub const CR0: u32 = 0x1C;
    pub const CR2: u32 = 0x1D;
    pub const CR3: u32 = 0x1E;
    pub const CR4: u32 = 0x1F;
    pub const CR8: u32 = 0x20;
    pub const XCR0: u32 = 0x27;
    pub const EFER: u32 = 0x2001;
    pub const APIC_BASE: u32 = 0x2003;
    pub const PENDING_INTERRUPTION: u32 = 0x8000_0000;
    pub const INTERRUPT_STATE: u32 = 0x8000_0001;
    pub const PENDING_EVENT: u32 = 0x8000_0002;
    pub const DELIVERABILITY_NOTIFICATIONS: u32 = 0x8000_0004;
    // SynIC and other synthetic registers (Hyper-V enlightenments)
    /// IA32_FEATURE_CONTROL; behind it the VMX capability MSRs.
    pub const FEATURE_CONTROL: u32 = 0x20A1;
    pub const VMX_BASIC: u32 = 0x20A2;
    pub const AMD_VM_HSAVE_PA: u32 = 0x20B3;
    pub const AMD_VM_CR: u32 = 0x20B4;
    /// `WHV_X64_NESTED_GUEST_STATE`: bit 0 VMX/SVM in use, bit 1 the nested guest runs.
    pub const NESTED_GUEST_STATE: u32 = 0x5050;
    pub const SINT0: u32 = 0x4000;
    pub const SCONTROL: u32 = 0x4010;
    pub const SIEFP: u32 = 0x4012;
    pub const SIMP: u32 = 0x4013;
    pub const VP_RUNTIME: u32 = 0x5000;
    pub const HYPERCALL: u32 = 0x5001;
    pub const GUEST_OS_ID: u32 = 0x5002;
    pub const VP_ASSIST_PAGE: u32 = 0x5013;
    pub const REFERENCE_TSC: u32 = 0x5017;
}

/// `WHV_X64_PENDING_EXT_INT_EVENT` in `PendingEvent`: an interrupt from
/// the 8259 PIC (ExtINT), delivered regardless of the local APIC.
pub fn ext_int_event(vector: u8) -> RegisterValue {
    const PENDING: u64 = 1;
    const TYPE_EXT_INT: u64 = 5;
    RegisterValue::u64(PENDING | TYPE_EXT_INT << 1 | (vector as u64) << 8)
}

/// `WHV_X64_DELIVERABILITY_NOTIFICATIONS_REGISTER.InterruptNotification`:
/// exit with `X64_INTERRUPT_WINDOW` once the guest can take an interrupt.
pub const NOTIFY_INTERRUPT_WINDOW: u64 = 1 << 1;

/// WHV_VIRTUAL_PROCESSOR_STATE_TYPE values.
pub mod vp_state {
    pub const INTERRUPT_CONTROLLER: u32 = 0x0000_1000;
    pub const XSAVE: u32 = 0x0000_1001;
    /// `WHV_X64_NESTED_STATE` (two pages): VMXON/VMCS pointers, the current
    /// VMCS or VMCB, and whether the nested guest runs.
    pub const NESTED: u32 = 0x0000_1002;
    pub const SYNIC_MESSAGE_PAGE: u32 = 0x0000_0000;
    pub const SYNIC_EVENT_FLAG_PAGE: u32 = 0x0000_0001;
    pub const SYNIC_TIMER_STATE: u32 = 0x0000_0002;
}

/// `WHV_NESTED_STATE_TYPE` at the start of a nested state: SVM (0: VMX).
pub const NESTED_STATE_SVM: u32 = 1;

/// `WHV_X64_NESTED_GUEST_STATE.NestedVirtActive`.
pub const NESTED_VIRT_ACTIVE: u64 = 1 << 0;
/// `WHV_X64_NESTED_GUEST_STATE.NestedGuestMode`.
pub const NESTED_GUEST_MODE: u64 = 1 << 1;

pub const WHV_E_INSUFFICIENT_BUFFER: Hresult = 0x8037_0301u32 as i32;

pub mod interrupt_type {
    pub const FIXED: u64 = 0;
    pub const NMI: u64 = 4;
}

/// `WHV_EMULATOR_STATUS` bit 0.
pub const EMULATOR_STATUS_SUCCESS: u32 = 1;

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

/// `WHV_REGISTER_VALUE` (128-bit union).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegisterValue {
    pub low: u64,
    pub high: u64,
}

impl RegisterValue {
    pub fn u64(v: u64) -> Self {
        RegisterValue { low: v, high: 0 }
    }

    /// `WHV_X64_SEGMENT_REGISTER { Base, Limit, Selector, Attributes }`.
    pub fn segment(base: u64, limit: u32, selector: u16, attributes: u16) -> Self {
        RegisterValue {
            low: base,
            high: limit as u64 | (selector as u64) << 32 | (attributes as u64) << 48,
        }
    }

    /// `WHV_X64_TABLE_REGISTER { Pad[3], Limit, Base }`.
    pub fn table(base: u64, limit: u16) -> Self {
        RegisterValue {
            low: (limit as u64) << 48,
            high: base,
        }
    }
}

/// `WHV_X64_SEGMENT_REGISTER`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SegmentRegister {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub attributes: u16,
}

/// `WHV_VP_EXIT_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VpExitContext {
    pub execution_state: u16,
    /// Low 4 bits: instruction length, high 4 bits: CR8.
    pub instruction_length_cr8: u8,
    pub reserved: u8,
    pub reserved2: u32,
    pub cs: SegmentRegister,
    pub rip: u64,
    pub rflags: u64,
}

impl VpExitContext {
    pub fn instruction_length(&self) -> u64 {
        (self.instruction_length_cr8 & 0x0F) as u64
    }

    /// The guest could take an external interrupt at the exit point: IF set,
    /// no interrupt shadow (STI/MOV SS) and no event being delivered.
    pub fn interruptible(&self) -> bool {
        const INTERRUPTION_PENDING: u16 = 1 << 6;
        const INTERRUPT_SHADOW: u16 = 1 << 12;
        self.rflags & (1 << 9) != 0 && self.execution_state & (INTERRUPTION_PENDING | INTERRUPT_SHADOW) == 0
    }
}

/// `WHV_MEMORY_ACCESS_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MemoryAccessContext {
    pub instruction_byte_count: u8,
    pub reserved: [u8; 3],
    pub instruction_bytes: [u8; 16],
    /// Bits 0..1: access type (0 read, 1 write, 2 execute), bit 2: GPA unmapped.
    pub access_info: u32,
    pub gpa: u64,
    pub gva: u64,
}

/// `WHV_X64_IO_PORT_ACCESS_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IoPortAccessContext {
    pub instruction_byte_count: u8,
    pub reserved: [u8; 3],
    pub instruction_bytes: [u8; 16],
    /// Bit 0: write, bits 1..3: access size, bit 4: string op, bit 5: rep.
    pub access_info: u32,
    pub port_number: u16,
    pub reserved2: [u16; 3],
    pub rax: u64,
    pub rcx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub ds: SegmentRegister,
    pub es: SegmentRegister,
}

/// `WHV_X64_MSR_ACCESS_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MsrAccessContext {
    /// Bit 0: write.
    pub access_info: u32,
    pub msr_number: u32,
    pub rax: u64,
    pub rdx: u64,
}

/// `WHV_VP_EXCEPTION_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExceptionContext {
    pub instruction_byte_count: u8,
    pub reserved: [u8; 3],
    pub instruction_bytes: [u8; 16],
    /// Bit 0: error code valid, bit 1: software exception.
    pub exception_info: u32,
    pub exception_type: u8,
    pub reserved2: [u8; 3],
    pub error_code: u32,
    pub exception_parameter: u64,
}

/// x86 exception vector of a general protection fault.
pub const VECTOR_GP: u8 = 13;

/// `WHV_X64_PENDING_INTERRUPTION_REGISTER` for a hardware exception.
pub fn pending_exception(vector: u8, error_code: Option<u32>) -> RegisterValue {
    const PENDING: u64 = 1;
    const TYPE_EXCEPTION: u64 = 3;
    const DELIVER_ERROR_CODE: u64 = 1 << 4;
    let mut v = PENDING | TYPE_EXCEPTION << 1 | (vector as u64) << 16;
    if let Some(code) = error_code {
        v |= DELIVER_ERROR_CODE | (code as u64) << 32;
    }
    RegisterValue::u64(v)
}

/// `WHV_X64_PENDING_EXCEPTION_EVENT` in `PendingEvent`: an exception the
/// hypervisor delivers as if the instruction had just raised it, so that a
/// guest hypervisor sees it first if it intercepts the vector.
pub fn exception_event(vector: u8, error_code: Option<u32>) -> RegisterValue {
    const PENDING: u64 = 1;
    const DELIVER_ERROR_CODE: u64 = 1 << 8;
    let mut v = PENDING | (vector as u64) << 16;
    if let Some(code) = error_code {
        v |= DELIVER_ERROR_CODE | (code as u64) << 32;
    }
    RegisterValue::u64(v)
}

/// `WHV_X64_CPUID_ACCESS_CONTEXT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CpuidAccessContext {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub default_result_rax: u64,
    pub default_result_rcx: u64,
    pub default_result_rdx: u64,
    pub default_result_rbx: u64,
}

/// `WHV_RUN_VP_EXIT_CONTEXT` (224 bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct RunVpExitContext {
    pub exit_reason: u32,
    pub reserved: u32,
    pub vp_context: VpExitContext,
    pub payload: [u8; 176],
}

impl Default for RunVpExitContext {
    fn default() -> Self {
        RunVpExitContext {
            exit_reason: 0,
            reserved: 0,
            vp_context: VpExitContext::default(),
            payload: [0; 176],
        }
    }
}

impl RunVpExitContext {
    fn cast<T: Copy>(&self) -> &T {
        debug_assert!(std::mem::size_of::<T>() <= self.payload.len());
        // SAFETY: payload is 8-byte aligned (struct offset 48) and large
        // enough; all payload types are plain-old-data.
        unsafe { &*(self.payload.as_ptr() as *const T) }
    }

    pub fn memory_access(&self) -> &MemoryAccessContext {
        self.cast()
    }
    pub fn io_port(&self) -> &IoPortAccessContext {
        self.cast()
    }
    pub fn msr(&self) -> &MsrAccessContext {
        self.cast()
    }
    pub fn cpuid(&self) -> &CpuidAccessContext {
        self.cast()
    }
    pub fn exception(&self) -> &ExceptionContext {
        self.cast()
    }
    /// `WHV_X64_APIC_INIT_SIPI_CONTEXT::ApicIcr`.
    pub fn apic_icr(&self) -> u64 {
        u64::from_le_bytes(self.payload[0..8].try_into().unwrap())
    }
    /// `CancelReason` / `UnrecoverableException` etc. start with a u32.
    pub fn first_u32(&self) -> u32 {
        u32::from_le_bytes(self.payload[0..4].try_into().unwrap())
    }
}

/// `WHV_INTERRUPT_CONTROL`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InterruptControl {
    /// Bits 0..7 type, 8..11 destination mode, 12..15 trigger mode.
    pub control: u64,
    pub destination: u32,
    pub vector: u32,
}

/// `WHV_TRANSLATE_GVA_RESULT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TranslateGvaResult {
    pub result_code: u32,
    pub reserved: u32,
}

/// `WHV_EMULATOR_IO_ACCESS_INFO`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EmulatorIoAccessInfo {
    /// 0 = in (read), 1 = out (write).
    pub direction: u8,
    pub port: u16,
    pub access_size: u16,
    pub data: u32,
}

/// `WHV_EMULATOR_MEMORY_ACCESS_INFO`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct EmulatorMemoryAccessInfo {
    pub gpa: u64,
    pub direction: u8,
    pub access_size: u8,
    pub data: [u8; 8],
}

pub type EmuIoCallback = unsafe extern "system" fn(*mut c_void, *mut EmulatorIoAccessInfo) -> Hresult;
pub type EmuMemoryCallback =
    unsafe extern "system" fn(*mut c_void, *mut EmulatorMemoryAccessInfo) -> Hresult;
pub type EmuGetRegsCallback =
    unsafe extern "system" fn(*mut c_void, *const u32, u32, *mut RegisterValue) -> Hresult;
pub type EmuSetRegsCallback =
    unsafe extern "system" fn(*mut c_void, *const u32, u32, *const RegisterValue) -> Hresult;
pub type EmuTranslateCallback =
    unsafe extern "system" fn(*mut c_void, u64, u32, *mut u32, *mut u64) -> Hresult;

/// `WHV_EMULATOR_CALLBACKS`.
#[repr(C)]
pub struct EmulatorCallbacks {
    pub size: u32,
    pub reserved: u32,
    pub io_port: EmuIoCallback,
    pub memory: EmuMemoryCallback,
    pub get_registers: EmuGetRegsCallback,
    pub set_registers: EmuSetRegsCallback,
    pub translate_gva_page: EmuTranslateCallback,
}

// ---------------------------------------------------------------------------
// Dynamically loaded API
// ---------------------------------------------------------------------------

pub struct Api {
    pub get_capability: unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> Hresult,
    pub create_partition: unsafe extern "system" fn(*mut Handle) -> Hresult,
    pub setup_partition: unsafe extern "system" fn(Handle) -> Hresult,
    pub delete_partition: unsafe extern "system" fn(Handle) -> Hresult,
    pub set_partition_property: unsafe extern "system" fn(Handle, u32, *const c_void, u32) -> Hresult,
    pub get_partition_property: unsafe extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> Hresult,
    /// Windows 10 1903 and later (stopping the guest's reference clock).
    pub suspend_partition_time: Option<unsafe extern "system" fn(Handle) -> Hresult>,
    pub resume_partition_time: Option<unsafe extern "system" fn(Handle) -> Hresult>,
    pub map_gpa_range: unsafe extern "system" fn(Handle, *mut c_void, u64, u64, u32) -> Hresult,
    pub unmap_gpa_range: unsafe extern "system" fn(Handle, u64, u64) -> Hresult,
    pub create_virtual_processor: unsafe extern "system" fn(Handle, u32, u32) -> Hresult,
    pub delete_virtual_processor: unsafe extern "system" fn(Handle, u32) -> Hresult,
    pub run_virtual_processor: unsafe extern "system" fn(Handle, u32, *mut c_void, u32) -> Hresult,
    pub cancel_run_virtual_processor: unsafe extern "system" fn(Handle, u32, u32) -> Hresult,
    pub get_virtual_processor_registers:
        unsafe extern "system" fn(Handle, u32, *const u32, u32, *mut RegisterValue) -> Hresult,
    pub set_virtual_processor_registers:
        unsafe extern "system" fn(Handle, u32, *const u32, u32, *const RegisterValue) -> Hresult,
    pub request_interrupt: unsafe extern "system" fn(Handle, *const InterruptControl, u32) -> Hresult,
    pub translate_gva:
        unsafe extern "system" fn(Handle, u32, u64, u32, *mut TranslateGvaResult, *mut u64) -> Hresult,
    /// Windows 10 2004 and later (live snapshots).
    pub get_virtual_processor_state:
        Option<unsafe extern "system" fn(Handle, u32, u32, *mut c_void, u32, *mut u32) -> Hresult>,
    pub set_virtual_processor_state: Option<unsafe extern "system" fn(Handle, u32, u32, *const c_void, u32) -> Hresult>,
    /// Windows 10 1809 and later.
    pub query_gpa_range_dirty_bitmap: Option<unsafe extern "system" fn(Handle, u64, u64, *mut u64, u32) -> Hresult>,
    /// Windows 10 2004 and later: what CPUID returns to a vCPU.
    pub get_virtual_processor_cpuid_output: Option<unsafe extern "system" fn(Handle, u32, u32, u32, *mut [u32; 4]) -> Hresult>,

    pub emulator_create: unsafe extern "system" fn(*const EmulatorCallbacks, *mut Handle) -> Hresult,
    pub emulator_destroy: unsafe extern "system" fn(Handle) -> Hresult,
    pub emulator_try_io: unsafe extern "system" fn(
        Handle,
        *mut c_void,
        *const VpExitContext,
        *const IoPortAccessContext,
        *mut u32,
    ) -> Hresult,
    pub emulator_try_mmio: unsafe extern "system" fn(
        Handle,
        *mut c_void,
        *const VpExitContext,
        *const MemoryAccessContext,
        *mut u32,
    ) -> Hresult,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn load_library(name: &str) -> Result<Handle, String> {
    let w = wide(name);
    // SAFETY: valid null-terminated wide string.
    let h = unsafe { LoadLibraryW(w.as_ptr()) };
    if h.is_null() {
        Err(format!(
            "{name} not found – please enable the Windows feature \"Windows Hypervisor Platform\" \
             (optionalfeatures.exe or: Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform)"
        ))
    } else {
        Ok(h)
    }
}

unsafe fn symbol<T: Copy>(module: Handle, name: &str) -> Result<T, String> {
    let c = format!("{name}\0");
    let p = GetProcAddress(module, c.as_ptr());
    if p.is_null() {
        return Err(format!("Function {name} is missing from the WHPX DLL (Windows too old?)"));
    }
    Ok(std::mem::transmute_copy(&p))
}

fn load() -> Result<Api, String> {
    let hv = load_library("WinHvPlatform.dll")?;
    let emu = load_library("WinHvEmulation.dll")?;
    // SAFETY: the signatures match the documented WHPX prototypes.
    unsafe {
        Ok(Api {
            get_capability: symbol(hv, "WHvGetCapability")?,
            create_partition: symbol(hv, "WHvCreatePartition")?,
            setup_partition: symbol(hv, "WHvSetupPartition")?,
            delete_partition: symbol(hv, "WHvDeletePartition")?,
            set_partition_property: symbol(hv, "WHvSetPartitionProperty")?,
            get_partition_property: symbol(hv, "WHvGetPartitionProperty")?,
            suspend_partition_time: symbol(hv, "WHvSuspendPartitionTime").ok(),
            resume_partition_time: symbol(hv, "WHvResumePartitionTime").ok(),
            map_gpa_range: symbol(hv, "WHvMapGpaRange")?,
            unmap_gpa_range: symbol(hv, "WHvUnmapGpaRange")?,
            create_virtual_processor: symbol(hv, "WHvCreateVirtualProcessor")?,
            delete_virtual_processor: symbol(hv, "WHvDeleteVirtualProcessor")?,
            run_virtual_processor: symbol(hv, "WHvRunVirtualProcessor")?,
            cancel_run_virtual_processor: symbol(hv, "WHvCancelRunVirtualProcessor")?,
            get_virtual_processor_registers: symbol(hv, "WHvGetVirtualProcessorRegisters")?,
            set_virtual_processor_registers: symbol(hv, "WHvSetVirtualProcessorRegisters")?,
            request_interrupt: symbol(hv, "WHvRequestInterrupt")?,
            translate_gva: symbol(hv, "WHvTranslateGva")?,
            get_virtual_processor_state: symbol(hv, "WHvGetVirtualProcessorState").ok(),
            set_virtual_processor_state: symbol(hv, "WHvSetVirtualProcessorState").ok(),
            query_gpa_range_dirty_bitmap: symbol(hv, "WHvQueryGpaRangeDirtyBitmap").ok(),
            get_virtual_processor_cpuid_output: symbol(hv, "WHvGetVirtualProcessorCpuidOutput").ok(),
            emulator_create: symbol(emu, "WHvEmulatorCreateEmulator")?,
            emulator_destroy: symbol(emu, "WHvEmulatorDestroyEmulator")?,
            emulator_try_io: symbol(emu, "WHvEmulatorTryIoEmulation")?,
            emulator_try_mmio: symbol(emu, "WHvEmulatorTryMmioEmulation")?,
        })
    }
}

/// Returns the loaded WHPX API or a human readable reason why it is unavailable.
pub fn api() -> Result<&'static Api, String> {
    static API: OnceLock<Result<Api, String>> = OnceLock::new();
    API.get_or_init(load).as_ref().map_err(Clone::clone)
}

/// Converts an HRESULT into a `Result`.
pub fn check(hr: Hresult, what: &str) -> anyhow::Result<()> {
    if hr < 0 {
        anyhow::bail!("{what} failed (HRESULT 0x{:08X})", hr as u32)
    }
    Ok(())
}

const _: () = {
    assert!(std::mem::size_of::<VpExitContext>() == 40);
    assert!(std::mem::size_of::<RunVpExitContext>() == 224);
    assert!(std::mem::size_of::<MemoryAccessContext>() == 40);
    assert!(std::mem::size_of::<IoPortAccessContext>() == 96);
    assert!(std::mem::size_of::<EmulatorIoAccessInfo>() == 12);
    assert!(std::mem::size_of::<EmulatorMemoryAccessInfo>() == 24);
    assert!(std::mem::size_of::<InterruptControl>() == 16);
};
