//! Safe-ish wrapper around a WHPX partition and its virtual processors.

use std::ffi::c_void;

use anyhow::{Context, Result};

use crate::memory::GuestMemory;
use super::sys::{self, check, Api, Handle, InterruptControl, RegisterValue, RunVpExitContext};

pub struct Partition {
    handle: Handle,
    api: &'static Api,
}

// SAFETY: WHPX partition handles may be used from any thread; vCPUs are run
// from their own threads which is the documented usage model.
unsafe impl Send for Partition {}
unsafe impl Sync for Partition {}

pub struct PartitionOptions {
    pub cpus: u32,
    /// `WHV_X64_LOCAL_APIC_EMULATION_MODE` of the hypervisor's local APIC
    /// (needed for interrupts); `None` leaves the APIC to user space.
    pub local_apic: Option<u32>,
    pub extended_exits: u64,
    /// CPUID leaves that cause a `X64Cpuid` exit (requires the CPUID exit bit).
    pub cpuid_exit_leaves: Vec<u32>,
    /// Exception vectors that cause an `Exception` exit (requires the exception exit bit).
    pub exception_bitmap: u64,
    /// Hyper-V interfaces for the guest ([`sys::synthetic`] bits; 0: none).
    pub synthetic_features: u64,
    /// Processor and XSAVE features of the guest instead of all the host's
    /// (CPU models): the hypervisor then also refuses the hidden ones, e.g.
    /// XSETBV with masked components.
    pub processor_features: Option<(sys::ProcessorFeaturesBanks, u64)>,
    /// VT-x/AMD-V for the guest; setup fails without `local_apic`.
    pub nested: bool,
}

impl Partition {
    pub fn new(opts: &PartitionOptions) -> Result<Self> {
        let api = sys::api().map_err(anyhow::Error::msg)?;
        let mut handle: Handle = std::ptr::null_mut();
        // SAFETY: out pointer is valid.
        check(unsafe { (api.create_partition)(&mut handle) }, "WHvCreatePartition")?;
        let p = Partition { handle, api };
        p.set_property(sys::property::PROCESSOR_COUNT, &opts.cpus)?;
        if let Some(mode) = opts.local_apic {
            p.set_property(sys::property::LOCAL_APIC_EMULATION_MODE, &mode)?;
        }
        if opts.extended_exits != 0 {
            p.set_property(sys::property::EXTENDED_VM_EXITS, &opts.extended_exits)?;
        }
        if opts.exception_bitmap != 0 {
            p.set_property(sys::property::EXCEPTION_EXIT_BITMAP, &opts.exception_bitmap)?;
        }
        if opts.synthetic_features != 0 {
            let banks = sys::SyntheticFeaturesBanks { banks_count: 1, reserved: 0, bank0: opts.synthetic_features };
            p.set_property(sys::property::SYNTHETIC_PROCESSOR_FEATURES_BANKS, &banks)
                .context("Hyper-V enlightenments (synthetic processor features)")?;
        }
        if let Some((banks, xsave)) = &opts.processor_features {
            p.set_property(sys::property::PROCESSOR_FEATURES_BANKS, banks).context("processor features of the CPU model")?;
            p.set_property(sys::property::PROCESSOR_XSAVE_FEATURES, xsave).context("XSAVE features of the CPU model")?;
        }
        if opts.nested {
            p.set_property(sys::property::NESTED_VIRTUALIZATION, &1i32).context("nested virtualization")?;
        }
        if !opts.cpuid_exit_leaves.is_empty() {
            // SAFETY: slice of u32 leaves as documented for CpuidExitList.
            let hr = unsafe {
                (api.set_partition_property)(
                    p.handle,
                    sys::property::CPUID_EXIT_LIST,
                    opts.cpuid_exit_leaves.as_ptr() as *const c_void,
                    (opts.cpuid_exit_leaves.len() * 4) as u32,
                )
            };
            check(hr, "WHvSetPartitionProperty(CpuidExitList)")?;
        }
        // SAFETY: handle is valid.
        check(unsafe { (api.setup_partition)(p.handle) }, "WHvSetupPartition")?;
        Ok(p)
    }

    pub fn set_property<T>(&self, code: u32, value: &T) -> Result<()> {
        // SAFETY: value points to size_of::<T>() readable bytes.
        let hr = unsafe {
            (self.api.set_partition_property)(
                self.handle,
                code,
                value as *const T as *const c_void,
                std::mem::size_of::<T>() as u32,
            )
        };
        check(hr, &format!("WHvSetPartitionProperty({code:#x})"))
    }

    pub fn get_property<T: Default>(&self, code: u32) -> Result<T> {
        let mut value = T::default();
        let mut written = 0u32;
        // SAFETY: value has size_of::<T>() writable bytes.
        let hr = unsafe {
            (self.api.get_partition_property)(
                self.handle,
                code,
                &mut value as *mut T as *mut c_void,
                std::mem::size_of::<T>() as u32,
                &mut written,
            )
        };
        check(hr, &format!("WHvGetPartitionProperty({code:#x})"))?;
        Ok(value)
    }

    /// Sets the guest's reference time (100 ns units, Hyper-V clock); the
    /// partition time is suspended meanwhile where the host can do that.
    pub fn set_reference_time(&self, time: u64) -> Result<()> {
        let suspended = self.suspend_time();
        let result = self.set_property(sys::property::REFERENCE_TIME, &time);
        if suspended {
            self.resume_time();
        }
        result
    }

    /// Stops the guest's TSCs and reference time (no vCPU is running) until
    /// [`Partition::resume_time`] or the next [`Partition::run`]. False on
    /// hosts without the function; the clocks then just run on.
    pub fn suspend_time(&self) -> bool {
        match self.api.suspend_partition_time {
            // SAFETY: handle is valid.
            Some(suspend) => (unsafe { suspend(self.handle) }) >= 0,
            None => false,
        }
    }

    pub fn resume_time(&self) {
        if let Some(resume) = self.api.resume_partition_time {
            // SAFETY: handle is valid; running a vCPU resumes the time anyway.
            unsafe { resume(self.handle) };
        }
    }

    /// Maps host memory into the guest.
    ///
    /// # Safety
    /// `host` must point to `size` bytes that stay valid until the range is
    /// unmapped or the partition is dropped.
    pub unsafe fn map_range(&self, host: *mut u8, gpa: u64, size: u64, flags: u32) -> Result<()> {
        let hr = (self.api.map_gpa_range)(self.handle, host as _, gpa, size, flags);
        check(hr, &format!("WHvMapGpaRange({gpa:#x}, {size:#x})"))
    }

    pub fn unmap_range(&self, gpa: u64, size: u64) -> Result<()> {
        // SAFETY: handle is valid.
        let hr = unsafe { (self.api.unmap_gpa_range)(self.handle, gpa, size) };
        check(hr, &format!("WHvUnmapGpaRange({gpa:#x}, {size:#x})"))
    }

    /// Fetches and clears the dirty bits (one per 4 KiB page) of a range
    /// mapped with [`sys::map_flags::TRACK_DIRTY_PAGES`].
    pub fn query_dirty(&self, gpa: u64, size: u64, bitmap: &mut [u64]) -> Result<()> {
        let query = self.api.query_gpa_range_dirty_bitmap.context("WHvQueryGpaRangeDirtyBitmap is missing")?;
        assert!(bitmap.len() as u64 * 64 * 4096 >= size);
        // SAFETY: bitmap has room for one bit per page of the range.
        let hr = unsafe { query(self.handle, gpa, size, bitmap.as_mut_ptr(), (bitmap.len() * 8) as u32) };
        check(hr, &format!("WHvQueryGpaRangeDirtyBitmap({gpa:#x}, {size:#x})"))
    }

    pub fn map_memory(&self, mem: &GuestMemory) -> Result<()> {
        for (gpa, size, host) in mem.regions() {
            // SAFETY: host range is a live VirtualAlloc allocation of `size` bytes
            // that outlives the partition (owned by the Vm next to it).
            let hr = unsafe {
                (self.api.map_gpa_range)(self.handle, host as _, gpa, size, sys::map_flags::RWX)
            };
            check(hr, &format!("WHvMapGpaRange({gpa:#x})"))?;
        }
        Ok(())
    }

    pub fn create_vcpu(&self, index: u32) -> Result<()> {
        // SAFETY: handle is valid.
        check(
            unsafe { (self.api.create_virtual_processor)(self.handle, index, 0) },
            "WHvCreateVirtualProcessor",
        )
    }

    /// What CPUID returns to a vCPU (the hypervisor's result, without the
    /// changes a CPUID exit makes).
    pub fn cpuid_output(&self, vp: u32, leaf: u32, subleaf: u32) -> Result<[u32; 4]> {
        let f = self.api.get_virtual_processor_cpuid_output.context("WHvGetVirtualProcessorCpuidOutput is missing (Windows too old?)")?;
        let mut out = [0u32; 4];
        // SAFETY: handle is valid, out has room for WHV_CPUID_OUTPUT.
        check(unsafe { f(self.handle, vp, leaf, subleaf, &mut out) }, "WHvGetVirtualProcessorCpuidOutput")?;
        Ok(out)
    }

    pub fn run(&self, vp: u32, exit: &mut RunVpExitContext) -> Result<()> {
        // SAFETY: exit is a correctly sized WHV_RUN_VP_EXIT_CONTEXT.
        let hr = unsafe {
            (self.api.run_virtual_processor)(
                self.handle,
                vp,
                exit as *mut _ as *mut c_void,
                std::mem::size_of::<RunVpExitContext>() as u32,
            )
        };
        check(hr, "WHvRunVirtualProcessor")
    }

    pub fn cancel_run(&self, vp: u32) {
        // SAFETY: handle is valid; failure is harmless.
        unsafe { (self.api.cancel_run_virtual_processor)(self.handle, vp, 0) };
    }

    pub fn get_registers(&self, vp: u32, names: &[u32], values: &mut [RegisterValue]) -> Result<()> {
        assert_eq!(names.len(), values.len());
        // SAFETY: both slices have `names.len()` elements.
        let hr = unsafe {
            (self.api.get_virtual_processor_registers)(
                self.handle,
                vp,
                names.as_ptr(),
                names.len() as u32,
                values.as_mut_ptr(),
            )
        };
        check(hr, "WHvGetVirtualProcessorRegisters")
    }

    pub fn set_registers(&self, vp: u32, names: &[u32], values: &[RegisterValue]) -> Result<()> {
        assert_eq!(names.len(), values.len());
        // SAFETY: both slices have `names.len()` elements.
        let hr = unsafe {
            (self.api.set_virtual_processor_registers)(
                self.handle,
                vp,
                names.as_ptr(),
                names.len() as u32,
                values.as_ptr(),
            )
        };
        check(hr, "WHvSetVirtualProcessorRegisters")
    }

    pub fn get_register(&self, vp: u32, name: u32) -> Result<RegisterValue> {
        let mut v = [RegisterValue::default()];
        self.get_registers(vp, &[name], &mut v)?;
        Ok(v[0])
    }

    pub fn set_register(&self, vp: u32, name: u32, value: RegisterValue) -> Result<()> {
        self.set_registers(vp, &[name], &[value])
    }

    /// Delivers an interrupt through the emulated local APIC.
    /// `kind` is a `WHV_INTERRUPT_TYPE` (0 fixed, 1 lowest priority, 4 NMI).
    pub fn request_interrupt_ex(
        &self,
        kind: u64,
        logical: bool,
        level: bool,
        destination: u32,
        vector: u8,
    ) -> Result<()> {
        let ctrl = InterruptControl {
            control: kind | (logical as u64) << 8 | (level as u64) << 12,
            destination,
            vector: vector as u32,
        };
        // SAFETY: ctrl is a valid WHV_INTERRUPT_CONTROL.
        let hr = unsafe {
            (self.api.request_interrupt)(
                self.handle,
                &ctrl,
                std::mem::size_of::<InterruptControl>() as u32,
            )
        };
        check(hr, "WHvRequestInterrupt")
    }

    /// Translates a guest virtual address; returns `(result_code, gpa)`.
    pub fn translate_gva(&self, vp: u32, gva: u64, flags: u32) -> Result<(u32, u64)> {
        let mut result = sys::TranslateGvaResult::default();
        let mut gpa = 0u64;
        // SAFETY: out pointers are valid.
        let hr = unsafe {
            (self.api.translate_gva)(self.handle, vp, gva, flags, &mut result, &mut gpa)
        };
        check(hr, "WHvTranslateGva")?;
        Ok((result.result_code, gpa))
    }

    /// Opaque processor state (local APIC, XSAVE area) for snapshots.
    pub fn get_state(&self, vp: u32, kind: u32) -> Result<Vec<u8>> {
        let get = self.api.get_virtual_processor_state.context("WHvGetVirtualProcessorState is missing (Windows 10 2004 or later needed)")?;
        let mut buf = vec![0u8; 4096];
        loop {
            let mut written = 0u32;
            // SAFETY: buf has buf.len() writable bytes.
            let hr = unsafe { get(self.handle, vp, kind, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut written) };
            if hr == sys::WHV_E_INSUFFICIENT_BUFFER && buf.len() < 1 << 20 {
                let len = (written as usize).max(buf.len() * 2);
                buf.resize(len, 0);
                continue;
            }
            check(hr, &format!("WHvGetVirtualProcessorState({kind:#x})"))?;
            buf.truncate(written as usize);
            return Ok(buf);
        }
    }

    pub fn set_state(&self, vp: u32, kind: u32, data: &[u8]) -> Result<()> {
        let set = self.api.set_virtual_processor_state.context("WHvSetVirtualProcessorState is missing (Windows 10 2004 or later needed)")?;
        // SAFETY: data is a valid buffer of data.len() bytes.
        let hr = unsafe { set(self.handle, vp, kind, data.as_ptr() as *const c_void, data.len() as u32) };
        check(hr, &format!("WHvSetVirtualProcessorState({kind:#x})"))
    }

    pub fn api(&self) -> &'static Api {
        self.api
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        // SAFETY: handle is valid and dropped exactly once; deleting the
        // partition also deletes its virtual processors.
        unsafe { (self.api.delete_partition)(self.handle) };
    }
}
