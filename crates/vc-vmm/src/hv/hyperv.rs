//! Hyper-V enlightenments: the paravirtual interfaces of the Hyper-V Top
//! Level Functional Specification (TLFS) that Windows (and Linux) guests use
//! when they find "Microsoft Hv" at CPUID 0x4000_0000 – reference TSC page,
//! synthetic timers, SynIC, APIC assist, PV spinlocks, TLB flush and IPI
//! hypercalls.
//!
//! The VMM does not implement any of them itself: WHPX hands them to the
//! Windows hypervisor (synthetic processor features), KVM implements them in
//! the kernel. This module holds what both backends share: the CPUID bits,
//! the synthetic MSRs, and [`HvFeatures`], the summary for probes and logs.
//!
//! CPUID 0x4000_00xx: with enlightenments on, the range belongs to Hyper-V;
//! the VMware-compatible signature and timing leaf that the VMM shows
//! otherwise move to 0x4000_0100/0x4000_0110 (see [`VMWARE_ALT_BASE`]).

/// CPUID leaves of the Hyper-V interface.
pub const LEAF_VENDOR: u32 = 0x4000_0000;
pub const LEAF_INTERFACE: u32 = 0x4000_0001;
pub const LEAF_VERSION: u32 = 0x4000_0002;
pub const LEAF_FEATURES: u32 = 0x4000_0003;
pub const LEAF_RECOMMENDATIONS: u32 = 0x4000_0004;
pub const LEAF_LIMITS: u32 = 0x4000_0005;
pub const LEAF_HW_FEATURES: u32 = 0x4000_0006;
/// Highest leaf the VMM shows (nested virtualization leaves stay hidden).
pub const LEAF_MAX: u32 = LEAF_HW_FEATURES;

/// Where the VMware-compatible signature goes while Hyper-V owns
/// 0x4000_0000 (the guest tools look there too). Hypervisors use 0x100
/// steps for a second interface, as KVM does next to Hyper-V.
pub const VMWARE_ALT_BASE: u32 = 0x4000_0100;

/// "Hv#1" in EAX of [`LEAF_INTERFACE`].
pub const INTERFACE_HV1: u32 = 0x3123_7648;

/// [`LEAF_FEATURES`] EAX: partition privileges (synthetic MSRs).
pub mod privilege {
    pub const VP_RUNTIME: u32 = 1 << 0;
    pub const TIME_REF_COUNT: u32 = 1 << 1;
    pub const SYNIC: u32 = 1 << 2;
    pub const SYNTIMER: u32 = 1 << 3;
    /// HV_X64_MSR_EOI/ICR/TPR and the VP assist page.
    pub const APIC_ACCESS: u32 = 1 << 4;
    pub const HYPERCALL: u32 = 1 << 5;
    pub const VP_INDEX: u32 = 1 << 6;
    pub const RESET: u32 = 1 << 7;
    pub const REFERENCE_TSC: u32 = 1 << 9;
    pub const GUEST_IDLE: u32 = 1 << 10;
    pub const FREQUENCY_MSRS: u32 = 1 << 11;
    pub const REENLIGHTENMENT: u32 = 1 << 13;
    /// HV_X64_MSR_TSC_INVARIANT_CONTROL: the guest may show itself the
    /// invariant TSC bit (Linux then keeps the TSC as reliable).
    pub const TSC_INVARIANT: u32 = 1 << 15;
}

/// [`LEAF_FEATURES`] EDX: miscellaneous features.
pub mod misc {
    pub const FREQUENCY_MSRS_AVAILABLE: u32 = 1 << 8;
    pub const STIMER_DIRECT_MODE: u32 = 1 << 19;
}

/// [`LEAF_RECOMMENDATIONS`] EAX.
pub mod recommend {
    pub const LOCAL_TLB_FLUSH: u32 = 1 << 1;
    pub const REMOTE_TLB_FLUSH: u32 = 1 << 2;
    /// Use the APIC MSRs (and so the VP assist page's EOI avoidance).
    pub const APIC_ACCESS: u32 = 1 << 3;
    pub const RELAXED_TIMING: u32 = 1 << 5;
    pub const DEPRECATING_AEOI: u32 = 1 << 9;
    pub const CLUSTER_IPI: u32 = 1 << 10;
    pub const EX_PROCESSOR_MASKS: u32 = 1 << 11;
    pub const ENLIGHTENED_VMCS: u32 = 1 << 14;
}

/// Spinlock retries before the guest notifies the hypervisor
/// (HvCallNotifyLongSpinWait); all ones means never.
pub const SPIN_NEVER: u32 = 0xFFFF_FFFF;
/// The value the Hyper-V documentation and QEMU users settle on.
pub const SPIN_RETRIES: u32 = 0x1FFF;

/// Privileges the VMM asks for (no reset, idle, debug or reenlightenment MSRs).
pub const WANTED_PRIVILEGES: u32 = privilege::VP_RUNTIME
    | privilege::TIME_REF_COUNT
    | privilege::SYNIC
    | privilege::SYNTIMER
    | privilege::APIC_ACCESS
    | privilege::HYPERCALL
    | privilege::VP_INDEX
    | privilege::REFERENCE_TSC
    | privilege::FREQUENCY_MSRS
    | privilege::TSC_INVARIANT;

pub const WANTED_MISC: u32 = misc::FREQUENCY_MSRS_AVAILABLE | misc::STIMER_DIRECT_MODE;

pub const WANTED_RECOMMENDATIONS: u32 = recommend::REMOTE_TLB_FLUSH
    | recommend::APIC_ACCESS
    | recommend::RELAXED_TIMING
    | recommend::DEPRECATING_AEOI
    | recommend::CLUSTER_IPI
    | recommend::EX_PROCESSOR_MASKS;

/// Synthetic MSRs.
pub mod msr {
    pub const GUEST_OS_ID: u32 = 0x4000_0000;
    pub const HYPERCALL: u32 = 0x4000_0001;
    pub const VP_INDEX: u32 = 0x4000_0002;
    pub const VP_RUNTIME: u32 = 0x4000_0010;
    pub const TIME_REF_COUNT: u32 = 0x4000_0020;
    pub const REFERENCE_TSC: u32 = 0x4000_0021;
    pub const VP_ASSIST_PAGE: u32 = 0x4000_0073;
    pub const SCONTROL: u32 = 0x4000_0080;
    pub const SIEFP: u32 = 0x4000_0082;
    pub const SIMP: u32 = 0x4000_0083;
    pub const SINT0: u32 = 0x4000_0090;
    pub const STIMER0_CONFIG: u32 = 0x4000_00B0;
    pub const TSC_INVARIANT_CONTROL: u32 = 0x4000_0118;
}

/// The synthetic MSRs that make up a vCPU's Hyper-V state, in the order a
/// restore has to write them: the guest OS ID before the hypercall page
/// (which stays off without one), the SynIC control and pages before the
/// SINTs, every timer's configuration before its count.
pub fn saved_msrs() -> impl Iterator<Item = u32> {
    [msr::GUEST_OS_ID, msr::HYPERCALL, msr::VP_INDEX, msr::VP_RUNTIME, msr::REFERENCE_TSC, msr::VP_ASSIST_PAGE]
        .into_iter()
        .chain([msr::SCONTROL, msr::SIEFP, msr::SIMP])
        .chain(msr::SINT0..msr::SINT0 + 16)
        .chain(msr::STIMER0_CONFIG..msr::STIMER0_CONFIG + 8)
        .chain([msr::TSC_INVARIANT_CONTROL])
}

fn sig(s: &[u8; 12]) -> [u32; 3] {
    std::array::from_fn(|i| u32::from_le_bytes([s[4 * i], s[4 * i + 1], s[4 * i + 2], s[4 * i + 3]]))
}

/// The Hyper-V leaves a guest gets, from what the host's hypervisor
/// supports (`host`: its leaf, `None` if it has none): only the features
/// the VMM wants and the host offers, "Microsoft Hv" as vendor (Linux checks
/// it), no nested virtualization.
pub fn guest_leaves(host: impl Fn(u32) -> Option<[u32; 4]>) -> Vec<(u32, [u32; 4])> {
    let [b, c, d] = sig(b"Microsoft Hv");
    let features = host(LEAF_FEATURES).unwrap_or_default();
    let rec = host(LEAF_RECOMMENDATIONS).unwrap_or_default();
    let spin = if rec[1] != 0 && rec[1] != SPIN_NEVER { SPIN_RETRIES } else { SPIN_NEVER };
    vec![
        (LEAF_VENDOR, [LEAF_MAX, b, c, d]),
        (LEAF_INTERFACE, [INTERFACE_HV1, 0, 0, 0]),
        // Build 14393, version 10.0 (what QEMU reports as well).
        (LEAF_VERSION, [0x3839, 0x000A_0000, 0, 0]),
        (LEAF_FEATURES, [features[0] & WANTED_PRIVILEGES, 0, 0, features[3] & WANTED_MISC]),
        (LEAF_RECOMMENDATIONS, [rec[0] & WANTED_RECOMMENDATIONS, spin, 0, 0]),
        (LEAF_LIMITS, host(LEAF_LIMITS).unwrap_or_default()),
        (LEAF_HW_FEATURES, host(LEAF_HW_FEATURES).unwrap_or_default()),
    ]
}

/// Which enlightenments a host offers (or a VM got), for probes and logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HvFeatures {
    pub reference_tsc: bool,
    pub synic: bool,
    pub synthetic_timers: bool,
    /// Timers deliver an APIC vector directly instead of a SynIC message.
    pub direct_timers: bool,
    /// APIC MSRs and the VP assist page (EOI avoidance).
    pub apic_assist: bool,
    pub frequency_msrs: bool,
    pub invariant_tsc: bool,
    pub relaxed_timing: bool,
    pub spinlocks: bool,
    pub tlb_flush: bool,
    pub ipi: bool,
}

impl HvFeatures {
    /// Reads the features from the Hyper-V leaves 0x4000_0003/4.
    pub fn from_leaves(features: [u32; 4], rec: [u32; 4]) -> HvFeatures {
        let eax = features[0];
        HvFeatures {
            reference_tsc: eax & privilege::REFERENCE_TSC != 0,
            synic: eax & privilege::SYNIC != 0,
            synthetic_timers: eax & privilege::SYNTIMER != 0 && eax & privilege::SYNIC != 0,
            direct_timers: eax & privilege::SYNTIMER != 0 && features[3] & misc::STIMER_DIRECT_MODE != 0,
            apic_assist: eax & privilege::APIC_ACCESS != 0,
            frequency_msrs: eax & privilege::FREQUENCY_MSRS != 0 && features[3] & misc::FREQUENCY_MSRS_AVAILABLE != 0,
            invariant_tsc: eax & privilege::TSC_INVARIANT != 0,
            relaxed_timing: rec[0] & recommend::RELAXED_TIMING != 0,
            spinlocks: rec[1] != 0 && rec[1] != SPIN_NEVER,
            tlb_flush: rec[0] & recommend::REMOTE_TLB_FLUSH != 0,
            ipi: rec[0] & recommend::CLUSTER_IPI != 0 && eax & privilege::VP_INDEX != 0,
        }
    }

    /// Something the guest can use (the bare signature is not worth it).
    pub fn available(&self) -> bool {
        self.reference_tsc || self.synthetic_timers || self.apic_assist
    }

    /// Short list for the UI, e.g. "reference TSC page, synthetic timers (direct mode), …".
    pub fn summary(&self) -> String {
        let names = [
            (self.reference_tsc, "reference TSC page"),
            (self.synthetic_timers && self.direct_timers, "synthetic timers (direct mode)"),
            (self.synthetic_timers && !self.direct_timers, "synthetic timers"),
            (self.synic, "SynIC"),
            (self.apic_assist, "APIC assist"),
            (self.frequency_msrs, "frequency MSRs"),
            (self.invariant_tsc, "invariant TSC"),
            (self.relaxed_timing, "relaxed timing"),
            (self.spinlocks, "PV spinlocks"),
            (self.tlb_flush, "PV TLB flush"),
            (self.ipi, "PV IPI"),
        ];
        let on: Vec<&str> = names.iter().filter(|n| n.0).map(|n| n.1).collect();
        if on.is_empty() {
            "none".into()
        } else {
            on.join(", ")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_leaves_keep_only_wanted_host_features() {
        // Roughly what KVM_GET_SUPPORTED_HV_CPUID reports on a recent kernel.
        let host = |leaf: u32| match leaf {
            LEAF_FEATURES => Some([0xBFFF, 0x0B3_0FFF, 0x2, 0x1B_BDB2]),
            LEAF_RECOMMENDATIONS => Some([0x0000_0E2E | recommend::ENLIGHTENED_VMCS, 0xFFF, 0, 0]),
            LEAF_LIMITS => Some([1024, 0, 0, 0]),
            LEAF_HW_FEATURES => Some([0xA, 0, 0, 0]),
            _ => None,
        };
        let leaves = guest_leaves(host);
        let get = |l: u32| leaves.iter().find(|e| e.0 == l).unwrap().1;
        assert_eq!(get(LEAF_VENDOR), [LEAF_MAX, 0x7263_694D, 0x666F_736F, 0x7648_2074]);
        assert_eq!(get(LEAF_INTERFACE)[0], INTERFACE_HV1);
        let f = get(LEAF_FEATURES);
        assert_eq!(f[0], WANTED_PRIVILEGES);
        assert_eq!(f[0] & privilege::RESET, 0);
        assert_eq!(f[1], 0, "no partition creation or VMBus privileges");
        assert_eq!(f[3], misc::FREQUENCY_MSRS_AVAILABLE | misc::STIMER_DIRECT_MODE);
        let r = get(LEAF_RECOMMENDATIONS);
        assert_eq!(r[0] & recommend::ENLIGHTENED_VMCS, 0);
        assert_ne!(r[0] & recommend::RELAXED_TIMING, 0);
        assert_eq!(r[1], SPIN_RETRIES);
        assert_eq!(get(LEAF_LIMITS)[0], 1024);
        assert!(leaves.iter().all(|e| e.0 <= LEAF_MAX));

        let all = HvFeatures::from_leaves(f, r);
        assert!(all.available());
        assert_eq!(
            all.summary(),
            "reference TSC page, synthetic timers (direct mode), SynIC, APIC assist, frequency MSRs, invariant TSC, \
             relaxed timing, PV spinlocks, PV TLB flush, PV IPI"
        );
    }

    #[test]
    fn a_host_without_hyperv_offers_nothing() {
        let leaves = guest_leaves(|_| None);
        let get = |l: u32| leaves.iter().find(|e| e.0 == l).unwrap().1;
        let f = HvFeatures::from_leaves(get(LEAF_FEATURES), get(LEAF_RECOMMENDATIONS));
        assert!(!f.available());
        assert!(!f.spinlocks, "spinlock notifications need host support");
        assert_eq!(HvFeatures::default().summary(), "none");
    }

    #[test]
    fn saved_msrs_restore_in_dependency_order() {
        let list: Vec<u32> = saved_msrs().collect();
        let pos = |m: u32| list.iter().position(|&x| x == m).unwrap();
        assert!(pos(msr::GUEST_OS_ID) < pos(msr::HYPERCALL));
        assert!(pos(msr::SCONTROL) < pos(msr::SINT0));
        assert!(pos(msr::SIMP) < pos(msr::STIMER0_CONFIG));
        assert_eq!(pos(msr::STIMER0_CONFIG) + 1, pos(msr::STIMER0_CONFIG + 1), "config, then count");
        assert_eq!(list.len(), 6 + 3 + 16 + 8 + 1);
        assert!(!list.contains(&msr::TIME_REF_COUNT), "read-only, follows the VM clock");
    }
}
