//! CPU models ([`CpuModel`]): the CPUID feature set a guest sees.
//!
//! `host` passes on what the hypervisor offers. The baseline models are
//! allowlists: the features of an x86-64 psABI microarchitecture level
//! (plus a few that every processor of that generation has, see the
//! tables), the bits that describe the virtual platform rather than the
//! instruction set (hypervisor, x2APIC, TSC deadline, speculation
//! controls), and nothing else. Every listed feature is required: a host
//! without one refuses the model. Masking only ever clears bits, so a guest
//! never sees a feature the host lacks.
//!
//! Masked are leaf 1 ECX/EDX, leaf 7 subleaf 0 EBX/ECX/EDX and subleaf 1,
//! leaf 0xD (XSAVE components; [`xsave_max_size`] recomputes the size) and
//! leaf 0x8000_0001 ECX/EDX. Vendor, family/model/stepping, caches and
//! topology stay the host's. The backends also keep the guest from turning
//! on masked features behind CPUID's back: WHPX through the partition's
//! processor features, KVM because `KVM_SET_CPUID2` limits XCR0 and CR4.
//!
//! Nested virtualization is a setting of its own, orthogonal to the models:
//! VT-x and AMD-V are hidden by every model (`host` included) and shown by
//! every model once the VM asks for them ([`apply_nested`]). What the nested
//! hypervisor can use beyond CPUID (the VMX capability MSRs) is the host's
//! and part of the fingerprint.
//!
//! Saved states carry a [`CpuFingerprint`] of the exposed feature set; a
//! state restores on any host of the same vendor whose feature set for the
//! model contains it ([`compatible`]).

use serde::{Deserialize, Serialize};

pub use vc_core::config::CpuModel;

pub const EAX: usize = 0;
pub const EBX: usize = 1;
pub const ECX: usize = 2;
pub const EDX: usize = 3;
const REG_NAMES: [&str; 4] = ["EAX", "EBX", "ECX", "EDX"];

pub const EXT_FEATURES: u32 = 0x8000_0001;
/// AMD's SVM revision and features.
pub const SVM_FEATURES: u32 = 0x8000_000A;
/// VT-x: leaf 1 ECX bit 5.
pub const VMX_BIT: u32 = 1 << 5;
/// AMD-V: leaf 0x8000_0001 ECX bit 2.
pub const SVM_BIT: u32 = 1 << 2;

/// One CPUID feature bit (names as in Linux's `/proc/cpuinfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    pub leaf: u32,
    pub subleaf: u32,
    pub reg: usize,
    pub bit: u32,
}

const fn f(name: &'static str, leaf: u32, subleaf: u32, reg: usize, bit: u32) -> Feature {
    Feature { name, leaf, subleaf, reg, bit }
}

/// x86-64 baseline (psABI level 1) and the system features every x86-64
/// processor has.
const BASELINE: &[Feature] = &[
    f("fpu", 1, 0, EDX, 0),
    f("vme", 1, 0, EDX, 1),
    f("de", 1, 0, EDX, 2),
    f("pse", 1, 0, EDX, 3),
    f("tsc", 1, 0, EDX, 4),
    f("msr", 1, 0, EDX, 5),
    f("pae", 1, 0, EDX, 6),
    f("mce", 1, 0, EDX, 7),
    f("cx8", 1, 0, EDX, 8),
    f("apic", 1, 0, EDX, 9),
    f("sep", 1, 0, EDX, 11),
    f("mtrr", 1, 0, EDX, 12),
    f("pge", 1, 0, EDX, 13),
    f("mca", 1, 0, EDX, 14),
    f("cmov", 1, 0, EDX, 15),
    f("pat", 1, 0, EDX, 16),
    f("pse36", 1, 0, EDX, 17),
    f("clflush", 1, 0, EDX, 19),
    f("mmx", 1, 0, EDX, 23),
    f("fxsr", 1, 0, EDX, 24),
    f("sse", 1, 0, EDX, 25),
    f("sse2", 1, 0, EDX, 26),
    f("syscall", EXT_FEATURES, 0, EDX, 11),
    f("nx", EXT_FEATURES, 0, EDX, 20),
    f("lm", EXT_FEATURES, 0, EDX, 29),
];

/// x86-64-v2 (Nehalem / Bulldozer class).
const V2: &[Feature] = &[
    f("pni", 1, 0, ECX, 0),
    f("ssse3", 1, 0, ECX, 9),
    f("cx16", 1, 0, ECX, 13),
    f("sse4_1", 1, 0, ECX, 19),
    f("sse4_2", 1, 0, ECX, 20),
    f("popcnt", 1, 0, ECX, 23),
    f("lahf_lm", EXT_FEATURES, 0, ECX, 0),
];

/// x86-64-v3 (Haswell / Zen class).
const V3: &[Feature] = &[
    f("fma", 1, 0, ECX, 12),
    f("movbe", 1, 0, ECX, 22),
    f("xsave", 1, 0, ECX, 26),
    f("avx", 1, 0, ECX, 28),
    f("f16c", 1, 0, ECX, 29),
    f("bmi1", 7, 0, EBX, 3),
    f("avx2", 7, 0, EBX, 5),
    f("bmi2", 7, 0, EBX, 8),
    f("abm", EXT_FEATURES, 0, ECX, 5),
];

/// Not part of level 3, but in every Haswell and Zen and too valuable to
/// hide (crypto, random numbers, FS/GS base, SMEP, 1 GiB pages).
const V3_EXTRA: &[Feature] = &[
    f("pclmulqdq", 1, 0, ECX, 1),
    f("aes", 1, 0, ECX, 25),
    f("rdrand", 1, 0, ECX, 30),
    f("fsgsbase", 7, 0, EBX, 0),
    f("smep", 7, 0, EBX, 7),
    f("pdpe1gb", EXT_FEATURES, 0, EDX, 26),
    f("rdtscp", EXT_FEATURES, 0, EDX, 27),
    f("xsaveopt", 0xD, 1, EAX, 0),
];

/// x86-64-v4 (Skylake-SP / Zen 4 class).
const V4: &[Feature] = &[
    f("avx512f", 7, 0, EBX, 16),
    f("avx512dq", 7, 0, EBX, 17),
    f("avx512cd", 7, 0, EBX, 28),
    f("avx512bw", 7, 0, EBX, 30),
    f("avx512vl", 7, 0, EBX, 31),
];

/// In every Skylake-SP and Zen 4 besides level 4.
const V4_EXTRA: &[Feature] = &[
    f("rdseed", 7, 0, EBX, 18),
    f("adx", 7, 0, EBX, 19),
    f("smap", 7, 0, EBX, 20),
    f("clflushopt", 7, 0, EBX, 23),
    f("clwb", 7, 0, EBX, 24),
];

/// More names for messages about features of `host` states.
const OTHER_NAMES: &[Feature] = &[
    f("vmx", 1, 0, ECX, 5),
    f("pcid", 1, 0, ECX, 17),
    f("x2apic", 1, 0, ECX, 21),
    f("tsc_deadline_timer", 1, 0, ECX, 24),
    f("hypervisor", 1, 0, ECX, 31),
    f("ht", 1, 0, EDX, 28),
    f("hle", 7, 0, EBX, 4),
    f("erms", 7, 0, EBX, 9),
    f("invpcid", 7, 0, EBX, 10),
    f("rtm", 7, 0, EBX, 11),
    f("mpx", 7, 0, EBX, 14),
    f("avx512ifma", 7, 0, EBX, 21),
    f("sha_ni", 7, 0, EBX, 29),
    f("avx512vbmi", 7, 0, ECX, 1),
    f("umip", 7, 0, ECX, 2),
    f("pku", 7, 0, ECX, 3),
    f("avx512_vbmi2", 7, 0, ECX, 6),
    f("gfni", 7, 0, ECX, 8),
    f("vaes", 7, 0, ECX, 9),
    f("vpclmulqdq", 7, 0, ECX, 10),
    f("avx512_vnni", 7, 0, ECX, 11),
    f("avx512_bitalg", 7, 0, ECX, 12),
    f("avx512_vpopcntdq", 7, 0, ECX, 14),
    f("la57", 7, 0, ECX, 16),
    f("rdpid", 7, 0, ECX, 22),
    f("movdiri", 7, 0, ECX, 27),
    f("movdir64b", 7, 0, ECX, 28),
    f("fsrm", 7, 0, EDX, 4),
    f("md_clear", 7, 0, EDX, 10),
    f("serialize", 7, 0, EDX, 14),
    f("amx_bf16", 7, 0, EDX, 22),
    f("avx512_fp16", 7, 0, EDX, 23),
    f("amx_tile", 7, 0, EDX, 24),
    f("amx_int8", 7, 0, EDX, 25),
    f("spec_ctrl", 7, 0, EDX, 26),
    f("intel_stibp", 7, 0, EDX, 27),
    f("flush_l1d", 7, 0, EDX, 28),
    f("arch_capabilities", 7, 0, EDX, 29),
    f("ssbd", 7, 0, EDX, 31),
    f("avx_vnni", 7, 1, EAX, 4),
    f("avx512_bf16", 7, 1, EAX, 5),
    f("xsavec", 0xD, 1, EAX, 1),
    f("xgetbv1", 0xD, 1, EAX, 2),
    f("xsaves", 0xD, 1, EAX, 3),
    f("xfd", 0xD, 1, EAX, 4),
    f("svm", EXT_FEATURES, 0, ECX, 2),
    f("sse4a", EXT_FEATURES, 0, ECX, 6),
    f("3dnowprefetch", EXT_FEATURES, 0, ECX, 8),
    f("xop", EXT_FEATURES, 0, ECX, 11),
    f("fma4", EXT_FEATURES, 0, ECX, 16),
];

/// Bits a baseline model passes on without requiring them: the virtual
/// platform (x2APIC follows the backend's local APIC, TSC deadline timer,
/// hypervisor present, HTT follows the vCPU count), the speculation
/// controls and mitigation hints guests need for their security, and the
/// AMD copies of leaf 1 EDX in 0x8000_0001 EDX.
const PASSTHROUGH: &[(u32, u32, usize, u32)] = &[
    (1, 0, ECX, 1 << 21 | 1 << 24 | 1 << 31),
    (1, 0, EDX, 1 << 28),
    (7, 0, EDX, 1 << 10 | 1 << 26 | 1 << 27 | 1 << 28 | 1 << 29 | 1 << 31),
    (EXT_FEATURES, 0, EDX, 0x0183_F3FF),
];

/// OSXSAVE (leaf 1 ECX 27) mirrors CR4.OSXSAVE; allowed with XSAVE.
const OSXSAVE: u32 = 1 << 27;
/// OSPKE (leaf 7 ECX 4) mirrors CR4.PKE.
const OSPKE: u32 = 1 << 4;

/// XCR0 components x87, SSE, AVX.
const XCR0_AVX: u64 = 0x7;
/// Plus the AVX-512 opmask, ZMM_Hi256 and Hi16_ZMM components.
const XCR0_AVX512: u64 = XCR0_AVX | 0xE0;
/// Size of the legacy region and the XSAVE header.
const XSAVE_LEGACY_SIZE: u32 = 512 + 64;

/// The feature tables of a model (`host`: none).
fn tables(model: CpuModel) -> &'static [&'static [Feature]] {
    match model {
        CpuModel::Host => &[],
        CpuModel::X86_64V2 => &[BASELINE, V2],
        CpuModel::X86_64V3 => &[BASELINE, V2, V3, V3_EXTRA],
        CpuModel::X86_64V4 => &[BASELINE, V2, V3, V3_EXTRA, V4, V4_EXTRA],
    }
}

/// The features a model requires of the host.
pub fn required(model: CpuModel) -> impl Iterator<Item = &'static Feature> {
    tables(model).iter().flat_map(|t| t.iter())
}

/// XCR0 components the model allows (`host`: all).
pub fn xcr0_mask(model: CpuModel) -> u64 {
    match model {
        CpuModel::Host => u64::MAX,
        CpuModel::X86_64V2 => 0,
        CpuModel::X86_64V3 => XCR0_AVX,
        CpuModel::X86_64V4 => XCR0_AVX512,
    }
}

/// Whether a model masks this register of a leaf at all.
fn masked_reg(leaf: u32, subleaf: u32, reg: usize) -> bool {
    match (leaf, subleaf) {
        (1, _) | (EXT_FEATURES, _) => reg == ECX || reg == EDX,
        (7, 0) => reg != EAX,
        (7, 1) => true,
        _ => false,
    }
}

/// Bits a model lets through in a register: `None` where it does not mask.
pub fn allowed(model: CpuModel, leaf: u32, subleaf: u32, reg: usize) -> Option<u32> {
    // ECX is ignored by leaves without subleaves (and may hold anything).
    let subleaf = if has_subleaves(leaf) { subleaf } else { 0 };
    if model.is_host() || !masked_reg(leaf, subleaf, reg) {
        return None;
    }
    let mut mask = required(model)
        .filter(|f| f.leaf == leaf && f.subleaf == subleaf && f.reg == reg)
        .fold(0, |m, f| m | 1 << f.bit);
    mask |= PASSTHROUGH
        .iter()
        .filter(|p| p.0 == leaf && p.1 == subleaf && p.2 == reg)
        .fold(0, |m, p| m | p.3);
    if (leaf, reg) == (1, ECX) && xcr0_mask(model) != 0 {
        mask |= OSXSAVE;
    }
    Some(mask)
}

/// Whether a model lets a feature bit through (anywhere, also leaf 0xD).
pub fn allows(model: CpuModel, leaf: u32, subleaf: u32, reg: usize, bit: u32) -> bool {
    if leaf == 0xD {
        let masked = mask(model, 0xD, subleaf, [u32::MAX; 4]);
        return masked[reg] & (1 << bit) != 0;
    }
    allowed(model, leaf, subleaf, reg).is_none_or(|m| m & (1 << bit) != 0)
}

/// The CPUID result of the model for one leaf, from the host's. Leaf 0xD
/// keeps the host's sizes; [`xsave_max_size`] gives the masked one.
pub fn mask(model: CpuModel, leaf: u32, subleaf: u32, host: [u32; 4]) -> [u32; 4] {
    if model.is_host() {
        return host;
    }
    if leaf == 0xD {
        let xcr0 = xcr0_mask(model);
        return match subleaf {
            _ if xcr0 == 0 => [0; 4],
            0 => [host[EAX] & xcr0 as u32, host[EBX], host[ECX], host[EDX] & (xcr0 >> 32) as u32],
            // Only XSAVEOPT; no compacted format, no supervisor states.
            1 => [host[EAX] & 1, 0, 0, 0],
            i if i < 64 && xcr0 & (1 << i) != 0 => host,
            _ => [0; 4],
        };
    }
    std::array::from_fn(|reg| match allowed(model, leaf, subleaf, reg) {
        Some(m) => host[reg] & m,
        None => host[reg],
    })
}

/// Shows VT-x/AMD-V as the host offers it (`on`), or hides it, in the
/// result a CPU model gives for a leaf (`masked`).
pub fn apply_nested(on: bool, leaf: u32, host: [u32; 4], mut masked: [u32; 4]) -> [u32; 4] {
    let bit = match leaf {
        1 => VMX_BIT,
        EXT_FEATURES => SVM_BIT,
        SVM_FEATURES if !on => return [0; 4],
        _ => return masked,
    };
    masked[ECX] &= !bit;
    if on {
        masked[ECX] |= host[ECX] & bit;
    }
    masked
}

/// Whether a guest sees VT-x or AMD-V.
pub fn shows_nested(cpuid: impl Fn(u32, u32) -> [u32; 4]) -> bool {
    cpuid(1, 0)[ECX] & VMX_BIT != 0 || cpuid(EXT_FEATURES, 0)[ECX] & SVM_BIT != 0
}

/// VMX capability MSRs (`IA32_VMX_*`).
pub mod vmx {
    pub const BASIC: u32 = 0x480;
    pub const PINBASED_CTLS: u32 = 0x481;
    pub const ENTRY_CTLS: u32 = 0x484;
    pub const MISC: u32 = 0x485;
    pub const CR0_FIXED0: u32 = 0x486;
    pub const CR0_FIXED1: u32 = 0x487;
    pub const CR4_FIXED0: u32 = 0x488;
    pub const CR4_FIXED1: u32 = 0x489;
    pub const VMCS_ENUM: u32 = 0x48A;
    pub const PROCBASED_CTLS2: u32 = 0x48B;
    pub const EPT_VPID_CAP: u32 = 0x48C;
    pub const TRUE_PINBASED_CTLS: u32 = 0x48D;
    pub const TRUE_ENTRY_CTLS: u32 = 0x490;
    pub const VMFUNC: u32 = 0x491;

    /// What a nested hypervisor gets, e.g. `VT-x with EPT, unrestricted guest`.
    pub fn summary(procbased_ctls2: u64) -> String {
        let on = |bit: u32| procbased_ctls2 >> (32 + bit) & 1 != 0;
        let names: Vec<&str> =
            [(1, "EPT"), (5, "VPID"), (7, "unrestricted guest")].iter().filter(|f| on(f.0)).map(|f| f.1).collect();
        if names.is_empty() {
            "VT-x without EPT".into()
        } else {
            format!("VT-x with {}", names.join(", "))
        }
    }

    /// Whether a hypervisor that read `saved` from a capability MSR can go
    /// on with `now`: nothing it may rely on is gone, nothing new is forced.
    pub fn covers(msr: u32, saved: u64, now: u64) -> bool {
        let subset = |a: u64, b: u64| a & !b == 0;
        match msr {
            // Low half: controls that must be 1; high half: those that may be.
            PINBASED_CTLS..=ENTRY_CTLS | PROCBASED_CTLS2 | TRUE_PINBASED_CTLS..=TRUE_ENTRY_CTLS => {
                subset(now & 0xFFFF_FFFF, saved) && subset(saved >> 32, now >> 32)
            }
            CR0_FIXED0 | CR4_FIXED0 => subset(now, saved),
            CR0_FIXED1 | CR4_FIXED1 | EPT_VPID_CAP | VMFUNC => subset(saved, now),
            VMCS_ENUM => saved <= now,
            // VMCS revision and size, timer rate, list limits.
            _ => saved == now,
        }
    }
}

/// The largest XSAVE area (standard format) for the components in `xcr0`,
/// from their leaf 0xD subleaves (size in EAX, offset in EBX).
pub fn xsave_max_size(xcr0: u64, component: impl Fn(u32) -> [u32; 4]) -> u32 {
    (2..64)
        .filter(|i| xcr0 & (1u64 << i) != 0)
        .map(|i| {
            let c = component(i);
            c[EAX] + c[EBX]
        })
        .fold(XSAVE_LEGACY_SIZE, u32::max)
}

/// Features of the model the host (`cpuid`: what the hypervisor offers a
/// guest) does not have.
pub fn missing(model: CpuModel, cpuid: impl Fn(u32, u32) -> [u32; 4]) -> Vec<&'static str> {
    required(model).filter(|f| cpuid(f.leaf, f.subleaf)[f.reg] & (1 << f.bit) == 0).map(|f| f.name).collect()
}

/// [`missing`] as the message that refuses to start a VM.
pub fn check(model: CpuModel, cpuid: impl Fn(u32, u32) -> [u32; 4]) -> Result<(), String> {
    let missing = missing(model, cpuid);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "this host's processor lacks {} required by CPU model {} (choose an older model or host)",
            missing.join(", "),
            model.id()
        ))
    }
}

/// Leaves (and subleaves) in a [`CpuFingerprint`].
const FINGERPRINT_LEAVES: &[(u32, u32)] = &[(1, 0), (7, 0), (7, 1), (0xD, 0), (0xD, 1), (EXT_FEATURES, 0)];

/// The CPUID feature set a guest saw, as recorded in saved states:
/// vendor and feature registers (signature, sizes and bits that mirror
/// control registers left out).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuFingerprint {
    pub vendor: String,
    /// `[leaf, subleaf, eax, ebx, ecx, edx]`.
    pub leaves: Vec<[u32; 6]>,
    /// VMX capability MSRs a nested hypervisor saw (`[index, value]`); empty
    /// without nested virtualization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vmx: Vec<(u32, u64)>,
}

impl CpuFingerprint {
    /// The guest saw VT-x or AMD-V.
    pub fn nested(&self) -> bool {
        let get = |leaf, _| self.leaves.iter().find(|l| l[0] == leaf).map_or([0; 4], |l| [l[2], l[3], l[4], l[5]]);
        shows_nested(get)
    }
}

/// Vendor string of leaf 0.
pub fn vendor(leaf0: [u32; 4]) -> String {
    let bytes: Vec<u8> = [leaf0[EBX], leaf0[EDX], leaf0[ECX]].iter().flat_map(|r| r.to_le_bytes()).collect();
    String::from_utf8_lossy(&bytes).trim_end_matches('\0').to_string()
}

/// The fingerprint of what `cpuid` (the guest's view) returns.
pub fn fingerprint(cpuid: impl Fn(u32, u32) -> [u32; 4]) -> CpuFingerprint {
    let svm = (cpuid(EXT_FEATURES, 0)[ECX] & SVM_BIT != 0).then_some((SVM_FEATURES, 0));
    let leaves = FINGERPRINT_LEAVES
        .iter()
        .copied()
        .chain(svm)
        .map(|(leaf, subleaf)| {
            let mut r = cpuid(leaf, subleaf);
            match (leaf, subleaf) {
                (1, _) => {
                    r[EAX] = 0; // family/model/stepping
                    r[EBX] = 0; // APIC ID, CLFLUSH size, logical count
                    r[ECX] &= !OSXSAVE;
                }
                (7, 0) => {
                    r[EAX] = 0; // highest subleaf
                    r[ECX] &= !OSPKE;
                }
                (0xD, 0) => {
                    r[EBX] = 0; // sizes
                    r[ECX] = 0;
                }
                (0xD, 1) => r[EBX] = 0,
                (EXT_FEATURES, _) => {
                    r[EAX] = 0;
                    r[EBX] = 0;
                }
                (SVM_FEATURES, _) => {
                    r[EAX] = 0; // revision
                    r[EBX] = 0; // number of ASIDs
                }
                _ => {}
            }
            [leaf, subleaf, r[0], r[1], r[2], r[3]]
        })
        .collect();
    CpuFingerprint { vendor: vendor(cpuid(0, 0)), leaves, vmx: Vec::new() }
}

fn feature_name(leaf: u32, subleaf: u32, reg: usize, bit: u32) -> String {
    [BASELINE, V2, V3, V3_EXTRA, V4, V4_EXTRA, OTHER_NAMES]
        .iter()
        .flat_map(|t| t.iter())
        .find(|f| (f.leaf, f.subleaf, f.reg, f.bit) == (leaf, subleaf, reg, bit))
        .map_or_else(|| format!("CPUID {leaf:#x}.{subleaf} {}[{bit}]", REG_NAMES[reg]), |f| f.name.to_string())
}

/// Whether a guest that saw `saved` can continue on a host that offers
/// `now`: same vendor, and every feature bit of `saved` is in `now`
/// (XSAVE components included, as they are bits of leaf 0xD).
pub fn compatible(saved: &CpuFingerprint, now: &CpuFingerprint) -> Result<(), String> {
    if saved.vendor != now.vendor {
        return Err(format!(
            "the saved state was made on a {} processor, this host has a {} processor",
            saved.vendor, now.vendor
        ));
    }
    let mut lacking = Vec::new();
    for s in &saved.leaves {
        let n = now.leaves.iter().find(|n| n[0] == s[0] && n[1] == s[1]).copied().unwrap_or([s[0], s[1], 0, 0, 0, 0]);
        for reg in 0..4 {
            let bits = s[2 + reg] & !n[2 + reg];
            for bit in (0..32).filter(|b| bits & (1 << b) != 0) {
                lacking.push(if s[0] == 0xD && s[1] == 0 {
                    format!("XSAVE component {}", bit + 32 * (reg == EDX) as u32)
                } else {
                    feature_name(s[0], s[1], reg, bit)
                });
            }
        }
    }
    if lacking.is_empty() {
        // A nested hypervisor read these once; it may be running guests.
        for &(msr, value) in &saved.vmx {
            let Some(&(_, here)) = now.vmx.iter().find(|m| m.0 == msr) else {
                return Err(format!("this host lacks the VMX capability MSR {msr:#x} the saved state's nested hypervisor uses"));
            };
            if !vmx::covers(msr, value, here) {
                return Err(format!(
                    "this host's VT-x differs from what the saved state's nested hypervisor uses \
                     (MSR {msr:#x}: {value:#x} saved, {here:#x} here)"
                ));
            }
        }
        Ok(())
    } else {
        Err(format!("this host lacks CPU features the saved state uses: {}", lacking.join(", ")))
    }
}

/// A CPUID table as the hypervisor offers it to guests, before the VMM's
/// changes (for checks before a VM exists).
#[derive(Debug, Clone, Default)]
pub struct CpuidTable {
    /// `(leaf, subleaf, registers)`; subleaf 0 also stands for leaves
    /// without subleaves.
    pub entries: Vec<(u32, u32, [u32; 4])>,
}

impl CpuidTable {
    pub fn get(&self, leaf: u32, subleaf: u32) -> [u32; 4] {
        self.entries
            .iter()
            .find(|e| e.0 == leaf && e.1 == subleaf)
            .or_else(|| self.entries.iter().find(|e| e.0 == leaf && e.1 == 0 && !has_subleaves(leaf)))
            .map_or([0; 4], |e| e.2)
    }

    /// The models this host can run.
    pub fn supported_models(&self) -> Vec<(CpuModel, Vec<&'static str>)> {
        CpuModel::ALL.iter().map(|&m| (m, missing(m, |l, s| self.get(l, s)))).collect()
    }
}

/// Leaves whose subleaf (ECX) selects the result.
pub fn has_subleaves(leaf: u32) -> bool {
    matches!(leaf, 4 | 7 | 0xB | 0xD | 0xF | 0x10 | 0x12 | 0x14 | 0x17 | 0x18 | 0x1D | 0x1E | 0x1F | 0x24 | 0x8000_001D | 0x8000_0020 | 0x8000_0026)
}

/// The leaves a host table needs for [`CpuidTable::supported_models`].
pub const HOST_LEAVES: &[(u32, u32)] = &[
    (0, 0),
    (1, 0),
    (7, 0),
    (7, 1),
    (0xD, 0),
    (0xD, 1),
    (0xD, 2),
    (0xD, 5),
    (0xD, 6),
    (0xD, 7),
    (0x8000_0000, 0),
    (EXT_FEATURES, 0),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// A host with every feature bit set, as far as CPUID can say.
    fn everything(leaf: u32, subleaf: u32) -> [u32; 4] {
        match (leaf, subleaf) {
            (0, _) => [0xD, u32::from_le_bytes(*b"Genu"), u32::from_le_bytes(*b"ntel"), u32::from_le_bytes(*b"ineI")],
            (0xD, 0) => [0x2FF, 2696, 2696, 0],
            (0xD, 2) => [256, 576, 0, 0],
            (0xD, 5) => [64, 1088, 0, 0],
            (0xD, 6) => [512, 1152, 0, 0],
            (0xD, 7) => [1024, 1664, 0, 0],
            (0xD, 9) => [8, 2688, 0, 0],
            (0xD, _) => [u32::MAX; 4],
            _ => [u32::MAX; 4],
        }
    }

    fn has(regs: [u32; 4], f: &Feature) -> bool {
        regs[f.reg] & (1 << f.bit) != 0
    }

    fn masked(model: CpuModel) -> impl Fn(u32, u32) -> [u32; 4] {
        move |leaf, subleaf| mask(model, leaf, subleaf, everything(leaf, subleaf))
    }

    fn feature(name: &str) -> Feature {
        *[BASELINE, V2, V3, V3_EXTRA, V4, V4_EXTRA, OTHER_NAMES]
            .iter()
            .flat_map(|t| t.iter())
            .find(|f| f.name == name)
            .unwrap()
    }

    #[test]
    fn host_changes_nothing() {
        for (leaf, sub) in [(1, 0), (7, 0), (7, 1), (0xD, 0), (0xD, 9), (EXT_FEATURES, 0)] {
            assert_eq!(mask(CpuModel::Host, leaf, sub, everything(leaf, sub)), everything(leaf, sub));
        }
        assert!(required(CpuModel::Host).next().is_none());
    }

    #[test]
    fn every_level_keeps_its_required_bits_and_drops_the_next_level() {
        let cases: [(CpuModel, &[&str], &[&str]); 3] = [
            (
                CpuModel::X86_64V2,
                &["sse2", "cx16", "popcnt", "sse4_2", "ssse3", "lahf_lm", "lm", "nx"],
                &["avx", "avx2", "xsave", "fma", "bmi2", "aes", "movbe", "abm", "avx512f", "pcid", "vmx", "sse4a"],
            ),
            (
                CpuModel::X86_64V3,
                &["sse4_2", "avx", "avx2", "bmi1", "bmi2", "fma", "f16c", "movbe", "abm", "xsave", "aes", "xsaveopt"],
                &["avx512f", "avx512bw", "sha_ni", "rdseed", "adx", "pku", "xsaves", "xsavec", "avx_vnni", "erms", "rtm"],
            ),
            (
                CpuModel::X86_64V4,
                &["avx2", "avx512f", "avx512dq", "avx512cd", "avx512bw", "avx512vl", "adx", "clwb"],
                &["avx512vbmi", "avx512_vnni", "amx_tile", "avx512_fp16", "gfni", "la57", "avx512_bf16"],
            ),
        ];
        for (model, present, absent) in cases {
            let cpuid = masked(model);
            for name in present {
                let f = feature(name);
                assert!(has(cpuid(f.leaf, f.subleaf), &f), "{model:?} lacks {name}");
            }
            for name in absent {
                let f = feature(name);
                assert!(!has(cpuid(f.leaf, f.subleaf), &f), "{model:?} shows {name}");
            }
            for f in required(model) {
                assert!(has(cpuid(f.leaf, f.subleaf), f), "{model:?} masks its own {}", f.name);
            }
            // Platform bits stay; masks never add a bit.
            assert!(has(cpuid(1, 0), &feature("hypervisor")));
            assert!(has(cpuid(7, 0), &feature("spec_ctrl")));
            assert_eq!(cpuid(7, 1), [0; 4]);
            for (leaf, sub) in [(1, 0), (7, 0), (EXT_FEATURES, 0)] {
                assert_eq!(mask(model, leaf, sub, [0; 4]), [0; 4]);
            }
            // Leaves without subleaves ignore ECX (guests leave garbage there).
            for leaf in [1, EXT_FEATURES] {
                assert_eq!(cpuid(leaf, 0x1234_5678), cpuid(leaf, 0));
            }
            // Signature and leaf 7's subleaf count are the host's.
            assert_eq!(cpuid(1, 0)[EAX], u32::MAX);
            assert_eq!(cpuid(7, 0)[EAX], u32::MAX);
        }
    }

    #[test]
    fn nested_virtualization_is_orthogonal_to_the_models() {
        for model in CpuModel::ALL {
            for (leaf, bit) in [(1, VMX_BIT), (EXT_FEATURES, SVM_BIT)] {
                let host = everything(leaf, 0);
                let model_view = mask(*model, leaf, 0, host);
                let off = apply_nested(false, leaf, host, model_view);
                let on = apply_nested(true, leaf, host, model_view);
                assert_eq!(off[ECX] & bit, 0, "{model:?} hides it by default");
                assert_eq!(on[ECX], off[ECX] | bit, "{model:?} shows only this bit on top");
                // Never more than the host has.
                assert_eq!(apply_nested(true, leaf, [0; 4], model_view)[ECX] & bit, 0);
            }
            let svm = everything(SVM_FEATURES, 0);
            assert_eq!(apply_nested(false, SVM_FEATURES, svm, svm), [0; 4]);
            assert_eq!(apply_nested(true, SVM_FEATURES, svm, svm), svm);
            assert_eq!(apply_nested(false, 7, everything(7, 0), everything(7, 0)), everything(7, 0));
        }
    }

    #[test]
    fn fingerprints_cover_what_a_nested_hypervisor_uses() {
        let view = |on: bool| {
            move |l: u32, s: u32| {
                let mut host = everything(l, s);
                if l == EXT_FEATURES {
                    host[ECX] &= !SVM_BIT; // Intel
                }
                apply_nested(on, l, host, mask(CpuModel::X86_64V3, l, s, host))
            }
        };
        let off = fingerprint(view(false));
        let mut on = fingerprint(view(true));
        assert!(!off.nested() && on.nested());
        assert!(!serde_json::to_string(&off).unwrap().contains("vmx"), "unchanged without nesting");
        // VT-x may appear, but not go away under a running guest.
        assert!(compatible(&off, &on).is_ok());
        assert!(compatible(&on, &off).unwrap_err().contains("vmx"));

        on.vmx = vec![(vmx::BASIC, 7), (vmx::PROCBASED_CTLS2, 0b0110 << 32), (vmx::CR4_FIXED0, 0x2000)];
        assert!(compatible(&on, &on).is_ok());
        let json = serde_json::to_value(&on).unwrap();
        assert_eq!(serde_json::from_value::<CpuFingerprint>(json).unwrap(), on);
        let with = |i: usize, v: u64| {
            let mut f = on.clone();
            f.vmx[i].1 = v;
            f
        };
        assert!(compatible(&on, &with(1, 0b1110 << 32)).is_ok(), "more controls allowed");
        assert!(compatible(&on, &with(1, 0b0010 << 32)).unwrap_err().contains("0x48b"), "one control gone");
        assert!(compatible(&on, &with(1, 0b0110 << 32 | 1)).is_err(), "a control became mandatory");
        assert!(compatible(&on, &with(0, 8)).is_err(), "other VMCS revision");
        assert!(compatible(&on, &with(2, 0x2001)).is_err());
        let mut none = on.clone();
        none.vmx.clear();
        assert!(compatible(&on, &none).is_err());
        // States from before the setting recorded no MSRs.
        assert!(compatible(&none, &on).is_ok());

        // AMD: the SVM features are a CPUID leaf.
        let amd = fingerprint(|l, s| if l == 1 { [0; 4] } else { everything(l, s) });
        assert!(amd.nested());
        assert_eq!(amd.leaves.last().unwrap()[0], SVM_FEATURES);
        assert_eq!(vmx::summary(0xA2 << 32), "VT-x with EPT, VPID, unrestricted guest");
    }

    #[test]
    fn xsave_leaf_follows_the_allowed_components() {
        // v2: no XSAVE at all.
        let v2 = masked(CpuModel::X86_64V2);
        assert!(!has(v2(1, 0), &feature("xsave")));
        assert_eq!(v2(1, 0)[ECX] & OSXSAVE, 0);
        for sub in [0, 1, 2, 5] {
            assert_eq!(v2(0xD, sub), [0; 4]);
        }

        // v3: x87, SSE, AVX; the area ends after the AVX state.
        let v3 = masked(CpuModel::X86_64V3);
        assert_eq!(v3(1, 0)[ECX] & OSXSAVE, OSXSAVE);
        assert_eq!(v3(0xD, 0)[EAX], 0x7);
        assert_eq!(v3(0xD, 0)[EDX], 0);
        assert_eq!(v3(0xD, 1), [1, 0, 0, 0]);
        assert_eq!(v3(0xD, 2), [256, 576, 0, 0]);
        for sub in [3, 4, 5, 6, 7, 8, 9, 17, 18, 63, 64] {
            assert_eq!(v3(0xD, sub), [0; 4], "component {sub}");
        }
        assert_eq!(xsave_max_size(v3(0xD, 0)[EAX] as u64, |i| v3(0xD, i)), 832);

        // v4: plus opmask and the ZMM registers, no MPX, no PKRU.
        let v4 = masked(CpuModel::X86_64V4);
        assert_eq!(v4(0xD, 0)[EAX], 0xE7);
        assert_eq!(v4(0xD, 9), [0; 4]);
        assert_eq!(xsave_max_size(v4(0xD, 0)[EAX] as u64, |i| v4(0xD, i)), 2688);
        // A host without AVX-512 keeps v3's components.
        let avx_only = |leaf: u32, sub: u32| match (leaf, sub) {
            (0xD, 0) => [0x7, 832, 832, 0],
            _ => everything(leaf, sub),
        };
        assert_eq!(mask(CpuModel::X86_64V4, 0xD, 0, avx_only(0xD, 0))[EAX], 0x7);

        assert!(allows(CpuModel::X86_64V3, 0xD, 1, EAX, 0));
        assert!(!allows(CpuModel::X86_64V3, 0xD, 1, EAX, 3));
        assert!(!allows(CpuModel::X86_64V2, 1, 0, ECX, 26));
        assert!(allows(CpuModel::Host, 7, 0, EBX, 16));
        assert!(allows(CpuModel::X86_64V2, 6, 0, EAX, 2), "unmasked leaves pass");
    }

    #[test]
    fn hosts_lacking_a_level_are_refused() {
        let no_avx2 = |leaf: u32, sub: u32| {
            let mut r = everything(leaf, sub);
            if (leaf, sub) == (7, 0) {
                r[EBX] &= !(1 << 5 | 1 << 8);
            }
            r
        };
        assert!(check(CpuModel::X86_64V2, no_avx2).is_ok());
        let e = check(CpuModel::X86_64V3, no_avx2).unwrap_err();
        assert!(e.contains("avx2, bmi2") && e.contains("x86-64-v3"), "{e}");
        assert!(check(CpuModel::Host, |_, _| [0; 4]).is_ok());

        let table = CpuidTable {
            entries: HOST_LEAVES.iter().map(|&(l, s)| (l, s, no_avx2(l, s))).collect(),
        };
        let models = table.supported_models();
        assert!(models[0].1.is_empty() && models[1].1.is_empty());
        assert!(models[2].1.contains(&"avx2"));
        // Leaves without subleaves answer for every subleaf.
        assert_eq!(table.get(1, 5), table.get(1, 0));
        assert_eq!(table.get(7, 5), [0; 4]);
    }

    #[test]
    fn fingerprints_restore_on_hosts_with_at_least_the_features() {
        let big = fingerprint(masked(CpuModel::X86_64V3));
        assert_eq!(big.vendor, "GenuineIntel");
        assert!(compatible(&big, &big).is_ok());

        // Another host with more features gives the same v3 set.
        let more = |l: u32, s: u32| mask(CpuModel::X86_64V3, l, s, everything(l, s));
        assert!(compatible(&big, &fingerprint(more)).is_ok());

        // A host without AVX2 cannot continue a v3 guest...
        let smaller = |l: u32, s: u32| {
            let mut r = mask(CpuModel::X86_64V3, l, s, everything(l, s));
            if (l, s) == (7, 0) {
                r[EBX] &= !(1 << 5);
            }
            if (l, s) == (0xD, 0) {
                r[EAX] &= !4;
            }
            r
        };
        let e = compatible(&big, &fingerprint(smaller)).unwrap_err();
        assert!(e.contains("avx2") && e.contains("XSAVE component 2"), "{e}");
        // ...but a v2 guest restores there.
        let v2 = fingerprint(masked(CpuModel::X86_64V2));
        assert!(compatible(&v2, &fingerprint(smaller)).is_ok());

        // Dynamic and identifying bits do not count.
        let other_cpu = |l: u32, s: u32| {
            let mut r = more(l, s);
            if l == 1 {
                r[EAX] = 0x906EA;
                r[EBX] = 0x0102_0800;
                r[ECX] &= !OSXSAVE;
            }
            if (l, s) == (0xD, 0) {
                r[EBX] = 576;
            }
            r
        };
        assert!(compatible(&big, &fingerprint(other_cpu)).is_ok());

        // Never across vendors.
        let amd = |l: u32, s: u32| {
            if l == 0 {
                [0xD, u32::from_le_bytes(*b"Auth"), u32::from_le_bytes(*b"cAMD"), u32::from_le_bytes(*b"enti")]
            } else {
                more(l, s)
            }
        };
        let e = compatible(&big, &fingerprint(amd)).unwrap_err();
        assert!(e.contains("GenuineIntel") && e.contains("AuthenticAMD"), "{e}");

        // Unknown bits are named by their position.
        let mut odd = big.clone();
        odd.leaves.iter_mut().find(|l| l[0] == 7 && l[1] == 0).unwrap()[3] |= 1 << 13;
        let e = compatible(&odd, &big).unwrap_err();
        assert!(e.contains("CPUID 0x7.0 EBX[13]"), "{e}");

        // The fingerprint survives JSON (saved states).
        let json = serde_json::to_value(&big).unwrap();
        assert_eq!(serde_json::from_value::<CpuFingerprint>(json).unwrap(), big);
    }
}
