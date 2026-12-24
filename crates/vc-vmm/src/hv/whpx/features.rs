//! CPU models on WHPX: the partition's processor features
//! (`WHV_X64_PROCESSOR_FEATURES` banks 0 and 1, `WHV_PROCESSOR_XSAVE_FEATURES`)
//! reduced to what a [`CpuModel`] shows. The hypervisor derives the guest's
//! CPUID and the XCR0 bits XSETBV accepts from them, so a hidden feature is
//! really off and not just invisible.

use crate::hv::cpumodel::{self, CpuModel, EAX, EBX, ECX, EDX, EXT_FEATURES};

/// What a feature bit of the hypervisor stands for.
#[derive(Clone, Copy)]
enum Bit {
    /// This CPUID bit: kept where the model allows it.
    Cpuid(u32, u32, usize, u32),
    /// Not an instruction set feature (virtualization, mitigations):
    /// always kept.
    Keep,
    /// An instruction set feature outside the leaves the models describe:
    /// hidden by every model but `host`.
    Drop,
}

use Bit::{Cpuid as C, Drop as D, Keep as K};

const X1: u32 = EXT_FEATURES;

/// `WHV_X64_PROCESSOR_FEATURES`, bit by bit; reserved bits are cleared.
const BANK0: &[(u32, Bit)] = &[
    (0, C(1, 0, ECX, 0)),   // SSE3
    (1, C(X1, 0, ECX, 0)),  // LAHF/SAHF
    (2, C(1, 0, ECX, 9)),   // SSSE3
    (3, C(1, 0, ECX, 19)),  // SSE4.1
    (4, C(1, 0, ECX, 20)),  // SSE4.2
    (5, C(X1, 0, ECX, 6)),  // SSE4a
    (6, C(X1, 0, ECX, 11)), // XOP
    (7, C(1, 0, ECX, 23)),  // POPCNT
    (8, C(1, 0, ECX, 13)),  // CMPXCHG16B
    (9, C(X1, 0, ECX, 4)),  // AltMovCr8
    (10, C(X1, 0, ECX, 5)), // LZCNT
    (11, C(X1, 0, ECX, 7)), // misaligned SSE
    (12, C(X1, 0, EDX, 22)), // MMX extensions
    (13, C(X1, 0, EDX, 31)), // 3DNow!
    (14, C(X1, 0, EDX, 30)), // extended 3DNow!
    (15, C(X1, 0, EDX, 26)), // 1 GiB pages
    (16, C(1, 0, ECX, 25)), // AES
    (17, C(1, 0, ECX, 1)),  // PCLMULQDQ
    (18, C(1, 0, ECX, 17)), // PCID
    (19, C(X1, 0, ECX, 16)), // FMA4
    (20, C(1, 0, ECX, 29)), // F16C
    (21, C(1, 0, ECX, 30)), // RDRAND
    (22, C(7, 0, EBX, 0)),  // FSGSBASE
    (23, C(7, 0, EBX, 7)),  // SMEP
    (24, C(7, 0, EBX, 9)),  // ERMS
    (25, C(7, 0, EBX, 3)),  // BMI1
    (26, C(7, 0, EBX, 8)),  // BMI2
    (29, C(1, 0, ECX, 22)), // MOVBE
    (30, K),                // NPIEP1
    (31, K),                // deprecated x87 FPU CS/DS
    (32, C(7, 0, EBX, 18)), // RDSEED
    (33, C(7, 0, EBX, 19)), // ADX
    (34, C(X1, 0, ECX, 8)), // PREFETCHW
    (35, C(7, 0, EBX, 20)), // SMAP
    (36, C(7, 0, EBX, 4)),  // HLE
    (37, C(7, 0, EBX, 11)), // RTM
    (38, C(X1, 0, EDX, 27)), // RDTSCP
    (39, C(7, 0, EBX, 23)), // CLFLUSHOPT
    (40, C(7, 0, EBX, 24)), // CLWB
    (41, C(7, 0, EBX, 29)), // SHA
    (42, K),                // x87 pointers saved
    (43, C(7, 0, EBX, 10)), // INVPCID
    (44, K),                // IBRS
    (45, K),                // STIBP
    (46, K),                // IBPB
    (47, K),                // unrestricted guest
    (48, K),                // SSBD
    (49, C(7, 0, EDX, 4)),  // fast short REP MOV
    (51, K),                // RDCL_NO
    (52, K),                // IBRS_ALL
    (54, K),                // SSB_NO
    (55, K),                // RSBA_NO
    (57, C(7, 0, ECX, 22)), // RDPID
    (58, C(7, 0, ECX, 2)),  // UMIP
    (59, K),                // MDS_NO
    (60, K),                // MD_CLEAR
    (61, K),                // TAA_NO
    (62, K),                // TSX_CTRL
];

/// `WHV_X64_PROCESSOR_FEATURES1`.
const BANK1: &[(u32, Bit)] = &[
    (0, K),                  // APERF/MPERF
    (1, K),                  // invariant TSC
    (2, D),                  // CLZERO
    (3, D),                  // RDPRU
    (4, C(7, 0, ECX, 16)),   // LA57
    (5, K),                  // MBEC
    (6, K),                  // nested virtualization
    (7, K),                  // PSFD
    (8, C(7, 0, ECX, 7)),    // CET shadow stacks
    (9, C(7, 0, EDX, 20)),   // CET IBT
    (10, K),                 // VMX exception inject
    (12, C(7, 0, ECX, 5)),   // UMWAIT/TPAUSE
    (13, C(7, 0, ECX, 27)),  // MOVDIRI
    (14, C(7, 0, ECX, 28)),  // MOVDIR64B
    (15, C(7, 0, ECX, 25)),  // CLDEMOTE
    (16, C(7, 0, EDX, 14)),  // SERIALIZE
    (17, K),                 // TSC deadline timer
    (18, C(7, 0, EBX, 1)),   // TSC_ADJUST
    (19, C(7, 1, EAX, 10)),  // fast zero-length REP MOVSB
    (20, C(7, 1, EAX, 11)),  // fast short REP STOSB
    (21, C(7, 1, EAX, 12)),  // fast short REP CMPSB
    (22, C(7, 0, EDX, 16)),  // TSXLDTRK
    (23, K),                 // VMX INS/OUTS exit info
    (25, K),                 // SBDR_SSDP_NO
    (26, K),                 // FBSDP_NO
    (27, K),                 // PSDP_NO
    (28, K),                 // FB_CLEAR
    (29, K),                 // BTC_NO
    (30, K),                 // IBPB_RSB flush
    (31, K),                 // STIBP always on
    (32, K),                 // PERF_GLOBAL_CTRL
    (33, K),                 // NPT execute only
    (34, K),                 // NPT A/D flags
    (35, K),                 // NPT 1 GiB pages
    (40, C(7, 1, EAX, 7)),   // CMPCCXADD
    (45, C(7, 1, EDX, 14)),  // PREFETCHI
    (46, C(7, 1, EAX, 0)),   // SHA512
    (50, C(7, 1, EAX, 1)),   // SM3
    (51, C(7, 1, EAX, 2)),   // SM4
];

/// `WHV_PROCESSOR_XSAVE_FEATURES`.
const XSAVE: &[(u32, Bit)] = &[
    (0, C(1, 0, ECX, 26)),   // XSAVE
    (1, C(0xD, 1, EAX, 0)),  // XSAVEOPT
    (2, C(1, 0, ECX, 28)),   // AVX
    (3, C(7, 0, EBX, 5)),    // AVX2
    (4, C(1, 0, ECX, 12)),   // FMA
    (5, C(7, 0, EBX, 14)),   // MPX
    (6, C(7, 0, EBX, 16)),   // AVX-512F
    (7, C(7, 0, EBX, 17)),   // AVX-512DQ
    (8, C(7, 0, EBX, 28)),   // AVX-512CD
    (9, C(7, 0, EBX, 30)),   // AVX-512BW
    (10, C(7, 0, EBX, 31)),  // AVX-512VL
    (11, C(0xD, 1, EAX, 1)), // XSAVEC
    (12, C(0xD, 1, EAX, 3)), // XSAVES (supervisor states)
    (13, C(0xD, 1, EAX, 2)), // XCR1 (XGETBV with ECX=1)
    (14, C(7, 0, ECX, 12)),  // AVX-512 BITALG
    (15, C(7, 0, EBX, 21)),  // AVX-512 IFMA
    (16, C(7, 0, ECX, 1)),   // AVX-512 VBMI
    (17, C(7, 0, ECX, 6)),   // AVX-512 VBMI2
    (18, C(7, 0, ECX, 11)),  // AVX-512 VNNI
    (19, C(7, 0, ECX, 8)),   // GFNI
    (20, C(7, 0, ECX, 9)),   // VAES
    (21, C(7, 0, ECX, 14)),  // AVX-512 VPOPCNTDQ
    (22, C(7, 0, ECX, 10)),  // VPCLMULQDQ
    (23, C(7, 1, EAX, 5)),   // AVX-512 BF16
    (24, C(7, 0, EDX, 8)),   // AVX-512 VP2INTERSECT
    (25, C(7, 0, EDX, 23)),  // AVX-512 FP16
    (26, C(0xD, 1, EAX, 4)), // XFD
    (27, C(7, 0, EDX, 24)),  // AMX tile
    (28, C(7, 0, EDX, 22)),  // AMX BF16
    (29, C(7, 0, EDX, 25)),  // AMX INT8
    (30, C(7, 1, EAX, 4)),   // AVX-VNNI
    (31, C(7, 1, EAX, 23)),  // AVX-IFMA
    (32, C(7, 1, EDX, 5)),   // AVX-NE-CONVERT
    (33, C(7, 1, EDX, 4)),   // AVX-VNNI-INT8
    (34, C(7, 1, EDX, 10)),  // AVX-VNNI-INT16
    (35, C(7, 1, EDX, 19)),  // AVX10.1/256
    (36, C(7, 1, EDX, 19)),  // AVX10.1/512
    (37, C(7, 1, EAX, 21)),  // AMX FP16
];

/// The bits of one bank the model keeps.
fn keep_mask(model: CpuModel, table: &[(u32, Bit)]) -> u64 {
    table
        .iter()
        .filter(|(_, b)| match *b {
            Bit::Keep => true,
            Bit::Drop => false,
            Bit::Cpuid(leaf, subleaf, reg, bit) => cpumodel::allows(model, leaf, subleaf, reg, bit),
        })
        .fold(0, |m, (i, _)| m | 1 << i)
}

/// The host's processor features (`banks`, `xsave` as the capabilities
/// report them) reduced to a model; `host` keeps everything.
pub fn for_model(model: CpuModel, banks: [u64; 2], xsave: u64) -> ([u64; 2], u64) {
    if model.is_host() {
        return (banks, xsave);
    }
    (
        [banks[0] & keep_mask(model, BANK0), banks[1] & keep_mask(model, BANK1)],
        xsave & keep_mask(model, XSAVE),
    )
}

/// Leaves whose CPUID exit applies the model's mask (on top of the
/// partition features, which already hide most).
pub const MASKED_LEAVES: &[u32] = &[1, 7, 0xD, EXT_FEATURES];

#[cfg(test)]
mod tests {
    use super::*;

    const XSAVE_BIT: u64 = 1;
    const AVX: u64 = 1 << 2;
    const AVX2: u64 = 1 << 3;
    const AVX512F: u64 = 1 << 6;
    const XSAVES: u64 = 1 << 12;

    #[test]
    fn models_keep_their_features_and_platform_bits() {
        let all = [u64::MAX; 2];
        assert_eq!(for_model(CpuModel::Host, all, u64::MAX), (all, u64::MAX));

        let ([b0, b1], x) = for_model(CpuModel::X86_64V2, all, u64::MAX);
        assert_eq!(b0 & 0b1_1111_1111, 0b1_1001_1111, "SSE3..SSE4.2, POPCNT, CX16 without SSE4a/XOP");
        assert_eq!(b0 & (1 << 16), 0, "no AES in v2");
        assert_ne!(b0 & (1 << 60), 0, "MD_CLEAR stays");
        assert_ne!(b0 & (1 << 47), 0, "unrestricted guest stays");
        assert_eq!(b0 & (1 << 27 | 1 << 28 | 1 << 63), 0, "reserved bits are cleared");
        assert_ne!(b1 & (1 << 17), 0, "TSC deadline stays");
        assert_eq!(b1 & (1 << 4), 0, "no LA57");
        assert_eq!(x, 0, "no XSAVE in v2");

        let (_, x) = for_model(CpuModel::X86_64V3, all, u64::MAX);
        assert_eq!(x & (XSAVE_BIT | AVX | AVX2 | 1 << 1 | 1 << 4), XSAVE_BIT | AVX | AVX2 | 1 << 1 | 1 << 4);
        assert_eq!(x & (AVX512F | XSAVES | 1 << 11 | 1 << 27 | 1 << 30), 0);

        let ([b0, _], x) = for_model(CpuModel::X86_64V4, all, u64::MAX);
        assert_eq!(x & (AVX512F | 0xF << 7), AVX512F | 0xF << 7);
        assert_eq!(x & (1 << 16 | 1 << 18), 0, "no VBMI/VNNI in v4");
        assert_ne!(b0 & (1 << 32 | 1 << 33 | 1 << 35), 0, "RDSEED, ADX, SMAP");
        assert_eq!(b0 & (1 << 41), 0, "no SHA in v4");

        // Never more than the host has.
        let (banks, x) = for_model(CpuModel::X86_64V4, [0, 0], AVX);
        assert_eq!((banks, x), ([0, 0], AVX));
    }
}
