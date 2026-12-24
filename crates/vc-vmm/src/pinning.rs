//! vCPU pinning (`hardware.cpu_pinning`): each vCPU thread runs on one host
//! logical processor. WHPX and KVM run a vCPU on the thread that calls
//! `WHvRunVirtualProcessor` / `KVM_RUN`, so the thread's affinity is the
//! vCPU's.
//!
//! Host processors are numbered from 0 across all processor groups on
//! Windows (group 0 first; hosts with more than 64 logical processors have
//! several) and as the kernel numbers them on Linux.

use anyhow::{bail, Result};
use vc_core::config::CpuPinning;

/// Number of host logical processors (all groups).
pub fn host_cpu_count() -> u32 {
    imp::host_cpu_count().max(1)
}

/// The host processor of every vCPU, or `None` without pinning.
pub fn plan(pinning: &CpuPinning, vcpus: u32) -> Result<Option<Vec<u32>>> {
    let host = host_cpu_count();
    if let Err(e) = pinning.validate(vcpus, host) {
        bail!("CPU pinning: {e}");
    }
    Ok(match pinning {
        CpuPinning::Off => None,
        CpuPinning::Cpus(list) => Some(list.clone()),
        CpuPinning::Auto => Some(auto_order(&imp::cores(), host).into_iter().take(vcpus as usize).collect()),
    })
}

/// Host processors in the order `auto` hands them out: the first thread of
/// every core (faster cores first where the host says so), then the other
/// SMT threads. `cores`: the logical processors of each core with its
/// performance class (higher is faster); empty if unknown.
fn auto_order(cores: &[(u8, Vec<u32>)], host: u32) -> Vec<u32> {
    if cores.is_empty() {
        return (0..host).collect();
    }
    let mut cores = cores.to_vec();
    // Stable: same-class cores stay in host order.
    cores.sort_by_key(|c| std::cmp::Reverse(c.0));
    let depth = cores.iter().map(|c| c.1.len()).max().unwrap_or(0);
    let mut order: Vec<u32> = (0..depth).flat_map(|i| cores.iter().filter_map(move |c| c.1.get(i).copied())).collect();
    // Processors no core listed (should not happen) come last.
    order.extend((0..host).filter(|c| !cores.iter().any(|core| core.1.contains(c))));
    order
}

/// Pins the calling thread to host processor `cpu` and returns the
/// affinity read back from the OS, for the log.
pub fn pin_current_thread(cpu: u32) -> Result<String> {
    imp::pin_current_thread(cpu)
}

#[cfg(windows)]
mod imp {
    use anyhow::{bail, Context, Result};
    use windows::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationProcessorCore, GROUP_AFFINITY,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };
    use windows::Win32::System::Threading::{
        GetActiveProcessorCount, GetActiveProcessorGroupCount, GetCurrentThread, GetThreadGroupAffinity,
        SetThreadGroupAffinity,
    };

    const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;

    pub fn host_cpu_count() -> u32 {
        // SAFETY: plain query.
        unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) }
    }

    /// First global processor number of every group.
    fn group_bases() -> Vec<u32> {
        // SAFETY: plain queries.
        let groups = unsafe { GetActiveProcessorGroupCount() };
        let mut base = 0;
        (0..groups)
            .map(|g| {
                let b = base;
                base += unsafe { GetActiveProcessorCount(g) };
                b
            })
            .collect()
    }

    pub fn cores() -> Vec<(u8, Vec<u32>)> {
        let bases = group_bases();
        let mut len = 0u32;
        // SAFETY: the first call only asks for the size.
        let _ = unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut len) };
        if len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: buffer of `len` bytes, 8-byte aligned.
        let ok = unsafe {
            GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                Some(buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX),
                &mut len,
            )
        };
        if ok.is_err() {
            return Vec::new();
        }
        let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, len as usize) };
        // Records: Relationship u32, Size u32, then PROCESSOR_RELATIONSHIP:
        // Flags u8, EfficiencyClass u8, 20 reserved, GroupCount u16 at 30,
        // GROUP_AFFINITY[GroupCount] at 32 (16 bytes each).
        let mut cores = Vec::new();
        let mut off = 0usize;
        while off + 48 <= bytes.len() {
            let size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap()) as usize;
            if size == 0 || off + size > bytes.len() {
                break;
            }
            let rec = &bytes[off..off + size];
            let class = rec[9];
            let count = u16::from_le_bytes(rec[30..32].try_into().unwrap()) as usize;
            let mut cpus = Vec::new();
            for i in 0..count {
                let a = 32 + i * 16;
                if a + 16 > rec.len() {
                    break;
                }
                let mask = u64::from_le_bytes(rec[a..a + 8].try_into().unwrap());
                let group = u16::from_le_bytes(rec[a + 8..a + 10].try_into().unwrap()) as usize;
                let base = bases.get(group).copied().unwrap_or(0);
                cpus.extend((0..64).filter(|b| mask & (1 << b) != 0).map(|b| base + b));
            }
            cores.push((class, cpus));
            off += size;
        }
        cores
    }

    pub fn pin_current_thread(cpu: u32) -> Result<String> {
        let bases = group_bases();
        let group = bases.iter().rposition(|&b| b <= cpu).context("no processor groups")?;
        let number = cpu - bases[group];
        if number >= 64 {
            bail!("host CPU {cpu} does not exist");
        }
        let affinity = GROUP_AFFINITY { Mask: 1usize << number, Group: group as u16, Reserved: [0; 3] };
        // SAFETY: pseudo handle of the calling thread, valid structures.
        unsafe {
            SetThreadGroupAffinity(GetCurrentThread(), &affinity, None)
                .ok()
                .with_context(|| format!("SetThreadGroupAffinity(group {group}, processor {number})"))?;
            let mut now = GROUP_AFFINITY::default();
            GetThreadGroupAffinity(GetCurrentThread(), &mut now).ok().context("GetThreadGroupAffinity")?;
            Ok(format!("group {}, mask {:#x}", now.Group, now.Mask))
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{bail, Result};

    pub fn host_cpu_count() -> u32 {
        // SAFETY: plain query.
        let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
        n.max(1) as u32
    }

    /// Parses a kernel CPU list such as `0-3,8`.
    pub(super) fn parse_list(s: &str) -> Vec<u32> {
        s.trim()
            .split(',')
            .filter_map(|p| match p.split_once('-') {
                Some((a, b)) => Some((a.trim().parse().ok()?..=b.trim().parse().ok()?).collect::<Vec<u32>>()),
                None => p.trim().parse().ok().map(|c| vec![c]),
            })
            .flatten()
            .collect()
    }

    pub fn cores() -> Vec<(u8, Vec<u32>)> {
        let mut cores: Vec<(u8, Vec<u32>)> = Vec::new();
        for cpu in 0..host_cpu_count() {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
            let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
            let siblings = parse_list(&text);
            if siblings.first() == Some(&cpu) {
                cores.push((0, siblings));
            }
        }
        cores
    }

    pub fn pin_current_thread(cpu: u32) -> Result<String> {
        // SAFETY: cpu_set_t is plain data; pid 0 is the calling thread.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu as usize, &mut set);
            if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
                bail!("sched_setaffinity(CPU {cpu}): {}", std::io::Error::last_os_error());
            }
            let mut now: libc::cpu_set_t = std::mem::zeroed();
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut now);
            let cpus: Vec<String> =
                (0..libc::CPU_SETSIZE as usize).filter(|&c| libc::CPU_ISSET(c, &now)).map(|c| c.to_string()).collect();
            Ok(format!("tid {}, affinity {}", libc::gettid(), cpus.join(",")))
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    pub fn host_cpu_count() -> u32 {
        std::thread::available_parallelism().map_or(1, |n| n.get() as u32)
    }

    pub fn cores() -> Vec<(u8, Vec<u32>)> {
        Vec::new()
    }

    pub fn pin_current_thread(_cpu: u32) -> anyhow::Result<String> {
        anyhow::bail!("vCPU pinning is not supported on this host")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_takes_cores_before_smt_siblings_and_fast_cores_first() {
        // 2 P-cores with SMT (0,1 and 2,3), 2 E-cores (4, 5).
        let cores = vec![(1, vec![0, 1]), (1, vec![2, 3]), (0, vec![4]), (0, vec![5])];
        assert_eq!(auto_order(&cores, 6), vec![0, 2, 4, 5, 1, 3]);
        // E-cores listed first by the host still come after the P-cores.
        let cores = vec![(0, vec![0]), (1, vec![1, 2])];
        assert_eq!(auto_order(&cores, 3), vec![1, 0, 2]);
        assert_eq!(auto_order(&[], 3), vec![0, 1, 2]);
        assert_eq!(auto_order(&[(0, vec![1])], 2), vec![1, 0]);
    }

    #[test]
    fn plans_follow_the_setting() {
        assert_eq!(plan(&CpuPinning::Off, 4).unwrap(), None);
        assert_eq!(plan(&CpuPinning::Cpus(vec![0]), 1).unwrap(), Some(vec![0]));
        let auto = plan(&CpuPinning::Auto, 1).unwrap().unwrap();
        assert_eq!(auto.len(), 1);
        assert!(auto[0] < host_cpu_count());
        let e = plan(&CpuPinning::Cpus(vec![host_cpu_count()]), 1).unwrap_err().to_string();
        assert!(e.contains("does not exist"), "{e}");
        assert!(plan(&CpuPinning::Auto, host_cpu_count() + 1).is_err());
    }

    #[test]
    fn pinning_this_thread_reads_back() {
        let cpu = host_cpu_count() - 1;
        let t = std::thread::spawn(move || pin_current_thread(cpu));
        let readback = t.join().unwrap().unwrap();
        #[cfg(windows)]
        assert!(readback.contains("mask 0x"), "{readback}");
        #[cfg(target_os = "linux")]
        assert!(readback.ends_with(&format!("affinity {cpu}")), "{readback}");
        let _ = readback;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_cpu_lists_parse() {
        assert_eq!(imp::parse_list("0-2,8\n"), vec![0, 1, 2, 8]);
        assert_eq!(imp::parse_list("5"), vec![5]);
    }
}
