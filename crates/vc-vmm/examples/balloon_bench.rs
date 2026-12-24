//! Micro-benchmark for giving guest pages back to Windows (balloon inflate).
//!
//! Maps `VC_BENCH_MIB` (default 2048) of RAM into a WHPX partition (raw
//! WHPX API, below the `hv` abstraction), lets a
//! tiny 64-bit guest write every page (so the hypervisor really has the pages
//! in its second level tables, like after a boot), then releases a pattern of
//! pages with each method and reports time, working set and the time the
//! guest needs to touch the pages again. Needs only the Hypervisor Platform
//! feature, no administrator rights.
//!
//! Usage: balloon_bench [method ...]   (discard reset ru offer unmap recycle ud; default: all)
//! Environment: `VC_BENCH_MIB`, `VC_BENCH_BUDGET` (seconds per measurement, default 5),
//! `VC_BENCH_PATTERN` (alt1, alt16, all; default all three).

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OfferVirtualMemory(addr: *mut std::ffi::c_void, size: usize, priority: u32) -> u32;
    fn ReclaimVirtualMemory(addr: *mut std::ffi::c_void, size: usize) -> u32;
    fn VirtualUnlock(addr: *mut std::ffi::c_void, size: usize) -> i32;
    fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
    fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use vc_vmm::memory::GuestMemory;
    use vc_vmm::hv::whpx::partition::{Partition, PartitionOptions};
    use vc_vmm::memory::win32;
    use vc_vmm::hv::whpx::sys::{self, reg, RegisterValue, RunVpExitContext};

    const PAGE: u64 = 4096;
    const CODE: u64 = 0x10000;
    const START: u64 = 0x10_0000;

    let mib: u64 = std::env::var("VC_BENCH_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(2048);
    let budget = Duration::from_secs(std::env::var("VC_BENCH_BUDGET").ok().and_then(|v| v.parse().ok()).unwrap_or(5));
    let size = mib << 20;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let methods: Vec<&str> = if args.is_empty() { vec!["discard", "reset", "ru", "offer", "unmap", "recycle", "ud"] } else { args.iter().map(|s| s.as_str()).collect() };
    let pattern_filter = std::env::var("VC_BENCH_PATTERN").ok();

    let mem = GuestMemory::new(&[(0, size)])?;
    let part = Partition::new(&PartitionOptions { cpus: 1, nested: false, local_apic: None, extended_exits: 0, cpuid_exit_leaves: vec![], exception_bitmap: 0, synthetic_features: 0, processor_features: None })?;
    part.map_memory(&mem)?;
    let (_, _, host) = mem.regions().next().unwrap();

    // GDT, identity mapped 2 MiB page tables, the touch loop.
    let gdt: [u64; 4] = [0, 0, 0x00AF_9B00_0000_FFFF, 0x00CF_9300_0000_FFFF];
    for (i, d) in gdt.iter().enumerate() {
        mem.write_u64(0x1000 + i as u64 * 8, *d)?;
    }
    mem.write_u64(0x2000, 0x3000 | 3)?;
    for i in 0..mib.div_ceil(1024) {
        mem.write_u64(0x3000 + i * 8, (0x4000 + i * 0x1000) | 3)?;
        for j in 0..512u64 {
            mem.write_u64(0x4000 + i * 0x1000 + j * 8, ((i << 30) | (j << 21)) | 0x83)?;
        }
    }
    // mov [rdi], rax; add rdi, 0x1000; cmp rdi, rsi; jb -15; hlt
    mem.write(CODE, &[0x48, 0x89, 0x07, 0x48, 0x81, 0xC7, 0x00, 0x10, 0x00, 0x00, 0x48, 0x39, 0xF7, 0x72, 0xF1, 0xF4])?;
    part.create_vcpu(0)?;
    let code = RegisterValue::segment(0, 0xFFFF_FFFF, 0x10, 0xA09B);
    let data = RegisterValue::segment(0, 0xFFFF_FFFF, 0x18, 0xC093);
    let regs = [
        (reg::CR0, RegisterValue::u64(0x8000_0031)),
        (reg::CR3, RegisterValue::u64(0x2000)),
        (reg::CR4, RegisterValue::u64(0x20)),
        (reg::EFER, RegisterValue::u64(0x500)),
        (reg::GDTR, RegisterValue::table(0x1000, 4 * 8 - 1)),
        (reg::IDTR, RegisterValue::table(0, 0)),
        (reg::CS, code),
        (reg::DS, data),
        (reg::ES, data),
        (reg::SS, data),
        (reg::FS, data),
        (reg::GS, data),
        (reg::TR, RegisterValue::segment(0, 0xFFFF, 0, 0x008B)),
        (reg::LDTR, RegisterValue::segment(0, 0xFFFF, 0, 0x0082)),
        (reg::RSP, RegisterValue::u64(0x8000)),
        (reg::RFLAGS, RegisterValue::u64(0x2)),
    ];
    let names: Vec<u32> = regs.iter().map(|r| r.0).collect();
    let values: Vec<RegisterValue> = regs.iter().map(|r| r.1).collect();
    part.set_registers(0, &names, &values)?;

    // Lets the guest write one qword into every page of [from, to).
    let touch = |from: u64, to: u64, pattern: u64| -> anyhow::Result<Duration> {
        part.set_register(0, reg::RIP, RegisterValue::u64(CODE))?;
        part.set_register(0, reg::RDI, RegisterValue::u64(from))?;
        part.set_register(0, reg::RSI, RegisterValue::u64(to))?;
        part.set_register(0, reg::RAX, RegisterValue::u64(pattern))?;
        let t = Instant::now();
        let mut exit = RunVpExitContext::default();
        loop {
            part.run(0, &mut exit)?;
            match exit.exit_reason {
                sys::exit_reason::X64_HALT => break,
                sys::exit_reason::CANCELED => continue,
                r => anyhow::bail!("unexpected exit {r:#x}"),
            }
        }
        Ok(t.elapsed())
    };
    let ws = || vc_core::stats::process_metrics(std::process::id()).map_or(0, |m| m.working_set >> 20);

    // WHvAdviseGpaRange: is it in this DLL at all?
    let advise = unsafe {
        let dll: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
        let h = LoadLibraryW(dll.as_ptr());
        GetProcAddress(h, b"WHvAdviseGpaRange\0".as_ptr())
    };
    println!("WHvAdviseGpaRange in WinHvPlatform.dll: {}", if advise.is_null() { "no" } else { "yes" });

    let t = touch(START, size, 0x1111)?;
    println!("{mib} MiB mapped; first guest touch of {} MiB: {t:?}, working set {} MiB", (size - START) >> 20, ws());
    let base = touch(START, size, 0x2222)?;
    println!("guest touch of resident memory: {base:?} (baseline)\n");

    let patterns: [(&str, u64, u64); 3] = [("alt1", PAGE, 2 * PAGE), ("alt16", 16 * PAGE, 32 * PAGE), ("all", 1 << 20, 1 << 20)];
    println!("{:<8} {:<8} {:>9} {:>9} {:>10} {:>9} {:>10} {:>12}", "method", "pattern", "released", "time", "us/page", "MiB/s", "ws after", "guest retouch");
    for method in &methods {
        for &(pname, run, stride) in &patterns {
            if pattern_filter.as_deref().is_some_and(|f| f != pname) {
                continue;
            }
            touch(START, size, 0x3333)?;
            let ws0 = ws();
            let mut released = 0u64; // bytes
            let mut remap: Vec<(u64, u64)> = Vec::new();
            let mut parts = [0f64; 3];
            let t = Instant::now();
            let mut off = START;
            while off + run <= size && t.elapsed() < budget {
                let p = unsafe { host.add(off as usize) } as *mut std::ffi::c_void;
                let ok = unsafe {
                    match *method {
                        "discard" => win32::DiscardVirtualMemory(p, run as usize) == 0,
                        "reset" => !win32::VirtualAlloc(p, run as usize, win32::MEM_RESET, win32::PAGE_READWRITE).is_null(),
                        "ru" => {
                            !win32::VirtualAlloc(p, run as usize, win32::MEM_RESET, win32::PAGE_READWRITE).is_null() && {
                                VirtualUnlock(p, run as usize);
                                true
                            }
                        }
                        "offer" => OfferVirtualMemory(p, run as usize, 1) == 0,
                        "recycle" | "ud" => {
                            let t0 = Instant::now();
                            part.unmap_range(off, run)?;
                            let t1 = Instant::now();
                            let r = if *method == "ud" {
                                win32::DiscardVirtualMemory(p, run as usize) == 0
                            } else {
                                win32::VirtualFree(p, run as usize, 0x4000) != 0
                                    && !win32::VirtualAlloc(p, run as usize, win32::MEM_COMMIT, win32::PAGE_READWRITE).is_null()
                            };
                            let t2 = Instant::now();
                            part.map_range(p as *mut u8, off, run, sys::map_flags::RWX)?;
                            parts[0] += (t1 - t0).as_secs_f64();
                            parts[1] += (t2 - t1).as_secs_f64();
                            parts[2] += t2.elapsed().as_secs_f64();
                            r
                        }
                        "unmap" => {
                            part.unmap_range(off, run)?;
                            remap.push((off, run));
                            win32::VirtualFree(p, run as usize, 0x4000) != 0
                        }
                        m => anyhow::bail!("unknown method {m}"),
                    }
                };
                if ok {
                    released += run;
                }
                off += stride;
            }
            let dt = t.elapsed();
            let ws1 = ws();
            // Back to usable memory, then the guest touches everything again.
            for &(o, l) in &remap {
                let p = unsafe { host.add(o as usize) };
                unsafe {
                    win32::VirtualAlloc(p as _, l as usize, win32::MEM_COMMIT, win32::PAGE_READWRITE);
                    part.map_range(p, o, l, sys::map_flags::RWX)?;
                }
            }
            if *method == "offer" {
                let mut o = START;
                while o + run <= size && o < off {
                    unsafe { ReclaimVirtualMemory(host.add(o as usize) as _, run as usize) };
                    o += stride;
                }
            }
            let re = touch(START, size, 0x4444)?;
            let pages = released / PAGE;
            if matches!(*method, "recycle" | "ud") {
                println!("    unmap {:.2}s  free/discard {:.2}s  map {:.2}s", parts[0], parts[1], parts[2]);
            }
            println!(
                "{method:<8} {pname:<8} {:>6} MiB {:>9.3?} {:>10.1} {:>9.1} {:>4}->{:<4} {:>12.3?}",
                released >> 20,
                dt,
                if pages > 0 { dt.as_secs_f64() * 1e6 / pages as f64 } else { 0.0 },
                (released >> 20) as f64 / dt.as_secs_f64().max(1e-9),
                ws0,
                ws1,
                re
            );
        }
    }
    Ok(())
}
