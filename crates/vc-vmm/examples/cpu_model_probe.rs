//! Checks a CPU model on the host hypervisor (`vc_vmm::hv::cpumodel`):
//! prints what CPUID shows the guest, then runs a tiny real-mode guest that
//! turns on CR4.OSXSAVE and tries XSETBV with x87, x87+SSE, +AVX and
//! +AVX-512 – a masked component must fault even though the host has it.
//!
//! `cargo run -p vc-vmm --example cpu_model_probe -- x86-64-v3`
//! Output line `guest: ` has one letter per step: CR4.OSXSAVE, then
//! XSETBV 0x1, 0x3, 0x7, 0xE7 (`Y` accepted, `N` #GP/#UD).

#[cfg(any(windows, all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> anyhow::Result<()> {
    use std::cell::{Cell, RefCell};

    use vc_vmm::hv::{self, cpumodel, BackdoorRegs, ExitHandler, MapFlags, Reg, RegValue, Segment, VcpuExit, VmOptions};
    use vc_vmm::memory::GuestMemory;

    struct Port {
        text: RefCell<String>,
        done: Cell<bool>,
        vm: std::sync::Arc<dyn hv::HvVm>,
    }

    impl ExitHandler for Port {
        fn pio_read(&self, _port: u16, data: &mut [u8]) {
            data.fill(0xFF);
        }
        fn pio_write(&self, port: u16, data: &[u8]) {
            if port == 0xE9 {
                match data[0] {
                    0 => {
                        self.done.set(true);
                        self.vm.kick(0);
                    }
                    c => self.text.borrow_mut().push(c as char),
                }
            }
        }
        fn mmio_read(&self, _gpa: u64, data: &mut [u8]) -> bool {
            data.fill(0xFF);
            true
        }
        fn mmio_write(&self, _gpa: u64, _data: &[u8]) -> bool {
            true
        }
        fn backdoor(&self, _regs: &mut BackdoorRegs) -> bool {
            false
        }
        fn eoi(&self, _vector: u8) {}
        fn ext_int_pending(&self) -> bool {
            false
        }
        fn ext_int_acknowledge(&self) -> u8 {
            0
        }
        fn guest_time(&self, _nanos: u64) {}
    }

    let model: cpumodel::CpuModel =
        std::env::args().nth(1).unwrap_or_else(|| "host".into()).parse().map_err(anyhow::Error::msg)?;
    let host = hv::host();
    let table = host.host_cpuid()?;
    for (m, missing) in table.supported_models() {
        println!("host supports {:10} {}", m.id(), if missing.is_empty() { "yes".into() } else { format!("no ({})", missing.join(", ")) });
    }

    let mem = GuestMemory::new(&[(0, 0x10_0000)])?;
    let vm = host.create_vm(&VmOptions { cpus: 1, cpu_model: model, ..Default::default() })?;
    let cpuid = |l, s| vm.cpuid(l, s).unwrap();
    if let Err(e) = cpumodel::check(model, cpuid) {
        println!("refused: {e}");
        return Ok(());
    }
    for (l, s) in [(1, 0), (7, 0), (7, 1), (0xD, 0), (0xD, 1), (0x8000_0001, 0)] {
        let r = cpuid(l, s);
        println!("cpuid {l:#x}.{s}: {:08x} {:08x} {:08x} {:08x}", r[0], r[1], r[2], r[3]);
    }
    println!("fingerprint: {}", serde_json::to_string(&cpumodel::fingerprint(cpuid))?);

    // Every faulting instruction is 3 bytes, followed by `mov al,'Y'; out
    // 0xE9,al` (4 bytes); the #GP/#UD handler prints 'N' and skips all 7.
    let ok = [0xB0, b'Y', 0xE6, 0xE9];
    let mut code = vec![0x0F, 0x20, 0xE0, 0x66, 0x0D, 0x00, 0x00, 0x04, 0x00]; // mov eax,cr4; or eax,1<<18
    code.extend([0x0F, 0x22, 0xE0]); // mov cr4,eax
    code.extend(ok);
    for v in [1u32, 3, 7, 0xE7] {
        code.extend([0x66, 0x31, 0xC9, 0x66, 0x31, 0xD2, 0x66, 0xB8]); // xor ecx,ecx; xor edx,edx; mov eax,
        code.extend(v.to_le_bytes());
        code.extend([0x0F, 0x01, 0xD1]); // xsetbv
        code.extend(ok);
    }
    code.extend([0xB0, 0x00, 0xE6, 0xE9, 0xF4]); // done; hlt
    mem.write(0x1000, &code)?;
    // push bp; mov bp,sp; add word [bp+2],7; mov al,'N'; out 0xE9,al; pop bp; iret
    mem.write(0x2000, &[0x55, 0x89, 0xE5, 0x83, 0x46, 0x02, 0x07, 0xB0, b'N', 0xE6, 0xE9, 0x5D, 0xCF])?;
    for vector in [6u64, 13] {
        mem.write(vector * 4, &[0x00, 0x20, 0x00, 0x00])?;
    }
    for (gpa, size, ptr) in mem.regions() {
        // SAFETY: `mem` outlives `vm`.
        unsafe { vm.map(ptr, gpa, size, MapFlags::RAM)? };
    }
    let real_mode = |attributes| RegValue::Segment(Segment { base: 0, limit: 0xFFFF, selector: 0, attributes });
    vm.set_registers(
        0,
        &[
            (Reg::Cs, real_mode(0x9B)),
            (Reg::Ds, real_mode(0x93)),
            (Reg::Ss, real_mode(0x93)),
            (Reg::Rsp, RegValue::U64(0x8000)),
            (Reg::Rip, RegValue::U64(0x1000)),
            (Reg::Rflags, RegValue::U64(0x2)),
        ],
    )?;
    let port = Port { text: RefCell::new(String::new()), done: Cell::new(false), vm: vm.clone() };
    let mut vcpu = vm.vcpu(0)?;
    while !port.done.get() {
        match vcpu.run(&port)? {
            VcpuExit::Continue => {}
            VcpuExit::Halted => anyhow::bail!("the guest halted early: {}", port.text.borrow()),
            VcpuExit::Shutdown => anyhow::bail!("the guest triple-faulted: {}", port.text.borrow()),
        }
    }
    println!("guest: {} ({}, {})", port.text.borrow(), model.id(), vm.hypervisor());
    Ok(())
}

#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
fn main() {}
