//! Smoke test for the hypervisor abstraction (`vc_vmm::hv`): runs a tiny
//! real-mode guest that prints "Hi VMM" to the COM1 port. Uses
//! only the hypervisor-neutral traits, so it runs on any `hv` backend.

#[cfg(any(windows, all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> anyhow::Result<()> {
    use std::cell::{Cell, RefCell};

    use vc_vmm::hv::{self, BackdoorRegs, ExitHandler, MapFlags, Reg, RegValue, Segment, VcpuExit, VmOptions};
    use vc_vmm::memory::GuestMemory;

    /// Collects what the guest writes to COM1; the NUL byte ends the test.
    struct Console {
        text: RefCell<String>,
        done: Cell<bool>,
        /// Kicked once done: KVM completes an I/O exit by entering the guest
        /// again, so its `run` only returns when asked to.
        vm: std::sync::Arc<dyn hv::HvVm>,
    }

    impl ExitHandler for Console {
        fn pio_read(&self, _port: u16, data: &mut [u8]) {
            data.fill(0xFF);
        }
        fn pio_write(&self, port: u16, data: &[u8]) {
            if port == 0x3F8 {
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

    let host = hv::host();
    let probe = host.probe();
    println!("{probe:?}");
    anyhow::ensure!(probe.available, "{}", probe.detail);

    // Declared first, so it is dropped after the VM that maps it.
    let mem = GuestMemory::new(&[(0, 0x10_0000)])?;
    let vm = host.create_vm(&VmOptions { cpus: 1, ..Default::default() })?;

    // mov dx,0x3f8 ; mov si,msg ; loop: lodsb ; out dx,al ; test al,al ; jnz loop ; hlt
    // The terminating NUL goes out too and ends the test: with the
    // hypervisor's local APIC emulation, HLT need not leave the guest.
    let mut code = vec![
        0xBA, 0xF8, 0x03, // mov dx, 0x3f8
        0xBE, 0x00, 0x00, // mov si, msg (patched)
        0xAC, // lodsb
        0xEE, // out dx, al
        0x84, 0xC0, // test al, al
        0x75, 0xFA, // jnz lodsb
        0xF4, // hlt
    ];
    let msg_addr = 0x1000 + code.len() as u16;
    code[4..6].copy_from_slice(&msg_addr.to_le_bytes());
    code.extend_from_slice(b"Hi VMM\n\0");
    mem.write(0x1000, &code)?;
    for (gpa, size, ptr) in mem.regions() {
        // SAFETY: `mem` outlives `vm` (see above).
        unsafe { vm.map(ptr, gpa, size, MapFlags::RAM)? };
    }

    let real_mode = |attributes| RegValue::Segment(Segment { base: 0, limit: 0xFFFF, selector: 0, attributes });
    vm.set_registers(
        0,
        &[
            (Reg::Cs, real_mode(0x9B)),
            (Reg::Ds, real_mode(0x93)),
            (Reg::Rip, RegValue::U64(0x1000)),
            (Reg::Rflags, RegValue::U64(0x2)), // interrupts off
        ],
    )?;

    let console = Console { text: RefCell::new(String::new()), done: Cell::new(false), vm: vm.clone() };
    let mut vcpu = vm.vcpu(0)?;
    while !console.done.get() {
        match vcpu.run(&console)? {
            VcpuExit::Continue => {}
            VcpuExit::Halted => anyhow::bail!("the guest halted before it finished"),
            VcpuExit::Shutdown => anyhow::bail!("the guest triple-faulted"),
        }
    }
    let out = console.text.into_inner();
    print!("Guest output: {out}");
    assert_eq!(out, "Hi VMM\n");
    println!("OK ({})", vm.hypervisor());
    Ok(())
}

#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
fn main() {}
