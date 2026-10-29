//! Smoke test for the WHPX bindings: runs a tiny real-mode guest that
//! prints "Hi WHPX" to the COM1 port and halts.

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    use vc_whpx::memory::GuestMemory;
    use vc_whpx::partition::{Partition, PartitionOptions};
    use vc_whpx::sys::{exit_reason, reg, RegisterValue, RunVpExitContext};

    println!("{:?}", vc_whpx::probe());

    let partition = Partition::new(&PartitionOptions {
        cpus: 1,
        local_apic: false,
        extended_exits: 0,
        cpuid_exit_leaves: Vec::new(),
        exception_bitmap: 0,
    })?;
    let mem = GuestMemory::new(&[(0, 0x10_0000)])?;

    // mov dx,0x3f8 ; mov si,msg ; lodsb ; test al,al ; jz done ; out dx,al ; jmp loop ; done: hlt
    let mut code = vec![
        0xBA, 0xF8, 0x03, // mov dx, 0x3f8
        0xBE, 0x00, 0x00, // mov si, msg (patched)
        0xAC, // lodsb
        0x84, 0xC0, // test al, al
        0x74, 0x03, // jz +3
        0xEE, // out dx, al
        0xEB, 0xF8, // jmp lodsb
        0xF4, // hlt
    ];
    let msg_addr = 0x1000 + code.len() as u16;
    code[4..6].copy_from_slice(&msg_addr.to_le_bytes());
    code.extend_from_slice(b"Hi WHPX\n\0");
    mem.write(0x1000, &code)?;
    partition.map_memory(&mem)?;
    partition.create_vcpu(0)?;

    let names = [reg::CS, reg::DS, reg::RIP, reg::RFLAGS];
    let values = [
        RegisterValue::segment(0, 0xFFFF, 0, 0x9B),
        RegisterValue::segment(0, 0xFFFF, 0, 0x93),
        RegisterValue::u64(0x1000),
        RegisterValue::u64(0x2),
    ];
    partition.set_registers(0, &names, &values)?;

    let mut exit = RunVpExitContext::default();
    let mut out = String::new();
    loop {
        partition.run(0, &mut exit)?;
        match exit.exit_reason {
            exit_reason::X64_IO_PORT_ACCESS => {
                let io = *exit.io_port();
                if io.port_number == 0x3F8 && io.access_info & 1 == 1 {
                    out.push(io.rax as u8 as char);
                }
                let rip = exit.vp_context.rip + exit.vp_context.instruction_length();
                partition.set_register(0, reg::RIP, RegisterValue::u64(rip))?;
            }
            exit_reason::X64_HALT => break,
            other => anyhow::bail!("unexpected exit {other:#x}"),
        }
    }
    print!("Guest output: {out}");
    assert_eq!(out, "Hi WHPX\n");
    Ok(())
}

#[cfg(not(windows))]
fn main() {}
