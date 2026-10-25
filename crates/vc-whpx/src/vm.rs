//! The native virtual machine: partition + memory + devices + vCPU threads.

use std::ffi::c_void;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use anyhow::{Context, Result};

use std::sync::atomic::{AtomicBool, Ordering};

use crate::acpi;
use crate::boot::{self, BootImage, FramebufferInfo, MemoryLayout};
use crate::bus::{Bus, IrqLine};
use crate::devices::i8042::{self, I8042};
use crate::devices::ioapic::{IoApic, IOAPIC_BASE, IOAPIC_SIZE};
use crate::devices::legacy::{AcpiPm, Pic};
use crate::devices::rtc::{Rtc, RTC_PORT};
use crate::devices::serial::{Serial, SerialSink, COM1_BASE, COM1_IRQ};
use crate::devices::virtio_blk::{self, VirtioBlk};
use crate::memory::GuestMemory;
use crate::mptable;
use crate::partition::{Partition, PartitionOptions};
use crate::sys::{self, exit_reason, reg, Hresult, RegisterValue, RunVpExitContext};

/// Framebuffer location in the 32-bit MMIO hole (mapped as RAM).
const FRAMEBUFFER_BASE: u64 = 0xE000_0000;

/// Kernel parameters every native guest needs.
pub const BASE_CMDLINE: &str = "console=ttyS0 reboot=k panic=-1 pci=off no_timer_check tsc=reliable \
     i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd";

pub struct VmSpec {
    pub cpus: u32,
    pub memory_mib: u64,
    pub kernel: Vec<u8>,
    pub initrd: Option<Vec<u8>>,
    /// Additional kernel parameters (appended to [`BASE_CMDLINE`]).
    pub cmdline: String,
    /// Width/height of a linear framebuffer, `None` for console-only guests.
    pub framebuffer: Option<(u32, u32)>,
    pub serial_sink: SerialSink,
    /// Disks attached as virtio-blk (`/dev/vda`, `/dev/vdb`, ...).
    pub disks: Vec<DiskSpec>,
}

#[derive(Debug, Clone)]
pub struct DiskSpec {
    pub path: std::path::PathBuf,
    pub format: vc_disk::NativeFormat,
    pub read_only: bool,
}

const VIRTIO_MMIO_BASE: u64 = 0xD000_0000;
/// IOAPIC pins for virtio devices (avoiding the ISA RTC on 8 and SCI on 9).
const VIRTIO_IRQS: [u8; 9] = [5, 6, 7, 10, 11, 12, 13, 14, 15];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// Guest powered off (or halted with interrupts disabled).
    PowerOff,
    /// Guest requested a reboot (keyboard controller reset / triple fault).
    Reboot,
    /// Host asked to quit.
    HostQuit,
    /// Unrecoverable error.
    Crash(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Running,
    Paused,
    Stopping,
}

struct Control {
    /// Run state and stop reason.
    state: Mutex<(RunState, Option<StopReason>)>,
    cv: Condvar,
}

struct Shared {
    // Field order matters for drop: devices (holding partition references)
    // first, then the partition, then guest memory.
    bus: Bus,
    partition: Arc<Partition>,
    control: Control,
    cpus: u32,
    tsc_hz: u64,
    apic_hz: u64,
    /// Set once the host asked for a graceful shutdown: the guest's
    /// Ctrl+Alt+Del reboot then counts as power off.
    shutdown_requested: AtomicBool,
    mem: Arc<GuestMemory>,
}

pub struct Vm {
    shared: Arc<Shared>,
    serial: Arc<Mutex<Serial>>,
    i8042: Arc<Mutex<I8042>>,
    framebuffer: Option<FramebufferInfo>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Vm {
    pub fn new(spec: &VmSpec) -> Result<Arc<Vm>> {
        let probe = crate::probe();
        if !probe.available {
            anyhow::bail!("{}", probe.detail);
        }
        let tsc_hz = probe.tsc_frequency_hz.unwrap_or(2_000_000_000);
        let apic_hz = probe.apic_frequency_hz.unwrap_or(100_000_000);

        let mut cpuid_leaves = vec![0x1];
        cpuid_leaves.extend(0x4000_0000..=0x4000_0010);
        let partition = Arc::new(Partition::new(&PartitionOptions {
            cpus: spec.cpus,
            local_apic: true,
            extended_exits: sys::extended_exits::X64_CPUID | sys::extended_exits::X64_MSR,
            cpuid_exit_leaves: cpuid_leaves,
        })?);

        let layout = MemoryLayout::for_size(spec.memory_mib << 20);
        let mut ranges = layout.ranges();
        let framebuffer = spec.framebuffer.map(|(width, height)| FramebufferInfo {
            base: FRAMEBUFFER_BASE,
            width,
            height,
        });
        if let Some(fb) = framebuffer {
            ranges.push((fb.base, (fb.size() + 0xFFF) & !0xFFF));
        }
        let mem = Arc::new(GuestMemory::new(&ranges)?);
        partition.map_memory(&mem)?;

        // Devices
        let ioapic = Arc::new(Mutex::new(IoApic::new(partition.clone(), spec.cpus as u8)));
        let serial = Arc::new(Mutex::new(Serial::new(
            IrqLine::new(ioapic.clone(), COM1_IRQ),
            spec.serial_sink.clone(),
        )));
        let control = Control {
            state: Mutex::new((RunState::Running, None)),
            cv: Condvar::new(),
        };
        // Devices signal power events before `Shared` exists, so they go
        // through a late-bound weak reference.
        let shared_slot: Arc<Mutex<Option<std::sync::Weak<Shared>>>> = Arc::new(Mutex::new(None));
        let stopper = |reason: StopReason| -> Box<dyn Fn() + Send> {
            let slot = shared_slot.clone();
            Box::new(move || {
                if let Some(shared) = slot.lock().unwrap().as_ref().and_then(|w| w.upgrade()) {
                    shared.request_stop(reason.clone());
                }
            })
        };
        let i8042 = Arc::new(Mutex::new(I8042::new(
            IrqLine::new(ioapic.clone(), i8042::KBD_IRQ),
            stopper(StopReason::Reboot),
        )));
        let pm = AcpiPm::new(stopper(StopReason::PowerOff), stopper(StopReason::Reboot));

        let mut bus = Bus::default();
        bus.add_pio(COM1_BASE, 8, serial.clone());
        bus.add_pio(i8042::DATA_PORT, 5, i8042.clone());
        bus.add_pio(RTC_PORT, 2, Arc::new(Mutex::new(Rtc::new())));
        bus.add_pio(0x20, 2, Arc::new(Mutex::new(Pic::default())));
        bus.add_pio(0xA0, 2, Arc::new(Mutex::new(Pic::default())));
        bus.add_pio(acpi::PM_BASE_PORT, acpi::PM_PORT_COUNT, Arc::new(Mutex::new(pm)));
        let mut cmdline = BASE_CMDLINE.to_string();
        if spec.disks.len() > VIRTIO_IRQS.len() {
            anyhow::bail!("maximal {} Disks werden unterstützt", VIRTIO_IRQS.len());
        }
        for (i, d) in spec.disks.iter().enumerate() {
            let image = vc_disk::open(&d.path, d.format, d.read_only)
                .with_context(|| format!("Disk {} öffnen", d.path.display()))?;
            let base = VIRTIO_MMIO_BASE + i as u64 * virtio_blk::MMIO_SIZE;
            let irq = VIRTIO_IRQS[i];
            let dev = VirtioBlk::new(
                mem.clone(),
                image,
                format!("vcraft-disk{i}"),
                IrqLine::new(ioapic.clone(), irq),
            );
            bus.add_mmio(base, virtio_blk::MMIO_SIZE, Arc::new(Mutex::new(dev)));
            cmdline.push_str(&format!(" virtio_mmio.device=4K@{base:#x}:{irq}"));
        }
        bus.add_mmio(IOAPIC_BASE, IOAPIC_SIZE, ioapic);

        // Firmware tables and kernel
        mptable::write(&mem, spec.cpus)?;
        acpi::write(&mem, spec.cpus)?;
        if framebuffer.is_none() {
            cmdline.push_str(" nomodeset");
        }
        if !spec.cmdline.trim().is_empty() {
            cmdline.push(' ');
            cmdline.push_str(spec.cmdline.trim());
        }
        let boot_state = boot::load_linux(
            &mem,
            &layout,
            &BootImage {
                kernel: &spec.kernel,
                initrd: spec.initrd.as_deref(),
                cmdline: &cmdline,
                framebuffer,
            },
        )?;

        for vp in 0..spec.cpus {
            partition.create_vcpu(vp)?;
        }
        boot::setup_boot_cpu(&partition, 0, &boot_state)?;

        let shared = Arc::new(Shared {
            bus,
            partition,
            control,
            cpus: spec.cpus,
            tsc_hz,
            apic_hz,
            shutdown_requested: AtomicBool::new(false),
            mem,
        });
        *shared_slot.lock().unwrap() = Some(Arc::downgrade(&shared));

        Ok(Arc::new(Vm {
            shared,
            serial,
            i8042,
            framebuffer,
            threads: Mutex::new(Vec::new()),
        }))
    }

    /// Starts all vCPU threads.
    pub fn start(&self) -> Result<()> {
        let mut threads = self.threads.lock().unwrap();
        for vp in 0..self.shared.cpus {
            let shared = self.shared.clone();
            let handle = std::thread::Builder::new()
                .name(format!("vcpu{vp}"))
                .spawn(move || {
                    if let Err(e) = run_vcpu(&shared, vp) {
                        shared.request_stop(StopReason::Crash(format!("vCPU {vp}: {e:#}")));
                    }
                })
                .context("vCPU-Thread starten")?;
            threads.push(handle);
        }
        Ok(())
    }

    /// Blocks until the VM stopped and returns why.
    pub fn wait(&self) -> StopReason {
        let threads: Vec<_> = std::mem::take(&mut *self.threads.lock().unwrap());
        for t in threads {
            let _ = t.join();
        }
        self.shared
            .control
            .state
            .lock()
            .unwrap()
            .1
            .clone()
            .unwrap_or(StopReason::PowerOff)
    }

    pub fn state(&self) -> RunState {
        self.shared.control.state.lock().unwrap().0
    }

    pub fn pause(&self) {
        let mut st = self.shared.control.state.lock().unwrap();
        if st.0 == RunState::Running {
            st.0 = RunState::Paused;
            drop(st);
            self.shared.kick_all();
        }
    }

    pub fn resume(&self) {
        let mut st = self.shared.control.state.lock().unwrap();
        if st.0 == RunState::Paused {
            st.0 = RunState::Running;
            self.shared.control.cv.notify_all();
        }
    }

    pub fn stop(&self, reason: StopReason) {
        self.shared.request_stop(reason);
    }

    /// Graceful shutdown: the guest sees Ctrl+Alt+Del and reboots cleanly,
    /// which is then treated as power off.
    pub fn request_shutdown(&self) {
        self.shared.shutdown_requested.store(true, Ordering::SeqCst);
        self.ctrl_alt_del();
    }

    /// Sends Ctrl+Alt+Del to the guest.
    pub fn ctrl_alt_del(&self) {
        self.i8042.lock().unwrap().ctrl_alt_del();
    }

    /// Injects PS/2 scancodes (set 1).
    pub fn send_scancodes(&self, codes: &[u8]) {
        self.i8042.lock().unwrap().inject_scancodes(codes);
    }

    /// Sends bytes to the guest's serial console.
    pub fn serial_input(&self, bytes: &[u8]) {
        self.serial.lock().unwrap().push_input(bytes);
    }

    pub fn framebuffer(&self) -> Option<FramebufferInfo> {
        self.framebuffer
    }

    /// Copies the framebuffer as RGBA.
    pub fn framebuffer_rgba(&self) -> Option<(u32, u32, Vec<u8>)> {
        let fb = self.framebuffer?;
        let mut data = vec![0u8; fb.size() as usize];
        self.shared.mem.read(fb.base, &mut data).ok()?;
        for px in data.chunks_exact_mut(4) {
            px.swap(0, 2); // BGRX -> RGBX
            px[3] = 0xFF;
        }
        Some((fb.width, fb.height, data))
    }

    pub fn cpus(&self) -> u32 {
        self.shared.cpus
    }
}

impl Shared {
    fn request_stop(&self, reason: StopReason) {
        let reason = match reason {
            StopReason::Reboot if self.shutdown_requested.load(Ordering::SeqCst) => {
                StopReason::PowerOff
            }
            r => r,
        };
        let mut st = self.control.state.lock().unwrap();
        if st.0 != RunState::Stopping {
            st.0 = RunState::Stopping;
            st.1 = Some(reason);
        }
        self.control.cv.notify_all();
        drop(st);
        self.kick_all();
    }

    fn kick_all(&self) {
        for vp in 0..self.cpus {
            self.partition.cancel_run(vp);
        }
    }

    /// Waits while paused; returns false once the VM is stopping.
    fn wait_runnable(&self) -> bool {
        let mut st = self.control.state.lock().unwrap();
        loop {
            match st.0 {
                RunState::Running => return true,
                RunState::Stopping => return false,
                RunState::Paused => st = self.control.cv.wait(st).unwrap(),
            }
        }
    }

    fn is_ram(&self, gpa: u64, len: usize) -> bool {
        self.mem.is_ram(gpa, len)
    }
}

// ---------------------------------------------------------------------------
// vCPU loop
// ---------------------------------------------------------------------------

const VMWARE_BACKDOOR_PORT: u16 = 0x5658;
const VMWARE_MAGIC: u64 = 0x564D_5868;

struct EmuContext<'a> {
    shared: &'a Shared,
    vp: u32,
}

struct Emulator {
    handle: sys::Handle,
    api: &'static sys::Api,
}

impl Emulator {
    fn new(api: &'static sys::Api) -> Result<Self> {
        let callbacks = sys::EmulatorCallbacks {
            size: std::mem::size_of::<sys::EmulatorCallbacks>() as u32,
            reserved: 0,
            io_port: emu_io_port,
            memory: emu_memory,
            get_registers: emu_get_registers,
            set_registers: emu_set_registers,
            translate_gva_page: emu_translate_gva,
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: valid callback table and out pointer.
        sys::check(
            unsafe { (api.emulator_create)(&callbacks, &mut handle) },
            "WHvEmulatorCreateEmulator",
        )?;
        Ok(Emulator { handle, api })
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        // SAFETY: handle created by WHvEmulatorCreateEmulator.
        unsafe { (self.api.emulator_destroy)(self.handle) };
    }
}

fn run_vcpu(shared: &Shared, vp: u32) -> Result<()> {
    let partition = &shared.partition;
    let emulator = Emulator::new(partition.api())?;
    let mut exit = RunVpExitContext::default();
    let mut ctx = EmuContext { shared, vp };

    // Application processors start in "wait for SIPI"; the hypervisor's
    // local APIC emulation handles INIT/SIPI from the boot CPU.
    while shared.wait_runnable() {
        partition.run(vp, &mut exit)?;
        match exit.exit_reason {
            exit_reason::X64_IO_PORT_ACCESS => {
                let io = *exit.io_port();
                let is_string = io.access_info & 0x10 != 0;
                if is_string {
                    emulate(&emulator, &mut ctx, &exit, true)?;
                } else {
                    handle_simple_io(shared, vp, &exit, &io)?;
                }
            }
            exit_reason::MEMORY_ACCESS => emulate(&emulator, &mut ctx, &exit, false)?,
            exit_reason::X64_CPUID => handle_cpuid(shared, vp, &exit)?,
            exit_reason::X64_MSR_ACCESS => {
                let msr = *exit.msr();
                if msr.access_info & 1 == 0 {
                    partition.set_registers(
                        vp,
                        &[reg::RAX, reg::RDX],
                        &[RegisterValue::u64(0), RegisterValue::u64(0)],
                    )?;
                }
                advance_rip(shared, vp, &exit)?;
            }
            exit_reason::X64_HALT => {
                // With the emulated LAPIC, HLT only exits when the guest can
                // never be woken up again (interrupts disabled): power off.
                if exit.vp_context.rflags & (1 << 9) == 0 {
                    if vp == 0 {
                        shared.request_stop(StopReason::PowerOff);
                    } else {
                        return Ok(());
                    }
                }
            }
            exit_reason::X64_APIC_EOI | exit_reason::X64_INTERRUPT_WINDOW => {}
            exit_reason::CANCELED => {}
            exit_reason::UNRECOVERABLE_EXCEPTION => {
                // Triple fault: real hardware resets.
                shared.request_stop(StopReason::Reboot);
            }
            exit_reason::INVALID_VP_REGISTER_VALUE => {
                anyhow::bail!("ungültiger Registerzustand (RIP {:#x})", exit.vp_context.rip)
            }
            exit_reason::UNSUPPORTED_FEATURE => {
                anyhow::bail!("vom Hypervisor nicht unterstützte Funktion ({:#x})", exit.first_u32())
            }
            other => anyhow::bail!("unbekannter VM-Exit {other:#x} bei RIP {:#x}", exit.vp_context.rip),
        }
    }
    Ok(())
}

fn advance_rip(shared: &Shared, vp: u32, exit: &RunVpExitContext) -> Result<()> {
    let rip = exit.vp_context.rip + exit.vp_context.instruction_length();
    shared.partition.set_register(vp, reg::RIP, RegisterValue::u64(rip))
}

fn handle_simple_io(
    shared: &Shared,
    vp: u32,
    exit: &RunVpExitContext,
    io: &sys::IoPortAccessContext,
) -> Result<()> {
    let size = ((io.access_info >> 1) & 0x7) as usize;
    let size = size.clamp(1, 4);
    let is_write = io.access_info & 1 != 0;
    let port = io.port_number;

    if port == VMWARE_BACKDOOR_PORT && !is_write && io.rax & 0xFFFF_FFFF == VMWARE_MAGIC {
        return vmware_backdoor(shared, vp, exit);
    }

    if is_write {
        shared.bus.pio_write(port, &io.rax.to_le_bytes()[..size]);
        advance_rip(shared, vp, exit)
    } else {
        let mut buf = [0xFFu8; 4];
        shared.bus.pio_read(port, &mut buf[..size]);
        let value = u32::from_le_bytes(buf) as u64;
        let rax = match size {
            1 => (io.rax & !0xFF) | (value & 0xFF),
            2 => (io.rax & !0xFFFF) | (value & 0xFFFF),
            _ => value & 0xFFFF_FFFF,
        };
        let rip = exit.vp_context.rip + exit.vp_context.instruction_length();
        shared.partition.set_registers(
            vp,
            &[reg::RAX, reg::RIP],
            &[RegisterValue::u64(rax), RegisterValue::u64(rip)],
        )
    }
}

/// VMware "backdoor" I/O port. Linux uses it (as VMware guest) to learn the
/// TSC and local APIC timer frequencies, so it never needs a PIT.
fn vmware_backdoor(shared: &Shared, vp: u32, exit: &RunVpExitContext) -> Result<()> {
    let rcx = shared.partition.get_register(vp, reg::RCX)?.low;
    const UNSUPPORTED: u64 = 0xFFFF_FFFF;
    let (rax, rbx, rcx_out, rdx) = match rcx & 0xFFFF {
        // GETVERSION
        10 => (6, VMWARE_MAGIC, 2, 0),
        // GETHZ: TSC frequency in ebx:eax, APIC bus frequency in ecx.
        45 => (
            shared.tsc_hz & 0xFFFF_FFFF,
            shared.tsc_hz >> 32,
            shared.apic_hz.min(u32::MAX as u64),
            0,
        ),
        _ => (UNSUPPORTED, UNSUPPORTED, UNSUPPORTED, 0),
    };
    let rip = exit.vp_context.rip + exit.vp_context.instruction_length();
    shared.partition.set_registers(
        vp,
        &[reg::RAX, reg::RBX, reg::RCX, reg::RDX, reg::RIP],
        &[
            RegisterValue::u64(rax),
            RegisterValue::u64(rbx),
            RegisterValue::u64(rcx_out),
            RegisterValue::u64(rdx),
            RegisterValue::u64(rip),
        ],
    )
}

fn handle_cpuid(shared: &Shared, vp: u32, exit: &RunVpExitContext) -> Result<()> {
    let c = *exit.cpuid();
    let leaf = c.rax as u32;
    let (mut a, mut b, mut cx, mut d) = (
        c.default_result_rax,
        c.default_result_rbx,
        c.default_result_rcx,
        c.default_result_rdx,
    );
    match leaf {
        0x1 => {
            cx |= 1 << 31; // hypervisor present
            cx &= !(1 << 21); // no x2APIC: we run the xAPIC emulation
        }
        0x4000_0000 => {
            // Present ourselves as VMware-compatible platform (see backdoor).
            a = 0x4000_0010;
            b = u32::from_le_bytes(*b"VMwa") as u64;
            cx = u32::from_le_bytes(*b"reVM") as u64;
            d = u32::from_le_bytes(*b"ware") as u64;
        }
        0x4000_0010 => {
            a = shared.tsc_hz / 1000;
            b = shared.apic_hz / 1000;
            cx = 0;
            d = 0;
        }
        0x4000_0001..=0x4000_000F => {
            a = 0;
            b = 0;
            cx = 0;
            d = 0;
        }
        _ => {}
    }
    let rip = exit.vp_context.rip + exit.vp_context.instruction_length();
    shared.partition.set_registers(
        vp,
        &[reg::RAX, reg::RBX, reg::RCX, reg::RDX, reg::RIP],
        &[
            RegisterValue::u64(a & 0xFFFF_FFFF),
            RegisterValue::u64(b & 0xFFFF_FFFF),
            RegisterValue::u64(cx & 0xFFFF_FFFF),
            RegisterValue::u64(d & 0xFFFF_FFFF),
            RegisterValue::u64(rip),
        ],
    )
}

fn emulate(emulator: &Emulator, ctx: &mut EmuContext, exit: &RunVpExitContext, io: bool) -> Result<()> {
    let mut status = 0u32;
    let ctx_ptr = ctx as *mut EmuContext as *mut c_void;
    // SAFETY: exit payload matches the exit reason; ctx outlives the call.
    let hr = unsafe {
        if io {
            (emulator.api.emulator_try_io)(
                emulator.handle,
                ctx_ptr,
                &exit.vp_context,
                exit.io_port(),
                &mut status,
            )
        } else {
            (emulator.api.emulator_try_mmio)(
                emulator.handle,
                ctx_ptr,
                &exit.vp_context,
                exit.memory_access(),
                &mut status,
            )
        }
    };
    sys::check(hr, "WHvEmulatorTry*Emulation")?;
    if status & sys::EMULATOR_STATUS_SUCCESS == 0 {
        let gpa = if io { 0 } else { exit.memory_access().gpa };
        anyhow::bail!(
            "Instruktions-Emulation fehlgeschlagen (Status {status:#x}, RIP {:#x}, GPA {gpa:#x})",
            exit.vp_context.rip
        );
    }
    Ok(())
}

const S_OK: Hresult = 0;
const E_FAIL: Hresult = 0x8000_4005u32 as i32;

unsafe extern "system" fn emu_io_port(ctx: *mut c_void, io: *mut sys::EmulatorIoAccessInfo) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let io = &mut *io;
    let size = (io.access_size as usize).clamp(1, 4);
    if io.direction == 0 {
        let mut buf = [0xFFu8; 4];
        ctx.shared.bus.pio_read(io.port, &mut buf[..size]);
        io.data = u32::from_le_bytes(buf);
    } else {
        ctx.shared.bus.pio_write(io.port, &io.data.to_le_bytes()[..size]);
    }
    S_OK
}

unsafe extern "system" fn emu_memory(
    ctx: *mut c_void,
    access: *mut sys::EmulatorMemoryAccessInfo,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let m = &mut *access;
    let size = (m.access_size as usize).min(8);
    let shared = ctx.shared;
    if m.direction == 0 {
        if shared.is_ram(m.gpa, size) {
            if shared.mem.read(m.gpa, &mut m.data[..size]).is_err() {
                return E_FAIL;
            }
        } else {
            shared.bus.mmio_read(m.gpa, &mut m.data[..size]);
        }
    } else if shared.is_ram(m.gpa, size) {
        if shared.mem.write(m.gpa, &m.data[..size]).is_err() {
            return E_FAIL;
        }
    } else {
        shared.bus.mmio_write(m.gpa, &m.data[..size]);
    }
    S_OK
}

unsafe extern "system" fn emu_get_registers(
    ctx: *mut c_void,
    names: *const u32,
    count: u32,
    values: *mut RegisterValue,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let names = std::slice::from_raw_parts(names, count as usize);
    let values = std::slice::from_raw_parts_mut(values, count as usize);
    match ctx.shared.partition.get_registers(ctx.vp, names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn emu_set_registers(
    ctx: *mut c_void,
    names: *const u32,
    count: u32,
    values: *const RegisterValue,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    let names = std::slice::from_raw_parts(names, count as usize);
    let values = std::slice::from_raw_parts(values, count as usize);
    match ctx.shared.partition.set_registers(ctx.vp, names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

unsafe extern "system" fn emu_translate_gva(
    ctx: *mut c_void,
    gva: u64,
    flags: u32,
    result: *mut u32,
    gpa: *mut u64,
) -> Hresult {
    let ctx = &*(ctx as *const EmuContext);
    match ctx.shared.partition.translate_gva(ctx.vp, gva, flags) {
        Ok((code, addr)) => {
            *result = code;
            *gpa = addr;
            S_OK
        }
        Err(_) => E_FAIL,
    }
}
