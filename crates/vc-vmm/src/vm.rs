//! The native virtual machine: hypervisor VM + memory + devices + vCPU threads.
//!
//! Two boot modes share one PC-like platform (i440FX/PIIX PCI, IOAPIC,
//! UART, i8042, RTC, ACPI PM, virtio-pci devices):
//!
//! * **Linux direct boot** – the VMM acts as firmware: it writes ACPI/MP
//!   tables, assigns PCI resources and enters the kernel in 64-bit mode.
//! * **UEFI** – OVMF runs from emulated flash at the top of 4 GiB and gets
//!   memory map, ACPI tables and boot order through `fw_cfg`.
//! * **BIOS** – SeaBIOS runs from ROM (aliased at 0xE0000) with the same
//!   `fw_cfg` interface; the platform adds what real-mode software needs:
//!   the 8259 PIC, a PIIX3 IDE controller and a legacy VGA.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use anyhow::{Context, Result};

use crate::acpi::{self, AcpiTables};
use crate::ahci::{self, Ahci};
use crate::nvme::Nvme;
use crate::tpm::{TpmCrb, TPM_CRB_BASE, TPM_CRB_SIZE};
use crate::ata::{AtaDrive, DriveKind};
use crate::blkio::Quiesce;
use crate::boot::{self, BootImage, FramebufferInfo, MemoryLayout, HIGH_MEM_START};
use crate::bus::{Bus, IrqLine};
use crate::devices::i8042::{self, I8042};
use crate::cpulimit::{self, Budget, CpuClocks, Step};
use crate::disklimit::Limiter;
use crate::devices::ioapic::{ioapic_id, IoApic, IOAPIC_BASE, IOAPIC_SIZE};
use crate::devices::legacy::{AcpiPm, ApmPorts, DebugCon, Pic, APM_PORT, DEBUGCON_PORT};
use crate::devices::pic::{DualPic, PicPort, PicPortKind, ELCR_PORT, MASTER_PORT, SLAVE_PORT};
use crate::devices::pit::{Pit, SpeakerPort, PIT_PORT, SPEAKER_PORT};
use crate::devices::pvpanic::{PanicEvent, PvPanic, PVPANIC_PORT};
use crate::devices::rtc::{Rtc, RTC_IRQ, RTC_PORT};
use crate::e1000::E1000;
use crate::hda::Hda;
use crate::ide::{self, Ide, IdePort};
use crate::smbios;
use crate::usb::{self, Uhci};
use crate::xhci::{UsbDevice, Xhci};
use crate::devices::serial::{Serial, SerialSink, COM1_BASE, COM1_IRQ};
use crate::flash::Flash;
use crate::fw_cfg::{FwCfg, FW_CFG_PORT, FW_CFG_PORT_COUNT};
use crate::largepages::{self, LargePageStatus};
use crate::memory::{GuestMemory, HostBuffer};
use crate::mptable;
use crate::nat::{self, NatConfig};
use crate::stats::{CountingDisk, Stats};
use crate::hv::{self, BackdoorRegs, CpuidChange, CpuidPatch, ExitHandler, HvVm, MapFlags, Reg, RegValue, Segment, VcpuExit, VmOptions};
use crate::pci::{self, PciBus, PciConfigPorts, PciDevice, PciSlot};
use crate::screen::Screen;
use crate::guest_rpc::{self, GuestRpc};
use crate::svga::{RamFb, SharedRamFb, VmwareSvga};
use crate::vga::{self, DispiPorts, LegacyVga, StdVga, VgaPorts, VgaWindow};
use vc_core::guestcrash::GuestCrash;
use vc_core::{GuestCrashAction, Rect};
use crate::vmstate::DiskSlot;
use crate::virtio::balloon::{Balloon, BalloonHandle};
use crate::virtio::blk::Block;
use crate::virtio::fs::Fs;
use crate::virtio::net::{Net, RxQueue};
use crate::virtio::rng::Rng;
use crate::virtio::vsock::{Hub, Vsock};
use crate::virtio::VirtioPci;

/// Framebuffer location for direct kernel boot (mapped as RAM).
const FRAMEBUFFER_BASE: u64 = 0xE000_0000;
/// PCI resources assigned by the VMM for direct kernel boot.
const PCI_MMIO_BASE: u64 = 0xC000_0000;
const PCI_IO_BASE: u64 = 0xC000;

/// PCI device numbers on bus 0.
const SLOT_VGA: u8 = 2;
const SLOT_NET: u8 = 3;
const SLOT_FIRST_DISK: u8 = 4;
/// Intel HD Audio (above the virtio-blk slots, below the NVMe controllers).
const SLOT_AUDIO: u8 = 0x17;

/// Kernel parameters every directly booted guest needs.
pub const BASE_CMDLINE: &str = "console=ttyS0 reboot=k panic=-1 no_timer_check tsc=reliable \
     i8042.noaux i8042.nomux i8042.nopnp i8042.dumbkbd";

pub enum BootSpec {
    Linux {
        kernel: Vec<u8>,
        initrd: Option<Vec<u8>>,
        /// Additional kernel parameters (appended to [`BASE_CMDLINE`]).
        cmdline: String,
    },
    Uefi {
        /// OVMF code volume (`OVMF_CODE.fd`).
        code: Vec<u8>,
        /// Current variable store contents.
        vars: Vec<u8>,
        /// Where variable changes are persisted.
        vars_path: PathBuf,
    },
    /// Legacy BIOS (SeaBIOS).
    Bios {
        /// BIOS image (128 or 256 KiB), mapped to the top of 4 GiB.
        bios: Vec<u8>,
        /// Option ROM of the VGA adapter (SeaVGABIOS).
        vga_rom: Vec<u8>,
    },
}

/// Emulated display adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoModel {
    /// Bochs/QEMU stdvga (VBE).
    #[default]
    Std,
    /// VMware SVGA II (Linux `vmwgfx`).
    Svga,
}

pub struct VmSpec {
    pub uuid: [u8; 16],
    pub cpus: u32,
    pub memory_mib: u64,
    pub boot: BootSpec,
    /// Graphical output: simple framebuffer (Linux) or a display adapter (firmware boots).
    pub graphics: bool,
    /// Display adapter for firmware boots.
    pub video: VideoModel,
    /// SVGA3D on the host GPU (VMware SVGA adapter only).
    pub accel3d: bool,
    /// Monitors of the VMware SVGA adapter (1 to `svga::MAX_MONITORS`).
    pub monitors: usize,
    pub serial_sink: SerialSink,
    /// Disks and CD/DVD drives in boot order.
    pub disks: Vec<DiskSpec>,
    pub network: Option<NetSpec>,
    /// The guest's RTC shows the host's local time (Windows) instead of UTC.
    pub rtc_local_time: bool,
    /// Also send Ctrl+Alt+Del on a graceful shutdown request (for Linux
    /// guests without ACPI button handling; Windows would show its
    /// security screen).
    pub shutdown_ctrl_alt_del: bool,
    /// USB tablet (absolute pointer) on a UHCI controller.
    pub usb_tablet: bool,
    /// Intel HD Audio with host output through WASAPI.
    pub audio: bool,
    /// Host microphone as the HDA codec's input (needs `audio`).
    pub audio_input: bool,
    /// xHCI controller for USB passthrough devices.
    pub usb_xhci: bool,
    /// The guest is Windows (resolution requests need no Linux desktop workarounds).
    pub windows_guest: bool,
    /// TPM 2.0 on the CRB interface.
    pub tpm: Option<TpmSpec>,
    /// Shared host folders (one virtio-fs device each).
    pub shares: Vec<ShareSpec>,
    /// virtio-balloon; the flag turns free page reporting on.
    pub balloon: Option<bool>,
    /// virtio-rng fed by the host's random source.
    pub rng: bool,
    /// virtio-vsock, connected with the clients of this hub.
    pub vsock: Option<Arc<Hub>>,
    /// pvpanic device: what to do when the guest crashes (`None`: no device).
    pub guest_crash: Option<GuestCrashSpec>,
    /// Hyper-V enlightenments (paravirtual clock, timers, APIC assist) where
    /// the hypervisor offers them; see [`hv::hyperv`].
    pub enlightenments: bool,
    /// Processor model of the guest ([`hv::cpumodel`]).
    pub cpu_model: hv::cpumodel::CpuModel,
    /// Nested virtualization (VT-x/AMD-V for the guest); a host that cannot
    /// nest refuses the VM.
    pub nested: bool,
    /// Host logical processor of every vCPU thread ([`crate::pinning`]).
    pub cpu_pinning: Option<Vec<u32>>,
    /// CPU time in percent of the vCPUs ([`crate::cpulimit`]).
    pub cpu_limit: Option<u32>,
    /// 2 MiB pages for the guest's memory ([`crate::largepages`]).
    pub large_pages: vc_core::LargePages,
}

/// Reaction to a crash of the guest system.
#[derive(Clone)]
pub struct GuestCrashSpec {
    pub action: GuestCrashAction,
    /// Told about every crash, on the vCPU thread and before the action.
    pub report: Arc<dyn Fn(&GuestCrash) + Send + Sync>,
}

#[derive(Debug, Clone)]
pub struct ShareSpec {
    pub tag: String,
    pub path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TpmSpec {
    /// File with the TPM's persistent state (`None`: forgotten at power-off).
    pub state: Option<PathBuf>,
    /// Encrypts the state file (`None`: plain, see `vc_core::tpmkey`).
    /// Also encrypts the machine state of live snapshots.
    pub key: Option<vc_tpm::StateKey>,
    /// Opens encrypted volatile state in live snapshots.
    pub volatile_key: Option<vc_tpm::StateKey>,
    /// Directory of the CA that certifies the EK (`vc_tpm::EkCa`, created
    /// there if needed); `None`: no EK certificates.
    pub ek_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskBus {
    /// virtio-blk (fast, needs drivers on Windows)
    #[default]
    Virtio,
    /// SATA port on the AHCI controller (drivers everywhere)
    Sata,
    /// NVMe controller with one namespace (own PCI function per disk)
    Nvme,
    /// Legacy IDE channel of the PIIX3 (for guests without AHCI drivers)
    Ide,
}

pub use crate::disklimit::DiskLimits;

#[derive(Debug, Clone)]
pub struct DiskSpec {
    pub path: PathBuf,
    pub format: vc_disk::NativeFormat,
    pub read_only: bool,
    pub bus: DiskBus,
    /// ATAPI CD/DVD drive with an ISO image (SATA only).
    pub cdrom: bool,
    /// Bytes and operations per second (not for CD/DVD drives).
    pub limits: DiskLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NicModel {
    #[default]
    VirtioNet,
    /// Intel 82540EM, supported by Windows out of the box
    E1000,
}

#[derive(Debug, Clone)]
pub struct NetSpec {
    pub mac: [u8; 6],
    /// TCP port forwards: host port → guest port.
    pub tcp_forwards: Vec<(u16, u16)>,
    /// UDP port forwards: host port → guest port.
    pub udp_forwards: Vec<(u16, u16)>,
    pub backend: NetBackend,
    pub model: NicModel,
}

/// How the NIC model reaches the outside world.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetBackend {
    /// User-mode NAT (`nat.rs`), port forwards apply.
    Nat,
    /// Npcap bridge to the named host adapter (`bridge.rs`); the flag forces
    /// MAC address translation on or off (None: on for Wi-Fi adapters).
    Bridged(String, Option<bool>),
    /// Named VM-to-VM network (`netswitch.rs`); with `host_only` the host
    /// takes part (DHCP, port forwards).
    Switch { name: String, host_only: bool },
}

const MAX_DISKS: usize = 16;
/// AHCI controller position (like the ICH9 SATA function on real boards).
const SLOT_AHCI: u8 = 0x1F;
/// xHCI controller (above the virtio disk slots, below the NVMe functions).
const SLOT_XHCI: u8 = 0x16;
/// virtio-balloon, just below the xHCI controller.
pub(crate) const SLOT_BALLOON: u8 = 0x15;
/// virtio-rng. The device numbers are all spoken for (disks and shared
/// folders grow into the range below the balloon), so the small devices are
/// further functions of the PIIX3, which every VM has as 00:01.0: they exist
/// without the balloon or any other device and move nothing.
pub(crate) const DEVFN_RNG: u8 = (1 << 3) | 4;
pub(crate) const DEVFN_VSOCK: u8 = (1 << 3) | 6;
/// NVMe controllers occupy the slots below the AHCI function.
const SLOT_FIRST_NVME: u8 = 0x18;
const MAX_NVME: usize = (SLOT_AHCI - SLOT_FIRST_NVME) as usize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// Guest powered off (or halted with interrupts disabled).
    PowerOff,
    /// Guest requested a reboot (keyboard controller reset / triple fault).
    Reboot,
    /// Host asked to quit.
    HostQuit,
    /// The guest crashed and the VM is set to power off then.
    GuestCrash,
    /// Unrecoverable error.
    Crash(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Running,
    Paused,
    Stopping,
}

struct ControlState {
    run: RunState,
    reason: Option<StopReason>,
    /// vCPU threads still running, and how many of them wait while paused.
    alive: u32,
    parked: u32,
    /// Over the CPU limit: the vCPUs wait although the VM runs.
    throttled: bool,
}

struct Control {
    state: Mutex<ControlState>,
    cv: Condvar,
}

pub(crate) struct Shared {
    // Field order matters for drop: devices (holding references to the
    // hypervisor VM) first, then the VM itself, then guest memory.
    pub(crate) bus: Bus,
    pub(crate) ioapic: Arc<Mutex<IoApic>>,
    /// 8259 PIC of a BIOS-booted VM, injected into vCPU 0 as ExtINT.
    pic: Option<Arc<Mutex<DualPic>>>,
    pub(crate) hv: Arc<dyn HvVm>,
    /// BIOS ROM mapped below 4 GiB (dropped after the hypervisor VM).
    _rom: Option<HostBuffer>,
    control: Control,
    pub(crate) cpus: u32,
    /// The guest has Hyper-V enlightenments (part of the saved machine).
    pub(crate) enlightened: bool,
    /// Processor model and the CPUID feature set the guest sees (part of
    /// saved states).
    pub(crate) cpu_model: hv::cpumodel::CpuModel,
    pub(crate) cpu_fingerprint: hv::cpumodel::CpuFingerprint,
    pub(crate) nested: bool,
    cpu_pinning: Option<Vec<u32>>,
    /// Percent; 100 is no limit.
    cpu_limit: AtomicU32,
    cpu_clocks: CpuClocks,
    pub(crate) large_pages: LargePageStatus,
    tsc_hz: u64,
    apic_hz: u64,
    /// Set once the host asked for a graceful shutdown: the guest's
    /// Ctrl+Alt+Del reboot then counts as power off.
    shutdown_requested: AtomicBool,
    /// open-vm-tools message channels (backdoor port).
    guest_rpc: Mutex<GuestRpc>,
    pub(crate) mem: Arc<GuestMemory>,
    /// Usage counters for `vc-stats`.
    pub(crate) stats: Arc<Stats>,
    /// The guest reported a crash since it booted.
    guest_crash: Mutex<Option<GuestCrash>>,
}

enum Display {
    None,
    Linear(FramebufferInfo),
    Vga(Arc<Mutex<StdVga>>),
    Svga(Arc<Mutex<VmwareSvga>>),
}

pub struct Vm {
    // Dropped first: closing the channel ends the NAT thread.
    _net: Option<NetHandle>,
    pub(crate) shared: Arc<Shared>,
    /// Writable disks, which a live snapshot closes and reopens.
    pub(crate) disks: Vec<(DiskSpec, DiskSlot)>,
    /// Disk I/O threads (AHCI ports, NVMe, virtio-blk) and held IDE commands.
    disk_io: Vec<Arc<dyn Quiesce>>,
    serial: Arc<Mutex<Serial>>,
    i8042: Arc<Mutex<I8042>>,
    pm: Arc<Mutex<AcpiPm>>,
    display: Display,
    pub(crate) flash: Option<Arc<Mutex<Flash>>>,
    /// Encrypts live snapshots: the TPM state's key, if it is encrypted.
    pub(crate) state_key: Option<vc_tpm::StateKey>,
    usb: Option<Arc<Mutex<Uhci>>>,
    xhci: Option<Arc<Mutex<Xhci>>>,
    shutdown_ctrl_alt_del: bool,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// Enforces the CPU limit, if there is one.
    limit_thread: Mutex<Option<JoinHandle<()>>>,
    /// Media slots of the CD/DVD drives (see `change_media`).
    cd_media: Vec<crate::ata::MediaSlot>,
    balloon: Option<BalloonHandle>,
    vsock: Option<(Arc<Hub>, Arc<Mutex<VirtioPci>>)>,
    mic: Option<crate::audio_in::MicControl>,
}

struct NetHandle {
    _thread: JoinHandle<()>,
}

type StopFn = Box<dyn Fn() + Send>;

impl Vm {
    pub fn new(spec: &VmSpec) -> Result<Arc<Vm>> {
        let probe = crate::probe();
        if !probe.available {
            anyhow::bail!("{}", probe.detail);
        }
        if spec.disks.len() > MAX_DISKS {
            anyhow::bail!("at most {MAX_DISKS} disks are supported");
        }
        let stats = Stats::new(spec.cpus, spec.memory_mib << 20);
        let tsc_hz = probe.tsc_frequency_hz.unwrap_or(2_000_000_000);
        let apic_hz = probe.apic_frequency_hz.unwrap_or(100_000_000);
        let uefi = matches!(spec.boot, BootSpec::Uefi { .. });
        let bios = matches!(spec.boot, BootSpec::Bios { .. });

        if spec.cpus == 0 || spec.cpus > hv::MAX_VCPUS {
            anyhow::bail!("{} vCPUs requested, 1 to {} are supported", spec.cpus, hv::MAX_VCPUS);
        }
        let enlightened = spec.enlightenments && probe.enlightenments.available();
        if spec.enlightenments && !enlightened {
            eprintln!("Hyper-V enlightenments: not offered by {} on this host, the VM runs without them", probe.name);
        } else if enlightened {
            eprintln!("Hyper-V enlightenments: {}", probe.enlightenments.summary());
        }
        let hv = hv::host().create_vm(&vm_options(spec.cpus, enlightened, spec.cpu_model, spec.nested))?;
        if spec.nested {
            eprintln!("Nested virtualization: {}", probe.nested.as_deref().unwrap_or_else(|e| e));
        }
        let cpu_fingerprint = check_cpu_model(&*hv, spec.cpu_model)?;
        if !spec.cpu_model.is_host() {
            let xsave = hv.cpuid(0xD, 0).unwrap_or([0; 4]);
            eprintln!(
                "CPU model {} ({}), XSAVE components {:#x}",
                spec.cpu_model.id(),
                cpu_fingerprint.vendor,
                xsave[0] as u64 | (xsave[3] as u64) << 32
            );
        }
        if spec.cpus > hv::MAX_XAPIC_VCPUS && !hv.x2apic() {
            anyhow::bail!("{} vCPUs need x2APIC, which {} does not offer here", spec.cpus, hv.hypervisor());
        }

        let layout = MemoryLayout::for_size(spec.memory_mib << 20);
        let mut ranges = layout.ranges();
        if bios {
            // The legacy VGA window 0xA0000-0xBFFFF is not RAM.
            let vga_end = vga::VGA_WINDOW + vga::VGA_WINDOW_SIZE;
            if layout.low_end < 2 << 20 {
                anyhow::bail!("BIOS boot needs at least 2 MiB of memory");
            }
            ranges[0] = (0, vga::VGA_WINDOW);
            ranges.insert(1, (vga_end, layout.low_end - vga_end));
        }
        let linear_fb = (!uefi && spec.graphics).then_some(FramebufferInfo {
            base: FRAMEBUFFER_BASE,
            width: 1024,
            height: 768,
        });
        if let Some(fb) = linear_fb {
            ranges.push((fb.base, (fb.size() + 0xFFF) & !0xFFF));
        }
        let large = largepages::decide(spec.large_pages, largepages::support())?;
        let mem = Arc::new(GuestMemory::with_large_pages(&ranges, large)?);
        let large_pages = largepages::status(spec.large_pages, largepages::support(), mem.large_pages());
        if spec.large_pages != vc_core::LargePages::Off {
            eprintln!("Large pages ({}): {}", large_pages.mode, large_pages.detail);
        }
        for (gpa, size, host) in mem.regions() {
            // SAFETY: the region is a live allocation that outlives the VM
            // (`Shared` drops the hypervisor VM before guest memory).
            unsafe { hv.map(host, gpa, size, MapFlags::RAM)? };
        }

        // Devices signal power events before `Shared` exists, so they go
        // through a late-bound weak reference.
        let shared_slot: Arc<Mutex<Option<std::sync::Weak<Shared>>>> = Arc::new(Mutex::new(None));
        let stopper = |reason: StopReason| -> StopFn {
            let slot = shared_slot.clone();
            Box::new(move || {
                if let Some(shared) = slot.lock().unwrap().as_ref().and_then(|w| w.upgrade()) {
                    shared.request_stop(reason.clone());
                }
            })
        };

        // Legacy platform devices. With a BIOS, ISA interrupts also reach
        // the 8259 PIC, whose output vCPU 0 picks up (see `run_vcpu`).
        let ioapic = Arc::new(Mutex::new(IoApic::new(hv.clone(), ioapic_id(spec.cpus))));
        let pic = bios.then(|| {
            let p = hv.clone();
            Arc::new(Mutex::new(DualPic::new(Box::new(move || p.kick(0)))))
        });
        let isa_irq = |irq: u8| IrqLine::isa(ioapic.clone(), pic.clone(), irq);
        let serial = Arc::new(Mutex::new(Serial::new(isa_irq(COM1_IRQ), spec.serial_sink.clone())));
        let i8042 = Arc::new(Mutex::new(I8042::new(
            isa_irq(i8042::KBD_IRQ),
            isa_irq(i8042::MOUSE_IRQ),
            stopper(StopReason::Reboot),
        )));
        let pm = Arc::new(Mutex::new(AcpiPm::new(stopper(StopReason::PowerOff), isa_irq(acpi::SCI_IRQ))));
        let pit = Arc::new(Mutex::new(Pit::new(isa_irq(0))));
        let mut bus = Bus::default();
        bus.add_pio(COM1_BASE, 8, serial.clone());
        // Port 0x61 sits inside the i8042's 0x60-0x64 range; the first
        // registered device wins.
        bus.add_pio(SPEAKER_PORT, 1, Arc::new(Mutex::new(SpeakerPort::new(pit.clone()))));
        bus.add_pio(i8042::DATA_PORT, 5, i8042.clone());
        bus.add_pio(PIT_PORT, 4, pit);
        let mut rtc = Rtc::with_memory(layout.low_end, layout.high_size, spec.rtc_local_time, isa_irq(RTC_IRQ));
        // SeaBIOS waits for this many application processors to check in.
        rtc.set_nvram(0x5F, (spec.cpus - 1) as u8);
        bus.add_pio(RTC_PORT, 2, Arc::new(Mutex::new(rtc)));
        match &pic {
            Some(p) => {
                bus.add_pio(MASTER_PORT, 2, Arc::new(Mutex::new(PicPort::new(p.clone(), PicPortKind::Master))));
                bus.add_pio(SLAVE_PORT, 2, Arc::new(Mutex::new(PicPort::new(p.clone(), PicPortKind::Slave))));
                bus.add_pio(ELCR_PORT, 2, Arc::new(Mutex::new(PicPort::new(p.clone(), PicPortKind::Elcr))));
                bus.add_pio(APM_PORT, 2, Arc::new(Mutex::new(ApmPorts::default())));
            }
            None => {
                bus.add_pio(MASTER_PORT, 2, Arc::new(Mutex::new(Pic::default())));
                bus.add_pio(SLAVE_PORT, 2, Arc::new(Mutex::new(Pic::default())));
            }
        }
        // Firmware and driver debug output (printed with VC_BIOS_LOG set).
        bus.add_pio(DEBUGCON_PORT, 1, Arc::new(Mutex::new(DebugCon::new())));
        if let Some(crash) = spec.guest_crash.clone() {
            let slot = shared_slot.clone();
            let on_event = Box::new(move |event| {
                let shared = slot.lock().unwrap().as_ref().and_then(|w| w.upgrade());
                if let Some(shared) = shared {
                    shared.guest_crashed(event, &crash);
                }
            });
            bus.add_pio(PVPANIC_PORT, 1, Arc::new(Mutex::new(PvPanic::new(on_event))));
        }
        let pm_base = acpi::pm_io_base(bios);
        bus.add_pio(pm_base, acpi::PM_PORT_COUNT, pm.clone());
        let mut pm_function = pci::pm_function(pm_base);
        if bios {
            // DEVACTB.APMC_EN: SMM counts as set up, so SeaBIOS does not
            // wait for an SMI handler (WHPX has no SMM).
            pm_function.cfg.set_u32(0x58, 1 << 25);
        }

        // PCI
        let mut slots: Vec<PciSlot> = vec![
            PciSlot { devfn: 0, dev: Arc::new(Mutex::new(pci::host_bridge())) },
            PciSlot { devfn: 1 << 3, dev: Arc::new(Mutex::new(pci::isa_bridge())) },
            PciSlot { devfn: (1 << 3) | 3, dev: Arc::new(Mutex::new(pm_function)) },
        ];
        // USB tablet on the PIIX3 UHCI function (00:01.2, INTD).
        let usb = spec.usb_tablet.then(|| {
            let uhci = Uhci::new(mem.clone(), ioapic.clone(), pci::intx_gsi(1, 3));
            slots.push(PciSlot { devfn: (1 << 3) | 2, dev: uhci.clone() });
            uhci
        });
        let mut mic = None;
        if spec.audio {
            let irq = IrqLine::new(ioapic.clone(), pci::intx_gsi(SLOT_AUDIO, 0));
            let sink = Box::new(crate::audio_out::AudioOut::new());
            let source = spec.audio_input.then(|| {
                let input = crate::audio_in::AudioIn::new();
                mic = Some(input.control());
                Box::new(input) as Box<dyn crate::hda::PcmSource>
            });
            let hda = Hda::new(mem.clone(), Box::new(move |level| irq.set_level(level)), Some(sink), source);
            slots.push(PciSlot { devfn: SLOT_AUDIO << 3, dev: hda });
        }
        let xhci = spec.usb_xhci.then(|| {
            let x = Xhci::new(mem.clone(), hv.clone(), ioapic.clone(), pci::intx_gsi(SLOT_XHCI, 0));
            slots.push(PciSlot { devfn: SLOT_XHCI << 3, dev: x.clone() });
            x
        });
        let mut display = linear_fb.map_or(Display::None, Display::Linear);
        // Firmware framebuffer of the VMware adapter under OVMF (see svga.rs).
        let ramfb: SharedRamFb = Arc::new(Mutex::new(None));
        if (uefi || bios) && spec.graphics {
            let legacy: Arc<Mutex<dyn LegacyVga>> = match spec.video {
                VideoModel::Std => {
                    let vga = Arc::new(Mutex::new(StdVga::new(hv.clone(), bios)?));
                    slots.push(PciSlot { devfn: SLOT_VGA << 3, dev: vga.clone() });
                    display = Display::Vga(vga.clone());
                    vga
                }
                VideoModel::Svga => {
                    let irq = IrqLine::new(ioapic.clone(), pci::intx_gsi(SLOT_VGA, 0));
                    let svga = VmwareSvga::new(hv.clone(), mem.clone(), bios, irq, ramfb.clone(), spec.accel3d, spec.monitors)?;
                    let svga = Arc::new(Mutex::new(svga));
                    slots.push(PciSlot { devfn: SLOT_VGA << 3, dev: svga.clone() });
                    display = Display::Svga(svga.clone());
                    svga
                }
            };
            if bios {
                bus.add_pio(vga::VGA_PORTS, vga::VGA_PORT_COUNT, Arc::new(Mutex::new(VgaPorts(legacy.clone()))));
                bus.add_pio(vga::DISPI_PORTS, vga::DISPI_PORT_COUNT, Arc::new(Mutex::new(DispiPorts(legacy.clone()))));
                bus.add_mmio(vga::VGA_WINDOW, vga::VGA_WINDOW_SIZE, Arc::new(Mutex::new(VgaWindow(legacy))));
            }
        }
        let mut net_parts = None;
        if let Some(n) = &spec.network {
            let (to_backend, from_guest) = mpsc::channel();
            let gsi = pci::intx_gsi(SLOT_NET, 0);
            let sink = match n.model {
                NicModel::VirtioNet => {
                    // One queue pair per vCPU (multiqueue), at most 8.
                    let pairs = (spec.cpus as usize).min(crate::virtio::net::MAX_QUEUE_PAIRS);
                    let (dev, rx) = Net::new(n.mac, pairs, to_backend);
                    let transport = Arc::new(Mutex::new(VirtioPci::new(
                        Box::new(dev),
                        mem.clone(),
                        hv.clone(),
                        Some((ioapic.clone(), gsi)),
                    )));
                    slots.push(PciSlot { devfn: SLOT_NET << 3, dev: transport.clone() });
                    virtio_frame_sink(transport, rx)
                }
                NicModel::E1000 => {
                    let (dev, rx) = E1000::new(n.mac, mem.clone(), ioapic.clone(), gsi, to_backend);
                    let dev = Arc::new(Mutex::new(dev));
                    slots.push(PciSlot { devfn: SLOT_NET << 3, dev: dev.clone() });
                    e1000_frame_sink(dev, rx)
                }
            };
            let counted = stats.clone();
            let sink: nat::FrameSink = Box::new(move |f| {
                counted.net_rx(f.len());
                sink(f)
            });
            net_parts = Some((sink, from_guest, n.clone()));
        }

        // Disks: virtio-blk functions from SLOT_FIRST_DISK, SATA drives on
        // the ports of one AHCI controller. Boot order follows `spec.disks`.
        let mut boot_order = String::new();
        let mut writable_disks = Vec::new();
        // I/O threads of the disk controllers, drained when the VM pauses.
        let mut disk_io: Vec<Arc<dyn Quiesce>> = Vec::new();
        let mut sata = Vec::new();
        let mut cd_media = Vec::new();
        // IDE: primary master/slave, secondary master/slave
        let mut ide_drives: [Option<AtaDrive>; 4] = Default::default();
        let mut virtio_slot = SLOT_FIRST_DISK;
        let mut nvme_count = 0;
        for (i, d) in spec.disks.iter().enumerate() {
            let mut image = crate::sandbox::open_disk(&d.path, d.format, d.read_only || d.cdrom)
                .with_context(|| format!("open disk {}", d.path.display()))?;
            if !d.read_only && !d.cdrom {
                let slot = DiskSlot::new(image);
                writable_disks.push((d.clone(), slot.clone()));
                image = Box::new(slot);
            }
            let image = CountingDisk::wrap(image, stats.clone());
            let limiter = Limiter::new(if d.cdrom { DiskLimits::default() } else { d.limits });
            if d.bus == DiskBus::Ide {
                // Disks from the primary master on, CD/DVD drives from the
                // secondary master on (where Windows setup expects them).
                let order = if d.cdrom { [2, 3, 0, 1] } else { [0, 1, 2, 3] };
                let pos = order
                    .into_iter()
                    .find(|&p| ide_drives[p].is_none())
                    .context("at most 4 IDE drives are supported")?;
                let kind = if d.cdrom { DriveKind::Cdrom } else { DriveKind::Disk };
                let drive = AtaDrive::new(kind, image, format!("VC{:02X}{:02X}{i:02}", spec.uuid[0], spec.uuid[1])).with_limiter(limiter);
                if d.cdrom {
                    cd_media.push(drive.media_slot());
                }
                ide_drives[pos] = Some(drive);
                boot_order.push_str(&format!("/pci@i0cf8/ide@1,1/drive@{:x}/disk@{:x}\n", pos / 2, pos % 2));
            } else if d.bus == DiskBus::Sata || d.cdrom {
                let port = sata.len();
                if port >= ahci::MAX_PORTS {
                    anyhow::bail!("at most {} SATA drives are supported", ahci::MAX_PORTS);
                }
                let kind = if d.cdrom { DriveKind::Cdrom } else { DriveKind::Disk };
                let drive = AtaDrive::new(kind, image, format!("VC{:02X}{:02X}{i:02}", spec.uuid[0], spec.uuid[1])).with_limiter(limiter);
                if d.cdrom {
                    cd_media.push(drive.media_slot());
                }
                sata.push(drive);
                boot_order.push_str(&format!("/pci@i0cf8/pci8086,2922@{SLOT_AHCI:x}/drive@{port:x}/disk@0\n"));
            } else if d.bus == DiskBus::Nvme {
                if nvme_count >= MAX_NVME {
                    anyhow::bail!("at most {MAX_NVME} NVMe disks are supported");
                }
                let slot = SLOT_FIRST_NVME + nvme_count as u8;
                nvme_count += 1;
                let serial = format!("VC{:02X}{:02X}{i:02}", spec.uuid[0], spec.uuid[1]);
                let nvme = Nvme::new(image, limiter, serial, mem.clone(), hv.clone(), ioapic.clone(), pci::intx_gsi(slot, 0));
                disk_io.push(nvme.quiesce());
                let nvme = Arc::new(Mutex::new(nvme));
                Nvme::bind(&nvme);
                slots.push(PciSlot { devfn: slot << 3, dev: nvme });
                boot_order.push_str(&format!("/pci@i0cf8/pci1b36,10@{slot:x}/namespace@1,0\n"));
            } else {
                let slot = virtio_slot;
                virtio_slot += 1;
                let block = Block::new(image, limiter, format!("vcraft-disk{i}"), mem.clone());
                let binder = block.binder();
                disk_io.push(block.quiesce());
                let transport = Arc::new(Mutex::new(VirtioPci::new(
                    Box::new(block),
                    mem.clone(),
                    hv.clone(),
                    Some((ioapic.clone(), pci::intx_gsi(slot, 0))),
                )));
                binder.bind(&transport);
                slots.push(PciSlot { devfn: slot << 3, dev: transport });
                boot_order.push_str(&format!("/pci@i0cf8/scsi@{slot:x}/disk@0,0\n"));
            }
        }
        for share in &spec.shares {
            let slot = virtio_slot;
            virtio_slot += 1;
            anyhow::ensure!(slot < SLOT_BALLOON, "too many PCI devices for the shared folders");
            let fs = Fs::new(&share.tag, &share.path, share.read_only)
                .with_context(|| format!("shared folder {}", share.path.display()))?;
            let transport = VirtioPci::new(
                Box::new(fs),
                mem.clone(),
                hv.clone(),
                Some((ioapic.clone(), pci::intx_gsi(slot, 0))),
            );
            slots.push(PciSlot { devfn: slot << 3, dev: Arc::new(Mutex::new(transport)) });
        }
        let balloon = spec.balloon.map(|reporting| {
            let (dev, shared) = Balloon::new(spec.memory_mib << 20, reporting, mem.clone());
            let transport = Arc::new(Mutex::new(VirtioPci::new(
                Box::new(dev),
                mem.clone(),
                hv.clone(),
                Some((ioapic.clone(), pci::intx_gsi(SLOT_BALLOON, 0))),
            )));
            slots.push(PciSlot { devfn: SLOT_BALLOON << 3, dev: transport.clone() });
            BalloonHandle::new(shared, transport)
        });
        if !sata.is_empty() || uefi {
            // Firmware boots always find a SATA controller (like real boards),
            // even without drives.
            let ahci = Ahci::new(sata, mem.clone(), hv.clone(), ioapic.clone(), pci::intx_gsi(SLOT_AHCI, 0));
            disk_io.extend(ahci.quiesce());
            let ahci = Arc::new(Mutex::new(ahci));
            Ahci::bind(&ahci);
            slots.push(PciSlot { devfn: SLOT_AHCI << 3, dev: ahci });
        }
        if bios || ide_drives.iter().any(Option::is_some) {
            // The PIIX3's IDE function (00:01.1) at the legacy ports.
            let irqs = [isa_irq(ide::PRIMARY_IRQ), isa_irq(ide::SECONDARY_IRQ)];
            let ide = Arc::new(Mutex::new(Ide::new(ide_drives, mem.clone(), irqs)));
            disk_io.extend(Ide::bind(&ide));
            for (channel, cmd, ctl) in [(0, ide::PRIMARY_CMD, ide::PRIMARY_CTL), (1, ide::SECONDARY_CMD, ide::SECONDARY_CTL)] {
                bus.add_pio(cmd, 8, Arc::new(Mutex::new(IdePort::new(ide.clone(), channel, false))));
                bus.add_pio(ctl, 1, Arc::new(Mutex::new(IdePort::new(ide.clone(), channel, true))));
            }
            slots.push(PciSlot { devfn: (1 << 3) | 1, dev: ide });
        }
        // Last, so that the resources assigned for a direct kernel boot stay
        // where they were without these devices.
        if spec.rng {
            let transport = VirtioPci::new(
                Box::new(Rng::default()),
                mem.clone(),
                hv.clone(),
                Some((ioapic.clone(), pci::intx_gsi(DEVFN_RNG >> 3, 0))),
            );
            slots.push(PciSlot { devfn: DEVFN_RNG, dev: Arc::new(Mutex::new(transport)) });
        }
        let vsock = spec.vsock.clone().map(|hub| {
            let transport = Arc::new(Mutex::new(VirtioPci::new(
                Box::new(Vsock::new(hub.clone())),
                mem.clone(),
                hv.clone(),
                Some((ioapic.clone(), pci::intx_gsi(DEVFN_VSOCK >> 3, 0))),
            )));
            slots.push(PciSlot { devfn: DEVFN_VSOCK, dev: transport.clone() });
            (hub, transport)
        });
        let pci_bus = PciBus::new(slots);
        bus.add_pio(pci::CONFIG_ADDRESS_PORT, 8, Arc::new(Mutex::new(PciConfigPorts::new(
            pci_bus.clone(),
            stopper(StopReason::Reboot),
        ))));
        bus.set_pci(pci_bus.clone());
        bus.add_mmio(IOAPIC_BASE, IOAPIC_SIZE, ioapic.clone());
        if let Some(t) = &spec.tpm {
            let crb = TpmCrb::new(t).context("TPM state")?;
            bus.add_mmio(TPM_CRB_BASE, TPM_CRB_SIZE, Arc::new(Mutex::new(crb)));
        }

        let acpi_tables = AcpiTables::build(spec.cpus, layout.low_end as u32, spec.tpm.is_some(), spec.guest_crash.is_some(), bios);
        let mut flash = None;
        let mut rom = None;
        // fw_cfg contents shared by OVMF and SeaBIOS.
        let firmware_config = |boot_order: String| {
            let mut fw = FwCfg::new(spec.cpus as u16, spec.memory_mib << 20, spec.uuid);
            let mut e820 = Vec::new();
            for (addr, size) in [(0, layout.low_end), (HIGH_MEM_START, layout.high_size)] {
                if size > 0 {
                    e820.extend_from_slice(&addr.to_le_bytes());
                    e820.extend_from_slice(&size.to_le_bytes());
                    e820.extend_from_slice(&1u32.to_le_bytes());
                }
            }
            fw.add_file("etc/e820", e820);
            fw.add_file("bootorder", boot_order.into_bytes());
            smbios::add_to_fw_cfg(
                &mut fw,
                spec.uuid,
                spec.cpus,
                &[(0, layout.low_end), (HIGH_MEM_START, layout.high_size)],
            );
            acpi_tables.add_to_fw_cfg(&mut fw);
            fw
        };
        // Architectural reset state: CS = F000 with base FFFF0000, so
        // execution starts at 0xFFFFFFF0 inside the firmware (hypervisors
        // differ in the CS base they reset to, WHPX uses the legacy 0xF0000).
        let reset_vector = |hv: &dyn HvVm| {
            hv.set_registers(
                0,
                &[
                    (Reg::Cs, RegValue::Segment(Segment { base: 0xFFFF_0000, limit: 0xFFFF, selector: 0xF000, attributes: 0x9B })),
                    (Reg::Rip, RegValue::U64(0xFFF0)),
                ],
            )
        };
        match &spec.boot {
            BootSpec::Linux { kernel, initrd, cmdline } => {
                pci_bus.assign_resources(PCI_MMIO_BASE, PCI_IO_BASE);
                mptable::write(&mem, spec.cpus)?;
                acpi_tables.write_to_memory(&mem, acpi::ACPI_BASE, acpi::ACPI_BASE + 0x40)?;
                let mut full = BASE_CMDLINE.to_string();
                if linear_fb.is_none() {
                    full.push_str(" nomodeset");
                }
                if !cmdline.trim().is_empty() {
                    full.push(' ');
                    full.push_str(cmdline.trim());
                }
                let boot_state = boot::load_linux(
                    &mem,
                    &layout,
                    &BootImage {
                        kernel,
                        initrd: initrd.as_deref(),
                        cmdline: &full,
                        framebuffer: linear_fb,
                    },
                )?;
                boot::setup_boot_cpu(&*hv, 0, &boot_state)?;
                if spec.cpus > hv::MAX_XAPIC_VCPUS {
                    for vp in 0..spec.cpus {
                        boot::enable_x2apic(&*hv, vp)?;
                    }
                }
            }
            BootSpec::Uefi { code, vars, vars_path } => {
                let f = Flash::new(hv.clone(), code, vars.clone(), vars_path.clone())?;
                let (base, len) = (f.base(), f.len());
                let f = Arc::new(Mutex::new(f));
                bus.add_mmio(base, len, f.clone());
                flash = Some(f);
                let mut fw = firmware_config(boot_order);
                if spec.graphics && spec.video == VideoModel::Svga {
                    // OVMF has no driver for the VMware adapter: QemuRamfbDxe
                    // provides the GOP in RAM and reports it here (needs DMA).
                    let ramfb = ramfb.clone();
                    fw.add_writable_file(
                        "etc/ramfb",
                        vec![0; 28],
                        Box::new(move |cfg| *ramfb.lock().unwrap() = RamFb::parse(cfg)),
                    );
                    fw.enable_dma(mem.clone());
                    bus.add_pio(FW_CFG_PORT, FW_CFG_PORT_COUNT, Arc::new(Mutex::new(fw)));
                } else {
                    bus.add_pio(FW_CFG_PORT, 2, Arc::new(Mutex::new(fw)));
                }
                reset_vector(&*hv)?;
            }
            BootSpec::Bios { bios: image, vga_rom } => {
                let size = image.len();
                if size == 0 || size % 0x1_0000 != 0 || size > 16 << 20 {
                    anyhow::bail!("invalid BIOS image size ({size} bytes)");
                }
                // ROM at the top of 4 GiB (reset vector); its last 128 KiB
                // also appear at 0xE0000-0xFFFFF. Real chipsets shadow that
                // alias into RAM on request (PAM registers); here it is RAM
                // from the start, holding the same contents.
                let buf = HostBuffer::new(size)?;
                buf.write(0, image);
                // SAFETY: the buffer lives in `Shared` after the hypervisor VM.
                unsafe { hv.map(buf.as_ptr(), 0x1_0000_0000 - size as u64, size as u64, MapFlags::ROM)? };
                rom = Some(buf);
                let low = size.min(0x2_0000);
                mem.write(0x10_0000 - low as u64, &image[size - low..])?;

                let mut fw = firmware_config(boot_order);
                if spec.graphics {
                    // SeaBIOS runs "pciVVVV,DDDD.rom" as the device's option ROM.
                    let name = match spec.video {
                        VideoModel::Std => "pci1234,1111.rom",
                        VideoModel::Svga => "pci15ad,0405.rom",
                    };
                    fw.add_file(name, vga_rom.clone());
                } else {
                    // No display: SeaBIOS mirrors its text screen to COM1.
                    fw.add_file("etc/sercon-port", (COM1_BASE as u64).to_le_bytes().to_vec());
                }
                fw.enable_dma(mem.clone());
                bus.add_pio(FW_CFG_PORT, FW_CFG_PORT_COUNT, Arc::new(Mutex::new(fw)));
                reset_vector(&*hv)?;
            }
        }

        let shared = Arc::new(Shared {
            bus,
            ioapic,
            pic,
            _rom: rom,
            hv,
            control: Control {
                state: Mutex::new(ControlState { run: RunState::Running, reason: None, alive: 0, parked: 0, throttled: false }),
                cv: Condvar::new(),
            },
            cpus: spec.cpus,
            enlightened,
            cpu_model: spec.cpu_model,
            cpu_fingerprint,
            nested: spec.nested,
            cpu_pinning: spec.cpu_pinning.clone(),
            cpu_limit: AtomicU32::new(spec.cpu_limit.unwrap_or(100)),
            cpu_clocks: CpuClocks::new(spec.cpus),
            large_pages,
            tsc_hz,
            apic_hz,
            shutdown_requested: AtomicBool::new(false),
            guest_rpc: Mutex::new(GuestRpc::new(!spec.windows_guest, if spec.video == VideoModel::Svga { spec.monitors } else { 1 })),
            mem,
            stats,
            guest_crash: Mutex::new(None),
        });
        *shared_slot.lock().unwrap() = Some(Arc::downgrade(&shared));

        let net = match net_parts {
            Some((sink, from_guest, cfg)) => {
                let thread = match &cfg.backend {
                    NetBackend::Nat => nat::spawn(
                        NatConfig {
                            tcp_forwards: cfg.tcp_forwards,
                            udp_forwards: cfg.udp_forwards,
                            stats: Some(shared.stats.clone()),
                            lan: nat::Lan::nat(),
                        },
                        from_guest,
                        sink,
                    )
                    .context("start network (NAT) – forwarding port already in use?")?,
                    NetBackend::Bridged(adapter, translate) => {
                        crate::bridge::spawn(adapter, cfg.mac, *translate, from_guest, sink).context("start bridged network")?
                    }
                    NetBackend::Switch { name, host_only } => crate::netswitch::spawn(
                        crate::netswitch::LinkConfig {
                            net: crate::netswitch::NetId::new(name, *host_only),
                            mac: cfg.mac,
                            tcp_forwards: cfg.tcp_forwards,
                            udp_forwards: cfg.udp_forwards,
                            stats: Some(shared.stats.clone()),
                        },
                        from_guest,
                        sink,
                    )
                    .with_context(|| format!("start network {name:?}"))?,
                };
                Some(NetHandle { _thread: thread })
            }
            None => None,
        };

        Ok(Arc::new(Vm {
            _net: net,
            shared,
            disks: writable_disks,
            disk_io,
            serial,
            i8042,
            pm,
            display,
            flash,
            state_key: spec.tpm.as_ref().and_then(|t| t.key.clone()),
            usb,
            xhci,
            shutdown_ctrl_alt_del: spec.shutdown_ctrl_alt_del,
            threads: Mutex::new(Vec::new()),
            limit_thread: Mutex::new(None),
            cd_media,
            balloon,
            vsock,
            mic,
        }))
    }

    /// The virtio-balloon of this VM (`None`: disabled in the configuration).
    pub fn balloon(&self) -> Option<&BalloonHandle> {
        self.balloon.as_ref()
    }

    /// Mute control of the host microphone (None: no audio input in this VM).
    pub fn mic(&self) -> Option<&crate::audio_in::MicControl> {
        self.mic.as_ref()
    }

    /// The VM has an xHCI controller that takes passthrough devices.
    pub fn has_xhci(&self) -> bool {
        self.xhci.is_some()
    }

    /// Plugs a device into the xHCI root hub; returns its port number.
    pub fn usb_attach(&self, device: Box<dyn UsbDevice>, tag: &str) -> Result<usize> {
        let x = self.xhci.as_ref().context("the VM has no USB 3 (xHCI) controller – enable it in the VM settings and restart")?;
        let port = x.lock().unwrap().attach(device, tag);
        port
    }

    /// Unplugs the device attached under `tag`.
    pub fn usb_detach(&self, tag: &str) -> bool {
        self.xhci.as_ref().is_some_and(|x| x.lock().unwrap().detach(tag))
    }

    /// Tags and ports of the attached devices.
    pub fn usb_attached(&self) -> Vec<(String, usize)> {
        self.xhci.as_ref().map(|x| x.lock().unwrap().attached()).unwrap_or_default()
    }

    /// Inserts an ISO into CD/DVD drive `drive` (in disk order), or ejects
    /// with `None`. The guest sees the change on its next command.
    pub fn change_media(&self, drive: usize, path: Option<&Path>) -> Result<()> {
        let slot = self.cd_media.get(drive).context("the VM has no such CD/DVD drive")?;
        let image = path
            .map(|p| crate::sandbox::open_disk(p, vc_disk::NativeFormat::Raw, true).with_context(|| format!("open {}", p.display())))
            .transpose()?;
        *slot.lock().unwrap() = Some(image);
        Ok(())
    }

    /// Starts all vCPU threads.
    pub fn start(&self) -> Result<()> {
        // Not earlier: a restored state would be changed while it is loaded.
        if let Some((hub, transport)) = &self.vsock {
            hub.attach(transport);
        }
        let mut threads = self.threads.lock().unwrap();
        self.shared.control.state.lock().unwrap().alive = self.shared.cpus;
        for vp in 0..self.shared.cpus {
            let shared = self.shared.clone();
            let handle = std::thread::Builder::new()
                .name(format!("vcpu{vp}"))
                .spawn(move || {
                    shared.cpu_clocks.register(vp, true);
                    if let Some(&cpu) = shared.cpu_pinning.as_ref().and_then(|p| p.get(vp as usize)) {
                        match crate::pinning::pin_current_thread(cpu) {
                            Ok(now) => eprintln!("vCPU {vp}: pinned to host CPU {cpu} ({now})"),
                            Err(e) => eprintln!("vCPU {vp}: pinning to host CPU {cpu} failed: {e:#}"),
                        }
                    }
                    if let Err(e) = run_vcpu(&shared, vp) {
                        shared.request_stop(StopReason::Crash(format!("vCPU {vp}: {e:#}")));
                    }
                    shared.cpu_clocks.register(vp, false);
                    shared.control.state.lock().unwrap().alive -= 1;
                    shared.control.cv.notify_all();
                })
                .context("start vCPU thread")?;
            threads.push(handle);
        }
        drop(threads);
        self.set_cpu_limit(self.cpu_limit())
    }

    /// The CPU limit in percent of the vCPUs; 100 is none.
    pub fn cpu_limit(&self) -> u32 {
        self.shared.cpu_limit.load(Ordering::Relaxed)
    }

    /// Changes the CPU limit of the running VM (100: none).
    pub fn set_cpu_limit(&self, percent: u32) -> Result<()> {
        vc_core::check_cpu_limit(percent).map_err(anyhow::Error::msg)?;
        let mut thread = self.limit_thread.lock().unwrap();
        let before = self.shared.cpu_limit.swap(percent, Ordering::Relaxed);
        if percent == 100 {
            // It sees the change within milliseconds.
            if let Some(t) = thread.take() {
                let _ = t.join();
            }
        } else if thread.is_none() && self.state() != RunState::Stopping {
            let shared = self.shared.clone();
            let t = std::thread::Builder::new().name("cpu-limit".into()).spawn(move || shared.run_cpu_limit());
            *thread = Some(t.context("start the CPU limit thread")?);
        }
        if percent < 100 {
            eprintln!("CPU limit: {percent} % of {} vCPUs", self.shared.cpus);
        } else if before != percent {
            eprintln!("CPU limit: none");
        }
        Ok(())
    }

    /// Blocks until the VM stopped and returns why.
    pub fn wait(&self) -> StopReason {
        let threads: Vec<_> = std::mem::take(&mut *self.threads.lock().unwrap());
        for t in threads {
            let _ = t.join();
        }
        if let Some(t) = self.limit_thread.lock().unwrap().take() {
            let _ = t.join();
        }
        if let Some((hub, _)) = &self.vsock {
            hub.detach();
        }
        // Writes the guest issued before it stopped reach the images.
        self.drain_disks();
        if let Some(f) = &self.flash {
            f.lock().unwrap().persist();
        }
        self.shared
            .control
            .state
            .lock()
            .unwrap()
            .reason
            .clone()
            .unwrap_or(StopReason::PowerOff)
    }

    pub fn state(&self) -> RunState {
        self.shared.control.state.lock().unwrap().run
    }

    pub fn pause(&self) {
        self.shared.pause();
    }

    /// The crash the guest reported since it booted.
    pub fn guest_crash(&self) -> Option<GuestCrash> {
        self.shared.guest_crash.lock().unwrap().clone()
    }

    /// Continues with a guest that had crashed when its state was saved.
    pub(crate) fn set_guest_crash(&self, crash: Option<GuestCrash>) {
        *self.shared.guest_crash.lock().unwrap() = crash;
    }

    /// Finishes every disk request in flight and delivers its completion,
    /// so device state, guest memory and disk files agree (snapshots).
    pub(crate) fn drain_disks(&self) {
        for q in &self.disk_io {
            q.drain();
        }
    }

    /// Pauses and waits until every vCPU has left the hypervisor (needed
    /// before reading processor state) and the disks are idle. Returns
    /// whether the VM was running.
    pub fn pause_sync(&self) -> Result<bool> {
        let was_running = self.state() == RunState::Running;
        self.pause();
        let mut st = self.shared.control.state.lock().unwrap();
        loop {
            match st.run {
                RunState::Stopping => anyhow::bail!("the VM is shutting down"),
                RunState::Paused if st.parked >= st.alive => {
                    drop(st);
                    self.drain_disks();
                    return Ok(was_running);
                }
                RunState::Running => anyhow::bail!("the VM was resumed meanwhile"),
                RunState::Paused => {
                    st = self.shared.control.cv.wait_timeout(st, std::time::Duration::from_millis(100)).unwrap().0;
                    self.shared.kick_all();
                }
            }
        }
    }

    pub fn resume(&self) {
        let mut st = self.shared.control.state.lock().unwrap();
        if st.run == RunState::Paused {
            st.run = RunState::Running;
            self.shared.control.cv.notify_all();
            drop(st);
            // The guest's TSC ran on, so a clock based on it is right; one
            // that counts timer interrupts fell behind.
            self.sync_guest_clock(false);
        }
    }

    /// Asks the guest's tools (open-vm-tools, vc-agent) to set the guest's
    /// clock to the host's time, as soon as they listen. `backward`: also if
    /// it is ahead.
    pub fn sync_guest_clock(&self, backward: bool) {
        self.shared.guest_rpc.lock().unwrap().sync_clock(backward);
    }

    pub fn stop(&self, reason: StopReason) {
        self.shared.request_stop(reason);
    }

    /// Graceful shutdown: ACPI power button (systemd, Windows) plus, if
    /// enabled, Ctrl+Alt+Del (minimal Linux inits); a resulting reboot
    /// counts as power off.
    pub fn request_shutdown(&self) {
        self.shared.shutdown_requested.store(true, Ordering::SeqCst);
        self.pm.lock().unwrap().press_power_button();
        if self.shutdown_ctrl_alt_del {
            self.ctrl_alt_del();
        }
    }

    /// Sends Ctrl+Alt+Del to the guest.
    pub fn ctrl_alt_del(&self) {
        self.i8042.lock().unwrap().ctrl_alt_del();
    }

    /// Injects PS/2 scancodes (set 1).
    pub fn send_scancodes(&self, codes: &[u8]) {
        self.i8042.lock().unwrap().inject_scancodes(codes);
    }

    /// Relative PS/2 mouse input (`dy` > 0 = down, `dz` > 0 = wheel down);
    /// `buttons`: bit 0 left, bit 1 right, bit 2 middle.
    /// True once the guest has configured the USB tablet; absolute pointer
    /// input should then go to [`Vm::send_tablet`].
    pub fn tablet_active(&self) -> bool {
        self.usb.as_ref().is_some_and(|u| u.lock().unwrap().tablet_active())
    }

    /// Absolute pointer input: `x`, `y` in 0.0..=1.0, wheel steps
    /// (positive = up), buttons as for [`Vm::send_mouse`].
    pub fn send_tablet(&self, x: f64, y: f64, wheel: i32, buttons: u8) {
        if let Some(u) = &self.usb {
            let scale = |v: f64| (v.clamp(0.0, 1.0) * usb::TABLET_MAX as f64).round() as u16;
            u.lock().unwrap().tablet_input(scale(x), scale(y), buttons, wheel);
        }
    }

    pub fn send_mouse(&self, dx: i32, dy: i32, dz: i32, buttons: u8) {
        self.i8042.lock().unwrap().inject_mouse(dx, dy, dz, buttons);
    }

    /// Sends bytes to the guest's serial console.
    pub fn serial_input(&self, bytes: &[u8]) {
        self.serial.lock().unwrap().push_input(bytes);
    }

    /// Current display resolution.
    pub fn screen_size(&self) -> Option<(u32, u32)> {
        match &self.display {
            Display::None => None,
            Display::Vga(vga) => vga.lock().unwrap().resolution(),
            Display::Svga(svga) => svga.lock().unwrap().resolution(),
            Display::Linear(fb) => Some((fb.width, fb.height)),
        }
    }

    pub fn has_display(&self) -> bool {
        !matches!(self.display, Display::None)
    }

    /// Copies the current picture as RGBA.
    pub fn framebuffer_rgba(&self) -> Option<(u32, u32, Vec<u8>)> {
        self.framebuffer_rgba_with_cursor(true)
    }

    /// [`Vm::framebuffer_rgba`], the SVGA hardware cursor drawn in or not.
    pub fn framebuffer_rgba_with_cursor(&self, cursor: bool) -> Option<(u32, u32, Vec<u8>)> {
        match &self.display {
            Display::None => None,
            Display::Vga(vga) => vga.lock().unwrap().snapshot(),
            Display::Svga(svga) => svga.lock().unwrap().snapshot_head(0, cursor),
            Display::Linear(fb) => {
                let mut data = vec![0u8; fb.size() as usize];
                self.shared.mem.read(fb.base, &mut data).ok()?;
                for px in data.chunks_exact_mut(4) {
                    px.swap(0, 2); // BGRX -> RGBX
                    px[3] = 0xFF;
                }
                Some((fb.width, fb.height, data))
            }
        }
    }

    /// Whether the display can publish frames as a shared GPU texture.
    pub fn gpu_presentable(&self) -> bool {
        matches!(&self.display, Display::Svga(svga) if svga.lock().unwrap().gpu_presentable())
    }

    /// Brings the pictures of all monitors up to date (`screens[i]` is
    /// monitor `i`; extra entries stay empty); returns what changed in each.
    /// `with_cursor`: draw the hardware cursor into them (`false` when the
    /// viewer draws it). With `gpu` (see [`Vm::gpu_presentable`]) monitor 0
    /// goes into the shared GPU texture instead, without the cursor.
    pub fn update_screens(&self, screens: &mut [Screen], with_cursor: bool, gpu: bool) -> (Option<crate::svga::GpuPresent>, Vec<Option<Rect>>) {
        let count = screens.len();
        let single = |d: Option<Rect>| {
            let mut v = vec![None; count];
            if let Some(first) = v.first_mut() {
                *first = d;
            }
            v
        };
        let Some(first) = screens.first_mut() else { return (None, Vec::new()) };
        match &self.display {
            Display::None => (None, single(None)),
            Display::Vga(vga) => {
                let d = vga.lock().unwrap().update_screen(first);
                (None, single(d))
            }
            Display::Svga(svga) => {
                let mut s = svga.lock().unwrap();
                s.set_cursor_in_picture(with_cursor && !gpu);
                s.update_screens(screens, gpu)
            }
            Display::Linear(_) => {
                let d = self.framebuffer_rgba().and_then(|(w, h, rgba)| first.replace(w, h, &rgba));
                (None, single(d))
            }
        }
    }

    /// Monitors of the display adapter (1 unless the VMware SVGA adapter has more).
    pub fn monitors(&self) -> usize {
        match &self.display {
            Display::Svga(svga) => svga.lock().unwrap().monitors(),
            _ => 1,
        }
    }

    /// The picture of monitor `screen` (see [`Vm::framebuffer_rgba_with_cursor`]).
    pub fn screen_rgba(&self, screen: usize, cursor: bool) -> Option<(u32, u32, Vec<u8>)> {
        match &self.display {
            Display::Svga(svga) => svga.lock().unwrap().snapshot_head(screen, cursor),
            _ if screen == 0 => self.framebuffer_rgba_with_cursor(cursor),
            _ => None,
        }
    }

    /// The hardware cursor on monitor `screen` while the viewer draws it.
    pub fn cursor_state(&self, screen: usize) -> Option<vc_core::CursorState> {
        match &self.display {
            Display::Svga(svga) => Some(svga.lock().unwrap().cursor_state(screen)),
            _ => None,
        }
    }

    /// Where the monitors lie in the guest's desktop (one entry per
    /// monitor, `None` for one the guest does not use).
    pub fn screen_layout(&self) -> Vec<Option<crate::svga::HeadPlace>> {
        match &self.display {
            Display::Svga(svga) => svga.lock().unwrap().layout(),
            _ => vec![self.screen_size().map(|(width, height)| crate::svga::HeadPlace { x: 0, y: 0, width, height })],
        }
    }

    /// Maps a pointer position on monitor `screen` (`x`, `y` in 0.0..=1.0
    /// of that monitor) to the whole desktop, which the USB tablet's range
    /// covers, and returns it with the desktop size in pixels.
    pub fn desktop_pointer(&self, screen: usize, x: f64, y: f64) -> (f64, f64, (u32, u32)) {
        let places = self.screen_layout();
        let fallback = (x, y, self.screen_size().unwrap_or((1024, 768)));
        let Some(here) = places.get(screen).copied().flatten() else { return fallback };
        let Some(bounds) = desktop_bounds(&places) else { return fallback };
        let gx = here.x as f64 + x * here.width as f64;
        let gy = here.y as f64 + y * here.height as f64;
        let nx = (gx - bounds.x as f64) / bounds.width as f64;
        let ny = (gy - bounds.y as f64) / bounds.height as f64;
        (nx, ny, (bounds.width, bounds.height))
    }

    pub fn cpus(&self) -> u32 {
        self.shared.cpus
    }

    /// Asks the guest (open-vm-tools on a VMware SVGA adapter) to use this
    /// display resolution; returns whether a guest component takes such requests.
    pub fn request_resolution(&self, width: u32, height: u32) -> bool {
        self.request_screen_size(0, width, height)
    }

    /// [`Vm::request_resolution`] for monitor `screen` (the others keep
    /// the size last asked for).
    pub fn request_screen_size(&self, screen: usize, width: u32, height: u32) -> bool {
        let mut rpc = self.shared.guest_rpc.lock().unwrap();
        rpc.request_screen_size(screen, width, height);
        rpc.resolution_supported()
    }

    /// The guest clipboard text with a counter of guest-side changes.
    pub fn clipboard_get(&self) -> (u64, String, bool) {
        let rpc = self.shared.guest_rpc.lock().unwrap();
        let (serial, text) = rpc.clipboard_get();
        (serial, text.to_string(), rpc.clipboard_supported())
    }

    /// Whether the guest reported the end of the unattended installation
    /// since the last call.
    pub fn take_setup_done(&self) -> bool {
        self.shared.guest_rpc.lock().unwrap().take_setup_done()
    }

    /// Counts the guest-side clipboard changes (cheap, no text copy).
    pub fn clipboard_serial(&self) -> u64 {
        self.shared.guest_rpc.lock().unwrap().clipboard_get().0
    }

    /// Whether the guest copied an image last (cheap, no PNG copy).
    pub fn clipboard_image_latest(&self) -> bool {
        self.shared.guest_rpc.lock().unwrap().clipboard_image().0
    }

    /// Puts text on the guest clipboard; false if no guest agent takes it.
    pub fn clipboard_set(&self, text: &str) -> bool {
        self.shared.guest_rpc.lock().unwrap().clipboard_set(text)
    }

    /// The guest clipboard image (a PNG file) and whether it is the latest
    /// thing the guest copied.
    pub fn clipboard_image_get(&self) -> (bool, Vec<u8>) {
        let rpc = self.shared.guest_rpc.lock().unwrap();
        let (latest, png) = rpc.clipboard_image();
        (latest, png.to_vec())
    }

    /// Puts an image (a PNG file) on the guest clipboard; false if nothing takes it.
    pub fn clipboard_set_image(&self, png: &[u8]) -> bool {
        self.shared.guest_rpc.lock().unwrap().clipboard_set_image(png)
    }

    /// Drops host files into the guest (agent in Windows guests, the clipboard
    /// of open-vm-tools in Linux guests). Returns what was started; the
    /// progress is in [`Vm::drop_status`].
    pub fn drop_files(&self, paths: &[PathBuf]) -> Result<crate::guest_rpc::DropStatus> {
        use crate::guest_rpc::DropMethod;
        let method = self
            .shared
            .guest_rpc
            .lock()
            .unwrap()
            .drop_method()
            .context("The guest cannot take files: it needs the VirtualCraft agent (Windows) or open-vm-tools with a desktop session (Linux)")?;
        let plan = crate::filedrop::collect(paths)?;
        match method {
            DropMethod::Agent => {
                plan.check_size(crate::filedrop::MAX_BYTES_AGENT, "")?;
                self.shared.guest_rpc.lock().unwrap().drop_to_agent(plan.clone()).map_err(anyhow::Error::msg)?;
            }
            DropMethod::VmTools => {
                let contents = crate::filedrop::file_contents(&plan)?;
                self.shared.guest_rpc.lock().unwrap().drop_to_vmtools(&contents, plan.files, plan.bytes).map_err(anyhow::Error::msg)?;
            }
        }
        Ok(self.drop_status())
    }

    /// Progress of the latest file drop.
    pub fn drop_status(&self) -> crate::guest_rpc::DropStatus {
        self.shared.guest_rpc.lock().unwrap().drop_status()
    }
}

/// The bounding box of the monitors in use (the desktop the USB tablet covers).
fn desktop_bounds(places: &[Option<crate::svga::HeadPlace>]) -> Option<crate::svga::HeadPlace> {
    let mut it = places.iter().flatten().filter(|p| p.width > 0 && p.height > 0);
    let first = *it.next()?;
    let (mut x0, mut y0) = (first.x as i64, first.y as i64);
    let (mut x1, mut y1) = (x0 + first.width as i64, y0 + first.height as i64);
    for p in it {
        x0 = x0.min(p.x as i64);
        y0 = y0.min(p.y as i64);
        x1 = x1.max(p.x as i64 + p.width as i64);
        y1 = y1.max(p.y as i64 + p.height as i64);
    }
    Some(crate::svga::HeadPlace { x: x0 as i32, y: y0 as i32, width: (x1 - x0) as u32, height: (y1 - y0) as u32 })
}

// The NAT thread only holds weak references to the NIC: the NIC owns the
// channel sender, so once the VM drops it, the channel closes and the NAT
// thread ends (a strong reference would keep the whole VM – hypervisor VM and
// guest memory – alive across reboots).

/// Delivers frames from the NAT thread into the virtio-net RX queue.
fn virtio_frame_sink(transport: Arc<Mutex<VirtioPci>>, rx: RxQueue) -> nat::FrameSink {
    let transport = Arc::downgrade(&transport);
    Box::new(move |frame| {
        if let Some(t) = transport.upgrade() {
            if let Some(queue) = Net::queue_frame(&rx, frame) {
                t.lock().unwrap().kick(queue);
            }
        }
    })
}

/// Delivers frames from the NAT thread into the e1000 receive ring.
fn e1000_frame_sink(dev: Arc<Mutex<E1000>>, rx: crate::e1000::RxQueue) -> nat::FrameSink {
    let dev = Arc::downgrade(&dev);
    Box::new(move |frame| {
        if let Some(d) = dev.upgrade() {
            E1000::queue_frame(&rx, frame);
            d.lock().unwrap().poll_rx();
        }
    })
}

#[allow(dead_code)]
fn _assert_pci_device(_: &dyn PciDevice) {}

impl Shared {
    fn request_stop(&self, reason: StopReason) {
        let reason = match reason {
            StopReason::Reboot if self.shutdown_requested.load(Ordering::SeqCst) => {
                StopReason::PowerOff
            }
            r => r,
        };
        let mut st = self.control.state.lock().unwrap();
        if st.run != RunState::Stopping {
            st.run = RunState::Stopping;
            st.reason = Some(reason);
        }
        self.control.cv.notify_all();
        drop(st);
        self.kick_all();
    }

    /// Lets every vCPU stop at its next exit (also from a vCPU thread).
    fn pause(&self) {
        let mut st = self.control.state.lock().unwrap();
        if st.run == RunState::Running {
            st.run = RunState::Paused;
            // vCPUs over the CPU limit wait here already.
            self.control.cv.notify_all();
            drop(st);
            self.kick_all();
        }
    }

    /// The guest reported a crash through pvpanic.
    fn guest_crashed(&self, event: PanicEvent, spec: &GuestCrashSpec) {
        let dumping = event == PanicEvent::CrashLoaded;
        // The crash kernel needs a running machine to write its dump.
        let action = if dumping { GuestCrashAction::Report } else { spec.action };
        let crash = GuestCrash { time: chrono::Utc::now(), dumping, action, rebooted: false };
        eprintln!("pvpanic: {}", crash.describe());
        *self.guest_crash.lock().unwrap() = Some(crash.clone());
        (spec.report)(&crash);
        match action {
            GuestCrashAction::Pause => self.pause(),
            GuestCrashAction::PowerOff => self.request_stop(StopReason::GuestCrash),
            GuestCrashAction::Report | GuestCrashAction::Off => {}
        }
    }

    fn kick_all(&self) {
        for vp in 0..self.cpus {
            self.hv.kick(vp);
        }
    }

    /// Waits while paused; returns false once the VM is stopping.
    fn wait_runnable(&self) -> bool {
        let mut st = self.control.state.lock().unwrap();
        loop {
            match st.run {
                RunState::Running if st.throttled => st = self.control.cv.wait(st).unwrap(),
                RunState::Running => return true,
                RunState::Stopping => return false,
                RunState::Paused => {
                    st.parked += 1;
                    self.control.cv.notify_all();
                    st = self.control.cv.wait(st).unwrap();
                    st.parked -= 1;
                }
            }
        }
    }

    /// Stops or releases the vCPUs for the CPU limit. False once the VM is
    /// stopping.
    fn throttle(&self, on: bool) -> bool {
        let mut st = self.control.state.lock().unwrap();
        let changed = std::mem::replace(&mut st.throttled, on) != on;
        let run = st.run;
        if changed && !on {
            self.control.cv.notify_all();
        }
        drop(st);
        // Again while they are stopped: one may have been on its way into the
        // guest when it was kicked.
        if on && run == RunState::Running {
            self.kick_all();
        }
        run != RunState::Stopping
    }

    /// The thread behind the CPU limit; ends when the limit is lifted or the
    /// VM stops.
    fn run_cpu_limit(&self) {
        let mut budget = Budget::new(self.cpus, self.cpu_limit.load(Ordering::Relaxed));
        let started = (Instant::now(), cpulimit::unit());
        let (mut before, mut last) = (self.cpu_clocks.read(), started.1);
        loop {
            let percent = self.cpu_limit.load(Ordering::Relaxed);
            if percent >= 100 {
                self.throttle(false);
                return;
            }
            budget.set_percent(percent);
            let (readings, now) = (self.cpu_clocks.read(), cpulimit::unit());
            // Clock ticks to nanoseconds, more precise the longer this runs.
            let ticks = now.saturating_sub(started.1).max(1) as f64;
            let scale = started.0.elapsed().as_nanos() as f64 / ticks;
            let ns = |v: u64| (v as f64 * scale) as u64;
            let step = budget.step(ns(now.saturating_sub(last)), ns(cpulimit::used(&before, &readings)));
            (before, last) = (readings, now);
            let (stop, wait) = match step {
                Step::Run(d) => (false, d),
                Step::Stop(d) => (true, d),
            };
            if !self.throttle(stop) {
                return;
            }
            std::thread::sleep(wait);
        }
    }

    fn is_ram(&self, gpa: u64, len: usize) -> bool {
        self.mem.is_ram(gpa, len)
    }
}

// ---------------------------------------------------------------------------
// vCPU loop
// ---------------------------------------------------------------------------

const VMWARE_MAGIC: u64 = 0x564D_5868;

fn run_vcpu(shared: &Shared, vp: u32) -> Result<()> {
    let mut vcpu = shared.hv.vcpu(vp)?;
    let exits = VcpuExits { shared, vp };
    while shared.wait_runnable() {
        match vcpu.run(&exits)? {
            VcpuExit::Continue => {}
            VcpuExit::Halted => {
                // Only the boot CPU halting for good means power off;
                // application processors just end their thread.
                if vp == 0 {
                    shared.request_stop(StopReason::PowerOff);
                } else {
                    return Ok(());
                }
            }
            VcpuExit::Shutdown => shared.request_stop(StopReason::Reboot),
        }
    }
    Ok(())
}

/// The device model as seen from vCPU `vp`.
struct VcpuExits<'a> {
    shared: &'a Shared,
    vp: u32,
}

impl ExitHandler for VcpuExits<'_> {
    fn pio_read(&self, port: u16, data: &mut [u8]) {
        self.shared.bus.pio_read(port, data);
    }

    fn pio_write(&self, port: u16, data: &[u8]) {
        self.shared.bus.pio_write(port, data);
    }

    fn mmio_read(&self, gpa: u64, data: &mut [u8]) -> bool {
        let s = self.shared;
        if s.is_ram(gpa, data.len()) {
            s.mem.read(gpa, data).is_ok()
        } else {
            s.bus.mmio_read(gpa, data);
            true
        }
    }

    fn mmio_write(&self, gpa: u64, data: &[u8]) -> bool {
        let s = self.shared;
        if s.is_ram(gpa, data.len()) {
            s.mem.write(gpa, data).is_ok()
        } else {
            s.bus.mmio_write(gpa, data);
            true
        }
    }

    /// VMware "backdoor" I/O port: open-vm-tools' message channels, and
    /// Linux (as VMware guest) learns the TSC and local APIC timer
    /// frequencies here, so it never needs a PIT.
    fn backdoor(&self, r: &mut BackdoorRegs) -> bool {
        if r.rax & 0xFFFF_FFFF != VMWARE_MAGIC {
            return false;
        }
        let s = self.shared;
        if r.rcx as u32 & 0xFFFF == guest_rpc::CMD_MESSAGE {
            let out = s.guest_rpc.lock().unwrap().message(guest_rpc::Regs {
                ebx: r.rbx as u32,
                ecx: r.rcx as u32,
                edx: r.rdx as u32,
                esi: r.rsi as u32,
                edi: r.rdi as u32,
            });
            r.rbx = out.ebx as u64;
            r.rcx = out.ecx as u64;
            r.rdx = out.edx as u64;
            r.rsi = out.esi as u64;
            r.rdi = out.edi as u64;
            return true;
        }
        if let cmd @ (guest_rpc::CMD_GETTIME | guest_rpc::CMD_GETTIMEFULL | guest_rpc::CMD_GETTIMEFULL_WITH_LAG) =
            r.rcx as u32 & 0xFFFF
        {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
            [r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi] =
                guest_rpc::host_time(cmd, now, VMWARE_MAGIC as u32).map(u64::from);
            return true;
        }
        const UNSUPPORTED: u64 = 0xFFFF_FFFF;
        (r.rax, r.rbx, r.rcx, r.rdx) = match r.rcx & 0xFFFF {
            // GETVERSION
            10 => (6, VMWARE_MAGIC, 2, 0),
            // GETHZ: TSC frequency in ebx:eax, APIC bus frequency in ecx.
            45 => (s.tsc_hz & 0xFFFF_FFFF, s.tsc_hz >> 32, s.apic_hz.min(u32::MAX as u64), 0),
            // GETVCPU_INFO: bit 3 "legacy x2APIC" – x2APIC works without
            // interrupt remapping. Linux as a VMware guest only enables
            // x2APIC (and with it CPUs at APIC ID 255) when it is set.
            68 => ((s.hv.x2apic() as u64) << 3, 0, 0, 0),
            _ => (UNSUPPORTED, UNSUPPORTED, UNSUPPORTED, 0),
        };
        true
    }

    fn eoi(&self, vector: u8) {
        self.shared.ioapic.lock().unwrap().eoi(vector);
    }

    fn ext_int_pending(&self) -> bool {
        self.vp == 0 && self.shared.pic.as_ref().is_some_and(|p| p.lock().unwrap().has_interrupt())
    }

    fn ext_int_acknowledge(&self) -> u8 {
        match &self.shared.pic {
            Some(p) => p.lock().unwrap().acknowledge(),
            None => 0,
        }
    }

    fn guest_time(&self, nanos: u64) {
        self.shared.stats.add_vcpu_run(self.vp, nanos);
    }
}

/// The hypervisor VM options of a VM; also for checking a saved state's
/// CPU feature set against this host ([`cpu_fingerprint`]).
fn vm_options(cpus: u32, enlightened: bool, cpu_model: hv::cpumodel::CpuModel, nested: bool) -> VmOptions {
    let probe = crate::probe();
    let tsc_hz = probe.tsc_frequency_hz.unwrap_or(2_000_000_000);
    let apic_hz = probe.apic_frequency_hz.unwrap_or(100_000_000);
    VmOptions { cpus, cpuid: cpuid_patches(tsc_hz, apic_hz, enlightened), enlightenments: enlightened, cpu_model, nested }
}

/// Refuses a CPU model the host cannot give the guest and returns the
/// feature set the guest sees.
fn check_cpu_model(hv: &dyn HvVm, model: hv::cpumodel::CpuModel) -> Result<hv::cpumodel::CpuFingerprint> {
    use hv::cpumodel;
    let cpuid = |leaf, subleaf| hv.cpuid(leaf, subleaf).unwrap_or([0; 4]);
    cpumodel::check(model, cpuid).map_err(anyhow::Error::msg)?;
    let mut fingerprint = cpumodel::fingerprint(cpuid);
    fingerprint.vmx = hv.vmx_capabilities();
    if !model.is_host() {
        let xsave = cpuid(0xD, 0);
        let components = xsave[0] as u64 | (xsave[3] as u64) << 32;
        let size = cpumodel::xsave_max_size(components, |i| cpuid(0xD, i));
        if components & !cpumodel::xcr0_mask(model) != 0 || (components != 0 && xsave[2] != size) {
            eprintln!(
                "CPU model {}: inconsistent XSAVE leaf (components {components:#x}, size {} instead of {size})",
                model.id(),
                xsave[2]
            );
        }
    }
    Ok(fingerprint)
}

/// The CPUID feature set a VM with these settings would see on this host
/// (a scratch hypervisor VM without memory), for checks before a start.
pub fn cpu_fingerprint(
    cpus: u32,
    enlightenments: bool,
    model: hv::cpumodel::CpuModel,
    nested: bool,
) -> Result<hv::cpumodel::CpuFingerprint> {
    let enlightened = enlightenments && crate::probe().enlightenments.available();
    let hv = hv::host().create_vm(&vm_options(cpus, enlightened, model, nested))?;
    check_cpu_model(&*hv, model)
}

/// How the guest's CPUID differs from the host's.
///
/// The hypervisor leaves: without enlightenments the VMM presents itself
/// as VMware-compatible at 0x4000_0000 (Linux takes the TSC frequency from
/// 0x4000_0010 and loads vmmouse/vmw_balloon). With enlightenments the
/// backend puts Hyper-V there, and the VMware signature moves to
/// [`hv::hyperv::VMWARE_ALT_BASE`], where vc-agent finds it.
fn cpuid_patches(tsc_hz: u64, apic_hz: u64, enlightened: bool) -> Vec<CpuidPatch> {
    let sig = |s: &[u8; 4]| u32::from_le_bytes(*s);
    let base = if enlightened { hv::hyperv::VMWARE_ALT_BASE } else { 0x4000_0000 };
    let mut patches = vec![
        CpuidPatch {
            leaf: 0x1,
            change: CpuidChange::Modify {
                // hypervisor present; the backend adds the x2APIC bit
                // (see `hv::x2apic_cpuid`)
                set: [0, 0, 1 << 31, 0],
                clear: [0; 4],
            },
        },
        // Present ourselves as VMware-compatible platform (see the backdoor).
        CpuidPatch {
            leaf: base,
            change: CpuidChange::Replace([base + 0x10, sig(b"VMwa"), sig(b"reVM"), sig(b"ware")]),
        },
        // VMware's timing leaf: TSC and APIC bus frequency in kHz.
        CpuidPatch {
            leaf: base + 0x10,
            change: CpuidChange::Replace([(tsc_hz / 1000) as u32, (apic_hz / 1000) as u32, 0, 0]),
        },
    ];
    patches.extend((base + 1..=base + 0xF).map(|leaf| CpuidPatch { leaf, change: CpuidChange::Replace([0; 4]) }));
    patches
}

#[cfg(test)]
mod cpuid_tests {
    use super::*;

    #[test]
    fn enlightenments_move_the_vmware_leaves_out_of_the_hyperv_range() {
        let plain = cpuid_patches(2_000_000_000, 1_000_000_000, false);
        let vmware = plain.iter().find(|p| p.leaf == 0x4000_0000).unwrap();
        assert_eq!(vmware.change, CpuidChange::Replace([0x4000_0010, 0x6177_4D56, 0x4D56_6572, 0x6572_6177]));
        assert!(plain.iter().any(|p| p.leaf == 0x4000_0010));

        let hv = cpuid_patches(2_000_000_000, 1_000_000_000, true);
        assert!(hv.iter().all(|p| p.leaf < 0x4000_0000 || p.leaf >= 0x4000_0100), "Hyper-V range left to the backend");
        let alt = hv.iter().find(|p| p.leaf == 0x4000_0100).unwrap();
        assert_eq!(alt.change, CpuidChange::Replace([0x4000_0110, 0x6177_4D56, 0x4D56_6572, 0x6572_6177]));
        let timing = hv.iter().find(|p| p.leaf == 0x4000_0110).unwrap();
        assert_eq!(timing.change, CpuidChange::Replace([2_000_000, 1_000_000, 0, 0]));
    }
}
