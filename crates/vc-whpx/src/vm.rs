//! The native virtual machine: partition + memory + devices + vCPU threads.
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

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use anyhow::{Context, Result};

use crate::acpi::{self, AcpiTables};
use crate::ahci::{self, Ahci};
use crate::nvme::Nvme;
use crate::tpm::{TpmCrb, TPM_CRB_BASE, TPM_CRB_SIZE};
use crate::ata::{AtaDrive, DriveKind};
use crate::boot::{self, BootImage, FramebufferInfo, MemoryLayout, HIGH_MEM_START};
use crate::bus::{Bus, IrqLine};
use crate::devices::i8042::{self, I8042};
use crate::devices::ioapic::{IoApic, IOAPIC_BASE, IOAPIC_SIZE};
use crate::devices::legacy::{AcpiPm, ApmPorts, DebugCon, Pic, APM_PORT, DEBUGCON_PORT};
use crate::devices::pic::{DualPic, PicPort, PicPortKind, ELCR_PORT, MASTER_PORT, SLAVE_PORT};
use crate::devices::pit::{Pit, SpeakerPort, PIT_PORT, SPEAKER_PORT};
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
use crate::memory::{GuestMemory, HostBuffer};
use crate::mptable;
use crate::nat::{self, NatConfig};
use crate::stats::{CountingDisk, Stats};
use crate::partition::{Partition, PartitionOptions};
use crate::pci::{self, PciBus, PciConfigPorts, PciDevice, PciSlot};
use crate::sys::{self, exit_reason, reg, Hresult, RegisterValue, RunVpExitContext};
use crate::screen::Screen;
use crate::guest_rpc::{self, GuestRpc};
use crate::svga::{RamFb, SharedRamFb, VmwareSvga};
use crate::vga::{self, DispiPorts, LegacyVga, StdVga, VgaPorts, VgaWindow};
use vc_core::Rect;
use crate::vmstate::DiskSlot;
use crate::virtio::balloon::{Balloon, BalloonHandle};
use crate::virtio::blk::Block;
use crate::virtio::fs::Fs;
use crate::virtio::net::{Net, RxQueue};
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
    pub serial_sink: SerialSink,
    /// Disks and CD/DVD drives in boot order.
    pub disks: Vec<DiskSpec>,
    pub network: Option<NetSpec>,
    /// Seconds the guest's RTC runs ahead of UTC (Windows expects local time).
    pub rtc_utc_offset: i64,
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

#[derive(Debug, Clone)]
pub struct DiskSpec {
    pub path: PathBuf,
    pub format: vc_disk::NativeFormat,
    pub read_only: bool,
    pub bus: DiskBus,
    /// ATAPI CD/DVD drive with an ISO image (SATA only).
    pub cdrom: bool,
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
}

const MAX_DISKS: usize = 16;
/// AHCI controller position (like the ICH9 SATA function on real boards).
const SLOT_AHCI: u8 = 0x1F;
/// xHCI controller (above the virtio disk slots, below the NVMe functions).
const SLOT_XHCI: u8 = 0x16;
/// virtio-balloon, just below the xHCI controller.
pub(crate) const SLOT_BALLOON: u8 = 0x15;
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
}

struct Control {
    state: Mutex<ControlState>,
    cv: Condvar,
}

pub(crate) struct Shared {
    // Field order matters for drop: devices (holding partition references)
    // first, then the partition, then guest memory.
    pub(crate) bus: Bus,
    pub(crate) ioapic: Arc<Mutex<IoApic>>,
    /// 8259 PIC of a BIOS-booted VM, injected into vCPU 0 as ExtINT.
    pic: Option<Arc<Mutex<DualPic>>>,
    pub(crate) partition: Arc<Partition>,
    /// BIOS ROM mapped below 4 GiB (dropped after the partition).
    _rom: Option<HostBuffer>,
    control: Control,
    pub(crate) cpus: u32,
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
    serial: Arc<Mutex<Serial>>,
    i8042: Arc<Mutex<I8042>>,
    pm: Arc<Mutex<AcpiPm>>,
    display: Display,
    pub(crate) flash: Option<Arc<Mutex<Flash>>>,
    usb: Option<Arc<Mutex<Uhci>>>,
    xhci: Option<Arc<Mutex<Xhci>>>,
    shutdown_ctrl_alt_del: bool,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// Media slots of the CD/DVD drives (see `change_media`).
    cd_media: Vec<crate::ata::MediaSlot>,
    balloon: Option<BalloonHandle>,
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

        let mut cpuid_leaves = vec![0x1];
        cpuid_leaves.extend(0x4000_0000..=0x4000_0010);
        let partition = Arc::new(Partition::new(&PartitionOptions {
            cpus: spec.cpus,
            local_apic: true,
            // #GP exits let user-mode tools reach the VMware backdoor port
            // (an IN from ring 3 faults before the hypervisor sees it).
            extended_exits: sys::extended_exits::X64_CPUID | sys::extended_exits::X64_MSR | sys::extended_exits::EXCEPTION,
            exception_bitmap: 1 << sys::VECTOR_GP,
            cpuid_exit_leaves: cpuid_leaves,
        })?);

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
        let mem = Arc::new(GuestMemory::new(&ranges)?);
        partition.map_memory(&mem)?;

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
        let ioapic = Arc::new(Mutex::new(IoApic::new(partition.clone(), spec.cpus as u8)));
        let pic = bios.then(|| {
            let p = partition.clone();
            Arc::new(Mutex::new(DualPic::new(Box::new(move || p.cancel_run(0)))))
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
        let mut rtc = Rtc::with_memory(layout.low_end, layout.high_size, spec.rtc_utc_offset, isa_irq(RTC_IRQ));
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
            let x = Xhci::new(mem.clone(), partition.clone(), ioapic.clone(), pci::intx_gsi(SLOT_XHCI, 0));
            slots.push(PciSlot { devfn: SLOT_XHCI << 3, dev: x.clone() });
            x
        });
        let mut display = linear_fb.map_or(Display::None, Display::Linear);
        // Firmware framebuffer of the VMware adapter under OVMF (see svga.rs).
        let ramfb: SharedRamFb = Arc::new(Mutex::new(None));
        if (uefi || bios) && spec.graphics {
            let legacy: Arc<Mutex<dyn LegacyVga>> = match spec.video {
                VideoModel::Std => {
                    let vga = Arc::new(Mutex::new(StdVga::new(partition.clone(), bios)?));
                    slots.push(PciSlot { devfn: SLOT_VGA << 3, dev: vga.clone() });
                    display = Display::Vga(vga.clone());
                    vga
                }
                VideoModel::Svga => {
                    let irq = IrqLine::new(ioapic.clone(), pci::intx_gsi(SLOT_VGA, 0));
                    let svga = VmwareSvga::new(partition.clone(), mem.clone(), bios, irq, ramfb.clone(), spec.accel3d)?;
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
                    let (dev, rx) = Net::new(n.mac, to_backend);
                    let transport = Arc::new(Mutex::new(VirtioPci::new(
                        Box::new(dev),
                        mem.clone(),
                        partition.clone(),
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
        let mut sata = Vec::new();
        let mut cd_media = Vec::new();
        // IDE: primary master/slave, secondary master/slave
        let mut ide_drives: [Option<AtaDrive>; 4] = Default::default();
        let mut virtio_slot = SLOT_FIRST_DISK;
        let mut nvme_count = 0;
        for (i, d) in spec.disks.iter().enumerate() {
            let mut image = vc_disk::open(&d.path, d.format, d.read_only || d.cdrom)
                .with_context(|| format!("open disk {}", d.path.display()))?;
            if !d.read_only && !d.cdrom {
                let slot = DiskSlot::new(image);
                writable_disks.push((d.clone(), slot.clone()));
                image = Box::new(slot);
            }
            let image = CountingDisk::wrap(image, stats.clone());
            if d.bus == DiskBus::Ide {
                // Disks from the primary master on, CD/DVD drives from the
                // secondary master on (where Windows setup expects them).
                let order = if d.cdrom { [2, 3, 0, 1] } else { [0, 1, 2, 3] };
                let pos = order
                    .into_iter()
                    .find(|&p| ide_drives[p].is_none())
                    .context("at most 4 IDE drives are supported")?;
                let kind = if d.cdrom { DriveKind::Cdrom } else { DriveKind::Disk };
                let drive = AtaDrive::new(kind, image, format!("VC{:02X}{:02X}{i:02}", spec.uuid[0], spec.uuid[1]));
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
                let drive = AtaDrive::new(kind, image, format!("VC{:02X}{:02X}{i:02}", spec.uuid[0], spec.uuid[1]));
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
                let nvme = Nvme::new(image, serial, mem.clone(), partition.clone(), ioapic.clone(), pci::intx_gsi(slot, 0));
                slots.push(PciSlot { devfn: slot << 3, dev: Arc::new(Mutex::new(nvme)) });
                boot_order.push_str(&format!("/pci@i0cf8/pci1b36,10@{slot:x}/namespace@1,0\n"));
            } else {
                let slot = virtio_slot;
                virtio_slot += 1;
                let transport = VirtioPci::new(
                    Box::new(Block::new(image, format!("vcraft-disk{i}"))),
                    mem.clone(),
                    partition.clone(),
                    Some((ioapic.clone(), pci::intx_gsi(slot, 0))),
                );
                slots.push(PciSlot { devfn: slot << 3, dev: Arc::new(Mutex::new(transport)) });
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
                partition.clone(),
                Some((ioapic.clone(), pci::intx_gsi(slot, 0))),
            );
            slots.push(PciSlot { devfn: slot << 3, dev: Arc::new(Mutex::new(transport)) });
        }
        let balloon = spec.balloon.map(|reporting| {
            let (dev, shared) = Balloon::new(spec.memory_mib << 20, reporting, mem.clone());
            let transport = Arc::new(Mutex::new(VirtioPci::new(
                Box::new(dev),
                mem.clone(),
                partition.clone(),
                Some((ioapic.clone(), pci::intx_gsi(SLOT_BALLOON, 0))),
            )));
            slots.push(PciSlot { devfn: SLOT_BALLOON << 3, dev: transport.clone() });
            BalloonHandle::new(shared, transport)
        });
        if !sata.is_empty() || uefi {
            // Firmware boots always find a SATA controller (like real boards),
            // even without drives.
            let ahci = Ahci::new(sata, mem.clone(), partition.clone(), ioapic.clone(), pci::intx_gsi(SLOT_AHCI, 0));
            slots.push(PciSlot { devfn: SLOT_AHCI << 3, dev: Arc::new(Mutex::new(ahci)) });
        }
        if bios || ide_drives.iter().any(Option::is_some) {
            // The PIIX3's IDE function (00:01.1) at the legacy ports.
            let irqs = [isa_irq(ide::PRIMARY_IRQ), isa_irq(ide::SECONDARY_IRQ)];
            let ide = Arc::new(Mutex::new(Ide::new(ide_drives, mem.clone(), irqs)));
            for (channel, cmd, ctl) in [(0, ide::PRIMARY_CMD, ide::PRIMARY_CTL), (1, ide::SECONDARY_CMD, ide::SECONDARY_CTL)] {
                bus.add_pio(cmd, 8, Arc::new(Mutex::new(IdePort::new(ide.clone(), channel, false))));
                bus.add_pio(ctl, 1, Arc::new(Mutex::new(IdePort::new(ide.clone(), channel, true))));
            }
            slots.push(PciSlot { devfn: (1 << 3) | 1, dev: ide });
        }
        let pci_bus = PciBus::new(slots);
        bus.add_pio(pci::CONFIG_ADDRESS_PORT, 8, Arc::new(Mutex::new(PciConfigPorts::new(
            pci_bus.clone(),
            stopper(StopReason::Reboot),
        ))));
        bus.set_pci(pci_bus.clone());
        bus.add_mmio(IOAPIC_BASE, IOAPIC_SIZE, ioapic.clone());
        if let Some(t) = &spec.tpm {
            let crb = TpmCrb::new(t.state.as_deref(), t.ek_ca.as_deref()).context("TPM state")?;
            bus.add_mmio(TPM_CRB_BASE, TPM_CRB_SIZE, Arc::new(Mutex::new(crb)));
        }

        for vp in 0..spec.cpus {
            partition.create_vcpu(vp)?;
        }

        let acpi_tables = AcpiTables::build(spec.cpus, layout.low_end as u32, spec.tpm.is_some(), bios);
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
        // execution starts at 0xFFFFFFF0 inside the firmware (WHPX uses the
        // legacy 0xF0000 alias base by default).
        let reset_vector = |partition: &Partition| {
            partition.set_registers(
                0,
                &[reg::CS, reg::RIP],
                &[RegisterValue::segment(0xFFFF_0000, 0xFFFF, 0xF000, 0x9B), RegisterValue::u64(0xFFF0)],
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
                boot::setup_boot_cpu(&partition, 0, &boot_state)?;
            }
            BootSpec::Uefi { code, vars, vars_path } => {
                let f = Flash::new(partition.clone(), code, vars.clone(), vars_path.clone())?;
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
                reset_vector(&partition)?;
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
                // SAFETY: the buffer lives in `Shared` after the partition.
                unsafe { partition.map_range(buf.as_ptr(), 0x1_0000_0000 - size as u64, size as u64, sys::map_flags::ROM)? };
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
                reset_vector(&partition)?;
            }
        }

        let shared = Arc::new(Shared {
            bus,
            ioapic,
            pic,
            _rom: rom,
            partition,
            control: Control {
                state: Mutex::new(ControlState { run: RunState::Running, reason: None, alive: 0, parked: 0 }),
                cv: Condvar::new(),
            },
            cpus: spec.cpus,
            tsc_hz,
            apic_hz,
            shutdown_requested: AtomicBool::new(false),
            guest_rpc: Mutex::new(GuestRpc::new(!spec.windows_guest)),
            mem,
            stats,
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
                        },
                        from_guest,
                        sink,
                    )
                    .context("start network (NAT) – forwarding port already in use?")?,
                    NetBackend::Bridged(adapter, translate) => {
                        crate::bridge::spawn(adapter, cfg.mac, *translate, from_guest, sink).context("start bridged network")?
                    }
                };
                Some(NetHandle { _thread: thread })
            }
            None => None,
        };

        Ok(Arc::new(Vm {
            _net: net,
            shared,
            disks: writable_disks,
            serial,
            i8042,
            pm,
            display,
            flash,
            usb,
            xhci,
            shutdown_ctrl_alt_del: spec.shutdown_ctrl_alt_del,
            threads: Mutex::new(Vec::new()),
            cd_media,
            balloon,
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
            .map(|p| vc_disk::open(p, vc_disk::NativeFormat::Raw, true).with_context(|| format!("open {}", p.display())))
            .transpose()?;
        *slot.lock().unwrap() = Some(image);
        Ok(())
    }

    /// Starts all vCPU threads.
    pub fn start(&self) -> Result<()> {
        let mut threads = self.threads.lock().unwrap();
        self.shared.control.state.lock().unwrap().alive = self.shared.cpus;
        for vp in 0..self.shared.cpus {
            let shared = self.shared.clone();
            let handle = std::thread::Builder::new()
                .name(format!("vcpu{vp}"))
                .spawn(move || {
                    if let Err(e) = run_vcpu(&shared, vp) {
                        shared.request_stop(StopReason::Crash(format!("vCPU {vp}: {e:#}")));
                    }
                    shared.control.state.lock().unwrap().alive -= 1;
                    shared.control.cv.notify_all();
                })
                .context("start vCPU thread")?;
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
        let mut st = self.shared.control.state.lock().unwrap();
        if st.run == RunState::Running {
            st.run = RunState::Paused;
            drop(st);
            self.shared.kick_all();
        }
    }

    /// Pauses and waits until every vCPU has left the hypervisor (needed
    /// before reading processor state). Returns whether the VM was running.
    pub fn pause_sync(&self) -> Result<bool> {
        let was_running = self.state() == RunState::Running;
        self.pause();
        let mut st = self.shared.control.state.lock().unwrap();
        loop {
            match st.run {
                RunState::Stopping => anyhow::bail!("the VM is shutting down"),
                RunState::Paused if st.parked >= st.alive => return Ok(was_running),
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
        }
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
            Display::Svga(svga) => svga.lock().unwrap().snapshot_with_cursor(cursor),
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

    /// Updates the shared GPU texture (see `VmwareSvga::present_gpu`); the
    /// cursor is then left to the viewer.
    pub fn present_gpu(&self, screen: &mut Screen) -> Option<crate::svga::GpuPresent> {
        match &self.display {
            Display::Svga(svga) => {
                let mut s = svga.lock().unwrap();
                s.set_cursor_in_picture(false);
                s.present_gpu(screen)
            }
            _ => None,
        }
    }

    /// The hardware cursor while the viewer draws it.
    pub fn cursor_state(&self) -> Option<vc_core::CursorState> {
        match &self.display {
            Display::Svga(svga) => Some(svga.lock().unwrap().cursor_state()),
            _ => None,
        }
    }

    /// Brings `screen` up to date with the guest picture; returns the
    /// rectangle that changed. `with_cursor`: draw the hardware cursor into
    /// it (`false` when the viewer draws it).
    pub fn update_screen(&self, screen: &mut Screen, with_cursor: bool) -> Option<Rect> {
        match &self.display {
            Display::None => None,
            Display::Vga(vga) => vga.lock().unwrap().update_screen(screen),
            Display::Svga(svga) => {
                let mut s = svga.lock().unwrap();
                s.set_cursor_in_picture(with_cursor);
                s.update_screen(screen)
            }
            Display::Linear(_) => {
                let (w, h, rgba) = self.framebuffer_rgba()?;
                screen.replace(w, h, &rgba)
            }
        }
    }

    pub fn cpus(&self) -> u32 {
        self.shared.cpus
    }

    /// Asks the guest (open-vm-tools on a VMware SVGA adapter) to use this
    /// display resolution; returns whether a guest component takes such requests.
    pub fn request_resolution(&self, width: u32, height: u32) -> bool {
        let mut rpc = self.shared.guest_rpc.lock().unwrap();
        rpc.request_resolution(width, height);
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

// The NAT thread only holds weak references to the NIC: the NIC owns the
// channel sender, so once the VM drops it, the channel closes and the NAT
// thread ends (a strong reference would keep the whole VM – partition and
// guest memory – alive across reboots).

/// Delivers frames from the NAT thread into the virtio-net RX queue.
fn virtio_frame_sink(transport: Arc<Mutex<VirtioPci>>, rx: RxQueue) -> nat::FrameSink {
    let transport = Arc::downgrade(&transport);
    Box::new(move |frame| {
        if let Some(t) = transport.upgrade() {
            Net::queue_frame(&rx, frame);
            t.lock().unwrap().kick(0);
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

    fn kick_all(&self) {
        for vp in 0..self.cpus {
            self.partition.cancel_run(vp);
        }
    }

    /// Waits while paused; returns false once the VM is stopping.
    fn wait_runnable(&self) -> bool {
        let mut st = self.control.state.lock().unwrap();
        loop {
            match st.run {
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
    let trace = trace_limit();
    let mut traced = 0u64;
    // The 8259 PIC is wired to the boot CPU's LINT0 (virtual wire mode).
    let pic = if vp == 0 { shared.pic.as_deref() } else { None };
    let mut pic_state = PicDelivery::default();
    while shared.wait_runnable() {
        if let Some(pic) = pic {
            pic_state.deliver(partition, pic)?;
        }
        let run_start = std::time::Instant::now();
        partition.run(vp, &mut exit)?;
        shared.stats.add_vcpu_run(vp, run_start.elapsed().as_nanos() as u64);
        pic_state.interruptible =
            exit.exit_reason == exit_reason::X64_INTERRUPT_WINDOW || exit.vp_context.interruptible();
        if traced < trace {
            traced += 1;
            trace_exit(vp, &exit);
        }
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
            exit_reason::EXCEPTION => handle_exception(shared, vp, &exit)?,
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
            exit_reason::X64_APIC_EOI => shared.ioapic.lock().unwrap().eoi(exit.first_u32() as u8),
            exit_reason::X64_INTERRUPT_WINDOW => pic_state.window_requested = false,
            exit_reason::CANCELED => {}
            exit_reason::UNRECOVERABLE_EXCEPTION => {
                // Triple fault: real hardware resets.
                shared.request_stop(StopReason::Reboot);
            }
            exit_reason::INVALID_VP_REGISTER_VALUE => {
                anyhow::bail!("invalid register state (RIP {:#x})", exit.vp_context.rip)
            }
            exit_reason::UNSUPPORTED_FEATURE => {
                anyhow::bail!("function not supported by the hypervisor ({:#x})", exit.first_u32())
            }
            other => anyhow::bail!("unknown VM exit {other:#x} at RIP {:#x}", exit.vp_context.rip),
        }
    }
    Ok(())
}

/// Hands interrupts of the 8259 PIC to the boot CPU as ExtINT events. An
/// event can only be injected where the guest accepts interrupts; otherwise
/// the hypervisor is asked for an exit once it does (interrupt window).
#[derive(Default)]
struct PicDelivery {
    /// The last exit happened at an interruptible point.
    interruptible: bool,
    window_requested: bool,
}

impl PicDelivery {
    fn deliver(&mut self, partition: &Partition, pic: &Mutex<DualPic>) -> Result<()> {
        let mut pic = pic.lock().unwrap();
        if !pic.has_interrupt() {
            return Ok(());
        }
        if self.interruptible {
            let vector = pic.acknowledge();
            drop(pic);
            self.interruptible = false;
            partition.set_register(0, reg::PENDING_EVENT, sys::ext_int_event(vector))
        } else if !self.window_requested {
            drop(pic);
            self.window_requested = true;
            partition.set_register(
                0,
                reg::DELIVERABILITY_NOTIFICATIONS,
                RegisterValue::u64(sys::NOTIFY_INTERRUPT_WINDOW),
            )
        } else {
            Ok(())
        }
    }
}

/// Number of VM exits to log to stderr (`VC_TRACE=<n>`, debugging aid).
fn trace_limit() -> u64 {
    std::env::var("VC_TRACE").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn trace_exit(vp: u32, exit: &RunVpExitContext) {
    let rip = exit.vp_context.rip;
    let cs = exit.vp_context.cs.base;
    match exit.exit_reason {
        exit_reason::X64_IO_PORT_ACCESS => {
            let io = exit.io_port();
            let write = io.access_info & 1 != 0;
            eprintln!(
                "[trace] vp{vp} io {} {:#06x} size {} rax {:#x} rip {cs:#x}:{rip:#x}",
                if write { "out" } else { "in " },
                io.port_number,
                (io.access_info >> 1) & 7,
                io.rax
            );
        }
        exit_reason::MEMORY_ACCESS => {
            let m = exit.memory_access();
            eprintln!("[trace] vp{vp} mmio {:#x} type {} rip {cs:#x}:{rip:#x}", m.gpa, m.access_info & 3);
        }
        other => eprintln!("[trace] vp{vp} exit {other:#x} rip {cs:#x}:{rip:#x}"),
    }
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
        return vmware_backdoor(shared, vp, exit.vp_context.rip + exit.vp_context.instruction_length());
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
/// A #GP exit: an `IN` from user mode to the backdoor port is executed as
/// VMware does; everything else goes back to the guest.
fn handle_exception(shared: &Shared, vp: u32, exit: &RunVpExitContext) -> Result<()> {
    let e = exit.exception();
    if e.exception_type == sys::VECTOR_GP {
        let bytes = &e.instruction_bytes[..(e.instruction_byte_count as usize).min(16)];
        // Operand/address size and REX prefixes, then IN EAX, DX.
        let prefixes = bytes.iter().take_while(|&&b| b == 0x66 || b == 0x67 || b & 0xF0 == 0x40).count();
        if bytes.get(prefixes) == Some(&0xED) {
            let mut v = [RegisterValue::default(); 2];
            shared.partition.get_registers(vp, &[reg::RAX, reg::RDX], &mut v)?;
            if v[0].low & 0xFFFF_FFFF == VMWARE_MAGIC && v[1].low as u16 == VMWARE_BACKDOOR_PORT {
                return vmware_backdoor(shared, vp, exit.vp_context.rip + prefixes as u64 + 1);
            }
        }
    }
    let error_code = (e.exception_info & 1 != 0).then_some(e.error_code);
    shared.partition.set_register(vp, reg::PENDING_INTERRUPTION, sys::pending_exception(e.exception_type, error_code))
}

fn vmware_backdoor(shared: &Shared, vp: u32, rip: u64) -> Result<()> {
    let rcx = shared.partition.get_register(vp, reg::RCX)?.low;
    if rcx as u32 & 0xFFFF == guest_rpc::CMD_MESSAGE {
        let names = [reg::RBX, reg::RCX, reg::RDX, reg::RSI, reg::RDI];
        let mut v = [RegisterValue::default(); 5];
        shared.partition.get_registers(vp, &names, &mut v)?;
        let regs = guest_rpc::Regs {
            ebx: v[0].low as u32,
            ecx: v[1].low as u32,
            edx: v[2].low as u32,
            esi: v[3].low as u32,
            edi: v[4].low as u32,
        };
        let out = shared.guest_rpc.lock().unwrap().message(regs);
        return shared.partition.set_registers(
            vp,
            &[reg::RBX, reg::RCX, reg::RDX, reg::RSI, reg::RDI, reg::RIP],
            &[
                RegisterValue::u64(out.ebx as u64),
                RegisterValue::u64(out.ecx as u64),
                RegisterValue::u64(out.edx as u64),
                RegisterValue::u64(out.esi as u64),
                RegisterValue::u64(out.edi as u64),
                RegisterValue::u64(rip),
            ],
        );
    }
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
            "instruction emulation failed (status {status:#x}, RIP {:#x}, GPA {gpa:#x})",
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
