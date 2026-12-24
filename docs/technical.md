# VirtualCraft – technical reference

This document holds the in-depth material: building and packaging, the CLI in detail, the architecture of the
native VMM, the hypervisor layer, the KVM and Hyper-V backends, networking internals, the on-disk formats and
the development tools. For an overview see the [README](../README.md).

## Contents

- [Overview](#overview)
- [Building](#building)
  - [Setup](#setup)
- [Quick start (CLI)](#quick-start-cli)
- [Architecture](#architecture)
  - [Native VMM (vc-vmm)](#native-vmm-vc-vmm)
    - [Internal and host-only networks](#internal-and-host-only-networks)
    - [Guest clock after a restore or a pause](#guest-clock-after-a-restore-or-a-pause)
    - [Random numbers (virtio-rng)](#random-numbers-virtio-rng)
    - [Guest crashes (pvpanic)](#guest-crashes-pvpanic)
    - [Host-guest connections (virtio-vsock)](#host-guest-connections-virtio-vsock)
  - [Hypervisor layer (`vc_vmm::hv`)](#hypervisor-layer-vc_vmmhv)
    - [Hyper-V enlightenments (`hv::hyperv`)](#hyper-v-enlightenments-hvhyperv)
    - [CPU models and vCPU pinning](#cpu-models-and-vcpu-pinning-hvcpumodel-pinning)
    - [Nested virtualization](#nested-virtualization-hardwarenested)
    - [CPU limit, disk limits, large pages](#cpu-limit-disk-limits-large-pages)
  - [Linux hosts (KVM) – experimental](#linux-hosts-kvm--experimental)
  - [Sandbox](#sandbox-vc_vmmsandbox)
  - [Control channels](#control-channels-vc_corecontrol)
  - [Hyper-V backend (deprecated, GPU partitioning only)](#hyper-v-backend-deprecated-gpu-partitioning-only)
- [Formats](#formats)
  - [VM bundle (`Name.vcvm/`)](#vm-bundle-namevcvm)
  - [Snapshots](#snapshots)
  - [Package (`*.vcraft`)](#package-vcraft)
  - [qcow2 import](#qcow2-import-vc_diskqcow2)
  - [Cloud images](#cloud-images-vc_corecloudimg)
  - [Templates and linked clones](#templates-and-linked-clones-vc_coretemplate)

  - [Encrypted TPM state](#encrypted-tpm-state)
  - [Library / portable mode](#library--portable-mode)
- [Headless service](#headless-service)
- [Development](#development)
  - [Guest tests](#guest-tests)
  - [Fuzzing](#fuzzing)
  - [Continuous integration](#continuous-integration)
  - [Releases](#releases)
- [Roadmap](#roadmap)

Related documents: [local API](api.md), [shared folders](shared-folders.md), [graphics plan](graphics-plan.md),
[feature plan](feature-plan.md), [virtualization plan](virtualization-plan.md).

## Overview

VM management in Rust – with its **own VMM directly on the host hypervisor** (the Windows Hypervisor Platform, WHPX; experimentally KVM on Linux), no QEMU involved: **Windows and Linux guests** via **UEFI or BIOS from installation ISOs** (OVMF and SeaBIOS are built in, BIOS-era systems such as Windows XP included) or Linux via direct kernel boot, with SATA/AHCI, IDE, virtio and **NAT networking**, plus Secure Boot and an emulated TPM 2.0. The former Hyper-V backend is deprecated (see below).

* `virtualcraft` – GUI with its own title bar (borderless window, dark design): VM list with live status, live preview with mouse/keyboard input, integrated serial console for CLI-only VMs, creation wizard, settings, import/export (also via drag & drop)
* `virtualcraft-cli` – the same features on the command line, including an interactive console
* `virtualcraft-vmm` – the native VM process (one per running VM, started by the GUI/CLI)

## Building

```powershell
cargo build --release
# Result: target\release\virtualcraft.exe, virtualcraft-cli.exe, virtualcraft-vmm.exe
```

The programs link the C runtime statically (`.cargo\config.toml`), so they run without the VC++ redistributable.

### Setup

```powershell
winget install JRSoftware.InnoSetup     # once
.\installer\build.ps1                    # -SkipBuild, -GuestAdditions (ships the Guest Additions ISO)
# Result in target\installer: VirtualCraft-Setup-<version>.exe and VirtualCraft-<version>-windows-x86_64.zip
#   (-ZipOnly: no setup, needs no Inno Setup)
```

The setup ([`installer\virtualcraft.iss`](../installer/virtualcraft.iss)) installs for the current user only, without administrator rights,
into `%LOCALAPPDATA%\Programs\VirtualCraft`: Start menu entry, optional desktop icon, `.vcraft` association and
`virtualcraft-cli` on the user's `PATH`, uninstall entry under *Apps*. Updates and uninstallation wait until
VirtualCraft is closed and no VM of this installation runs (VMs are never killed). VM data in `%APPDATA%` and
`%USERPROFILE%\VirtualCraft` stays untouched. Silent: `VirtualCraft-Setup-<version>.exe /VERYSILENT`.

**Linux**: `installer/linux/build.sh` builds a `.tar.gz` that runs without installation and a `.deb` (programs in
`/usr/lib/virtualcraft`, links in `/usr/bin`, menu entry, `.vcraft` association). The programs need at least the
glibc of the system they were built on; the releases are built on Ubuntu 22.04 (glibc 2.35).

Requirement for the native backend: the Windows feature **“Windows Hypervisor Platform”** (`optionalfeatures.exe` or `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`). The DLL is only loaded at runtime; without the feature VirtualCraft still starts and shows the reason (`virtualcraft-cli host`).

The firmware (EDK2/OVMF, BSD-licensed, and SeaBIOS/SeaVGABIOS, LGPLv3, see `firmware/`) is embedded in the
programs. Custom firmware takes precedence: `OVMF_CODE.fd` + `OVMF_VARS.fd` or `bios-256k.bin` +
`vgabios-stdvga.bin` in `VIRTUALCRAFT_FIRMWARE_DIR`, in the `firmware\` folder next to the programs, or in the
program folder.

## Quick start (CLI)

```powershell
# Boot an installation ISO natively via UEFI: new 16 GiB VHDX, NAT, SSH forward host:2222 → guest:22
virtualcraft-cli create "Alpine" --iso alpine-virt.iso --disk-size 16G --cpus 2 --memory 2G --forward 2222:22
virtualcraft-cli start Alpine --console      # leave the console: Ctrl+] or F12
virtualcraft-cli stop Alpine                 # clean shutdown (--force = power off)

# Windows installation (Windows 10/11, Server): SATA disk, DVD drive, e1000 network, RTC in local time
virtualcraft-cli create "Windows" --os windows --iso Win.iso --disk-size 64G --cpus 4 --memory 8G
virtualcraft-cli start Windows               # display and input in the GUI (“Display” tab)

# BIOS-era Windows (XP, Server 2003): SeaBIOS, IDE disk and DVD drive, standard VGA
virtualcraft-cli create "XP" --os windows --firmware bios --no-tpm --iso XP.iso --disk-size 16G --cpus 1 --memory 2G

# Linux via direct kernel boot (no firmware): kernel + initrd, console only
virtualcraft-cli create "Mini" --kernel vmlinuz --initrd initramfs --copy-boot `
    --cmdline "root=/dev/vda rw" --headless --disk-size 4G

# Make it portable and start it directly elsewhere
virtualcraft-cli pack Alpine -o alpine.vcraft --compress
virtualcraft-cli run alpine.vcraft --console # imports if necessary and starts

# Snapshots: save, go back, delete (a running VM on the native backend keeps running,
# its memory is saved too and restoring resumes it there)
virtualcraft-cli snapshot create Alpine "Clean install"
virtualcraft-cli snapshot list Alpine
virtualcraft-cli snapshot restore Alpine "Clean install"
virtualcraft-cli snapshot delete Alpine "Clean install"

# Groups and tags, start with Windows, automatic snapshots (settings are also in the GUI)
virtualcraft-cli set Alpine --group Work --tag "linux, dev"
virtualcraft-cli list --group Work           # also: list --tag dev, group list|rename|delete
virtualcraft-cli set Alpine --autostart true --autostart-delay 30 --on-host-shutdown save
virtualcraft-cli set Alpine --auto-snapshot true --auto-snapshot-hours 6 --auto-snapshot-keep 5

# Encrypt the TPM state, so that a copied VM does not give its keys (BitLocker, ...) away
virtualcraft-cli tpm encrypt Win11

virtualcraft-cli --help                      # all commands: list, info, set, disk, screenshot, log, import, ...
```

## Architecture

```
apps/
  virtualcraft/        GUI (egui/eframe)
  virtualcraft-cli/    CLI (clap, crossterm)
  virtualcraft-vmm/    native VM process
crates/
  vc-core/             VM model (vm.toml), bundles, library, .vcraft packages,
                       backend trait, process control (JSON monitor client)
  vc-vmm/              native VMM: hypervisor layer (`hv`: traits + WHPX), guest memory, vCPUs,
                       devices, Linux boot, ACPI tables, monitor server
  vc-disk/             disk images in pure Rust: VHDX (read/write/create, differencing chains), RAW
  vc-hyperv/           Hyper-V backend (deprecated; generation 2, only for GPU partitioning)
  vc-tpm/              TPM 2.0 emulation (platform independent, used by the native VMM)
  vc-svga3d/           SVGA3D for the VMware adapter: guest-backed objects, DX contexts,
                       Direct3D 11 renderer (platform independent core)
  vc-backends/         backend selection for GUI/CLI
tests/guest/           guest tests: boots real VMs through the CLI (see Development)
```

**Every running VM is its own process** (with a [supervisor](#sandbox-vc_vmmsandbox)) that outlives the GUI and CLI. It offers a JSON monitor (`vc_core::monitor`)
on `127.0.0.1` (status, pause, shutdown, screenshot, input) and the serial console over TCP. Where they are and
the key they ask for is in `<bundle>/.control/runtime.json` (see [Control channels](#control-channels-vc_corecontrol)). This lets the GUI and CLI control native and Hyper-V VMs with the same
code. A new backend only has to implement `vc_core::Backend::start`.

### Native VMM (vc-vmm)

| Area | Implementation |
|---|---|
| Hypervisor | `hv` traits (see below); WHPX: `WinHvPlatform.dll` / `WinHvEmulation.dll` (loaded dynamically), partition, memory mapping, vCPU threads |
| CPU | Reset vector (UEFI) or 64-bit entry (direct kernel boot), SMP with up to 256 vCPUs via the hypervisor's local APIC emulation in x2APIC mode (WHPX `X2Apic` emulation, xAPIC with at most 255 vCPUs on hosts without it; KVM's in-kernel x2APIC with `KVM_CAP_X2APIC_API`), CPUID changes (`hv::CpuidPatch`; the x2APIC bit follows the backend, not the host), CPU models `host` and `x86-64-v2`/`v3`/`v4` as CPUID and XSAVE feature masks (`hardware.cpu_model`, `--cpu-model`; see below), optional vCPU pinning to host CPUs (`hardware.cpu_pinning`, `--cpu-pinning auto|0,2,4,6`), MSR exits; Hyper-V enlightenments (`hardware.enlightenments`, on for new Windows VMs, `virtualcraft-cli set <vm> --enlightenments on`): APIC assist (EOI avoidance), relaxed timing, PV spinlock hints, PV TLB flush and IPI hypercalls – implemented by the hypervisor itself (see below) |
| Timers | TSC/APIC frequency from the hypervisor (VMware-compatible interface for Linux), ACPI PM timer, PIT, CMOS RTC with periodic interrupt (Windows: local time); with enlightenments the Hyper-V reference TSC page, frequency MSRs and synthetic timers (direct mode, SynIC) |
| Chipset | i440FX/PIIX-compatible PCI bus (config mechanism #1, BARs, 0xCF9 reset), IOAPIC with level triggering (EOI), 8254 PIT; for BIOS boots two cascaded 8259 PICs (with ELCR) whose output is injected into the boot CPU as ExtINT (WHPX: pending-event register and interrupt-window exits) |
| ACPI/SMBIOS | RSDP/XSDT/FADT/FACS/MADT/DSDT with PCI root (`_CRS`, `_PRT`), ISA devices (keyboard, mouse, RTC, PIT, COM1), processor objects (MADT: local APIC entries for APIC IDs below 255, local x2APIC + x2APIC NMI entries from 255; `ACPI0007` devices for all), `\_S5`, fixed power button – own AML generator; for BIOS guests ACPI 2.0 style tables (RSDP 1.0 + RSDT, FADT revision 3, `Processor` objects in `\_PR`, xAPIC entries only, so at most 255 CPUs) as Windows XP/2003 expect; SMBIOS 3.0 (system, chassis, CPUs, memory) |
| Firmware | UEFI: OVMF from emulated CFI flash (variables persisted in `nvram/efivars.fd`). BIOS: SeaBIOS from ROM below 4 GiB, aliased at 0xE0000, SeaVGABIOS as the VGA option ROM. Both get memory map, boot order, ACPI table loader and SMBIOS through `fw_cfg` (BIOS: with the DMA interface) |
| Storage | AHCI SATA controller (ICH9, MSI) with ATA disks and ATAPI DVD drive; PIIX3 IDE (legacy ports, IRQ 14/15, PIO and bus master DMA, two channels with master/slave); NVMe 1.3 (one controller per disk, MSI-X, PRP lists); virtio-blk over virtio-pci (MSI-X). AHCI, NVMe and virtio-blk requests run on one I/O thread per disk (`blkio.rs`): the vCPU only queues them, the thread does image I/O and DMA in submission order (flush/FUA and overlapping writes keep their order) and raises the completion interrupt; NVMe and virtio-blk keep as many requests in flight as their queues hold. Pausing (live snapshots, differencing-disk switch) first drains every queue. IDE stays synchronous. Every hard disk can have a [limit](#cpu-limit-disk-limits-large-pages) in bytes/s and IOPS. Discard: ATA DATA SET MANAGEMENT/TRIM, NVMe Dataset Management (deallocate) and Write Zeroes (DEAC), virtio-blk `DISCARD`/`WRITE_ZEROES`; discarded ranges read as zeros (advertised as such). VHDX releases whole payload blocks (`PAYLOAD_BLOCK_ZERO`, which in a differencing disk hides the parent; the space is reused for new blocks after the next flush) and zeroes partial ones; RAW punches holes (sparse file: `FSCTL_SET_ZERO_DATA` on Windows, `fallocate(PUNCH_HOLE)` on Linux), else writes zeros |
| Network | virtio-net with multiqueue (one queue pair per vCPU up to 8, MSI-X vector per queue, control queue with RX filter; single-queue drivers see a one-pair device) or e1000. Modes: built-in user-mode NAT (slirp-style): DHCP (guest 10.0.2.15), DNS via the host resolver (10.0.2.3), TCP/UDP over host sockets, 10.0.2.2 = host loopback, TCP/UDP port forwards; bridged via Npcap; **internal** and **host-only** VM-to-VM networks (see below) |
| Devices | Intel e1000 (82540EM, checksum offload, TSO) or virtio-net, Bochs VGA (UEFI GOP, VBE; for BIOS boots a full VGA: text modes, planar 16-colour and 256-colour modes, latches and write modes, VBE banked window) or VMware SVGA II (`--video vmware`: Linux `vmwgfx` with screen targets and hardware cursor; the open-vm-tools of Fedora/Ubuntu adapt the guest resolution to the window via GuestRPC; Windows gets the same with the Guest Additions in `guest/windows`: display driver `vcdisp` + agent `vc-agent`; up to 4 monitors (`--monitors`, `display.monitors`: screen targets for `vmwgfx`, screen objects in the video memory, layout sent as GuestRPC display topology so open-vm-tools switches the extra monitors on; one tab per monitor in the GUI, VNC shows the first; `vcdisp` drives only the first); under UEFI the firmware screen is a ramfb; experimental `--accel3d`: SVGA3D DX10 contexts rendered with Direct3D 11 on the host GPU, see [graphics-plan.md](graphics-plan.md)), shared-memory display with dirty tracking, linear framebuffer (direct boot), 16550 UART, i8042 with PS/2 keyboard and mouse (wheel), USB tablet (UHCI, absolute coordinates) |
| Host-guest | virtio-balloon, virtio-rng (`virtio/rng.rs`), pvpanic (`devices/pvpanic.rs`), virtio-vsock (`virtio/vsock.rs`, off by default); see the sections below |
| TPM | TPM 2.0 on the CRB interface (0xFED40000, ACPI `TPM2` table + `MSFT0101`), own engine in `vc-tpm`: PCR banks SHA-1/SHA-256 (measured boot by OVMF), RSA 2048/3072 and ECC P-256 keys (EK/SRK templates, `Create`/`Load`, persistent objects, `Duplicate`/`Import`), sealing, signing, RSA-OAEP, quotes, credential activation, HMAC and policy sessions (PCR, AuthValue, OR, Secret, Signed, Authorize, …) with RSA/ECC salting and AES-CFB parameter encryption, NV indices (ordinary, counter, bits, extend), EK certificates (RSA and ECC, NV 0x01C00002/0x01C0000A) from an installation-wide CA (`tpm-ca.crt` in the library directory, shown by `virtualcraft-cli tpm-ca`); state in `nvram/tpm2.json`, optionally [encrypted](#encrypted-tpm-state) |
| Live snapshots | Pause, then every device's registers, the vCPUs (registers incl. TSC deadline and activity state, XSAVE area, local APIC – in the hypervisor's own format, see `HvVm::save_cpu`), the guest memory (zero pages skipped) and the volatile TPM state go into `snapshots/<id>.vmstate`; the disks switch to new differencing VHDX files while paused. Restoring builds the same VM and loads the state before the vCPUs start. All of it is [encrypted](#machine-states-of-encrypted-vms) if the TPM state is |
| Shutdown | Host → ACPI power button + Ctrl+Alt+Del; a reboot triggered that way counts as power-off. Guest `poweroff` → ACPI S5 |

ISO images are attached natively to an ATAPI DVD drive on the AHCI controller (BIOS: on the secondary IDE
channel); the firmware boots them via El Torito.
Windows guests get SATA disks (BIOS: IDE disks) and an e1000 card and therefore need no extra drivers (tested:
Windows Server 2022 – setup, unattended installation; Windows XP Professional x64 – BIOS, IDE). Keyboard input is forwarded as physical keys; the layout is set in the
guest. Graphical VMs have a USB tablet: the mouse pointer in the guest sits exactly where it is in the preview
(Windows, Linux and OVMF ship the drivers). Until the guest has loaded its USB driver, a PS/2 mouse serves as a
fallback.

**Not native yet:** SMM (WHPX has none, so Secure Boot uses an OVMF build without SMM: enforcement works, but
the variable store is not protected against the guest OS), floppy drives.

#### Internal and host-only networks

```powershell
# Two VMs on the internal network "lab": they see each other at L2, nothing else
virtualcraft-cli set "VM A" --network internal --network-name lab
virtualcraft-cli set "VM B" --network internal --network-name lab
# Host-only: DHCP from VirtualCraft, the host takes part; SSH from the host via a forward
virtualcraft-cli set "VM C" --network host-only --network-name dev
virtualcraft-cli create "VM D" --iso alpine.iso --network host-only --network-name dev --forward 2223:22
```

In `vm.toml`: `[network] mode = "internal"` or `"host-only"`, `name = "lab"`. VMs with the same mode and name
share one network; no driver, Npcap or admin rights are needed. Like port forwards, the network is open to every
program on this computer (its switch listens on 127.0.0.1), not to other machines.

* **internal**: a plain Ethernet segment between the VMs. No DHCP, no host, no internet – give the guests static
  addresses (or run a DHCP server in one of them).
* **host-only**: as internal, plus VirtualCraft's DHCP server in a subnet of its own, `192.168.N.0/24` with N
  between 100 and 199 derived from the network name (shown in the settings and by `virtualcraft-cli info`).
  Guests get `.10`–`.250` (leases by MAC address), no gateway and no DNS. The host is `.1`: connections from a
  guest to `192.168.N.1:<port>` reach the host's `127.0.0.1:<port>`, and the VM's port forwards
  (`127.0.0.1:<host port>` → guest) work as with NAT. Ping to `.1` is answered.

  **Trade-off:** the host has no network interface in the subnet (that would need a TAP or Npcap driver), so host
  programs cannot open `192.168.N.x` directly – they reach guests only through the forwarded ports on 127.0.0.1.
  Every VMM answers as `.1` for its own guest with its user-mode TCP/IP stack (the NAT engine without internet).

How it works (`vc-vmm/src/netswitch.rs`): every network has one learning Ethernet switch (MAC learning with
aging, broadcast/multicast and unknown unicast flooded, the host-only DHCP server) behind a UDP socket on
127.0.0.1. The first VM on a network starts it as a small process (`virtualcraft-vmm --net-switch host-only:dev`)
that ends 30 s after the last VM left, so the network survives any VM quitting or crashing. VMMs exchange one
Ethernet frame per datagram with it. UDP on loopback was chosen because it works the same on Windows and Linux
without rights or drivers, needs no framing and leaves nothing behind when a process dies; shared memory would
be faster but needs per-OS code and its own liveness protocol. The switch port is one of eight candidates in
20000–29999 derived from the network name; VMMs find it with a HELLO that the switch answers with the network's
name (foreign programs on a candidate port are skipped), and binding the port is the election when two VMs start
at once. Links and switch exchange keep-alives every second: the switch forgets VMs silent for 5 s, VMMs look for
(and if needed start) a new switch after 3 s of silence, so a killed switch costs a few seconds of traffic.
Every frame is one loopback datagram to the switch and one from it (no offloads); `VC_TRACE_NET=1` logs
the switch a VMM uses and every frame.

Older `vm.toml` files with options of the removed QEMU backend still load:
the backend `qemu` becomes `auto`, the e1000e/RTL8139 cards an e1000, the Cirrus/VirtIO GPU adapters the standard VGA.
QCOW2, VMDK and VDI images are no longer supported (convert them to VHDX or RAW first).

#### Guest clock after a restore or a pause

**Restored live snapshot.** The TSC, the ACPI PM timer and the Hyper-V reference time continue where they were
saved, so the guest's monotonic clock does not jump and no timeout fires. Its wall clock is therefore as old as
the snapshot, on WHPX and KVM alike, until something in the guest sets it:

* The CMOS RTC (`devices/rtc.rs`) always shows the host's time of today: UTC, or for Windows guests the host's
  local time with the offset valid now (the state holds the zone it was saved in, so a daylight saving change or
  another host does not shift it). A guest that keeps its RTC in another zone keeps that zone.
* The VMM queues the GuestRPC command `Time_Synchronize 1` for the tools, which deliver it once they have
  reopened their channel (about 1-3 s). They read the host's time over the backdoor (`BDOOR_CMD_GETTIME` 23,
  `GETTIMEFULL` 46, `GETTIMEFULL_WITH_LAG` 55) and step the clock.

| Guest | Wall clock after a restore |
|---|---|
| Linux/BSD with open-vm-tools (plugin `timeSync`, a separate package `open-vm-tools-timesync` on Alpine) | corrected by `vmtoolsd` |
| Windows with the guest agent | corrected by the service `VirtualCraftClock` (`vc-agent.exe --clock-service`, LocalSystem; the agent in the user's session has no right to set the clock). **Not tested in a Windows guest.** Guest additions from before this version have to be installed again |
| Linux without open-vm-tools, or with Hyper-V enlightenments on (the tools do not see VMware then) | **not corrected**; an NTP client in the guest does it with the next poll if it may step (chrony: `makestep`), or run `hwclock -s` |
| Any guest tools on a KVM host without `kvm.enable_vmware_backdoor=1` | **not corrected** (see [Linux hosts](#linux-hosts-kvm--experimental)) |
| Windows without the agent | not corrected by VirtualCraft; Windows compares itself with the RTC or NTP on its own schedule |

**Pause** (also the short one while a live snapshot is taken). The guest's TSC runs on, so the wall clock of a
TSC-based guest is right after resuming, with or without tools; the price is that the monotonic clock includes
the pause, as after a stall of a real machine. (Stopping it as well would leave every guest without tools behind
by the length of each pause and each automatic snapshot.) After resuming the tools get `Time_Synchronize 0`
for guests that count timer interrupts: it only sets a clock forward that is more than 0.1 s behind.

#### Random numbers (virtio-rng)

`virtio/rng.rs` answers a guest's requests from the host's random source (`BCryptGenRandom`/`getrandom`), at most
64 KiB per request. Linux has the driver built in and feeds its entropy pool with it (`/dev/hwrng`); Windows needs
`viorng` from virtio-win and otherwise shows a PCI device without a driver. On for new VMs, off for VMs saved
before the device existed: `[hardware] rng`, `virtualcraft-cli set <vm> --rng on|off`, Settings > Hardware.

The device is function 4 of the PIIX3 (00:01.4), because the 32 device numbers are all assigned; no other device
moves. Turning it on does not invalidate a live snapshot taken without it: the resumed guest does not see the
device until it reboots (`vmstate::may_be_added`, as for the balloon). Removing a device the snapshot has is a
hardware change.

#### Guest crashes (pvpanic)

The guest's kernel reports a kernel panic or blue screen on I/O port 0x505 (`devices/pvpanic.rs`, ACPI device
`QEMU0001`). The ISA variant is used because every driver knows it and it needs no PCI slot; its `_STA` hides the
device, so Windows without the driver does not list an unknown one. Linux has the driver as the module
`pvpanic-mmio` (`pvpanic` in old kernels) and loads it by itself; Windows needs `pvpanic` from virtio-win
(**not tested in a Windows guest**).

`[hardware] guest_crash`, `virtualcraft-cli set <vm> --guest-crash <action>` or Settings > Hardware:

| Action | Effect |
|---|---|
| `report` (default) | shown and logged, the VM keeps running (and reboots if the guest does so) |
| `pause` | the same, then the VM is paused with the crash screen; the memory can still be examined or saved |
| `power-off` | the same, then the VM is powered off |
| `off` | no pvpanic device |

A guest with a crash kernel (kdump) reports that instead; it is only shown, because the VM has to run on for the
dump. A crash is written to the log, to `query-status` (`guest-crash`, until the guest reboots) and to
`.runtime/guest-crash.json`, which GUI and CLI (`list`, `info`) read. The file stays until the next start, so a crash is
also visible after the VM rebooted or was powered off. Live snapshots from before the device still restore; the
guest finds it at its next boot.

#### Host-guest connections (virtio-vsock)

Stream connections between programs on the host and in the guest without a network
(`virtio/vsock.rs`, 00:01.6). Off by default: `[hardware] vsock`, `virtualcraft-cli set <vm> --vsock on`,
Settings > Hardware. In the guest it is the ordinary `AF_VSOCK`: the guest has CID 3, the host CID 2. Linux has the
driver built in; Windows needs `viosock` from virtio-win (**not tested in a Windows guest**).

While the VM runs, the host has one endpoint per VM (`virtualcraft-cli info <vm>` prints it):

| Host | Endpoint | Access |
|---|---|---|
| Windows | named pipe `\\.\pipe\virtualcraft-<VM id>-vsock` | the user who runs the VM (DACL); no remote clients; a VM does not use a pipe name that already exists |
| Linux | Unix socket `$XDG_RUNTIME_DIR/virtualcraft/<VM id>.vsock`, without that variable `<bundle>/.runtime/vsock.sock` | mode 0600 in a 0700 folder, and the client's user ID is checked (root is let in) |

A program opens the endpoint once per connection and sends one line, ended by `\n`, with a decimal port:

| Line | Meaning | Answer |
|---|---|---|
| `CONNECT <port>` | connect to a program that listens in the guest | `OK <host port>`, or `ERR <reason>` and the end (`ERR refused`; after 10 s `ERR the guest does not answer`) |
| `ACCEPT <port>` | wait for **one** connection of the guest to this port (below 0x40000000) | `OK <guest port>` once it is there; there is no time limit |

After `OK ...\n` the stream carries the connection's data and nothing else.

```bash
# In the guest:          socat VSOCK-LISTEN:5000,fork EXEC:/bin/cat
# On a Linux host:
(echo "CONNECT 5000"; cat) | socat - UNIX-CONNECT:$XDG_RUNTIME_DIR/virtualcraft/<VM id>.vsock
```

* A server on the host keeps a few `ACCEPT`s pending and sends a new one for each that was answered; a guest that
  finds none is refused. Closing the stream withdraws an `ACCEPT`. Pending ones survive a reboot of the guest.
* Data sent after an `ACCEPT` line before its answer goes to whoever connects.
* Either side can end only its sending direction; closing ends both. On a Unix socket that is `shutdown`, on a named
  pipe an empty message (a write of zero bytes, read as zero bytes; the convention of `go-winio` and Docker). A Windows
  program that waits for this end has to switch its handle to `PIPE_READMODE_MESSAGE` (`ERROR_MORE_DATA` then only means
  that the rest follows); for all others the message boundaries mean nothing.
* Windows programs that read and write at the same time have to open the pipe with `FILE_FLAG_OVERLAPPED`.
* At most 128 clients per VM; further ones are closed at once.

**Live snapshots.** Connections cannot be part of a snapshot, because their other ends are programs of the host. The
running VM keeps its connections while one is taken. A restored guest gets the transport reset event: its old
connections end with `ECONNRESET`, listening sockets go on and new connections work at once.

**The guest is not trusted.** Per connection it has 256 KiB of credit, and more than that ends the connection.
Lengths are checked against the buffers before anything is copied, packets are limited to 64 KiB, answers to 1024
waiting ones, and packets with foreign addresses are dropped or refused. A program on the host still has to treat
what it reads as input from the guest.

### Hypervisor layer (`vc_vmm::hv`)

The device model and the VM logic reach the host's virtualization API only through three traits, so a
second hypervisor slots in without touching the devices:

| Trait | Role |
|---|---|
| `Hypervisor` | one per host API: `probe()` (availability, TSC/APIC frequency, Hyper-V enlightenments, nested virtualization), `create_vm(&VmOptions)` (vCPU count, CPUID changes, enlightenments, nested virtualization) |
| `HvVm` | one per VM, usable from any thread: map/unmap guest memory (`MapFlags`: RAM, ROM, dirty-tracked), query dirty pages, report x2APIC support, send interrupts to the local APICs (`Interrupt` with 32-bit destination, also from MSI messages), kick a vCPU, set registers (`Reg`/`RegValue`), save/restore a vCPU's complete state and the VM-wide hypervisor state (`save_vm`: guest reference clock; `check_save` refuses beforehand what cannot be saved), hand out vCPU runners |
| `HvVcpu` | one per vCPU thread: `run(&dyn ExitHandler)` runs the guest until the VM loop has to act (`VcpuExit::Continue`, `Halted`, `Shutdown`) |

The VMM implements `ExitHandler`: port and MMIO accesses, the VMware backdoor, IOAPIC EOIs, the 8259 PIC's
ExtINT and guest-time statistics. Each backend decodes its own exits – WHPX (`hv/whpx/`) runs MMIO and
string I/O through `WinHvEmulation.dll`, KVM (`hv/kvm/`) gets them pre-decoded from `kvm_run`. `hv::host()`
picks the backend of the host. Saved VM states record the hypervisor and are only restored on the same one.
`cargo run -p vc-vmm --example hello_guest` is a hypervisor-neutral smoke test. `HvVcpu::run` may handle
several exits before it returns (KVM completes an I/O exit only by entering the guest again): an exit handler
that needs the loop to act calls `HvVm::kick`, as the VM's stop/pause requests do.

**vCPU limit: 256.** Both backends run the local APICs with x2APIC (`HvVm::x2apic`); Linux, which sees a VMware
platform, learns through the backdoor (`GETVCPU_INFO`, "legacy x2APIC") that x2APIC works without interrupt
remapping. IOAPIC entries and MSIs address 8-bit APIC IDs, so 0..=255 is what devices can reach; going beyond
needs a virtual IOMMU with interrupt remapping or a paravirtual extended destination ID (`Interrupt::destination`
and both backends already take 32-bit IDs; KVM puts bits 31:8 into the MSI's `address_hi`). With more than 255
vCPUs the VMM switches the CPUs to x2APIC before a direct kernel boot, as firmware does (OVMF does it itself);
on WHPX hosts without the x2APIC emulation mode the VM falls back to xAPIC (CPUID bit cleared, 255 vCPUs at most);
with Hyper-V enlightenments Linux sees Hyper-V instead, treats x2APIC as usable by itself and runs the
enlightened APIC in x2APIC mode (on WHPX the hypervisor's, on KVM the in-kernel synthetic APIC MSRs);
BIOS guests see 255 CPUs at most.

#### Hyper-V enlightenments (`hv::hyperv`)

With `VmOptions::enlightenments` the guest finds "Microsoft Hv" at CPUID 0x4000_0000 and the paravirtual
interfaces of the Hyper-V TLFS: hypercall page, VP index and runtime, reference counter and **reference TSC
page**, frequency MSRs, **SynIC** and **synthetic timers in direct mode**, APIC MSRs with the VP assist page
(EOI avoidance), the hints for relaxed timing, PV spinlocks (spin retry count, HvCallNotifyLongSpinWait) and the
PV TLB flush / cluster IPI hypercalls. The VMM implements none of it: the hypervisor does.

* **WHPX**: the partition's synthetic processor features (`WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks`)
  – what `WHvCapabilityCodeSyntheticProcessorFeaturesBanks` reports (Windows 11 / Server 2022 and later; older
  hosts report none and the VM runs without) intersected with what the VMM wants. The Windows hypervisor
  generates the Hyper-V leaves; the VMM only adds its recommendations to leaf 0x4000_0004.
* **KVM**: `KVM_GET_SUPPORTED_HV_CPUID` (system ioctl, or a scratch vCPU on older kernels), filtered to the same
  set ("Microsoft Hv" vendor, no nested/eVMCS leaves, plus `HV_ACCESS_TSC_INVARIANT`); SynIC through
  `KVM_CAP_HYPERV_SYNIC2` on every vCPU (synthetic timers need it). Without SynIC v2 there are no timers.
* `virtualcraft-cli host` lists what the host offers; the VM log names what a VM got.
* **CPUID 0x4000_00xx**: without enlightenments the VMM is VMware-compatible there (Linux: "Hypervisor detected:
  VMware", TSC frequency from 0x4000_0010). With them the range is Hyper-V's and the VMware signature and timing
  leaf move to 0x4000_0100/0x4000_0110. The backdoor port itself does not depend on the signature;
  `vc-agent` looks at both places (older agents need the guest additions from this version). Linux guests with
  enlightenments detect Hyper-V (TSC frequency from the Hyper-V MSRs, `hyperv_clocksource_tsc_page`, stimer0
  clockevents), but the kernel's VMware platform code, vmmouse and vmw_balloon stay off and systemd's
  `ConditionVirtualization=vmware` keeps open-vm-tools from starting – which is why the setting defaults to off
  for Linux.
* **Snapshots**: WHPX saves the synthetic registers (guest OS ID, hypercall, VP assist, reference TSC, SynIC
  control/pages/SINTs), the SynIC message and event flag pages and the timer state (`WHvGetVirtualProcessorState`)
  plus the partition's reference time; KVM saves the synthetic MSRs (incl. the timers' config/count) and the VM
  clock (`KVM_GET_CLOCK`), which drives KVM's reference time. The guest clock continues where the snapshot was
  taken. A state with enlightenments only restores into a VM with them.

#### CPU models and vCPU pinning (`hv::cpumodel`, `pinning`)

```powershell
virtualcraft-cli host                                   # lists the CPU models this host can run
virtualcraft-cli set Alpine --cpu-model x86-64-v3 --cpu-pinning auto
virtualcraft-cli set Alpine --cpu-pinning 0,2,4,6       # one host logical CPU per vCPU (or 0-3, or off)
```

* **Models** (`hardware.cpu_model`): `host` (default) passes on what the hypervisor offers; `x86-64-v2`,
  `x86-64-v3` and `x86-64-v4` are allowlists of the psABI microarchitecture levels. v2: SSE3 to SSE4.2,
  POPCNT, CX16, LAHF and the x86-64 baseline, no XSAVE (the guest uses FXSAVE). v3: plus AVX, AVX2, BMI1/2,
  FMA, F16C, LZCNT, MOVBE, XSAVE, and – not part of the level but in every Haswell and Zen – AES, PCLMULQDQ,
  RDRAND, FSGSBASE, SMEP, RDTSCP, 1 GiB pages, XSAVEOPT. v4: plus AVX-512 F/DQ/CD/BW/VL, RDSEED, ADX, SMAP,
  CLFLUSHOPT, CLWB. Everything a model lists is required: a host without it refuses to start the VM
  (`Backend::check` and the VMM). Platform bits stay (hypervisor, x2APIC, TSC deadline, HTT, the speculation
  control and mitigation bits of leaf 7 EDX); everything else in leaves 1, 7.0, 7.1 and 0x8000_0001 is
  cleared – PCID, ERMS, TSX, PKU, SHA, AVX-VNNI included. Vendor, family/model/stepping, caches and topology
  stay the host's. Masks only clear bits, so a guest never sees a feature the host lacks.
* **XSAVE**: leaf 0xD shows only the model's components (v3: x87/SSE/AVX, XCR0 0x7, 832 bytes; v4: plus
  opmask/ZMM, 0xE7; standard format only – no XSAVEC/XSAVES) and the hypervisor enforces it. WHPX: the
  partition's processor features (`ProcessorFeaturesBanks`, `ProcessorXsaveFeatures`) are reduced to the model
  before setup, so the hypervisor's own CPUID agrees and XSETBV with a hidden component (or CR4.OSXSAVE under
  v2) raises #GP; the VMM's CPUID exits for leaves 1, 7, 0xD and 0x8000_0001 apply the same mask on top.
  KVM: the masked table goes to `KVM_SET_CPUID2` (0xD.0 ECX recomputed from the remaining components), from
  which KVM derives the XCR0 bits XSETBV, `KVM_SET_XSAVE` and `KVM_SET_XCRS` accept and the CR4 bits it
  allows. `cargo run -p vc-vmm --example cpu_model_probe -- x86-64-v3` shows the CPUID a model gives and
  tries XSETBV in a tiny guest.
* **Snapshots**: the machine description of a saved state records the model and a fingerprint of the
  exposed feature set (vendor plus the feature registers of leaves 1, 7.0, 7.1, 0xD.0/1, 0x8000_0001;
  signature, sizes and the OSXSAVE/OSPKE mirror bits left out). Restoring rebuilds the VM with the saved
  model and continues only if this host's feature set for it contains the saved one and the vendor matches
  – a v2/v3 state restores on other hardware of the same vendor, a `host` state only on an equal or bigger
  processor. Otherwise the start is refused with the missing features named, and the snapshot stays
  pending (no cold boot). States from before CPU models restore as `host` without a check.
* **Pinning** (`hardware.cpu_pinning`, off by default): a list with one host logical CPU per vCPU, or `auto`
  (the first thread of every core, faster cores first on hybrid CPUs – Windows' efficiency class – then the
  SMT siblings). Validated against the vCPU count and the host's logical processors (all processor groups on
  Windows, numbered group 0 first). Each vCPU thread pins itself before it runs the guest:
  `SetThreadGroupAffinity` on Windows (hosts with more than 64 logical CPUs included),
  `sched_setaffinity` on Linux; the VM's `process.log` shows the affinity read back
  (`GetThreadGroupAffinity` / `sched_getaffinity`).
* Tested on an i7-1360P (no AVX-512, so `x86-64-v4` is refused) with Alpine (musl) and Ubuntu's glibc
  (`ld.so --help`: v3 searched under x86-64-v3, only v2 under x86-64-v2), WHPX and KVM: `/proc/cpuinfo`
  without avx/xsave under v2, avx2 but no avx512/pcid/erms/sha_ni under v3, `x86/fpu: Enabled xstate
  features 0x7, context size is 832 bytes, using 'standard' format`, live snapshot round trips for both
  models, x2APIC and Hyper-V enlightenments with v3, pinning checked with `taskset -p` (KVM) and the
  affinity log line (WHPX), and a state whose fingerprint was edited to need AVX-512F refused on both.

#### Nested virtualization (`hardware.nested`)

```powershell
virtualcraft-cli host                       # "Nested virtualization: VT-x with EPT, ..." or why not
virtualcraft-cli set Alpine --nested on     # also `create --nested`; GUI: Hardware > Nested virtualization
```

Shows the guest the processor's VT-x (or AMD-V), so that it can run a hypervisor of its own. Off by default;
a host that cannot do it refuses the start (`Backend::check`) with the reason. With the setting off, CPUID
shows neither VMX nor SVM. On WHPX that was always so; KVM used to show VMX to every `host` guest.

* **WHPX**: the host can nest if `NestedVirtSupport` is set in the capability `ProcessorFeaturesBanks`. The
  partition property `NestedVirtualization` (0x4) switches it on, and needs the hypervisor's local APIC
  emulation, which the VMM always uses. IA32_FEATURE_CONTROL reads 5 (locked, VMX on).
* **KVM**: `KVM_GET_SUPPORTED_CPUID` contains VMX/SVM if the module parameter `nested` of `kvm_intel`/`kvm_amd`
  is on. The VMM sets IA32_FEATURE_CONTROL to 5, as firmware would.
* **CPU models**: `nested` is independent of the model. The baseline models hide VMX and SVM, the setting
  adds that bit (and AMD's leaf 0x8000_000A) back. The VMX capability MSRs are the host's under any model, so
  they join the fingerprint: a state restores only where every control the guest was offered exists, which
  makes a nested v2/v3 state less portable than the model alone. The saved state, not the
  current setting, decides whether a resumed guest has nested virtualization. KVM `host` states from before
  the setting have VMX in their fingerprint and resume with it.
* **Snapshots** save the nested state, also while a nested guest is running. KVM: `KVM_GET/SET_NESTED_STATE`
  plus the VMX or SVM MSRs. WHPX: the nested state (`WHV_X64_NESTED_STATE`: VMXON region, current VMCS) plus
  IA32_FEATURE_CONTROL or the SVM MSRs. While a vCPU runs its nested guest, WHPX reads the *nested* guest's TSC
  but writes the guest's own, so restoring searches for the value that reads back as saved. The
  partition time stands still while vCPUs are saved and restored; otherwise their TSCs come back apart.
  Refused: guests using AMD-V on WHPX (the nested state lacks the global interrupt flag), and KVM without
  `KVM_CAP_NESTED_STATE`.
* **Isolation**: the VMware backdoor (`kvm.enable_vmware_backdoor`-style port access from user mode) answers
  the guest, not its nested guests: on WHPX their #GP goes to the guest's hypervisor.
* Tested on an i7-1360P with Alpine 6.12 (`kvm_intel` loads, `/dev/kvm` exists) on WHPX (Windows 11
  build 26300) and on KVM (WSL2, itself nested): `hello_guest`, and VirtualCraft's own VMM booting Alpine
  inside the guest. Live snapshot round trips with KVM loaded and idle, with a counting guest and with a busy
  2-vCPU Linux guest running (checksums stayed right, TSCs in sync); on WHPX also with enlightenments and
  with x86-64-v3 on one vCPU. Under x86-64-v2 the modules load, but VirtualCraft itself does not run inside such a guest: it needs
  XSAVE.
* Not tested: AMD hosts, Windows guests with Hyper-V or WSL2, KVM on bare metal, restoring on another
  processor.

#### CPU limit, disk limits, large pages

```powershell
virtualcraft-cli set Alpine --cpu-limit 50                  # percent of the VM's vCPUs, 10 to 100; also while it runs
virtualcraft-cli set Alpine --disk-limit 0:bps=50M,iops=500 # disk 0; "0:off" removes it
virtualcraft-cli set Alpine --large-pages auto              # off, auto or require
```

All of it is off by default, native backend only and also in `create`, the GUI and the [API](api.md);
`virtualcraft-cli info` shows it.

**CPU limit** (`hardware.cpu_limit`, `cpulimit.rs`): 50 with 4 vCPUs is as much as two host CPUs. A thread reads
the CPU time of the vCPU threads (Windows: `QueryThreadCycleTime`, Linux: their CPU clocks) every 1 to 5 ms and
keeps a budget with a burst of 20 ms. Over budget, it stops all vCPUs together (some tens of milliseconds at the lowest limit), so
no vCPU spins on a lock whose holder is stopped. One mechanism serves both hosts and needs no rights. A job object
works on Windows too (measured: it does cover vCPU time under WHPX), but it would also slow down the monitor and
the I/O threads, and cgroups need rights the VM process lacks. The guest's clocks run on while it is
stopped, and a pause, snapshot or power-off does not wait. I/O and display threads are not counted. A changed
limit applies at once (`vc-cpu-limit` on the monitor); reboots keep it.

**Disk limits** (`[disk.limit]` with `bytes_per_sec` and `iops`, `disklimit.rs`): reads and writes together, at
least 1 MiB/s and 10 IOPS, 0 for no limit, not for CD/DVD drives; a token bucket with a burst of 100 ms. IOPS also
count flushes and discards. The request runs at once and only its completion is held back, on the disk's I/O thread, so
neither a vCPU nor a device lock waits and the order of writes and flushes stays. IDE, which is synchronous, stays
busy (BSY) until a timer thread ends the command. Pausing, resetting and powering off complete what is held right
away: a saved state never contains a throttled request and none is lost. So that a guest does not time out, NVMe
offers fewer and shorter queues and smaller transfers with a limit. Changes apply at the next start.

**Large pages** (`hardware.large_pages`): on Linux, 2 MiB transparent huge pages (`madvise`) with the blocks of
guest and host lined up. `auto` falls back to 4 KiB pages, visible in `info`, `vm.get` and `process.log`; `require` refuses to
start. Imported packages get `auto` instead of `require`.

Measured on KVM (WSL2, itself nested; 2 vCPUs, 2 GiB, 5 runs each, medians):

| | 4 KiB | large pages |
|---|---|---|
| Alpine kernel to init | 0.32 s | 0.22 s |
| Guest fills 1 GiB for the first time | 1.93 s | 0.51 s |
| the same with huge pages in the guest, memory already used once | 0.21 s | 0.14 s |
| Random reads in 1 GiB | 181 ns | 184 ns |
| Memory of the VM process, idle / 1 GiB in use / freed again | 167 / 1242 / 173 MiB | 174 / 1240 / 176 MiB |

First use of memory gets much faster, random access here does not. `off` stays the default because memory that the guest
gives back in pieces does not stay returned: `khugepaged` joins the 4 KiB pages to large ones again and fills the
holes (`max_ptes_none`, 511 of 512 pages by default). A guest with 1 GiB freed in 64 KiB pieces and a balloon of 436 MiB
took 750 MiB of the host at first, with either setting; with large pages it was 850 MiB after 4 minutes and 1184 MiB
after 15, without them still 750 (one run). Whole free areas (free page reporting) stay returned.

Windows has no large pages here. `MEM_LARGE_PAGES` needs the privilege "Lock pages in memory", which accounts lack
by default and which the sandbox takes from the VM process; such memory could be neither paged out nor given back by the
balloon. `auto` therefore uses 4 KiB pages and `require` says why it cannot start. Aligning the memory to 2 MiB alone gained
nothing beyond the spread between runs (first fill of 1 GiB 2.24 and 2.17 s, random reads 152 and 153 ns; medians of 5 runs).

* Tested on an i7-1360P. Two busy vCPUs used 1.00 and 0.20 host CPUs at 50 % and 10 % on WHPX, 1.00 and 0.21
  on KVM; 24 MiB took 2.9 s at 8 MiB/s on virtio, NVMe, SATA and IDE.
* Not tested: Windows guests with any of these settings, KVM and large pages on bare metal.
* The disk limits keep ordinary guests from crowding out others. They do not stop a guest whose administrator works
  against them: a driver that resets the controller after every batch of requests gets each batch completed at once.
* Known limits: a RAW image on a file system that cannot punch holes writes zeros for a discard, which the limit
  counts as one operation. A low IOPS limit slows down virtio disks most: Linux sends them buffered writes as
  single 4 KiB requests, because the device does not offer `VIRTIO_BLK_F_SEG_MAX`.

### Linux hosts (KVM) – experimental

The KVM backend (`hv/kvm/`) talks to
`/dev/kvm` directly (no QEMU, no libvirt) with the same division of work as on WHPX: KVM's *split* IRQ chip
emulates the local APICs in the kernel, the IOAPIC and the 8259 PIC stay in the VMM. IOAPIC and MSI messages go
in through `KVM_SIGNAL_MSI` (level-triggered vectors also get a GSI route so KVM reports their EOI), the PIC
reaches vCPU 0 through `KVM_INTERRUPT` and interrupt-window exits, unknown MSRs read as zero
(`KVM_CAP_X86_USER_SPACE_MSR`), and each vCPU gets its APIC ID and a flat core topology in CPUID. Live
snapshots save KVM's own vCPU state (registers, XSAVE, local APIC, events, MSRs). A `CLI; HLT` never leaves
`KVM_RUN` with the in-kernel local APIC (nor WHPX's run call), so both backends kick vCPU 0 once a second to notice
it and power the VM off.

Tested (December 2026, WSL2 with nested KVM, kernel 6.18, Intel; `virtualcraft-cli`/`virtualcraft-vmm`, no GUI):

* `cargo run -p vc-vmm --example hello_guest` prints `OK (KVM)`.
* Linux direct kernel boot (Alpine 6.12 `virt` kernel + initramfs, serial console): 2 vCPUs, IOAPIC and
  MSI-X interrupts, shell on ttyS0, `poweroff` (ACPI S5) and `halt` power the VM off.
* UEFI: bundled OVMF → GRUB → Alpine virt ISO (AHCI DVD) to a login on ttyS0 and the VGA console
  (`virtualcraft-cli screenshot`), virtio-blk disk, NAT with DHCP and HTTP to the internet, the TPM
  (OVMF measures into it; ACPI TPM2 table), 4 vCPUs. SeaBIOS (`--firmware bios`) boots the same ISO.
* Pause/resume, `reset`, guest `reboot`, ACPI shutdown (`virtualcraft-cli stop`), forced stop.
* Live snapshot round trip: `snapshot create` on the running VM, changes to RAM and disk, `stop --force`,
  `snapshot restore`, `start` – the guest resumes with RAM (tmpfs file) and disk contents of the snapshot.
* x2APIC (Alpine 6.12): "x2apic enabled" with 8, 64 and 256 vCPUs (direct kernel boot) and 256 vCPUs under
  OVMF; the virtio-blk MSI-X and the COM1 IOAPIC interrupt pinned to the CPU with APIC ID 255 arrive there;
  live snapshot round trips with 8, 64 and 256 vCPUs. The same on WHPX (Windows 11, Intel), there UEFI with 4 vCPUs.
  With `hardware.enlightenments` ("Using enlightened APIC (x2apic mode)"): 8 vCPUs on both, 256 on KVM.

Not tested yet: Windows guests, the GUI on Linux, AMD hosts, bare-metal (non-nested)
KVM, VMware SVGA/3D, USB/xHCI devices besides the tablet, shared folders, guest tools via the backdoor.

Requirements and differences:

* Read/write access to `/dev/kvm` (usually the `kvm` group) and Linux 4.11 or newer (split IRQ chip,
  immediate exit); `virtualcraft-cli host` names what is missing.
* Guest tools (open-vm-tools, `vc-agent`) call the VMware backdoor from user mode. KVM only lets that through
  with `options kvm enable_vmware_backdoor=1` (e.g. in `/etc/modprobe.d/kvm.conf`); without it, resolution
  and clipboard sync stay off. Kernel-mode users of the backdoor (the Linux VMware platform code, vmmouse)
  work either way.
* Not available on Linux yet: host audio (the guest's sound card plays into the void and records silence),
  bridged networking, USB passthrough and the host-shutdown handling. NAT, internal and host-only networks,
  disks, display, VNC, TPM, shared folders and snapshots are host independent.
* The KVM local APIC timer runs at 1 GHz; Linux guests learn this through the VMware timing leaf (with
  enlightenments: the Hyper-V APIC frequency MSR).
* Hyper-V enlightenments tested with the Alpine guest: Hyper-V detected, `hyperv_clocksource_tsc_page`,
  "Hyper-V clockevent" (stimer0, direct mode) on both vCPUs, IPI and TLB flush hypercalls, enlightened APIC, and a
  live snapshot round trip with the reference TSC clocksource and the timers continuing.

Building for Linux: `cargo build --release` on a Linux machine (the GUI also needs the usual X11/Wayland
development packages of eframe).

### Sandbox (`vc_vmm::sandbox`)

A guest that finds a bug in the device emulation can take over the process that emulates its devices. The sandbox
is about what that process can do then. It does not make such a bug less likely, and it is no protection against
bugs in the hypervisor or the kernel.

The program that `runtime::launch` starts becomes the **supervisor**. It keeps the user's rights and its PID is the
one in `runtime.json`, but it never sees guest memory, devices or disk contents (except the headers of VHDX files, to
find their parents). It works out from `vm.toml` which files belong to the VM and starts itself
once more as the **VM process** (`--sandbox-worker`), which gives up its rights before it opens a disk, a saved
state or anything else from the guest. If the VM process is killed the supervisor ends too, and the other way
round. The switch process of internal and host-only networks is confined in the same way.

```powershell
virtualcraft-cli set <vm> --sandbox auto|strict|off     # also in the GUI settings and in vm.update of the API
virtualcraft-cli info <vm>                              # running VM: "Sandbox: auto: token (...), files (...), ..."
```

| `sandbox` in vm.toml | |
|---|---|
| `auto` (default) | every layer the system offers; what is missing is named in the log and in `info` |
| `strict` | the VM does not start if a layer is missing, or if its control folder is on a file system without permissions (native backend only) |
| `off` | one process with all rights of the user, as before |

#### What the VM process needs

| Need | How it gets it |
|---|---|
| `vm.toml`, `boot/`, kernel, initrd, ISO, firmware images | read-only |
| `disks/`, `nvram/`, `snapshots/`, `.runtime/`, writable disks outside the bundle | read and write (snapshots rename disks) |
| parents of VHDX files, linked clones' bases | read-only; only if the child's linkage really matches the parent |
| shared folders | the folder, read-only if the share is |
| another CD, dropped files (chosen while the VM runs) | the supervisor checks `vm.toml` or the list of the drop again and hands over the open file |
| new shares | need a restart of the VM, as before |
| `snapshots.toml`, removing the disc of an unattended installation | the supervisor writes; it takes only new snapshots with files inside the bundle |
| installation-wide CA for the TPM's certificates | read-only, the supervisor creates it |
| key of the control channels | passed on through standard input; the VM process cannot reach the file with it |
| TPM passphrase or key (DPAPI, key store) | unlocked by the launcher, passed on through standard input |
| WHPX, `/dev/kvm` | directly |
| monitor, serial console, VNC, port forwards, NAT | sockets of its own |
| vsock endpoint | Windows: a pipe that names the process's own SID; Linux: bound before the restrictions |
| framebuffer shared with the GUI, sound (WASAPI), Direct3D 11, clipboard text of the guest tools (goes through the monitor) | directly |
| switch of a named network | the supervisor starts it |
| child processes, registry | none |
| Npcap, UsbDk/WinUSB | see "reduced" below |

#### Layers on Windows

| Layer | |
|---|---|
| `token` | Restricted token: administrators group deny-only, no privileges, low integrity. An access must also be allowed to *Everyone*, *Users*, *Authenticated Users*, the logon session or a random SID of this VM, so the user's profile and other processes are out of reach. (WHPX refuses a token without *Authenticated Users*.) |
| `files` | The supervisor opens the files of the table above. The VM process's imports of the file functions of kernel32 are redirected: Windows first, then the supervisor. Paths are checked on the opened, canonical file. |
| `processes` | Job with one process, no clipboard, desktop or global atoms; child processes are forbidden; ends with the supervisor |
| `mitigations` | no dynamic code (allowed with `accel3d`: graphics drivers generate code), no extension points, no DLLs from the network or with low integrity, strict handle checks, no custom fonts |

*Reduced*: with USB passthrough (`hardware.usb_xhci` or `[[usb]]`) or bridged networking, `auto` leaves out the
token, the file access and most mitigations, because those drivers could not be tested; the log and `info` say so.
`strict` tries them with everything. `auto` also falls back to this set, and then to no sandbox, if the VM process cannot
start or reach WHPX. AppContainer is not used: it cannot reach services on the host's loopback address
(10.0.2.2 of the NAT) without a system-wide exemption and needs a registered profile.

#### Layers on Linux

| Layer | |
|---|---|
| `privileges` | `no_new_privs`, all capabilities dropped |
| `files` | Landlock (kernel 5.13 or newer, enabled): the table above, `/etc`, `/dev/kvm` and a few files in `/proc` and `/sys`; nothing can be executed |
| `tcp` | Landlock ABI 4 (6.7): listens only on the ports of the VM, connects only with NAT or host-only networking. ABI 6 (6.12) also cuts off abstract Unix sockets and signals |
| `system calls` | seccomp allowlist for x86-64: no `execve`, no new processes, no `ptrace`, `bpf`, `io_uring`, namespaces or mounts, no executable memory, `ioctl` only for KVM and a few others |
| `memory` | no core dumps, not readable for other programs of the user (guest memory, TPM key) |

An unlisted system call does not end the VM: it fails with `ENOSYS` and is logged once
(`Sandbox: system call … not allowed`). glibc and Rust's standard library probe for new calls and fall back, so an
allowlist survives newer distributions better this way than by killing the process.

#### What remains possible

A hijacked VM process can still

* read, change and destroy its own VM: disks, frozen snapshot layers, UEFI variables, TPM state, writable shares;
* use the network as the user with NAT: the internet, the LAN and services on the host's loopback address. The
  monitors and consoles of other running VMs are among them, but ask for a [key](#control-channels-vc_corecontrol) it
  does not have; a VNC server without a password asks for nothing. Windows restricts no network access at all, whatever
  the VM's network mode; Linux only restricts TCP, not UDP;
* read what every account of the computer may read (Windows; this usually includes files on data drives with
  default permissions), or `/etc` as the user (Linux);
* read the private key of the CA for TPM certificates, if the VM has a TPM;
* use up memory, CPU time and disk space, play sound and, on Windows, open the microphone;
* attack the kernel, WHPX/KVM, and with `accel3d` the graphics driver.

On Linux a disk directly in the bundle's folder (instead of `disks/`) makes the whole folder writable, `vm.toml`
included, which decides what the next start may access, and `.control/` as well. The log warns about it.
`.runtime/runtime.json` is always writable on Linux, but clients only look there if `.control/runtime.json` is
missing, and the supervisor removes both when it ends.

#### If something does not work

1. `virtualcraft-cli info <vm>` while it runs, or the line `Sandbox:` in `virtualcraft-cli log <vm>`, shows the layers and why one is missing.
2. Look for `Sandbox: system call` or access errors with "(the sandbox gives the VM process only the files of this VM)".
3. Try `--sandbox off`. If that helps, the sandbox is the reason, and the log lines are what a bug report needs.

`cargo test -p virtualcraft-vmm --test sandbox` proves the restrictions: the VM process tries to read, list and write
outside, to change `vm.toml` or the control file, to read the key of another VM, to start a program and to open another process; all of it must fail with the sandbox and work
without it. The guest test `sandbox` covers the features that need the host.

### Control channels (`vc_core::control`)

A running VM listens on three TCP ports of `127.0.0.1`: the monitor, the session (the same protocol, for the display
window) and the serial console. Every program of every user can connect to them, and so can guests: the NAT maps
its gateway 10.0.2.2 to the host's loopback address. The monitor can do a lot, for example write screenshots to host
files and insert host files as media, and the serial console may be a root shell. So both ends have to prove that they know
the **control key**, 256 random bits made for each start.

Protected against: programs of other users, guests, and hijacked VM processes of other VMs. Not protected against:
programs of the user who started the VM, who could read and change the VM's files anyway, and administrators.

#### Handshake

One JSON object per line, at most 512 bytes; the whole handshake has 5 seconds.

```
server: {"VirtualCraft-Auth":1,"nonce":<S>,"note":"..."}
client: {"nonce":<C>,"proof":HMAC-SHA256(key, "client", channel, port, S, C)}
server: {"proof":HMAC-SHA256(key, "server", channel, port, S, C)}      or {"error":"not authenticated"}
```

After that the connection carries the plain protocol of the channel. The key never crosses the connection, because
the port may belong to another program by now. The nonces make a recorded handshake useless; role, channel and port in the proof
keep it from being used in the other direction or on another channel. Nothing about the VM is sent before. At most
64 connections per channel may be in the handshake; the oldest makes room for a new one, and a client that
was displaced tries again. The first ten refusals per channel are in the log.

#### Where the key is

| | |
|---|---|
| to the VM process | first line of standard input, before the TPM key. Without it the process does not start; there is no mode without authentication |
| to a process with administrator rights (Hyper-V backend) | such a start has no standard input: `.control/start.key`, which the process deletes when it has read it. The file is as private as the next one, and only its existence is on the command line |
| to the clients | `.control/runtime.json` |

`.control/` is made anew at each start and removed at the end. The folder and its files get their permissions when they
are created: 0700 and 0600 on Linux; user, SYSTEM and administrators without inheritance on Windows. That matters because
bundles often lie on data drives that every account may read, and with them the confined processes of other VMs. File systems
without permissions (exFAT, FAT, `/mnt/c` in WSL, network drives of some kinds) are detected: the VM is not kept from
starting with `sandbox = auto` or `off`, and `virtualcraft-cli log <vm>` has a line `Control: other accounts may be able to read ...`.
With `sandbox = strict` the native backend refuses to start (naming the reason and the folder), leaving no `.control` folder
and no process: move the VM to a drive with permissions, or use `auto`. (The Hyper-V backend has no sandbox and ignores
`strict`.) (On `/mnt/c` a VM with the sandbox does not start anyway, because it is refused access to its own files there.)

Packages, clones and snapshots do not contain `.control/`, and an imported package cannot bring one. The key is
not in logs, error messages, environment variables or command lines.

`.runtime/runtime.json` has process ID and ports without the key, for older versions.

| Client | VM | |
|---|---|---|
| new | started by an older version | works as before, without authentication, until the VM is started again |
| older | new | sees that the VM runs and does not start it twice; its state is unknown, commands fail and show the greeting with its note |
| new | new, but the control file is missing, damaged or not readable | refused. The state is unknown, and the process is not ended by its number either |

#### Serial console for other programs

`virtualcraft-cli console <vm>` and the GUI authenticate. PuTTY, telnet or a script cannot; for them the
console of a VM can be opened:

```powershell
virtualcraft-cli set <vm> --serial-open true     # serial_open in vm.toml; also in the GUI settings; from the next start
virtualcraft-cli info <vm>                       # Console: 127.0.0.1:<port> (open to every program)
```

PuTTY: connection type *Raw*, or `telnet 127.0.0.1 <port>`. Then every program on the computer and the guests of other VMs
with NAT can use the console as well, so the guest should ask for a password there. The monitor and the session
always stay closed.

#### What remains possible

* **Guests with NAT** are refused connections to the monitor, session, console and VNC ports of their own VM. Everything else
  on the host's loopback address stays reachable through 10.0.2.2, which is a feature. The ports of other VMs are
  part of that: a guest can find them and see that a VirtualCraft VM is there, but no more.
* **VNC** has its own protocol. *Without a password*, every local program and the guests of other VMs with NAT can see and control
  the VM, also if it only listens on `127.0.0.1` (other loopback addresses such as `::1` are not reachable for guests). Set a
  password if other users or untrusted guests are around. VirtualCraft warns about it in the settings, in `set`, `info`, the
  API's `notes` and the start of the VM process log, but does not stop the start. On an address other than loopback, VNC
  without a password is refused everywhere: `set`, the API, the GUI, a start with a hand-edited `vm.toml` and the VM process
  itself (an IPv4-mapped IPv6 address such as `::ffff:127.0.0.1` counts as not loopback and needs a password too).
* **Every local program** can take connections up faster than the VM process handles them and so slow down or lock out
  clients.
* **VM processes without the token layer** (`sandbox = "off"`, or *reduced* on Windows) have the rights of the user and can read the
  keys of other VMs once they are hijacked. The same goes for a share that contains other bundles, on file systems
  without permissions and on Linux; on Windows the supervisor never opens a `.control` folder.
* **The switch** of internal and host-only networks uses UDP ports on the loopback address without a key.
* A VM that one user started is *unknown* to others who share its folder; they can neither control nor start it.

`cargo test -p vc-core control` tests the handshake, the guest test `control` real VMs from the host and from a guest.

### Hyper-V backend (deprecated, GPU partitioning only)

> **Deprecated.** VirtualCraft targets WHPX (Windows) and KVM (Linux). Secure Boot and TPM 2.0 run on the
> native VMM; the Hyper-V backend is only kept for GPU partitioning, which WHPX cannot offer, and will be
> removed. It refuses VMs without GPU-P: set such VMs to `backend = "auto"` (the guest then sees new hardware,
> and Hyper-V's TPM state is not carried over – keep the BitLocker recovery key at hand).

With `--gpu partition` (`gpu = "partition"`, backend `auto`) a bundle runs as a generation 2 Hyper-V VM:

* **GPU-P** – a share of the host GPU for the guest (`Get-VMHostPartitionableGpu` must list the GPU). For
  Windows guests, VirtualCraft copies the host graphics driver into the guest before each start if needed
  (`System32\HostDriverStore`), also after driver updates. The package the host's running kernel driver comes
  from is the authoritative one – a guest with the user-mode driver of an older package reports code 43.
* Windows guests also get Hyper-V's Secure Boot and virtual TPM.

VirtualCraft creates the Hyper-V VM on first start (configuration in the bundle under `.runtime\hyperv`, note
`virtualcraft-id:<ID>`) and reconciles it with `vm.toml` on every start: CPUs, RAM, disks, ISO, network
(“Default Switch”), boot order, COM1 and GPU partition. While the VM runs, a
`virtualcraft-vmm --hyperv` process translates the VirtualCraft monitor protocol to Hyper-V WMI: status, pause,
shutdown via the integration service, preview via Hyper-V thumbnails, keyboard (scancodes) and absolute mouse
via the synthetic devices, serial console via a named pipe. The GUI and CLI therefore work unchanged.

Hyper-V needs administrator rights: without further setup, Windows asks via UAC when the VM starts.
`virtualcraft-cli hyperv-setup` (or *File → Set up Hyper-V*) adds the account to the
“Hyper-V Administrators” group once; after the next sign-in, VMs start without a prompt.

Tested so far with Intel Iris Xe on Windows 11 (build 26300): VM creation, driver transfer, boot from a
VirtualCraft VHDX, preview, keyboard, shutdown; in a Windows 11 guest the GPU partition works
(“Intel Iris Xe Graphics”, status OK).

## Formats

### VM bundle (`Name.vcvm/`)

A folder is a complete, portable VM:

```
Name.vcvm/
├── vm.toml        configuration (paths relative to the bundle)
├── disks/         disk images (VHDX, RAW, …)
├── boot/          kernel/initrd for direct boot
├── nvram/         UEFI variables (efivars.fd), TPM state (tpm2.json; tpm-key.json if encrypted)
├── snapshots/     machine state of live snapshots (`<id>.vmstate`)
├── snapshots.toml snapshot tree (only if the VM has snapshots)
├── .runtime/      runtime data (runtime.json without the key, logs) – never packed
└── .control/      while the VM runs: runtime.json with the control key, only for the user – never packed
```

A bundle can be copied to a USB stick and added there via *File → Open VM bundle* or
`virtualcraft-cli add <folder>`.

### Snapshots

A snapshot saves all writable disks, the UEFI variables and the TPM state (GUI tab *Snapshots* or
`virtualcraft-cli snapshot`). Each disk's current file is frozen as `disks/<name>.<id>.vhdx`, and
the VM continues on a new differencing VHDX under the original name, so `vm.toml` never changes:

```
disks/disk0.1a2b3c4d.vhdx   snapshot "Clean install" (the former disk)
disks/disk0.5e6f7a8b.vhdx   snapshot "Updated" – changes since "Clean install"
disks/disk0.vhdx            current state – changes since "Updated"
```

Snapshots form a tree: restoring an older one and taking a new snapshot starts a branch. Deleting
a snapshot merges its data into everything that builds on it, so no other state changes. The
differencing disks are regular Windows VHDX files (parent locator with relative path), which the
native backend and Hyper-V open directly. Snapshots need VHDX
disks inside the bundle.

Snapshots of a **running** VM (native backend) are live: the VM pauses for about a second per GiB of used
memory, its complete machine state goes into `snapshots/<id>.vmstate` (under the name `<id>.vmstate.tmp` until it is
complete), the disks are frozen as above and the VM continues. Restoring such a snapshot (VM powered off) makes the next start resume exactly there
instead of booting – applications, open files and the guest's monotonic clock continue from that moment (the wall
clock is set by the guest tools, see [Guest clock](#guest-clock-after-a-restore-or-a-pause)); network
connections to the outside are gone. The state only fits the hardware it was taken with: after changing
CPUs, memory or devices the VM boots normally. Restore and delete need the VM powered off.

### Package (`*.vcraft`)

A tar archive, optionally gzip-compressed:

```
virtualcraft-package.toml   manifest (format, version, VM name/ID, file list, size) – always first
<Name>.vcvm/vm.toml
<Name>.vcvm/disks/…, boot/…, nvram/…
checksums.sha256            SHA-256 of all files – always last, verified on import
```

Disks, kernel and initrd located outside the bundle are embedded when packing. A package
therefore always contains everything needed. On import, paths are checked for safety (no `..`),
checksums are verified, and a new ID is generated if the VM ID already exists.

On Windows the GUI opens `.vcraft` files on double-click: it registers itself for the current user on
start unless another program handles the extension (`virtualcraft-cli associate [--remove]` to set or
remove it explicitly). Opening a package of a VM that is already in the library just selects it.

### qcow2 import (`vc_disk::qcow2`)

qcow2 is **only an import format**: VMs never run from it. `virtualcraft-cli disk import-qcow2 <file> <out> [--raw]`
(and the cloud-image path below) reads qcow2 v2/v3 and writes a sparse dynamic VHDX or a RAW file; zero and
unallocated clusters stay unallocated. The file is treated as untrusted: every offset, table and size is checked
against the file length and fixed limits (cluster size 512 B–2 MiB, L1 table ≤ 64 MiB, virtual size ≤ 64 TiB),
decompression is capped to one cluster, and malformed input gives an error, never a panic. Refused with a clear
message: a **backing file** or **external data file** (following them could pull other files of the host into
the disk – flatten with `qemu-img convert` first), **encryption**, extended L2 entries, an image marked corrupt
and unknown incompatible feature bits. Compressed clusters (zlib/deflate) are supported; **zstd** clusters are
reported as unsupported (no zstd crate in the tree). Internal snapshots are ignored (the active state is read).

### Image lists (`vc_core::imagelist`)

Which ISOs and cloud images are offered for download is in **image lists**. VirtualCraft's own list is a file in a
repository of its own, <https://github.com/yJulian/virtualcraft-images> (`images.toml`), so that a new release of a
distribution needs no new VirtualCraft. More lists can be added: *File → Image lists …* or

```sh
virtualcraft-cli images lists                              # numbers, content, problems
virtualcraft-cli images add https://example.org/images.toml   # or the full path of a file
virtualcraft-cli images disable 1                          # 1 is VirtualCraft's own list
virtualcraft-cli images update                             # now; otherwise once a day when needed
virtualcraft-cli images check my-images.toml --online      # for authors: format, checksums, images
```

Lists are fetched when the wizard, the cloud image dialog, `iso` or `cloud` needs them and the last copy is older than a
day (after a failure not again for an hour); VirtualCraft does not ask for them in the background otherwise. Copies are
in `<library>/ImageLists/`. A list that cannot be fetched or read never replaces the last good one. `crates/vc-core/images.toml`
is built into the program and serves until a list with the same or a newer date in `updated` was fetched; take over the
current list there before a release.

```toml
format = 1                       # a higher number: needs a newer VirtualCraft
name = "My images"
updated = "2026-12-24"

[[iso]]                          # or [[cloud]]: qcow2 image with cloud-init (.qcow2, .img)
id = "alpine"                    # a-z, 0-9, "-" and "."; for the command line
name = "Alpine Linux"
version = "3.25.0"
kind = "linux"                   # or "bsd"; may be left out
url = "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/"   # folder, ends with "/"
file = "alpine-standard-3.25.0-x86_64.iso"   # one "*" stands for the newest that fits in the checksum file
size = 396_361_728               # shown before the download, roughly
checksums = "alpine-standard-3.25.0-x86_64.iso.sha256"   # file in the folder, or a full https:// address
# sha256 = "…"                   # instead of checksums, for a fixed file
```

An entry that is no good (or that an older VirtualCraft does not know) is left out and named in `images lists`; the others
are used. If two lists have the same ID, the first list keeps it and the other image is called `id@<number of the list>`.

**Trust.** A list says where images come from and which checksum counts: whoever writes it decides what is
downloaded. Lists and checksum files are only loaded over HTTPS; there is no signature on them. File names
from lists and checksum files may not be paths, devices or streams, only `.iso`, `.qcow2` and `.img` are downloaded, and the
ISOs of added lists have a folder of their own (`ISOs/list-<hash>/`), so that they cannot pass for those of another list.

### Cloud images (`vc_core::cloudimg`)

`virtualcraft-cli cloud list|download <id>|create <name> --image <id|file> …` and *File → New VM from cloud
image …* in the GUI. The image lists (see above; Ubuntu 24.04, Debian 13, Fedora 45) point at the
distributions' own HTTPS servers; each image is verified against the SHA-256/512 checksum file the distribution
publishes next to it (over the same TLS connection, no GPG check) before it is used. The file is cached in
`<library>/CloudImages/` under a name that contains the start of the hash, so a changed upstream image is fetched
again and a cached file is never trusted by name. Downloads resume (`.part`) and can be cancelled.

Creating the VM imports the image to `disks/disk0.vhdx`, grows it to the requested size (cloud-init's
`growpart`/`resize_rootfs` enlarge the root file system at the first boot) and attaches a NoCloud seed disc
(`cloud/cidata.iso`, volume `CIDATA`) with user-data (host name, user with sudo, SSH keys, password **hash**
`$6$…` – the plain password is never stored –, locale, time zone) and meta-data (`instance-id` = the VM's ID).
`cloud/cloud-init.json` keeps the same settings (hash only) so clones can get their own seed. Cloud images have
no desktop: by default the VM is headless with the serial console (`virtualcraft-cli console`) and an optional
SSH port forward (`--ssh-port`).

### Templates and linked clones (`vc_core::template`)

*Make template* (`virtualcraft-cli template mark <vm>`) freezes a stopped VM with VHDX disks inside its bundle
and no snapshots: it cannot be started, `VmBundle::save` rejects every change except name, description, group
and tags, and its disk files are made read-only. `template.json` in the template records the VHDX identity
(data-write GUID) of every base disk and the linked clones built on it.

A **linked clone** (`template clone <template> <name>`, *Clone …* on a template; `clone --linked` of a template
does the same) has differencing VHDX disks whose parent is the template's disk (absolute locator path, VHDX
parent linkage GUID), so it is created instantly. It gets its own VM ID (the native backend derives the MAC
address from it), fresh UEFI variables and a fresh TPM – the template's `nvram/` is never copied – and, for a
template made from a cloud image, its own seed disc (new instance ID and host name; user, keys and password
hash carry over). `vm.toml` of the clone has `[linked_base]` (template ID, name, folder). Port forwards are
copied as they are: give simultaneously running clones different host ports. The guest's `/etc/machine-id` is
part of the disk; run `cloud-init clean --machine-id` in the guest before marking a template.

Protection of the base: while live clones exist, the template cannot be turned back (`template unmark`),
removed or deleted – `remove` and the GUI list the clones and refuse –; a clone that was deleted by hand no
longer counts. Starting a clone checks its chain first and reports a **missing** base (“was the template
moved or deleted?”) or a **changed** one (VHDX parent linkage no longer matches) with the template's name and
path. `template full <vm>` (*Make independent …*) copies the shared data into the clone's own files (snapshots
of the clone stay valid) and releases the template. Packing a linked clone flattens its disks into the package
(the clone stays as it is); a linked clone *with snapshots* is refused with a hint to make it independent first.
Unpacking a package of a template with a new identity yields a normal VM.

Fail-closed bookkeeping: `template.json` is changed under a lock file (`template.lock`), a new clone is recorded
before it is usable (a crash leaves a record too many, never one too few), and the removal guard lives in
`Library::remove` / `Library::remove_vm`, which the CLI, GUI and API (`ops::remove_vm`) all use; `vm.update` of a template accepts labels only, `vm.start` and snapshots return an error. A clone counts as gone only when
that is certain (its parent folder is readable, not empty, and the bundle folder is missing, or the bundle opens and is another
VM or no longer linked). A clone on an unplugged drive or offline share, or with a damaged `vm.toml`, is
*unreachable* and keeps blocking; `template clones` marks it, and `template forget-clone <template> <id>` is the
deliberate way to drop its record. A missing or damaged `template.json` is an error (nothing is deleted); `template
rescan` rebuilds it from the disks and the clones registered in the library. A clone moved to another place is found
through the library (it is registered there) and updates its record when it is started; one that was moved
and never opened from the library cannot be known. Snapshots, disk tools, TPM conversion and every start refuse on a
template; `start_noted` checks this before the automatic snapshot. Imported copies of a cloud-init VM (new ID, new
MAC) get a new seed instance ID, as clones do, so the guest configures its network again.
Cloud images: Alpine's `cloudinit` image (tiny-cloud) does not apply this seed (user, keys, disk growth), so it
is not in the list.


### Encrypted TPM state

The TPM state holds what the guest entrusts to its TPM: the hierarchy seeds, persistent keys, NV indices
and authorization values. With the seeds, everything a guest ever sealed (BitLocker's volume key, for
example) can be opened. By default the state is plain JSON, so whoever copies a bundle has it all. It can be
encrypted per VM, in the GUI under *Settings > TPM* or with

```sh
virtualcraft-cli tpm encrypt Win11        # asks for a passphrase; this user account then opens it too
virtualcraft-cli tpm status Win11
virtualcraft-cli tpm forget|remember Win11 # ask at every start | let this account open it (again)
virtualcraft-cli tpm passphrase Win11     # new passphrase
virtualcraft-cli tpm decrypt Win11        # back to a plain file
```

Nothing is encrypted without being asked for, except in the wizard for Windows 11 (see below): old VMs keep plain states until then.
Encryption includes the machine states of live snapshots, which hold the guest's memory; `tpm status` lists what is still plain.

**New VMs.** Encryption is preselected where the guest is known to put keys there: the wizard's Windows 11
template (with a TPM on the native backend) has *Encrypt the TPM* on, with a passphrase, a repeat and the choice
to let this user account open it too (as in *Settings > TPM*); it can be switched off. For other systems with a
TPM the option is there but off. The state is encrypted while the VM is made, before the library knows it and
long before the guest first starts: `encrypt` writes a new state for a VM that has none, so no plain state is ever on
disk, and the first start finds an encrypted one. If anything fails, the VM is removed again with what it
stored in the user account (`tpmkey::discard_os_entries`); where that store is missing, the passphrase alone
does. Clones, templates and cloud images are unchanged (a clone gets a new, plain TPM).

The system only knows "Windows" (`OsType`, no versions), so outside the wizard "Windows with a TPM" is the Windows 11 case:

```sh
virtualcraft-cli create Win11 --os windows --iso Win11.iso --tpm-encrypt     # passphrase asked for on the terminal
virtualcraft-cli create Win11 --os windows --tpm-encrypt --tpm-passphrase-stdin < passphrase.txt
```

`--tpm-no-account` leaves out the user account (every start asks), `--no-tpm-encrypt` skips the question below.
Without `--tpm-encrypt`, a Windows VM on a terminal asks "Encrypt it? [Y/n]" (and then for the passphrase);
without a terminal, as in scripts, nothing is asked, the VM is made as before and a note says how to encrypt it.
Passphrases are never taken from arguments. The local API takes no passphrases: `vm.create` makes a Windows VM
with a plain state and returns that note. The start right after creating needs no passphrase while this user
account opens the state; otherwise the app asks as usual (`start --passphrase-stdin` for scripts).

**Where TPM secrets are**

| Place | Content | With encryption on |
|---|---|---|
| `nvram/tpm2.json` | persistent state | encrypted |
| `nvram/tpm2.tmp` | the same while it is written; may stay after a crash | encrypted; older plain leftovers are deleted when encryption is turned on |
| `nvram/tpm2.<id>.json` | copies of the snapshots | encrypted, existing ones are converted too |
| `snapshots/<id>.vmstate` | guest RAM, with all keys the guest uses at that moment, processors, devices, volatile TPM state | encrypted, existing ones are converted too; only the CPU model and features stay readable |
| `snapshots/<id>.vmstate.tmp` | the same while it is written; may stay after a crash | encrypted; leftovers are deleted by the next live snapshot or conversion |
| `.vcraft` package | copies of all of the above (also in the temporary `.*.importing-*` folder) | as in the bundle |
| Clones | nothing: a clone gets a new TPM (not encrypted at first) | – |
| `nvram/tpm-key.json` | the wrapped data key | only useful with the passphrase or the user account |
| `tpm-ca.json` in the library directory | private key of the installation's CA for EK certificates | not encrypted; it is in no bundle and opens no TPM, but can certify fake ones |

**Design** (`vc_tpm::seal`, `vc_core::tpmkey`). Each VM has a random 256-bit data key. A state is one
XChaCha20-Poly1305 box with a new random 192-bit nonce per write; the VM ID, the key ID, the format version
and the purpose (state file or snapshot section) are authenticated. The data key lies in
`nvram/tpm-key.json`, wrapped by its protectors, with the same cipher and authenticated data:

* a **passphrase** through Argon2id (64 MiB, 3 passes, 4 lanes: RFC 9106's second recommendation). It is
  mandatory when encrypting: it is the recovery when the user account's store is gone, and opens the VM on
  other computers;
* optionally the **user account**: Windows DPAPI in user scope, on Linux a random key in the Secret
  Service (through `secret-tool` from libsecret; without it only the passphrase works). Starts then do not
  ask. In portable mode this is off by default.

The launcher (GUI or CLI) unwraps the key, checks that it opens the state, and writes it to the VM process
through a pipe on standard input; neither the key nor a passphrase is ever in arguments, the environment or
a log. `--passphrase-stdin` serves scripts. Keys, passphrases and serialized states are wiped from memory
after use where our code owns the buffer (text fields and the terminal keep copies we cannot reach).

**A state is never given up.** Files are written next to the old one, flushed, read back and compared, then
renamed over it. A conversion marks the key file; after an interruption the VM does not start until
`encrypt` or `decrypt` has run again, and both accept the mix. A lock in `.runtime/` keeps conversions and
the VM process apart. If a state is missing, damaged, from another VM or cannot be decrypted, or if the key file is
missing, the start is refused; a new TPM is only created for a VM that never had an encrypted one. After decrypting, a VM with live
snapshots keeps `tpm-key.json` with the bare key, because their TPM section, a box of its own, still needs it.

#### Machine states of encrypted VMs

A guest with BitLocker unlocked has its volume key in memory, so the state of a live snapshot would undo the encryption
of the TPM. Whenever the TPM state is encrypted, so is every machine state the VM process writes: live snapshots by hand,
the automatic ones and "save on host shutdown". (With the TPM turned off in the settings the VM starts without the key,
and its snapshots are plain.)

**Format** (`vc_tpm::statefile`):

```
"VCRAFT-VMSTATE\0\0" version:u32 = 2   (1: plain)
salt:[32] key_id:[16] vm:[16] snapshot:[16]
info_len:u32 info                      JSON: CPU model and features, for the check whether this host can continue it
chunk*                                 up to 1 MiB of a version 1 file, encrypted, + 16 bytes tag
```

* Each file has its own key: HMAC-SHA256 with the VM's data key over a label and the whole header. The random salt makes
  it unique, so nonces can simply count; the header, with the IDs of VM, key and snapshot, is authenticated by it.
* Each chunk is a ChaCha20-Poly1305 box. The nonce is its index and a mark for the last one: moved, repeated, missing or
  foreign chunks do not open, nor does a file that was cut off, wherever.
* Section lengths that are only known after the memory was written follow as patches in the last chunk: rewriting a chunk
  would use its nonce twice.
* Batches of 8 MiB are encrypted by eight threads and written while the next part of the memory is copied, and read ahead in the
  same way; a few such buffers are all that is held in memory. ChaCha20-Poly1305 is the cipher that was there already; it uses AVX2.

**Restoring.** The whole file is checked before the VM process starts, and each chunk again before anything of it is
used. If the state is damaged, of another VM or snapshot, or was encrypted with another key, the start fails with the
reason and nothing changes: neither the TPM state nor the snapshot, nor that it is the next to resume. (VMs without
encryption still boot from their disks if a state is unusable.) `snapshot restore` looks at the readable part
before it gives up the current state.

**A plain state in place of an encrypted one** would be worse than a lost secret: with the memory and the PCR values of
its choice in it, the guest could have the TPM unseal anything. `snapshots.toml` could say which states are
encrypted, but whoever can replace the state can change that too. Instead `tpm-key.json` has a version 2, which means
"all machine states are encrypted", and is authenticated with every wrapped key: turned back to 1, the key does not
open. Plain states of such a VM are refused. VMs encrypted by an older VirtualCraft have version 1: their plain
snapshots still restore, `tpm status`, `info` and the GUI name them, and running `tpm encrypt` again converts them and moves
to version 2 (which older versions of VirtualCraft do not open). It takes the plain states it finds as they are, so only run
it if you know where they come from.

**Converting.** `tpm encrypt` and `tpm decrypt` convert the states of all live snapshots, one after the other: the new
file is written beside the old one, flushed, read back and compared, then renamed over it. Free space for the largest one is
checked first, and `decrypt` checks all states before it changes anything. An interruption is handled as with the TPM states.
Passphrase changes, `remember` and `forget` do not touch them, because the data key stays. State files that belong to no
snapshot are reported, not converted.

**Costs** (VM with 2 GiB of random data in its memory, release builds):

| | pause for the snapshot | start from it |
|---|---|---|
| Windows (i7-1360P), plain, before this and now | 1.4–1.9 s | 1.1–1.6 s |
| Windows, encrypted | 2.0–2.4 s | 2.7–3.5 s |
| WSL (ext4, same computer), plain, before this and now | 1.0–1.9 s | 1.2–1.4 s |
| WSL, encrypted | 1.6–2.2 s | 2.6–3.0 s |

Ten rounds each with the files in the host's cache; the start includes the check beforehand. `tpm encrypt` took 3–5 s
for one such state.

**Moving**. Snapshots, restore, packages and copied bundles work unchanged and need the passphrase on the
other side (`tpm remember` then binds the VM to the account there). Import as a copy gives the VM a new ID; `tpm_key_vm` in `vm.toml` remembers the
one the state is bound to. A state that only a user account could open is not packed.

**Threat model.** Protected: the TPM's secrets in a bundle, package, backup, stick or disk that someone
else gets hold of, as far as the passphrase withstands guessing. Whoever changes the encrypted state or
swaps it between VMs is noticed. *Not* protected:

* against programs running as the same user (they can ask DPAPI or the keyring, read the VM process or its
  pipe, or log the passphrase) and against administrators;
* the memory of a running VM: the host may write it to its page file or swap, and does write it to its hibernation file
  or a crash dump;
* the rest of the bundle: disks (with the guest's own page file), frozen snapshot layers, UEFI variables and `vm.toml` stay
  plain, and so do the logs in `.runtime/`;
* what was there before: older packages, backups and plain copies, also the plain states a conversion replaced: deleted
  files stay on the disk until it overwrites them, on an SSD out of anybody's control;
* against a hijacked VM process: it has the key while the VM runs;
* old copies after a new passphrase: the data key stays the same, so an old copy of `tpm-key.json` still opens
  with the old passphrase (decrypt and encrypt again for a new key, without live snapshots);
* replay: an older encrypted state of the same VM is valid (that is what snapshots do), and whoever can
  write to the bundle can choose which snapshot resumes, combine it with another disk or TPM state of the VM, bring back
  a version 1 key file they have a copy of, or replace or delete its TPM altogether.

### Library / portable mode

The VM list lives in `%APPDATA%\VirtualCraft\library.toml`. New VMs end up in
`%USERPROFILE%\VirtualCraft\VMs`. If a file `virtualcraft.portable` sits next to the programs, everything is
stored there (`library.toml`, `VMs\`), to carry around on a USB stick. Alternatively:
the environment variable `VIRTUALCRAFT_HOME`.

## Headless service

VMs that run without anybody signed in: they start with the host, are shut down cleanly with it, and stay manageable
through the [local API](api.md). `virtualcraft-cli service ...` does all of it:

| Command | What it does |
|---|---|
| `service run` | what the service manager starts: serves the local API, starts the autostart VMs of its library, and on stop applies each VM's “when the host stops” policy. `--console` runs it in the foreground (Ctrl+C or SIGTERM stops it), for tests. `--shutdown-timeout <s>` (default 240) bounds the wait for the VMs |
| `service install [--print] [--now] [--account <DOMAIN\user>] [--name <n>]` | registers a systemd **user** unit (Linux) or a Windows service. `--print` only shows what would be registered and changes nothing |
| `service uninstall [--print]` | removes the registration; a running service is not stopped (that would shut the VMs down) |
| `service status` | state in the service manager, and what the service did with each VM (started, already running, skipped with the reason, failed; after a stop: stopped / still running) |

### What the service does

* **Start**: the API is up first, then the VMs with “Start when I sign in” (`startup.autostart`) are started in the usual
  order (`startup.order`, then name) with their `startup.delay_secs`. The plan is the code of the sign-in entry
  (`virtualcraft-cli autostart`): both use `service/startplan.rs`. A VM that fails does not keep the others from
  starting; one that already runs is left alone.
* **Stop** (`systemctl --user stop`, `sc.exe stop`, Ctrl+C, SIGTERM) and **host shutdown**: the policy `startup.on_host_shutdown`
  of the running VMs is applied at the same time for all of them, inside the VM process (monitor command
  `vc-host-shutdown`, the code that serves a Windows sign-out): `save` takes a live snapshot the next start resumes,
  `shutdown` presses the ACPI power button and waits for the guest (the VM process powers a stuck guest off after 90 s),
  `nothing` leaves the VM alone. On a host shutdown *all* running VMs of the library are treated; after a plain stop
  only the autostart VMs (those the service looks after), so a VM started in the GUI keeps running. The wait is bounded
  (240 s); VMs still running then are reported in `service status` and not killed from here. Then the API stops.
* **Progress for the service manager**: systemd gets `READY=1`, `STOPPING=1` and `EXTEND_TIMEOUT_USEC` every second
  while the VMs shut down (written by hand to `$NOTIFY_SOCKET`, no libsystemd); the Windows service reports
  `START_PENDING`/`STOP_PENDING` with checkpoints and wait hints and accepts `PRESHUTDOWN` (timeout 300 s, set at install).
* **No network port**: the API is a Unix socket or a named pipe of the user; VMs are separate processes as always.

### Several starters, one VM

The service, the sign-in entry, the GUI, the CLI and the API may all start the same VM. `runtime::launch` holds a per-VM
lock (`.runtime/start.lock`, an OS file lock that vanishes with the process) from the check “is it running?” until the VM
process answers; the second starter finds it running. So a VM is never started twice. Further rules:

* **One service per library**: `service.lock` in the library directory is held by the service; a second `service run` on
  the same library (also with another `--endpoint`) refuses to start. `service.json` there holds what `service status` shows.
* **Sign-in entry and service**: `virtualcraft-cli autostart` does nothing while a service holds the library (and says so).
* **GUI on the same library**: no conflict; states are read from disk and from the VM processes.
* A long-running launcher is the parent of the VM processes it starts, so `runtime::launch` now collects their exit status
  (a reaper thread per VM); otherwise an ended VM stays a zombie that `process_alive` reports as alive.

### Encrypted TPM state

Nobody can type a passphrase at boot. A VM whose encrypted TPM state only a passphrase opens (no account protector, see
[Encrypted TPM state](#encrypted-tpm-state)) is **skipped** with a log entry and a line in `service status`; it is never
started, certainly not with a fresh TPM, which would lose the guest's keys. Let the service account open the state
(`virtualcraft-cli tpm remember <vm>` as that account) or start the VM by hand. If the account's store cannot open it
(e.g. a locked keyring), the start fails with `tpmkey`'s error, again without creating a TPM.

### Linux: systemd user unit

`service install` writes `~/.config/systemd/user/virtualcraft.service` (`--print` shows it), then runs
`systemctl --user daemon-reload` and `enable`. It does **not** enable lingering: without it the user manager, and so the
service, only exists while somebody is logged in. For a start at boot run once, as the user, `loginctl enable-linger $USER`
(`service status` shows it). A *user* unit, because the service needs the user's library, keyring and `/dev/kvm` access and
no root rights.

`Type=notify`, `NotifyAccess=main`; `KillMode=process` with `KillSignal=SIGTERM`: systemd signals only the service, which
shuts the VM processes down itself. (When the whole user manager goes down systemd's cgroup cleanup still ends what is left,
after the service had its SIGTERM. It does that at the latest after the `TimeoutStopSec` of `user@.service`, 120 s by
default, which can be shorter than the budget of the service.) `TimeoutStopSec=300` (above the 240 s budget; the service extends it);
`Restart=on-failure` (VMs keep running if only the service dies, the new one finds them). Hardening is limited to what cannot
break `/dev/kvm`, the library or the network: `NoNewPrivileges`, `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`,
`SystemCallArchitectures=native`, `UMask=0077`. Left out on purpose: `PrivateDevices`/`DeviceAllow` (`/dev/kvm`),
`ProtectHome`/`ProtectSystem` (library under `$HOME`), `PrivateNetwork`, `RestrictAddressFamilies`,
`RestrictNamespaces`/`PrivateUsers` (the VM process may build a sandbox). With `NoNewPrivileges` a setuid helper would not
gain rights. A host shutdown is told from a plain stop by `systemctl is-system-running` saying `stopping`.

### Windows: the service and its account

`service install` (elevated prompt) registers `VirtualCraft` with the service control manager: automatic start,
`PRESHUTDOWN` accepted (300 s), restart 10 s after a crash. It runs `"<path>\virtualcraft-cli.exe" [--home "<dir>"] service run`;
its output goes to `service.log` in the library directory.

**Decision: the service runs as the user's own account (password handed to the SCM) – not as `LocalSystem`, not as a virtual
account, not as a per-user service.**

| Option | Library | DPAPI TPM keys | WHPX | API pipe | Verdict |
|---|---|---|---|---|---|
| `LocalSystem` | another profile | cannot open the user's keys | works | `vc-api` refuses to serve elevated (SYSTEM is); allowing it would give SYSTEM rights to every program of the user | rejected |
| Virtual account `NT SERVICE\VirtualCraft` | its own empty profile | cannot unwrap the user's DPAPI keys | works | the pipe is named after, and admits only, the service's SID: the user's GUI and CLI cannot reach it | rejected |
| Per-user service | the user's | the user's | works | the user's | exists only after that user signs in (not headless); third parties cannot register such services | rejected |
| **The user's own standard account** | the user's `%APPDATA%` / `VIRTUALCRAFT_HOME` | the user's DPAPI master key (a service logon with the password loads the profile) | works without administrator rights | named after the account's SID, admits that SID only: the user's own programs, as with `api serve` | **chosen** |

The elevation check of `vc-api` is not touched. A service logon of an *administrator* is not filtered by UAC, so the token
is elevated and the API would refuse: **the service account must be a standard user**. `install` refuses if the account it
would use (the one running the command) is an administrator, and says so; with `--account` the token of the test logon (below)
is checked instead. (Consequence: an administrator account cannot use this
feature for itself; a dedicated standard account works, but its pipe is not the one of the administrator's programs.)

The password is asked for on the console **without echo**, handed to `CreateServiceW` only and overwritten in memory; it is
never written to disk, a log, a command line or the output of `--print`. Before creating the service the account is granted
“Log on as a service” (`SeServiceLogonRight`, as the services console does; `uninstall` leaves it) and a test logon of that
type is done, so a wrong password (or a Microsoft account without local password) shows at install and not at the next boot.

The program is registered **quoted** (no `C:\Program.exe` ambiguity), and `install` refuses if the program or a directory
above it can be changed by anybody except the account, SYSTEM, administrators and TrustedInstaller (the DACL is evaluated;
e.g. a drive root where “Authenticated Users” may write) – whoever can replace it gets the account's rights at the next boot.
`--allow-writable-binary` installs anyway with a warning. On Linux the same check looks at owner and mode.

### Testing without installing

`service run --console` is the whole service in the foreground, no registration needed:

```powershell
$env:VIRTUALCRAFT_HOME = "$env:TEMP\vc-service-test"             # an isolated library
virtualcraft-cli service install --print                          # what would be registered
virtualcraft-cli service run --console --endpoint vc-test         # serves, starts the autostart VMs; Ctrl+C stops
virtualcraft-cli api call vm.list --endpoint vc-test              # from another console
virtualcraft-cli service status
```

The unit and registration data are unit-tested (`cargo test -p virtualcraft-cli`); `systemd-analyze verify --user <file>`
checks a printed unit. `virtualcraft-cli set <vm> --autostart` also writes the Windows sign-in entry (`HKCU\...\Run`); for a
test VM edit `[startup]` in its `vm.toml` instead if that entry must stay as it is.

## Development

```powershell
cargo test --workspace
# Test the native VMM directly (serial console on stdout):
cargo run -p vc-vmm --example boot_linux -- <bzImage> <initrd> <seconds> "rdinit=/bin/sh"
#   Environment variables: VC_CPUS, VC_CPU_MODEL, VC_NESTED=1, VC_DISK=<vhdx|img>, VC_FB=1, VC_NET=1, VC_INPUT="command1;command2",
#   VC_NET=internal:<name>|host-only:<name> (named network), VC_MAC=<last byte> (several VMs on one network)
cargo run -p vc-vmm --example boot_uefi -- OVMF_CODE.fd vars.fd <seconds> shot.png [disk.vhdx|install.iso ...]
cargo run -p vc-vmm --example boot_uefi -- bios - <seconds> shot.png [disk.vhdx|install.iso ...]   # SeaBIOS
#   .iso = DVD drive; VC_SATA, VC_NVME, VC_IDE, VC_NIC=e1000, VC_MEM, VC_CPUS, VC_SHOTS=<n> (screenshot every n s),
#   VC_BIOS_LOG shows SeaBIOS' debug console (port 0x402),
#   VC_KEYS="5:spc;30:ret" (keys on a schedule), VC_KEYS_AFTER=<text> (schedule starts after serial output)
#   Guest reboots restart the VM – complete installations run through
#   VC_TRACE=<n> logs the first n VM exits plus flash and virtio-blk accesses,
#   VC_TRACE_AHCI all AHCI commands and interrupts; VC_TPM=1|<state.json> adds a TPM 2.0,
#   VC_TRACE_TPM logs every TPM command with its response code, VC_TPM_CA=<dir> EK certificates from that CA
#   Both: VC_SAVE=<seconds>:<file> saves the machine state then (VM continues), VC_RESTORE=<file> starts from
#   it, VC_PEEK=<n> prints RIP/TSC/activity of every vCPU every n seconds, VC_TRACE_STATE logs saved registers
cargo run -p vc-tpm --example mssim -- [state.json] [port] [CA dir]   # TPM for tpm2-tools: -T mssim:host=127.0.0.1
cargo run -p vc-disk --example vhdx_interop -- create test.vhdx 128   # VHDX interop tests
```

### Guest tests

```powershell
cargo guest-tests                       # everything; the same command on Windows (WHPX) and Linux (KVM)
cargo guest-tests snapshot uefi         # only cases whose name contains one of the words
cargo guest-tests --list                # also: --release, --bin-dir <dir>, --timeout-scale 3, --cache <dir>, --logs <dir>
cargo guest-tests --release --bench     # fio on virtio, NVMe and SATA disks instead of the tests
cargo guest-tests --release --bench-snapshot 5  # live snapshots and restores of 2 GiB of random memory, plain and encrypted
```

`tests/guest` (`vc-guest-tests`, a workspace member; the alias is in `.cargo/config.toml`) builds `virtualcraft-cli`
and `virtualcraft-vmm`, then creates, starts and checks VMs with them as a user would and talks to the guests over
the serial console:

| Case | Checks |
|---|---|
| `direct-boot` | kernel and initramfs to a shell, hypervisor signature, guest clock, `poweroff` |
| `smp` | 4 vCPUs online, parallel work on all of them with equal results |
| `cpu-model-v2`, `-v3` | feature flags of the CPU models |
| `disks` | virtio (VHDX), NVMe (VHDX) and SATA (RAW): capacity, reading data written by the host, large and small writes, a cold boot, the image content seen from the host |
| `reboot`, `halt` | guest reboot and `virtualcraft-cli reset`; a halted guest counts as powered off |
| `nat` | virtio-net: DHCP lease, DNS (if the host has it), 8 MiB to the host and back, a port forward in both directions |
| `control` | monitor, session and console refuse host programs without a key or with that of another VM; a guest reaches none of its own VM's ports and gets nothing from another VM's; `--serial-open` opens only the console |
| `snapshot` | live snapshot, the VM goes on, restore: 64 MiB of RAM, a running process, the disk |
| `snapshot-crypt` | encrypted VM: a marker in guest memory is in no file of the bundle (and is without encryption), conversion both ways, restore, damaged, cut-off and swapped states, saving at host shutdown |
| `cpu-limit` | the same work with and without a limit, changed while running, `sleep` and the kernel log at the lowest limit, snapshot, restore and power-off with busy vCPUs |
| `disk-limit` | throughput and data on virtio, NVMe, SATA and IDE; a snapshot and a power-off with a throttled queue |
| `large-pages` | the state shown, balloon, freed memory and a snapshot with checksums, `require` |
| `sandbox` | shares, CD change, TPM, vsock, VNC, screenshot, a second VM on an internal network, saving at host shutdown and resuming |
| `tpm-encrypted` | `create --tpm-encrypt`: the state is encrypted from the creation on and never plain on disk, no start without the passphrase, the firmware's use of the TPM is saved encrypted, a second start and a guest reboot |
| `uefi-iso`, `bios-iso` | the Alpine ISO through OVMF or SeaBIOS, DVD data, `nat` on the e1000, reboot, ACPI shutdown |

A name with `+hv` is the same case with Hyper-V enlightenments. New cases go into `src/cases.rs`; the harness
(`src/vm.rs`) has the building blocks: `Vm::boot`, `Vm::sh` (runs a command in the guest, fails on an exit code
other than 0) and `Vm::wait_for`.

* **Isolation**: each run has its own `VIRTUALCRAFT_HOME` in the temporary directory; the VMs are removed after
  each case, also after a failure, a panic or Ctrl+C. The next run cleans up after a killed one.
* **Timeouts** apply to every wait; `--timeout-scale` stretches them for slow or nested hosts.
* **Logs** of all VMs are in `target/guest-tests/<case>/`; a failure also prints the end of the serial and process log.
* **Exit code**: 0 passed, 1 failed, 77 nothing tested. Without a usable hypervisor all cases are reported as
  skipped (77), never as passed. Single cases are skipped if the host lacks a CPU model or the enlightenments.
* **Guest image**: one Alpine `virt` ISO, version and SHA-256 pinned in `src/image.rs`, downloaded once into the
  user's cache directory and verified on every run. Kernel and initramfs of the direct boot cases come out of
  the same ISO. `--bench` installs fio in the guest from Alpine's (signed) package repository.

### Fuzzing

`fuzz/` (`vc-fuzz`, its own workspace: `cargo build/test --workspace` never touches it) throws hostile input at the
device emulation and the file parsers. It needs nothing but the stable toolchain.

```powershell
cargo run --release --manifest-path fuzz/Cargo.toml -- list                       # the targets
cargo run --release --manifest-path fuzz/Cargo.toml -- run virtio-blk --time 60  # one target for 60 s (or --iters N)
cargo run --release --manifest-path fuzz/Cargo.toml -- run all --iters 20000 --seed 7 --keep-going
cargo run --release --manifest-path fuzz/Cargo.toml -- repro virtio-blk fuzz/artifacts/virtio-blk/panic-…  # one input
cargo run --release --manifest-path fuzz/Cargo.toml -- min virtio-blk fuzz/artifacts/virtio-blk/panic-…    # shrink it
cargo run --release --manifest-path fuzz/Cargo.toml -- smoke                      # what CI runs
```

* **Targets** are plain `fn(&[u8])`, so a `cargo-fuzz` `fuzz_target!(|data| vc_vmm::fuzz::…(data))` can call the same
  functions later. A device target reads the input as a sequence of guest actions (`fuzz::Cur`: port and MMIO
  accesses, guest memory writes, queue notifications, time passing) against the device on a RAM-only machine
  (`hv::NullVm`, 1 MiB of guest memory). The target list (`list`) covers the virtio devices and their queues, NVMe,
  AHCI/ATA/ATAPI, IDE, e1000, xHCI, UHCI, HD Audio, VGA and the VMware SVGA adapter, a bus with the platform
  devices (serial, PIT, PIC, i8042, RTC, fw_cfg, IOAPIC, PCI configuration), saving and restoring the state of
  every device, the NAT, the switch and its DHCP server, the guest RPC channel with copy and paste, the VNC
  server (over a loopback socket), the VM state file (plain and encrypted), qcow2 and VHDX images and the TPM.
* **Driver**: seeded (`--seed`, default 1), mutates its corpus (the inputs in `fuzz/regressions/<target>/`, in
  `fuzz/corpus/<target>/` and generated ones; a few targets start from a valid file), runs on every input under a
  timeout (`--timeout`, default 10 s: a hang counts as a failure) and an allocation cap (`--alloc-cap`, one
  allocation, default 256 MiB), and writes a failing input to `fuzz/artifacts/<target>/`. A run is reproduced by
  its seed and iteration count or by the saved file. Panics include arithmetic overflow (the fuzz profile has
  `overflow-checks` and `debug-assertions` on). Exit codes of `repro`: 101 panic, 3 timeout, 4 allocation cap.
* **Coverage guidance** is possible on the stable toolchain on Linux, through LLVM's sanitizer coverage pass; the
  driver provides the callbacks. It found most bugs far faster than blind mutation. It fails to link with the MSVC
  toolchain (`Associative COMDAT symbol … does not exist`), so Windows runs are blind:

  ```sh
  RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard" \
    cargo build --release --manifest-path fuzz/Cargo.toml --target x86_64-unknown-linux-gnu
  ```

  (`--target` keeps build scripts uninstrumented.) A run prints the edges it saw ("not instrumented" without).
* **A bug found** gets a fix and a regression test next to the code (in the module's `tests`, not here), and the
  input goes into `fuzz/regressions/<target>/` (small files only); `smoke` replays them first.
* **Adding a target**: write `pub fn my_device(data: &[u8])` in `crates/vc-vmm/src/fuzz/` (devices and anything
  private to `vc-vmm`; build the device as the existing targets do, use `Cur` for the input, keep every address
  inside the 1 MiB of RAM or deliberately outside) or in `fuzz/src/extra.rs` (other crates), and add it to
  `fuzz::targets()` / `extra::TARGETS`. Give it a `seeds()` entry if it needs a valid file to get anywhere. No
  `catch_unwind` in a target: a panic is the finding.
* **Limits**: the harness does not run the vCPU loop or a real hypervisor (only the devices), so bugs that need the
  guest's CPU state are out of reach; host side effects are kept away (the NAT target only reaches the loopback
  interface, DNS lookups of the NAT are not fuzzed).

### Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request: build and unit tests of the workspace on Windows
and Linux, a short fuzz run (`fuzz-smoke`), and the guest tests on a Linux runner with `/dev/kvm`. Without `/dev/kvm` that job ends with the warning
“Guest tests skipped”; the logs of failed guest tests are kept as an artifact for a week. GitHub's Windows
runners are not used for guest tests, so run `cargo guest-tests` on Windows yourself. The workflow
can only read the repository and uses no secrets; actions are pinned to commits.

### Releases

`.github/workflows/release.yml` builds the packages when a tag `v<version>` is pushed:

```powershell
# 1. Set version in Cargo.toml ([workspace.package]); "cargo build" updates Cargo.lock. Commit and push.
git tag v0.2.0
git push origin v0.2.0
```

The tag has to name the version in `Cargo.toml`, or the run ends at once. The tests of *Continuous integration* run
alongside; the packages are built without a cache, unpacked or installed, and started once; only if all of it
succeeds is the release published with the setup, the ZIP file, the `.deb`, the `.tar.gz` and `SHA256SUMS.txt`. A release made on
GitHub's website works too: it creates the tag, and the files are added to it. A version with a suffix (`v0.2.0-rc.1`)
becomes a pre-release. Started by hand (*Actions → Release → Run workflow*, on a branch) the workflow only builds
the packages; they are attached to the run.

The programs are not signed (SmartScreen warns), and the packages come without the Windows Guest Additions,
whose driver needs the WDK and a certificate.

## Roadmap

Done since the last roadmap: USB passthrough (Windows), Secure Boot (OVMF without SMM), KVM runs guests,
asynchronous disk I/O with discard, virtio-net multiqueue, internal and host-only networks, multi-monitor
(Linux guests), Hyper-V enlightenments, x2APIC up to 256 vCPUs, CPU models (x86-64-v2/v3/v4) with snapshot CPU checks and vCPU pinning, encrypted TPM state, guest tests and CI, local API ([api.md](api.md)),
nested virtualization, guest clock after a restore, virtio-rng, pvpanic, virtio-vsock, cloud images, templates with linked clones,
headless service, [sandboxed VM process](#sandbox-vc_vmmsandbox), [fuzzing](#fuzzing) of the device emulation,
authenticated control channels (monitor, session, serial console),
[CPU and disk limits, large pages](#cpu-limit-disk-limits-large-pages) (Linux hosts).

Next:

1. Windows guests: verify enlightenments, x2APIC, CPU models and the CPU and disk limits; multi-monitor in the `vcdisp` driver
2. Linux hosts: host audio (PipeWire/ALSA), bridging (TAP), USB passthrough (usbfs); KVM on bare metal and AMD
3. Storage: NCQ for AHCI, closing the remaining NVMe queue-depth-1 gap, reclaiming released VHDX space
4. GPU: 3D acceleration ([graphics-plan.md](graphics-plan.md)); VFIO passthrough on Linux hosts as GPU-P successor
5. Later: live migration (CPU models are in place), SMM
