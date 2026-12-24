# VirtualCraft

**A virtual machine manager written in Rust, with its own VMM on the hypervisor your OS already has.**

![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)
![Platform: Windows | Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20(experimental)-informational)
![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange)

![VirtualCraft running a Fedora Workstation live session](docs/images/hero.png)

## What is VirtualCraft?

VirtualCraft runs Windows and Linux virtual machines on top of the hypervisor that is built into the host:
the **Windows Hypervisor Platform (WHPX)** on Windows and **KVM** on Linux. Instead of wrapping QEMU or
VirtualBox, it ships its own virtual machine monitor – the emulated PC, its firmware, disks, network and
display – written in Rust.

You drive it from a **desktop GUI** or a **command-line tool** with the same features. Every VM is a
self-contained **bundle folder** that you can copy, pack into a single `.vcraft` file and start on another
machine with one command.

## Highlights

- **Windows and Linux guests** – Windows 11/10/Server and BIOS-era systems such as Windows XP, any modern
  Linux distribution, or a Linux kernel booted directly without firmware.
- **UEFI or BIOS** – OVMF and SeaBIOS are built in; boot straight from an installation ISO.
- **Windows 11 ready** – UEFI **Secure Boot** and an emulated **TPM 2.0**, on by default for Windows guests.
  The TPM's keys can be encrypted, so that a copied VM does not give them away. The wizard preselects it
  for Windows 11.
- **Live snapshots** – snapshot a running VM, including its memory, and resume exactly there later.
  Snapshots form a tree; automatic snapshots on a schedule are optional. With a baseline CPU model
  (x86-64-v2/v3/v4) they also continue on other machines with
  a processor of the same vendor; vCPUs can be pinned to host cores.
- **Networking** – built-in NAT with port forwarding, bridged mode, and **internal** and **host-only**
  networks between VMs, without drivers or admin rights.
- **A comfortable desktop** – the guest resolution follows the window, up to 4 monitors, clipboard sharing,
  drag & drop of files into the guest, sound and microphone, USB passthrough, VNC access.
- **Shared folders** – host directories inside the guest via virtio-fs.
- **Unattended installation** – Windows 10/11 and Ubuntu install themselves from the New-VM wizard;
  common Linux distributions and FreeBSD can be downloaded right in the wizard, and you can add your own image lists.
- **Fast paravirtual devices** – virtio-blk, NVMe and virtio-net (multiqueue) next to SATA, IDE and e1000,
  so stock installers work without extra drivers.
- **Scales up** – up to 256 vCPUs with x2APIC; Hyper-V enlightenments for Windows guests; memory ballooning.
- **VHDX disks** in pure Rust – compatible with Windows' own VHDX files, with resize, compact and convert
  tools; full and linked clones.
- **Cloud images and templates** – official Linux cloud images set up by cloud-init (qcow2 import), templates with linked clones.
- **Guest Additions for Windows** – a display driver and agent for dynamic resolution, clipboard and file
  drop ([guest/windows](guest/windows/README.md)); Linux guests use the standard open-vm-tools.

*Experimental:* the **KVM backend** for Linux hosts (tested with Linux guests, CLI only so far) and
**3D acceleration** of the VMware SVGA adapter through Direct3D 11.

<sub>A deprecated Hyper-V backend is kept only for GPU partitioning (GPU-P) and will be removed.</sub>

<img src="docs/images/overview.png" alt="VM overview with live CPU, memory, disk and network usage" width="100%">

## How it works

The GUI and the CLI are thin front ends. Each running VM is its **own process** (`virtualcraft-vmm`) that
outlives them; they talk to it through a small JSON monitor on localhost. Inside that process, the device
model reaches the host only through a narrow hypervisor layer, so the same devices run on WHPX and KVM.

```mermaid
flowchart TD
    GUI["virtualcraft<br/>desktop GUI"] --> BE
    CLI["virtualcraft-cli<br/>command line"] --> BE
    BE["vc-core / vc-backends<br/>VM library, bundles, backend selection"]
    BE -- "spawns, then controls via<br/>JSON monitor on 127.0.0.1" --> VMM

    subgraph VMM["virtualcraft-vmm (one process per running VM)"]
        direction TB
        DEV["Device model<br/>firmware · chipset · ACPI · storage · network<br/>display · USB · audio · TPM 2.0"]
        HV["hv layer<br/>Hypervisor / HvVm / HvVcpu traits"]
        DEV --> HV
    end

    HV --> WHPX["WHPX<br/>Windows Hypervisor Platform"]
    HV --> KVM["KVM<br/>/dev/kvm (experimental)"]
    DEV --> DISK[("VHDX / RAW<br/>disk images")]
    DEV --> NET(["NAT · bridged ·<br/>internal / host-only switch"])
```

A VM's whole life is file based: it lives in a bundle folder, snapshots stay inside it, and a package
carries it to another machine.

```mermaid
flowchart LR
    A["Create<br/>wizard or CLI"] --> B["Install<br/>ISO, unattended,<br/>or direct kernel boot"]
    B --> C["Run<br/>GUI window, console,<br/>VNC, headless"]
    C --> D["Snapshot<br/>live, incl. memory"]
    D --> C
    C --> E["Pack<br/>Name.vcraft"]
    E --> F["Run anywhere<br/>virtualcraft-cli run"]
```

```
Name.vcvm/          one folder = one complete, portable VM
├── vm.toml         configuration
├── disks/          VHDX or RAW images (snapshots as differencing disks)
├── nvram/          UEFI variables, TPM state
└── snapshots/      saved machine state of live snapshots
```

## Getting started

### Requirements

- **Windows 10/11** with the optional feature **Windows Hypervisor Platform**:
  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
  ```
- or **Linux** (experimental) with read/write access to `/dev/kvm` (usually the `kvm` group), kernel 4.11+.
- A Rust toolchain (1.80 or newer), only to build from source.

### Download

The [releases](https://github.com/yJulian/VirtualCraft/releases) have an installer and a version that runs without installation: a
setup and a ZIP file for Windows, a `.deb` and a `.tar.gz` for Linux (glibc 2.35 or newer). The Windows programs are not
signed, so SmartScreen may warn at the first start.

### Build

```powershell
cargo build --release
# target/release: virtualcraft (GUI), virtualcraft-cli, virtualcraft-vmm
```

On Windows the programs link the C runtime statically and need no redistributable. A per-user installer
can be built with Inno Setup – see [docs/technical.md](docs/technical.md#setup). On Linux the GUI needs the
usual X11/Wayland development packages.

`virtualcraft-cli host` tells you whether the hypervisor is usable and what it offers.

### Your first VM – in the GUI

Start `virtualcraft`, click **+ New**, pick a template (Windows, Linux, …), choose an ISO or download one
from the list, and start the VM. Its screen appears in the **Display** tab; click into it to send
keyboard and mouse to the guest.

### Your first VM – on the command line

```powershell
# Download an installer (see: virtualcraft-cli iso list)
virtualcraft-cli iso list
virtualcraft-cli iso download alpine

# Create a VM: 16 GiB VHDX, 2 vCPUs, 2 GiB RAM, NAT with SSH on host port 2222
virtualcraft-cli create "Alpine" --iso <path-to-iso> --disk-size 16G --cpus 2 --memory 2G --forward 2222:22
virtualcraft-cli start Alpine --console    # serial console; leave with Ctrl+] or F12

# A Windows 11 VM (Secure Boot and TPM 2.0 are on by default)
virtualcraft-cli create "Windows 11" --os windows --iso Win11.iso --disk-size 64G --cpus 4 --memory 8G

# Snapshot, pack and move
virtualcraft-cli snapshot create Alpine "Clean install"
virtualcraft-cli pack Alpine -o alpine.vcraft --compress
virtualcraft-cli run alpine.vcraft         # on another machine: imports and starts

virtualcraft-cli --help                    # everything else
```

More examples – BIOS guests, direct kernel boot, networks, groups, autostart – are in the
[technical reference](docs/technical.md#quick-start-cli).

## Project layout

| Path | What it is |
|---|---|
| [`apps/virtualcraft`](apps/virtualcraft) | Desktop GUI (egui) |
| [`apps/virtualcraft-cli`](apps/virtualcraft-cli) | Command-line interface |
| [`apps/virtualcraft-vmm`](apps/virtualcraft-vmm) | The VM process, one per running VM |
| [`apps/vc-agent`](apps/vc-agent) | Guest agent for Windows (resolution, clipboard, file drop) |
| [`crates/vc-core`](crates/vc-core) | VM model, bundles, library, `.vcraft` packages, snapshots, monitor protocol |
| [`crates/vc-vmm`](crates/vc-vmm) | The VMM: hypervisor layer (WHPX, KVM), devices, firmware loading, ACPI |
| [`crates/vc-disk`](crates/vc-disk) | VHDX and RAW disk images in pure Rust |
| [`crates/vc-tpm`](crates/vc-tpm) | TPM 2.0 emulation |
| [`crates/vc-svga3d`](crates/vc-svga3d) | SVGA3D rendering with Direct3D 11 (experimental 3D acceleration) |
| [`crates/vc-backends`](crates/vc-backends) | Backend selection for the front ends |
| [`crates/vc-hyperv`](crates/vc-hyperv) | Deprecated Hyper-V backend (GPU partitioning only) |
| [`guest/windows`](guest/windows) | Windows Guest Additions (display driver, installer) |
| [`firmware`](firmware) | Bundled OVMF and SeaBIOS builds |
| [`installer`](installer) | Windows installer (Inno Setup) and Linux packages |

## Documentation

- [Local API](docs/api.md) – JSON-RPC over a named pipe / Unix socket for scripts and tools
- Headless service – VMs start with the host and stop cleanly with it (`virtualcraft-cli service`, see the [technical reference](docs/technical.md#headless-service))
- [Technical reference](docs/technical.md) – device model, hypervisor layer, KVM and Hyper-V backends,
  networking internals, bundle/snapshot/package formats, development tools
- [Shared folders](docs/shared-folders.md) – setting up virtio-fs in Linux and Windows guests
- [Graphics plan](docs/graphics-plan.md) – VMware SVGA and 3D acceleration
- [Feature plan](docs/feature-plan.md) and [virtualization plan](docs/virtualization-plan.md) – how features
  were planned and in which order
- [Windows Guest Additions](guest/windows/README.md)

## License

VirtualCraft is licensed under either of **MIT** or **Apache-2.0**, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
The bundled firmware keeps its own licenses: EDK2/OVMF (BSD) and SeaBIOS/SeaVGABIOS (LGPLv3) – see
[`firmware/`](firmware).
