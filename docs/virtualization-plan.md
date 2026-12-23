# Virtualization plan (December 2026)

Goal: VirtualCraft runs on **WHPX (Windows) and KVM (Linux)** only. The
Hyper-V backend is deprecated (GPU-P only). This plan extends the native VMM.
Conventions: see the top of `docs/feature-plan.md` (English, style of the
surrounding code, `#[serde(default)]` for new `vm.toml` fields, build + tests of
touched crates pass, no new warnings).

## Order and parallelism

Work items in the same wave touch different areas and run in parallel
(separate git worktrees, merged into `main` one by one). A wave starts once the
items it depends on are merged.

| Wave | Item | Area (main files) | Depends on |
|---|---|---|---|
| A | A1 KVM bring-up | `vc-vmm/src/hv/kvm/` | – |
| A | A2 Asynchronous disk I/O, discard | `ahci.rs`, `ata.rs`, `ide.rs`, `nvme.rs`, `virtio/blk.rs`, `vc-disk` | – |
| A | A3 Networking: virtio-net multiqueue, internal and host-only networks | `virtio/net.rs`, `nat.rs`, network config, GUI network page | – |
| A | A4 Multi-monitor (VMware SVGA) | `svga.rs`, `screen.rs`, GUI display | – |
| B | B1 Hyper-V enlightenments for Windows guests | `hv/mod.rs`, `hv/whpx/`, `hv/kvm/`, config | A1 |
| B | B2 x2APIC | `hv/whpx/`, `hv/kvm/`, `acpi.rs` (MADT) | A1 |
| C | C1 CPU models and feature masks, vCPU pinning | `hv` CPUID patches, config, snapshot state | B1, B2 |

Why this order:

* **A1 first in the hypervisor layer**: B1, B2 and C1 change both backends.
  Building them while KVM has never run a guest would mean testing half of the
  change only.
* **A2–A4** are device-model work. They share only `vm.rs` (device wiring) and
  `config.rs`, where merge conflicts are small and resolved on merge.
* **B1 and B2** both touch the backends but in different places
  (synthetic MSRs/CPUID 0x4000_00xx vs. APIC mode/MADT), so they can run side by
  side.
* **C1** builds on the final CPUID set (enlightenment leaves, x2APIC bit), so it
  comes last.

## Items

### A1 KVM bring-up
The KVM backend compiles and has unit tests but has never run a guest. Test
host: WSL2 on the development machine (`/dev/kvm` available, nested). Steps:
`hello_guest` example, then Linux direct kernel boot (serial console), then
OVMF + an ISO, then a snapshot save/restore round trip. Fix what breaks;
document the state in the README (section on the hypervisor layer).

### A2 Asynchronous disk I/O, discard
Disk requests are served on the vCPU thread that rings the doorbell. Move
them to per-disk I/O threads (completion raises the interrupt), keep the
ordering guarantees (flush/FUA) and snapshot consistency (drain the queue on
pause). Add discard: ATA DATA SET MANAGEMENT/TRIM, NVMe Dataset Management,
virtio-blk `DISCARD`/`WRITE_ZEROES`; VHDX unmaps blocks (or zeroes them where it
cannot), RAW punches holes (sparse file). Measure before/after
(e.g. `fio`/`dd` in a Linux guest) and note the numbers in the commit.

### A3 Networking
* virtio-net with multiple queue pairs (`VIRTIO_NET_F_MQ`, one queue pair per
  vCPU up to 8) and `VIRTIO_NET_F_CTRL_VQ`.
* Network modes `internal` (a VM-to-VM switch: every VM on the same named
  network sees the others; no host or internet) and `host-only` (internal plus
  the host, which reaches the guests via DHCP-assigned addresses in its own
  subnet) – without Npcap, between VMM processes on the same host (e.g. a
  small switch process or shared-memory/UDP loopback transport; decide and
  document why).
* Config, GUI and CLI; README.

### A4 Multi-monitor
VMware SVGA with several screens (screen targets / `SVGA_CAP_SCREEN_OBJECT`,
display topology via GuestRPC for Linux and the Windows `vcdisp` driver as far
as it supports it), one preview window or tab per screen in the GUI, config
`display.monitors` (1–4).

### B1 Hyper-V enlightenments
Paravirtual interfaces for Windows guests (and Linux, which uses some of them):
reference TSC page, synthetic timers (stimer, direct mode), SynIC as far as
the timers need it, APIC-assist/EOI optimisation, relaxed timing, PV
spinlocks, PV TLB flush/IPI. WHPX: synthetic processor feature banks; KVM:
`KVM_CAP_HYPERV_*`. Per-VM switch `hardware.enlightenments` (default on for
Windows guests). Must not clash with the VMware backdoor/TSC leaves already
used for Linux. Verify in a Windows guest (e.g. Coreinfo / `bcdedit`-free
checks, timer resolution, idle CPU load) and Linux (`dmesg` Hyper-V lines).

### B2 x2APIC
x2APIC mode in both backends (WHPX `X2Apic` emulation mode, KVM in-kernel
APIC with x2APIC), MADT with x2APIC entries for more than 255 vCPUs, CPUID bit;
save/restore of the APIC state in that mode.

### C1 CPU models, feature masks, pinning
Named CPU models (`host`, plus a few baseline levels such as x86-64-v2/v3) as
CPUID feature masks, so snapshots stay restorable on other hardware;
saved states record the model. Optional vCPU-to-host-core pinning.

## Not in this plan (and why)

* **SMM**: WHPX offers no SMM; a software SMM emulation is a large project of
  its own.
* **VFIO/PCI passthrough on KVM**: cannot be tested on the development
  machine (WSL2 has no IOMMU passthrough). Candidate once a Linux host exists.
* **3D acceleration**: has its own plan (`docs/graphics-plan.md`).
* **Live migration**: needs C1 first; separate plan later.
