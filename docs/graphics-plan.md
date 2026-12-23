# Graphics acceleration without GPU-P

Plan for accelerated 2D/3D graphics and automatic guest resolution in the native WHPX VMM, following the
VirtualBox "VMSVGA" model: an emulated VMware SVGA II adapter with SVGA3D, translated to Direct3D 11 on the
host. No GPU partitioning, no Hyper-V; everything is device emulation in `virtualcraft-vmm` (hypervisor
independent, so it carries over to KVM later).

## Starting point

* `crates/vc-vmm/src/vga.rs`: Bochs stdvga (1234:1111), 16 MiB VRAM, DISPI, up to 2560×1600, legacy VGA.
* The GUI fetches every frame via QMP `screendump` into a file (`vc-core/src/runtime.rs`) and polls about every
  66 ms (`apps/virtualcraft/src/display.rs`). This is the bottleneck even for 2D.
* virtio transport with MSI-X exists (`virtio/mod.rs`); there is no guest↔host agent channel yet.

## Choice of device

| Option | Linux guest | Windows guest | 3D effort |
|---|---|---|---|
| **VMware SVGA II + SVGA3D** (VBox "VMSVGA") | in-kernel `vmwgfx`, Mesa `svga` = 3D for free | own WDDM driver, 3D user part exists in Mesa (`d3d10umd` + `svga`) | host: SVGA3D → D3D11 |
| virtio-gpu (2D / virgl / Venus) | good | 2D only (`viogpudo`) | virgl needs host GL, Venus needs a Windows port of virglrenderer |
| own device + protocol | own DRM driver | everything ourselves | maximal |

**Decision: VMSVGA.** Linux guests get 2D, 3D (OpenGL 4.x) and resizing without our own kernel driver; OVMF
(`QemuVideoDxe`) and SeaVGABIOS already support the device; the Windows 3D user-mode driver can be built from
Mesa (MIT). The register interface headers (`svga_reg.h`, `svga3d_*.h`) are MIT-licensed (Linux, Mesa).

## Phase 0 – display pipeline (prerequisite)

1. Replace `screendump` with a **shared-memory section** between VMM and GUI (`CreateFileMapping`): header
   with format, size, sequence number, dirty rectangle; a named event signals new frames.
2. Dirty tracking on VRAM via WHPX (`WHvMapGpaRangeFlagTrackDirtyPages` + `WHvQueryGpaRangeDirtyBitmap`) so
   only changed areas are converted/copied.
3. GUI uploads only dirty regions into its texture; later (3D) a **shared D3D11 texture**
   (`IDXGIResource1::CreateSharedHandle`) for zero-copy presentation.
4. Back channel GUI → VMM for resize hints (window size, DPI).

## Phase 1 – 2D and automatic resolution

Host (`vc-vmm/src/svga.rs`):
* PCI 15AD:0405, BAR0 I/O index/value, BAR1 VRAM, BAR2 FIFO; legacy VGA reused from `StdVga`
  (`SVGA_REG_ENABLE = 0` → VGA mode).
* FIFO commands `UPDATE`, `RECT_COPY`, `DEFINE_CURSOR`/`DEFINE_ALPHA_CURSOR` (hardware cursor drawn as host
  overlay), Screen Objects, GMR/GMR2, command buffers (`SVGA_REG_COMMAND_LOW/HIGH`) – batching matters because
  WHPX exits are expensive.
* IRQ via MSI/INTx; display topology (multi-monitor later).
* Config `display = stdvga | svga`, VRAM size, later `accel3d`; GUI/CLI settings; snapshot state.

Resize channel: **virtio-console** (cheap, reusable for clipboard, shared folders, time sync); Windows driver
`vioser` from virtio-win, Linux in-kernel. No VMware backdoor port.

Guest agent `vc-agent` (Rust, one codebase):
* Linux: `DRM_VMW_UPDATE_LAYOUT` ioctl (like `VBoxClient --vmsvga`); the driver signals hotplug with a preferred
  mode which GNOME/KDE (also Wayland) apply.
* Windows: the KMD reports the new mode/EDID, the agent calls `SetDisplayConfig` (like VBoxTray).

Windows kernel driver, stage 1: **WDDM display-only driver (KMDOD)** for the SVGA device – arbitrary modes,
hardware cursor, dirty-rect present, no 3D (desktop composition via WARP).

## Phase 2 – 3D

Host: **SVGA3D DX → D3D11** (cf. VirtualBox `DevVGA-SVGA3d-dx-dx11.cpp`):
* Only the DX path (`SVGA_CAP_DX`, SM4/5); no legacy SVGA3D (SM2/3). Mesa/vmwgfx use DX when offered.
* Shaders arrive as SM4/5 token streams (VGPU10) followed by an `SVGA3dDXSignatureHeader` block; the host wraps
  them into a DXBC container (ISGN/OSGN/SHDR, D3D's MD5-variant checksum) – no translation of instructions,
  except VMware's own opcodes (e.g. `VGPU10_VMWARE_OPCODE_IDIV`), which still need a rewrite.
* MOBs / guest-backed objects → D3D11 buffers/textures, staging ring for uploads, readback on demand.
* Presents into the shared texture from phase 0.
* **Security:** largest attack surface (VBox SVGA had many guest-to-host CVEs): strict bounds checks, fuzzing of
  the command parser (cargo-fuzz), ideally the 3D renderer in a separate low-integrity process.
* Snapshots: read back all surfaces, recreate on load.

Linux guest: works once the host is correct – start here, the guest drivers are known-good, so bugs are on the
host side. OpenGL yes, Vulkan no (Mesa `svga` has none).

Windows guest, stage 2:
* KMD becomes a full WDDM driver (allocations, paging, `DxgkDdiSubmitCommand`, fences, scheduler).
* UMD from Mesa: `d3d10umd` frontend (D3D10/11 DDI) + `svga` gallium + own winsys over `D3DKMT*`; OpenGL via
  Mesa's gallium WGL ICD.
* Gap: D3D9 (no Windows UMD in Mesa) – last.

## Cross-cutting

* Driver signing: testsigning for development; distribution needs attestation signing via Microsoft Partner
  Center (EV certificate).
* Guest additions ISO (KMD, UMD, `vc-agent`, `vioser`), attachable via IDE/AHCI.

## Order and rough effort

| Step | Result | Effort |
|---|---|---|
| 1. Phase 0 | fast display, dirty tracking | 1–2 weeks |
| 2. SVGA II 2D + virtio-console + `vc-agent` | Linux resizes with the window | 3–5 weeks |
| 3. Windows KMDOD + agent | Windows resizes with the window | 4–6 weeks |
| 4. SVGA3D DX → D3D11 | 3D for Linux guests | 3–6 months |
| 5. Full WDDM + Mesa UMD | 3D for Windows guests | 6+ months |

## Status

- [x] Phase 0 – shared-memory display (`vc-core/src/framebuffer.rs`, `vc-vmm/src/screen.rs`, `vc-display`
  command, WHPX dirty tracking for the stdvga VRAM, partial texture uploads in the GUI). Resize back channel:
  see the SVGA items below.
- [x] Shared D3D11 display texture (with 3D): the renderer keeps a named shared texture (NT handle, keyed mutex)
  and copies only the changed rectangle of the screen target into it on the GPU (2D/firmware pictures are
  uploaded into the same texture). The framebuffer section (format v2) carries its name and generation instead
  of pixels, plus the hardware cursor, which the GUI then draws as an overlay. The GUI (egui/glow) opens the
  texture on its own D3D11 device, copies it into a local texture under the keyed mutex (drivers refuse
  keyed-mutex textures for GL interop) and draws that through `WGL_NV_DX_interop2` in a paint callback. A GUI
  that cannot (no interop, other GPU) reports so and gets pixels as before. Tested with Fedora 45 in the GUI.
- [x] SVGA II 2D device (`vc-vmm/src/svga.rs`; `--video vmware`): VGA/VBE core for firmware, FIFO, fences, IRQ,
  hardware cursor composited on the host, guest-backed objects (`svga_gb.rs`: MOBs, surfaces, screen targets –
  without them current `vmwgfx` never shows the cursor plane), snapshots. Tested with Fedora 44 (UEFI and BIOS).
- [x] Linux resize, differently than planned: instead of virtio-console + an own agent, the host speaks VMware's
  GuestRPC on the backdoor port (`guest_rpc.rs`), so the open-vm-tools that Fedora/Ubuntu ship set the resolution
  (resolutionKMS → `DRM_VMW_UPDATE_LAYOUT`) without any guest install. User-mode backdoor access needs #GP exits
  (like KVM's `enable_vmware_backdoor`). GNOME keeps its configuration while the current mode is still listed, so
  sizes matching a 60 Hz VESA mode are requested two lines shorter. GUI: "Resize guest with window".
- [x] Windows KMDOD + agent (`guest/windows/`, `apps/vc-agent`): display-only driver `vcdisp` for the SVGA
  adapter (custom modes via private escape) and an agent that speaks the same GuestRPC as open-vm-tools, so
  the host side is shared with Linux. Tested on Windows Server 2022 (UEFI): the desktop follows the window,
  also after reboots. Test-signed (test mode); release needs attestation signing.
- [x] Firmware display for the SVGA adapter under OVMF: QEMU-style `ramfb` through `fw_cfg` (OVMF has no
  driver for 15AD:0405), shown until the guest enables SVGA mode.
- [x] Several monitors (`display.monitors` 1–4, `--monitors`, settings page; VMware SVGA only). Device:
  `SVGA_REG_NUM_DISPLAYS` reports them; monitor n shows screen target n (`vmwgfx` STDU, root position from
  `DEFINE_GB_SCREENTARGET`) or screen object n (`SVGA_CAP_SCREEN_OBJECT_2`: `DEFINE_SCREEN`, `DESTROY_SCREEN`,
  `DEFINE_GMRFB`, both `BLIT_*_GMRFB` directions and the annotation commands, backed by the video memory; GMRs
  other than the framebuffer are refused). One shared-memory section per monitor with its own dirty tracking
  (one WHPX dirty-page query per frame for all VRAM-backed monitors) and its own cursor state; the cursor is
  shown on the monitor under its hotspot. The shared GPU texture (3D) is used for monitor 0 only, the others
  always come as pixels. GuestRPC sends the full topology (`DisplayTopology_Set n , x y w h , ...`, monitors
  side by side, unsized ones at 1024×768) once the guest reports `display_topology_set`, so open-vm-tools'
  resolutionKMS switches the extra `vmwgfx` display units on (`DRM_VMW_UPDATE_LAYOUT`). Monitor commands
  (`vc-display`, `vc-resize`, `screendump`, `input-send-event`) take an optional `"screen"`; pointer positions
  are relative to that monitor and mapped onto the desktop bounding box the USB tablet spans. GUI: one tab per
  monitor in the display view (shown monitor gets input, follows the window size, screenshots); a monitor the
  guest leaves off says so. VNC shows monitor 0 only (pointer mapped into the desktop); a bounding-box picture
  would need per-monitor composition and leaves gaps for uneven layouts.
  Tested with Fedora 45 live (UEFI, 2D, `--monitors 2`): open-vm-tools takes the topology and GNOME extends
  the desktop onto the second monitor (`screenshot --monitor 2`). Screen objects are covered only by unit
  tests. Windows: `vcdisp` stays single-monitor. Missing for more: N child devices in
  `DxgkDdiQueryChildRelations`/`QueryChildStatus`, N VidPN sources and targets with their paths in
  `IsSupportedVidPn`/`EnumVidPnCofuncModality`/`CommitVidPn`, a VRAM region, pitch and mode list per source,
  `PresentDisplayOnly` per source (copy into that region), programming the sources through `DEFINE_SCREEN`
  instead of the legacy `WIDTH`/`HEIGHT` registers, hot-plug of children when the host topology changes, and
  `vc-agent` applying the whole topology (`SetDisplayConfig`) instead of only the first rectangle.
- [ ] SVGA3D DX host – first part done. Fedora 45 live (Mesa `svga`, `vmwgfx` SM4) runs GNOME Shell and GTK4
  apps rendered through Direct3D 11 (Intel Iris Xe; same picture as with 2D). Fixes the real guest needed:
  surface-only DX commands outside DX contexts (vmwgfx dirty tracking), shader signatures derived from the
  declarations (Mesa sends none), the DXBC checksum for data ending late in its last MD5 block, triangle fans
  as indexed lists, typeless depth surfaces, and generated system values (vertex id, ...) declared `_sgv`
  instead of Mesa's `_siv` (drivers supply zeros otherwise). Diagnostics: `VC_SVGA3D_TRACE=<file>` (command
  trace), `VC_SVGA3D_DUMP=<dir>` (shaders), `VC_SVGA3D_CAPTURE=<dir>,<ctx>` (render target after each draw),
  `VC_SVGA3D_DEBUG=1` (D3D11 debug layer), `VC_SVGA3D_WARP=1` (software rasterizer), `examples/dxbc_dump`.
  - Crate `vc-svga3d` (hypervisor independent): MOBs, surfaces and screen targets (moved from `svga_gb.rs`),
    DX contexts with views, states, element layouts, shaders, queries and the bound pipeline state, every
    command body read through bounds-checked accessors. Renderer trait with a Direct3D 11 backend (hardware,
    WARP fallback): surfaces as resources (typeless families so views can reinterpret them), MOB↔host transfers
    through cached staging copies, copies, clears, draws; constant buffers bound through per-slot copies.
    Surfaces track where their newest contents are; screen targets read the host copy after rendering.
  - Device: `SVGA_CAP_3D | COMMAND_BUFFERS | DX` and DX10 devcaps (format caps from `CheckFormatSupport`) only
    with `display.accel3d` (`--accel3d`, GUI checkbox), else unchanged 2D. Command buffers run synchronously on
    `SVGA_REG_COMMAND_LOW`, with status/error offset in the header and the command-buffer interrupt.
  - Test: `crates/vc-svga3d/tests/d3d11_pipeline.rs` drives a guest-style command stream (fxc-built SM4 tokens
    plus signatures) through MOBs, views, shaders, a constant buffer, clear, draw, screen target and readback and
    checks the pixels in guest memory; the DXBC checksum is checked against fxc's.
  - Apps (Fedora 45, Iris Xe): `glxinfo` reports `SVGA3D`, OpenGL 3.3 core/compat, GLES 3.0; `glxgears` runs at
    ~100 FPS; Firefox 158 renders, WebGL works (get.webgl.org), but Firefox uses software WebRender
    (`FEATURE_FAILURE_SOFTWARE_GL`) because Mesa's svga driver reports "Accelerated: no" (guest side; to be
    checked against Mesa, or forced with `gfx.webrender.all`).
  - Open: performance (readback per frame), VMware opcodes in shaders, stream output, real query
    results, `PRESENTBLT` scaling, snapshots of host-only surface contents (read back before saving), present
    through a shared texture instead of a readback, renderer in a separate process, fuzzing.
- [ ] Windows WDDM + UMD
