# Feature plan (December 2026)

Order agreed with the project owner: **2 → 4 → 5 → 6 → 7 → 8 → 9 → 3 → 1**.
Principle (see project memory): every feature goes into the **native WHPX
VMM** first; QEMU/Hyper-V are only fallbacks and may stay unsupported.

Conventions for everyone working on this:

* English for code, comments, UI strings and commit messages; style of the
  surrounding code (short doc comments that say *why*, `anyhow` errors with
  context, no new heavy dependencies without a reason).
* GUI is egui 0.31 (`apps/virtualcraft`). Reuse `chrome::primary_button`,
  `chrome::danger_button`, `chrome::card_frame`, `chrome::Palette`. The
  default font has no arrows (→ ←) and few symbols: test glyphs or avoid them.
* Long work in the GUI runs as a job (`App::spawn`, `jobs::Progress`), never
  on the UI thread.
* Everything new in `vm.toml` is `#[serde(default)]` and skipped when
  default, so old bundles and packages keep loading.
* `cargo build` and `cargo test` for the touched crates must pass; no new
  warnings in touched files.

---

## Wave 1 – host-side features (parallel, separate worktrees)

### 2. ISO catalog in the New-VM wizard
* `vc-core/src/catalog.rs`: a built-in list of well-known installers
  (Fedora Workstation, Ubuntu Desktop + Server, Debian netinst, Linux Mint,
  FreeBSD, openSUSE, Alpine) with name, version, template (Linux / BSD),
  URL, size and SHA-256 (or the URL of the distribution's checksum file).
  Downloads go to `<library>/ISOs/` with resume (`.part` file + HTTP Range),
  progress callback, checksum verification and cancel.
* HTTP: `ureq` (blocking, rustls) – small, fits the job threads.
* Wizard (`apps/virtualcraft/src/create.rs`): on the installation page of the
  Linux/BSD templates a "Download" choice next to "Use an ISO file": tiles of
  the catalog entries; already downloaded images are marked and picked at
  once. Downloading runs as a job; the ISO field is filled when it is done
  (the VM can be created right away; it refers to the final path).
* CLI: `virtualcraft-cli iso list|download <id>`.

### 4. Clone
* `vc-core/src/clone.rs`: `clone_vm(bundle, name, mode, dest_dir)`:
  * **Full**: copy the bundle (current disk state flattened: differencing
    chains merged into a new dynamic VHDX), new VM id, new MAC (derived from
    the id), no snapshots, no runtime dir, fresh TPM state and UEFI vars
    copied.
  * **Linked**: from a snapshot (or the current state, which first takes a
    snapshot): the clone gets differencing VHDXs whose parents are the
    source's frozen snapshot files (absolute parent paths). The source must
    not delete that snapshot while clones depend on it → record the clone in
    the source's snapshot tree (`dependents`) and refuse deletion.
* GUI: "Clone …" in the VM context menu and "More …"; small modal: name,
  full/linked, snapshot to clone from. CLI: `virtualcraft-cli clone`.

### 5. Live usage in the overview
* VMM (`vc-whpx/src/vmm.rs`): QMP command `vc-stats` returning cumulative
  counters: per-vCPU run time (WHvGetVirtualProcessorRegisters is not
  needed: measure time spent in `WHvRunVirtualProcessor` per vCPU thread),
  disk bytes read/written + ops (counted in the block backends), network
  bytes/packets rx/tx (NAT + virtio-net/e1000 path), guest memory size.
* Host side fallback for every backend: process CPU time, working set and
  I/O counters of the VM process (`GetProcessTimes`,
  `GetProcessMemoryInfo`, `GetProcessIoCounters`).
* `vc-core/src/stats.rs`: sampler that turns counters into rates and keeps
  a ring buffer (last 5 minutes, 1 s steps).
* GUI: "Usage" card on the overview of a running VM with four sparklines
  (CPU %, memory, disk MB/s, network MB/s); sampled by a background thread
  only while the VM is active.

### 7. Disk tools
* `vc-disk`: VHDX **resize** (grow: update virtual size + BAT; shrink is
  refused), **compact** (copy allocated, non-zero blocks into a new dynamic
  VHDX and swap), **convert** RAW ↔ VHDX (dynamic), **flatten** a
  differencing chain into a standalone image.
* Settings → Disks: per disk a "Tools" menu (Resize …, Compact, Convert …,
  Show in folder) – only while the VM is off and the disk has no snapshots
  depending on it (resize/compact/convert of a disk with snapshots is
  refused with a clear message). Runs as a job with progress.
* CLI: `virtualcraft-cli disk resize|compact|convert|info`.

### 8. Display toolbar
* A slim bar above the VM display (`apps/virtualcraft/src/display.rs`):
  Ctrl+Alt+Del, a key-combo menu (Ctrl+Alt+F1…F7, Alt+Tab, Win key,
  PrintScreen), screenshot (PNG via `screendump`, saved to Pictures and
  copied to the clipboard), scaling (Fit window / 100 % / integer zoom,
  remembered per VM in the GUI state), full screen, and **change ISO**
  (insert/eject while running).
* VMM: QMP `vc-media` (`{"drive": n, "path": "..."|null}`) → ATAPI media
  change on AHCI and IDE CD-ROMs (UNIT ATTENTION / media changed sense, tray
  state); also persisted to `vm.toml` (`boot.iso`).

## Wave 2 – device model (parallel worktrees; each touches `vm.rs` and
`vmm.rs` only through small, separate hunks)

### 6. Network: bridged mode, UDP forwards
* Port forwards already work natively for TCP: add **UDP** forwards in
  `nat.rs`, drop the "(QEMU)" labels in the settings, validate duplicate
  host ports.
* **Bridged**: `NetworkMode::Bridged { adapter }`. Backend via **Npcap**
  (`wpcap.dll` loaded dynamically; if missing the settings say so with a
  link): open the host adapter in promiscuous mode, send the guest's frames
  with the guest MAC, deliver frames for the guest MAC (and broadcast /
  multicast) to the NIC model. Wi-Fi adapters: note that many drivers drop
  foreign MACs (show a warning). `vc-whpx/src/bridge.rs`, adapter list for
  the GUI from `pcap_findalldevs`.

### 9. Audio and USB
* **Audio**: Intel HDA controller (ICH6, 8086:2668) + a simple output codec
  (like QEMU's `hda-output`: one DAC, line out), 44.1/48 kHz 16-bit stereo
  output via WASAPI shared mode (`windows` crate). The codec is duplex (like
  `hda-duplex`): the ADC behind a mic-in pin gets the host's default
  microphone through WASAPI capture (`audio_in.rs`, opened only while the
  guest records; silence otherwise). Config `hardware.audio: bool` (default
  on for graphical VMs created by the wizard) and `hardware.audio_input: bool`
  (default off for privacy; CLI `set --audio-input on|off`).
  `vc-whpx/src/hda.rs` + `audio_out.rs` + `audio_in.rs`.
* **USB passthrough** (second step, own work package): xHCI controller
  (needed for USB 2/3 devices; UHCI tablet stays) + host access through
  **UsbDk** (loaded dynamically, like Npcap). GUI: USB menu in the display
  toolbar listing host devices, attach/detach at runtime; config keeps
  "auto-attach" filters (vendor:product).

### 3. Clipboard and shared folders
* **Shared folders**: virtio-fs device in the VMM (FUSE protocol over a
  virtqueue, served from a host directory, read-only option). Linux guests
  mount it with `mount -t virtiofs <tag> /mnt`; Windows guests need the
  virtio-win viofs driver + WinFsp (documented in `guest/windows`).
  Config `[[share]] tag, path, readonly`.
* **Clipboard** (text first): over GuestRPC. Windows: `vc-agent` gets
  `vc.clipboard.set` / pushes changes with an RPCI `vc.clipboard <text>`;
  Linux: open-vm-tools copy/paste (CPv4 over the DnD RPC channel) – larger,
  second step. GUI: toggle in Settings (off / host→guest / both).
  **Status**: Windows (vc-agent) and the host sync are done: RPCI `vc.clipboard.capability <app> 1`, `vc.clipboard.part|set <text>` (guest→host, chunked at 48 KiB), TCLO `vc.clipboard.push <text>` (host→guest), QMP `vc-clipboard-get`/`vc-clipboard-set`. Linux with open-vm-tools is done too (`crates/vc-whpx/src/dndcp.rs`, CP v4 over `copypaste.transport` to `toolbox-dnd`; the host answers `vmx.capability.copypaste_version` with 4, sends `Set_Option copypaste 1`, answers the guest's PING, polls `REQUEST_CLIPBOARD` once a second and pushes `RECV_CLIPBOARD`; text only, multi-packet both ways, up to ~4 MiB). Verified on Fedora 45 live (GNOME/Wayland, vmware-user runs on XWayland): guest to host, host to guest, umlauts, >64 KiB. Known quirk: the first host push after a cold boot was not pasted by GNOME Shell in three tries (later pushes work); `VC_DNDCP_TRACE=1` logs the packets.
  **Images (PNG), both directions**: the VMM keeps the PNG file as opaque bytes (no decoding in the VMM). Windows: `vc-agent` reads the registered clipboard format "PNG" or else `CF_DIB` (8/24/32 bit, converted with the `png` crate, already in the workspace through the GUI) and sends RPCI `vc.clipboard.img <i> <n> <base64 of 36 KiB>`; host to guest TCLO `vc.clipboard.imgpush <i> <n> <base64>`, the agent puts "PNG" + `CF_DIBV5` (alpha) on the clipboard (Windows derives `CF_DIB`/`CF_BITMAP`). Text wins when a clipboard has both. Limit 16 MiB PNG (bigger is logged and not shared). Linux: open-vm-tools `CPFORMAT_IMG_PNG` (6) in the CPClipboard, capability `DND_CP_CAP_IMAGE_CP` (bit 8) must be in our ping reply; the protocol caps a message at 4 MiB, so bigger PNGs are logged and not sent to Linux guests; vmware-user itself limits images to 4000x4000 and sends guest images only when built against GTK >= 4.6 (GTK 3 builds use the compat path). QMP: `vc-clipboard-get {"format":"image"}` adds `png` (base64), the reply always has `latest` ("text"/"image"); `vc-clipboard-set {"format":"image","png":<base64>}`; calls without `format` behave as before. Host GUI: arboard `get_image`/`set_image` (RGBA) + `png`, the host clipboard is only re-read for images when `GetClipboardSequenceNumber` changed. The Windows agent code is unit tested for the bitmap/PNG conversion only (no Windows guest run).

* **Drag and drop of files, host to guest**: files dropped on the display of a running VM (egui `dropped_files`; elsewhere a dropped `.vcraft` still imports) go over QMP `vc-drop-files {"paths":[..]}` into the guest, progress in `vc-drop-status`; GUI: status bar text + toast, folders are recursed (symlinks skipped, at most 20 000 entries). Windows: `vc-agent` takes TCLO `vc.file.start|dir|begin|part|end|done` (base64 chunks of 36 KiB, each acknowledged) into `Desktop\VirtualCraft Drops` (never overwrites, Explorer selects the first item), announced with RPCI `vc.file.capability <app> 1`, limit 4 GiB. Linux: open-vm-tools gets the files on its clipboard (CP v4 `RECV_CLIPBOARD` with the files inline as `CPFORMAT_FILECONTENTS`, `crates/vc-whpx/src/dndcp.rs`, `filedrop.rs`); vmware-user stages them and they are pasted with Ctrl+V in the guest's file manager (limit about 4 MB per drop; larger files: shared folder / virtio-fs). Verified on Fedora 45 live (GNOME/Wayland): two files incl. an umlaut name pasted into Nautilus with Ctrl+V (the host must announce `CAP_FILE_CONTENT_CP` in its ping reply, else vmware-user stages the files but never offers them; `VC_DROP=<secs>:<path>[|<path>]` in the `boot_uefi` example does a drop). The Windows agent path is unit tested only (no Windows guest run). **Why not a real drag and drop, why no HGFS server**: the drag (`SRC_DRAG_BEGIN` on `dnd.transport`) aborts the GTK 4 build of vmware-user (Fedora 45: uncaught `out_of_range` in `DnDUIX11::OnSrcDragBegin`, it never fills its staged-file list) and the GTK 3 one needs an X11 session; the file-list variant (`CPFORMAT_FILELIST`) makes the host write the files through the *guest's* HGFS server, reachable only via an `ft.transport` channel that open-vm-tools never registers over GuestRpc.

## Wave 3

### 1. Unattended installation
* Wizard: on the Windows and Ubuntu templates a section "Easy install":
  user name, password, computer name, language/keyboard (default: host),
  product key optional.
* Windows: `autounattend.xml` (skip OOBE, local account, bypass the Windows
  11 TPM/Secure-Boot checks not needed – we have TPM; install vc-agent
  from a second ISO via `FirstLogonCommands`) on a small generated ISO9660
  image attached as a second CD (`vc-core/src/iso9660.rs`, writer only).
* Ubuntu Server/Desktop (24.04+): cloud-init `autoinstall` on a `cidata`
  volume + kernel command line is not needed (Subiquity finds the volume).
* The generated media is detached automatically after the first successful
  boot to the installed disk.
* **Status (done)**: wizard card on Windows 11/10 and Ubuntu ISOs; setup disc `<bundle>/unattend/unattend.iso` attached as a read-only second CD (`vc-core/src/unattend.rs`, `iso9660.rs`). Windows edition comes from the key (generic Pro key by default); Ubuntu still asks "Continue with autoinstall?" once (no kernel command line control). **Automatic detach**: the disc holds the password, so the guest reports the end of the installation and the VMM (also without a GUI) ejects the disc through the media-change path, removes it from `vm.toml` (`unattend::take_setup_disc`; `[unattend] keep_media = true` opts out) and deletes `unattend.iso`. Signal: Windows - a last `FirstLogonCommand` writes `%ProgramData%\VirtualCraft\setup-done`, vc-agent sends RPCI `vc.setup.done` and removes the marker; Ubuntu - autoinstall `late-commands` install a first-boot unit that runs `vmware-rpctool "info-set guestinfo.vc.setup done"` (open-vm-tools); the host GuestRPC (`guest_rpc.rs`) accepts both. Without a signal (Windows without vc-agent) the disc stays and the user detaches it in Settings > Disks; a "guest OS detected" fallback was not added (the Ubuntu live installer already runs open-vm-tools, which would eject too early). Not verified with a real Windows/Ubuntu installation, only by unit tests.
