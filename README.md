# VirtualCraft

VM-Verwaltung in Rust – mit **eigenem Hypervisor-Backend direkt auf der Windows Hypervisor Platform (WHPX)**, ohne QEMU. QEMU kann optional als zweites Backend dienen (für ISO-Installationen und Windows-Gäste; später auch für KVM/HVF auf Linux/macOS).

* `virtualcraft` – GUI: VM-Liste mit Live-Status, Live-Vorschau mit Maus-/Tastatureingabe, integrierte serielle Konsole für reine CLI-VMs, Erstellungs-Assistent, Einstellungen, Import/Export (auch per Drag & Drop)
* `virtualcraft-cli` – dieselben Funktionen auf der Kommandozeile, inkl. interaktiver Konsole
* `virtualcraft-vmm` – der native VM-Prozess (einer pro laufender VM, wird von GUI/CLI gestartet)

## Bauen

```powershell
cargo build --release
# Ergebnis: target\release\virtualcraft.exe, virtualcraft-cli.exe, virtualcraft-vmm.exe
```

Voraussetzung für das native Backend: Windows-Feature **„Windows-Hypervisorplattform“** (`optionalfeatures.exe` bzw. `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`). Die DLL wird erst zur Laufzeit geladen; ohne das Feature startet VirtualCraft trotzdem und zeigt den Grund an (`virtualcraft-cli host`).

## Schnellstart (CLI)

```powershell
# Linux-VM mit nativem Backend: Kernel + Initrd + neue 16-GiB-VHDX, nur Konsole
virtualcraft-cli create "Alpine" --kernel vmlinuz --initrd initramfs --copy-boot `
    --cmdline "root=/dev/vda rw" --headless --cpus 2 --memory 2G --disk-size 16G
virtualcraft-cli start Alpine --console      # Konsole verlassen: Strg+] oder F12
virtualcraft-cli stop Alpine                 # sauber herunterfahren (--force = ausschalten)

# Portabel machen und woanders direkt starten
virtualcraft-cli pack Alpine -o alpine.vcraft --compress
virtualcraft-cli run alpine.vcraft --console # importiert bei Bedarf und startet

virtualcraft-cli --help                      # alle Befehle: list, info, set, disk, screenshot, log, import, ...
```

## Architektur

```
apps/
  virtualcraft/        GUI (egui/eframe)
  virtualcraft-cli/    CLI (clap, crossterm)
  virtualcraft-vmm/    nativer VM-Prozess
crates/
  vc-core/             VM-Modell (vm.toml), Bundles, Bibliothek, .vcraft-Pakete,
                       Backend-Trait, Prozess-/Monitor-Steuerung (QMP-Client)
  vc-whpx/             nativer VMM auf WHPX: FFI, Gastspeicher, vCPUs, Geräte, Linux-Boot,
                       ACPI-Tabellen, Monitor-Server
  vc-disk/             Disk-Images in reinem Rust: VHDX (lesen/schreiben/erstellen), RAW
  vc-qemu/             optionales QEMU-Backend (WHPX/KVM/HVF/TCG)
  vc-backends/         Backend-Auswahl für GUI/CLI
```

**Jede laufende VM ist ein eigener Prozess**, der GUI und CLI überlebt. Er bietet auf `127.0.0.1`
einen QMP-kompatiblen JSON-Monitor (Status, Pause, Shutdown, Screenshot, Eingaben) und die serielle
Konsole über TCP. Die Zugangsdaten stehen in `<bundle>/.runtime/runtime.json`. GUI und CLI steuern
damit native und QEMU-VMs über denselben Code. Ein neues Backend (z.B. Hyper-V/WMI oder libvirt)
muss nur `vc_core::Backend::start` implementieren.

### Nativer VMM (vc-whpx)

| Bereich | Umsetzung |
|---|---|
| Hypervisor | `WinHvPlatform.dll` / `WinHvEmulation.dll` (dynamisch geladen), Partition, Speicher-Mapping, vCPU-Threads |
| CPU | 64-Bit-Long-Mode-Einstieg, SMP (INIT/SIPI über die lokale APIC-Emulation von WHPX), CPUID-/MSR-Exits |
| Zeitgeber | TSC-/APIC-Frequenz aus WHPX, an Linux über die VMware-kompatible Hypervisor-Schnittstelle gemeldet (kein PIT nötig) |
| Firmware-Tabellen | ACPI (RSDP/XSDT/FADT/MADT/DSDT mit `\_S5`) und MP-Tabelle |
| Geräte | IOAPIC, 16550-UART (Konsole), i8042 (Tastatur, Reset, Strg+Alt+Entf), CMOS-RTC, ACPI-PM (Poweroff/Reset), virtio-blk (virtio-mmio), linearer Framebuffer |
| Boot | Linux-Boot-Protokoll (bzImage + Initrd + Kernel-Parameter) |
| Herunterfahren | Host → Strg+Alt+Entf an den Gast, sein Neustart wird dann als Ausschalten behandelt. Gast-`poweroff` → ACPI S5 |

Die Grafikausgabe nutzt Linux' `simpledrm`/`efifb` auf dem Framebuffer (Kernel-Option
`CONFIG_DRM_SIMPLEDRM`, bei Alpine `modprobe simpledrm`). Tastatureingaben gehen als physische Tasten
weiter, das Tastaturlayout stellt man im Gast ein (z.B. `loadkeys de`).

**Noch nicht nativ:** BIOS/UEFI-Boot (ISO-Installationen, Windows-Gäste), Netzwerk, Maus,
differenzierende VHDX. Dafür das QEMU-Backend verwenden (`Backend = QEMU` bzw. „BIOS/UEFI“ im Assistenten).

## Formate

### VM-Bundle (`Name.vcvm/`)

Ein Ordner ist eine vollständige, portable VM:

```
Name.vcvm/
├── vm.toml        Konfiguration (Pfade relativ zum Bundle)
├── disks/         Disk-Images (VHDX, RAW, …)
├── boot/          Kernel/Initrd für den Direktstart
├── nvram/         UEFI-Variablen (QEMU)
└── .runtime/      Laufzeitdaten (runtime.json, Logs) – wird nie gepackt
```

Ein Bundle kann auf einen USB-Stick kopiert und dort per *Datei → VM-Bundle öffnen* oder
`virtualcraft-cli add <ordner>` eingebunden werden.

### Paket (`*.vcraft`)

Ein tar-Archiv, optional gzip-komprimiert:

```
virtualcraft-package.toml   Manifest (Format, Version, VM-Name/ID, Dateiliste, Größe) – immer zuerst
<Name>.vcvm/vm.toml
<Name>.vcvm/disks/…, boot/…, nvram/…
checksums.sha256            SHA-256 aller Dateien – immer zuletzt, wird beim Import geprüft
```

Disks, Kernel und Initrd, die außerhalb des Bundles liegen, werden beim Packen eingebettet. Ein Paket
enthält also immer alles Nötige. Beim Import werden Pfade auf Sicherheit geprüft (kein `..`),
Prüfsummen verifiziert, und bei bereits vorhandener VM-ID gibt es eine neue ID.

### Bibliothek / portabler Modus

Die VM-Liste steht in `%APPDATA%\VirtualCraft\library.toml`. Neue VMs landen in
`%USERPROFILE%\VirtualCraft\VMs`. Liegt eine Datei `virtualcraft.portable` neben den Programmen, wird alles
dort gespeichert (`library.toml`, `VMs\`), zum Mitnehmen auf einem USB-Stick. Alternativ:
Umgebungsvariable `VIRTUALCRAFT_HOME`.

## Entwicklung

```powershell
cargo test --workspace
# Nativen VMM direkt testen (serielle Konsole auf stdout):
cargo run -p vc-whpx --example boot_linux -- <bzImage> <initrd> <sekunden> "rdinit=/bin/sh"
#   Umgebungsvariablen: VC_CPUS, VC_DISK=<vhdx|img>, VC_FB=1, VC_INPUT="befehl1;befehl2"
cargo run -p vc-disk --example vhdx_interop -- create test.vhdx 128   # VHDX-Interop-Tests
```

## Roadmap

1. Netzwerk im nativen Backend (virtio-net + User-Mode-NAT)
2. UEFI-Boot im nativen Backend (OVMF), damit ISO-Installationen ohne QEMU laufen
3. virtio-input (Maus/Tablet) und virtio-gpu für die native Anzeige
4. KVM-Backend für Linux-Hosts (gleiches Gerätemodell wie vc-whpx)
5. Snapshots (VHDX-Differenzierung), Dateiverknüpfung für `.vcraft`
