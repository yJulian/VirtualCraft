# VirtualCraft

VM-Verwaltung in Rust – mit **eigenem Hypervisor-Backend direkt auf der Windows Hypervisor Platform (WHPX)**, ohne QEMU: Linux per Kernel-Direktstart oder per **UEFI von Installations-ISOs**, mit **NAT-Netzwerk**. QEMU kann optional als zweites Backend dienen (BIOS-Boot, Windows-Setup; später auch KVM/HVF auf Linux/macOS).

* `virtualcraft` – GUI: VM-Liste mit Live-Status, Live-Vorschau mit Maus-/Tastatureingabe, integrierte serielle Konsole für reine CLI-VMs, Erstellungs-Assistent, Einstellungen, Import/Export (auch per Drag & Drop)
* `virtualcraft-cli` – dieselben Funktionen auf der Kommandozeile, inkl. interaktiver Konsole
* `virtualcraft-vmm` – der native VM-Prozess (einer pro laufender VM, wird von GUI/CLI gestartet)

## Bauen

```powershell
cargo build --release
# Ergebnis: target\release\virtualcraft.exe, virtualcraft-cli.exe, virtualcraft-vmm.exe
```

Voraussetzung für das native Backend: Windows-Feature **„Windows-Hypervisorplattform“** (`optionalfeatures.exe` bzw. `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`). Die DLL wird erst zur Laufzeit geladen; ohne das Feature startet VirtualCraft trotzdem und zeigt den Grund an (`virtualcraft-cli host`).

Für UEFI-Boot braucht der native Backend die EDK2/OVMF-Firmware (`OVMF_CODE.fd` + `OVMF_VARS.fd`, BSD-lizenziert). Gesucht wird in
`VIRTUALCRAFT_FIRMWARE_DIR`, im Ordner `firmware\` neben den Programmen, im Programmordner und – falls vorhanden – im
`share`-Ordner einer QEMU-Installation (`edk2-x86_64-code.fd`/`edk2-i386-vars.fd`). QEMU selbst wird dafür nicht benutzt.

## Schnellstart (CLI)

```powershell
# Installations-ISO nativ per UEFI booten: neue 16-GiB-VHDX, NAT, SSH-Weiterleitung Host:2222 → Gast:22
virtualcraft-cli create "Alpine" --iso alpine-virt.iso --disk-size 16G --cpus 2 --memory 2G --forward 2222:22
virtualcraft-cli start Alpine --console      # Konsole verlassen: Strg+] oder F12
virtualcraft-cli stop Alpine                 # sauber herunterfahren (--force = ausschalten)

# Linux per Kernel-Direktstart (ohne Firmware): Kernel + Initrd, nur Konsole
virtualcraft-cli create "Mini" --kernel vmlinuz --initrd initramfs --copy-boot `
    --cmdline "root=/dev/vda rw" --headless --disk-size 4G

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
| CPU | Reset-Vektor (UEFI) oder 64-Bit-Einstieg (Kernel-Direktstart), SMP über die APIC-Emulation von WHPX, CPUID-/MSR-Exits |
| Zeitgeber | TSC-/APIC-Frequenz aus WHPX (VMware-kompatible Schnittstelle für Linux), ACPI-PM-Timer, CMOS-RTC |
| Chipsatz | i440FX/PIIX-kompatibler PCI-Bus (Config-Mechanismus #1, BARs, 0xCF9-Reset), IOAPIC, 8259-Platzhalter |
| ACPI | RSDP/XSDT/FADT/FACS/MADT/DSDT mit PCI-Root (`_CRS`, `_PRT`), `\_S5`, festem Power-Button – eigener AML-Generator |
| UEFI | OVMF aus emuliertem CFI-Flash (Variablen persistent in `nvram/efivars.fd`), `fw_cfg` mit Speicherkarte, Bootreihenfolge und ACPI-Table-Loader |
| Geräte | virtio-blk und virtio-net über virtio-pci (MSI-X), Bochs-VGA (UEFI-GOP), linearer Framebuffer (Direktstart), 16550-UART, i8042-Tastatur |
| Netzwerk | eingebauter NAT wie QEMUs „user“-Netz: DHCP (Gast 10.0.2.15), DNS über den Host-Resolver (10.0.2.3), TCP/UDP über Host-Sockets, 10.0.2.2 = Host-Loopback, TCP-Portweiterleitungen |
| Herunterfahren | Host → ACPI-Power-Button + Strg+Alt+Entf; ein dadurch ausgelöster Neustart gilt als Ausschalten. Gast-`poweroff` → ACPI S5 |

ISO-Images werden nativ als schreibgeschütztes virtio-Laufwerk eingebunden. OVMF bootet sie über El Torito
bzw. die Hybrid-Partitionstabelle, Linux-Installer finden ihr Medium über `virtio_blk`. Tastatureingaben
gehen als physische Tasten weiter, das Tastaturlayout stellt man im Gast ein (z.B. `loadkeys de`).

**Noch nicht nativ:** BIOS-Boot, Windows-Setup (braucht SATA/AHCI oder NVMe – Windows hat keine
virtio-Treiber an Bord), Maus/Tablet, UDP-Portweiterleitungen, differenzierende VHDX. Dafür das
QEMU-Backend verwenden (`--backend qemu` bzw. Backend „QEMU“ im Assistenten).

## Formate

### VM-Bundle (`Name.vcvm/`)

Ein Ordner ist eine vollständige, portable VM:

```
Name.vcvm/
├── vm.toml        Konfiguration (Pfade relativ zum Bundle)
├── disks/         Disk-Images (VHDX, RAW, …)
├── boot/          Kernel/Initrd für den Direktstart
├── nvram/         UEFI-Variablen (efivars.fd)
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
#   Umgebungsvariablen: VC_CPUS, VC_DISK=<vhdx|img>, VC_FB=1, VC_NET=1, VC_INPUT="befehl1;befehl2"
cargo run -p vc-whpx --example boot_uefi -- OVMF_CODE.fd vars.fd <sekunden> shot.png [disk.vhdx|install.iso ...]
#   VC_TRACE=<n> protokolliert die ersten n VM-Exits sowie Flash- und virtio-blk-Zugriffe
cargo run -p vc-disk --example vhdx_interop -- create test.vhdx 128   # VHDX-Interop-Tests
```

## Roadmap

1. AHCI/NVMe-Controller, damit Windows-Setup nativ läuft (plus SMBIOS-Tabellen)
2. virtio-input bzw. USB-Tablet für Maus in der Vorschau
3. KVM-Backend für Linux-Hosts (gleiches Gerätemodell wie vc-whpx)
4. Snapshots (VHDX-Differenzierung), Dateiverknüpfung für `.vcraft`
