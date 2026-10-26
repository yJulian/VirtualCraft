# VirtualCraft

VM-Verwaltung in Rust – mit **eigenem Hypervisor-Backend direkt auf der Windows Hypervisor Platform (WHPX)**, ohne QEMU: **Windows- und Linux-Gäste** per **UEFI von Installations-ISOs** (OVMF ist eingebaut) oder Linux per Kernel-Direktstart, mit SATA/AHCI, virtio und **NAT-Netzwerk**. QEMU kann optional als zweites Backend dienen (BIOS-Boot; später auch KVM/HVF auf Linux/macOS).

* `virtualcraft` – GUI mit eigener Titelleiste (randloses Fenster, dunkles Design): VM-Liste mit Live-Status, Live-Vorschau mit Maus-/Tastatureingabe, integrierte serielle Konsole für reine CLI-VMs, Erstellungs-Assistent, Einstellungen, Import/Export (auch per Drag & Drop)
* `virtualcraft-cli` – dieselben Funktionen auf der Kommandozeile, inkl. interaktiver Konsole
* `virtualcraft-vmm` – der native VM-Prozess (einer pro laufender VM, wird von GUI/CLI gestartet)

## Bauen

```powershell
cargo build --release
# Ergebnis: target\release\virtualcraft.exe, virtualcraft-cli.exe, virtualcraft-vmm.exe
```

Voraussetzung für das native Backend: Windows-Feature **„Windows-Hypervisorplattform“** (`optionalfeatures.exe` bzw. `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`). Die DLL wird erst zur Laufzeit geladen; ohne das Feature startet VirtualCraft trotzdem und zeigt den Grund an (`virtualcraft-cli host`).

Die UEFI-Firmware (EDK2/OVMF, BSD-lizenziert, siehe `firmware/`) ist in die Programme eingebettet. Eine eigene
Firmware hat Vorrang: `OVMF_CODE.fd` + `OVMF_VARS.fd` in `VIRTUALCRAFT_FIRMWARE_DIR`, im Ordner `firmware\` neben den
Programmen oder im Programmordner.

## Schnellstart (CLI)

```powershell
# Installations-ISO nativ per UEFI booten: neue 16-GiB-VHDX, NAT, SSH-Weiterleitung Host:2222 → Gast:22
virtualcraft-cli create "Alpine" --iso alpine-virt.iso --disk-size 16G --cpus 2 --memory 2G --forward 2222:22
virtualcraft-cli start Alpine --console      # Konsole verlassen: Strg+] oder F12
virtualcraft-cli stop Alpine                 # sauber herunterfahren (--force = ausschalten)

# Windows-Installation (Windows 10/11, Server): SATA-Disk, DVD-Laufwerk, e1000-Netzwerk, RTC in Ortszeit
virtualcraft-cli create "Windows" --os windows --iso Win.iso --disk-size 64G --cpus 4 --memory 8G
virtualcraft-cli start Windows               # Anzeige und Eingabe im GUI (Registerkarte „Anzeige“)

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
  vc-hyperv/           Hyper-V-Backend (Generation 2, GPU-Partitionierung, Secure Boot/TPM)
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
| Zeitgeber | TSC-/APIC-Frequenz aus WHPX (VMware-kompatible Schnittstelle für Linux), ACPI-PM-Timer, PIT, CMOS-RTC mit periodischem Interrupt (Windows: Ortszeit) |
| Chipsatz | i440FX/PIIX-kompatibler PCI-Bus (Config-Mechanismus #1, BARs, 0xCF9-Reset), IOAPIC mit Level-Triggering (EOI), 8254-PIT, 8259-Platzhalter |
| ACPI/SMBIOS | RSDP/XSDT/FADT/FACS/MADT/DSDT mit PCI-Root (`_CRS`, `_PRT`), ISA-Geräten (Tastatur, Maus, RTC, PIT, COM1), Prozessor-Objekten, `\_S5`, festem Power-Button – eigener AML-Generator; SMBIOS 3.0 (System, Gehäuse, CPUs, Speicher) |
| UEFI | OVMF aus emuliertem CFI-Flash (Variablen persistent in `nvram/efivars.fd`), `fw_cfg` mit Speicherkarte, Bootreihenfolge und ACPI-Table-Loader |
| Speicher | AHCI-SATA-Controller (ICH9, MSI) mit ATA-Disks und ATAPI-DVD-Laufwerk; virtio-blk über virtio-pci (MSI-X) |
| Geräte | Intel e1000 (82540EM, Checksum-Offload, TSO) oder virtio-net, Bochs-VGA (UEFI-GOP), linearer Framebuffer (Direktstart), 16550-UART, i8042 mit PS/2-Tastatur und -Maus (Rad), USB-Tablet (UHCI, absolute Koordinaten) |
| Netzwerk | eingebauter NAT wie QEMUs „user“-Netz: DHCP (Gast 10.0.2.15), DNS über den Host-Resolver (10.0.2.3), TCP/UDP über Host-Sockets, 10.0.2.2 = Host-Loopback, TCP-Portweiterleitungen |
| Herunterfahren | Host → ACPI-Power-Button + Strg+Alt+Entf; ein dadurch ausgelöster Neustart gilt als Ausschalten. Gast-`poweroff` → ACPI S5 |

ISO-Images liegen nativ in einem ATAPI-DVD-Laufwerk am AHCI-Controller; OVMF bootet sie über El Torito.
Windows-Gäste bekommen SATA-Disks und eine e1000-Karte und kommen damit ohne Zusatztreiber aus (getestet:
Windows Server 2022 – Setup, unbeaufsichtigte Installation). Tastatureingaben gehen als physische Tasten
weiter, das Layout stellt man im Gast ein. Grafische VMs haben ein USB-Tablet: Der Mauszeiger im Gast steht
genau dort, wo er in der Vorschau ist (Windows, Linux und OVMF bringen die Treiber mit). Bis der Gast seinen
USB-Treiber geladen hat, dient eine PS/2-Maus als Ersatz.

**Noch nicht nativ:** BIOS-Boot, NVMe (wird als SATA emuliert), e1000e/RTL8139 (werden als e1000 emuliert),
Secure Boot/TPM (Windows 11 braucht dafür die bekannten Setup-Ausnahmen), USB-Geräte außer dem Tablet,
UDP-Portweiterleitungen, differenzierende VHDX. Dafür das QEMU-Backend verwenden.

### Hyper-V-Backend (GPU-Partitionierung)

Mit `backend = "hyperv"` (bzw. `--backend hyperv`, oder automatisch bei `--gpu partition`) läuft ein Bundle als
Hyper-V-VM der Generation 2. Damit gibt es, was WHPX nicht bietet:

* **GPU-P** – ein Anteil der Host-GPU für den Gast (`Get-VMHostPartitionableGpu` muss die GPU listen). Für
  Windows-Gäste kopiert VirtualCraft vor jedem Start bei Bedarf den Host-Grafiktreiber in den Gast
  (`System32\HostDriverStore`), auch nach Treiber-Updates. Maßgeblich ist das Paket, aus dem der laufende
  Kernel-Treiber des Hosts stammt – ein Gast mit dem Benutzermodus-Treiber eines älteren Pakets meldet Code 43.
* Secure Boot und ein virtuelles TPM für Windows-Gäste (Windows 11 ohne Setup-Ausnahmen).

VirtualCraft legt die Hyper-V-VM beim ersten Start an (Konfiguration im Bundle unter `.runtime\hyperv`, Notiz
`virtualcraft-id:<ID>`) und gleicht sie bei jedem Start mit `vm.toml` ab: CPUs, RAM, Disks, ISO, Netzwerk
(„Default Switch“), Bootreihenfolge, COM1 und GPU-Partition. Während die VM läuft, übersetzt ein
`virtualcraft-vmm --hyperv`-Prozess das VirtualCraft-Monitorprotokoll in Hyper-V-WMI: Status, Pause,
Herunterfahren über den Integrationsdienst, Vorschau über Hyper-V-Thumbnails, Tastatur (Scancodes) und
absolute Maus über die synthetischen Geräte, serielle Konsole über eine Named Pipe. GUI und CLI funktionieren
deshalb unverändert.

Hyper-V braucht Administratorrechte: Ohne weitere Einrichtung fragt Windows beim VM-Start per UAC nach.
`virtualcraft-cli hyperv-setup` (bzw. *Datei → Hyper-V einrichten*) nimmt das Konto einmalig in die Gruppe
„Hyper-V-Administratoren“ auf; nach dem nächsten Anmelden starten VMs ohne Abfrage.

Bisher getestet mit Intel Iris Xe auf Windows 11 (Build 26300): VM-Anlage, Treiber-Übertragung, Boot von einer
VirtualCraft-VHDX, Vorschau, Tastatur, Herunterfahren; in einem Windows-11-Gast läuft die GPU-Partition
(„Intel Iris Xe Graphics“, Status OK).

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
#   .iso = DVD-Laufwerk; VC_SATA, VC_NIC=e1000, VC_MEM, VC_CPUS, VC_SHOTS=<n> (Screenshot alle n s),
#   VC_KEYS="5:spc;30:ret" (Tasten nach Zeitplan), VC_KEYS_AFTER=<Text> (Zeitplan ab serieller Ausgabe)
#   Gast-Neustarts starten die VM neu – komplette Installationen laufen durch
#   VC_TRACE=<n> protokolliert die ersten n VM-Exits sowie Flash- und virtio-blk-Zugriffe,
#   VC_TRACE_AHCI alle AHCI-Befehle und Interrupts
cargo run -p vc-disk --example vhdx_interop -- create test.vhdx 128   # VHDX-Interop-Tests
```

## Roadmap

1. NVMe, USB-Durchreichung / weitere USB-Geräte
2. Secure Boot + TPM 2.0 für Windows 11 ohne Ausnahmen
3. KVM-Backend für Linux-Hosts (gleiches Gerätemodell wie vc-whpx)
4. Snapshots (VHDX-Differenzierung), Dateiverknüpfung für `.vcraft`
