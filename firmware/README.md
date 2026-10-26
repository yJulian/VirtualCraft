# UEFI-Firmware (OVMF)

`OVMF_CODE.fd` und `OVMF_VARS.fd` sind EDK2/OVMF-Builds für x86_64 (4-MiB-Flash, ohne Secure Boot/SMM),
übernommen aus QEMU 11.1.0 (`share/edk2-x86_64-code.fd`, `share/edk2-i386-vars.fd`).
Lizenz: BSD-2-Clause-Patent und weitere, siehe `LICENSE-edk2.txt`.

Die Dateien werden beim Bauen in `vc-whpx` eingebettet (Feature `bundled-firmware`, standardmäßig an),
VirtualCraft braucht zur Laufzeit also weder QEMU noch separate Firmware-Dateien. Eine andere Firmware
lässt sich trotzdem verwenden: `OVMF_CODE.fd` + `OVMF_VARS.fd` in den Ordner `firmware\` neben den
Programmen legen oder `VIRTUALCRAFT_FIRMWARE_DIR` setzen – diese haben Vorrang.
