# Firmware

## UEFI (OVMF)

`OVMF_CODE.fd` and `OVMF_VARS.fd` are EDK2/OVMF builds for x86_64 (4 MiB flash, without Secure Boot/SMM),
taken from QEMU 11.1.0 (`share/edk2-x86_64-code.fd`, `share/edk2-i386-vars.fd`).
License: BSD-2-Clause-Patent and others, see `LICENSE-edk2.txt`.

## BIOS (SeaBIOS)

`bios-256k.bin` is SeaBIOS rel-1.17.0 and `vgabios-stdvga.bin` the SeaVGABIOS for the Bochs/QEMU standard VGA,
both prebuilt binaries shipped with QEMU 11.1.0 (`share/`). License: LGPLv3, source code at
<https://www.seabios.org/> (tag `rel-1.17.0`).

## Embedding

The files are embedded into `vc-whpx` at build time (feature `bundled-firmware`, enabled by default),
so VirtualCraft needs neither QEMU nor separate firmware files at runtime. Other firmware can still be used:
put `OVMF_CODE.fd` + `OVMF_VARS.fd` (or `bios-256k.bin` + `vgabios-stdvga.bin`) into the `firmware\` folder
next to the programs or set `VIRTUALCRAFT_FIRMWARE_DIR` – these take precedence.
