# Firmware

## UEFI (OVMF)

`OVMF_CODE.fd` and `OVMF_VARS.fd` are EDK2/OVMF builds for x86_64 (4 MiB flash, without Secure Boot/SMM),
taken from QEMU 11.1.0 (`share/edk2-x86_64-code.fd`, `share/edk2-i386-vars.fd`).
License: BSD-2-Clause-Patent and others, see `LICENSE-edk2.txt`.

`OVMF_CODE.fd` is modified: the boot logo (the TianoCore logo, an 8-bit HII image in the resources of
`LogoDxe.efi`, FFS file F74D20EE-37E7-48FC-97F7-9B1047749C69) was replaced by the VirtualCraft logo
(`assets\boot-logo.bmp`, 193x58). Linux guests show the same image via the ACPI BGRT table. The rest of
the image is unchanged (same size, same layout; only the LZMA-compressed FVMAIN_COMPACT volume was repacked).
The result is built reproducibly from the original QEMU 11.1.0 `edk2-x86_64-code.fd` like this:

    .\assets\make-boot-logo.ps1                      # renders assets\boot-logo.bmp (24 bit, black background)
    cd tools\ovmf-logo
    cargo run --release -- patch <original edk2-x86_64-code.fd> ..\..\assets\boot-logo.bmp ..\..\firmware\OVMF_CODE.fd

`tools\ovmf-logo` (own Cargo workspace, uses liblzma via `xz2`) parses the flash image, unpacks the DXE volume,
swaps the image (quantized to 256 colors; at most 11194 pixels fit into the slot, same as the original 193x58),
repacks it with LZMA, fixes the FFS/section headers and verifies the result by parsing it again.
`ovmf-logo dump` lists the volumes and `ovmf-logo extract <fd> <out.bmp>` writes the current logo as BMP.
Patching an already patched image works as well.

## BIOS (SeaBIOS)

`bios-256k.bin` is SeaBIOS rel-1.17.0 and `vgabios-stdvga.bin` the SeaVGABIOS for the Bochs/QEMU standard VGA,
both prebuilt binaries shipped with QEMU 11.1.0 (`share/`). License: LGPLv3, source code at
<https://www.seabios.org/> (tag `rel-1.17.0`).

## Embedding

The files are embedded into `vc-whpx` at build time (feature `bundled-firmware`, enabled by default),
so VirtualCraft needs neither QEMU nor separate firmware files at runtime. Other firmware can still be used:
put `OVMF_CODE.fd` + `OVMF_VARS.fd` (or `bios-256k.bin` + `vgabios-stdvga.bin`) into the `firmware\` folder
next to the programs or set `VIRTUALCRAFT_FIRMWARE_DIR` – these take precedence.
