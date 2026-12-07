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

## UEFI Secure Boot

`OVMF_CODE.secboot.fd` is OVMF built from EDK2 `edk2-stable202608` with `SECURE_BOOT_ENABLE` and `TPM2_ENABLE`
(otherwise like above, same 4 MiB layout, same VirtualCraft boot logo), but **without `SMM_REQUIRE`**: the native
VMM has no SMM emulation, so the variable store is not protected by SMM. Secure Boot is still enforced (image
verification against PK/KEK/db/dbx), but code running in the guest at ring 0 can write the flash directly.
That is acceptable for a VM manager; it is what QEMU does without `-machine smm=on`. (QEMU's own
`edk2-x86_64-secure-code.fd` needs SMM and does not boot here.) It is used when `hardware.secure_boot = true`
in `vm.toml`; the variable store (`nvram/efivars.fd`) is then created from `OVMF_VARS.fd` plus the enrolled keys.

Build (tested under WSL Ubuntu; needs `build-essential git python3 nasm acpica-tools uuid-dev`, about 5 minutes):

    wsl -- bash tools/ovmf-build/build-secboot.sh            # -> ~/edk2/Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd
    cd tools\ovmf-logo
    cargo run --release -- patch <that OVMF_CODE.fd> ..\..\assets\boot-logo.bmp ..\..\firmware\OVMF_CODE.secboot.fd

The `OVMF_VARS.fd` of this build is identical in layout to the bundled one (empty store, authenticated variable
format), so a single template serves both firmware builds.

### Enrolled keys (`firmware\secureboot\*.der`)

`crates/vc-whpx/src/secureboot.rs` writes the authenticated variables straight into the variable store
(no `EnrollDefaultKeys.efi` needed); `cargo run --release -p vc-whpx --example secureboot_vars -- OVMF_VARS.fd out.fd`
does it on the command line (`--list` shows the contents of a store).

| Variable | Contents |
|---|---|
| PK | `VirtualCraftPK.der`, a self-signed "VirtualCraft Platform Key" (RSA 2048, 30 years; the private key was discarded) |
| KEK | Microsoft Corporation KEK CA 2011, Microsoft Corporation KEK 2K CA 2023 |
| db | Microsoft Windows Production PCA 2011, Microsoft Corporation UEFI CA 2011, Windows UEFI CA 2023, Microsoft UEFI CA 2023, Microsoft Option ROM UEFI CA 2023 |
| dbx | empty (Microsoft's revocation list can be applied by Windows Update / `fwupd` from within the guest) |

The Microsoft certificates are public and come from Microsoft's repository
<https://github.com/microsoft/secureboot_objects> (`PreSignedObjects/KEK/Certificates`, `PreSignedObjects/DB/Certificates`,
downloaded 2026-12-07). The PK was generated with `openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 10950
-subj "/CN=VirtualCraft Platform Key/O=VirtualCraft" -outform DER`.
Because the private key does not exist, the guest cannot replace PK/KEK through signed updates by us; keys can still be
changed via the firmware setup (Device Manager / Secure Boot Configuration) in Custom Mode, or by clearing the VM's variables.
## BIOS (SeaBIOS)

`bios-256k.bin` is SeaBIOS rel-1.17.0 and `vgabios-stdvga.bin` the SeaVGABIOS for the Bochs/QEMU standard VGA,
both prebuilt binaries shipped with QEMU 11.1.0 (`share/`). License: LGPLv3, source code at
<https://www.seabios.org/> (tag `rel-1.17.0`).

## Embedding

The files are embedded into `vc-whpx` at build time (feature `bundled-firmware`, enabled by default),
so VirtualCraft needs neither QEMU nor separate firmware files at runtime. Other firmware can still be used:
put `OVMF_CODE.fd` + `OVMF_VARS.fd` (or `bios-256k.bin` + `vgabios-stdvga.bin`) into the `firmware\` folder
next to the programs or set `VIRTUALCRAFT_FIRMWARE_DIR` – these take precedence.
