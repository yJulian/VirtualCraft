#!/bin/bash
# Builds OVMF with Secure Boot (no SMM) for VirtualCraft, see firmware/README.md.
# Needs (Debian/Ubuntu, also under WSL): build-essential git python3 nasm acpica-tools uuid-dev
# Result: $WORK/edk2/Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd (+ OVMF_VARS.fd)
set -e
WORK=${WORK:-$HOME}
cd "$WORK"
[ -d edk2 ] || git clone --depth 1 --branch edk2-stable202608 https://github.com/tianocore/edk2.git
cd edk2
git submodule update --init --depth 1
make -C BaseTools -j"$(nproc)"
export PACKAGES_PATH=$PWD
source edksetup.sh
# No -D SMM_REQUIRE: the native VMM has no SMM, so the variable store is not SMM-protected.
build -a X64 -t GCC -b RELEASE -p OvmfPkg/OvmfPkgX64.dsc -n "$(nproc)" \
    -D FD_SIZE_4MB -D SECURE_BOOT_ENABLE -D TPM2_ENABLE \
    -D NETWORK_HTTP_BOOT_ENABLE -D NETWORK_TLS_ENABLE
ls -l Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd Build/OvmfX64/RELEASE_GCC/FV/OVMF_VARS.fd
