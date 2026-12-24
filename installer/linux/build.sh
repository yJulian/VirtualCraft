#!/usr/bin/env bash
# Builds the Linux packages:
#
#   installer/linux/build.sh [--skip-build]
#
# Result in target/installer:
#   VirtualCraft-<version>-linux-x86_64.tar.gz   unpack and run
#   virtualcraft_<version>_amd64.deb             Debian, Ubuntu and relatives
#
# --skip-build  package the existing release binaries
#
# The programs need at least the glibc of the system they are built on, so
# build releases on an old one. Needs dpkg-deb and binutils.
set -euo pipefail
umask 022

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
bin=${CARGO_TARGET_DIR:-$root/target}/release
out=$root/target/installer
programs=(virtualcraft virtualcraft-cli virtualcraft-vmm)

# Version of the GUI package (= workspace version).
version=$(cargo pkgid --locked -p virtualcraft)
version=${version##*[#@]}

if [ "${1:-}" != --skip-build ]; then
    cargo build --release --locked -p virtualcraft -p virtualcraft-cli -p virtualcraft-vmm
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# add_licenses <folder>
add_licenses() {
    install -d "$1"
    install -m 644 LICENSE-MIT LICENSE-APACHE firmware/LICENSE-edk2.txt "$1"
    install -m 644 firmware/README.md "$1/firmware.md"
}

# --- tar.gz

name=VirtualCraft-$version-linux-x86_64
dir=$work/$name
install -d "$dir"
for p in "${programs[@]}"; do
    install -m 755 "$bin/$p" "$dir/$p"
    strip "$dir/$p"
done
install -m 644 installer/README-portable.txt "$dir/README.txt"
add_licenses "$dir/licenses"
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"

# --- deb
# The programs find each other in their own folder, also through the links.

deb=$work/deb
install -d "$deb/usr/lib/virtualcraft" "$deb/usr/bin" "$deb/DEBIAN"
for p in "${programs[@]}"; do
    install -m 755 "$dir/$p" "$deb/usr/lib/virtualcraft/$p"
done
ln -s ../lib/virtualcraft/virtualcraft ../lib/virtualcraft/virtualcraft-cli "$deb/usr/bin/"
install -D -m 644 installer/linux/VirtualCraft.desktop "$deb/usr/share/applications/VirtualCraft.desktop"
install -D -m 644 installer/linux/virtualcraft.xml "$deb/usr/share/mime/packages/virtualcraft.xml"
install -D -m 644 assets/virtualcraft.png "$deb/usr/share/icons/hicolor/256x256/apps/virtualcraft.png"
add_licenses "$deb/usr/share/doc/virtualcraft"

glibc=$(objdump -T "$dir"/virtualcraft* | grep -oE 'GLIBC_[0-9.]+' | cut -d_ -f2 | sort -uV | tail -n 1)
# Before a release sorts "~", not "-": 1.0.0~rc.1 < 1.0.0.
debversion=${version/-/\~}
# The GUI loads the libraries for windows and graphics at run time, the
# command line works without them.
cat > "$deb/DEBIAN/control" <<EOF
Package: virtualcraft
Version: $debversion
Architecture: amd64
Maintainer: VirtualCraft <yJulian@users.noreply.github.com>
Homepage: https://github.com/yJulian/VirtualCraft
Section: otherosfs
Priority: optional
Installed-Size: $(du -sk --exclude=DEBIAN "$deb" | cut -f1)
Depends: libc6 (>= $glibc), libgcc-s1
Recommends: libgl1, libegl1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1, xdg-desktop-portal
Description: Virtual machine manager with its own VMM on KVM
 VirtualCraft creates and runs Windows and Linux virtual machines, with a
 desktop program (virtualcraft) and a command line (virtualcraft-cli).
 .
 Running VMs needs access to /dev/kvm, usually through the group "kvm".
EOF
dpkg-deb --root-owner-group --build "$deb" "$out/virtualcraft_${debversion}_amd64.deb" > /dev/null

ls -l "$out/$name.tar.gz" "$out/virtualcraft_${debversion}_amd64.deb"
