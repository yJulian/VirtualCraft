VirtualCraft - runs without installation

  virtualcraft       the desktop program
  virtualcraft-cli   the command line (virtualcraft-cli --help)
  virtualcraft-vmm   runs the VMs; keep it next to the other two

Windows needs the feature "Windows Hypervisor Platform" (optionalfeatures.exe),
Linux access to /dev/kvm (usually membership in the group "kvm").
"virtualcraft-cli host" shows whether this computer is ready.

Settings and VMs go to your user folder, as with the installed version. To keep
them next to the programs instead, for example on a USB drive, create an empty
file named "virtualcraft.portable" in this folder before the first start.

Documentation and source code: https://github.com/yJulian/VirtualCraft
