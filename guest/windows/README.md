# VirtualCraft Guest Additions for Windows

For Windows 10/11 and Server 2016+ (x64) guests on the native backend with the VMware SVGA adapter
(`--video vmware`):

* `vcdisp/` – **vcdisp**, a WDDM display-only driver (KMDOD) for the SVGA adapter: modes through the SVGA
  registers, the desktop is presented into the video memory, and a private escape adds an arbitrary custom
  mode.
* `../../apps/vc-agent` – **vc-agent**, a small user-session agent. It speaks the VMware GuestRPC protocol over
  the backdoor port (like open-vm-tools on Linux), so the host needs nothing new: on "DisplayTopology_Set" it
  adds the size as custom mode in vcdisp and switches to it. The display therefore follows the VirtualCraft
  window ("Resize guest with window"). It also shares the text clipboard and takes files that are dropped
  on the VM window in VirtualCraft: they arrive in the folder "VirtualCraft Drops" on the Desktop and
  Explorer shows them.
  After a live snapshot was restored it sets the clock to the host's time: setting the clock needs rights the
  user's session does not have, so the same program also runs as the service `VirtualCraftClock`.
* `install.cmd` – installs both (run as administrator in the guest, then restart).

## Building

Needs Visual Studio with the C++ tools and the Windows Driver Kit (WDK 10.0.26100 or later; the MSBuild
integration is not needed):

```powershell
.\guest\windows\build-additions.ps1
# -> target\guest\VirtualCraft-GuestAdditions-Windows.iso
```

Attach the ISO to the VM (`virtualcraft-cli disk attach <vm> <iso>`) and run `install.cmd` from it.

## Signing

The driver is **test-signed** with a certificate created on the build machine ("CN=VirtualCraft Test
Signing", current user's store). `install.cmd` imports it into the guest and enables test signing
(`bcdedit /set testsigning on`, a "Test Mode" watermark appears; Secure Boot must be off – the VirtualCraft
OVMF does not enforce it). Releasing the driver for normal use needs Microsoft attestation signing.

## Debugging

The driver writes progress and errors to the VMM's debug console port (0x402). Start the VM with the
environment variable `VC_BIOS_LOG=1` to see them in `.runtime\process.log` of the VM bundle. The agent logs
to `%TEMP%\vc-agent.log` in the guest.
## Memory ballooning

New VMs get a virtio-balloon device (Settings > Hardware > Memory balloon) so the guest can give unused memory
back to the host (`virtualcraft-cli balloon <vm> 2G`, QMP `balloon`) and, with free page reporting, by itself.
Linux guests have the driver built in. Windows needs the **balloon driver of virtio-win** (`Balloon\<os>\amd64`
on the virtio-win ISO, install `blnsvr.exe` as service to get memory statistics): without it the device
stays idle and costs nothing. The Windows driver supports inflate/deflate and statistics, not free page reporting.
