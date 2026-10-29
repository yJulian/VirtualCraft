# Builds the VirtualCraft Guest Additions for Windows and packs them into an
# ISO image: display driver (test-signed), agent, certificate, install.cmd.
#
#   .\build-additions.ps1 [-Iso <path>] [-Extra <file>...]
#
# -Extra adds further files to the ISO root (e.g. an Autounattend.xml).

param(
    [string]$Iso = "$PSScriptRoot\..\..\target\guest\VirtualCraft-GuestAdditions-Windows.iso",
    [string[]]$Extra = @()
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\..\.."
$out = "$root\target\guest\windows"

& "$PSScriptRoot\vcdisp\build.ps1" -OutDir $out
# Static C runtime: a fresh Windows has no VC++ redistributable.
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release -p vc-agent --manifest-path "$root\Cargo.toml" --target-dir "$root\target\guest\cargo"
Remove-Item Env:RUSTFLAGS
if ($LASTEXITCODE -ne 0) { throw "agent build failed" }

$stage = "$root\target\guest\stage"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory $stage | Out-Null
foreach ($f in 'vcdisp.sys', 'vcdisp.inf', 'vcdisp.cat', 'VirtualCraftTest.cer') { Copy-Item "$out\$f" $stage }
Copy-Item "$root\target\guest\cargo\release\vc-agent.exe" $stage
Copy-Item "$PSScriptRoot\install.cmd" $stage
foreach ($f in $Extra) { Copy-Item $f $stage }

# ISO 9660 + Joliet image through the IMAPI2 file system COM objects.
if (-not ('VcIsoWriter' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class VcIsoWriter {
    public static void Write(object stream, string path, int blockSize, int blocks) {
        IStream s = (IStream)stream;
        byte[] buf = new byte[blockSize];
        using (FileStream f = File.Create(path)) {
            for (int i = 0; i < blocks; i++) {
                s.Read(buf, blockSize, IntPtr.Zero);
                f.Write(buf, 0, blockSize);
            }
        }
    }
}
'@
}
$fs = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fs.FileSystemsToCreate = 3 # ISO 9660 | Joliet
$fs.VolumeName = 'VCRAFT_GA'
$fs.Root.AddTree($stage, $false)
$result = $fs.CreateResultImage()
$Iso = [IO.Path]::GetFullPath($Iso)
[VcIsoWriter]::Write($result.ImageStream, $Iso, $result.BlockSize, $result.TotalBlocks)
Write-Host "Guest Additions: $Iso"
