# Builds the VirtualCraft setup (per-user installation, no admin rights) and a
# ZIP file that runs without installation:
#
#   .\installer\build.ps1 [-SkipBuild] [-GuestAdditions] [-ZipOnly] [-Iscc <path to ISCC.exe>]
#
# Result: target\installer\VirtualCraft-Setup-<version>.exe
#         target\installer\VirtualCraft-<version>-windows-x86_64.zip
#
# -SkipBuild       package the existing target\release binaries
# -GuestAdditions  build the Windows Guest Additions ISO first (needs the WDK) and
#                  ship it; an ISO that already exists is shipped either way
# -ZipOnly         no setup, needs no Inno Setup
#
# Needs Inno Setup 6: winget install JRSoftware.InnoSetup

param(
    [switch]$SkipBuild,
    [switch]$GuestAdditions,
    [switch]$ZipOnly,
    [string]$Iscc
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path

function Find-Iscc {
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($hive in 'HKCU', 'HKLM') {
        foreach ($view in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
            $key = "${hive}:\$view\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1"
            $dir = (Get-ItemProperty $key -ErrorAction SilentlyContinue).InstallLocation
            if ($dir -and (Test-Path "$dir\ISCC.exe")) { return "$dir\ISCC.exe" }
        }
    }
    foreach ($dir in "$env:LOCALAPPDATA\Programs\Inno Setup 6", "${env:ProgramFiles(x86)}\Inno Setup 6", "$env:ProgramFiles\Inno Setup 6") {
        if (Test-Path "$dir\ISCC.exe") { return "$dir\ISCC.exe" }
    }
    throw 'Inno Setup 6 not found (winget install JRSoftware.InnoSetup, or pass -Iscc)'
}

if (-not $ZipOnly -and -not $Iscc) { $Iscc = Find-Iscc }

# Version of the GUI package (= workspace version).
$meta = cargo metadata --format-version 1 --no-deps --manifest-path "$root\Cargo.toml" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$version = ($meta.packages | Where-Object name -eq 'virtualcraft').version

if (-not $SkipBuild) {
    # .cargo\config.toml links the C runtime statically: no VC++ redistributable needed.
    cargo build --release --locked --manifest-path "$root\Cargo.toml" -p virtualcraft -p virtualcraft-cli -p virtualcraft-vmm
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}
if ($GuestAdditions) {
    & "$root\guest\windows\build-additions.ps1"
}

$bin = "$root\target\release"
foreach ($exe in 'virtualcraft.exe', 'virtualcraft-cli.exe', 'virtualcraft-vmm.exe') {
    if (-not (Test-Path "$bin\$exe")) { throw "$bin\$exe missing (build without -SkipBuild)" }
    # A dynamically linked C runtime would fail on machines without the redistributable.
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$bin\$exe"))
    if ($text -match '(?i)vcruntime140\.dll') { throw "$exe links the C runtime dynamically (stale build? see .cargo\config.toml)" }
}

$out = "$root\target\installer"
$name = "VirtualCraft-$version-windows-x86_64"
$stage = "$root\target\portable\$name"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $out, "$stage\licenses" | Out-Null
foreach ($exe in 'virtualcraft.exe', 'virtualcraft-cli.exe', 'virtualcraft-vmm.exe') { Copy-Item "$bin\$exe" $stage }
Copy-Item "$PSScriptRoot\README-portable.txt" "$stage\README.txt"
Copy-Item "$root\LICENSE-MIT", "$root\LICENSE-APACHE", "$root\firmware\LICENSE-edk2.txt" "$stage\licenses"
Copy-Item "$root\firmware\README.md" "$stage\licenses\firmware.md"
$iso = "$root\target\guest\VirtualCraft-GuestAdditions-Windows.iso"
if (Test-Path $iso) {
    New-Item -ItemType Directory "$stage\guest" | Out-Null
    Copy-Item $iso "$stage\guest"
}
Compress-Archive $stage "$out\$name.zip" -Force
Write-Host "ZIP:   $out\$name.zip"
if ($ZipOnly) { return }

& $Iscc /Q "/DAppVersion=$version" "/DBinDir=$bin" "/DOutputDir=$root\target\installer" "$PSScriptRoot\virtualcraft.iss"
if ($LASTEXITCODE -ne 0) { throw 'ISCC failed' }
Write-Host "Setup: $root\target\installer\VirtualCraft-Setup-$version.exe"
