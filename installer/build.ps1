# Builds the VirtualCraft setup (per-user installation, no admin rights):
#
#   .\installer\build.ps1 [-SkipBuild] [-GuestAdditions] [-Iscc <path to ISCC.exe>]
#
# Result: target\installer\VirtualCraft-Setup-<version>.exe
#
# -SkipBuild       package the existing target\release binaries
# -GuestAdditions  build the Windows Guest Additions ISO first (needs the WDK) and
#                  ship it; an ISO that already exists is shipped either way
#
# Needs Inno Setup 6: winget install JRSoftware.InnoSetup

param(
    [switch]$SkipBuild,
    [switch]$GuestAdditions,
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

if (-not $Iscc) { $Iscc = Find-Iscc }

# Version of the GUI package (= workspace version).
$meta = cargo metadata --format-version 1 --no-deps --manifest-path "$root\Cargo.toml" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$version = ($meta.packages | Where-Object name -eq 'virtualcraft').version

if (-not $SkipBuild) {
    # .cargo\config.toml links the C runtime statically: no VC++ redistributable needed.
    cargo build --release --manifest-path "$root\Cargo.toml" -p virtualcraft -p virtualcraft-cli -p virtualcraft-vmm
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

& $Iscc /Q "/DAppVersion=$version" "/DBinDir=$bin" "/DOutputDir=$root\target\installer" "$PSScriptRoot\virtualcraft.iss"
if ($LASTEXITCODE -ne 0) { throw 'ISCC failed' }
Write-Host "Setup: $root\target\installer\VirtualCraft-Setup-$version.exe"
