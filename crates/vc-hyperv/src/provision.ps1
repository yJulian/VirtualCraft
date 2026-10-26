# VirtualCraft: creates or updates the Hyper-V VM of a bundle and starts it.
# Input comes from VC_* environment variables (see provision.rs), progress
# goes to stderr, the result is one JSON line on stdout.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Import-Module Hyper-V -ErrorAction Stop

function Log([string]$message) { [Console]::Error.WriteLine($message) }

# GPU-P in Windows guests needs the host's GPU driver: its DriverStore folder
# goes to System32\HostDriverStore\FileRepository, files the driver installed
# elsewhere (System32, SysWOW64) to the same place in the guest. Done with
# the guest disk mounted on the host, only when the host driver changed.
function Copy-GpuDriver($HostGpu, [string]$Vhd) {
    if ($HostGpu.Name -notmatch 'VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { throw "Unbekannte GPU: $($HostGpu.Name)" }
    $pciId = "VEN_$($Matches[1])&DEV_$($Matches[2])"
    $driver = Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceID -like "PCI\$pciId*" } | Select-Object -First 1
    if (-not $driver) { throw "Treiber der Host-GPU ($pciId) nicht gefunden" }
    # The package the running kernel driver comes from. The WMI file list can
    # still point to an older package after a driver update, and a guest user
    # mode driver that doesn't match the host kernel driver fails (code 43).
    $service = (Get-PnpDeviceProperty -InstanceId $driver.DeviceID -KeyName DEVPKEY_Device_Service).Data
    $kmd = (Get-CimInstance Win32_SystemDriver -Filter "Name='$service'").PathName -replace '^\\\?\?\\', ''
    $storePrefix = "$env:SystemRoot\System32\DriverStore\"
    if ($kmd -notlike "$storePrefix*") { throw "Kernel-Treiber der Host-GPU liegt nicht im DriverStore: $kmd" }
    $activePackage = ($kmd.Substring($storePrefix.Length) -split '\\')[0..1] -join '\'
    $stamp = "$($driver.DriverProviderName) $($driver.DeviceName) $($driver.DriverVersion) $activePackage"

    Log "Binde Gast-Disk ein, um den GPU-Treiber zu übertragen ..."
    $disk = Mount-VHD -Path $Vhd -Passthru | Get-Disk
    try {
        $root = $null
        foreach ($part in ($disk | Get-Partition | Where-Object { $_.Size -gt 4GB })) {
            if (-not $part.DriveLetter -or $part.DriveLetter -eq "`0") {
                $part | Add-PartitionAccessPath -AssignDriveLetter
                $part = $part | Get-Partition
            }
            if ($part.DriveLetter -and (Test-Path "$($part.DriveLetter):\Windows\System32")) {
                $root = "$($part.DriveLetter):"
                break
            }
        }
        if (-not $root) {
            Log 'Hinweis: Windows ist noch nicht installiert – GPU-Treiber werden beim nächsten Start übertragen'
            return
        }
        $hostStore = "$root\Windows\System32\HostDriverStore"
        $stampFile = "$hostStore\virtualcraft-gpu.txt"
        if ((Test-Path $stampFile) -and ((Get-Content $stampFile -Raw).Trim() -eq $stamp)) {
            Log "GPU-Treiber im Gast ist aktuell ($stamp)"
            return
        }
        Log "Übertrage GPU-Treiber: $stamp"
        $files = Get-CimInstance Win32_PnPSignedDriverCIMDataFile |
            Where-Object { $_.Antecedent.DeviceID -eq $driver.DeviceID } |
            ForEach-Object { $_.Dependent.Name }
        $copied = @{}
        $files = @("$storePrefix$activePackage") + @($files)
        foreach ($file in $files) {
            if ($file -like "$storePrefix*") {
                # FileRepository\<package folder>: copy the whole package once
                $package = ($file.Substring($storePrefix.Length) -split '\\')[0..1] -join '\'
                if (-not $copied[$package]) {
                    $target = "$hostStore\$package"
                    # Into the parent: merges into an existing package folder
                    # instead of nesting a copy inside it.
                    New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
                    Copy-Item -Path "$storePrefix$package" -Destination (Split-Path $target) -Recurse -Force
                    $copied[$package] = $true
                }
            } elseif (Test-Path $file) {
                $target = $root + $file.Substring(2)
                New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
                Copy-Item -Path $file -Destination $target -Force
            }
        }
        Set-Content -Path $stampFile -Value $stamp
        Log "GPU-Treiber übertragen ($($copied.Count) Paket(e), $($files.Count) Dateien)"
    } finally {
        Dismount-VHD -Path $Vhd
    }
}

# Hyper-V's built-in NAT switch ("Default Switch") has a fixed id.
$DefaultSwitchId = 'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'

$tag = "virtualcraft-id:$env:VC_ID"
$vm = Get-VM | Where-Object { $_.Notes -like "*$tag*" } | Select-Object -First 1
if ($vm -and $vm.State -ne 'Off') {
    Log "Hyper-V-VM läuft bereits – verbinde"
    @{ id = $vm.Id.Guid; started = $false } | ConvertTo-Json -Compress
    return
}

$memory = [int64]$env:VC_MEMORY_MB * 1MB
if (-not $vm) {
    Log "Lege Hyper-V-VM '$env:VC_NAME' an ..."
    New-Item -ItemType Directory -Force -Path $env:VC_VM_DIR | Out-Null
    $vm = New-VM -Name $env:VC_NAME -Generation 2 -MemoryStartupBytes $memory -NoVHD -Path $env:VC_VM_DIR
    Set-VM -VM $vm -Notes "Von VirtualCraft verwaltet – Einstellungen bitte in VirtualCraft ändern.`n$tag"
}

Log "Konfiguriere: $env:VC_CPUS vCPU, $env:VC_MEMORY_MB MiB"
if ($vm.Name -ne $env:VC_NAME) { Rename-VM -VM $vm -NewName $env:VC_NAME }
Set-VMProcessor -VM $vm -Count ([int]$env:VC_CPUS)
Set-VMMemory -VM $vm -DynamicMemoryEnabled $false -StartupBytes $memory
Set-VM -VM $vm -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled

# Storage: attach exactly the bundle's disks and ISO.
Get-VMHardDiskDrive -VM $vm | Remove-VMHardDiskDrive
Get-VMDvdDrive -VM $vm | Remove-VMDvdDrive
$disks = @()
foreach ($path in ($env:VC_DISKS -split "`n" | Where-Object { $_ })) {
    Log "Disk: $path"
    $disks += Add-VMHardDiskDrive -VM $vm -Path $path -Passthru
}
$dvd = $null
if ($env:VC_ISO) {
    Log "DVD: $env:VC_ISO"
    $dvd = Add-VMDvdDrive -VM $vm -Path $env:VC_ISO -Passthru
}
foreach ($path in ($env:VC_DVDS -split "`n" | Where-Object { $_ })) {
    Log "DVD: $path"
    Add-VMDvdDrive -VM $vm -Path $path | Out-Null
}

# Network: keep the adapter (stable MAC for the guest), only (dis)connect it.
$nic = Get-VMNetworkAdapter -VM $vm | Select-Object -First 1
if ($env:VC_NETWORK -eq '1') {
    $switch = Get-VMSwitch -Id $DefaultSwitchId -ErrorAction SilentlyContinue
    if (-not $switch) { $switch = Get-VMSwitch | Select-Object -First 1 }
    if (-not $switch) { throw 'Kein Hyper-V-Switch vorhanden (der Default Switch fehlt)' }
    if ($nic) { Connect-VMNetworkAdapter -VMNetworkAdapter $nic -SwitchName $switch.Name }
    else { Add-VMNetworkAdapter -VM $vm -SwitchName $switch.Name }
} elseif ($nic) {
    Disconnect-VMNetworkAdapter -VMNetworkAdapter $nic
}

# Firmware: Secure Boot + TPM for Windows (Windows 11 ready), off otherwise.
# Only touch the firmware when it differs: once the vTPM is initialized,
# Hyper-V rejects even setting the same Secure Boot template again.
$firmware = Get-VMFirmware -VM $vm
if ($env:VC_WINDOWS -eq '1') {
    if ($firmware.SecureBoot -ne 'On' -or $firmware.SecureBootTemplate -ne 'MicrosoftWindows') {
        Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    }
    if (-not (Get-VMSecurity -VM $vm).TpmEnabled) {
        try {
            Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
            Enable-VMTPM -VM $vm
            Log 'Virtuelles TPM aktiviert'
        } catch {
            Log "Hinweis: TPM nicht verfügbar ($($_.Exception.Message))"
        }
    }
} elseif ($firmware.SecureBoot -ne 'Off') {
    Set-VMFirmware -VM $vm -EnableSecureBoot Off
}
$order = @()
if ($dvd -and $env:VC_CD_FIRST -eq '1') { $order += $dvd }
$order += $disks
if ($dvd -and $env:VC_CD_FIRST -ne '1') { $order += $dvd }
if ($order.Count -gt 0) { Set-VMFirmware -VM $vm -BootOrder $order }

# Serial console via named pipe (bridged to TCP by VirtualCraft).
Set-VMComPort -VM $vm -Number 1 -Path $env:VC_PIPE

# GPU partitioning
$gpuAdapters = @(Get-VMGpuPartitionAdapter -VM $vm)
if ($env:VC_GPU -eq '1') {
    $hostGpu = Get-VMHostPartitionableGpu | Select-Object -First 1
    if (-not $hostGpu) { throw 'Keine partitionierbare GPU auf diesem Rechner' }
    # Re-create the partition on every start so stale resource settings
    # never stick.
    $gpuAdapters | Remove-VMGpuPartitionAdapter
    Log "GPU-Partition: $($hostGpu.Name)"
    Add-VMGpuPartitionAdapter -VM $vm
    $sharePercent = [int]$env:VC_GPU_SHARE
    if ($sharePercent -gt 0 -and $sharePercent -lt 100) {
        $share = $sharePercent / 100.0
        $vram = [uint64]([double]$hostGpu.MaxPartitionVRAM * $share)
        $encode = [uint64]([double]$hostGpu.MaxPartitionEncode * $share)
        $decode = [uint64]([double]$hostGpu.MaxPartitionDecode * $share)
        $compute = [uint64]([double]$hostGpu.MaxPartitionCompute * $share)
        Log "GPU-Anteil: $sharePercent %"
        Set-VMGpuPartitionAdapter -VM $vm `
            -MinPartitionVRAM $vram -MaxPartitionVRAM $vram -OptimalPartitionVRAM $vram `
            -MinPartitionEncode $encode -MaxPartitionEncode $encode -OptimalPartitionEncode $encode `
            -MinPartitionDecode $decode -MaxPartitionDecode $decode -OptimalPartitionDecode $decode `
            -MinPartitionCompute $compute -MaxPartitionCompute $compute -OptimalPartitionCompute $compute
    } else {
        Log 'GPU-Anteil: Hyper-V-Vorgabe'
    }
    Set-VM -VM $vm -GuestControlledCacheTypes $true -LowMemoryMappedIoSpace 1GB -HighMemoryMappedIoSpace 32GB

    if ($env:VC_WINDOWS -eq '1' -and $disks.Count -gt 0) {
        Copy-GpuDriver -HostGpu $hostGpu -Vhd $disks[0].Path
    }
} elseif ($gpuAdapters.Count -gt 0) {
    Log 'GPU-Partition entfernen'
    $gpuAdapters | Remove-VMGpuPartitionAdapter
}

Log 'Starte Hyper-V-VM ...'
Start-VM -VM $vm
@{ id = $vm.Id.Guid; started = $true } | ConvertTo-Json -Compress
