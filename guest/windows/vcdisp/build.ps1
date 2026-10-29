# Builds and test-signs vcdisp.sys with the Visual Studio C++ tools and the
# Windows Driver Kit (no WDK MSBuild integration needed).
#
#   .\build.ps1 [-OutDir <dir>]
#
# Output: vcdisp.sys, vcdisp.inf, vcdisp.cat (test-signed) and
# VirtualCraftTest.cer in OutDir. The test certificate is created once in
# the current user's certificate store ("CN=VirtualCraft Test Signing").

param(
    [string]$OutDir = "$PSScriptRoot\..\..\..\target\guest\windows"
)

$ErrorActionPreference = 'Stop'
$kit = "${env:ProgramFiles(x86)}\Windows Kits\10"
$ver = (Get-ChildItem "$kit\Include" | Where-Object { Test-Path "$($_.FullName)\km\dispmprt.h" } | Sort-Object Name | Select-Object -Last 1).Name
if (-not $ver) { throw "Windows Driver Kit not found (km\dispmprt.h)" }
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "Visual Studio C++ tools not found" }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$obj = Join-Path $OutDir 'obj'
New-Item -ItemType Directory -Force $obj | Out-Null

$inc = "/I`"$kit\Include\$ver\km\crt`" /I`"$kit\Include\$ver\km`" /I`"$kit\Include\$ver\shared`""
$lib = "$kit\Lib\$ver\km\x64"
$cflags = "/nologo /c /kernel /X /Zi /W4 /WX /O2 /Oi /GS /Gy /GF /Zp8 /GR- /D_AMD64_ /D_WIN64 /DAMD64 " +
          "/DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DPOOL_NX_OPTIN=1 " +
          "/DPOOL_ZERO_DOWN_LEVEL_SUPPORT $inc /Fo`"$obj\\`" /Fd`"$obj\vcdisp.pdb`" `"$PSScriptRoot\vcdisp.c`""
$lflags = "/nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /ENTRY:GsDriverEntry /NODEFAULTLIB /RELEASE /DEBUG " +
          "/OPT:REF /OPT:ICF /MERGE:_TEXT=.text /OUT:`"$OutDir\vcdisp.sys`" /PDB:`"$OutDir\vcdisp.pdb`" " +
          "`"$obj\vcdisp.obj`" `"$lib\ntoskrnl.lib`" `"$lib\hal.lib`" `"$lib\displib.lib`" `"$lib\libcntpr.lib`" `"$lib\BufferOverflowFastFailK.lib`""
$vcvars = "$vs\VC\Auxiliary\Build\vcvars64.bat"
cmd /c "`"$vcvars`" >nul && cl $cflags && link $lflags" > "$obj\build.log" 2>&1
if ($LASTEXITCODE -ne 0) { Get-Content "$obj\build.log" | Write-Host; throw "build failed" }

# Every build gets a higher DriverVer, so Windows takes it over the installed one.
$now = Get-Date
$build = [int](($now - [datetime]'2026-01-01').TotalMinutes)
$hi = [math]::Floor($build / 65536)
$lo = $build % 65536
$driverVer = 'DriverVer   = ' + $now.ToString('MM\/dd\/yyyy') + ",0.1.$hi.$lo"
$inf = (Get-Content "$PSScriptRoot\vcdisp.inf" -Raw) -replace 'DriverVer\s*=[^\r\n]*', $driverVer
Set-Content "$OutDir\vcdisp.inf" $inf -NoNewline -Encoding ascii

# Test signing: certificate, catalog, signatures.
$subject = 'CN=VirtualCraft Test Signing'
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
}
Export-Certificate -Cert $cert -FilePath "$OutDir\VirtualCraftTest.cer" | Out-Null

$bin = "$kit\bin\$ver"
& "$bin\x86\Inf2Cat.exe" /driver:"$OutDir" /os:10_X64,Server10_X64 /uselocaltime | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed" }
foreach ($f in 'vcdisp.sys', 'vcdisp.cat') {
    & "$bin\x64\signtool.exe" sign /q /fd sha256 /sha1 $cert.Thumbprint "$OutDir\$f"
    if ($LASTEXITCODE -ne 0) { throw "signing $f failed" }
}
Write-Host "Built and test-signed: $OutDir"
