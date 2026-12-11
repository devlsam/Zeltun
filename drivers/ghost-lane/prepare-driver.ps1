[CmdletBinding()]
param(
    [string]$Destination,
    [switch]$Install
)

$ErrorActionPreference = 'Stop'
$scriptDirectory = [IO.Path]::GetDirectoryName($MyInvocation.MyCommand.Path)
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $scriptDirectory '..\..\target\mullvad-driver-1.3.0.0'
}

if ($Install) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing the signed driver requires an elevated PowerShell.'
    }
    if (![Environment]::Is64BitProcess) {
        throw 'Use an elevated 64-bit PowerShell to install the driver.'
    }
}

$architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
switch ($architecture) {
    'X64' {
        $triplet = 'x86_64-pc-windows-msvc'
        $hashes = @{
            sys = 'EM8lu8/lH9Zjof7IipjpuFjzpXlYm7LsSWtm5P3RsgE='
            inf = 'PdWQXl+5jWGpQqM+jJpboHw6LeHk8xnh/sPlTfZZFgg='
            cat = 'xZmSagMn164GtTT0zQOdswOS4Yl7udA+T+w2MXRKTm0='
        }
    }
    'Arm64' {
        $triplet = 'aarch64-pc-windows-msvc'
        $hashes = @{
            sys = 'avizv+WqCV1Sdhh1WMfH06PgwXSzRAbNbEs/jm/6ZTQ='
            inf = 'C/2wROQFNdq76zYgtlXBVjcUs6bzIx00kslyxujepvE='
            cat = 'w9J2NnOeuqfd42nREzR96D4+IXO4pRK7iGPRGxSN584='
        }
    }
    default { throw "Ghost Lane Exclude needs a 64-bit Windows driver. Found $architecture." }
}

# Official Mullvad binary commit and file digests from the verified test package.
$revision = '5b6f46cde692acb77ee74b37b9fd3f1678c45a52'
$source = "https://raw.githubusercontent.com/mullvad/mullvadvpn-app-binaries/$revision/$triplet/split-tunnel"
$folder = (New-Item -ItemType Directory -Force -Path $Destination).FullName

foreach ($extension in @('inf', 'cat', 'sys')) {
    $filename = "mullvad-split-tunnel.$extension"
    $target = Join-Path $folder $filename
    $expected = [BitConverter]::ToString([Convert]::FromBase64String($hashes[$extension])).Replace('-', '')
    if (Test-Path -LiteralPath $target -PathType Leaf) {
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $expected) {
            throw "Hash mismatch for existing $target. Choose a clean destination."
        }
        continue
    }

    $pending = Join-Path $folder "$filename.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$source/$filename" -OutFile $pending -TimeoutSec 20
        if ((Get-FileHash -LiteralPath $pending -Algorithm SHA256).Hash -ne $expected) {
            throw "SHA-256 mismatch for $filename."
        }
        Move-Item -LiteralPath $pending -Destination $target
    } finally {
        if (Test-Path -LiteralPath $pending -PathType Leaf) {
            Remove-Item -LiteralPath $pending
        }
    }
}

Write-Output "Verified SHA-256 digests for Ghost Lane driver package 1.3.0.0 at $folder"
if (!$Install) { return }

$serviceName = 'mullvad-split-tunnel'
$otherControllerDrivers = @(Get-CimInstance Win32_SystemDriver | Where-Object {
    $_.PathName -match 'mullvad-split-tunnel\.sys' -and $_.Name -ne $serviceName
})
if ($otherControllerDrivers.Count -gt 0) {
    throw 'Another service for the split-tunnel driver is registered. Release its controller before using Ghost Lane.'
}

$service = Get-CimInstance Win32_SystemDriver -Filter "Name='$serviceName'"
if (!$service) {
    if (-not ('ZeltunRootDriverSetup' -as [type])) {
        Add-Type -Path (Join-Path $scriptDirectory 'RootDriverSetup.cs')
    }
    $restart = [ZeltunRootDriverSetup]::Install((Join-Path $folder 'mullvad-split-tunnel.inf'))
    if ($restart) {
        Write-Output 'Windows requested a restart to complete the driver installation.'
        return
    }
    $service = Get-CimInstance Win32_SystemDriver -Filter "Name='$serviceName'"
}

if (!$service -or [string]::IsNullOrWhiteSpace($service.PathName)) {
    throw "Windows did not register the '$serviceName' kernel service for the root device."
}

$image = [Environment]::ExpandEnvironmentVariables($service.PathName.Trim('"'))
if ($image.StartsWith('\??\')) { $image = $image.Substring(4) }
if ($image.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
    $image = $image.Substring('\SystemRoot\'.Length)
}
if (![IO.Path]::IsPathRooted($image)) { $image = Join-Path $env:SystemRoot $image }
$expectedImageHash = [BitConverter]::ToString([Convert]::FromBase64String($hashes['sys'])).Replace('-', '')
if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $expectedImageHash) {
    throw "The installed '$serviceName' driver differs from the verified 1.3.0.0 package."
}

if ($service.State -eq 'Stopped') {
    & (Join-Path $env:SystemRoot 'System32\sc.exe') start $serviceName
    if ($LASTEXITCODE -ne 0) { throw 'Windows could not start the Ghost Lane driver service.' }
}
for ($attempt = 0; $attempt -lt 40; ++$attempt) {
    $service = Get-CimInstance Win32_SystemDriver -Filter "Name='$serviceName'"
    if ($service.State -eq 'Running') {
        Write-Output "Ghost Lane driver 1.3.0.0 is Running."
        return
    }
    Start-Sleep -Milliseconds 250
}
throw "Ghost Lane driver did not reach Running. Current state: $($service.State)."
