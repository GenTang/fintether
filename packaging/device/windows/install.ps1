# Install unsigned fintetherd.exe for the current user (Windows x64 / AMD64 only).
# Usage: pwsh -File install.ps1 -ArchivePath C:\path\fintetherd-v0.1.0-windows-x64.zip
param(
    [Parameter(Mandatory = $true)]
    [string] $ArchivePath
)

$ErrorActionPreference = "Stop"

if (-not $env:LOCALAPPDATA) {
    throw "LOCALAPPDATA is not set; this installer is for Windows only."
}

# PROCESSOR_ARCHITEW6432 holds the native architecture when running under WOW64;
# an x64 shell on ARM64 Windows reports AMD64, so check the native value first.
$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($Arch -ne "AMD64") {
    throw "This review package targets Windows x64 (AMD64) only. Got: $Arch"
}

if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
    throw "Archive not found: $ArchivePath"
}

# Source tree name is uninstall.ps1; review dist copies it as windows-uninstall.ps1.
$UninstallSrc = @("uninstall.ps1", "windows-uninstall.ps1") |
    ForEach-Object { Join-Path $PSScriptRoot $_ } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (-not $UninstallSrc) {
    throw "uninstall.ps1 (or windows-uninstall.ps1) not found next to this installer."
}

$Root = Join-Path $env:LOCALAPPDATA "FinTether"
$BinDir = Join-Path $Root "bin"
$UninstallDest = Join-Path $Root "uninstall-windows.ps1"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("fintether-extract-" + [guid]::NewGuid())
try {
    Expand-Archive -LiteralPath $ArchivePath -DestinationPath $Tmp -Force
    $Exe = Get-ChildItem -LiteralPath $Tmp -Recurse -Filter "fintetherd.exe" | Select-Object -First 1
    if (-not $Exe) { throw "fintetherd.exe not found in archive." }
    Copy-Item -LiteralPath $Exe.FullName -Destination (Join-Path $BinDir "fintetherd.exe") -Force
}
finally {
    if (Test-Path -LiteralPath $Tmp) {
        Remove-Item -LiteralPath $Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Copy-Item -LiteralPath $UninstallSrc -Destination $UninstallDest -Force

@"
FinTether device daemon (review, unsigned).
Binary: $BinDir\fintetherd.exe
Uninstall: $UninstallDest

SmartScreen may warn on first run. This script does not register a Windows Service.
"@ | Set-Content -LiteralPath (Join-Path $Root "README-INSTALLED.txt")

Write-Host "Installed $BinDir\fintetherd.exe"
Write-Host "Uninstall: $UninstallDest"
