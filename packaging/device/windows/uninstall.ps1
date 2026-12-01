# Remove the user-local review install. Only removes files the installer created;
# other data under %LOCALAPPDATA%\FinTether (for example enrollment state) is kept.
$ErrorActionPreference = "Stop"
if (-not $env:LOCALAPPDATA) { throw "LOCALAPPDATA is not set; this uninstaller is for Windows only." }
$Root = Join-Path $env:LOCALAPPDATA "FinTether"
$BinDir = Join-Path $Root "bin"

foreach ($f in @((Join-Path $BinDir "fintetherd.exe"), (Join-Path $Root "README-INSTALLED.txt"), (Join-Path $Root "uninstall-windows.ps1"))) {
    if (Test-Path -LiteralPath $f -PathType Leaf) { Remove-Item -LiteralPath $f -Force }
}

# Remove directories only when empty (never recursive).
foreach ($d in @($BinDir, $Root)) {
    if ((Test-Path -LiteralPath $d -PathType Container) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) {
        Remove-Item -LiteralPath $d -Force
    }
}
Write-Host "Removed FinTether review install under $Root (if present; other files kept)."
