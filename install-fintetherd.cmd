@echo off
setlocal EnableExtensions
where pwsh >nul 2>&1
if errorlevel 1 (
  echo PowerShell 7+ ^(pwsh^) is required: https://aka.ms/powershell
  exit /b 1
)
set "HERE=%~dp0"
if exist "%HERE%install-windows.ps1" (
  pwsh -NoProfile -ExecutionPolicy Bypass -File "%HERE%install-windows.ps1" %*
  exit /b %ERRORLEVEL%
)
for /f "delims=" %%F in ('pwsh -NoProfile -Command "[guid]::NewGuid().ToString('n')"') do set "TMPPS1=%TEMP%\fintether-install-%%F.ps1"
pwsh -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/finogeeks/fintether/main/install-windows.ps1' -OutFile '%TMPPS1%'"
if errorlevel 1 exit /b 1
pwsh -NoProfile -ExecutionPolicy Bypass -File "%TMPPS1%" %*
set "EC=%ERRORLEVEL%"
del /f /q "%TMPPS1%" 2>nul
exit /b %EC%