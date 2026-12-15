# uBlock OS installer for Windows. Made with kindness.
# Run in PowerShell (normal user is fine for install; DNS changes need an
# elevated terminal, and the script will tell you kindly when that matters):
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "Hello, and welcome to uBlock OS." -ForegroundColor Green
Write-Host "It's a fork of UBlock Origin, extended beyond the browser to the whole OS."
Write-Host "This installer will put a small local blocker on this computer."
Write-Host "No account, no sign-up, and it sends no telemetry of its own."
Write-Host ""

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\ublock-os"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# The Python edition travels with this script release. If ublock-os.pyz is
# sitting next to the script, use it. Otherwise fetch it from the release.
$Pyz = Join-Path $InstallDir "ublock-os.pyz"
$LocalPyz = Join-Path $PSScriptRoot "ublock-os.pyz"
if (Test-Path $LocalPyz) {
    Copy-Item $LocalPyz $Pyz -Force
    Write-Host "Found ublock-os.pyz right here. Lovely."
} else {
    $Url = "https://github.com/abutauskas/ublock-os/releases/download/v1.0.0/ublock-os.pyz"
    Write-Host "Downloading the little blocker from GitHub..."
    Invoke-WebRequest -Uri $Url -OutFile $Pyz
}

$Launcher = Join-Path $InstallDir "ublock-os.bat"
@"
@echo off
rem uBlock OS launcher, made with kindness.
py -3 "%~dp0ublock-os.pyz" %*
if errorlevel 9009 python "%~dp0ublock-os.pyz" %*
"@ | Set-Content -Encoding ASCII $Launcher

$Shell = New-Object -ComObject WScript.Shell
$Link = $Shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath("Desktop")) "uBlock OS.lnk"))
$Link.TargetPath = $Launcher
$Link.WorkingDirectory = $InstallDir
$Link.Description = "uBlock OS: block ads and trackers for every app, made with kindness"
$Link.Save()

Write-Host ""
Write-Host "All done, and thank you for trying it." -ForegroundColor Green
Write-Host "Next steps, whenever you are ready:"
Write-Host "  1. Compile the lists:   & `"$Launcher`" compile"
Write-Host "  2. In an Administrator terminal:  & `"$Launcher`" run"
Write-Host "     (keep that window open while you browse)"
Write-Host "  3. Still elevated:      & `"$Launcher`" apply-dns"
Write-Host "     (restore any time with:  restore-dns)"
Write-Host ""
Write-Host "A gentle note: apps with their own DNS-over-HTTPS may need that"
Write-Host "setting turned off before they meet the blocker. The README explains."
Write-Host ""
