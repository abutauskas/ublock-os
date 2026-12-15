# Build the real Windows .exe (the Rust binary) on a Windows machine.
# Run in PowerShell:  powershell -ExecutionPolicy Bypass -File .\build-exe.ps1
# Needs Rust: https://rustup.rs
$ErrorActionPreference = "Stop"
Write-Host "Hello! Building uBlock OS for Windows, with kindness..." -ForegroundColor Green

$Root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Push-Location (Join-Path $Root "rust")
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build failed. Is Rust installed and on PATH?" }
Pop-Location

New-Item -ItemType Directory -Force -Path (Join-Path $Root "dist-packages") | Out-Null
$Exe = Join-Path $Root "rust\target\release\ublock-os-rust.exe"
$Dest = Join-Path $Root "dist-packages\ublock-os-rust.exe"
Copy-Item $Exe $Dest -Force
Write-Host "Made with kindness: $Dest" -ForegroundColor Green
Write-Host "From an Administrator terminal, run it with:  $Dest run"
