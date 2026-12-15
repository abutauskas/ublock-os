@echo off
REM Build the Windows app. Run this ON Windows (no cross-compilation):
REM   build-windows.bat
REM Requires Rust (https://rustup.rs) - or use the Python edition: py osblocker.py ...
setlocal
cd /d "%~dp0rust"
cargo build --release
if errorlevel 1 exit /b 1
cd ..
if not exist dist mkdir dist
copy /y rust\target\release\ublock-os-rust.exe dist\ublock-os-rust.exe
echo Built: dist\ublock-os-rust.exe
echo Run it from an Administrator terminal:  dist\ublock-os-rust.exe run
