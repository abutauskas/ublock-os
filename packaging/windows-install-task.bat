@echo off
REM Run from an Administrator terminal. Installs the DNS sinkhole as an
REM ONSTART scheduled task running as SYSTEM with highest privileges.
REM Adjust the exe path to wherever you copied ublock-os-rust.exe.
set "EXE=%~dp0..\dist\ublock-os-rust.exe"
schtasks /create /tn "uBlock OS Blocker" /tr "\"%EXE%\" run" /sc onstart /ru SYSTEM /rl HIGHEST /f
echo Installed. To remove:  schtasks /delete /tn "uBlock OS Blocker" /f
pause
