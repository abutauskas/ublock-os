# uBlock OS v1.2.0: uBlock Origin-styled GUI

Hello, and thank you for trying uBlock OS.

**It's a fork of UBlock Origin**, extended beyond the browser to the whole operating
system. uBlock Origin only works inside a browser. uBlock OS takes its filter lists to
the system level: a local DNS sinkhole (plus hosts-file mode) for Windows, macOS and
Linux, so ads and trackers are blocked for browsers and every other app.

This release was made with kindness, in the open. No accounts, no sign-up, and the app
sends no telemetry of its own: the only traffic is fetching the public filter lists and
forwarding your normal DNS queries upstream.

## What's new in v1.2.0
- **uBlock Origin-styled GUI** (Python, PySide6): dark theme matching uBlock Origin's
  default colors, big power toggle drawn like uBO's power button, blocked-domain
  counter, recently blocked list with per-domain whitelist, system-DNS apply/restore,
  hosts-file install/restore, battery readout.
- Runs as `python3 osblocker.py gui` or from the desktop entry / macOS `.app`.

## Downloads
- `ublock-os-rust`: Linux x86_64 binary (497 KB, zero dependencies)
- `ublock-os_1.2.0_amd64.deb`: Linux package (binary, GUI, desktop entry, icon, systemd unit)
- `ublock-os-1.2.0-1.x86_64.rpm`: Fedora/RHEL package, same contents
- `ublock-os_1.2.0_x86_64.flatpak`: Flatpak bundle (`flatpak install --user ...`)
- `ublock-os.pyz`: Python edition (stdlib only, no pip installs): `python3 ublock-os.pyz compile`
- `ublock-os-macos.zip`: macOS `.app` bundle (unzip, then open "uBlock OS.app")
- `install-windows.ps1`: friendly Windows installer (PowerShell, normal user is fine)
- `build-windows-exe.ps1`: builds the real Windows `.exe` on a Windows machine with Rust
- `logo.svg` / `logo.png`: project artwork

macOS and Windows native binaries are built on your own machine in one command with the
included build scripts (`packaging/macos/build-app.sh`, `packaging/windows/build-exe.ps1`),
because cross-compiling them from Linux honestly is not a thing.

## Highlights
- **Rust edition:** 5.2 MiB RSS with 100k domains loaded, about 20 ms startup, 497 KB binary
- **Python edition:** same blocklist, plus system-DNS switching (`apply-dns`/`restore-dns`) on all three OSes
- 100,374 blocked domains from UBlock Origin's uAssets + EasyList + EasyPrivacy + Peter Lowe,
  including targeted Roblox ad and telemetry endpoints (`ads.roblox.com`, `ecsv2.roblox.com`, and friends)
- Upstream UBlock Origin + uAssets included as git submodules (`git clone --recursive`)
- Run-at-boot templates for systemd, launchd and Windows Task Scheduler in `packaging/`

## Quick start
```sh
git clone --recursive https://github.com/abutauskas/ublock-os.git
cd ublock-os
./dist/ublock-os-rust compile   # or build it: sh build-linux.sh
sudo ./dist/ublock-os-rust run  # DNS sinkhole on 127.0.0.1:53
sudo python3 osblocker.py apply-dns   # point the OS at it
python3 osblocker.py gui          # open the extension-style window
```

Unofficial community fork, not affiliated with the UBlock Origin project. GPL-3.0.
See README.md for limitations. In short: in-app ads served over an app's own
infrastructure (Roblox immersive ads, X promoted tweets) can only be partially
filtered at DNS level, because blocking their domains would block the apps themselves.

Thank you for stopping by. We hope it helps.
