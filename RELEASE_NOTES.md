# uBlock OS v1.3.0: a GUI for everyone

Hello, and thank you for trying uBlock OS.

**It's a fork of UBlock Origin**, extended beyond the browser to the whole operating system.
UBlock Origin only works inside a browser. uBlock OS takes its filter lists to the system
level: a local blocker for Windows, macOS and Linux, so ads and trackers are blocked for
browsers and every other app.

This release was made with kindness, in the open. No accounts, no sign-up, and the app
sends no telemetry of its own: the only traffic is fetching the public filter lists and
forwarding your normal DNS queries upstream.

## What's new

- A graphical interface styled like UBlock Origin: dark theme, big power button, blocked
  counter, live list of blocked ads and trackers
- One-click system DNS and hosts-file controls
- Domain tester and whitelist
- Battery readout
- Opens in your web browser - nothing extra to install

## Downloads

- `ublock-os-rust`: small single file, runs on Linux
- `ublock-os-gui`: the graphical app for Linux
- `ublock-os_amd64.deb`: Debian / Ubuntu package
- `ublock-os-amd64.rpm`: Fedora / RHEL package
- `ublock-os_amd64.flatpak`: Flatpak bundle
- `ublock-os.pyz`: Python edition, runs anywhere Python 3 exists
- `ublock-os-macos.zip`: macOS app bundle
- `install-windows.ps1`: friendly Windows installer
- `build-windows-exe.ps1`: builds the real Windows app on a Windows machine
- `logo.png` / `logo.svg`: project artwork

macOS and Windows native apps are built on your own machine with the included scripts,
because cross-compiling them from Linux is not practical.

## Quick start

```sh
git clone --recursive https://github.com/abutauskas/ublock-os.git
cd ublock-os
./rust/target/release/ublock-os-rust compile
./rust/target/release/ublock-os-rust gui   # opens the window in your browser
```

Point your computer's DNS at 127.0.0.1 (or click Apply system DNS in the window) to block
everywhere. Port 53 needs administrator rights; use port 5353 for a no-admin test.

Unofficial community fork, not affiliated with the UBlock Origin project. GPL-3.0.
See README.md for honest limits. In short: in-app ads served over an app's own
infrastructure can only be partially filtered at DNS level, because blocking their domains
would block the apps themselves.

Thank you for stopping by. We hope it helps.
