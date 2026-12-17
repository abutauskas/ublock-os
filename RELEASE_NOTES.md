# uBlock OS v1.3.0: Rust GUI release

Hello, and thank you for trying uBlock OS.

**It's a fork of UBlock Origin**, extended beyond the browser to the whole operating system. uBlock Origin only works inside a browser. uBlock OS takes its filter lists to the system level: a local DNS sinkhole (plus hosts-file mode) for Windows, macOS and Linux, so ads and trackers are blocked for browsers and every other app.

This release was made with kindness, in the open. No accounts, no sign-up, and the app sends no telemetry of its own: the only traffic is fetching the public filter lists and forwarding your normal DNS queries upstream.

## What's new in v1.3.0

- **Rust graphical user interface** styled 1:1 like the UBlock Origin extension popup/dashboard:
  - Dark theme matching UBlock Origin's colors (`#1b1b23` bg, `#568ff4` power-on, `#aaaab4` text)
  - Big power toggle (ON/OFF) in the header
  - Blocked-domain counter and exceptions stat strip
  - Live **recently blocked** query log with per-domain whitelist buttons
  - System-DNS apply/restore, hosts-file install/restore
  - Domain tester ("BLOCKED"/"allowed") and whitelist input
  - Battery readout
- Runs as a local web dashboard opened in your browser: `ublock-os-rust gui`
- Standard library only — no system GUI libraries (GTK/Qt/egui) needed, so it compiles and runs on any machine with a web browser
- CLI gains `gui`, `apply-dns`, and `restore-dns` commands
- Core logic refactored into a shareable `ublock_os_rust` library used by both the CLI and GUI

## Downloads

- `ublock-os-rust`: Linux x86_64 CLI binary (525 KB, zero dependencies)
- `ublock-os-gui`: Linux x86_64 GUI binary (607 KB, zero dependencies)
- `ublock-os_1.2.2_amd64.deb`: Linux package
- `ublock-os-1.2.2-1.x86_64.rpm`: Fedora/RHEL package
- `ublock-os_1.2.2_x86_64.flatpak`: Flatpak bundle
- `ublock-os.pyz`: Python edition (stdlib only)
- `ublock-os-macos.zip`: macOS `.app` bundle
- `install-windows.ps1` / `build-windows-exe.ps1`: Windows installer / builder
- `logo.png` / `logo.svg`: project artwork

## Quick start

```sh
git clone --recursive https://github.com/abutauskas/ublock-os.git
cd ublock-os
./rust/target/release/ublock-os-rust compile
./rust/target/release/ublock-os-rust gui   # opens the dashboard in your browser
```

Point your OS DNS at `127.0.0.1` (or click **Apply system DNS** in the GUI) for system-wide blocking. Port 53 needs administrator rights; use `--dns-port 5353` for a no-admin test.

Unofficial community fork, not affiliated with the UBlock Origin project. GPL-3.0.
See README.md for limitations: in-app ads over an app's own infrastructure (e.g. Roblox immersive ads) can only be partially filtered at DNS level.

Thank you for stopping by. We hope it helps.
