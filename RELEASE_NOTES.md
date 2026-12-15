# uBlock OS v1.0.0 — first release

**It's a fork of UBlock Origin, extended beyond the browser to the whole OS.**

uBlock Origin only works inside a browser. uBlock OS takes its filter lists to the operating
system level — a local DNS sinkhole (plus hosts-file mode) for Windows, macOS and Linux, so
ads and trackers are blocked for browsers *and* every other app.

## Downloads
- `ublock-os-rust` — Linux x86_64 binary (497 KB, zero dependencies). macOS/Windows binaries are
  built on your own machine in one command: `build-macos.sh` / `build-windows.bat` (Rust required),
  or use the Python edition anywhere Python 3 exists.
- `ublock-os.pyz` — Python edition (stdlib only, no pip installs): `python3 ublock-os.pyz compile`
- `logo.svg` / `logo.png` — project artwork

## Highlights
- **Rust edition:** 5.2 MiB RSS with 100k domains loaded, ~20 ms startup, 497 KB binary
- **Python edition:** same blocklist, plus system-DNS switching (`apply-dns`/`restore-dns`) on all 3 OSes
- 100,374 blocked domains from uBlock Origin's uAssets + EasyList + EasyPrivacy + Peter Lowe,
  incl. targeted Roblox ad/telemetry endpoints (`ads.roblox.com`, `ecsv2.roblox.com`, …)
- Upstream UBlock Origin + uAssets included as git submodules (`git clone --recursive`)
- Run-at-boot templates for systemd, launchd and Windows Task Scheduler in `packaging/`

## Quick start
```sh
git clone --recursive https://github.com/abutauskas/ublock-os.git
cd ublock-os
./dist/ublock-os-rust compile   # or build it: sh build-linux.sh
sudo ./dist/ublock-os-rust run  # DNS sinkhole on 127.0.0.1:53
sudo python3 osblocker.py apply-dns   # point the OS at it
```

Unofficial community fork — not affiliated with the UBlock Origin project. GPL-3.0.
See README.md for limitations (first-party in-app ads such as Roblox immersive ads and
X promoted tweets are served over the apps' own infrastructure and can only be partially
filtered at DNS level).
