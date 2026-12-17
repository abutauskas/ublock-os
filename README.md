<p align="center"><img src="assets/logo.svg" width="160" alt="uBlock OS logo"></p>

# uBlock OS: OS-wide ad & tracker blocking

**It's a fork of UBlock Origin**, extended beyond the browser to the whole operating system.
Upstream UBlock Origin and its uAssets filter lists are included as git submodules
(`vendor/uBlock-Origin`, `vendor/uAssets`); on top of them this project adds a cross-platform
DNS-sinkhole/hosts blocker for Windows, macOS and Linux, so ads/trackers are blocked for
browsers *and* every other app (games, launchers, system telemetry, …).

*Unofficial community fork: not affiliated with or endorsed by the UBlock Origin project.
Please report blockers for this app here; upstream extension issues belong upstream.*

```
any app ──DNS query──▶ OS resolver ──▶ 127.0.0.1 ublock-os DNS sinkhole ──▶ blocked? ──yes──▶ 0.0.0.0 / ::
                                                          │
                                                          └──no──▶ forward to 1.1.1.1 / 8.8.8.8
```

## Two editions, same blocklist

Vendored in this folder: `vendor/uBlock-Origin` (the extension repo, GPL-3.0) and
`vendor/uAssets` (uBlock Origin's filter lists). At compile time both editions also use
EasyList, EasyPrivacy and Peter Lowe's list: the same default subscriptions uBlock Origin uses.

| | Rust edition (`rust/`) | Python edition (`osblocker.py`) |
|---|---|---|
| Size | **497 KB** single binary, zero dependencies | single stdlib-only `.py` / `.pyz`, nothing to pip-install |
| RAM (100k domains loaded) | **5.2 MiB RSS total process** | 37 MiB RSS |
| Startup (blocklist load) | **~20 ms** | ~260 ms |
| Domain store | one byte arena + sorted `(offset,len)` index, no per-domain `String` | Python `set` of strings |
| Best for | always-on service, low-power machines | quick use anywhere Python 3 exists; system-DNS switching helpers |
| GUI | - (headless service) | **uBlock Origin-styled dark GUI** (`osblocker.py gui`) |

Both produce a byte-identical compiled blocklist (verified): **100,370 blocked domains,
145 genuine global exceptions**, e.g. `doubleclick.net`/`google-analytics.com` blocked,
`youtube.com` left working.

Filter conversion is deliberately conservative: path-specific rules (`||youtube.com/watch…`),
cosmetic rules (`example.com##.ad`), and rules with site-restricting or modifying options
(`$domain=…`, `$removeparam`, `$redirect`, `$csp`, …) are skipped, because DNS/hosts blocking
is domain-level only and flattening those would break sites or unblock trackers globally.

## Quick start

### Rust edition (recommended)

```sh
# build the native app ON YOUR OS (Linux shown; macOS: build-macos.sh, Windows: build-windows.bat)
sh build-linux.sh                      # -> dist/ublock-os-rust
cd dist
./ublock-os-rust compile               # builds ~/.ublock-os/blocklist.txt (uses vendored uAssets + curl for downloads)
sudo ./ublock-os-rust run              # DNS sinkhole on 127.0.0.1:53 (admin needed for port 53)
```

Then point the OS at it. The Python edition automates this everywhere:
`sudo python3 ../osblocker.py apply-dns` (Linux `resolvectl`, macOS `networksetup`,
Windows `Set-DnsClientServerAddress`), and `restore-dns` undoes it.
Manual equivalents are listed under *System DNS* below.

No-daemon alternative (all OSes, both editions):
`sudo ./ublock-os-rust install-hosts` writes 100,308 `0.0.0.0 <domain>` entries into the OS
hosts file with a backup (`hosts.ublockos-backup`); `restore-hosts` removes them.
Prefer DNS mode on Windows, where a 100k-line hosts file slows resolution noticeably.

### Python edition

```sh
python3 osblocker.py compile
python3 osblocker.py run --port 5353     # unprivileged test
sudo python3 osblocker.py run            # real thing on port 53
python3 osblocker.py apply-dns           # point the OS at 127.0.0.1
python3 osblocker.py gui                 # uBlock Origin-styled window
python3 osblocker.py test doubleclick.net youtube.com
python3 osblocker.py gui                 # uBlock Origin-styled PySide6 window
```

### Run at boot (so DNS point-and-stay works)
Templates in `packaging/`: `ublock-os.service` (systemd, Linux: install to `/etc/systemd/system/`
and `systemctl enable --now ublock-os`), `com.ublockos.plist` (`/Library/LaunchDaemons/`, macOS),
`windows-install-task.bat` (elevated ONSTART task, Windows).

### Verify it works
```sh
dig @127.0.0.1 doubleclick.net A +short   # -> 0.0.0.0
dig @127.0.0.1 example.com     A +short   # -> real IPs (forwarded)
```

## System DNS (manual equivalents of `apply-dns`)
- **Linux:** `sudo resolvectl dns <iface> 127.0.0.1` · restore: `sudo resolvectl revert <iface>`
- **macOS:** `sudo networksetup -setdnsservers Wi-Fi 127.0.0.1` · restore: `… -setdnsservers Wi-Fi empty`
- **Windows (elevated PowerShell):** `Set-DnsClientServerAddress -InterfaceIndex <n> -ServerAddresses 127.0.0.1`
  · restore: add `-ResetServerAddresses`

## Updating lists
Re-run `compile` any time (EasyList-family lists refresh from their public URLs via curl/urllib;
uAssets lists come from your vendored clone: `git -C vendor/uAssets pull` to refresh those).
State lives in `~/.ublock-os/` (`lists/`, `blocklist.txt`, `exceptions.txt`).

## Limitations (honest list)
- **DNS-over-HTTPS bypass:** apps that hard-code their own resolver (some browsers' Secure DNS,
  Electron apps, some games) skip the OS resolver entirely. Turn off browser Secure DNS, or use
  these lists in the browser extension as well. Truly intercepting DoH needs a proxy + installed
  root CA: out of scope here.
- **Domain-level only:** in-page cosmetic hiding, YouTube in-video ads and path-specific rules
  are browser-extension territory; keep uBlock Origin installed for that layer.
- IP-literal connections (no hostname) can't be filtered by DNS/hosts.

## Made with kindness

This little app was made by people who got tired of ads and trackers following them into
every app they opened. It runs locally on your own machine, it asks for no account, it
sends no telemetry of its own, and it tries to leave things exactly as it found them when
you switch it off. If it makes your computer a little quieter and calmer, it has done its
job. Thank you for stopping by. We hope it helps.

## Credits & licences
Filter data: uBlock Origin/uAssets, EasyList, EasyPrivacy, Peter Lowe's Ad server list
(see each source's own licence). Vendored repos keep their licences (`vendor/*/LICENSE*`).
This glue code is GPL-3.0-or-later. No telemetry: the only network traffic is fetching the
public filter lists and forwarding your normal DNS queries upstream.
