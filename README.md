<p align="center"><img src="assets/logo.svg" width="160" alt="uBlock OS logo"></p>

# uBlock OS: blocking ads and trackers everywhere

**It's a fork of UBlock Origin**, extended beyond the browser to the whole computer.
UBlock Origin only works inside a web browser. uBlock OS works for your whole operating
system - browsers, games, launchers, system telemetry, every app.

Unofficial community fork: not affiliated with or endorsed by the UBlock Origin project.

```
any app ──DNS query──▶ OS resolver ──▶ 127.0.0.1 ublock-os ──▶ blocked? ──yes──▶ 0.0.0.0
                                                   │
                                                   └──no──▶ forward to 1.1.1.1 / 8.8.8.8
```

## Get it

Download the right file for your computer from the [releases page](https://github.com/abutauskas/ublock-os/releases):

- Windows: `install-windows.ps1` (right-click, Run with PowerShell)
- macOS: `ublock-os-macos.zip` (unzip, open uBlock OS.app)
- Linux: `ublock-os_amd64.deb` or `ublock-os_amd64.rpm` (install with your package manager)

Or grab the single `ublock-os-rust` file and run it - nothing else to install.

## Open it

Run `ublock-os-rust gui` (or double-click the app). A window opens that looks like UBlock
Origin: click the power button to start blocking, and see blocked ads and trackers appear
in the list below.

## Click Apply system DNS

One click in the app points your computer at the local blocker. Click Restore DNS to go
back. No config files, no terminals.

## What it blocks

By default it uses the same lists as UBlock Origin: EasyList, EasyPrivacy, Peter Lowe's
list and uBlock Origin's own uAssets. About 100 thousand blocked domains, with safe
exceptions so sites like YouTube still load.

It blocks ad and tracker domains at the network level, before they can load. Things it
cannot do: hide ads inside a page (that needs the browser extension), stop apps that use
their own hard-coded address (DNS-over-HTTPS), or filter IP addresses with no name. For
those, keep UBlock Origin installed in your browser too.

## Honest limits

- Apps that hard-code their own resolver (browser Secure DNS, some games) skip the blocker.
  Turn off Secure DNS in your browser, or use UBlock Origin in the browser as well.
- In-page ads and YouTube in-video ads need the browser extension.
- Connections by raw IP address (no hostname) cannot be filtered.

## Made with kindness

This little app was made by people who got tired of ads and trackers following them into
every app they opened. It runs locally on your own machine, it asks for no account, it
sends no telemetry of its own, and it leaves things exactly as it found them when you
switch it off. If it makes your computer a little quieter and calmer, it has done its job.
Thank you for stopping by. We hope it helps.

## Credits and licences

Filter data: uBlock Origin/uAssets, EasyList, EasyPrivacy, Peter Lowe's Ad server list
(each keeps its own licence). Vendored repos keep their licences (`vendor/*/LICENSE*`).
This glue code is GPL-3.0-or-later. No telemetry: the only network traffic is fetching the
public filter lists and forwarding your normal DNS queries upstream.
