#!/bin/sh
# Build the single-file Flatpak bundle. Run from anywhere:  sh build-flatpak.sh
# Needs flatpak-builder and the org.freedesktop.Platform 25.08 runtime SDK
# (the first run downloads them if missing). A built Rust binary is required
# (run build-linux.sh first): flatpak-builder cannot cross-compile it for you.
#
# Honest note: a DNS sinkhole wants system level access, so this bundle is a
# friendly launcher for the blocker rather than a sandboxed daemon. The .deb,
# .rpm and plain binary installs remain the full-strength options.
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/rust/target/release/ublock-os-rust"
command -v flatpak-builder >/dev/null || { echo "flatpak-builder not found. Install it first."; exit 1; }
[ -x "$BIN" ] || { echo "Rust binary not found at $BIN. Build it first."; exit 1; }
mkdir -p "$ROOT/dist" "$ROOT/dist-packages"
cp "$BIN" "$ROOT/dist/ublock-os-rust"
WORK="$(mktemp -d)"
flatpak-builder --repo="$WORK/repo" --install-deps-from=flathub --force-clean \
  "$WORK/build" "$ROOT/packaging/flatpak/com.github.abutauskas.ublockos.yml"
flatpak build-bundle "$WORK/repo" \
  "$ROOT/dist-packages/ublock-os_1.0.0_x86_64.flatpak" \
  com.github.abutauskas.ublockos
echo "Made with kindness: $ROOT/dist-packages/ublock-os_1.0.0_x86_64.flatpak"
echo "Install it with: flatpak install --user dist-packages/ublock-os_1.0.0_x86_64.flatpak"
rm -rf "$WORK"
