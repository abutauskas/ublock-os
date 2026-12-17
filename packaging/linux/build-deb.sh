#!/bin/sh
# Build the .deb package. Run from anywhere:  sh build-deb.sh
# Needs a built Rust binary at rust/target/release/ublock-os-rust
# (run build-linux.sh first, or: cd rust && cargo build --release).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/rust/target/release/ublock-os-rust"
[ -x "$BIN" ] || { echo "Rust binary not found at $BIN. Build it first."; exit 1; }
STAGE="$(mktemp -d)"
PKG="$STAGE/ublock-os_1.0.0_amd64"
mkdir -p "$PKG/usr/bin" "$PKG/usr/lib/ublock-os" "$PKG/usr/lib/systemd/system" \
         "$PKG/usr/share/applications" "$PKG/usr/share/metainfo" \
         "$PKG/usr/share/icons/hicolor/512x512/apps" "$PKG/usr/share/doc/ublock-os" \
         "$PKG/DEBIAN"
install -m755 "$BIN" "$PKG/usr/bin/ublock-os-rust"
install -m644 "$ROOT/osblocker.py" "$PKG/usr/lib/ublock-os/osblocker.py"
install -m644 "$ROOT/osblocker_gui.py" "$PKG/usr/lib/ublock-os/osblocker_gui.py"
install -m644 "$ROOT/packaging/linux/com.github.abutauskas.ublockos.desktop" \
  "$PKG/usr/share/applications/com.github.abutauskas.ublockos.desktop"
install -m644 "$ROOT/packaging/linux/com.github.abutauskas.ublockos.metainfo.xml" \
  "$PKG/usr/share/metainfo/com.github.abutauskas.ublockos.metainfo.xml"
install -m644 "$ROOT/assets/logo.png" \
  "$PKG/usr/share/icons/hicolor/512x512/apps/com.github.abutauskas.ublockos.png"
install -m644 "$ROOT/packaging/ublock-os.service" "$PKG/usr/lib/systemd/system/ublock-os.service"
install -m644 "$ROOT/README.md" "$PKG/usr/share/doc/ublock-os/README.md"
install -m644 "$ROOT/LICENSE" "$PKG/usr/share/doc/ublock-os/copyright"
install -m644 "$ROOT/osblocker_gui.py" "$PKG/usr/share/doc/ublock-os/" 2>/dev/null || true
cat > "$PKG/DEBIAN/control" <<'EOF'
Package: ublock-os
Version: 1.0.0
Section: net
Priority: optional
Architecture: amd64
Maintainer: uBlock OS contributors <aras.butauskas@gmail.com>
Depends: libc6 (>= 2.34), python3, python3-pyside6.qtwidgets
Description: OS-wide ad and tracker blocker (a fork of UBlock Origin)
 It's a fork of UBlock Origin, extended beyond the browser to the whole
 operating system. A small local DNS sinkhole (plus hosts mode) built on
 UBlock Origin's filter lists, for browsers and every other app.
 Made with kindness, in the open. No account, no telemetry of its own.
Homepage: https://github.com/abutauskas/ublock-os
EOF
mkdir -p "$ROOT/dist-packages"
dpkg-deb --build --root-owner-group "$PKG" "$ROOT/dist-packages/ublock-os_1.0.0_amd64.deb"
rm -rf "$STAGE"
echo "Made with kindness: $ROOT/dist-packages/ublock-os_1.0.0_amd64.deb"
