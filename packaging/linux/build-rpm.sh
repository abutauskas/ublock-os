#!/bin/sh
# Build the .rpm package. Run from anywhere:  sh build-rpm.sh
# Needs rpmbuild (Fedora/RHEL: sudo dnf install rpm-build, Debian/Ubuntu: sudo apt install rpm)
# and a built Rust binary (run build-linux.sh first).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/rust/target/release/ublock-os-rust"
command -v rpmbuild >/dev/null || { echo "rpmbuild not found. Install it first (see header)."; exit 1; }
[ -x "$BIN" ] || { echo "Rust binary not found at $BIN. Build it first."; exit 1; }
WORK="$(mktemp -d)"
mkdir -p "$WORK/SOURCES" "$WORK/SRPMS" "$WORK/RPMS" "$WORK/BUILD" "$WORK/SPECS" "$WORK/rpmdb"
cp "$BIN" "$WORK/SOURCES/ublock-os-rust"
cp "$ROOT/osblocker.py" "$WORK/SOURCES/osblocker.py"
cp "$ROOT/osblocker_gui.py" "$WORK/SOURCES/osblocker_gui.py"
cp "$ROOT/packaging/linux/com.github.abutauskas.ublockos.desktop" "$WORK/SOURCES/"
cp "$ROOT/packaging/linux/com.github.abutauskas.ublockos.metainfo.xml" "$WORK/SOURCES/"
cp "$ROOT/assets/logo.png" "$WORK/SOURCES/logo.png"
cp "$ROOT/packaging/ublock-os.service" "$WORK/SOURCES/ublock-os.service"
cp "$ROOT/README.md" "$WORK/SOURCES/README.md"
cp "$ROOT/LICENSE" "$WORK/SOURCES/LICENSE"
cp "$ROOT/packaging/ublock-os.spec" "$WORK/SPECS/ublock-os.spec"
rpmbuild --dbpath "$WORK/rpmdb" --define "_topdir $WORK" -bb "$WORK/SPECS/ublock-os.spec"
mkdir -p "$ROOT/dist-packages"
cp "$WORK"/RPMS/x86_64/ublock-os-1.0.0-1.*.rpm "$ROOT/dist-packages/"
rm -rf "$WORK"
echo "Made with kindness: $ROOT/dist-packages/ublock-os-1.0.0-1.*.rpm"
