#!/bin/sh
# Build the macOS app binary. Run this ON the Mac (no cross-compilation):
#   sh build-macos.sh
# Requires Rust (https://rustup.rs) - or use the Python edition: python3 osblocker.py ...
set -eu
cd "$(dirname "$0")"
(cd rust && cargo build --release)
mkdir -p dist
cp rust/target/release/ublock-os-rust dist/ublock-os-rust
chmod +x dist/ublock-os-rust
echo "Built: dist/ublock-os-rust"
echo "Install with: sudo cp dist/ublock-os-rust /usr/local/bin/  (then see packaging/com.ublockos.plist)"
