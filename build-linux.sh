#!/bin/sh
# Build the Linux app: Rust binary (primary) + Python zipapp (fallback).
set -eu
cd "$(dirname "$0")"
(cd rust && cargo build --release)
mkdir -p dist
cp rust/target/release/ublock-os-rust dist/ublock-os-rust
chmod +x dist/ublock-os-rust
rm -rf dist/.zipstage-osblocker && mkdir -p dist/.zipstage-osblocker
cp osblocker.py dist/.zipstage-osblocker/__main__.py
python3 -m zipapp dist/.zipstage-osblocker -o dist/ublock-os.pyz -p '/usr/bin/env python3'
rm -rf dist/.zipstage-osblocker
echo "Built: dist/ublock-os-rust  and  dist/ublock-os.pyz"
