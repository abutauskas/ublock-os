#!/bin/sh
# Build uBlock OS.app on a Mac:  sh build-app.sh
# Builds the native Rust binary with cargo, then wraps it as a proper .app
# bundle with our logo. Needs Rust: https://rustup.rs
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
echo "Hello! Building uBlock OS for macOS, with kindness..."
cargo build --release --manifest-path rust/Cargo.toml
BIN="$ROOT/rust/target/release/ublock-os-rust"
APP="$ROOT/dist-packages/uBlock OS.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ublock-os-rust"
chmod +x "$APP/Contents/MacOS/ublock-os-rust"
# Friendly double-click launcher settings live in Info.plist. The terminal
# stays open so you can read what the blocker is doing.
cat > "$APP/Contents/MacOS/ublock-os" <<'EOS'
#!/bin/sh
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
echo "Hello from uBlock OS. Made with kindness."
exec "$DIR/ublock-os-rust" run
EOS
chmod +x "$APP/Contents/MacOS/ublock-os"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>uBlock OS</string>
	<key>CFBundleDisplayName</key>
	<string>uBlock OS</string>
	<key>CFBundleIdentifier</key>
	<string>com.github.abutauskas.ublockos</string>
	<key>CFBundleVersion</key>
	<string>1.0.0</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0.0</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleExecutable</key>
	<string>ublock-os</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>LSMinimumSystemVersion</key>
	<string>11.0</string>
</dict>
</plist>
EOF
cp "$ROOT/assets/logo.png" "$APP/Contents/Resources/logo.png"
# Build a real .icns if the usual Mac tools are around; kindly skip if not.
if command -v sips >/dev/null && command -v iconutil >/dev/null; then
  ICONSET="$(mktemp -d)/uBlock.iconset"
  mkdir -p "$ICONSET"
  for spec in "16 icon_16x16.png" "32 icon_16x16@2x.png" "32 icon_32x32.png" "64 icon_32x32@2x.png" "128 icon_128x128.png" "256 icon_128x128@2x.png" "256 icon_256x256.png" "512 icon_256x256@2x.png" "512 icon_512x512.png"; do
    set -- $spec
    sips -z "$1" "$1" "$ROOT/assets/logo.png" --out "$ICONSET/$2" >/dev/null 2>&1 || true
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" 2>/dev/null || true
fi
echo "Made with kindness: $APP"
echo "Run it once from Terminal with sudo for the full effect: sudo \"$APP/Contents/MacOS/ublock-os-rust\" run"
