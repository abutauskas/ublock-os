#!/bin/sh
# Build uBlock OS.app on a Mac:  sh build-app.sh
# Wraps the Python GUI edition into a proper .app bundle with our logo.
# Needs no compiler on the Mac - Python 3 and PySide6 come with the bundle
# (the .pyz archive contains osblocker.py + osblocker_gui.py).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
echo "Hello! Building uBlock OS for macOS, with kindness..."
APP="$ROOT/dist-packages/uBlock OS.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# Friendly double-click launcher: runs the GUI edition.
cat > "$APP/Contents/MacOS/ublock-os" <<'EOS'
#!/bin/sh
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
echo "Hello from uBlock OS. Made with kindness."
echo "It's a fork of UBlock Origin, extended beyond the browser to the whole OS."
exec python3 "$DIR/../Resources/ublock-os.pyz" gui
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
# pyz payload: osblocker.py + osblocker_gui.py
stage="$(mktemp -d)"
cp osblocker.py osblocker_gui.py "$stage/"
# rename osblocker.py to __main__.py so zipapp runs it directly
mv "$stage/osblocker.py" "$stage/__main__.py"
python3 -m zipapp "$stage" -t "python3" -o "$APP/Contents/Resources/ublock-os.pyz"
rm -rf "$stage"
cp assets/logo.png "$APP/Contents/Resources/logo.png"
# Build a real .icns if the usual Mac tools are around; kindly skip if not.
if command -v sips >/dev/null && command -v iconutil >/dev/null; then
  ICONSET="$(mktemp -d)/uBlock.iconset"
  mkdir -p "$ICONSET"
  for spec in "16 icon_16x16.png" "32 icon_16x16@2x.png" "32 icon_32x32.png" "64 icon_32x32@2x.png" "128 icon_128x128.png" "256 icon_128x128@2x.png" "256 icon_256x256.png" "512 icon_256x256@2x.png" "512 icon_512x512.png"; do
    set -- $spec
    sips -z "$1" "$1" assets/logo.png --out "$ICONSET/$2" >/dev/null 2>&1 || true
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" 2>/dev/null || true
fi
echo "Made with kindness: $APP"
echo "Double-click 'uBlock OS.app' to open the GUI. "
echo "For the full system-wide effect, run from Terminal with sudo once: "
echo "  sudo \"$APP/Contents/MacOS/ublock-os-rust\" run"
echo "(the GUI itself needs port 53; without admin it reports what to do.)"
