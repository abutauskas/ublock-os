#!/bin/sh
# uBlock OS installer for Linux and macOS. Made with kindness.
# Run: sh install.sh
set -eu

echo ""
echo "Hello, and welcome to uBlock OS."
echo "It's a fork of UBlock Origin, extended beyond the browser to the whole OS."
echo "This installer puts a small local blocker on this computer."
echo "No account, no sign-up, and it sends no telemetry of its own."
echo ""

case "$(uname -s)" in
    Linux*)   OS=linux ;;
    Darwin*)  OS=macos ;;
    *)        echo "This installer is for Linux and macOS. For Windows, use install-windows.ps1."; exit 1 ;;
esac
echo "Detected $OS. Nice."

# Where the release files live next to this script
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

case "$OS" in
    linux)
        # Prefer the deb, fall back to the raw binary
        if [ -f "$HERE/ublock-os_amd64.deb" ]; then
            echo "Found the .deb package right here. Lovely."
            if command -v apt >/dev/null 2>&1; then
                echo "Installing with apt (may ask for your password)..."
                sudo apt install -y "$HERE/ublock-os_amd64.deb"
            else
                echo "apt not found. You can install the .deb manually, or use the raw binary below."
                BIN="$HERE/ublock-os-rust"
            fi
        else
            BIN="$HERE/ublock-os-rust"
        fi
        ;;
    macos)
        if [ -f "$HERE/ublock-os-macos.zip" ]; then
            echo "Found the macOS app bundle right here. Lovely."
            echo "Unzip it and drag uBlock OS.app into your Applications folder."
            echo "Then double-click it to open the blocker window."
            echo ""
            echo "All done, and thank you for trying it."
            exit 0
        else
            echo "macOS bundle not found next to this script. Download it from the releases page."
            exit 1
        fi
        ;;
esac

if [ -n "${BIN:-}" ]; then
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    cp "$BIN" "$INSTALL_DIR/ublock-os-rust"
    chmod +x "$INSTALL_DIR/ublock-os-rust"
    echo "Installed ublock-os-rust to $INSTALL_DIR"
    echo ""
    echo "All done, and thank you for trying it."
    echo ""
    echo "Next steps, whenever you are ready:"
    echo "  1. Compile the lists:   $INSTALL_DIR/ublock-os-rust compile"
    echo "  2. Open the window:     $INSTALL_DIR/ublock-os-rust gui"
    echo "     (opens in your web browser)"
    echo "  3. Click Apply system DNS in the window"
    echo "     (restore any time with: restore-dns)"
    echo ""
    echo "A gentle note: apps with their own DNS-over-HTTPS may need that"
    echo "setting turned off before they meet the blocker. The README explains."
    echo ""
fi
