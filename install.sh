#!/bin/sh
# User-level install of wifi-audit-lab. Never uses sudo.
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ "$(id -u)" -eq 0 ]; then
    echo "Please run as a normal user (this installer never needs root)." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 not found. Python 3.9 or newer is required." >&2
    exit 1
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || {
    echo "Python 3.9 or newer is required." >&2
    exit 1
}

if command -v pipx >/dev/null 2>&1; then
    echo "Installing with pipx (user level)..."
    pipx install --force "$DIR"
else
    echo "pipx not found; installing with pip --user..."
    python3 -m pip install --user --upgrade "$DIR" || {
        echo "pip --user failed (some distributions block it). Install pipx and run this script again." >&2
        exit 1
    }
fi

# Desktop entry and icon, user level only (never needs root). Failures here are not fatal.
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/applications"
ICON_DIR="$DATA_HOME/icons/hicolor/scalable/apps"
if [ -f "$DIR/wifi-audit-lab.desktop" ] && [ -f "$DIR/assets/logo.svg" ]; then
    if mkdir -p "$APP_DIR" "$ICON_DIR" \
        && cp "$DIR/assets/logo.svg" "$ICON_DIR/wifi-audit-lab.svg" \
        && cp "$DIR/wifi-audit-lab.desktop" "$APP_DIR/wifi-audit-lab.desktop"; then
        BIN=$(command -v wifi-audit-lab 2>/dev/null || true)
        if [ -z "$BIN" ] && [ -x "$HOME/.local/bin/wifi-audit-lab" ]; then
            BIN="$HOME/.local/bin/wifi-audit-lab"
        fi
        case "$BIN" in
            ""|*" "*) ;;
            /*) sed "s|^Exec=wifi-audit-lab |Exec=$BIN |" "$APP_DIR/wifi-audit-lab.desktop" > "$APP_DIR/wifi-audit-lab.desktop.tmp" \
                    && mv "$APP_DIR/wifi-audit-lab.desktop.tmp" "$APP_DIR/wifi-audit-lab.desktop" ;;
        esac
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
        fi
        echo "Installed desktop entry in $APP_DIR and icon in $ICON_DIR"
    else
        echo "Could not install the desktop entry (non-fatal)." >&2
    fi
fi

echo
echo "Done. Try:  wifi-audit-lab lab"
echo "If the command is not found, add ~/.local/bin to your PATH."
