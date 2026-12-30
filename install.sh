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

echo
echo "Done. Try:  wifi-audit-lab lab"
echo "If the command is not found, add ~/.local/bin to your PATH."
