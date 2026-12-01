#!/bin/sh
# Install Lintun.  Usage:
#   ./install.sh            install for the current user (~/.local)
#   sudo ./install.sh --system   install system-wide (/usr/local)
#   ./install.sh --uninstall [--system]
set -eu
cd "$(dirname "$0")"

SYSTEM=0; UNINSTALL=0
for a in "$@"; do
  case "$a" in
    --system) SYSTEM=1 ;;
    --uninstall) UNINSTALL=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

if [ "$SYSTEM" = 1 ]; then
  PREFIX=/usr/local; SHARE=$PREFIX/share/lintun; BIN=$PREFIX/bin
  APPS=$PREFIX/share/applications; ICONS=$PREFIX/share/icons/hicolor/scalable/apps
else
  PREFIX="$HOME/.local"; SHARE=$PREFIX/share/lintun; BIN=$PREFIX/bin
  APPS=$PREFIX/share/applications; ICONS=$PREFIX/share/icons/hicolor/scalable/apps
fi

if [ "$UNINSTALL" = 1 ]; then
  rm -rf "$SHARE"
  rm -f "$BIN/lintun" "$APPS/lintun.desktop" "$ICONS/lintun.svg"
  # the previous name of this app
  rm -rf "$PREFIX/share/openvpn-gui"
  rm -f "$BIN/openvpn-gui" "$APPS/openvpn-gui.desktop" "$ICONS/openvpn-gui.svg"
  echo "Uninstalled from $PREFIX (your profiles in ~/.config/lintun were kept)."
  exit 0
fi

mkdir -p "$SHARE"
if python3 -c 'import PySide6.QtWidgets, PySide6.QtNetwork, PySide6.QtSvg' 2>/dev/null; then
  echo "Using the system's PySide6."
  rm -rf "$SHARE/venv"
else
  # Ubuntu 24.04 / Mint 22 do not package PySide6: use a private virtualenv.
  echo "PySide6 not found: installing it into $SHARE/venv (about 100 MB)..."
  python3 -m venv "$SHARE/venv" || {
    echo "Could not create a virtualenv. Install it with:  sudo apt install python3-venv" >&2; exit 1; }
  "$SHARE/venv/bin/pip" install --quiet --upgrade pip
  "$SHARE/venv/bin/pip" install --quiet "PySide6-Essentials>=6.5" || {
    echo "Installing PySide6 failed (no internet?)." >&2; exit 1; }
fi
command -v openvpn >/dev/null 2>&1 || [ -x /usr/sbin/openvpn ] || echo "Warning: openvpn is not installed (sudo apt install openvpn)" >&2

mkdir -p "$BIN" "$APPS" "$ICONS"
# Remove the copy installed under the app's previous name (profiles are migrated on first start).
rm -rf "$PREFIX/share/openvpn-gui"
rm -f "$BIN/openvpn-gui" "$APPS/openvpn-gui.desktop" "$ICONS/openvpn-gui.svg"
rm -rf "$SHARE/lintun" "$SHARE/bin"
cp -r lintun "$SHARE/"
find "$SHARE/lintun" -name '__pycache__' -prune -exec rm -rf {} +
install -d "$SHARE/bin"
install -m 755 bin/lintun "$SHARE/bin/lintun"
ln -sf "$SHARE/bin/lintun" "$BIN/lintun"
install -m 644 data/lintun.desktop "$APPS/lintun.desktop"
install -m 644 data/lintun.svg "$ICONS/lintun.svg"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$PREFIX/share/icons/hicolor" 2>/dev/null || true
echo "Installed to $PREFIX. Launch \"Lintun\" from the menu or run: lintun"
