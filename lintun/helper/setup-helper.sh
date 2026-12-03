#!/bin/sh
# Turn the password-free connection helper on or off. Run as root:
#   sudo ./setup-helper.sh install      (or: uninstall)
# Lintun runs this through pkexec from Configuration → Settings.
#
# If the .deb is installed it already ships the helper in /usr/libexec/lintun;
# then only the polkit policy is added or removed. Otherwise (source install)
# the helper is copied to /usr/local/libexec/lintun first, together with the files
# it uses: dns-resolved.sh (OpenVPN DNS), tunnel-script.sh (openconnect's
# routes/DNS script for FortiGate, F5 and Cisco) and charon-cmd.conf (FortiGate
# IPsec).
# The helper only uses these if they are root-owned and not writable by others.
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
PACKAGED=/usr/libexec/lintun/lintun-helper
LOCAL_DIR=/usr/local/libexec/lintun
POLICY=/usr/share/polkit-1/actions/org.lintun.helper.policy

[ "$(id -u)" = 0 ] || { echo "Run this as root (sudo)." >&2; exit 1; }

remove_legacy() {   # the app's previous name
  rm -f /usr/share/polkit-1/actions/org.openvpngui.helper.policy \
        /usr/local/libexec/openvpn-gui/openvpn-gui-helper /usr/local/libexec/openvpn-gui/dns-resolved.sh
  rmdir /usr/local/libexec/openvpn-gui 2>/dev/null || true
}

case "${1:-}" in
  install)
    remove_legacy
    if [ -x "$PACKAGED" ] && [ "$(stat -c %u "$PACKAGED")" = 0 ]; then
      HELPER=$PACKAGED
    else
      install -d -m 755 -o root -g root "$LOCAL_DIR"
      install -m 755 -o root -g root "$SRC/lintun-helper" "$LOCAL_DIR/lintun-helper"
      install -m 755 -o root -g root "$SRC/../dns-resolved.sh" "$LOCAL_DIR/dns-resolved.sh"
      install -m 755 -o root -g root "$SRC/../tunnel-script.sh" "$LOCAL_DIR/tunnel-script.sh"
      install -m 644 -o root -g root "$SRC/charon-cmd.conf" "$LOCAL_DIR/charon-cmd.conf"
      HELPER=$LOCAL_DIR/lintun-helper
    fi
    install -d -m 755 "$(dirname "$POLICY")"
    tmp=$(mktemp "$POLICY.XXXXXX")
    sed "s#@HELPER_PATH@#$HELPER#" "$SRC/org.lintun.helper.policy.in" > "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$POLICY"
    echo "Installed: VPN connections no longer ask for an administrator password."
    ;;
  uninstall)
    remove_legacy
    rm -f "$POLICY" "$LOCAL_DIR/lintun-helper" "$LOCAL_DIR/dns-resolved.sh" \
          "$LOCAL_DIR/tunnel-script.sh" "$LOCAL_DIR/charon-cmd.conf"
    rmdir "$LOCAL_DIR" 2>/dev/null || true
    echo "Removed: VPN connections ask for an administrator password again."
    ;;
  *)
    echo "usage: $0 install|uninstall" >&2; exit 2 ;;
esac
