#!/bin/sh
# Install Lintun.  Usage:
#   ./install.sh            install for the current user (~/.local)
#   sudo ./install.sh --system   install system-wide (/usr/local)
#   ./install.sh --uninstall [--system]
set -eu
cd "$(dirname "$0")"
# Nothing we install may be writable by the group or others: when Lintun runs lintun-helper
# through pkexec as root, the helper refuses tunnel-script.sh / charon-cmd.conf in a directory
# others could write to. Many desktops (Mint, Ubuntu) default to umask 002.
umask 022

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

# The other VPN types use further programs. They are optional; Lintun also warns when you
# set one up. Package names are Debian / Ubuntu / Mint ones.
MISSING=""
need() {   # need PACKAGE FILE...: PACKAGE is missing unless one of the FILEs exists
  pkg=$1; shift
  for f in "$@"; do [ -e "$f" ] && return 0; done
  case " $MISSING " in *" $pkg "*) ;; *) MISSING="${MISSING:+$MISSING }$pkg" ;; esac
  return 1
}
FORTI_SSL=1; FORTI_OFV=1; F5=1; IPSEC=1; SSO=1; CISCO_SSO=1; HOSTSCAN=1
need openconnect /usr/sbin/openconnect /usr/bin/openconnect || { FORTI_SSL=0; F5=0; }
need vpnc-scripts /usr/share/vpnc-scripts/vpnc-script || { FORTI_SSL=0; F5=0; }
need openfortivpn /usr/bin/openfortivpn || FORTI_OFV=0
need ppp /usr/sbin/pppd /sbin/pppd || FORTI_OFV=0
need charon-cmd /usr/sbin/charon-cmd || IPSEC=0
need libstrongswan-standard-plugins /usr/lib/ipsec/plugins/libstrongswan-openssl.so || IPSEC=0
need libcharon-extauth-plugins /usr/lib/ipsec/plugins/libstrongswan-xauth-generic.so || IPSEC=0
need libcharon-extra-plugins /usr/lib/ipsec/plugins/libstrongswan-eap-identity.so || IPSEC=0
need iproute2 /usr/sbin/ip /usr/bin/ip /sbin/ip /bin/ip || { FORTI_SSL=0; FORTI_OFV=0; F5=0; IPSEC=0; }
# The optional Cisco HostScan report is sent by openconnect's csd-post.sh, which uses curl
# (and xmlstarlet for a complete report).
need curl /usr/bin/curl || HOSTSCAN=0
need xmlstarlet /usr/bin/xmlstarlet || HOSTSCAN=0
# DNS for FortiGate / F5 / Cisco tunnels is set per tunnel with resolvectl.
need systemd-resolved /usr/bin/resolvectl || true
# The single sign-on (SAML) window runs on the system Python with GTK 3 and WebKitGTK.
if ! /usr/bin/python3 -c "import gi; gi.require_version('Gtk', '3.0'); gi.require_version('WebKit2', '4.1'); gi.require_version('Soup', '3.0')" 2>/dev/null; then
  SSO=0
  for pkg in python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1 gir1.2-soup-3.0; do
    case " $MISSING " in *" $pkg "*) ;; *) MISSING="${MISSING:+$MISSING }$pkg" ;; esac
  done
fi
# Cisco single sign-on also needs python3-cryptography on the system Python.
if ! /usr/bin/python3 -c "import cryptography.hazmat.primitives.asymmetric.ec" 2>/dev/null; then
  CISCO_SSO=0
  case " $MISSING " in *" python3-cryptography "*) ;; *) MISSING="${MISSING:+$MISSING }python3-cryptography" ;; esac
fi
if [ -n "$MISSING" ]; then
  {
    echo "Note: some programs for the non-OpenVPN VPN types are not installed:"
    [ "$FORTI_SSL" = 1 ] || echo "  - FortiGate SSL VPN, F5 BIG-IP and Cisco AnyConnect need openconnect (9.12 or newer) and vpnc-scripts"
    [ "$FORTI_OFV" = 1 ] || echo "  - the openfortivpn option for FortiGate needs openfortivpn and ppp"
    [ "$IPSEC" = 1 ] || echo "  - FortiGate IPsec needs charon-cmd and the strongSwan plugins"
    [ "$SSO" = 1 ] || echo "  - single sign-on (SAML) needs Python GTK 3 and WebKitGTK"
    [ "$CISCO_SSO" = 1 ] || echo "  - single sign-on for Cisco AnyConnect also needs python3-cryptography"
    [ "$HOSTSCAN" = 1 ] || echo "  - the Cisco HostScan report needs curl and xmlstarlet"
    command -v resolvectl >/dev/null 2>&1 || [ -e /usr/bin/resolvectl ] || \
      echo "  - VPN DNS for FortiGate, F5 and Cisco needs systemd-resolved (resolvectl)"
    echo "OpenVPN works without them. To install them:"
    echo "  sudo apt install $MISSING"
  } >&2
fi

mkdir -p "$BIN" "$APPS" "$ICONS"
# Remove the copy installed under the app's previous name (profiles are migrated on first start).
rm -rf "$PREFIX/share/openvpn-gui"
rm -f "$BIN/openvpn-gui" "$APPS/openvpn-gui.desktop" "$ICONS/openvpn-gui.svg"
rm -rf "$SHARE/lintun" "$SHARE/bin"
cp -r lintun "$SHARE/"
find "$SHARE/lintun" -name '__pycache__' -prune -exec rm -rf {} +
install -d "$SHARE/bin"
install -m 755 bin/lintun "$SHARE/bin/lintun"
# cp keeps the modes of the checkout (minus the umask). Remove group/other write access
# explicitly anyway (a clone made under umask 002 has g+w files and an existing $SHARE may be
# g+w too), and make sure the programs stay runnable.
chmod go-w "$SHARE"
chmod -R go-w "$SHARE/lintun" "$SHARE/bin"
for f in lintun/sso/lintun-sso lintun/sso/lintun-ext-browser lintun/helper/lintun-helper \
         lintun/helper/setup-helper.sh lintun/tunnel-script.sh lintun/dns-resolved.sh; do
  [ ! -f "$SHARE/$f" ] || chmod 755 "$SHARE/$f"
done
[ ! -f "$SHARE/lintun/helper/charon-cmd.conf" ] || chmod 644 "$SHARE/lintun/helper/charon-cmd.conf"
ln -sf "$SHARE/bin/lintun" "$BIN/lintun"
install -m 644 data/lintun.desktop "$APPS/lintun.desktop"
install -m 644 data/lintun.svg "$ICONS/lintun.svg"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$PREFIX/share/icons/hicolor" 2>/dev/null || true
echo "Installed to $PREFIX. Launch \"Lintun\" from the menu or run: lintun"
