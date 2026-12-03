#!/usr/bin/env python3
"""Build dist/lintun_<version>_amd64.deb with PySide6 bundled.

    packaging/build-deb.py [--wheels DIR]

Downloads the PySide6-Essentials and shiboken6 wheels from PyPI (or takes them
from --wheels), keeps only the Qt modules, libraries and plugins Lintun needs
(worked out with ldd), and packages everything under /usr/lib/lintun. System
library dependencies are found with ldd + dpkg -S, so build on the oldest
distribution you want to support (built on Ubuntu 24.04 / Mint 22 by default).
"""

from __future__ import annotations

import argparse
import glob
import gzip
import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lintun import APP_NAME, APP_TAGLINE, __version__  # noqa: E402

PYSIDE_VERSION = "6.10.0"
PY_MODULES = ("QtCore", "QtGui", "QtWidgets", "QtNetwork", "QtSvg")
QT_LIBS = ("Core", "Gui", "Widgets", "Network", "Svg", "DBus", "XcbQpa", "WaylandClient", "OpenGL")
PLUGIN_DIRS = ("platforms", "platformthemes", "platforminputcontexts", "imageformats", "iconengines",
               "xcbglintegrations", "wayland-decoration-client", "wayland-graphics-integration-client",
               "wayland-shell-integration", "tls", "networkinformation")
# Lintun only draws SVG icons and PNGs (built into QtGui); other image plugins pull in more libraries.
IMAGE_PLUGINS = ("libqsvg.so", "libqico.so", "libqgif.so")
MAINTAINER = "Vlad <vlad@minimax-converter.com>"

# What the five VPN kinds need at run time (Ubuntu 24.04 / Mint 22 package names; some are in
# universe, which Mint enables by default). openconnect: FortiGate SSL VPN, F5 BIG-IP and Cisco
# AnyConnect, with the stock vpnc-script our tunnel-script.sh wraps; openfortivpn + ppp: the
# FortiGate fallback; charon-cmd + plugins (eap-identity is in libcharon-extra-plugins):
# FortiGate IPsec; ip (iproute2): per-tunnel routes; python3-gi + WebKitGTK: the single sign-on
# window (lintun-sso); python3-cryptography: lintun-sso's Cisco sign-in (P-256 keys, decrypting
# the external-browser token); curl + xmlstarlet: openconnect's csd-post.sh, which sends the
# optional Cisco HostScan report (it needs curl, and xmlstarlet for a complete report).
# openconnect >= 9.12 rules out Debian 12 (9.01): the package targets Ubuntu 24.04+ / Mint 22+.
TUNNEL_DEPENDS = ("openconnect (>= 9.12)", "vpnc-scripts", "openfortivpn", "ppp", "charon-cmd",
                  "libstrongswan-standard-plugins", "libcharon-extauth-plugins",
                  "libcharon-extra-plugins", "iproute2", "python3-gi",
                  "gir1.2-gtk-3.0", "gir1.2-webkit2-4.1", "gir1.2-soup-3.0",
                  "python3-cryptography", "curl", "xmlstarlet")
BASE_DEPENDS = ("python3 (>= 3.10)", "openvpn", "pkexec | policykit-1") + TUNNEL_DEPENDS
# resolvectl (systemd-resolved) sets the VPN DNS per tunnel for FortiGate / F5 / Cisco. It is only
# recommended: systemd-resolved conflicts with resolvconf, and a hard dependency would make apt
# remove resolvconf (and change the machine's DNS setup) on systems that use it. Without
# resolvectl the tunnels still connect; tunnel-script.sh / the helper log that the VPN DNS was
# not applied, and OpenVPN uses /etc/openvpn/update-resolv-conf instead.
RECOMMENDS = ("polkitd | policykit-1", "systemd-resolved")

# Installed into /usr/libexec/lintun (root-owned; the helper refuses auxiliary files that are not
# owned like itself or are group/world-writable): source path, file name, mode.
LIBEXEC_FILES = (("lintun/helper/lintun-helper", "lintun-helper", 0o755),
                 ("lintun/dns-resolved.sh", "dns-resolved.sh", 0o755),
                 ("lintun/tunnel-script.sh", "tunnel-script.sh", 0o755),
                 ("lintun/helper/charon-cmd.conf", "charon-cmd.conf", 0o644))
# Programs inside the app directory that must stay executable. lintun-ext-browser is the
# --external-browser marker program openconnect runs during Cisco password sign-ins.
APP_EXECUTABLES = ("bin/lintun", "lintun/sso/lintun-sso", "lintun/sso/lintun-ext-browser")

# Newest first; dates in RFC 5322 form as Debian changelogs require.
CHANGELOG = (
    ("1.2.0", "Thu, 03 Dec 2026 18:00:00 +0000", (
        "Cisco AnyConnect (ASA / FTD, Cisco Secure Client gateways) through openconnect:"
        " password, single sign-on (SAML, embedded and external-browser modes) and client"
        " certificate sign-in, groups and group URLs, second passwords and Duo / challenge"
        " codes, an optional HostScan report (openconnect's csd-post.sh, which sends a"
        " generic report) and a custom user agent.",
        "Cisco load balancing: the tunnel may connect to the cluster member the gateway"
        " sends, with that member's certificate pinned from the same sign-in.",
        "Split tunnelling by default for Cisco, like FortiGate and F5.",
        "openconnect tunnels no longer show \"reconnecting\" after a DTLS dead peer"
        " detection; clearer messages when the gateway rejects the session or is"
        " unavailable.",
        "New dependencies: python3-cryptography, curl and xmlstarlet.",
        "Not yet tested against a real Cisco ASA or FTD.")),
    ("1.1.0", "Thu, 03 Dec 2026 12:00:00 +0000", (
        "FortiGate SSL VPN (openconnect, or openfortivpn), F5 BIG-IP (openconnect) and"
        " FortiGate IPsec (strongSwan charon-cmd) connections, next to OpenVPN.",
        "Split tunnelling by default for the new kinds: only the networks you choose go"
        " through the VPN, so other VPNs keep working.",
        "Single sign-on (SAML) window, FortiToken codes, client certificates, gateway"
        " certificate pinning.",
        "Tagline is now \"VPN GUI for Linux\".")),
    ("1.0.0", "Tue, 01 Dec 2026 12:00:00 +0000", ("Release 1.0.0.",)),
)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw).stdout


def fetch_wheels(dest: Path) -> list[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    have = sorted(dest.glob("*.whl"))
    if len(have) < 2:
        print("Downloading PySide6 wheels from PyPI…")
        subprocess.run([sys.executable, "-m", "pip", "download", "--no-deps", "--only-binary=:all:",
                        "--platform", "manylinux_2_34_x86_64", "--platform", "manylinux_2_28_x86_64",
                        "--python-version", "3.10", "--implementation", "cp", "-d", str(dest),
                        f"PySide6-Essentials=={PYSIDE_VERSION}", f"shiboken6=={PYSIDE_VERSION}"],
                       check=True)
        have = sorted(dest.glob("*.whl"))
    return have


def ldd(path: Path) -> list[tuple[str, str | None]]:
    out = subprocess.run(["ldd", str(path)], text=True, capture_output=True).stdout
    deps = []
    for line in out.splitlines():
        m = re.match(r"\s*(\S+) => (not found|\S+)", line)
        if m:
            deps.append((m.group(1), None if m.group(2) == "not found" else m.group(2)))
    return deps


def trim_vendor(vendor: Path):
    """Remove the parts of PySide6 that Lintun does not use."""
    ps = vendor / "PySide6"
    qt = ps / "Qt"
    for p in list(ps.iterdir()):
        name = p.name
        if p.is_file() and name.endswith(".abi3.so") and name.startswith("Qt"):
            if name.split(".")[0] not in PY_MODULES:
                p.unlink()
        elif p.is_file() and (name.endswith(".pyi") or name.startswith("libpyside6qml")):
            p.unlink()                      # type stubs; the QML helper library
        elif p.is_dir() and name not in ("Qt", "support"):
            shutil.rmtree(p)
        elif p.is_file() and not (name.endswith((".so", ".py", ".pyi", ".typed")) or ".so." in name):
            p.unlink()
    for d in ("qml", "translations", "libexec", "metatypes", "resources"):
        shutil.rmtree(qt / d, ignore_errors=True)
    for p in vendor.glob("shiboken6/*"):
        if p.is_dir() or p.suffix == ".pyi":   # C++ headers, stubs
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    for d in (qt / "plugins").iterdir():
        if d.name not in PLUGIN_DIRS:
            shutil.rmtree(d)
    for p in (qt / "plugins" / "imageformats").glob("*.so"):
        if p.name not in IMAGE_PLUGINS:
            p.unlink()

    lib = qt / "lib"
    keep = {f"libQt6{n}.so.6" for n in QT_LIBS}
    # Close over what the kept Python modules and Qt libraries need from the wheel.
    roots = [p for p in ps.glob("*.so*")] + [lib / k for k in keep if (lib / k).exists()]
    todo = list(roots)
    while todo:
        for soname, path in ldd(todo.pop()):
            if path and Path(path).parent.resolve() == lib.resolve() and soname not in keep:
                keep.add(soname)
                todo.append(lib / soname)
    # Plugins that would need a removed library are dropped instead.
    for plugin in (qt / "plugins").rglob("*.so"):
        if any(path is None or (Path(path).parent.resolve() == lib.resolve() and soname not in keep)
               for soname, path in ldd(plugin) if soname.startswith(("libQt6", "libicu"))):
            plugin.unlink()
    for p in lib.iterdir():
        if p.name not in keep and not p.name.startswith("libicu"):
            p.unlink() if p.is_file() or p.is_symlink() else shutil.rmtree(p)
    # icu: only what is still referenced
    used = set()
    for so in [*ps.glob("*.so*"), *lib.glob("*.so*"), *(qt / "plugins").rglob("*.so")]:
        used |= {s for s, _ in ldd(so)}
    for p in lib.glob("libicu*"):
        if p.name not in used:
            p.unlink()


def needed(path: Path) -> set[str]:
    out = subprocess.run(["readelf", "-d", str(path)], text=True, capture_output=True).stdout
    return set(re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out))


def system_depends(vendor: Path) -> list[str]:
    """Debian packages providing the system libraries the bundle links to *directly*
    (apt pulls in their own dependencies)."""
    libs = set()
    for so in vendor.rglob("*.so*"):
        if not so.is_file():
            continue
        direct = needed(so)
        for soname, path in ldd(so):
            if soname not in direct:
                continue
            if path is None:
                if not soname.startswith(("libQt6", "libicu", "libpyside", "libshiboken")):
                    print(f"  note: {so.relative_to(vendor)} needs {soname} (not installed here)")
                continue
            if not Path(path).resolve().is_relative_to(vendor.resolve()):
                libs.add(os.path.realpath(path))
    pkgs = set()
    for path in sorted(libs):
        try:
            out = run(["dpkg", "-S", path])
        except subprocess.CalledProcessError:
            alt = path.replace("/usr/lib/", "/lib/", 1)
            try:
                out = run(["dpkg", "-S", alt])
            except subprocess.CalledProcessError:
                print(f"  warning: no package owns {path}")
                continue
        pkgs.add(out.split(":")[0])
    deps = []
    for p in sorted(pkgs):
        if p in ("libc6", "libgcc-s1", "libstdc++6"):
            continue
        # Ubuntu 24.04 renamed some packages for 64-bit time_t; the old names are kept as
        # alternatives for derivatives that did not rename them (Debian 12 itself cannot
        # install the package: its openconnect is too old).
        deps.append(f"{p} | {p[:-3]}" if p.endswith("t64") else p)
    return ["libc6 (>= 2.34)", "libstdc++6", "libgcc-s1"] + deps


CONTROL = """Package: lintun
Version: {version}
Architecture: amd64
Maintainer: {maintainer}
Installed-Size: {size}
Depends: {depends}
Recommends: {recommends}
Section: net
Priority: optional
Description: {tagline}
 {name} is a free, open-source graphical front end for VPN connections on
 Linux. It connects to:
  - OpenVPN (import .ovpn files or set one up by hand)
  - FortiGate SSL VPN (through openconnect, or openfortivpn)
  - F5 BIG-IP (through openconnect)
  - FortiGate IPsec dial-up (through strongSwan charon-cmd)
  - Cisco AnyConnect / Secure Client gateways (through openconnect)
 .
 It shows live status, traffic and logs, and handles passwords, one-time codes
 (e.g. FortiToken, Duo), client certificates and single sign-on (SAML) in its
 own window. For FortiGate, F5, Cisco and IPsec it sends only the networks you
 choose through the VPN by default, so several VPNs can be connected at once.
 It applies the VPN's DNS servers (for FortiGate, F5 and Cisco through
 systemd-resolved; not yet for IPsec) and sits in the system tray.
 .
 Connecting can optionally work without an administrator password through a
 small sanitising helper (off by default).
 .
 Not affiliated with or endorsed by Fortinet, F5, Cisco or OpenVPN Inc.
 FortiGate and FortiToken are trademarks of Fortinet, Inc.; F5 and BIG-IP are
 trademarks of F5, Inc.; Cisco, AnyConnect and Cisco Secure Client are
 trademarks of Cisco Systems, Inc.; OpenVPN is a registered trademark of
 OpenVPN Inc. All other trademarks belong to their respective owners.
"""

POSTINST = """#!/bin/sh
set -e
if [ "$1" = configure ]; then
  python3 -m compileall -q /usr/lib/lintun/lintun >/dev/null 2>&1 || true
fi
exit 0
"""

PRERM = """#!/bin/sh
set -e
find /usr/lib/lintun -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true
exit 0
"""

POSTRM = """#!/bin/sh
set -e
case "$1" in
  remove|purge)
    # Policy created by "Connect without an administrator password" for our helper.
    if [ -f /usr/share/polkit-1/actions/org.lintun.helper.policy ] && \\
       grep -q /usr/libexec/lintun/ /usr/share/polkit-1/actions/org.lintun.helper.policy; then
      rm -f /usr/share/polkit-1/actions/org.lintun.helper.policy
    fi
    ;;
esac
exit 0
"""

COPYRIGHT = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Lintun
Upstream-Contact: {maintainer}

Files: *
Copyright: Lintun contributors
License: GPL-3+
 On Debian systems the full text is in /usr/share/common-licenses/GPL-3.

Files: usr/lib/lintun/vendor/*
Copyright: The Qt Company Ltd. and other contributors
License: LGPL-3
 Qt {pyside} and Qt for Python (PySide6 / shiboken6), used as separate,
 replaceable shared libraries. On Debian systems the full text is in
 /usr/share/common-licenses/LGPL-3; a copy is in
 /usr/lib/lintun/lintun/licenses/LGPL-3.0.txt. Source code:
 https://download.qt.io/official_releases/QtForPython/ and
 https://download.qt.io/official_releases/qt/

Files: usr/lib/lintun/lintun/theme.py
Copyright: Lucide Contributors; portions Cole Bemis (Feather, MIT)
License: ISC
 Line icons adapted from Lucide (https://lucide.dev). Full text in
 /usr/lib/lintun/lintun/licenses/Lucide-ISC.txt.
"""


def control_text(size_kb: int, lib_depends: list[str]) -> str:
    """The DEBIAN/control file: our fixed dependencies plus the bundle's system libraries."""
    return CONTROL.format(
        version=__version__, maintainer=MAINTAINER, size=size_kb,
        depends=", ".join([*BASE_DEPENDS, *lib_depends]), recommends=", ".join(RECOMMENDS),
        tagline=APP_TAGLINE, name=APP_NAME)


def changelog_text() -> str:
    out = []
    for version, date, items in CHANGELOG:
        out.append(f"lintun ({version}) stable; urgency=medium\n\n")
        for item in items:
            lines = textwrap.wrap(item, 74, break_on_hyphens=False)
            out.append("  * " + "\n    ".join(lines) + "\n")
        out.append(f"\n -- {MAINTAINER}  {date}\n\n")
    return "".join(out).rstrip("\n") + "\n"


def copy_tree(src: Path, dst: Path):
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def normalise_modes(root: Path):
    root.chmod(0o755)
    for p in root.rglob("*"):
        if p.is_symlink():
            continue
        if p.is_dir():
            p.chmod(0o755)
        else:
            exe = p.stat().st_mode & 0o111 or p.suffix == ".so" or ".so." in p.name
            p.chmod(0o755 if exe else 0o644)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--wheels", type=Path, default=ROOT / "build" / "wheels")
    args = ap.parse_args()
    missing = [rel for rel in [src for src, _, _ in LIBEXEC_FILES] + list(APP_EXECUTABLES)
               if not (ROOT / rel).is_file()]
    if missing:
        sys.exit("Missing from the source tree: " + ", ".join(missing))
    if CHANGELOG[0][0] != __version__:
        sys.exit(f"Add a CHANGELOG entry for {__version__} first.")

    build = ROOT / "build" / "deb"
    pkg = build / "lintun"
    shutil.rmtree(build, ignore_errors=True)
    app = pkg / "usr/lib/lintun"
    app.mkdir(parents=True)

    print("Unpacking PySide6…")
    vendor = app / "vendor"
    vendor.mkdir()
    for whl in fetch_wheels(args.wheels):
        with zipfile.ZipFile(whl) as z:
            z.extractall(vendor)
    for d in vendor.glob("*.dist-info"):
        shutil.rmtree(d)
    before = sum(f.stat().st_size for f in vendor.rglob("*") if f.is_file())
    trim_vendor(vendor)
    after = sum(f.stat().st_size for f in vendor.rglob("*") if f.is_file())
    print(f"  PySide6 trimmed from {before >> 20} MB to {after >> 20} MB")

    print("Copying Lintun…")
    copy_tree(ROOT / "lintun", app / "lintun")
    (app / "bin").mkdir()
    shutil.copy(ROOT / "bin/lintun", app / "bin/lintun")
    (pkg / "usr/bin").mkdir(parents=True)
    os.symlink("../lib/lintun/bin/lintun", pkg / "usr/bin/lintun")
    libexec = pkg / "usr/libexec/lintun"
    libexec.mkdir(parents=True)
    for src, name, _mode in LIBEXEC_FILES:
        shutil.copy(ROOT / src, libexec / name)
    for rel, src in (("usr/share/applications/lintun.desktop", "data/lintun.desktop"),
                     ("usr/share/icons/hicolor/scalable/apps/lintun.svg", "data/lintun.svg"),
                     ("usr/share/doc/lintun/README.md", "README.md")):
        (pkg / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / src, pkg / rel)
    doc = pkg / "usr/share/doc/lintun"
    (doc / "copyright").write_text(COPYRIGHT.format(maintainer=MAINTAINER, pyside=PYSIDE_VERSION))
    with gzip.open(doc / "changelog.gz", "wt") as f:
        f.write(changelog_text())
    normalise_modes(pkg)
    # Set exact modes for files whose permissions matter, whatever the checkout's modes were.
    for _src, name, mode in LIBEXEC_FILES:
        (libexec / name).chmod(mode)
    for rel in APP_EXECUTABLES:
        (app / rel).chmod(0o755)

    print("Finding system library dependencies…")
    depends = system_depends(vendor)
    size_kb = sum(f.stat().st_size for f in pkg.rglob("*") if f.is_file() and not f.is_symlink()) // 1024
    debian = pkg / "DEBIAN"
    debian.mkdir()
    (debian / "control").write_text(control_text(size_kb, depends))
    for name, text in (("postinst", POSTINST), ("prerm", PRERM), ("postrm", POSTRM)):
        (debian / name).write_text(text)
        (debian / name).chmod(0o755)

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    out = dist / f"lintun_{__version__}_amd64.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(pkg), str(out)], check=True)
    print(f"\nBuilt {out} ({out.stat().st_size >> 20} MB, installs {size_kb >> 10} MB)")
    print("Depends:", ", ".join([*BASE_DEPENDS, *depends]))


if __name__ == "__main__":
    main()
