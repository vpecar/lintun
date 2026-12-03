"""Filesystem locations used by the application."""

import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from . import APP_ID


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    d = Path(base) / APP_ID
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def profiles_dir() -> Path:
    d = config_dir() / "profiles"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def runtime_dir() -> Path:
    """Directory holding management sockets and pid files.

    Must be short (unix socket paths are limited to 107 bytes) and private.
    """
    base = os.environ.get("XDG_RUNTIME_DIR")
    # "<dir>/<12 hex>.sock" must fit in sun_path (108 bytes incl. NUL).
    if base and os.path.isdir(base) and os.access(base, os.W_OK) and len(base) < 70:
        d = Path(base) / APP_ID
    else:
        d = Path("/tmp") / f"{APP_ID}-{os.getuid()}"
    try:
        d.mkdir(mode=0o700, exist_ok=True)
        st = d.lstat()
        ok = st.st_uid == os.getuid() and not d.is_symlink() and d.is_dir()
    except OSError:
        ok = False
    if not ok:
        # Someone else squatted the predictable path (only possible in /tmp).
        if _fallback_runtime is None:
            globals()["_fallback_runtime"] = Path(
                tempfile.mkdtemp(prefix=f"ovg-{os.getuid()}-"))
        return _fallback_runtime
    os.chmod(d, 0o700)
    return d


_fallback_runtime: Path | None = None


def find_openvpn() -> str | None:
    for cand in ("/usr/sbin/openvpn", "/usr/bin/openvpn", "/usr/local/sbin/openvpn"):
        if os.access(cand, os.X_OK):
            return cand
    found = shutil.which("openvpn")
    return os.path.abspath(found) if found else None


def find_pkexec() -> str | None:
    for cand in ("/usr/bin/pkexec", "/bin/pkexec"):
        if os.access(cand, os.X_OK):
            return cand
    return shutil.which("pkexec")


def uses_systemd_resolved() -> bool:
    try:
        target = os.path.realpath("/etc/resolv.conf")
    except OSError:
        return False
    return target.startswith("/run/systemd/resolve/") and shutil.which("resolvectl") is not None


def _real_resolvconf() -> bool:
    """True if `resolvconf` is the real package, not systemd's resolvectl shim."""
    rc = shutil.which("resolvconf")
    return bool(rc) and os.path.basename(os.path.realpath(rc)) != "resolvectl"


def find_dns_script() -> str | None:
    """Return a helper script that applies DNS servers pushed by the VPN server."""
    if uses_systemd_resolved():
        own = Path(__file__).resolve().parent / "dns-resolved.sh"
        if os.access(own, os.X_OK):
            return str(own)
        for c in ("/etc/openvpn/update-systemd-resolved",
                  "/usr/share/openvpn/update-systemd-resolved"):
            if os.access(c, os.X_OK):
                return c
        return None
    if _real_resolvconf() and os.access("/etc/openvpn/update-resolv-conf", os.X_OK):
        return "/etc/openvpn/update-resolv-conf"
    return None


# -- password-free helper (see lintun/helper/) ---------------------------------
HELPER_POLICY = "/usr/share/polkit-1/actions/org.lintun.helper.policy"
HELPER_RUN_ROOT = "/run/lintun"


def helper_path() -> str | None:
    """The helper the installed polkit policy allows (the .deb ships it in
    /usr/libexec/lintun, setup-helper.sh from a source install in /usr/local/libexec)."""
    try:
        with open(HELPER_POLICY) as f:
            text = f.read()
    except OSError:
        return None
    m = re.search(r'policykit\.exec\.path">\s*([^<\s]+)\s*<', text)
    return m.group(1) if m else None


def helper_installed() -> bool:
    p = helper_path()
    return bool(p) and os.access(p, os.X_OK)


def helper_runtime_dir() -> Path:
    """Where the helper puts sockets, logs and pid files (root-owned)."""
    return Path(HELPER_RUN_ROOT) / str(os.getuid())


def helper_setup_script() -> Path:
    return Path(__file__).resolve().parent / "helper" / "setup-helper.sh"


# -- the app's previous name ("OpenVPN GUI", openvpn-gui) -------------------------
LEGACY_ID = "openvpn-gui"


def legacy_runtime_dirs() -> list[Path]:
    """Where tunnels started by the previous version keep their sockets."""
    dirs = [Path("/tmp") / f"{LEGACY_ID}-{os.getuid()}"]
    base = os.environ.get("XDG_RUNTIME_DIR")
    if base:
        dirs.insert(0, Path(base) / LEGACY_ID)
    return [d for d in dirs if d.is_dir() and d.lstat().st_uid == os.getuid() and not d.is_symlink()]


def migrate_legacy_config() -> bool:
    """Copy ~/.config/openvpn-gui to ~/.config/lintun once. The old folder is
    left in place. Returns True if something was migrated."""
    base = Path(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"))
    old, new = base / LEGACY_ID, base / APP_ID
    if new.exists() or not (old / "profiles.json").is_file():
        return False
    tmp = base / f".{APP_ID}-migrating"
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(old, tmp, symlinks=True)
    data_file = tmp / "profiles.json"
    try:
        data = json.loads(data_file.read_text())
        old_prefix, new_prefix = str(old) + os.sep, str(new) + os.sep
        for prof in data.get("profiles", []):
            cfg = prof.get("config", "")
            if cfg.startswith(old_prefix):
                prof["config"] = new_prefix + cfg[len(old_prefix):]
        fd = os.open(data_file, os.O_WRONLY | os.O_TRUNC)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
    except (OSError, ValueError):
        pass
    os.chmod(tmp, 0o700)
    os.rename(tmp, new)
    return True


# -- other VPN types (FortiGate, F5, Cisco, FortiGate IPsec) -----------------------
INSTALLED_HELPER = "/usr/libexec/lintun/lintun-helper"


def _find_tool(name: str, candidates: tuple) -> str | None:
    for cand in candidates:
        if os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name)
    return os.path.abspath(found) if found else None


def find_openconnect() -> str | None:
    return _find_tool("openconnect", ("/usr/sbin/openconnect", "/usr/bin/openconnect",
                                      "/usr/local/sbin/openconnect"))


def find_openfortivpn() -> str | None:
    return _find_tool("openfortivpn", ("/usr/bin/openfortivpn", "/usr/sbin/openfortivpn",
                                       "/usr/local/bin/openfortivpn"))


def find_charon_cmd() -> str | None:
    return _find_tool("charon-cmd", ("/usr/sbin/charon-cmd", "/usr/bin/charon-cmd",
                                     "/usr/local/sbin/charon-cmd"))


def tool_for_engine(engine: str) -> str | None:
    """The program a tunnel engine needs, or None if it is not installed."""
    finder = {"openconnect": find_openconnect, "openfortivpn": find_openfortivpn,
              "charon-cmd": find_charon_cmd}.get(engine)
    return finder() if finder else None


def _root_owned_file(path: str) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return st.st_uid == 0 and not st.st_mode & 0o022 and os.access(path, os.X_OK)


def tunnel_helper() -> str | None:
    """The lintun-helper used for non-OpenVPN tunnels ("lintun-helper tunnel ...").

    The policy's helper runs without a password. Otherwise an installed, root-owned
    copy or the copy in this source tree is used; pkexec then asks for the
    administrator password through its generic action."""
    if helper_installed():
        return helper_path()
    if _root_owned_file(INSTALLED_HELPER):
        return INSTALLED_HELPER
    own = Path(__file__).resolve().parent / "helper" / "lintun-helper"
    return str(own) if os.access(own, os.X_OK) else None


def sso_program() -> Path:
    """The embedded single sign-on browser (GTK + WebKit, its own process)."""
    return Path(__file__).resolve().parent / "sso" / "lintun-sso"


def ext_browser_program() -> Path:
    """The marker program given to ``openconnect --authenticate --external-browser``
    (Cisco): it only prints a line, so a password sign-in never opens the user's
    web browser when the group turns out to use single sign-on."""
    return Path(__file__).resolve().parent / "sso" / "lintun-ext-browser"


CSD_WRAPPERS = ("/usr/libexec/openconnect/csd-post.sh", "/usr/lib/openconnect/csd-post.sh")


def find_csd_wrapper() -> str | None:
    """openconnect's HostScan (CSD) script, which sends a generic posture report."""
    for cand in CSD_WRAPPERS:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def sso_data_dir(profile_id: str) -> Path:
    """Where lintun-sso keeps a profile's sign-in cookies (IdP "remember me")."""
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / APP_ID / "sso" / profile_id
