"""Profile storage: importing .ovpn files and the files they reference, and
profiles of the other VPN types (settings in tunnel.json, see tunnelcfg)."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .paths import config_dir, profiles_dir, sso_data_dir
from .tunnelcfg import CLIENT_CERT, CLIENT_KEY, PSK_FILE, TunnelConfig, has_ctl

# Directives whose first argument is a file path that we copy on import.
FILE_DIRECTIVES = {
    "ca", "cert", "key", "pkcs12", "dh", "extra-certs", "crl-verify",
    "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "auth-user-pass",
    "http-proxy-user-pass", "askpass", "peer-fingerprint",
}
# Inline blocks like <ca> ... </ca> are kept as-is.
INLINE_OPEN = re.compile(r"^\s*<([a-z0-9-]+)>\s*$", re.I)


@dataclass
class Profile:
    id: str
    name: str
    config: str                      # absolute path to the .ovpn file (or tunnel.json)
    username: str = ""
    remember_username: bool = True
    apply_dns: bool = True
    extra: dict = field(default_factory=dict)
    kind: str = "openvpn"            # openvpn | fortinet | f5 | cisco | fortinet-ipsec (see tunnelcfg)

    @property
    def config_path(self) -> Path:
        return Path(self.config)

    @property
    def directory(self) -> Path:
        return self.config_path.parent

    def exists(self) -> bool:
        return self.config_path.is_file()

    @property
    def is_openvpn(self) -> bool:
        return self.kind == "openvpn"

    @property
    def psk_path(self) -> Path:
        """Saved IPsec pre-shared key (FortiGate IPsec profiles only)."""
        return self.directory / PSK_FILE

    def has_saved_psk(self) -> bool:
        return not self.is_openvpn and self.psk_path.is_file()

    def saved_psk(self) -> str | None:
        if self.is_openvpn:
            return None
        try:
            fd = os.open(self.psk_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                data = f.read(MAX_PSK + 1)
        except OSError:
            return None
        try:
            psk = data.decode("utf-8")
        except UnicodeDecodeError:
            return None
        return psk if psk and len(data) <= MAX_PSK and not has_ctl(psk) else None


def parse_directives(text: str):
    """Yield (directive, args, lineno) for every non-inline config line."""
    inline = None
    for lineno, raw in enumerate(text.splitlines()):
        line = raw.strip()
        if inline:
            if line.lower() == f"</{inline}>":
                inline = None
            continue
        m = INLINE_OPEN.match(line)
        if m:
            inline = m.group(1).lower()
            continue
        if not line or line[0] in "#;":
            continue
        parts = _split_args(line)
        if parts:
            yield parts[0].lower().lstrip("-"), parts[1:], lineno


def _split_args(line: str) -> list[str]:
    """Split an OpenVPN config line, honouring quotes and stopping at comments."""
    out, cur, quote, has = [], [], None, False
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(line):
                cur.append(line[i + 1]); i += 2; continue
            if c == quote:
                quote = None
            else:
                cur.append(c)
        elif c in "\"'":
            quote, has = c, True
        elif c.isspace():
            if cur or has:
                out.append("".join(cur)); cur, has = [], False
        elif c in "#;" and not cur and not has:
            break
        elif c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1]); i += 2; continue
        else:
            cur.append(c)
        i += 1
    if cur or has:
        out.append("".join(cur))
    return out


def referenced_files(text: str) -> list[str]:
    """Relative/absolute file paths the config refers to (excluding inline/stdin)."""
    files = []
    for name, args, _ in parse_directives(text):
        if name in FILE_DIRECTIVES and args:
            arg = args[0]
            if arg in ("[inline]", "stdin") or (name == "peer-fingerprint"):
                continue
            files.append(arg)
    return files


def config_has_directive(text: str, *names: str) -> bool:
    names = {n.lower() for n in names}
    return any(n in names for n, _, _ in parse_directives(text))


def suggested_name(path: Path) -> str:
    return path.stem.replace("_", " ").strip() or "VPN"


class ProfileStore:
    def __init__(self, base: Path | None = None):
        self.base = base or config_dir()
        self.base.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.file = self.base / "profiles.json"
        self.profiles: list[Profile] = []
        self.settings: dict = {"minimize_to_tray": True, "notifications": True,
                               "start_hidden": False}
        self.load()

    # -- persistence -------------------------------------------------------
    def load(self):
        if not self.file.exists():
            return
        try:
            data = json.loads(self.file.read_text())
        except (OSError, ValueError):
            return
        known = set(Profile.__dataclass_fields__)
        self.profiles = []
        for p in data.get("profiles", []):
            if not isinstance(p, dict) or "id" not in p or "config" not in p:
                continue
            prof = Profile(**{k: v for k, v in p.items() if k in known})
            if not isinstance(prof.kind, str) or not prof.kind:
                prof.kind = "openvpn"      # profiles saved before 1.1 are all OpenVPN
            self.profiles.append(prof)
        self.settings.update(data.get("settings", {}))

    def save(self):
        data = {"profiles": [asdict(p) for p in self.profiles], "settings": self.settings}
        tmp = self.file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, self.file)

    # -- operations --------------------------------------------------------
    def get(self, pid: str) -> Profile | None:
        return next((p for p in self.profiles if p.id == pid), None)

    def unique_name(self, name: str) -> str:
        names = {p.name for p in self.profiles}
        if name not in names:
            return name
        i = 2
        while f"{name} ({i})" in names:
            i += 1
        return f"{name} ({i})"

    def import_file(self, src: str | os.PathLike, name: str | None = None) -> tuple[Profile, list[str]]:
        """Copy a config and its relative file references into private storage.

        Returns the new profile and a list of warnings (missing files etc.).
        """
        src = Path(src).expanduser().resolve()
        text = src.read_text(errors="replace")
        if not config_has_directive(text, "client", "remote", "tls-client", "pull"):
            raise ValueError(f"{src.name} does not look like an OpenVPN client configuration")
        pid = secrets.token_hex(6)
        dest_dir = profiles_dir() / pid
        dest_dir.mkdir(mode=0o700)
        warnings = []
        try:
            for ref in referenced_files(text):
                p = Path(ref)
                if p.is_absolute():
                    if not p.exists():
                        warnings.append(f"Referenced file not found: {ref}")
                    continue
                source = (src.parent / p).resolve()
                try:
                    rel = source.relative_to(src.parent)
                except ValueError:
                    warnings.append(f"Not copied (outside config folder): {ref}")
                    continue
                if not source.is_file():
                    warnings.append(f"Referenced file not found: {ref}")
                    continue
                target = dest_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copyfile(source, target)
                os.chmod(target, 0o600)
            dest = dest_dir / "client.ovpn"
            shutil.copyfile(src, dest)
            os.chmod(dest, 0o600)
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise
        prof = Profile(id=pid, name=self.unique_name(name or suggested_name(src)), config=str(dest))
        self.profiles.append(prof)
        self.save()
        return prof, warnings

    def remove(self, pid: str):
        prof = self.get(pid)
        if not prof:
            return
        self.profiles.remove(prof)
        self.save()
        managed = profiles_dir() / pid
        if prof.directory == managed and managed.is_dir():
            shutil.rmtree(managed, ignore_errors=True)
        if not prof.is_openvpn and _ID_RE.match(pid):
            # Sign-in window data (cookies of the identity provider).
            shutil.rmtree(sso_data_dir(pid), ignore_errors=True)
            cache = Path(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"))
            shutil.rmtree(cache / "lintun" / "sso" / pid, ignore_errors=True)

    def rename(self, pid: str, name: str):
        prof = self.get(pid)
        if prof and name.strip():
            prof.name = self.unique_name(name.strip()) if name.strip() != prof.name else prof.name
            self.save()

    def create(self, name: str, text: str) -> Profile:
        """Save config text as a new managed profile."""
        if not config_has_directive(text, "client", "remote", "tls-client", "pull"):
            raise ValueError("This does not look like an OpenVPN client configuration.")
        pid = secrets.token_hex(6)
        dest_dir = profiles_dir() / pid
        dest_dir.mkdir(mode=0o700)
        dest = dest_dir / "client.ovpn"
        try:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise
        prof = Profile(id=pid, name=self.unique_name(name.strip() or "VPN"), config=str(dest))
        self.profiles.append(prof)
        self.save()
        return prof


    # -- other VPN types ---------------------------------------------------
    def create_tunnel(self, name: str, cfg: TunnelConfig, cert_path: str = "",
                      key_path: str = "", psk: str | None = None) -> Profile:
        """Create a FortiGate / F5 / IPsec profile: copies the client certificate and
        key (if given) into the profile folder, writes tunnel.json (validated) and
        the IPsec pre-shared key if it should be remembered."""
        pid = secrets.token_hex(6)
        dest_dir = profiles_dir() / pid
        dest_dir.mkdir(mode=0o700)
        dest = dest_dir / "tunnel.json"
        try:
            _store_client_files(dest_dir, cfg, cert_path, key_path)
            cfg.save(dest)
            if psk:
                _write_psk(dest_dir / PSK_FILE, psk)
        except Exception:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise
        prof = Profile(id=pid, name=self.unique_name(name.strip() or cfg.host or "VPN"),
                       config=str(dest), username=cfg.username, apply_dns=cfg.dns, kind=cfg.kind)
        self.profiles.append(prof)
        self.save()
        return prof

    def update_tunnel(self, pid: str, cfg: TunnelConfig, psk: str | None = None,
                      forget_psk: bool = False, cert_path: str = "", key_path: str = "") -> Profile:
        """Save changed settings of a FortiGate / F5 / IPsec profile. ``psk`` saves a
        new pre-shared key, ``forget_psk`` deletes the saved one; new certificate /
        key files replace the copies in the profile folder."""
        prof = self.get(pid)
        if not prof or prof.is_openvpn:
            raise ValueError("No such VPN profile.")
        if cfg.kind != prof.kind:
            raise ValueError("The VPN type of a profile cannot be changed.")
        _store_client_files(prof.directory, cfg, cert_path, key_path)
        cfg.save(prof.config_path)
        if forget_psk:
            try:
                os.unlink(prof.psk_path)
            except FileNotFoundError:
                pass
        elif psk:
            _write_psk(prof.psk_path, psk)
        prof.apply_dns = cfg.dns
        self.save()
        return prof


MAX_PSK = 1024
MAX_PEM = 256 * 1024
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")


def _copy_pem(src: str, dest: Path, what: str):
    """Copy a PEM certificate or key into the profile folder (0600)."""
    p = Path(src).expanduser()
    try:
        if not p.is_file():
            raise ValueError(f"The {what} file was not found.")
        if p.stat().st_size > MAX_PEM:
            raise ValueError(f"The {what} file is too large.")
        data = p.read_bytes()
    except OSError as e:
        raise ValueError(f"Cannot read the {what} file: {e.strerror or e}") from None
    if b"-----BEGIN" not in data:
        raise ValueError(f"The {what} file is not a PEM file (-----BEGIN …). "
                         "Convert .p12/.der files to PEM first.")
    tmp = dest.with_name(f".{dest.name}.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, dest)


def _store_client_files(directory: Path, cfg: TunnelConfig, cert_path: str, key_path: str):
    if bool(cert_path) != bool(key_path) and not (cfg.client_cert and cfg.client_key):
        raise ValueError("A client certificate and its private key go together: choose both.")
    if cert_path:
        _copy_pem(cert_path, directory / CLIENT_CERT, "certificate")
        cfg.client_cert = CLIENT_CERT
    if key_path:
        _copy_pem(key_path, directory / CLIENT_KEY, "private key")
        cfg.client_key = CLIENT_KEY
    if cfg.auth != "cert" and not cert_path and not key_path:
        # Switched away from certificate sign-in: drop the copies.
        for name in (CLIENT_CERT, CLIENT_KEY):
            try:
                os.unlink(directory / name)
            except FileNotFoundError:
                pass
        cfg.client_cert = cfg.client_key = ""


def _write_psk(path: Path, psk: str):
    """The pre-shared key only, no newline, 0600."""
    if not psk or len(psk.encode()) > MAX_PSK or has_ctl(psk):
        raise ValueError("The pre-shared key must not be empty or contain control characters.")
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(psk)
    os.replace(tmp, path)


# -- creating a profile by hand -------------------------------------------------
_HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9._:-]{1,253}$")


def read_pem(path: str | os.PathLike, what: str) -> str:
    """Read a PEM file (certificate, key or OpenVPN static key) for inlining.

    Raises ValueError with a readable message when the file is not usable.
    """
    p = Path(path).expanduser()
    try:
        if p.stat().st_size > 256 * 1024:
            raise ValueError(f"The {what} file is too large to be a key or certificate.")
        text = p.read_text(errors="strict")
    except UnicodeDecodeError:
        raise ValueError(f"The {what} file is not a text (PEM) file. "
                         "Binary .der / .p12 files are not supported here.") from None
    except OSError as e:
        raise ValueError(f"Cannot read the {what} file: {e.strerror or e}") from None
    text = text.replace("\r\n", "\n").strip()
    if "-----BEGIN" not in text or "-----END" not in text:
        raise ValueError(f"The {what} file does not contain a PEM block (-----BEGIN …).")
    if "<" in text or ">" in text:      # would break out of the inline <block>
        raise ValueError(f"The {what} file contains unexpected characters.")
    return text


def build_config(server: str, port: int, proto: str, ca: str, cert: str = "", key: str = "",
                 tls_key: str = "", tls_mode: str = "tls-crypt", password_auth: bool = True) -> str:
    """Return a self-contained client config. Certificates and keys are PEM text
    (see read_pem) and are inlined, so the profile is a single file."""
    server = server.strip()
    if not _HOST_RE.match(server):
        raise ValueError("Enter a server name or IP address without spaces, e.g. vpn.example.com.")
    if not 1 <= int(port) <= 65535:
        raise ValueError("The port must be between 1 and 65535.")
    if proto not in ("udp", "tcp"):
        raise ValueError("The protocol must be UDP or TCP.")
    if tls_mode not in ("tls-crypt", "tls-auth"):
        raise ValueError("Unknown TLS key mode.")
    if not ca:
        raise ValueError("A CA certificate is required to verify the server.")
    if bool(cert) != bool(key):
        raise ValueError("A client certificate and its private key go together: choose both or neither.")
    if not cert and not password_auth:
        raise ValueError("Choose a client certificate and key, or sign in with a username and password.")
    lines = [
        "# Created with Lintun",
        "client",
        "dev tun",
        f"proto {proto}",
        f"remote {server} {int(port)}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        "verb 3",
    ]
    if password_auth:
        lines.append("auth-user-pass")
    if tls_key and tls_mode == "tls-auth":
        lines.append("key-direction 1")
    blocks = [("ca", ca), ("cert", cert), ("key", key), (tls_mode, tls_key)]
    for tag, body in blocks:
        if body:
            lines += [f"<{tag}>", body.strip(), f"</{tag}>"]
    return "\n".join(lines) + "\n"
