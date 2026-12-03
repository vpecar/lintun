"""Settings of a non-OpenVPN profile (FortiGate SSL VPN, F5 BIG-IP, Cisco AnyConnect,
FortiGate IPsec).

They live in ``~/.config/lintun/profiles/<id>/tunnel.json`` (0600). The root
helper reads the same file (as the user) and validates it with the same rules,
so everything here is strict: unknown keys, wrong types and odd characters are
errors, never silently ignored.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

VERSION = 1
MAX_FILE = 64 * 1024
MAX_NETWORKS = 64

KINDS = {"fortinet": "FortiGate SSL VPN", "f5": "F5 BIG-IP", "cisco": "Cisco AnyConnect",
         "fortinet-ipsec": "FortiGate IPsec"}
KIND_LABELS = {"openvpn": "OpenVPN", **KINDS}
# The programs that can run each kind; the first one is the default.
ENGINES = {"fortinet": ("openconnect", "openfortivpn"), "f5": ("openconnect",),
           "cisco": ("openconnect",), "fortinet-ipsec": ("charon-cmd",)}
# openconnect --protocol for each kind it runs (explicit: no kind falls through to another).
OC_PROTOCOLS = {"fortinet": "fortinet", "f5": "f5", "cisco": "anyconnect"}
ENGINE_LABELS = {"openconnect": "openconnect", "openfortivpn": "openfortivpn",
                 "charon-cmd": "strongSwan (charon-cmd)"}
AUTH_METHODS = {"password": "Password", "saml": "Single sign-on (SAML)", "cert": "Certificate"}
ROUTING_MODES = {"split": "Only these networks", "server": "What the server sends",
                 "full": "Everything"}
IPSEC_PROFILES = {"ikev1-xauth-psk-am": "IKEv1 (FortiClient default)",
                  "ikev1-xauth-psk": "IKEv1 (main mode)",
                  "ikev2-eap": "IKEv2"}
DEFAULT_IKE_PROPOSAL = "aes256-aes128-sha256-sha1-modp2048-modp1536-modp1024"
CLIENT_CERT = "client-cert.pem"
CLIENT_KEY = "client-key.pem"
PSK_FILE = "ipsec.psk"

HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9.-]{1,253}\Z")
REALM_RE = re.compile(r"^[A-Za-z0-9._~-]{0,64}\Z")
USERGROUP_RE = REALM_RE                                 # Cisco group URL path, without "/"
USERAGENT_RE = re.compile(r"^[\x20-\x7e]{1,128}\Z")
# The Cisco session as the root helper takes it on stdin (its CISCO_COOKIE_RE, same text):
# "[openconnect_strapkey=<base64 private key>; ]webvpn=<token>". Both parts are secrets.
COOKIE_CHARS = r"[\x21-\x3a\x3c-\x7e]"                 # printable ASCII without ";" and space
CISCO_COOKIE_RE = re.compile(
    rf"^(?:openconnect_strapkey=[A-Za-z0-9+/]{{20,600}}={{0,2}}; )?webvpn={COOKIE_CHARS}{{1,3000}}\Z")
MAX_COOKIE = 4000
PIN_RE = re.compile(r"^pin-sha256:[A-Za-z0-9+/]{43}=\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
PROPOSAL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,200}\Z")
NETWORK_RE = re.compile(r"^[0-9A-Fa-f:./]{2,64}\Z")     # what the helper accepts in tunnel.json
MAX_SECRET = 8192                                       # the helper's limit for one secret value

TOP_KEYS = ("version", "kind", "host", "port", "engine", "auth", "otp", "username", "realm",
            "servercert", "trusted_cert", "client_cert", "client_key", "routing", "dns", "ipsec")
IPSEC_KEYS = ("profile", "identity", "remote_identity", "ike_proposal", "esp_proposal")
# Only in Cisco AnyConnect profiles: for any other kind they are unknown keys (the helper agrees).
CISCO_KEYS = ("authgroup", "usergroup", "useragent", "csd")


# The helper's BAD_CATEGORIES: also lone surrogates, private use and unassigned code points.
BAD_CATEGORIES = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"))


def has_ctl(value: str) -> bool:
    """Control, format (soft hyphen, zero-width and bidi characters), line and
    paragraph separator, surrogate, private-use and unassigned characters: the helper
    rejects all of them (its _has_ctl),
    so the GUI must too, or the error only shows up after the admin password."""
    return any(unicodedata.category(c) in BAD_CATEGORIES for c in value)


def secret_ok(value) -> bool:
    """A password, code, key or prompt answer the helper will accept."""
    return isinstance(value, str) and len(value) <= MAX_SECRET and not has_ctl(value)


def _text_ok(value: str, what: str, limit: int = 256):
    """User-entered free text that ends up on a command line or in HTTP."""
    if len(value) > limit:
        raise ValueError(f"The {what} is too long (at most {limit} characters).")
    if has_ctl(value):
        raise ValueError(f"The {what} contains control characters.")
    if value.startswith("-"):
        raise ValueError(f"The {what} must not start with '-'.")


def cisco_cookie(value: str) -> str:
    """The Cisco session in the form the helper accepts: a bare token gets "webvpn=".
    ValueError (without the value) if it is not one."""
    if not isinstance(value, str):
        raise ValueError("The Cisco session cookie is not valid.")
    if "webvpn=" not in value and "openconnect_strapkey=" not in value:
        if value.startswith(("SVPNCOOKIE=", "MRHSession=")):    # another kind's session
            raise ValueError("The Cisco session cookie is not valid.")
        value = "webvpn=" + value
    if len(value) > MAX_COOKIE or not CISCO_COOKIE_RE.match(value):
        raise ValueError("The Cisco session cookie is not valid.")
    return value


def valid_host(host: str) -> bool:
    """Hostname (letters, digits, dots, dashes) or an IPv4/IPv6 address without a
    zone (the helper rejects "%")."""
    if not isinstance(host, str) or not host or "%" in host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(HOST_RE.match(host)) and not host.startswith(".") and not host.endswith(".") \
        and ".." not in host


def host_for_url(host: str) -> str:
    """IPv6 literals need brackets inside URLs."""
    return f"[{host}]" if ":" in host else host


def parse_networks(text: str) -> list[str]:
    """Parse networks separated by commas, spaces or new lines ("10.20.0.0/16,
    fd00:1::/64", a single address means just that host). Returns them normalised
    and without duplicates; ValueError names the first bad entry."""
    out: list[str] = []
    for item in re.split(r"[\s,;]+", text or ""):
        if not item:
            continue
        if not NETWORK_RE.match(item):        # also no "%zone" (Python accepts fe80::%eth0/64)
            raise ValueError(f"“{item[:60]}” is not a network. Use the form 10.20.0.0/16.")
        try:
            net = str(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ValueError(f"“{item[:60]}” is not a network. Use the form 10.20.0.0/16.") from None
        if net not in out:
            out.append(net)
    return out


@dataclass
class IpsecSettings:
    profile: str = "ikev1-xauth-psk-am"
    identity: str = ""            # local ID ("peer ID" on the FortiGate)
    remote_identity: str = ""     # default: the server name
    ike_proposal: str = ""        # default: DEFAULT_IKE_PROPOSAL
    esp_proposal: str = ""

    @property
    def uses_psk(self) -> bool:
        return self.profile.startswith("ikev1")

    def to_json(self) -> dict:
        return {k: getattr(self, k) for k in IPSEC_KEYS}


class _RoutingView:
    """``cfg.routing.mode`` / ``cfg.routing.networks`` as an alias of the flat fields."""

    def __init__(self, cfg: "TunnelConfig"):
        self._cfg = cfg

    @property
    def mode(self) -> str:
        return self._cfg.mode

    @mode.setter
    def mode(self, value: str):
        self._cfg.mode = value

    @property
    def networks(self) -> list:
        return self._cfg.networks

    @networks.setter
    def networks(self, value: list):
        self._cfg.networks = value


@dataclass
class TunnelConfig:
    kind: str = "fortinet"
    host: str = ""
    port: int = 443
    engine: str = ""              # "" = the default for the kind
    auth: str = "password"
    otp: bool = False
    username: str = ""
    realm: str = ""
    servercert: str = ""          # openconnect pin "pin-sha256:…"
    trusted_cert: str = ""        # sha256 of the certificate (openfortivpn, sign-in window)
    client_cert: str = ""
    client_key: str = ""
    mode: str = "split"           # routing mode
    networks: list = field(default_factory=list)
    dns: bool = True
    ipsec: IpsecSettings | None = None
    # Cisco AnyConnect only
    authgroup: str = ""           # the group's label as the server lists it; "" = asked if several
    usergroup: str = ""           # group URL path (vpn.example.com/<usergroup>)
    useragent: str = ""           # "" = openconnect's own
    csd: bool = False             # send a HostScan report (csd-post.sh)

    def __post_init__(self):
        if not self.engine and isinstance(self.kind, str) and self.kind in ENGINES:
            self.engine = ENGINES[self.kind][0]
        if self.kind == "fortinet-ipsec":
            if self.ipsec is None:
                self.ipsec = IpsecSettings()
            if self.port == 443:
                self.port = 500

    @property
    def routing(self) -> _RoutingView:
        return _RoutingView(self)

    @property
    def label(self) -> str:
        return KINDS.get(self.kind, self.kind)

    # ------------------------------------------------------------- validation
    def validate(self, directory: str | os.PathLike | None = None):
        """Raise ValueError with a readable message if anything is wrong.
        Normalises ``networks``. With ``directory`` the client certificate files
        must exist there."""
        for name in ("kind", "host", "engine", "auth", "mode"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"Invalid value for '{name}'.")
        if isinstance(self.ipsec, IpsecSettings) and not all(
                isinstance(getattr(self.ipsec, k), str) for k in IPSEC_KEYS):
            raise ValueError("Invalid IPsec settings.")
        if self.kind not in KINDS:
            raise ValueError("Unknown VPN type.")
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("Enter the server name or address, e.g. vpn.example.com.")
        if not valid_host(self.host):
            raise ValueError("Enter a server name or IP address without spaces, "
                             "e.g. vpn.example.com (no https:// and no path).")
        if isinstance(self.port, bool) or not isinstance(self.port, int) \
                or not 1 <= self.port <= 65535:
            raise ValueError("The port must be a number between 1 and 65535.")
        ipsec = self.kind == "fortinet-ipsec"
        if ipsec and self.port != 500:
            raise ValueError("FortiGate IPsec always uses port 500.")
        if self.engine not in ENGINES[self.kind]:
            raise ValueError(f"{self.label} cannot be used with {self.engine or 'no program'}.")
        if self.engine == "openfortivpn" and ":" in self.host:
            raise ValueError("openfortivpn cannot use an IPv6 address; enter the server's name.")
        if self.auth not in AUTH_METHODS:
            raise ValueError("Unknown sign-in method.")
        if ipsec and self.auth != "password":
            raise ValueError("FortiGate IPsec supports only username and password sign-in.")
        for name in ("otp", "dns"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"Invalid value for '{name}'.")
        for name in ("username", "realm", "servercert", "trusted_cert", "client_cert",
                     "client_key", "mode"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"Invalid value for '{name}'.")
        _text_ok(self.username, "user name")
        if self.realm and self.kind != "fortinet":
            raise ValueError("A realm can only be set for FortiGate SSL VPN.")
        if not REALM_RE.match(self.realm):
            raise ValueError("The realm may contain only letters, digits and . _ ~ -")
        self._validate_cisco()
        if self.servercert and not PIN_RE.match(self.servercert):
            raise ValueError("The saved server certificate pin is invalid.")
        if self.trusted_cert and not SHA256_RE.match(self.trusted_cert):
            raise ValueError("The saved server certificate fingerprint is invalid.")
        if self.client_cert not in ("", CLIENT_CERT) or self.client_key not in ("", CLIENT_KEY):
            raise ValueError("Invalid client certificate file name.")
        if ipsec and (self.client_cert or self.client_key):
            raise ValueError("Client certificates are not supported for FortiGate IPsec.")
        if self.auth == "cert" and not (self.client_cert and self.client_key):
            raise ValueError("Choose a client certificate and its private key.")
        if bool(self.client_cert) != bool(self.client_key):
            raise ValueError("A client certificate and its private key go together: choose both.")
        if directory is not None:
            for name in filter(None, (self.client_cert, self.client_key)):
                if not (Path(directory) / name).is_file():
                    raise ValueError(f"The client certificate file {name} is missing.")
        self._validate_routing(ipsec)
        if ipsec:
            if not isinstance(self.ipsec, IpsecSettings):
                raise ValueError("IPsec settings are missing.")
            self._validate_ipsec()
        elif self.ipsec is not None:
            raise ValueError("IPsec settings belong only to FortiGate IPsec profiles.")

    def _validate_cisco(self):
        for name in ("authgroup", "usergroup", "useragent"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"Invalid value for '{name}'.")
        if not isinstance(self.csd, bool):
            raise ValueError("Invalid value for 'csd'.")
        if self.kind != "cisco":
            if self.authgroup or self.usergroup or self.useragent or self.csd:
                raise ValueError("Group, group URL path, user agent and HostScan apply only "
                                 "to Cisco AnyConnect.")
            return
        _text_ok(self.authgroup, "group")
        if not USERGROUP_RE.match(self.usergroup) or self.usergroup in (".", ".."):
            raise ValueError("The group URL path may contain only letters, digits and . _ ~ - "
                             "(e.g. employees for vpn.example.com/employees).")
        ua = self.useragent
        if ua and (not USERAGENT_RE.match(ua) or ua.startswith("-") or ua != ua.strip(" ")):
            raise ValueError("The user agent may contain only plain ASCII characters (at most 128), "
                             "must not start with '-' and must not begin or end with a space.")
        if self.csd and self.auth == "saml":
            raise ValueError("A HostScan report cannot be sent with single sign-on.")

    def _validate_routing(self, ipsec: bool):
        if self.mode not in ROUTING_MODES:
            raise ValueError("Unknown traffic mode.")
        if ipsec and self.mode == "server":
            raise ValueError("For FortiGate IPsec choose “Only these networks” or “Everything”.")
        if not isinstance(self.networks, list) or not all(isinstance(n, str) for n in self.networks):
            raise ValueError("Invalid network list.")
        if len(self.networks) > MAX_NETWORKS:          # the helper counts before removing duplicates
            raise ValueError(f"At most {MAX_NETWORKS} networks are allowed.")
        for n in self.networks:      # one network per entry, exactly as the helper reads them
            if not NETWORK_RE.match(n):  # (no separators, no Unicode spaces such as U+0085)
                raise ValueError(f"“{n[:60]}” is not a network. Use the form 10.20.0.0/16.")
        nets = parse_networks(" ".join(self.networks))
        if len(nets) > MAX_NETWORKS:
            raise ValueError(f"At most {MAX_NETWORKS} networks are allowed.")
        if self.mode == "split":
            if not nets:
                raise ValueError("Enter at least one network that should use the VPN, "
                                 "e.g. 10.20.0.0/16.")
            for n in nets:
                if ipaddress.ip_network(n).prefixlen == 0:
                    raise ValueError(f"{n} means all traffic. Choose “Everything” instead.")
        if ipsec:
            for n in nets:
                if ipaddress.ip_network(n).version != 4:
                    raise ValueError(f"{n}: FortiGate IPsec supports only IPv4 networks.")
        self.networks = nets

    def _validate_ipsec(self):
        s = self.ipsec
        if s.profile not in IPSEC_PROFILES:
            raise ValueError("Unknown IKE version.")
        for name, what in (("identity", "local ID"), ("remote_identity", "remote ID")):
            value = getattr(s, name)
            if not isinstance(value, str):
                raise ValueError(f"Invalid {what}.")
            _text_ok(value, what)
        for name in ("ike_proposal", "esp_proposal"):
            value = getattr(s, name)
            if not isinstance(value, str) or (value and not PROPOSAL_RE.match(value)):
                raise ValueError("Encryption proposals may contain only a-z, 0-9, - and _ "
                                 "and must not start with '-'.")
        if s.profile == "ikev2-eap" and not self.username:
            raise ValueError("IKEv2 needs a user name.")

    # ------------------------------------------------------------- (de)serialising
    def to_json(self) -> dict:
        data = {
            "version": VERSION, "kind": self.kind, "host": self.host, "port": self.port,
            "engine": self.engine, "auth": self.auth, "otp": self.otp,
            "username": self.username, "realm": self.realm, "servercert": self.servercert,
            "trusted_cert": self.trusted_cert, "client_cert": self.client_cert,
            "client_key": self.client_key,
            "routing": {"mode": self.mode, "networks": list(self.networks)},
            "dns": self.dns,
        }
        if self.kind == "cisco":
            data.update({k: getattr(self, k) for k in CISCO_KEYS})
        if self.ipsec is not None:
            data["ipsec"] = self.ipsec.to_json()
        return data

    @classmethod
    def from_json(cls, data) -> "TunnelConfig":
        """Build from parsed tunnel.json; strict about keys and types. Validates."""
        if not isinstance(data, dict):
            raise ValueError("The profile settings are not a JSON object.")
        unknown = set(data) - set(TOP_KEYS) - set(CISCO_KEYS if data.get("kind") == "cisco" else ())
        if unknown:
            raise ValueError("Unknown setting(s) in the profile: " + ", ".join(sorted(unknown))[:200])
        if type(data.get("version")) is not int or data.get("version") != VERSION:
            raise ValueError("This profile was made by a different Lintun version.")
        routing = data.get("routing", {"mode": "split", "networks": []})
        if not isinstance(routing, dict) or set(routing) - {"mode", "networks"}:
            raise ValueError("Invalid traffic settings in the profile.")
        ipsec = data.get("ipsec")
        if ipsec is not None:
            if not isinstance(ipsec, dict) or set(ipsec) - set(IPSEC_KEYS):
                raise ValueError("Invalid IPsec settings in the profile.")
            ipsec = IpsecSettings(**ipsec)
        kind = data.get("kind")
        if kind not in KINDS:
            raise ValueError("Unknown VPN type in the profile.")
        if ("ipsec" in data) != (kind == "fortinet-ipsec"):
            raise ValueError("IPsec settings belong only to FortiGate IPsec profiles."
                             if "ipsec" in data else "IPsec settings are missing in the profile.")
        if "engine" in data and data["engine"] not in ENGINES[kind]:
            raise ValueError(f"{KINDS[kind]} cannot be used with "
                             f"{str(data['engine'])[:40] or 'no program'}.")
        cfg = cls(kind=kind, host=data.get("host", ""), port=data.get("port", 443),
                  engine=data.get("engine", ""), auth=data.get("auth", "password"),
                  otp=data.get("otp", False), username=data.get("username", ""),
                  realm=data.get("realm", ""), servercert=data.get("servercert", ""),
                  trusted_cert=data.get("trusted_cert", ""),
                  client_cert=data.get("client_cert", ""), client_key=data.get("client_key", ""),
                  mode=routing.get("mode", "split"), networks=routing.get("networks", []),
                  dns=data.get("dns", True), ipsec=ipsec,
                  **{k: data[k] for k in CISCO_KEYS if k in data})
        if kind == "fortinet-ipsec" and ipsec is None:
            raise ValueError("IPsec settings are missing in the profile.")
        if kind != "fortinet-ipsec":
            cfg.ipsec = ipsec      # __post_init__ never adds one; keep it so validate() rejects it
        if "port" in data:
            cfg.port = data["port"]
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TunnelConfig":
        """Read and validate tunnel.json. ValueError with a readable message."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                raw = f.read(MAX_FILE + 1)
        except OSError as e:
            raise ValueError(f"Cannot read the profile settings: {e.strerror or e}") from None
        if len(raw) > MAX_FILE:
            raise ValueError("The profile settings file is too large.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ValueError("The profile settings file is damaged (not valid JSON).") from None
        cfg = cls.from_json(data)
        cfg.validate(Path(path).parent)
        return cfg

    def save(self, path: str | os.PathLike):
        """Validate, then write atomically with mode 0600 (directory 0700)."""
        path = Path(path)
        self.validate(path.parent)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
        tmp = path.with_name(f".{path.name}.tmp")
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self.to_json(), f, indent=2)
                f.write("\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
