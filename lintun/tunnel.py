"""A FortiGate SSL VPN, F5 BIG-IP, Cisco AnyConnect or FortiGate IPsec connection.

Same interface as connection.Connection (the OpenVPN connection), so the main
window treats both alike. The flow:

1. Sign in as the user: ``openconnect --authenticate`` (ocauth.OcAuth), the
   single sign-on window (lintun-sso) or a sign-in form asked up front.
2. Start the root helper: ``pkexec lintun-helper tunnel <id> <tunnel.json>``.
   pkexec closes every file descriptor above 2 and clears the environment, so
   the secrets (cookie, password, one-time code, pre-shared key) go to the
   helper's stdin as exactly one JSON line, then stdin is closed.
3. The helper (the "supervisor") stays alive next to the VPN program and serves
   a unix socket in /run/lintun/<uid>/<id>.sock speaking JSON lines: log lines,
   state changes, byte counters, questions (prompts) and errors. We attach to
   it like to OpenVPN's management socket; the tunnel survives the GUI exiting
   and is re-attached on the next start.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, QProcess, QSocketNotifier, QTimer, Signal
from PySide6.QtNetwork import QLocalSocket

from . import certpin, paths
from .connection import (CONNECTED, CONNECTING, DISCONNECTED, DISCONNECTING, MAX_LOG_LINES,
                         RECONNECTING, REATTACH_TIMEOUT, STARTING, STOP_TIMEOUT_MS, _pid_alive,
                         device_with_address)
from .profiles import Profile, _write_psk
from .tunnelcfg import (CISCO_COOKIE_RE, KINDS, PIN_RE, SHA256_RE, TunnelConfig, _text_ok, cisco_cookie,
                        has_ctl, host_for_url, secret_ok, valid_host)

MAX_SECRETS_LINE = 64 * 1024
MAX_PROTO_LINE = 64 * 1024
SSO_PYTHON = "/usr/bin/python3"
SSO_TIMEOUT = 600
HELPER_COMM = "lintun-helper"
COOKIE_RES = {
    "fortinet": re.compile(r"^SVPNCOOKIE=[\x21-\x3a\x3c-\x7e]{1,4000}\Z"),
    "f5": re.compile(r"^MRHSession=[^;\s]+(; F5_ST=[^;\s]+)?\Z"),
    "cisco": CISCO_COOKIE_RE,
}
RESOLVE_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}:[0-9a-fA-F:.]{2,45}\Z")
# Where a Cisco session continues (the helper's CISCO_URL_RE): https://host[:port]/
CISCO_URL_RE = re.compile(r"^https://(?:\[([0-9A-Fa-f:.]{2,45})\]|([A-Za-z0-9.-]{1,253}))"
                          r"(?::([0-9]{1,5}))?/\Z")
MAX_SSO_GROUP_RUNS = 3
WAIT_SECOND_FACTOR = "Waiting for the server (approve the sign-in on your phone if asked)…"
PACKAGES = {"openconnect": "openconnect", "openfortivpn": "openfortivpn",
            "charon-cmd": "charon-cmd libcharon-extra-plugins"}


# ------------------------------------------------------------------ data classes
@dataclass
class AuthField:
    name: str
    label: str
    kind: str = "text"            # text | password | select
    value: str = ""               # initial value
    options: list = field(default_factory=list)   # for select
    remember: bool = False        # offer a "Remember" switch (answer: values["remember_<name>"])


@dataclass
class AuthForm:
    title: str
    message: str
    fields: list
    submit: str = "Connect"
    error: str = ""
    remember_username: bool = True     # offer "Remember username" (answer: values["remember_username"])
    # Set by TunnelConnection: which question this form answers, and for which session.
    purpose: str = ""
    prompt_id: str = ""
    session: int = 0


@dataclass
class CertInfo:
    host: str
    sha256: str                   # sha256 of the certificate (hex) or ""
    pin: str                      # "pin-sha256:…" or ""
    reason: str
    der: bytes | None = None
    source: str = ""              # set by TunnelConnection
    session: int = 0


def same_host(a: str, b: str) -> bool:
    """Same server name (case-insensitive) or the same IP address."""
    a, b = (a or "").strip("[]"), (b or "").strip("[]")
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a.lower() == b.lower()


def _first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0] if (text or "").strip() else ""


class TunnelConnection(QObject):
    stateChanged = Signal(str, str)            # state, detail
    logLine = Signal(str)
    bytesChanged = Signal(int, int)            # in, out
    passwordRequested = Signal(object)         # OpenVPN only, never emitted here
    confirmRequested = Signal(str, str)        # OpenVPN only
    inputRequested = Signal(str, str)          # OpenVPN only
    challengeRequested = Signal(bool, str)     # OpenVPN only
    openUrlRequested = Signal(str)             # OpenVPN only
    errorOccurred = Signal(str)
    authFailed = Signal(str)                   # "auth" (password) or "cookie" (sign-in session)
    formRequested = Signal(object)             # AuthForm -> answer_form()
    certRequested = Signal(object)             # CertInfo -> answer_cert()
    groupChosen = Signal(str)                  # Cisco: group picked during sign-in; the profile has none
    _fetchDone = Signal(int, object, str)      # session, DER or None, error (worker thread)

    def __init__(self, profile: Profile, parent=None):
        super().__init__(parent)
        self.profile = profile
        self._config: TunnelConfig | None = None
        self._config_stamp: tuple | None = None
        self.state = DISCONNECTED
        self.detail = ""
        self.local_ip = ""
        self.local_ipv6 = ""
        self.remote_ip = ""
        self.remote_port = ""
        self.connected_since: float | None = None
        self.bytes_in = 0
        self.bytes_out = 0
        self.log: list[str] = []
        self.last_error = ""
        self.session = 0
        self.replaying = False
        self.use_helper = True        # always the helper; kept for interface parity
        self.helper_mode = True
        self.sso_python = SSO_PYTHON
        self._set_paths()

        self._popen: subprocess.Popen | None = None
        self._pid: int | None = None
        self._kill_procs: list[subprocess.Popen] = []
        self._auth = None             # ocauth.OcAuth while signing in
        self._sso: QProcess | None = None
        self._stdin_notifier: QSocketNotifier | None = None
        self._stdin_data = b""

        self._sock = QLocalSocket(self)
        self._sock.readyRead.connect(self._on_ready_read)
        self._sock.connected.connect(self._on_sock_connected)
        self._sock.disconnected.connect(self._on_sock_disconnected)

        self._attach_timer = QTimer(self)
        self._attach_timer.setInterval(300)
        self._attach_timer.timeout.connect(self._try_attach)
        self._attach_deadline: float | None = None
        self._watch_timer = QTimer(self)
        self._watch_timer.setInterval(500)
        self._watch_timer.timeout.connect(self._watch_process)
        self._stop_timer = QTimer(self)
        self._stop_timer.setSingleShot(True)
        self._stop_timer.timeout.connect(self._force_stop_if_needed)
        self._fetchDone.connect(self._on_fetch_done)

        self._reset_session()

    # ------------------------------------------------------------------ API
    @property
    def busy(self) -> bool:
        return self.state != DISCONNECTED

    @property
    def config(self) -> TunnelConfig | None:
        """The profile settings. During a session: the copy the session started with
        (what the tunnel runs with). Otherwise tunnel.json as it is on disk now, so
        pre-checks (expects_full_tunnel) and the details never use stale settings."""
        if self.state == DISCONNECTED or self._config is None:
            stamp = self._file_stamp(self.profile.config_path)
            if self._config is None or stamp != self._config_stamp:
                try:
                    self._config = TunnelConfig.load(self.profile.config_path)
                except ValueError:
                    self._config = None
                self._config_stamp = stamp
        return self._config

    @config.setter
    def config(self, cfg: TunnelConfig | None):
        self._config = cfg
        self._config_stamp = self._file_stamp(self.profile.config_path) if cfg is not None else None

    @staticmethod
    def _file_stamp(path) -> tuple | None:
        try:
            st = os.stat(path, follow_symlinks=False)
        except (OSError, TypeError, ValueError):
            return None
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    @property
    def attached(self) -> bool:
        return self._sock.state() == QLocalSocket.LocalSocketState.ConnectedState

    def _set_paths(self):
        rd = paths.helper_runtime_dir()
        self.socket_path = str(rd / f"{self.profile.id}.sock")
        self.pid_path = str(rd / f"{self.profile.id}.pid")
        self.log_path = str(rd / f"{self.profile.id}.log")

    def connect_vpn(self):
        if self.busy:
            return
        try:
            cfg = TunnelConfig.load(self.profile.config_path)
        except ValueError as e:
            return self._fail(f"{self.profile.name}: {e}")
        self.config = cfg
        if not paths.find_pkexec():
            return self._fail("pkexec (polkit) is required to start the VPN with root rights.")
        if not paths.tunnel_helper():
            return self._fail("The Lintun helper program was not found. Reinstall Lintun.")
        if not paths.tool_for_engine(cfg.engine):
            return self._fail(f"{cfg.engine} is not installed (try: sudo apt install "
                              f"{PACKAGES.get(cfg.engine, cfg.engine)}).")
        self._reset_session()
        self.session += 1
        self._set_paths()
        self._append_log(f"[gui] Connecting to {cfg.label} {cfg.host} ({cfg.engine})")
        self._set_state(STARTING, "Signing in…")
        if cfg.engine == "openconnect":
            if cfg.auth == "saml":
                self._start_sso()
            elif cfg.auth == "password":
                self._ask_upfront()
            else:
                # A certificate group may ask for a user name (and password) too.
                self._start_ocauth(self.profile.username or
                                   (cfg.username if self.profile.remember_username else ""), "")
        elif cfg.engine == "openfortivpn":
            if cfg.auth == "saml":
                self._start_sso()
            elif cfg.auth == "password":
                self._ask_upfront()
            else:
                self._start_helper()
        else:
            self._ask_upfront()

    def disconnect_vpn(self):
        if self.state == DISCONNECTED:
            return
        self._user_stop = True
        self._stop_signin()
        if self.attached:
            self._set_state(DISCONNECTING, "Disconnecting…")
            self._send({"cmd": "stop"})
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        if self._process_alive():
            # Still at the polkit dialog, pkexec keeps our uid and may be signalled.
            # If the helper already runs as root this fails; we then send "stop" as
            # soon as the socket appears.
            self._set_state(DISCONNECTING, "Cancelling…")
            try:
                os.kill(self._pid, signal.SIGTERM)
            except (OSError, TypeError):
                pass
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        self._finish("Disconnected")

    def try_reattach(self) -> bool:
        """Attach to a tunnel left running by a previous GUI session."""
        if self.busy:
            return False
        self._set_paths()
        if not os.path.exists(self.socket_path):
            return False
        pid = self._read_pid()
        if not pid:
            return False          # stale files; the helper cleans them up next time
        self._load_config_quietly()
        self._reset_session()
        self.session += 1
        self._pid = pid
        self._set_state(CONNECTING, "Re-attaching to the running VPN…")
        self._attach_deadline = time.monotonic() + REATTACH_TIMEOUT
        self._attach_timer.start()
        self._watch_timer.start()
        self._try_attach()
        return True

    def shutdown_detach(self):
        """Close our side without stopping the VPN (GUI exiting, tunnel stays up)."""
        self._attach_timer.stop()
        self._watch_timer.stop()
        self._stop_timer.stop()
        self._stop_signin()
        self._close_stdin()
        if self.attached:
            self._sock.flush()
            self._sock.disconnectFromServer()
        self._popen = None            # Popen objects never kill on garbage collection

    def add_log(self, line: str):
        """A line from the main window for this connection's log (e.g. a saved setting)."""
        self._append_log(line)

    def answer_form(self, form: AuthForm, values: dict | None):
        """Answer a formRequested. None cancels (and disconnects)."""
        if not self.busy or form.session != self.session:
            return
        if form.purpose == "ocauth":
            if self._auth is not None:
                if values is not None and form.title == "Two-factor authentication":
                    # Nothing is printed while e.g. a Duo push waits for the phone.
                    self._set_state(STARTING, WAIT_SECOND_FACTOR)
                self._auth.answer_form(values)
            return
        if values is None:
            self._append_log("[gui] Sign-in cancelled by user")
            if form.purpose == "prompt" and self.attached:
                self._user_stop = True
                self._set_state(DISCONNECTING, "Disconnecting…")
                self._send({"cmd": "cancel", "id": form.prompt_id})
                self._stop_timer.start(STOP_TIMEOUT_MS)
            else:
                self.disconnect_vpn()
            return
        if form.purpose == "prompt":
            name = form.fields[0].name if form.fields else "value"
            value = values.get(name, "")
            if not secret_ok(value):                 # the helper would ignore it: ask again
                form.error = "Please use only printable characters."
                return self._emit_form(form, form.purpose, form.prompt_id)
            self._send({"cmd": "answer", "id": form.prompt_id, "value": value})
            if self.state != DISCONNECTING:
                self._set_state(CONNECTING, "Connecting…")
            return
        if form.purpose == "upfront":
            self._answer_upfront(form, values)
        elif form.purpose == "ssogroup":
            group = values.get("group", "")
            if not isinstance(group, str) or not group or has_ctl(group) or len(group) > 256 \
                    or group.startswith("-"):
                form.error = "Choose a group."
                return self._emit_form(form, "ssogroup")
            self._sso_group = group
            self._append_log(f"[gui] Signing in with the group “{group}”")
            self._start_sso()

    def answer_cert(self, info: CertInfo, trust: bool):
        """Answer a certRequested. Trusting stores the pin/fingerprint in tunnel.json."""
        if not self.busy or info.session != self.session:
            return
        src = info.source
        if trust:
            self._store_cert(info)
            if src == "helper" and info.pin and "servercert" in self._secrets:
                # The retry must use the newly trusted key, not the pin from sign-in
                # (the helper prefers the secrets' servercert over tunnel.json).
                self._secrets["servercert"] = info.pin
        else:
            self._append_log("[gui] The server certificate was not trusted")
        if src == "ocauth":
            if self._auth is not None:
                self._auth.answer_cert(trust)
        elif src == "helper":
            self._cert_answer = trust
            if self._waiting_cert_exit:
                self._resolve_helper_cert()
        elif src == "sso":
            if trust:
                self._start_sso()
            else:
                self._finish("Server certificate not trusted")
        elif src == "fetch":
            if trust and info.pin:
                self._secrets["servercert"] = info.pin
                self._start_helper()
            else:
                self._finish("Server certificate not trusted")

    # ------------------------------------------------------------ routing
    def _load_config_quietly(self) -> TunnelConfig | None:
        return self.config

    def config_redirects(self) -> bool:
        cfg = self._load_config_quietly()
        return bool(cfg) and cfg.mode == "full"

    @property
    def full_tunnel(self) -> bool:
        cfg = self._load_config_quietly()
        if cfg is None:
            return bool(self.profile.extra.get("full_tunnel"))
        if cfg.mode == "full":
            return True
        if cfg.mode == "server":
            if self._server_full is not None:
                return self._server_full
            return bool(self.profile.extra.get("full_tunnel"))
        return False

    @property
    def expects_full_tunnel(self) -> bool:
        cfg = self._load_config_quietly()
        if cfg is None:
            return False
        return cfg.mode == "full" or (cfg.mode == "server" and bool(self.profile.extra.get("full_tunnel")))

    def check_routing(self, devices: list[str] | None) -> bool | None:
        """See Connection.check_routing. IPsec has no tunnel device (its address sits on
        the normal network card), so it is never judged here."""
        if self.state != CONNECTED or not self.full_tunnel:
            self.routing_ok = None
            return None
        if not self.tun_dev and self.local_ip and self.config and self.config.kind != "fortinet-ipsec":
            self.tun_dev = device_with_address(self.local_ip) or ""
        if devices is None or not self.tun_dev:
            return self.routing_ok
        self.routing_ok = self.tun_dev in devices
        return self.routing_ok

    def _note_log_line(self, line: str):
        """Learn from engine output whether the server routes everything (mode "server")."""
        if "No split routes received; setting default Legacy IP route" in line \
                or "Got default routes" in line:
            self._server_full, self.saw_push = True, True
        elif "Received split routes; not setting default Legacy IP route" in line \
                or ("Got split include route" in line and self._server_full is None):
            self._server_full, self.saw_push = False, True

    # ------------------------------------------------------------ sign-in
    def _reset_session(self):
        self._user_stop = False
        self._secrets: dict = {}
        self._pending_cert: CertInfo | None = None
        self._cert_answer: bool | None = None
        self._waiting_cert_exit = False
        self._cert_emitted = False
        self._auth_failed_sent = False
        self._sso_sandbox = True
        self._sso_group = ""          # Cisco: group chosen in Lintun's group list (single sign-on)
        self._sso_group_runs = 0
        # Certificates of other servers (members of a Cisco ASA cluster) the user trusted
        # for this connection only: (host, sha256, pin). The profile pins its own server.
        self._session_certs: list = []
        self._session_user = ""       # user name typed in the sign-in form (openfortivpn, charon-cmd)
        self._forget_user = False     # "Remember username" off: keep it on disk only while needed
        self._sigterm_sent = False
        self._server_full: bool | None = None
        self._reset_run()
        self._pid = None
        self._popen = None
        self._stop_timer.stop()
        self.bytes_in = self.bytes_out = 0
        self.local_ip = self.local_ipv6 = self.remote_ip = self.remote_port = ""
        self.connected_since = None
        self.last_error = ""
        self.tun_dev = ""
        self.local_net = None
        self.saw_push = False
        self.routing_ok: bool | None = None
        self.first_up: float | None = None

    def _reset_run(self):
        """State of one helper run (a session may run the helper twice, e.g. after
        the user trusted the server certificate)."""
        self._attached_once = False
        self._buf = b""
        self._replay_state: dict | None = None
        self._skip_replay_logs = False
        self._error_code = ""
        self._hello = {}
        self._emitted_prompts: set = set()    # prompt ids restart at p1 in every helper run
        self._stale_log: tuple | None = None  # the log file as it was before this run
        self.replaying = False

    def _emit_form(self, form: AuthForm, purpose: str, prompt_id: str = ""):
        form.purpose, form.prompt_id, form.session = purpose, prompt_id, self.session
        self.formRequested.emit(form)

    def _emit_cert(self, info: CertInfo, source: str):
        info.source, info.session = source, self.session
        self.certRequested.emit(info)

    def _ask_upfront(self):
        cfg = self.config
        # tunnel.json's user name is only a fallback when the user wants it remembered.
        user = self.profile.username or (cfg.username if self.profile.remember_username else "")
        fields = [AuthField("username", "User name", "text", user),
                  AuthField("password", "Password", "password")]
        notes = []
        if cfg.kind == "fortinet-ipsec" and cfg.ipsec.uses_psk and not self.profile.saved_psk():
            fields.append(AuthField("psk", "Pre-shared key", "password", remember=True))
        if cfg.otp and cfg.engine != "openconnect":
            fields.append(AuthField("otp", "FortiToken code", "text"))
            if cfg.kind == "fortinet-ipsec":
                notes.append("The code is sent together with the password (untested with some "
                             "FortiGate setups).")
        message = f"{cfg.label} · {cfg.host}"
        if notes:
            message += "\n" + " ".join(notes)
        self._set_state(STARTING, "Waiting for sign-in details…")
        self._emit_form(AuthForm(f"Sign in to {self.profile.name}", message, fields), "upfront")

    def _answer_upfront(self, form: AuthForm, values: dict):
        cfg = self.config
        user = str(values.get("username", "")).strip()
        password = values.get("password", "")
        otp = str(values.get("otp", "")).strip()
        psk = values.get("psk", "")
        try:
            if not user:
                raise ValueError("Enter your user name.")
            _text_ok(user, "user name")
            for v in (password, otp, psk):
                if not secret_ok(v):
                    raise ValueError("Please use only printable characters.")
            if any(f.name == "psk" for f in form.fields) and not psk:
                raise ValueError("Enter the pre-shared key.")
            if any(f.name == "otp" for f in form.fields) and not otp:
                raise ValueError("Enter the code.")
        except ValueError as e:
            form.error = str(e)
            return self._emit_form(form, "upfront")
        remember = values.get("remember_username", self.profile.remember_username)
        self.profile.remember_username = bool(remember)
        self.profile.username = user if self.profile.remember_username else ""
        if psk and (values.get("remember_psk") or values.get("psk_remember")):
            try:
                _write_psk(self.profile.psk_path, psk)
                self._append_log("[gui] Pre-shared key saved")
            except (OSError, ValueError) as e:
                self._append_log(f"[gui] Could not save the pre-shared key: {e}")
        # IPsec profiles always keep the user name (the settings require it there).
        self._forget_user = not self.profile.remember_username and cfg.kind != "fortinet-ipsec"
        if cfg.engine == "openconnect":
            # openconnect gets the user name directly; none needs to stay on disk.
            if self._forget_user:
                self._drop_saved_username()
            return self._start_ocauth(user, password)
        # openfortivpn and charon-cmd take the user name from tunnel.json: it is
        # written there before every helper run of this session (_start_helper).
        self._session_user = user
        self._secrets = {"password": password}
        if otp:
            self._secrets["otp"] = otp
        if cfg.kind == "fortinet-ipsec" and cfg.ipsec.uses_psk:
            self._secrets["psk"] = psk or (self.profile.saved_psk() or "")
        self._start_helper()

    # openconnect --authenticate ---------------------------------------------
    def _start_ocauth(self, user: str, password: str):
        from .ocauth import OcAuth          # imported lazily: ocauth imports this module
        auth = OcAuth(self.profile, self.config, username=user, password=password, parent=self,
                      program=paths.find_openconnect(),
                      extra_pins=[pin for _h, _s, pin in self._session_certs if pin])
        session = self.session
        auth.formRequested.connect(lambda f, s=session: s == self.session and self._emit_form(f, "ocauth"))
        auth.certRequested.connect(lambda i, s=session: s == self.session and self._emit_cert(i, "ocauth"))
        auth.finished.connect(lambda r, s=session: s == self.session and self._on_auth_done(r))
        auth.failed.connect(lambda c, m, s=session: s == self.session and self._on_auth_failed(c, m))
        auth.logLine.connect(self._append_log)
        self._auth = auth
        self._set_state(STARTING, "Signing in…")
        auth.start()

    def _on_auth_done(self, result):
        auth, self._auth = self._auth, None
        if auth is not None:
            auth.close()
        if result is None:
            return self._finish("Sign-in cancelled")
        cfg = self.config
        cookie = result.get("cookie", "")
        if cfg.kind == "cisco":
            try:
                cookie = cisco_cookie(cookie)     # the value itself is never shown or logged
            except ValueError:
                cookie = ""
        if not cookie or not COOKIE_RES[cfg.kind].match(cookie):
            return self._fail("The server sent a sign-in session in an unexpected format.")
        pin = result.get("fingerprint", "")
        if not PIN_RE.match(pin):
            return self._fail("openconnect did not report the server certificate.")
        url = result.get("connect_url", "")
        if cfg.kind == "cisco":
            host = self._cisco_url_host(url)
            if host is None:
                return self._fail(f"The sign-in returned a connection address that is not valid "
                                  f"({url[:100]}).")
        elif not self._url_ok(url):
            return self._fail(f"The server moved the connection to another address ({url}). "
                              "Change the server address in the profile settings.")
        else:
            host = cfg.host
        self._secrets = {"cookie": cookie, "servercert": pin, "connect_url": url}
        resolve = result.get("resolve", "")
        # "host:address" of the server signed in to (Cisco: maybe another cluster member).
        if RESOLVE_RE.match(resolve) and (cfg.kind != "cisco"
                                          or resolve.split(":", 1)[0].lower() == host.lower()):
            self._secrets["resolve"] = resolve
        group = result.get("authgroup", "")
        if cfg.kind == "cisco" and isinstance(group, str) and group and not cfg.authgroup:
            self.groupChosen.emit(group)
        self._start_helper()

    def _on_auth_failed(self, code: str, message: str):
        auth, self._auth = self._auth, None
        if auth is not None:
            auth.close()
        if code == "auth":
            self._emit_auth_failed("auth")
        self._fail(message)

    def _cisco_url_host(self, url: str) -> str | None:
        """The host of a Cisco CONNECT_URL "https://host[:port]/", or None if it is not one.
        An ASA cluster may finish the sign-in on another member (load balancing): any
        valid server is accepted, the tunnel then goes there with the certificate pin
        of that sign-in (the helper checks the same)."""
        m = CISCO_URL_RE.match(url or "") if len(url or "") <= 300 else None
        if not m:
            return None
        host = m.group(1) or m.group(2)
        if (m.group(1) and ":" not in host) or not valid_host(host) \
                or (m.group(3) and not 1 <= int(m.group(3)) <= 65535):
            return None
        if host.lower() != self.config.host.lower():
            self._append_log(f"[gui] The sign-in continues on {host} (load balancing)")
        return host

    def _url_ok(self, url: str) -> bool:
        base = f"https://{host_for_url(self.config.host)}"
        return url.startswith(base) and url[len(base):len(base) + 1] in (":", "/") \
            and not has_ctl(url) and len(url) < 2048

    def _base_url(self) -> str:
        cfg = self.config
        port = "" if cfg.port == 443 else f":{cfg.port}"
        return f"https://{host_for_url(cfg.host)}{port}/"

    # single sign-on ---------------------------------------------------------
    def _start_sso(self):
        cfg = self.config
        prog = paths.sso_program()
        if not prog.is_file():
            return self._fail("The single sign-on window program is missing. Reinstall Lintun.")
        base = self._base_url()
        args = {"kind": cfg.kind, "profile": self.profile.id,
                "title": f"Sign in to {self.profile.name}", "timeout": SSO_TIMEOUT,
                "sandbox": self._sso_sandbox}
        if cfg.kind == "fortinet":
            url = base + "remote/saml/start?redirect=1"
            if cfg.realm:
                url += "&realm=" + cfg.realm           # realm is [A-Za-z0-9._~-]: no escaping needed
            args.update(url=url, cookie_origin=base, cookies=["SVPNCOOKIE"],
                        url_regex=r"/sslvpn/portal(/|\.html)")
        elif cfg.kind == "f5":
            args.update(url=base, cookie_origin=base, cookies=["MRHSession", "F5_ST"])
        elif cfg.kind == "cisco":
            # lintun-sso speaks the AnyConnect sign-in protocol itself and opens the
            # identity provider's page; usergroup is [A-Za-z0-9._~-]: no escaping needed.
            args.update(url=base + cfg.usergroup, authgroup=self._sso_group or cfg.authgroup,
                        user_agent=cfg.useragent or None)
        else:
            return self._fail(f"Single sign-on is not available for {cfg.label}.")
        if cfg.trusted_cert:
            args["pin_sha256"] = cfg.trusted_cert
        extra = [sha for _h, sha, _p in self._session_certs if sha and sha != cfg.trusted_cert]
        if extra:
            args["pins"] = list(dict.fromkeys(extra))
        proc = QProcess(self)
        session = self.session
        proc.readyReadStandardError.connect(lambda p=proc: self._on_sso_stderr(p))
        proc.finished.connect(lambda code, st, p=proc, s=session: self._on_sso_finished(p, s, code, st))
        proc.errorOccurred.connect(lambda err, p=proc, s=session: self._on_sso_error(p, s, err))
        self._sso = proc
        self._set_state(STARTING, "Waiting for single sign-on in the sign-in window…")
        self._append_log("[gui] Opening the single sign-on window")
        proc.start(self.sso_python, ["-I", str(prog), json.dumps(args)])

    def _on_sso_stderr(self, proc: QProcess):
        for line in bytes(proc.readAllStandardError()).decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line and not line.startswith("libEGL warning"):
                self._append_log("[sso] " + line[:500])

    def _on_sso_error(self, proc: QProcess, session: int, err):
        if err == QProcess.ProcessError.FailedToStart and session == self.session and proc is self._sso:
            self._sso = None
            proc.deleteLater()
            self._fail(f"Could not start the single sign-on window: {proc.errorString()}")

    def _on_sso_finished(self, proc: QProcess, session: int, code: int, status):
        if session != self.session or proc is not self._sso:
            proc.deleteLater()
            return
        self._sso = None
        out = bytes(proc.readAllStandardOutput()).decode("utf-8", "replace")
        proc.deleteLater()
        result = {}
        for line in reversed(out.splitlines()):
            if line.startswith("{"):
                try:
                    result = json.loads(line)
                    break
                except ValueError:
                    continue
        if not isinstance(result, dict):
            result = {}
        crashed = status == QProcess.ExitStatus.CrashExit or code >= 128
        if (crashed or (code == 5 and result.get("early"))) and self._sso_sandbox:
            # The web content sandbox may not work on this system (e.g. user
            # namespaces restricted by AppArmor): try once without it.
            self._sso_sandbox = False
            self._append_log("[gui] Warning: the sign-in window failed to start with its sandbox; "
                             "retrying without the sandbox")
            return self._start_sso()
        if code == 0 and isinstance(result.get("cookies"), dict):
            return self._sso_done(result)
        if code == 1:
            return self._finish("Sign-in cancelled")
        if code == 3 and result.get("error") == "tls":
            return self._sso_tls(result)
        messages = {
            2: "The single sign-on window could not start (invalid arguments).",
            4: "The single sign-on took too long and was stopped.",
            5: "The single sign-on window crashed.",
            6: "Cannot open the single sign-on window: no display found.",
            7: "The server did not accept the single sign-on.",
            8: "The single sign-on window needs the packages python3-gi and gir1.2-webkit2-4.1 "
               "(try: sudo apt install python3-gi gir1.2-webkit2-4.1).",
        }
        if code == 7 and self.config.kind == "cisco":
            return self._cisco_sso_error(result)
        if code == 8 and (result.get("package") == "python3-cryptography" or
                          "cryptography" in str(result.get("message") or "")):
            return self._fail("Cisco single sign-on needs the package python3-cryptography "
                              "(try: sudo apt install python3-cryptography).")
        if code == 7:
            self._emit_auth_failed("auth")
        detail = result.get("message") if isinstance(result.get("message"), str) else ""
        msg = messages.get(code, f"The single sign-on window failed (exit code {code}).")
        self._fail(msg + (f"\n{detail[:300]}" if detail and code == 7 else ""))

    def _cisco_sso_error(self, result: dict):
        """lintun-sso exit 7 for Cisco: what the gateway answered instead of a session."""
        error = result.get("error")
        detail = result.get("message") if isinstance(result.get("message"), str) else ""
        detail = _first_line(detail)[:300]
        if error == "group":
            groups = result.get("groups")
            groups = [g for g in groups if isinstance(g, str) and g and len(g) <= 256 and not has_ctl(g)
                      and not g.startswith("-")][:200] if isinstance(groups, list) else []
            self._sso_group_runs += 1
            if not groups or self._sso_group_runs > MAX_SSO_GROUP_RUNS:
                return self._fail("The server asks for a group, but did not list any Lintun can use."
                                  + (f"\n{detail}" if detail else ""))
            current = self._sso_group or self.config.authgroup
            form = AuthForm(f"Sign in to {self.profile.name}",
                            f"{self.config.label} · {self.config.host}\nChoose your group.",
                            [AuthField("group", "Group", "select",
                                       current if current in groups else groups[0], groups)],
                            submit="Continue", error=detail, remember_username=False)
            self._set_state(STARTING, "Waiting for you to choose a group…")
            return self._emit_form(form, "ssogroup")
        messages = {
            "not-sso": "This group signs in with a password. Set Sign-in to “Password”.",
            "hostscan": "This server requires a HostScan report, which Lintun cannot send with "
                        "single sign-on.",
            "client-cert": "This group needs a client certificate. Set Sign-in to “Certificate”.",
            "network": "The server could not be reached.",
            "protocol": "The server answered the sign-in in a way Lintun does not understand.",
        }
        if error in messages:
            return self._fail(messages[error] + (f"\n{detail}" if detail and error in
                                                 ("network", "protocol") else ""))
        self._emit_auth_failed("auth")         # "denied" (or unknown): the sign-in was refused
        self._fail("The server did not accept the single sign-on." + (f"\n{detail}" if detail else ""))

    def _sso_done(self, result: dict):
        cfg = self.config
        cookies = result["cookies"]
        if cfg.kind == "cisco":
            return self._cisco_sso_done(result)
        if cfg.kind == "fortinet":
            cookie = "SVPNCOOKIE=" + str(cookies.get("SVPNCOOKIE", ""))
        elif cfg.kind == "f5":
            cookie = f"MRHSession={cookies.get('MRHSession', '')}; F5_ST={cookies.get('F5_ST', '')}"
        else:
            cookie = ""
        if not cookie or not COOKIE_RES[cfg.kind].match(cookie):
            return self._fail("The single sign-on returned an invalid sign-in session.")
        self._secrets = {"cookie": cookie}
        if cfg.engine != "openconnect":
            return self._start_helper()
        # openconnect needs the server's key pin for the root step.
        self._secrets["connect_url"] = self._base_url()
        der = self._b64(result.get("cert"))
        if der:
            try:
                self._secrets["servercert"] = certpin.spki_pin_from_der(der)
                return self._start_helper()
            except ValueError:
                pass
        if cfg.servercert:
            self._secrets["servercert"] = cfg.servercert
            return self._start_helper()
        self._append_log("[gui] Checking the server certificate")
        self._fetch_cert()

    def _cisco_sso_done(self, result: dict):
        """Session of a Cisco single sign-on: the STRAP key and the session token from
        lintun-sso, the server it ended on and that server's certificate."""
        cfg = self.config
        cookies = result["cookies"]
        token, key = cookies.get("webvpn"), cookies.get("openconnect_strapkey") or ""
        host, port = result.get("host"), result.get("port")
        try:
            if not isinstance(token, str) or not isinstance(key, str):
                raise ValueError
            cookie = cisco_cookie((f"openconnect_strapkey={key}; " if key else "") + f"webvpn={token}")
        except ValueError:
            return self._fail("The single sign-on returned an invalid sign-in session.")
        if host is None and port is None:
            host, port = cfg.host, cfg.port
        if not isinstance(host, str) or isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535:
            return self._fail("The single sign-on did not say which server it signed in to.")
        url = f"https://{host_for_url(host)}{'' if port == 443 else f':{port}'}/"
        host = self._cisco_url_host(url)
        if host is None:
            return self._fail(f"The single sign-on ended on an address that is not valid ({url[:100]}).")
        self._secrets = {"cookie": cookie, "connect_url": url}
        group = self._sso_group
        if group and not cfg.authgroup:
            self.groupChosen.emit(group)
        der = self._b64(result.get("cert"))
        if der:
            try:
                self._secrets["servercert"] = certpin.spki_pin_from_der(der)
                return self._start_helper()
            except ValueError:
                pass
        if host.lower() != cfg.host.lower():
            return self._fail("The single sign-on moved to another server, but did not return its "
                              "certificate.")
        if cfg.servercert:
            self._secrets["servercert"] = cfg.servercert
            return self._start_helper()
        self._append_log("[gui] Checking the server certificate")
        self._fetch_cert()

    def _sso_tls(self, result: dict):
        cfg = self.config
        host = str(result.get("host") or "")
        sha = str(result.get("sha256") or "").lower()
        # lintun-sso reports urlsplit().hostname, which is lower case. A Cisco sign-in may
        # be sent on to another member of an ASA cluster: the certificate of such a gateway
        # (role "gateway") may be trusted too, never that of an identity provider's page.
        other_ok = cfg.kind == "cisco" and valid_host(host) and result.get("role") == "gateway"
        if (not same_host(host, cfg.host) and not other_ok) or not SHA256_RE.match(sha):
            return self._fail(f"The sign-in page at {host or 'an unknown server'} has an invalid "
                              "security certificate.")
        if any(sha == s for _h, s, _p in self._session_certs) or \
                (sha == cfg.trusted_cert and same_host(host, cfg.host)):
            # Already trusted, yet refused again: asking once more would never end.
            return self._fail(f"The certificate of {host} was trusted, but the sign-in still "
                              "fails with it.")
        der = self._b64(result.get("cert"))
        pin = ""
        if der and certpin.sha256_hex(der) == sha:
            try:
                pin = certpin.spki_pin_from_der(der)
            except ValueError:
                pin = ""
        else:
            der = None
        info = CertInfo(host=host, sha256=sha, pin=pin,
                        reason="The certificate is not signed by an authority your system trusts.",
                        der=der)
        self._set_state(STARTING, "Waiting for you to check the server certificate…")
        self._emit_cert(info, "sso")

    @staticmethod
    def _b64(value) -> bytes | None:
        import base64
        if not isinstance(value, str) or not value:
            return None
        try:
            return base64.b64decode(value, validate=True)
        except ValueError:
            return None

    def _fetch_cert(self):
        """Get the gateway's certificate in a worker thread (never block the GUI)."""
        cfg, session = self.config, self.session

        def work():
            try:
                der, error = certpin.fetch_server_cert(cfg.host, cfg.port, timeout=15, verify=True), ""
            except Exception as e:                      # noqa: BLE001 - reported to the user
                error = str(e) or e.__class__.__name__
                try:
                    der = certpin.fetch_server_cert(cfg.host, cfg.port, timeout=15)
                except Exception:                       # noqa: BLE001
                    der = None
            try:
                self._fetchDone.emit(session, der, error)     # queued to the GUI thread
            except RuntimeError:
                pass                                    # the connection object is gone

        threading.Thread(target=work, daemon=True, name="lintun-certfetch").start()

    def _on_fetch_done(self, session: int, der, error: str):
        if session != self.session or not self.busy or self.state == DISCONNECTING:
            return
        if der is None:
            return self._fail(f"Cannot reach {self.config.host}: {error}")
        try:
            pin = certpin.spki_pin_from_der(der)
        except ValueError:
            return self._fail("The server sent an unreadable certificate.")
        if not error:
            self._secrets["servercert"] = pin
            return self._start_helper()
        info = CertInfo(host=self.config.host, sha256=certpin.sha256_hex(der), pin=pin,
                        reason="The certificate could not be verified: " + error, der=der)
        self._set_state(STARTING, "Waiting for you to check the server certificate…")
        self._emit_cert(info, "fetch")

    def _stop_signin(self):
        if self._auth is not None:
            self._auth.close()
            self._auth = None
        if self._sso is not None:
            proc, self._sso = self._sso, None
            proc.terminate()                # lintun-sso exits on SIGTERM
            QTimer.singleShot(3000, proc, proc.kill)
            proc.finished.connect(proc.deleteLater)

    def _store_cert(self, info: CertInfo):
        cfg = self.config
        if cfg is not None and info.host and not same_host(info.host, cfg.host):
            # Another server (a member of an ASA cluster): trusted for this connection only,
            # the profile's pin stays the one of its own server.
            self._session_certs.append((info.host,
                                        info.sha256 if SHA256_RE.match(info.sha256 or "") else "",
                                        info.pin if PIN_RE.match(info.pin or "") else ""))
            self._append_log(f"[gui] The certificate of {info.host} is trusted for this "
                             "connection only")
            return
        changes = {}
        if info.pin and PIN_RE.match(info.pin):
            changes["servercert"] = info.pin
        if info.sha256 and SHA256_RE.match(info.sha256):
            changes["trusted_cert"] = info.sha256
        if changes and self._patch_config(changes, "the trusted certificate") is True:
            self._append_log("[gui] Server certificate trusted and saved")

    def _patch_config(self, changes: dict, what: str) -> bool | None:
        """Write only ``changes`` into tunnel.json, on top of the file as it is now:
        the user may have saved other settings while this session was busy, and our
        copy from connect time must never overwrite them. The session's copy gets
        the same fields. True = saved, None = nothing to change, False = failed."""
        path = self.profile.config_path
        try:
            disk = TunnelConfig.load(path)
            if all(getattr(disk, k) == v for k, v in changes.items()):
                result = None
            else:
                for k, v in changes.items():
                    setattr(disk, k, v)
                disk.save(path)
                result = True
        except (OSError, ValueError) as e:
            self._append_log(f"[gui] Could not save {what}: {e}")
            return False
        if self._config is not None:
            for k, v in changes.items():
                setattr(self._config, k, v)
        return result

    def _drop_saved_username(self):
        """Remove the user name from tunnel.json unless the user wants it remembered
        (checked now: the settings may have changed during the session)."""
        if not self.profile.remember_username:
            self._patch_config({"username": ""}, "the profile (user name)")

    def _emit_auth_failed(self, code: str):
        if not self._auth_failed_sent:
            self._auth_failed_sent = True
            self.authFailed.emit(code)

    # ------------------------------------------------------------ the helper
    def _start_helper(self):
        pkexec, helper = paths.find_pkexec(), paths.tunnel_helper()
        if not pkexec or not helper:
            return self._fail("pkexec or the Lintun helper program is missing.")
        secrets = {k: v for k, v in self._secrets.items() if isinstance(v, str) and v}
        line = (json.dumps(secrets, separators=(",", ":")) + "\n").encode()
        if len(line) > MAX_SECRETS_LINE:
            return self._fail("The sign-in data is too large.")
        if self._session_user and self.config.engine != "openconnect":
            # The helper reads the user name from tunnel.json (again on a retry).
            if self._patch_config({"username": self._session_user}, "the profile (user name)") is False:
                return self._fail("Cannot save the user name in the profile settings.")
        self._reset_run()
        self._stale_log = self._file_stamp(self.log_path)
        args = [pkexec, helper, "tunnel", self.profile.id, str(self.profile.config_path)]
        self._append_log("[gui] Starting: " + " ".join(args[1:]))
        try:
            self._popen = subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        except OSError as e:
            self._popen = None
            return self._fail(f"Could not start pkexec: {e}")
        self._pid = self._popen.pid
        self._stdin_data = line
        self._write_stdin()
        free = paths.helper_installed() and helper == paths.helper_path()
        self._set_state(STARTING, "Starting…" if free else "Waiting for authorisation…")
        self._attach_deadline = None          # wait as long as pkexec is alive
        self._attach_timer.start()
        self._watch_timer.start()

    def _write_stdin(self):
        """Write the secrets line without blocking, then close stdin."""
        pipe = self._popen.stdin if self._popen is not None else None
        if pipe is None or pipe.closed:
            self._stdin_data = b""
            return self._close_stdin()
        fd = pipe.fileno()
        os.set_blocking(fd, False)
        try:
            n = os.write(fd, self._stdin_data)
            self._stdin_data = self._stdin_data[n:]
        except BlockingIOError:
            pass
        except OSError:                  # pkexec already gone (cancelled, denied)
            self._stdin_data = b""
        if not self._stdin_data:
            return self._close_stdin()
        if self._stdin_notifier is None:
            self._stdin_notifier = QSocketNotifier(fd, QSocketNotifier.Type.Write, self)
            self._stdin_notifier.activated.connect(lambda *_: self._write_stdin())

    def _close_stdin(self):
        if self._stdin_notifier is not None:
            self._stdin_notifier.setEnabled(False)
            self._stdin_notifier.deleteLater()
            self._stdin_notifier = None
        self._stdin_data = b""
        if self._popen is not None and self._popen.stdin is not None:
            try:
                self._popen.stdin.close()
            except OSError:
                pass

    def _try_attach(self):
        if self._sock.state() != QLocalSocket.LocalSocketState.UnconnectedState:
            return
        if os.path.exists(self.socket_path):
            self._sock.connectToServer(self.socket_path)
            return
        if self._attach_deadline is not None and time.monotonic() > self._attach_deadline:
            self._attach_timer.stop()
            if not self._attached_once:
                self._finish("Disconnected")

    def _on_sock_connected(self):
        self._attach_timer.stop()
        first = not self._attached_once
        self._attached_once = True
        self._skip_replay_logs = not first      # history already shown
        if first:
            self._append_log("[gui] Attached to the VPN helper")
        self.replaying = True
        self._replay_state = None
        if self._user_stop:
            self._set_state(DISCONNECTING, "Disconnecting…")
            self._send({"cmd": "stop"})
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        if self.state in (STARTING, DISCONNECTED):
            self._set_state(CONNECTING, "Connecting…")

    def _on_sock_disconnected(self):
        if self.state == DISCONNECTED:
            return
        self.replaying = False
        if self._process_alive():
            # Usually the helper is just exiting; the watch timer notices. If it keeps
            # running (socket problem), try to attach again for a while.
            self._attach_deadline = time.monotonic() + 10
            self._attach_timer.start()
        else:
            self._process_exited()

    def _send(self, msg: dict):
        if not self.attached:
            return
        self._sock.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
        self._sock.flush()

    def _on_ready_read(self):
        self._buf += bytes(self._sock.readAll())
        while b"\n" in self._buf:
            raw, self._buf = self._buf.split(b"\n", 1)
            if len(raw) > MAX_PROTO_LINE:
                continue
            try:
                msg = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(msg, dict) and isinstance(msg.get("t"), str):
                self._handle(msg)
        if len(self._buf) > 4 * MAX_PROTO_LINE:      # no newline in sight: broken peer
            self._buf = b""
            self._sock.abort()

    def _handle(self, msg: dict):
        t = msg["t"]
        if t == "log":
            line = msg.get("line")
            if isinstance(line, str):
                self._note_log_line(line)
                if not (self.replaying and self._skip_replay_logs):
                    self._append_log(line[:4000])
        elif t == "state":
            if self.replaying:
                self._replay_state = msg
            else:
                self._apply_state(msg)
        elif t == "bytes":
            try:
                self.bytes_in, self.bytes_out = int(msg.get("in", 0)), int(msg.get("out", 0))
            except (TypeError, ValueError):
                return
            self.bytesChanged.emit(self.bytes_in, self.bytes_out)
        elif t == "prompt":
            self._on_prompt(msg)
        elif t == "error":
            message, code = msg.get("message"), msg.get("code")
            if isinstance(message, str) and message:
                self.last_error = message[:1000]
                self._append_log("[helper] Error: " + self.last_error)
            if isinstance(code, str):
                self._error_code = code
                if code == "cookie" and not (isinstance(message, str) and message):
                    self.last_error = ("The server did not accept the sign-in session. "
                                       "Connect again to sign in.")
                if code in ("auth", "cookie"):
                    self._emit_auth_failed(code)
        elif t == "cert":
            self._on_helper_cert(msg)
        elif t == "hello":
            self._hello = msg
            if self._forget_user and self._session_user:
                # The helper has read the user name; do not keep it on disk. A retry
                # in this session writes it again first (_start_helper).
                self._drop_saved_username()
        elif t == "end":
            st, self._replay_state = self._replay_state, None
            if st:
                self._apply_state(st)
            self.replaying = False

    def _on_prompt(self, msg: dict):
        pid, text = msg.get("id"), msg.get("text")
        if not isinstance(pid, str) or not isinstance(text, str) or pid in self._emitted_prompts:
            return
        self._emitted_prompts.add(pid)
        label = text.strip().rstrip(":").strip()[:200] or "Answer"
        echo = bool(msg.get("echo"))
        is_code = bool(re.search(r"token|code|one-time|otp|pin", label, re.I))
        form = AuthForm(title="Two-factor authentication" if is_code else self.profile.name,
                        message=f"{self.profile.name} asks:" if not is_code else "",
                        fields=[AuthField("value", label, "text" if echo else "password")],
                        submit="Continue", remember_username=False)
        if self.state != DISCONNECTING:
            self._set_state(CONNECTING, "Waiting for your answer…")
        self._emit_form(form, "prompt", pid)

    def _on_helper_cert(self, msg: dict):
        if self._cert_emitted:
            return
        cfg = self.config
        sha = msg.get("sha256") if isinstance(msg.get("sha256"), str) else ""
        pin = msg.get("pin") if isinstance(msg.get("pin"), str) else ""
        host = msg.get("host") if isinstance(msg.get("host"), str) else ""
        info = CertInfo(host=host or (cfg.host if cfg else ""),
                        sha256=sha.lower() if SHA256_RE.match(sha.lower()) else "",
                        pin=pin if PIN_RE.match(pin) else "",
                        reason="The server's certificate is not trusted by your system "
                               "and has not been trusted in Lintun before.", der=None)
        if not info.sha256 and not info.pin:
            return
        self._cert_emitted = True
        self._pending_cert = info
        self._emit_cert(info, "helper")

    def _resolve_helper_cert(self):
        trust, self._cert_answer = self._cert_answer, None
        self._pending_cert = None
        self._waiting_cert_exit = False
        self._cert_emitted = False
        if trust:
            self._append_log("[gui] Connecting again with the trusted certificate")
            self.last_error = ""
            self._start_helper()
        else:
            self._finish("Server certificate not trusted")

    def _apply_state(self, msg: dict):
        st = msg.get("state")
        detail = msg.get("detail") if isinstance(msg.get("detail"), str) else ""
        detail = detail[:200]
        if st == "connected":
            self.local_ip = self._addr(msg.get("ip"))
            self.local_ipv6 = self._addr(msg.get("ip6"))
            dev = msg.get("dev")
            self.tun_dev = dev if isinstance(dev, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", dev) else ""
            self.remote_ip = self._addr(msg.get("remote"))
            self.remote_port = str(self.config.port) if self.config else ""
            since = msg.get("since")
            self.connected_since = float(since) if isinstance(since, (int, float)) \
                and not isinstance(since, bool) else time.time()
            if self.first_up is None:
                self.first_up = self.connected_since
            self.local_net = ipaddress.ip_network(self.local_ip) if self.local_ip else None
            if isinstance(msg.get("full"), bool):
                self._server_full, self.saw_push = msg["full"], True
            if self.state == DISCONNECTING:
                return
            self._set_state(CONNECTED, detail or "Connected")
            return
        if self.state == DISCONNECTING:
            return
        self.connected_since = None
        if st == "starting":
            self._set_state(STARTING, detail or "Starting…")
        elif st == "connecting":
            self._set_state(CONNECTING, detail or "Connecting…")
        elif st == "reconnecting":
            self._set_state(RECONNECTING, detail or "Reconnecting…")
        elif st in ("disconnecting", "exited"):
            self._set_state(DISCONNECTING, detail or "Disconnecting…")

    @staticmethod
    def _addr(value) -> str:
        if not isinstance(value, str) or not value:
            return ""
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ""

    # ------------------------------------------------------------ process handling
    def _process_alive(self) -> bool:
        if self._popen is not None:
            return self._popen.poll() is None
        return bool(self._pid) and _pid_alive(self._pid)

    def _watch_process(self):
        for p in list(self._kill_procs):
            if p.poll() is not None:
                self._kill_procs.remove(p)
        if not self._process_alive():
            self._process_exited()

    def _process_exited(self):
        self._attach_timer.stop()
        self._watch_timer.stop()
        self._stop_timer.stop()
        self._close_stdin()
        if self._sock.state() != QLocalSocket.LocalSocketState.UnconnectedState:
            self._sock.abort()
        if self.state == DISCONNECTED:
            return
        code = self._popen.returncode if self._popen is not None else None
        self._popen = None
        self._pid = None
        self.replaying = False
        if self._pending_cert is not None and not self._user_stop:
            if self._cert_answer is None:
                self._waiting_cert_exit = True
                self._set_state(STARTING, "Waiting for you to check the server certificate…")
                return
            return self._resolve_helper_cert()
        if self._user_stop:
            return self._finish("Disconnected")
        if not self._attached_once:
            # A log left from an earlier session says nothing about this run (pkexec
            # cancelled or denied, or the helper failed before creating its files).
            lines = self._read_log_file() if self._log_is_fresh() else []
            for line in lines:
                self._append_log(line)
            if code == 126 and not lines:
                return self._finish("Authorisation cancelled")
            if code == 127 and not lines:
                return self._fail("Not authorised to start the VPN (polkit denied the request).")
            if lines:
                err = next((l for l in reversed(lines) if "error" in l.lower()), lines[-1])
                return self._fail(re.sub(r"^\[helper\]\s*(Error:\s*)?", "", err))
            if code == 2:
                return self._fail("The installed Lintun helper does not support this VPN type. "
                                  "Update Lintun or set up the helper again.")
            return self._fail(f"The VPN helper did not start (exit code {code}).")
        if self.last_error:
            return self._fail(self.last_error)
        self._finish("Disconnected")

    def _log_is_fresh(self) -> bool:
        stamp = self._file_stamp(self.log_path)
        return stamp is not None and stamp != self._stale_log

    def _read_log_file(self) -> list[str]:
        try:
            fd = os.open(self.log_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, errors="replace") as f:
                return [l.rstrip("\n") for l in f.readlines()[-200:] if l.strip()]
        except OSError:
            return []

    def _read_pid(self) -> int | None:
        try:
            fd = os.open(self.pid_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                pid = int(f.read(32).strip())
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except (OSError, ValueError):
            return None
        if comm != HELPER_COMM or b"tunnel" not in argv or self.profile.id.encode() not in argv:
            return None
        return pid if _pid_alive(pid) else None

    def _force_stop_if_needed(self):
        if self.state != DISCONNECTING:
            return
        if not self._process_alive():
            return self._process_exited()
        if self._sigterm_sent:
            return
        self._sigterm_sent = True
        pkexec, helper = paths.find_pkexec(), paths.tunnel_helper()
        if not pkexec or not helper:
            return
        self._append_log("[gui] The VPN did not stop; asking the helper to stop it")
        try:
            # Direct child so polkit sees the GUI as the subject; reaped by the watch timer.
            self._kill_procs.append(subprocess.Popen(
                [pkexec, helper, "stop", self.profile.id], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True))
        except OSError:
            pass
        self._watch_timer.start()

    # ------------------------------------------------------------ common
    def _set_state(self, state: str, detail: str):
        if state == self.state and detail == self.detail:
            return
        self.state, self.detail = state, detail
        self.stateChanged.emit(state, detail)

    def _append_log(self, line: str):
        self.log.append(line)
        if len(self.log) > MAX_LOG_LINES:
            del self.log[: len(self.log) - MAX_LOG_LINES]
        self.logLine.emit(line)

    def _fail(self, message: str):
        self.last_error = message
        self._append_log(f"[gui] {message}")
        self._finish(_first_line(message) or "Failed")
        self.errorOccurred.emit(message)

    def _finish(self, detail: str):
        self._attach_timer.stop()
        self._watch_timer.stop()
        self._stop_timer.stop()
        self._stop_signin()
        self._close_stdin()
        if self._sock.state() != QLocalSocket.LocalSocketState.UnconnectedState:
            self._sock.abort()
        if self._popen is not None:
            self._popen.poll()
        self._popen = None
        self._pid = None
        self._secrets = {}
        if self._forget_user and self._session_user:
            self._drop_saved_username()        # e.g. the helper never started or attached
        self._session_user = ""
        self._forget_user = False
        self._pending_cert = None
        self._waiting_cert_exit = False
        self.connected_since = None
        self.replaying = False
        self._set_state(DISCONNECTED, detail)


__all__ = ["AuthField", "AuthForm", "CertInfo", "TunnelConnection", "KINDS"]
