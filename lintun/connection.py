"""A single VPN connection.

OpenVPN is started as root through ``pkexec`` and driven through its
management interface: a unix socket that only the current user may open
(``--management-client-user``).

pkexec is launched as a *direct* child of the GUI (pkexec uses its parent
process as the polkit subject and refuses to run for orphaned callers). It
execs OpenVPN in place, so the child pid is the OpenVPN pid. OpenVPN logs to a
file we pre-create, not to a pipe, so the tunnel survives the GUI exiting and
can be re-attached on the next start.
"""

from __future__ import annotations

import ipaddress
import os
import pwd
import re
import shutil
import signal
import subprocess
import time

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtNetwork import QLocalSocket

from . import __version__
from . import management as mg
from . import paths
from .paths import find_dns_script, find_openvpn, find_pkexec, runtime_dir
from .profiles import Profile, config_has_directive, parse_directives

# High level states exposed to the UI
DISCONNECTED = "disconnected"
STARTING = "starting"          # waiting for pkexec authorisation / socket
CONNECTING = "connecting"
CONNECTED = "connected"
RECONNECTING = "reconnecting"
DISCONNECTING = "disconnecting"

MAX_LOG_LINES = 5000
REATTACH_TIMEOUT = 5.0
STOP_TIMEOUT_MS = 10000

# Directives that mean the profile brings its own scripts; we then do not add
# --script-security/--up/--down for the DNS helper.
SCRIPT_DIRECTIVES = (
    "script-security", "up", "down", "route-up", "route-pre-down", "ipchange",
    "tls-verify", "learn-address", "auth-user-pass-verify", "client-connect",
    "client-disconnect", "plugin",
)
# Directives the GUI cannot work with.
UNSUPPORTED_DIRECTIVES = {
    "daemon": "The profile contains 'daemon', which detaches OpenVPN from the GUI. "
              "Remove that line (Edit config) to use it here.",
    "management": "The profile configures its own 'management' interface. "
                  "Remove that line (Edit config) to use it here.",
}


def current_username() -> str:
    return pwd.getpwuid(os.getuid()).pw_name


class Connection(QObject):
    stateChanged = Signal(str, str)            # state, detail
    logLine = Signal(str)
    bytesChanged = Signal(int, int)            # in, out
    passwordRequested = Signal(object)         # management.PasswordRequest
    confirmRequested = Signal(str, str)        # name, message  (NEED-OK)
    inputRequested = Signal(str, str)          # name, message  (NEED-STR)
    challengeRequested = Signal(bool, str)     # echo, text     (CR_TEXT)
    openUrlRequested = Signal(str)
    errorOccurred = Signal(str)
    authFailed = Signal(str)

    def __init__(self, profile: Profile, parent=None):
        super().__init__(parent)
        self.profile = profile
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
        self.session = 0           # incremented per connect/attach
        self.replaying = False     # True while applying history after attach

        # Start through the password-free helper whenever it is installed.
        self.use_helper = True
        self._set_paths(runtime_dir(), helper=False)

        self._pid: int | None = None
        self._popen: subprocess.Popen | None = None
        self._kill_procs: list[subprocess.Popen] = []
        self._sock = QLocalSocket(self)
        self._sock.readyRead.connect(self._on_ready_read)
        self._sock.connected.connect(self._on_sock_connected)
        self._sock.disconnected.connect(self._on_sock_disconnected)
        self._buf = b""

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

        self._reset_session()

    # ------------------------------------------------------------------ API
    @property
    def busy(self) -> bool:
        return self.state != DISCONNECTED

    @property
    def attached(self) -> bool:
        return self._sock.state() == QLocalSocket.LocalSocketState.ConnectedState

    def _set_paths(self, rd, helper: bool):
        self.helper_mode = helper
        self.socket_path = str(rd / f"{self.profile.id}.sock")
        self.pid_path = str(rd / f"{self.profile.id}.pid")
        self.log_path = str(rd / f"{self.profile.id}.log")

    def connect_vpn(self):
        if self.busy:
            return
        openvpn, pkexec = find_openvpn(), find_pkexec()
        if self.use_helper and paths.helper_installed() and pkexec:
            return self._connect_helper(pkexec)
        self._set_paths(runtime_dir(), helper=False)
        if not openvpn:
            return self._fail("OpenVPN is not installed (try: sudo apt install openvpn).")
        if not pkexec:
            return self._fail("pkexec (polkit) is required to start OpenVPN with root rights.")
        if not self.profile.exists():
            return self._fail(f"Configuration file not found:\n{self.profile.config}")
        try:
            text = self.profile.config_path.read_text(errors="replace")
        except OSError as e:
            return self._fail(f"Cannot read configuration file:\n{e}")
        for name, message in UNSUPPORTED_DIRECTIVES.items():
            if config_has_directive(text, name):
                return self._fail(message)

        self._reset_session()
        self.session += 1
        for p in (self.socket_path, self.pid_path, self.log_path):
            try:
                os.unlink(p)
            except OSError:
                pass
        try:
            # Pre-create the log file so it stays owned by (and readable for) us;
            # OpenVPN opens it with O_TRUNC, which keeps owner and mode.
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                         0o600)
            os.close(fd)
        except OSError as e:
            return self._fail(f"Cannot create log file {self.log_path}: {e}")

        args = [openvpn] + self._openvpn_args(text)
        self._append_log(f"[gui] Starting: pkexec {' '.join(args)}")
        try:
            self._popen = subprocess.Popen(
                [pkexec] + args,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
        except OSError as e:
            self._popen = None
            return self._fail(f"Could not start pkexec: {e}")
        self._pid = self._popen.pid
        self._set_state(STARTING, "Waiting for authorisation…")
        self._attach_deadline = None          # wait as long as pkexec is alive
        self._attach_timer.start()
        self._watch_timer.start()

    def _connect_helper(self, pkexec: str):
        """Start through lintun-helper: no password, sanitised profile."""
        if not self.profile.exists():
            return self._fail(f"Configuration file not found:\n{self.profile.config}")
        self._set_paths(paths.helper_runtime_dir(), helper=True)
        self._reset_session()
        self.session += 1
        args = [pkexec, paths.helper_path(), "connect", self.profile.id, str(self.profile.config_path),
                "--dns" if self.profile.apply_dns else "--no-dns"]
        self._append_log("[gui] Starting without administrator password: " + " ".join(args[1:]))
        try:
            self._popen = subprocess.Popen(
                args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
        except OSError as e:
            self._popen = None
            return self._fail(f"Could not start pkexec: {e}")
        self._pid = self._popen.pid
        self._set_state(STARTING, "Starting…")
        self._attach_deadline = None
        self._attach_timer.start()
        self._watch_timer.start()

    def disconnect_vpn(self):
        if self.state == DISCONNECTED:
            return
        self._user_stop = True
        self._pending_crv1 = None
        if self.attached:
            self._set_state(DISCONNECTING, "Disconnecting…")
            self._send("signal SIGTERM")
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        if self._process_alive():
            # Still at the polkit dialog: pkexec keeps our real uid there and may
            # be signalled. If it already became root OpenVPN this fails; then we
            # stop it over the management interface as soon as that appears.
            self._set_state(DISCONNECTING, "Cancelling…")
            try:
                os.kill(self._pid, signal.SIGTERM)
            except OSError:
                pass
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        self._finish("Disconnected")

    def try_reattach(self) -> bool:
        """Attach to an OpenVPN process left running by a previous GUI session."""
        if self.busy:
            return False
        # The helper's directory, ours, then the previous app version's.
        places = [(paths.helper_runtime_dir(), True), (runtime_dir(), False)]
        places += [(d, False) for d in paths.legacy_runtime_dirs()]
        for rd, helper in places:
            self._set_paths(rd, helper)
            if os.path.exists(self.socket_path):
                break
        else:
            self._set_paths(runtime_dir(), False)
            return False
        pid = self._read_pid()
        if not pid:
            self._cleanup_stale_files()
            return False
        self._reset_session()
        self.session += 1
        self._pid = pid
        self._set_state(CONNECTING, "Re-attaching to running OpenVPN…")
        self._attach_deadline = time.monotonic() + REATTACH_TIMEOUT
        self._attach_timer.start()
        self._watch_timer.start()
        self._try_attach()
        return True

    def send_credentials(self, req: mg.PasswordRequest, username: str, password: str,
                         response: str = ""):
        try:
            cmds = mg.credential_commands(req, username, password, response)
        except ValueError as e:
            self._fail(f"Cannot send credentials: {e}", stop=True)
            return
        for c in cmds:
            self._send(c, secret=True)

    def cancel_credentials(self):
        self._append_log("[gui] Authentication cancelled by user")
        self.disconnect_vpn()

    def answer_confirm(self, name: str, ok: bool):
        self._send(f"needok {mg.quote(name)} {'ok' if ok else 'cancel'}")

    def answer_input(self, name: str, value: str | None):
        if value is None:
            self._append_log("[gui] Input cancelled by user")
            self.disconnect_vpn()
            return
        try:
            self._send(f"needstr {mg.quote(name)} {mg.quote(value)}", secret=True)
        except ValueError as e:
            self._fail(f"Cannot send input: {e}", stop=True)

    def answer_challenge(self, response: str):
        self._send(f"cr-response {mg.b64(response)}", secret=True)

    def shutdown_detach(self):
        """Close our side without stopping OpenVPN (GUI exiting, tunnel stays up)."""
        self._attach_timer.stop()
        self._watch_timer.stop()
        self._stop_timer.stop()
        if self.attached:
            # Make sure restarts never wait for a GUI that is gone.
            self._send("hold off")
            self._sock.flush()
            self._sock.disconnectFromServer()
        # Deliberately keep the child running; Popen objects never kill on GC.
        self._popen = None

    # ------------------------------------------------------------ internals
    def _openvpn_args(self, config_text: str) -> list[str]:
        cfg = self.profile.config_path
        args = [
            "--cd", str(cfg.parent),
            "--config", str(cfg),
            # Everything below comes after --config so it overrides the profile.
            "--log", self.log_path,
            "--management", self.socket_path, "unix",
            "--management-client-user", current_username(),
            "--management-query-passwords",
            "--management-hold",
            "--management-log-cache", "1000",
            "--auth-retry", "interact",
            "--writepid", self.pid_path,
            "--setenv", "IV_GUI_VER", f"lintun_{__version__}",
            "--setenv", "IV_SSO", "openurl,webauth,crtext",
        ]
        busy = busy_fixed_dev(config_text)
        if busy:
            self._append_log(f"[gui] {busy} is used by another VPN; letting the system pick a free tun device")
            args += ["--dev", "tun"]
        if self.profile.apply_dns:
            script = find_dns_script()
            if not script:
                self._append_log("[gui] No DNS helper available; pushed DNS servers are not applied")
            elif config_has_directive(config_text, *SCRIPT_DIRECTIVES):
                self._append_log("[gui] DNS helper not added: the profile defines its own "
                                 "scripts or script-security")
            else:
                cmd = f'"{script}"' if " " in script else script
                args += ["--script-security", "2", "--up", cmd, "--down", cmd,
                         "--down-pre", "--up-restart"]
        return args

    def _reset_session(self):
        self._user_stop = False
        self._auth_failed = False
        self._pending_crv1 = None
        self._attached_once = False
        self._sigterm_sent = False
        self._expect_end: list[str] = []
        self._replay_state: mg.StateInfo | None = None
        self._last_secret_at = 0.0
        self._buf = b""
        self._pid = None
        self._popen = None
        self._stop_timer.stop()
        self.replaying = False
        self.bytes_in = self.bytes_out = 0
        self.local_ip = self.local_ipv6 = self.remote_ip = self.remote_port = ""
        self.connected_since = None
        self.last_error = ""
        # Routing facts, learnt from the log (see _note_log_line)
        self.tun_dev = ""                 # e.g. "tun1"
        self.local_net = None             # ipaddress.IPv4Network of the tunnel
        self.pushed_redirect = False      # server pushed redirect-gateway
        self._all_routes: set[str] = set()   # 0.0.0.0/0 or its halves routed into the tunnel
        self.saw_push = False             # the server's PUSH_REPLY is in the log we have
        self.routing_ok: bool | None = None   # full tunnel really carries traffic?
        self.first_up: float | None = None    # first CONNECTED of this session

    # ------------------------------------------------------------ routing
    def config_redirects(self) -> bool:
        """The profile itself sends all IPv4 traffic through the VPN (redirect-gateway
        without '!ipv4')."""
        names, nopull, redirect = set(), False, False
        try:
            text = self.profile.config_path.read_text(errors="replace")
        except OSError:
            return False
        for name, args, _ in parse_directives(text):
            names.add(name)
            if name == "redirect-gateway" and "!ipv4" not in args:
                redirect = True
            if name == "pull-filter" and len(args) >= 2 and args[0] == "ignore" \
                    and args[1].startswith("redirect-gateway"):
                nopull = True
        self._ignores_pushed_redirect = nopull or "route-nopull" in names
        return redirect

    @property
    def full_tunnel(self) -> bool:
        """All IPv4 traffic is meant to go through this VPN: redirect-gateway in the
        profile or pushed by the server, or routes covering 0.0.0.0/0."""
        own = self.config_redirects()
        pushed = self.pushed_redirect and not getattr(self, "_ignores_pushed_redirect", False)
        if not self.saw_push and not self._all_routes:
            # Re-attached after the log history rotated: use what we saw last time.
            pushed = bool(self.profile.extra.get("full_tunnel"))
        return own or pushed or self._all_routes >= {"0.0.0.0/1", "128.0.0.0/1"} \
            or "0.0.0.0/0" in self._all_routes

    @property
    def expects_full_tunnel(self) -> bool:
        """Before connecting: will this profile want all traffic? (profile, or what
        the server pushed last time)."""
        return self.config_redirects() or bool(self.profile.extra.get("full_tunnel"))

    def check_routing(self, devices: list[str] | None) -> bool | None:
        """Given the devices internet traffic currently leaves through (see
        route_devices), does this connected full tunnel carry it? None when not
        applicable; unchanged when the devices are unknown."""
        if self.state != CONNECTED or not self.full_tunnel:
            self.routing_ok = None
            return None
        if not self.tun_dev and self.local_ip:
            self.tun_dev = device_with_address(self.local_ip) or ""
        if devices is None or not self.tun_dev:
            return self.routing_ok
        self.routing_ok = self.tun_dev in devices
        return self.routing_ok

    def _note_log_line(self, msg: str):
        m = _RE_TUN.search(msg)
        if m:
            self.tun_dev = m.group(1)
            return
        m = _RE_ADDR.search(msg)
        if m:
            try:
                self.local_net = ipaddress.ip_interface(m.group(1)).network
            except ValueError:
                pass
            return
        m = _RE_PTP.search(msg)
        if m:
            try:
                a, b = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
                net = ipaddress.ip_network(f"{a}/30", strict=False)
                self.local_net = net if b in net else ipaddress.ip_network(f"{a}/32")
            except ValueError:
                pass
            return
        m = _RE_ROUTE.search(msg)
        if m:
            self._all_routes.add(m.group(1))
            return
        if "PUSH: Received control message" in msg:
            if "PUSH_REPLY" in msg:
                self.saw_push = True
            for flags in re.findall(r"redirect-gateway([^,']*)", msg):
                if "!ipv4" not in flags:
                    self.pushed_redirect = True

    def _cleanup_stale_files(self):
        for p in (self.socket_path, self.pid_path):
            try:
                os.unlink(p)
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
                # Re-attach failed: the socket is gone or refuses us.
                self._finish("Disconnected")

    def _on_sock_connected(self):
        self._attach_timer.stop()
        first = not self._attached_once
        self._attached_once = True
        if first:
            self._append_log("[gui] Management interface attached")
            if self.helper_mode:
                for line in self._read_log_file():
                    if line.startswith("[helper]"):
                        self._append_log(line)
        self._send("pid")
        if self._user_stop:
            self._set_state(DISCONNECTING, "Disconnecting…")
            self._send("signal SIGTERM")
            self._stop_timer.start(STOP_TIMEOUT_MS)
            return
        if self.state in (STARTING, DISCONNECTED):
            self._set_state(CONNECTING, "Connecting…")
        if first:
            self._expect_end.append("log")
            self._send("log on all")
        else:
            self._send("log on")
        self.replaying = True
        self._replay_state = None
        self._expect_end.append("state")
        self._send("state on all")
        self._send("bytecount 2")
        # Release the start-up hold, then clear the hold flag so later restarts
        # (ping-restart, network change, ...) never wait for a GUI and OpenVPN
        # applies its own connect-retry back-off.
        self._send("hold release")
        self._send("hold off")

    def _on_sock_disconnected(self):
        # Normally OpenVPN is exiting; the watch timer reports the exit. If the
        # process keeps running, try to re-attach for a while.
        if self.state == DISCONNECTED:
            return
        if self._process_alive():
            self._attach_deadline = time.monotonic() + 10
            self._attach_timer.start()
        else:
            self._process_exited()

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
        if self._sock.state() != QLocalSocket.LocalSocketState.UnconnectedState:
            self._sock.abort()
        if self.state == DISCONNECTED:
            return
        code = self._popen.returncode if self._popen is not None else None
        file_lines = self._read_log_file()
        if not self._attached_once:
            # The management interface never came up: show OpenVPN's own output.
            for line in file_lines:
                self._append_log(line)
            if not self.last_error:
                for line in file_lines[-50:]:
                    low = line.lower()
                    if "options error" in low or "error:" in low or "cannot" in low:
                        self.last_error = _strip_timestamp(line)
                        break
        if self._user_stop:
            self._finish("Disconnected")
        elif self._auth_failed:
            self._fail("Authentication failed. Check your username and password.")
        elif not self._attached_once and not file_lines and code == 126:
            self._finish("Authorisation cancelled")
        elif not self._attached_once and not file_lines:
            self._fail("Not authorised to start OpenVPN (polkit denied the request)."
                       if code == 127 else
                       f"OpenVPN did not start (exit code {code}).")
        elif self.last_error:
            self._fail(self.last_error)
        elif not self._attached_once:
            self._fail("OpenVPN exited during start-up. See the log for details.")
        else:
            self._finish("OpenVPN exited")

    def _read_log_file(self) -> list[str]:
        try:
            fd = os.open(self.log_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, errors="replace") as f:
                return [l.rstrip("\n") for l in f.readlines()[-500:] if l.strip()]
        except OSError:
            return []

    def _send(self, line: str, secret: bool = False):
        if not self.attached:
            return
        if secret:
            self._last_secret_at = time.monotonic()
        self._sock.write((line + "\n").encode())
        self._sock.flush()

    def _on_ready_read(self):
        self._buf += bytes(self._sock.readAll())
        while b"\n" in self._buf:
            raw, self._buf = self._buf.split(b"\n", 1)
            self._handle_line(raw.decode(errors="replace").rstrip("\r"))

    def _handle_line(self, line: str):
        if line.startswith(">"):
            kind, _, payload = line[1:].partition(":")
            handler = getattr(self, f"_rt_{kind.replace('-', '_').lower()}", None)
            if handler:
                handler(payload)
            return
        if line.startswith("SUCCESS:"):
            rest = line[8:].strip()
            if rest.startswith("pid="):
                try:
                    self._pid = int(rest[4:])
                except ValueError:
                    pass
            return
        if line == "END":
            what = self._expect_end.pop(0) if self._expect_end else None
            if what == "state":
                self._end_replay()
            return
        if line.startswith("ERROR:"):
            self._append_log(f"[gui] management: {line}")
            if time.monotonic() - self._last_secret_at < 2.0:
                self._last_secret_at = 0.0
                self._fail(f"OpenVPN rejected the answer: {line[6:].strip()}", stop=True)
            return
        # History output from "state on all" / "log on all"
        st = mg.parse_state(line)
        if st:
            if self.replaying:
                self._replay_state = st
            else:
                self._apply_state(st)
            return
        msg = mg.parse_log(line)
        if msg:
            self._note_log_line(msg)
            self._append_log(msg)

    def _end_replay(self):
        st, self._replay_state = self._replay_state, None
        if st:
            self._apply_state(st)
        self.replaying = False

    # real-time notifications ------------------------------------------------
    def _rt_info(self, payload):
        self._rt_infomsg(payload)

    def _rt_infomsg(self, payload):
        res = mg.parse_infomsg(payload)
        if not res:
            return
        typ, val = res
        if typ == "url" and val:
            self._append_log(f"[gui] Server requests web authentication: {val}")
            self.openUrlRequested.emit(val)
        elif typ == "crtext":
            echo, text = val
            self.challengeRequested.emit(echo, text)

    def _rt_hold(self, payload):
        # Only reachable if a hold slipped in before "hold off" took effect.
        self._send("hold release")

    def _rt_state(self, payload):
        st = mg.parse_state(payload)
        if st:
            if self.replaying:
                self._replay_state = st
            else:
                self._apply_state(st)

    def _rt_log(self, payload):
        msg = mg.parse_log(payload)
        if msg:
            self._note_log_line(msg)
            self._append_log(msg)

    def _rt_bytecount(self, payload):
        try:
            a, b = payload.split(",")[:2]
            self.bytes_in, self.bytes_out = int(a), int(b)
        except ValueError:
            return
        self.bytesChanged.emit(self.bytes_in, self.bytes_out)

    def _rt_fatal(self, payload):
        self.last_error = payload
        self._append_log(f"FATAL: {payload}")

    def _rt_need_ok(self, payload):
        m = mg.NEED_OK_RE.match(payload)
        if m:
            self.confirmRequested.emit(m.group(1), m.group(2))

    def _rt_need_str(self, payload):
        m = mg.NEED_STR_RE.match(payload)
        if m:
            self.inputRequested.emit(m.group(1), m.group(2))

    def _rt_password(self, payload):
        if payload.startswith("Verification Failed"):
            m = mg.VERIFY_FAILED_RE.match(payload)
            crv1 = mg.parse_crv1(m.group(2)) if m and m.group(2) else None
            if crv1:
                self._pending_crv1 = crv1
                self._append_log("[gui] Server sent a challenge")
            else:
                self._auth_failed = True
                self._pending_crv1 = None
                kind = m.group(1) if m else "Auth"
                self._append_log(f"[gui] Authentication failed ({kind})")
                self.authFailed.emit(kind)
            return
        req = mg.parse_need(payload)
        if not req:
            return
        if self._pending_crv1 and req.kind == "Auth":
            flags, state_id, user, text = self._pending_crv1
            self._pending_crv1 = None
            req.crv1_state, req.crv1_username, req.crv1_text = state_id, user, text
            req.crv1_echo = "E" in flags.split(",")
        self._auth_failed = False
        if self.state != DISCONNECTING:
            self._set_state(CONNECTING, "Waiting for credentials…")
        self.passwordRequested.emit(req)

    # state handling ----------------------------------------------------------
    def _apply_state(self, st: mg.StateInfo):
        if st.name == "CONNECTED":
            self.local_ip = st.local_ip
            self.local_ipv6 = st.local_ipv6
            self.remote_ip, self.remote_port = st.remote_ip, st.remote_port
            self.connected_since = float(st.timestamp)
            if self.first_up is None:
                self.first_up = self.connected_since
            if self.state == DISCONNECTING:
                return
            if st.description == "SUCCESS":
                self._set_state(CONNECTED, "Connected")
            else:
                self._set_state(CONNECTED, f"Connected with errors ({st.description})")
            return
        if self.state == DISCONNECTING:
            return
        self.connected_since = None
        if st.name == "RECONNECTING":
            self._set_state(RECONNECTING, f"Reconnecting ({st.description or 'restart'})…")
        elif st.name == "EXITING":
            self._set_state(DISCONNECTING, "Disconnecting…")
        else:
            pretty = st.name.replace("_", " ").capitalize()
            self._set_state(CONNECTING, f"{pretty}…")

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

    # process handling -------------------------------------------------------
    def _force_stop_if_needed(self):
        if self.state != DISCONNECTING:
            return
        if not self._process_alive():
            self._process_exited()
            return
        if self._sigterm_sent:
            return
        self._sigterm_sent = True
        pkexec = find_pkexec()
        if not pkexec or not self._pid:
            return
        self._append_log(f"[gui] OpenVPN did not exit; sending SIGTERM to pid {self._pid} as root")
        if self.helper_mode and paths.helper_installed():
            cmd = [pkexec, paths.helper_path(), "stop", self.profile.id]
        else:
            cmd = [pkexec, "/bin/kill", "-TERM", str(self._pid)]
        try:
            # Direct child so polkit sees the GUI as the subject; reaped by the watch timer.
            self._kill_procs.append(subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True))
        except OSError:
            pass

    def _read_pid(self) -> int | None:
        try:
            fd = os.open(self.pid_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                pid = int(f.read().strip())
        except (OSError, ValueError):
            return None
        return pid if _pid_alive(pid, require_openvpn=True) else None

    def _fail(self, message: str, stop: bool = False):
        """Report an error. With stop=True a running OpenVPN is asked to exit first."""
        self.last_error = message
        self._append_log(f"[gui] {message}")
        if stop and self.busy:
            self.errorOccurred.emit(message)
            self.disconnect_vpn()
            return
        self._finish(message.splitlines()[0])
        self.errorOccurred.emit(message)

    def _finish(self, detail: str):
        self._attach_timer.stop()
        self._watch_timer.stop()
        self._stop_timer.stop()
        if self._sock.state() != QLocalSocket.LocalSocketState.UnconnectedState:
            self._sock.abort()
        if self._popen is not None:
            self._popen.poll()   # reap if finished
        self._popen = None
        self.connected_since = None
        self._pid = None
        self.replaying = False
        self._expect_end = []
        self._set_state(DISCONNECTED, detail)


def _strip_timestamp(line: str) -> str:
    # "2026-12-01 10:00:00 message" -> "message"
    parts = line.split(" ", 2)
    if len(parts) == 3 and parts[0][:4].isdigit() and ":" in parts[1]:
        return parts[2]
    return line


def _pid_alive(pid: int, require_openvpn: bool = False) -> bool:
    try:
        with open(f"/proc/{pid}/comm") as f:
            comm = f.read().strip()
        with open(f"/proc/{pid}/stat") as f:
            state = f.read().rsplit(")", 1)[-1].split()[0]
    except OSError:
        return False
    if state == "Z":
        return False
    # "lintun-helper" is the helper (comm is cut to 15 characters) before it execs OpenVPN.
    return comm == "openvpn" if require_openvpn else comm in ("openvpn", "pkexec", "lintun-helper")


_RE_TUN = re.compile(r"(?:TUN/TAP|DCO) device (\S+) opened")
_RE_ADDR = re.compile(r"net_addr_v4_add: (\d+\.\d+\.\d+\.\d+/\d+) dev")
_RE_PTP = re.compile(r"net_addr_ptp_v4_add: (\d+\.\d+\.\d+\.\d+) peer (\d+\.\d+\.\d+\.\d+)")
_RE_ROUTE = re.compile(r"net_route_v4_add: (0\.0\.0\.0/[01]|128\.0\.0\.0/1) ")
# Public addresses in each half of the IPv4 space (no packets are sent; "ip route
# get" only asks the kernel). Deliberately not well-known resolvers such as 1.1.1.1,
# which profiles sometimes route around the tunnel.
PROBES = ("62.0.0.1", "151.0.0.1", "45.0.0.1", "185.0.0.1")


def _ip_tool() -> str | None:
    return shutil.which("ip") or next((p for p in ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip")
                                       if os.access(p, os.X_OK)), None)


def route_devices(avoid=()) -> list[str] | None:
    """Devices the kernel uses for internet traffic (IPv4), one per half of the
    address space. ``avoid``: VPN server addresses (routed outside the tunnel).
    None if this cannot be determined (no 'ip', no network)."""
    ip = _ip_tool()
    if not ip:
        return None
    devs = []
    for half in (PROBES[0::2], PROBES[1::2]):
        target = next((t for t in half if t not in avoid), None)
        if not target:
            continue
        try:
            out = subprocess.run([ip, "-o", "route", "get", target], capture_output=True,
                                 text=True, timeout=2).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.search(r"\bdev (\S+)", out)
        if not m:
            return None
        devs.append(m.group(1))
    return devs or None


def device_with_address(addr: str) -> str | None:
    """The interface that has this local IPv4 address (when the log did not say)."""
    ip = _ip_tool()
    if not ip:
        return None
    try:
        out = subprocess.run([ip, "-o", "-4", "addr", "show", "to", addr], capture_output=True,
                             text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"\d+:\s+(\S+?)(?:@\S+)?\s", out)
    return m.group(1) if m else None


def busy_fixed_dev(config_text: str) -> str | None:
    """A fixed 'dev tunN' in the profile that already exists (another VPN uses it)."""
    for name, args, _ in parse_directives(config_text):
        if name == "dev" and args and re.fullmatch(r"tun\d+", args[0]):
            return args[0] if os.path.exists(f"/sys/class/net/{args[0]}") else None
    return None


def format_bytes(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def format_duration(seconds: float) -> str:
    s = int(max(0, seconds))
    h, rem = divmod(s, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def make_connection(profile: Profile, parent=None):
    """The right connection object for a profile: OpenVPN profiles use Connection,
    FortiGate / F5 / IPsec profiles use tunnel.TunnelConnection (same interface)."""
    if getattr(profile, "kind", "openvpn") == "openvpn":
        return Connection(profile, parent)
    from .tunnel import TunnelConnection     # imported lazily: tunnel imports this module
    return TunnelConnection(profile, parent)
