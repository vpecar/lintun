"""Sign in to a FortiGate, F5 or Cisco AnyConnect gateway with ``openconnect --authenticate``.

This runs as the user (no root): openconnect asks for the user name, password,
group, one-time code, key pass phrase or certificate decision on stderr (no
newline after a prompt) and reads one answer line per prompt from stdin. On
success it prints on stdout::

    COOKIE='SVPNCOOKIE=…'        (Cisco: 'openconnect_strapkey=…; webvpn=…', both secret)
    HOST='…'
    CONNECT_URL='https://host[:port]/'
    FINGERPRINT='pin-sha256:…'
    RESOLVE='host:ip'          (or "RESOLVE=" without quotes and newline)

The cookie, pin and URL are then handed to the root helper, which starts the
tunnel with ``--cookie-on-stdin --servercert <pin>``. Everything here is
asynchronous (QProcess); the Qt event loop is never blocked.

Cisco: a group chosen at the "GROUP: [A|B]:" prompt is reported in the result
as "authgroup" (so it can be saved in the profile). ``--external-browser`` is a
marker program (lintun-ext-browser): a group that signs in with single sign-on
in "external browser" mode then never opens the user's web browser; openconnect
is stopped and the failure code "sso" says to use the single sign-on window.
"""

from __future__ import annotations

import codecs
import re
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment, QTimer, Signal

from . import paths
from .tunnel import AuthField, AuthForm, CertInfo
from .tunnelcfg import OC_PROTOCOLS, PIN_RE, TunnelConfig, has_ctl, host_for_url

MAX_RETRIES = 1                  # wrong passwords (and codes) we let the user correct before giving up
MAX_PASSPHRASE = 3               # tries for a client key pass phrase
MAX_MESSAGE_LINES = 20           # server text kept for the next form (Duo/Okta menus are long)
PROMPT_STALL_MS = 150            # an unterminated line ending in ":" this long is a prompt
MAX_STDOUT = 64 * 1024
MAX_STDERR_LINE = 16 * 1024
MAX_PINS = 4                     # certificates (cluster members) trusted in one sign-in
HOSTSCAN_WAIT_MS = 120_000       # how long the server may keep "waiting" for the HostScan report

CERT_PROMPT = "Enter 'yes' to accept, 'no' to abort; anything else to view:"
_RE_CERT_HOST = re.compile(r'^Certificate from VPN server "(.*)" failed verification\.$')
_RE_REASON = re.compile(r"^Reason: (.*)$")
_RE_PIN = re.compile(r"^\s*--servercert (pin-sha256:[A-Za-z0-9+/=]+)\s*$")
_RE_PIN_MISMATCH = re.compile(r"None of the \d+ fingerprint\(s\) specified via --servercert "
                              r"match server's certificate: (pin-sha256:[A-Za-z0-9+/=]+)")
_RE_SELECT = re.compile(r"^(.*?)\s*\[([^\]]*)\]:\s*$")
_RE_RESULT = re.compile(r"^(COOKIE|HOST|CONNECT_URL|FINGERPRINT|RESOLVE)=(.*)$")
_RE_AUTH_CHOICE = re.compile(r'^Auth choice "(.{0,200})" (not available|matches multiple options)$')
_RE_TLS_HOST = re.compile(r"^SSL negotiation with (\S{1,253})$")
_RE_PASSPHRASE = re.compile(r"^Enter (PEM|PKCS#8|PKCS#12) pass phrase:$|^Enter PIN:$")
# Progress lines that are not worth showing in a sign-in dialog.
_NOISE = re.compile(
    r"^(GET|POST) https?://|^Connected to |^SSL negotiation|^Server certificate verify failed|"
    r"^Got HTTP response|^HTTP body|^Attempting to connect|^Connected to HTTPS|^\*+$|"
    r"^[A-Za-z0-9_]+$|^Unexpected \d+ result from server|^Got login realm|^To trust this server|"
    r"^Certificate from VPN server|^Reason: |^\s+--servercert|^Invalid credentials|"
    r"^WARNING: |^fgets |^Failed to |^SSL connection failure|"
    # Cisco AnyConnect
    r"^XML POST enabled|^Trying to run CSD|^Refreshing |^CSD script|^Login failed|^Auth choice |"
    r"^GROUP: \[|^No SSO handler|^Server requested SSL client certificate|^Using client certificate|"
    r"^lintun-external-browser:|^Error: Server asked us to|^You need to provide a suitable|"
    r"^This facility is disabled by default|^Decrypting (PEM|PKCS)|^3 consecutive empty forms")
_SECRET_WORDS = re.compile(r"pass|secret|otp|token|code|pin|challenge|response|credential", re.I)
# Labels of a second sign-in step (one-time code, Duo/RADIUS challenge, "Second Password").
_SECOND_FACTOR = re.compile(r"second|passcode|token|otp|response|answer|challenge", re.I)
DUO_HINT = "Duo: type push, phone, sms or a passcode."
EXT_BROWSER_MARK = "lintun-external-browser:"
SSO_MESSAGE = "This server signs in with single sign-on. Set Sign-in to “Single sign-on” in the profile."
USER_KEYS = {"username", "user name", "user", "login"}
PASS_KEYS = {"password", "passwd", "credential"}


def parse_result(text: str) -> dict:
    """Parse openconnect's --authenticate stdout (never eval it)."""
    out = {}
    for line in text.splitlines():
        m = _RE_RESULT.match(line.strip("\r"))
        if not m:
            continue
        value = m.group(2)
        if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
            value = value[1:-1]
        out[m.group(1).lower()] = value
    return out


class OcAuth(QObject):
    formRequested = Signal(object)     # AuthForm: answer with answer_form()
    certRequested = Signal(object)     # CertInfo: answer with answer_cert()
    finished = Signal(object)          # dict (cookie, host, connect_url, fingerprint, resolve[, authgroup])
    #                                    or None if cancelled
    failed = Signal(str, str)          # code ("auth", "cert", "engine", "sso", "hostscan"), message
    logLine = Signal(str)

    def __init__(self, profile, cfg: TunnelConfig, username: str = "", password: str = "",
                 parent=None, program: str | None = None, extra_pins=()):
        super().__init__(parent)
        self.profile = profile
        self.cfg = cfg
        self.username = username
        self.password = password
        self.program = program
        # openconnect accepts any of several --servercert pins (for every host it talks to):
        # the profile's own and those of ASA cluster members trusted for this connection.
        self.servercerts = list(dict.fromkeys(
            p for p in [cfg.servercert, *extra_pins] if p and PIN_RE.match(p)))
        self._hostscan_timer = QTimer(self)
        self._hostscan_timer.setSingleShot(True)
        self._hostscan_timer.setInterval(HOSTSCAN_WAIT_MS)
        self._hostscan_timer.timeout.connect(self._on_hostscan_timeout)
        self.authgroup = cfg.authgroup if cfg.kind == "cisco" else ""
        self._proc: QProcess | None = None
        self._stall = QTimer(self)
        self._stall.setSingleShot(True)
        self._stall.setInterval(PROMPT_STALL_MS)
        self._stall.timeout.connect(self._on_stall)
        self._reset()

    def _reset(self):
        self._dec = codecs.getincrementaldecoder("utf-8")("replace")
        self._err = ""
        self._out = ""
        self._recent: list[str] = []      # message lines shown above the next prompt
        self._note = ""                   # error for the next form (e.g. "group does not exist")
        self._cert_lines: dict = {}
        self._pending: AuthForm | None = None
        self._pending_field = ""
        self._user_sent = False
        self._pw_sent = False
        self._failures = 0
        self._rejected = False
        self._mismatch_pin = ""
        self._awaiting_restart = False
        self._cancelled = False
        self._done = False
        self._cert_failed = False
        self._last_error = ""
        self._eof = False                 # openconnect read EOF ("fgets (stdin): …")
        self._terminal: tuple | None = None   # (code, message) of a failure openconnect reports
        self._cert_candidate: tuple | None = None   # client certificate trouble, unless a form follows
        self._hostscan_hint = ""          # the HostScan script failed (openconnect goes on)
        self._tls_host = ""               # server of the last TLS handshake
        self._posts = 0                   # forms submitted ("POST …" lines)
        self._pw_post = -1                # value of _posts when the password was last sent
        self._code_with_pw = False        # the open / last code form came with the password's form
        self._second_pending = False      # the open form is a second sign-in step
        self._second_sent = False         # a code / second password was sent
        self._code_failures = 0
        self._code_error = ""
        self._passphrase_tries = 0
        self._group_chosen = ""           # group picked at the GROUP prompt (Cisco)

    # ------------------------------------------------------------------ API
    def start(self):
        if not self.program:
            self._emit_failed("engine", "openconnect is not installed (try: sudo apt install openconnect).")
            return
        cfg = self.cfg
        proto = OC_PROTOCOLS.get(cfg.kind)
        if proto is None:
            self._emit_failed("engine", f"openconnect cannot sign in to {cfg.label}.")
            return
        url = f"https://{host_for_url(cfg.host)}"
        if cfg.port != 443:
            url += f":{cfg.port}"
        # A FortiGate realm is the path of the first request (GET /<realm> redirects
        # to /remote/login?realm=<realm>); a Cisco group URL path selects the group.
        url += "/" + {"fortinet": cfg.realm, "cisco": cfg.usergroup}.get(cfg.kind, "")
        args = ["--protocol=" + proto, "--authenticate"]
        args += ["--servercert=" + pin for pin in self.servercerts]
        if self.username:
            args.append("--user=" + self.username)
        if cfg.kind == "cisco":
            if self.authgroup:
                args.append("--authgroup=" + self.authgroup)
            if cfg.useragent:
                args.append("--useragent=" + cfg.useragent)
            if cfg.csd:
                wrapper = paths.find_csd_wrapper()
                if not wrapper:
                    self._emit_failed("hostscan", "“Send HostScan report” is on, but openconnect’s "
                                                  "csd-post.sh script was not found. Reinstall the "
                                                  "openconnect package or turn the option off.")
                    return
                args.append("--csd-wrapper=" + wrapper)
            args.append("--external-browser=" + str(paths.ext_browser_program()))
        if cfg.auth == "cert" and cfg.client_cert and cfg.client_key:
            d = Path(self.profile.config).parent
            args += ["--certificate=" + str(d / cfg.client_cert), "--sslkey=" + str(d / cfg.client_key)]
        args.append(url)
        proc = QProcess(self)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("LC_ALL", "C.UTF-8")          # untranslated messages, UTF-8 input/output
        env.remove("LANGUAGE")
        proc.setProcessEnvironment(env)
        proc.readyReadStandardError.connect(self._on_stderr)
        proc.readyReadStandardOutput.connect(self._on_stdout)
        proc.finished.connect(self._on_finished)
        proc.errorOccurred.connect(self._on_error)
        self._proc = proc
        self.logLine.emit("[auth] Signing in: openconnect " + " ".join(args))
        proc.start(self.program, args)

    def answer_form(self, values: dict | None):
        """Answer the last formRequested. None cancels the sign-in."""
        form, self._pending = self._pending, None
        if form is None or self._done:
            return
        if values is None:
            self.logLine.emit("[auth] Sign-in cancelled")
            self._cancel_and_finish()
            return
        values = {k: v for k, v in values.items() if isinstance(v, str)}
        if any(has_ctl(v) for v in values.values()):
            form.error = "Please use only printable characters."
            self._relay(form, self._pending_field)
            return
        # Remember the credentials for prompts that follow (e.g. the password after
        # a re-served user name prompt).
        if "username" in values and self._pending_field != "username":
            self.username = values["username"]
        if "password" in values and self._pending_field != "password":
            self.password = values["password"]
            self._pw_sent = False
        field = self._pending_field
        answer = values.get(field, "")
        if field == "username":
            self.username = answer
            self._user_sent = True
        elif field == "password":
            self.password = answer
            self._pw_sent = True
            self._pw_post = self._posts
        elif field == "choice" and self._is_group(form):
            self._group_chosen = answer
        if self._second_pending:
            self._second_sent = True
        self._second_pending = False
        self._write(answer)

    def answer_cert(self, trust: bool):
        """Answer the last certRequested."""
        if self._done:
            return
        if self._awaiting_restart:
            # The pinned certificate did not match; openconnect has already exited.
            self._awaiting_restart = False
            if trust and self._mismatch_pin:
                self.servercerts.append(self._mismatch_pin)
                self.logLine.emit("[auth] Trying again with the new server certificate")
                self._reset()
                self.start()
            else:
                self._cancel_and_finish()
            return
        if trust:
            self._write("yes")
        else:
            self._cancelled = True
            self._write("no")

    def cancel(self):
        """Stop quietly (no signals)."""
        self._done = True
        self._stall.stop()
        self._hostscan_timer.stop()
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            self._proc.kill()

    def close(self):
        """Stop quietly and delete this object once openconnect has exited (deleting a
        QProcess that still runs would block the event loop until it is gone)."""
        self.cancel()
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            self._proc.finished.connect(self.deleteLater)
        else:
            self.deleteLater()

    # ------------------------------------------------------------- process I/O
    def _write(self, text: str):
        if self._proc is not None and self._proc.state() == QProcess.ProcessState.Running:
            self._proc.write((text + "\n").encode())

    def _on_error(self, err):
        if err == QProcess.ProcessError.FailedToStart and not self._done:
            self._emit_failed("engine", f"Could not start openconnect: {self._proc.errorString()}")

    def _on_stdout(self):
        self._out += bytes(self._proc.readAllStandardOutput()).decode("utf-8", "replace")
        if len(self._out) > MAX_STDOUT:
            self._out = self._out[-MAX_STDOUT:]

    def _on_stderr(self):
        self._err += self._dec.decode(bytes(self._proc.readAllStandardError()))
        while "\n" in self._err:
            line, self._err = self._err.split("\n", 1)
            self._line(line.rstrip("\r"))
        if len(self._err) > MAX_STDERR_LINE:
            self._line(self._err)
            self._err = ""
        self._stall.stop()
        if self._err:
            text = self._err
            if text.rstrip().endswith(CERT_PROMPT) or self._known_prompt(text):
                self._prompt(text)
            elif text.rstrip().endswith(":"):
                self._stall.start()           # probably a prompt; wait for more output

    def _on_stall(self):
        if self._err.rstrip().endswith(":"):
            self._prompt(self._err)

    @staticmethod
    def _known_prompt(text: str) -> bool:
        key = text.strip().rstrip(":").strip().lower()
        return text.endswith(": ") and (key in USER_KEYS or key in PASS_KEYS or key == "code") \
            or (text.endswith(":") and not text.endswith(" :") and key in USER_KEYS | PASS_KEYS)

    def _line(self, line: str):
        if not line.strip():
            return
        self.logLine.emit("[auth] " + line)
        m = _RE_CERT_HOST.match(line)
        if m:
            self._cert_lines = {"host": m.group(1)}
            self._cert_failed = True
            return
        m = _RE_REASON.match(line)
        if m and self._cert_lines:
            self._cert_lines["reason"] = m.group(1)
            return
        m = _RE_PIN.match(line)
        if m and self._cert_lines:
            self._cert_lines["pin"] = m.group(1)
            return
        m = _RE_PIN_MISMATCH.search(line)
        if m:
            self._mismatch_pin = m.group(1)
            return
        m = _RE_TLS_HOST.match(line)
        if m:
            self._tls_host = m.group(1)
        if line.startswith("POST "):
            self._posts += 1
        if line.startswith("Invalid credentials") or line.startswith("Login failed"):
            self._rejected = True
        if "SSL connection failure" in line or "Error in the certificate" in line:
            self._cert_failed = True
        if line.startswith("fgets (stdin):"):
            self._eof = True
        self._cisco_line(line)
        text = line.strip()
        if not _NOISE.search(line) and (not self._recent or self._recent[-1] != text):
            self._recent = (self._recent + [text])[-MAX_MESSAGE_LINES:]
        if text != "Failed to complete authentication" and not line.startswith("POST ") \
                and not line.startswith("GET ") and not line.startswith("fgets "):
            self._last_error = text

    def _cisco_line(self, line: str):
        """Lines of openconnect --protocol=anyconnect that decide how the sign-in ends."""
        if line.startswith(EXT_BROWSER_MARK) or line.startswith("No SSO handler") or \
                line.startswith("Failed to listen on local port 29786"):
            # External browser mode: openconnect now waits for the browser forever (or
            # could not even listen for it: the port is taken by another program).
            self._terminal = ("sso", SSO_MESSAGE)
            if line.startswith(EXT_BROWSER_MARK) and self._proc is not None:
                self._proc.kill()
        elif line.startswith("Error: Server asked us to"):
            # Only printed without --csd-wrapper, i.e. with "Send HostScan report" off.
            self._terminal = ("hostscan", "This server requires a HostScan (posture) report. Turn on "
                                          "“Send HostScan report” in the profile settings.")
        elif self.cfg.csd and re.match(r"CSD script '.*' (returned non-zero status|exited abnormally)",
                                       line):
            # openconnect goes on; this explains a failure that follows.
            self._hostscan_hint = "The HostScan report could not be sent." + self._port_note()
        elif self.cfg.csd and line.startswith("Refreshing ") and not self._hostscan_timer.isActive():
            self._hostscan_timer.start()     # openconnect polls the wait page without a limit
        elif line.startswith("Server requested SSL client certificate after one was provided"):
            # openconnect tells the server and goes on: a sign-in form may still follow.
            self._cert_candidate = ("cert", "The server rejected the client certificate.")
        elif line.startswith("Server requested SSL client certificate; none was configured"):
            self._cert_candidate = ("cert", "This server requires a client certificate.")
        elif line.startswith("3 consecutive empty forms"):
            self._terminal = ("engine", "The server sent a sign-in form Lintun cannot fill in.")
        else:
            m = _RE_AUTH_CHOICE.match(line)
            if m:
                self._group_chosen = ""
                self._note = (f"The group “{m.group(1)}” does not exist on this server."
                              if m.group(2) == "not available" else
                              f"“{m.group(1)}” matches more than one group. Choose one.")

    # ---------------------------------------------------------------- prompts
    def _prompt(self, text: str):
        self._err = ""
        self._stall.stop()
        if self._done:
            return
        label = text.strip()
        if label.endswith(CERT_PROMPT):
            return self._cert_prompt()
        self._cert_candidate = None          # the server went on without a client certificate
        self._hostscan_timer.stop()
        self.logLine.emit("[auth] " + label)
        message = "\n".join(self._recent)
        self._recent = []
        note, self._note = self._note, ""
        self._second_pending = False
        key = label.rstrip(":").strip().lower()
        if _RE_PASSPHRASE.match(label):
            return self._passphrase_prompt(message)
        if self._rejected and self._second_sent and (key in PASS_KEYS or key in USER_KEYS) \
                and self._code_with_pw:
            # The password and the code went in one form ("Second Password"): "Login
            # failed" does not say which of them was wrong. Never send the password again
            # on our own (lockout); ask for it, the code form follows.
            self._rejected = self._second_sent = False
            self._failures += 1
            if self._failures > MAX_RETRIES:
                return self._fail_code()
            error = "The server did not accept the password or the code. Try again."
            self._pw_sent = False
            if key in USER_KEYS and self.username:
                self._user_sent = True
                self._note = error                # shown on the password form that follows
                self.password = ""
                return self._write(self.username)
            fields = [AuthField("password", "Password", "password")]
            if key in USER_KEYS:
                fields.insert(0, AuthField("username", "User name", "text", self.username))
            return self._relay(AuthForm(f"Sign in to {self.profile.name}", message, fields,
                                        submit="Sign in", error=error, remember_username=False),
                               "username" if key in USER_KEYS else "password")
        if self._rejected and self._second_sent and (key in PASS_KEYS or key in USER_KEYS):
            # The code (or challenge answer) of a later step was refused: the server starts
            # over with the first form, whose password it accepted before. Send the answers
            # again and ask for a new code.
            self._rejected = self._second_sent = False
            self._code_failures += 1
            if self._code_failures > MAX_RETRIES:
                return self._fail_code()
            self._code_error = "The server did not accept the code. Try again."
            if key in PASS_KEYS and self.password:
                self._pw_sent = True
                self._pw_post = self._posts
                return self._write(self.password)
            if key in USER_KEYS and self.username:
                self._user_sent = True
                self._pw_sent = False             # the password prompt follows: send it again
                return self._write(self.username)
        if key in PASS_KEYS:
            if self._pw_sent or self._rejected:
                self._failures += 1
                self._rejected = False
                if self._failures > MAX_RETRIES:
                    return self._fail_auth()
                form = AuthForm(
                    title=f"Sign in to {self.profile.name}", message=message,
                    fields=[AuthField("password", "Password", "password")], submit="Sign in",
                    error="The server did not accept the user name or password. Try again.",
                    remember_username=False)
                self._pw_sent = False
                return self._relay(form, "password")
            if self.password:
                self._pw_sent = True
                self._pw_post = self._posts
                return self._write(self.password)
            return self._relay(AuthForm(f"Sign in to {self.profile.name}", message,
                                        [AuthField("password", "Password", "password")],
                                        submit="Sign in", error=note, remember_username=False),
                               "password")
        if key in USER_KEYS:
            if self._user_sent:
                # The login form came back: the previous attempt failed.
                self._failures += 1
                self._rejected = False
                if self._failures > MAX_RETRIES:
                    return self._fail_auth()
                form = AuthForm(
                    title=f"Sign in to {self.profile.name}", message=message,
                    fields=[AuthField("username", "User name", "text", self.username),
                            AuthField("password", "Password", "password")],
                    submit="Sign in",
                    error="The server did not accept the user name or password. Try again.",
                    remember_username=False)
                return self._relay(form, "username")
            if self.username:
                self._user_sent = True
                return self._write(self.username)
            return self._relay(AuthForm(f"Sign in to {self.profile.name}", message,
                                        [AuthField("username", "User name", "text"),
                                         AuthField("password", "Password", "password")],
                                        submit="Sign in", remember_username=False), "username")
        m = _RE_SELECT.match(label)
        if m:
            options = [o for o in m.group(2).split("|") if o]
            name = m.group(1).strip().rstrip(":").strip()
            if name.upper() == "GROUP":
                name = "Group"
                lines = [l for l in message.splitlines() if not l.startswith("Please enter your username")]
                message = "\n".join(lines + ["Choose your group."])
            field = AuthField("choice", name or "Choice", "select",
                              options[0] if options else "", options)
            return self._relay(AuthForm(self.profile.name, message, [field], submit="Continue",
                                        error=note, remember_username=False), "choice")
        # Anything else: a one-time code, a second password, a challenge answer, a PIN ...
        name = label.rstrip(":").strip()
        is_code = key == "code" or bool(_SECOND_FACTOR.search(key))
        if key == "code":
            name = "Code"
            if "push" in message.lower():
                message += "\nLeave the code empty to approve the sign-in on your phone instead."
        elif is_code and (key == "second password" or re.search(r"\bpush\b|duo", message, re.I)):
            message = (message + "\n" + DUO_HINT).strip()
        if is_code:
            kind = "password" if key == "second password" else "text"
        else:
            kind = "password" if _SECRET_WORDS.search(key) else "text"
        title = "Two-factor authentication" if is_code else self.profile.name
        error, self._code_error = (self._code_error, "") if is_code else ("", self._code_error)
        form = AuthForm(title, message.strip(), [AuthField("value", name or "Answer", kind)],
                        submit="Continue", error=error or note, remember_username=False)
        self._second_pending = is_code
        if is_code:
            # Same form as the password: it was sent and no form was submitted since.
            self._code_with_pw = self._pw_sent and self._pw_post == self._posts
        self._relay(form, "value")

    def _passphrase_prompt(self, message: str):
        """The client key is encrypted: openconnect asks for its pass phrase (again after
        a wrong one, forever, so the tries are capped here)."""
        self._passphrase_tries += 1
        if self._passphrase_tries > MAX_PASSPHRASE:
            self._emit_failed("cert", "The pass phrase of the client certificate's key was not accepted.")
            if self._proc is not None:
                self._proc.kill()
            return
        error = "" if self._passphrase_tries == 1 else "The pass phrase was not accepted. Try again."
        form = AuthForm(f"Sign in to {self.profile.name}", message,
                        [AuthField("value", "Certificate pass phrase", "password")],
                        submit="Continue", error=error, remember_username=False)
        self._relay(form, "value")

    @staticmethod
    def _is_group(form: AuthForm) -> bool:
        return bool(form.fields) and form.fields[0].kind == "select" and form.fields[0].label == "Group"

    def _relay(self, form: AuthForm, field: str):
        self._pending = form
        self._pending_field = field
        self.formRequested.emit(form)

    def _cert_prompt(self):
        info = CertInfo(host=self._cert_lines.get("host") or self.cfg.host, sha256="",
                        pin=self._cert_lines.get("pin", ""),
                        reason=_reason_text(self._cert_lines.get("reason", "")), der=None)
        self._cert_lines = {}
        self._cert_failed = False
        if not PIN_RE.match(info.pin):
            self.logLine.emit("[auth] The server certificate pin could not be read")
            self._cancelled = True
            self._write("no")
            return
        self.certRequested.emit(info)

    # ------------------------------------------------------------------ end
    def _fail_auth(self):
        self._emit_failed("auth", "The user name or password was not accepted by the server.")
        if self._proc is not None:
            self._proc.kill()

    def _fail_code(self):
        self._emit_failed("auth", "The server did not accept the code (or the password).")
        if self._proc is not None:
            self._proc.kill()

    def _cancel_and_finish(self):
        self._cancelled = True
        self._done = True
        if self._proc is not None and self._proc.state() != QProcess.ProcessState.NotRunning:
            self._proc.kill()
        self.finished.emit(None)

    def _emit_failed(self, code: str, message: str):
        if self._done:
            return
        self._done = True
        self.failed.emit(code, message)

    def _port_note(self) -> str:
        return (" openconnect's csd-post.sh sends the report to port 443 only, but this gateway "
                f"uses port {self.cfg.port}." if self.cfg.port != 443 else "")

    def _on_hostscan_timeout(self):
        if self._done:
            return
        self._emit_failed("hostscan", "The server is still waiting for the HostScan report; it "
                                      "was probably not accepted." + self._port_note())
        if self._proc is not None:
            self._proc.kill()

    def _on_finished(self, code: int, status):
        self._stall.stop()
        self._hostscan_timer.stop()
        if self._proc is not None:
            self._on_stdout()
            rest = self._err + self._dec.decode(b"", final=True)
            self._err = ""
            if rest.strip():
                self._line(rest)
        if self._done:
            return
        if self._cancelled:
            self._done = True
            self.finished.emit(None)
            return
        if self._mismatch_pin and PIN_RE.match(self._mismatch_pin):
            if self._mismatch_pin in self.servercerts or len(self.servercerts) >= MAX_PINS:
                self._emit_failed("cert", "The server's certificate was not accepted.")
                return
            # A certificate that is not trusted (yet): the server's own changed, or an
            # ASA cluster sent the sign-in on to a member with another certificate.
            host = self._tls_host or self.cfg.host
            other = host.strip("[]").lower() != self.cfg.host.strip("[]").lower()
            self._awaiting_restart = True
            self.certRequested.emit(CertInfo(
                host=host, sha256="", pin=self._mismatch_pin,
                reason=("The gateway sent the sign-in on to this server, whose certificate you "
                        "have not trusted yet." if other else
                        "The server's certificate has changed since you trusted it."), der=None))
            return
        result = parse_result(self._out)
        if code == 0 and status == QProcess.ExitStatus.NormalExit and result.get("cookie"):
            self._done = True
            self.password = ""
            if self._group_chosen:
                result["authgroup"] = self._group_chosen
            self.finished.emit(result)
            return
        if self._terminal is not None:
            self._emit_failed(*self._terminal)
        elif self._cert_candidate is not None:
            self._emit_failed(*self._cert_candidate)
        elif self._hostscan_hint:
            self._emit_failed("hostscan", self._hostscan_hint)
        elif self._cert_failed:
            self._emit_failed("cert", "The server's certificate was not accepted.")
        elif (self._failures or self._rejected) and not self._eof:
            self._emit_failed("auth", "The user name or password was not accepted by the server.")
        else:
            detail = self._last_error or f"openconnect exited with code {code}"
            self._emit_failed("engine", f"Sign-in failed: {detail}")


def _reason_text(reason: str) -> str:
    plain = {
        "signer not found": "The certificate is not signed by an authority your system trusts "
                            "(for example a self-signed certificate).",
        "certificate expired": "The certificate has expired.",
        "certificate does not match hostname": "The certificate belongs to a different server name.",
        "certificate not yet activated": "The certificate is not valid yet.",
    }
    return plain.get(reason, reason or "The certificate could not be verified.")
