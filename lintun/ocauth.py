"""Sign in to a FortiGate or F5 gateway with ``openconnect --authenticate``.

This runs as the user (no root): openconnect asks for the user name, password,
one-time code or certificate decision on stderr (no newline after a prompt) and
reads one answer line per prompt from stdin. On success it prints on stdout::

    COOKIE='SVPNCOOKIE=…'
    HOST='…'
    CONNECT_URL='https://host[:port]/'
    FINGERPRINT='pin-sha256:…'
    RESOLVE='host:ip'          (or "RESOLVE=" without quotes and newline)

The cookie, pin and URL are then handed to the root helper, which starts the
tunnel with ``--cookie-on-stdin --servercert <pin>``. Everything here is
asynchronous (QProcess); the Qt event loop is never blocked.
"""

from __future__ import annotations

import codecs
import re
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment, QTimer, Signal

from .tunnel import AuthField, AuthForm, CertInfo
from .tunnelcfg import PIN_RE, TunnelConfig, has_ctl, host_for_url

MAX_RETRIES = 1                  # wrong passwords we let the user correct before giving up
PROMPT_STALL_MS = 150            # an unterminated line ending in ":" this long is a prompt
MAX_STDOUT = 64 * 1024
MAX_STDERR_LINE = 16 * 1024

CERT_PROMPT = "Enter 'yes' to accept, 'no' to abort; anything else to view:"
_RE_CERT_HOST = re.compile(r'^Certificate from VPN server "(.*)" failed verification\.$')
_RE_REASON = re.compile(r"^Reason: (.*)$")
_RE_PIN = re.compile(r"^\s*--servercert (pin-sha256:[A-Za-z0-9+/=]+)\s*$")
_RE_PIN_MISMATCH = re.compile(r"None of the \d+ fingerprint\(s\) specified via --servercert "
                              r"match server's certificate: (pin-sha256:[A-Za-z0-9+/=]+)")
_RE_SELECT = re.compile(r"^(.*?)\s*\[([^\]]*)\]:\s*$")
_RE_RESULT = re.compile(r"^(COOKIE|HOST|CONNECT_URL|FINGERPRINT|RESOLVE)=(.*)$")
# Progress lines that are not worth showing in a sign-in dialog.
_NOISE = re.compile(
    r"^(GET|POST) https?://|^Connected to |^SSL negotiation|^Server certificate verify failed|"
    r"^Got HTTP response|^HTTP body|^Attempting to connect|^Connected to HTTPS|^\*\*\*$|"
    r"^[A-Za-z0-9_]+$|^Unexpected \d+ result from server|^Got login realm|^To trust this server|"
    r"^Certificate from VPN server|^Reason: |^\s+--servercert|^Invalid credentials|"
    r"^WARNING: |^fgets |^Failed to |^SSL connection failure")
_SECRET_WORDS = re.compile(r"pass|secret|otp|token|code|pin|challenge|response|credential", re.I)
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
    finished = Signal(object)          # dict (cookie, host, connect_url, fingerprint, resolve) or None if cancelled
    failed = Signal(str, str)          # code ("auth", "cert", "engine"), message
    logLine = Signal(str)

    def __init__(self, profile, cfg: TunnelConfig, username: str = "", password: str = "",
                 parent=None, program: str | None = None):
        super().__init__(parent)
        self.profile = profile
        self.cfg = cfg
        self.username = username
        self.password = password
        self.program = program
        self.servercert = cfg.servercert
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

    # ------------------------------------------------------------------ API
    def start(self):
        if not self.program:
            self._emit_failed("engine", "openconnect is not installed (try: sudo apt install openconnect).")
            return
        cfg = self.cfg
        url = f"https://{host_for_url(cfg.host)}"
        if cfg.port != 443:
            url += f":{cfg.port}"
        # A FortiGate realm is the path of the first request (GET /<realm> redirects
        # to /remote/login?realm=<realm>).
        url += "/" + (cfg.realm if cfg.kind == "fortinet" else "")
        args = ["--protocol=" + ("fortinet" if cfg.kind == "fortinet" else "f5"), "--authenticate"]
        if self.servercert:
            args.append("--servercert=" + self.servercert)
        if self.username:
            args.append("--user=" + self.username)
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
        self._write(answer)

    def answer_cert(self, trust: bool):
        """Answer the last certRequested."""
        if self._done:
            return
        if self._awaiting_restart:
            # The pinned certificate did not match; openconnect has already exited.
            self._awaiting_restart = False
            if trust and self._mismatch_pin:
                self.servercert = self._mismatch_pin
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
        if line.startswith("Invalid credentials"):
            self._rejected = True
        if "SSL connection failure" in line or "Error in the certificate" in line:
            self._cert_failed = True
        if not _NOISE.search(line):
            self._recent = (self._recent + [line.strip()])[-3:]
        if line.strip() != "Failed to complete authentication" and not line.startswith("POST ") \
                and not line.startswith("GET "):
            self._last_error = line.strip()

    # ---------------------------------------------------------------- prompts
    def _prompt(self, text: str):
        self._err = ""
        self._stall.stop()
        if self._done:
            return
        label = text.strip()
        if label.endswith(CERT_PROMPT):
            return self._cert_prompt()
        self.logLine.emit("[auth] " + label)
        message = "\n".join(self._recent)
        self._recent = []
        key = label.rstrip(":").strip().lower()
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
                return self._write(self.password)
            return self._relay(AuthForm(f"Sign in to {self.profile.name}", message,
                                        [AuthField("password", "Password", "password")],
                                        submit="Sign in", remember_username=False), "password")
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
            field = AuthField("choice", m.group(1).strip() or "Choice", "select",
                              options[0] if options else "", options)
            return self._relay(AuthForm(self.profile.name, message, [field], submit="Continue",
                                        remember_username=False), "choice")
        # Anything else: a one-time code, a PIN, a key pass phrase, an F5 challenge ...
        name = label.rstrip(":").strip()
        is_code = key == "code" or "challenge" in key or "otp" in key or "token" in key
        if key == "code":
            name = "Code"
            if "push" in message.lower():
                message += "\nLeave the code empty to approve the sign-in on your phone instead."
        kind = "text" if is_code else ("password" if _SECRET_WORDS.search(key) else "text")
        title = "Two-factor authentication" if is_code else self.profile.name
        form = AuthForm(title, message.strip(), [AuthField("value", name or "Answer", kind)],
                        submit="Continue", remember_username=False)
        self._relay(form, "value")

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

    def _on_finished(self, code: int, status):
        self._stall.stop()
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
            # The certificate changed since the user trusted it: ask again.
            self._awaiting_restart = True
            self.certRequested.emit(CertInfo(
                host=self.cfg.host, sha256="", pin=self._mismatch_pin,
                reason="The server's certificate has changed since you trusted it.", der=None))
            return
        result = parse_result(self._out)
        if code == 0 and status == QProcess.ExitStatus.NormalExit and result.get("cookie"):
            self._done = True
            self.password = ""
            self.finished.emit(result)
            return
        if self._cert_failed:
            self._emit_failed("cert", "The server's certificate was not accepted.")
        elif self._failures or self._rejected:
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
