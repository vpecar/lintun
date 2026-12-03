"""Cisco AnyConnect sign-in with "openconnect --authenticate" (lintun/ocauth.py):
against tests/fakebin/openconnect (its anyconnect sign-in mode) and against the
REAL /usr/sbin/openconnect talking to the local fake ASA (tests/fakeasa.py,
127.0.0.1 only; skipped when openconnect is not installed). No root, no network."""
import json, os, shutil, sys, tempfile, time, types, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QEventLoop, QProcess, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402
from lintun import ocauth, paths  # noqa: E402
from lintun.ocauth import DUO_HINT, SSO_MESSAGE, OcAuth  # noqa: E402
from lintun.tunnelcfg import TunnelConfig, cisco_cookie  # noqa: E402

FAKE_OC = str(ROOT / "tests" / "fakebin" / "openconnect")
REAL_OC = "/usr/sbin/openconnect"
EXT_PROG = ROOT / "lintun" / "sso" / "lintun-ext-browser"
PIN = "pin-sha256:EMh/uvg71yjm3mA43QMGXUxBEs79g7eSG1VVztM6fLs="
STRAP_FAKE = "GV9weJM8Acao1Ou8ufeIZuJn1K"            # start of the fake's strap key
TOKEN_FAKE = "835278264@921600@1221512527"           # start of the fake's session token
# A QApplication (not QCoreApplication): other test modules of the same run need widgets.
app = QApplication.instance() or QApplication([])


def wait_for(pred, timeout=10.0):
    loop = QEventLoop()
    t = QTimer()
    t.setInterval(20)
    t.timeout.connect(lambda: pred() and loop.quit())
    t.start()
    QTimer.singleShot(int(timeout * 1000), loop.quit)
    loop.exec()
    t.stop()
    return pred()


class Run:
    """One OcAuth run; `answers` answer the forms in order (a dict, None = cancel, or a
    function of the form)."""

    def __init__(self, cfg, program, username="", password="", answers=(), directory=None):
        self._own_dir = None if directory else tempfile.mkdtemp(prefix="lintun-ocauth-")
        directory = directory or self._own_dir
        self.profile = types.SimpleNamespace(name="Office", config=str(Path(directory) / "tunnel.json"))
        self.auth = OcAuth(self.profile, cfg, username=username, password=password, program=program)
        self.answers = list(answers)
        self.forms, self.certs, self.log = [], [], []
        self.result = self.failure = None
        self.ended = False
        self.auth.formRequested.connect(self._form)
        self.auth.certRequested.connect(self.certs.append)
        self.auth.logLine.connect(self.log.append)
        self.auth.finished.connect(self._finished)
        self.auth.failed.connect(self._failed)

    def _form(self, form):
        self.forms.append(form)
        if not self.answers:
            return
        a = self.answers.pop(0)
        a = a(form) if callable(a) else a
        QTimer.singleShot(0, lambda: self.auth.answer_form(a))

    def _finished(self, r):
        self.result, self.ended = r, True

    def _failed(self, code, msg):
        self.failure, self.ended = (code, msg), True

    def go(self, timeout=20.0):
        t0 = time.monotonic()
        self.auth.start()
        wait_for(lambda: self.ended, timeout)
        self.elapsed = time.monotonic() - t0
        proc = self.auth._proc
        if proc is not None and proc.state() != QProcess.ProcessState.NotRunning:
            proc.kill()
            proc.waitForFinished(3000)
        if self._own_dir:
            shutil.rmtree(self._own_dir, ignore_errors=True)
        return self


def cisco(**kw):
    kw.setdefault("host", "vpn.example.com")
    kw.setdefault("mode", "full")
    return TunnelConfig(kind="cisco", **kw)


class _Env(unittest.TestCase):
    KNOBS = ("FAKE_OC_GROUPS", "FAKE_OC_2FA", "FAKE_OC_SSO", "FAKE_OC_SSO_GROUP", "FAKE_OC_CLIENTCERT",
             "FAKE_OC_AAA", "FAKE_OC_KEYPASS", "FAKE_OC_CSD", "FAKE_OC_DENY", "FAKE_OC_NOSTRAP",
             "FAKE_OC_REDIRECT", "FAKE_OC_PUSH_DELAY", "FAKE_OC_PASSWORD", "FAKE_OC_CERT", "FAKE_ARGV_FILE",
             "FAKE_OC_NORESOLVE", "FAKE_OC_KEYFMT", "FAKE_OC_REFRESH")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lintun-cauth-")
        self.saved_csd = paths.find_csd_wrapper
        for k in self.KNOBS:
            os.environ.pop(k, None)

    def tearDown(self):
        paths.find_csd_wrapper = self.saved_csd
        for k in self.KNOBS:
            os.environ.pop(k, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def env(self, **kw):
        os.environ.update(kw)

    def no_secrets(self, run, *secrets):
        text = "\n".join(run.log)
        for s in secrets:
            self.assertNotIn(s, text)


# ======================================================================== fake openconnect
class FakeOpenconnectTest(_Env):
    def test_password_argv_and_result(self):
        argv = Path(self.tmp) / "argv.json"
        self.env(FAKE_ARGV_FILE=str(argv))
        cfg = cisco(port=8443, usergroup="employees", authgroup="Employees", useragent="AnyConnect Linux 4.10")
        self.env(FAKE_OC_GROUPS="Employees|Contractors")
        r = Run(cfg, FAKE_OC, "alice", "secret").go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual(r.forms, [])                         # the group came from the profile
        self.assertTrue(r.result["cookie"].startswith("openconnect_strapkey=" + STRAP_FAKE))
        self.assertEqual(cisco_cookie(r.result["cookie"]), r.result["cookie"])
        self.assertEqual((r.result["connect_url"], r.result["fingerprint"]), ("https://vpn.example.com:8443/", PIN))
        self.assertNotIn("authgroup", r.result)              # nothing chosen interactively
        a = json.loads(argv.read_text())["argv"][1:]
        self.assertEqual(a[:2], ["--protocol=anyconnect", "--authenticate"])
        for x in ("--user=alice", "--authgroup=Employees", "--useragent=AnyConnect Linux 4.10",
                  "--external-browser=" + str(EXT_PROG)):
            self.assertIn(x, a)
        self.assertEqual(a[-1], "https://vpn.example.com:8443/employees")
        self.assertFalse(any("csd" in x for x in a))
        self.assertNotIn("secret", " ".join(a))
        self.assertTrue(os.path.isabs(str(EXT_PROG)) and os.access(EXT_PROG, os.X_OK))
        self.no_secrets(r, "secret", STRAP_FAKE, TOKEN_FAKE)

    def test_group_chosen_at_the_prompt_is_reported(self):
        self.env(FAKE_OC_GROUPS="Employees|Contractors")
        r = Run(cisco(), FAKE_OC, "alice", "secret", answers=[{"choice": "Contractors"}]).go()
        self.assertIsNone(r.failure, r.log)
        f = r.forms[0]
        self.assertEqual((f.fields[0].kind, f.fields[0].label, f.fields[0].options),
                         ("select", "Group", ["Employees", "Contractors"]))
        self.assertEqual(f.message, "Choose your group.")
        self.assertEqual(r.result["authgroup"], "Contractors")

    def test_configured_group_missing(self):
        self.env(FAKE_OC_GROUPS="Employees|Contractors")
        r = Run(cisco(authgroup="Staff"), FAKE_OC, "alice", "secret", answers=[{"choice": "Employees"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual(r.forms[0].error, "The group “Staff” does not exist on this server.")
        self.assertEqual(r.result["authgroup"], "Employees")

    def test_username_asked_when_not_given(self):
        r = Run(cisco(), FAKE_OC, answers=[{"username": "alice", "password": "secret"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual([f.name for f in r.forms[0].fields], ["username", "password"])
        self.assertIn("Please enter your username and password.", r.forms[0].message)

    def test_wrong_password_retry_and_give_up(self):
        r = Run(cisco(), FAKE_OC, "alice", "bad", answers=[{"password": "secret"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertIn("did not accept", r.forms[0].error)
        self.assertEqual(r.forms[0].fields[0].kind, "password")
        r = Run(cisco(), FAKE_OC, "alice", "bad", answers=[{"password": "worse"}]).go()
        self.assertEqual(r.failure[0], "auth")
        self.no_secrets(r, "bad", "worse")

    def test_second_password_duo_push(self):
        self.env(FAKE_OC_2FA="second", FAKE_OC_PUSH_DELAY="0.5")
        r = Run(cisco(), FAKE_OC, "alice", "secret", answers=[{"value": "push"}]).go()
        self.assertIsNone(r.failure, r.log)
        f = r.forms[0]
        self.assertEqual((f.title, f.fields[0].label, f.fields[0].kind),
                         ("Two-factor authentication", "Second Password", "password"))
        self.assertIn(DUO_HINT, f.message)
        self.assertEqual(f.error, "")
        self.assertIn("webvpn=" + TOKEN_FAKE, r.result["cookie"])

    def test_second_password_wrong_password_is_asked_again(self):
        """Review F10/F21: Password and Second Password go in one form, so "Login failed"
        does not say which was wrong: the password is asked again (never resent on its
        own), then the code."""
        self.env(FAKE_OC_2FA="second")
        r = Run(cisco(), FAKE_OC, "alice", "bad",
                answers=[{"value": "push"}, {"password": "secret"}, {"value": "push"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual([(f.fields[0].label, f.error) for f in r.forms],
                         [("Second Password", ""),
                          ("Password", "The server did not accept the password or the code. Try again."),
                          ("Second Password", "")])
        # Wrong again: give up, with the password sent only as often as the user typed it.
        r = Run(cisco(), FAKE_OC, "alice", "bad",
                answers=[{"value": "push"}, {"password": "worse"}, {"value": "push"}]).go()
        self.assertEqual(r.failure, ("auth", "The server did not accept the code (or the password)."))
        self.assertEqual(len(r.forms), 3)

    def test_hostscan_script_failure_and_endless_wait(self):
        """Review F13: with "Send HostScan report" on, a failing csd-post.sh and a wait page
        that never ends are explained (and the wait is limited)."""
        paths.find_csd_wrapper = lambda: "/bin/true"
        self.env(FAKE_OC_CSD="fail")
        r = Run(cisco(csd=True, port=8443), FAKE_OC, "alice", "secret").go()
        self.assertEqual(r.failure[0], "hostscan")
        self.assertIn("could not be sent", r.failure[1])
        self.assertIn("port 8443", r.failure[1])
        self.env(FAKE_OC_CSD="wait")
        saved = ocauth.HOSTSCAN_WAIT_MS
        ocauth.HOSTSCAN_WAIT_MS = 500
        try:
            r = Run(cisco(csd=True), FAKE_OC, "alice", "secret").go(timeout=10)
        finally:
            ocauth.HOSTSCAN_WAIT_MS = saved
        self.assertEqual(r.failure[0], "hostscan")
        self.assertIn("still waiting", r.failure[1])
        self.assertLess(r.elapsed, 5)

    def test_encrypted_pkcs8_key(self):
        """Review F25: the fake now prints 9.12's PKCS#8 texts (the usual key format)."""
        d = Path(self.tmp)
        for n in ("client-cert.pem", "client-key.pem"):
            (d / n).write_text("x")
        self.env(FAKE_OC_CLIENTCERT="required", FAKE_OC_KEYPASS="kp")
        cfg = cisco(auth="cert", client_cert="client-cert.pem", client_key="client-key.pem")
        r = Run(cfg, FAKE_OC, directory=str(d), answers=[{"value": "no"}, {"value": "kp"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertIn("[auth] Failed to decrypt PKCS#8 certificate file", r.log)
        self.assertEqual(r.forms[1].error, "The pass phrase was not accepted. Try again.")

    def test_challenge_wrong_code_asked_again(self):
        self.env(FAKE_OC_2FA="challenge")
        r = Run(cisco(), FAKE_OC, "alice", "secret", answers=[{"value": "999"}, {"value": "123456"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual(len(r.forms), 2)
        f = r.forms[0]
        self.assertEqual((f.title, f.fields[0].label, f.fields[0].kind),
                         ("Two-factor authentication", "Response", "text"))
        for line in ("Please select your second authentication method [num]:", "1 - Push",
                     "3 - SMS passcodes", "Enter '0' to abort.", DUO_HINT):
            self.assertIn(line, f.message)
        self.assertIn("did not accept the code", r.forms[1].error)
        self.assertTrue(r.result["cookie"])

    def test_challenge_wrong_code_twice_fails(self):
        self.env(FAKE_OC_2FA="challenge")
        r = Run(cisco(), FAKE_OC, "alice", "secret", answers=[{"value": "1"}, {"value": "2"}]).go()
        self.assertEqual(r.failure[0], "auth")
        self.assertIn("code", r.failure[1])
        self.assertEqual(len(r.forms), 2)

    def test_sso_group_embedded_and_external(self):
        self.env(FAKE_OC_GROUPS="PW|SAML", FAKE_OC_SSO="embedded", FAKE_OC_SSO_GROUP="SAML")
        r = Run(cisco(authgroup="SAML"), FAKE_OC, "alice", "secret").go()
        self.assertEqual(r.failure, ("sso", SSO_MESSAGE))
        self.env(FAKE_OC_SSO="external")
        r = Run(cisco(authgroup="SAML"), FAKE_OC, "alice", "secret").go(timeout=10)
        self.assertEqual(r.failure, ("sso", SSO_MESSAGE))
        self.assertLess(r.elapsed, 8)                        # killed, not waiting for a browser
        self.assertIn("[auth] lintun-external-browser: requested", r.log)
        self.assertFalse(any("+CSCOE+" in l for l in r.log))   # the marker never prints the URL

    def test_hostscan(self):
        self.env(FAKE_OC_CSD="1")
        r = Run(cisco(), FAKE_OC, "alice", "secret").go()
        self.assertEqual(r.failure[0], "hostscan")
        self.assertIn("Turn on “Send HostScan report”", r.failure[1])
        paths.find_csd_wrapper = lambda: None
        r = Run(cisco(csd=True), FAKE_OC, "alice", "secret").go()
        self.assertEqual(r.failure[0], "hostscan")
        self.assertIn("csd-post.sh", r.failure[1])
        paths.find_csd_wrapper = lambda: "/bin/true"
        argv = Path(self.tmp) / "argv.json"
        self.env(FAKE_ARGV_FILE=str(argv))
        r = Run(cisco(csd=True), FAKE_OC, "alice", "secret").go()
        self.assertIsNone(r.failure, r.log)
        self.assertIn("--csd-wrapper=/bin/true", json.loads(argv.read_text())["argv"])

    def test_client_certificate(self):
        d = Path(self.tmp)
        cert = dict(auth="cert", client_cert="client-cert.pem", client_key="client-key.pem")
        self.env(FAKE_OC_CLIENTCERT="required")
        r = Run(cisco(), FAKE_OC, "alice", "secret").go()     # password profile: no certificate
        self.assertEqual(r.failure, ("cert", "This server requires a client certificate."))
        argv = d / "argv.json"
        self.env(FAKE_ARGV_FILE=str(argv))
        r = Run(cisco(**cert), FAKE_OC, directory=d).go()
        self.assertIsNone(r.failure, r.log)
        a = json.loads(argv.read_text())["argv"]
        self.assertIn(f"--certificate={d / 'client-cert.pem'}", a)
        self.assertIn(f"--sslkey={d / 'client-key.pem'}", a)
        self.env(FAKE_OC_CLIENTCERT="rejected")
        r = Run(cisco(**cert), FAKE_OC, directory=d).go()
        self.assertEqual(r.failure, ("cert", "The server rejected the client certificate."))

    def test_certificate_with_password_and_key_pass_phrase(self):
        self.env(FAKE_OC_CLIENTCERT="required", FAKE_OC_AAA="1", FAKE_OC_KEYPASS="kp")
        cfg = cisco(auth="cert", client_cert="client-cert.pem", client_key="client-key.pem")
        r = Run(cfg, FAKE_OC, answers=[{"value": "nope"}, {"value": "kp"},
                                       {"username": "alice", "password": "secret"}]).go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual([f.fields[0].label for f in r.forms],
                         ["Certificate pass phrase", "Certificate pass phrase", "User name"])
        self.assertEqual(r.forms[0].fields[0].kind, "password")
        self.assertEqual(r.forms[0].error, "")
        self.assertIn("pass phrase was not accepted", r.forms[1].error)
        r = Run(cfg, FAKE_OC, answers=[{"value": "a"}, {"value": "b"}, {"value": "c"}]).go()
        self.assertEqual(r.failure[0], "cert")
        self.assertEqual(len(r.forms), 3)
        self.no_secrets(r, '"a"', "kp")

    def test_error_only_answer_and_cancel(self):
        self.env(FAKE_OC_DENY="Login denied by policy.")
        r = Run(cisco(), FAKE_OC, "alice", "secret").go()
        self.assertEqual(r.failure, ("engine", "Sign-in failed: Login denied by policy."))
        os.environ.pop("FAKE_OC_DENY")
        self.env(FAKE_OC_GROUPS="A|B")
        r = Run(cisco(), FAKE_OC, "alice", "secret", answers=[None]).go()
        self.assertIsNone(r.failure)
        self.assertTrue(r.ended and r.result is None)

    def test_cluster_redirect_and_bare_token(self):
        self.env(FAKE_OC_REDIRECT="vpn2.example.com:8443", FAKE_OC_NOSTRAP="1")
        r = Run(cisco(), FAKE_OC, "alice", "secret").go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual(r.result["connect_url"], "https://vpn2.example.com:8443/")
        self.assertEqual(r.result["resolve"], "vpn2.example.com:203.0.113.10")
        self.assertEqual(cisco_cookie(r.result["cookie"]), "webvpn=" + r.result["cookie"])

    def test_untrusted_certificate_prompt(self):
        self.env(FAKE_OC_CERT="untrusted")
        r = Run(cisco(), FAKE_OC, "alice", "secret")
        r.auth.certRequested.connect(lambda info: QTimer.singleShot(0, lambda: r.auth.answer_cert(True)))
        r.go()
        self.assertIsNone(r.failure, r.log)
        self.assertEqual(r.certs[0].pin, PIN)


class LineRulesTest(_Env):
    """Decisions taken from single openconnect lines (no process)."""

    def auth(self, cfg=None):
        a = OcAuth(types.SimpleNamespace(name="P", config="/nonexistent/tunnel.json"), cfg or cisco(),
                   program="/bin/false")
        out = {}
        a.failed.connect(lambda c, m: out.setdefault("failed", (c, m)))
        a.finished.connect(lambda r: out.setdefault("finished", r))
        return a, out

    def test_eof_is_not_a_credential_failure(self):
        a, out = self.auth()
        for line in ("Login failed.", "Please enter your username and password.",
                     "fgets (stdin): Resource temporarily unavailable"):
            a._line(line)
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"][0], "engine")
        a, out = self.auth(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        a._line("Invalid credentials; try again.")
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"][0], "auth")

    def test_optional_client_certificate_then_form(self):
        """Review F12: openconnect goes on after "none was configured"; a later failure is
        reported as what it is."""
        a, out = self.auth()
        a._line("Server requested SSL client certificate; none was configured")
        a._line("XML POST enabled")
        a._prompt("Password:")
        a._line("Your account has expired.")
        a._line("Failed to complete authentication")
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"], ("engine", "Sign-in failed: Your account has expired."))
        a, out = self.auth()
        a._line("Server requested SSL client certificate; none was configured")
        a._line("Failed to complete authentication")
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"], ("cert", "This server requires a client certificate."))

    def test_terminal_lines(self):
        cases = {
            "No SSO handler": ("sso", SSO_MESSAGE),
            "Error: Server asked us to run CSD hostscan.": ("hostscan", None),
            "Server requested SSL client certificate after one was provided": (
                "cert", "The server rejected the client certificate."),
            "3 consecutive empty forms, aborting loop": (
                "engine", "The server sent a sign-in form Lintun cannot fill in."),
        }
        for line, (code, msg) in cases.items():
            a, out = self.auth()
            a._line(line)
            a._line("Failed to complete authentication")
            a._on_finished(1, QProcess.ExitStatus.NormalExit)
            self.assertEqual(out["failed"][0], code, line)
            if msg:
                self.assertEqual(out["failed"][1], msg)
        # With "Send HostScan report" on (a --csd-wrapper), openconnect never prints that
        # line; a failing script is remembered and explains a failure that follows.
        a, out = self.auth(cisco(csd=True, port=8443))
        a._line("CSD script '/usr/libexec/openconnect/csd-post.sh' returned non-zero status: 1")
        a._line("Failed to complete authentication")
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"][0], "hostscan")
        self.assertIn("could not be sent", out["failed"][1])
        self.assertIn("port 8443", out["failed"][1])
        # Busy external-browser port: still the single sign-on case.
        a, out = self.auth()
        a._line("Failed to listen on local port 29786: Address already in use")
        a._line("Failed to complete authentication")
        a._on_finished(1, QProcess.ExitStatus.NormalExit)
        self.assertEqual(out["failed"], ("sso", SSO_MESSAGE))

    def test_message_keeps_long_menus_and_drops_noise(self):
        a, _ = self.auth()
        lines = ["XML POST enabled", "Please enter your username and password.",
                 "Please enter your username and password."] + [f"{i} - option" for i in range(25)]
        for l in lines:
            a._line(l)
        self.assertEqual(len(a._recent), ocauth.MAX_MESSAGE_LINES)
        self.assertEqual(a._recent[-1], "24 - option")
        a, _ = self.auth()
        for l in ("XML POST enabled", "Please enter your username and password.",
                  "Please enter your username and password.", "Login failed."):
            a._line(l)
        self.assertEqual(a._recent, ["Please enter your username and password."])
        self.assertTrue(a._rejected)


# ======================================================================== real openconnect
@unittest.skipUnless(os.access(REAL_OC, os.X_OK), "openconnect is not installed")
class RealOpenconnectTest(_Env):
    """ocauth drives the installed openconnect 9.12 against the local fake ASA."""

    PW = {"value": "pw_tg", "label": "PW", "auth": "password"}
    SAML = {"value": "saml_tg", "label": "SAML", "auth": "saml"}

    def setUp(self):
        super().setUp()
        from fakeasa import FakeASA, make_client_ca
        self.FakeASA, self.make_client_ca = FakeASA, make_client_ca
        self.asas = []

    def tearDown(self):
        for a in self.asas:
            a.stop()
        super().tearDown()

    def asa(self, **kw):
        a = self.FakeASA(**kw).start()
        self.asas.append(a)
        return a

    def cfg(self, asa, **kw):
        return cisco(host="127.0.0.1", port=asa.port, servercert=asa.pin, **kw)

    def ok(self, r, asa, path="/"):
        self.assertIsNone(r.failure, "\n".join(r.log))
        self.assertEqual(asa.problems, [])
        cookie = r.result["cookie"]
        self.assertEqual(cisco_cookie(cookie), cookie)
        self.assertTrue(cookie.startswith("openconnect_strapkey="))
        self.assertTrue(cookie.endswith("webvpn=" + asa.session_tokens[-1]))
        self.assertEqual((r.result["connect_url"], r.result["fingerprint"]), (asa.url(path), asa.pin))
        self.no_secrets(r, "secret", asa.session_tokens[-1], cookie.split(";")[0][21:])

    def test_password(self):
        asa = self.asa()
        r = Run(self.cfg(asa, useragent="AnyConnect Linux 4.10"), REAL_OC, "alice", "secret").go()
        self.ok(r, asa)
        self.assertEqual(r.forms, [])
        self.assertEqual(asa.requests[0]["headers"].get("User-Agent"), "AnyConnect Linux 4.10")

    def test_username_and_password_asked(self):
        asa = self.asa()
        r = Run(self.cfg(asa), REAL_OC, answers=[{"username": "alice", "password": "secret"}]).go()
        self.ok(r, asa)
        self.assertEqual(len(r.forms), 1)

    def test_group_list_prompt_and_wrong_password(self):
        asa = self.asa(groups=[self.PW, self.SAML])
        r = Run(self.cfg(asa), REAL_OC, "alice", "wrong",
                answers=[{"choice": "PW"}, {"password": "secret"}]).go()
        self.ok(r, asa)
        self.assertEqual(r.forms[0].fields[0].options, ["PW", "SAML"])
        self.assertIn("did not accept", r.forms[1].error)
        self.assertEqual(r.result["authgroup"], "PW")

    def test_configured_group_missing_then_chosen(self):
        asa = self.asa(groups=[self.PW, self.SAML])
        r = Run(self.cfg(asa, authgroup="Nope"), REAL_OC, "alice", "secret", answers=[{"choice": "PW"}]).go()
        self.ok(r, asa)
        self.assertEqual(r.forms[0].error, "The group “Nope” does not exist on this server.")
        self.assertEqual(r.result["authgroup"], "PW")

    def test_configured_group_used(self):
        asa = self.asa(groups=[self.PW, self.SAML])
        r = Run(self.cfg(asa, authgroup="pw"), REAL_OC, "alice", "secret").go()
        self.ok(r, asa)
        self.assertEqual(r.forms, [])
        self.assertNotIn("authgroup", r.result)

    def test_second_password(self):
        asa = self.asa(groups=[dict(self.PW, second="second")])
        r = Run(self.cfg(asa), REAL_OC, "alice", "secret", answers=[{"value": "push"}]).go()
        self.ok(r, asa)
        f = r.forms[0]
        self.assertEqual((f.title, f.fields[0].label, f.fields[0].kind),
                         ("Two-factor authentication", "Second Password", "password"))
        self.assertIn(DUO_HINT, f.message)

    def test_challenge_wrong_then_right(self):
        asa = self.asa(groups=[dict(self.PW, second="challenge")])
        r = Run(self.cfg(asa), REAL_OC, "alice", "secret", answers=[{"value": "999"}, {"value": "123456"}]).go()
        self.ok(r, asa)
        self.assertEqual(len(r.forms), 2)
        self.assertIn("1 - Push\n2 - Phone call\n3 - SMS passcodes\nEnter '0' to abort.", r.forms[0].message)
        self.assertEqual(r.forms[0].fields[0].label, "Response")
        self.assertIn("did not accept the code", r.forms[1].error)

    def test_single_sign_on_groups(self):
        asa = self.asa(groups=[self.PW, self.SAML])
        r = Run(self.cfg(asa, authgroup="SAML"), REAL_OC, "alice", "secret").go()
        self.assertEqual(r.failure, ("sso", SSO_MESSAGE))
        asa = self.asa(groups=[dict(self.SAML, external=True)])
        r = Run(self.cfg(asa), REAL_OC).go(timeout=15)
        self.assertEqual(r.failure, ("sso", SSO_MESSAGE))
        self.assertLess(r.elapsed, 10)                   # not blocked in accept()
        self.assertFalse(any("+CSCOE+" in l for l in r.log))

    def test_group_url_path(self):
        asa = self.asa(groups=[self.PW, dict(self.PW, value="emp_tg", label="EMP", alias="employees")])
        r = Run(self.cfg(asa, usergroup="employees"), REAL_OC, "alice", "secret").go()
        self.ok(r, asa)
        self.assertEqual(r.forms, [])                    # the group URL selects the group
        self.assertTrue(all(q["path"] == "/employees" for q in asa.requests if q["method"] == "POST"))

    def test_hostscan(self):
        asa = self.asa(groups=[dict(self.PW, hostscan=True)])
        r = Run(self.cfg(asa), REAL_OC, "alice", "secret").go()
        self.assertEqual(r.failure[0], "hostscan")
        self.assertIn("Send HostScan report", r.failure[1])

    def test_client_certificate(self):
        d = Path(self.tmp)
        ca = self.make_client_ca(str(d))
        shutil.copy(ca["cert"], d / "client-cert.pem")
        shutil.copy(ca["key"], d / "client-key.pem")
        asa = self.asa(groups=[{"value": "cert_tg", "label": "CERT", "auth": "cert"}], client_ca=ca["ca"])
        r = Run(self.cfg(asa), REAL_OC, "alice", "secret").go()
        self.assertEqual(r.failure, ("cert", "This server requires a client certificate."))
        cfg = self.cfg(asa, auth="cert", client_cert="client-cert.pem", client_key="client-key.pem")
        r = Run(cfg, REAL_OC, directory=d).go()
        self.ok(r, asa)
        asa = self.asa(groups=[{"value": "aaa_tg", "label": "AAA", "auth": "cert", "aaa": True}],
                       client_ca=ca["ca"])
        cfg = self.cfg(asa, auth="cert", client_cert="client-cert.pem", client_key="client-key.pem")
        r = Run(cfg, REAL_OC, directory=d, answers=[{"username": "alice", "password": "secret"}]).go()
        self.ok(r, asa)

    def test_cluster_redirect(self):
        member = self.asa(foreign_group_access=True)
        first = self.asa(redirect=member.url("/", host="localhost"),
                         cert=(member.certfile, member.keyfile, member.der))
        r = Run(self.cfg(first), REAL_OC, "alice", "secret").go()
        self.assertIsNone(r.failure, "\n".join(r.log))
        self.assertEqual(r.result["connect_url"], member.url("/", host="localhost"))
        self.assertEqual(r.result["resolve"], "localhost:127.0.0.1")
        self.assertEqual(member.problems + first.problems, [])

    def test_second_password_wrong_password(self):
        """Review F10/F21 with the real openconnect: the wrong password reaches the
        gateway only once (as typed), then the user is asked for it."""
        asa = self.asa(groups=[dict(self.PW, second="second")])
        r = Run(self.cfg(asa), REAL_OC, "alice", "bad",
                answers=[{"value": "push"}, {"password": "secret"}, {"value": "push"}]).go()
        self.ok(r, asa)
        self.assertEqual([f.fields[0].label for f in r.forms], ["Second Password", "Password", "Second Password"])
        self.assertIn("password or the code", r.forms[1].error)
        bodies = [q["body"] for q in asa.requests if q["method"] == "POST"]
        self.assertEqual(sum("<password>bad</password>" in b for b in bodies), 1)

    def test_cluster_members_with_different_certificates(self):
        """Review F11: the member's certificate is asked about once, under its own name, and
        both pins are then passed; no endless prompts."""
        member = self.asa(foreign_group_access=True)
        first = self.asa(redirect=member.url("/", host="localhost"))
        r = Run(self.cfg(first), REAL_OC, "alice", "secret")
        r.auth.certRequested.connect(lambda info: QTimer.singleShot(0, lambda: r.auth.answer_cert(True)))
        r.go(timeout=30)
        self.assertIsNone(r.failure, "\n".join(r.log))
        self.assertEqual([(c.host, c.pin) for c in r.certs], [("localhost", member.pin)])
        self.assertIn("not trusted yet", r.certs[0].reason)
        self.assertEqual(r.result["fingerprint"], member.pin)
        self.assertEqual(r.auth.servercerts, [first.pin, member.pin])

    def test_error_only_answer(self):
        asa = self.asa(mode="error-only")
        r = Run(self.cfg(asa), REAL_OC, "alice", "secret").go()
        self.assertEqual(r.failure, ("engine", "Sign-in failed: Login denied by policy."))


if __name__ == "__main__":
    unittest.main(verbosity=2)
