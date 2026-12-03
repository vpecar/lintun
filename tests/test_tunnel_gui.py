"""End-to-end tests of TunnelConnection (FortiGate / F5 / IPsec) against fake
pkexec, a fake supervisor (fakebin/tunnel-helper) and a fake
"openconnect --authenticate" (fakebin/oc-auth). No root, no network."""
import base64, json, os, stat, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="lintun-tuntest-")
os.environ["XDG_RUNTIME_DIR"] = TMP
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"
os.environ["XDG_DATA_HOME"] = TMP + "/data"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QCoreApplication, QEventLoop, QTimer  # noqa
from lintun import connection as cm, paths  # noqa
from lintun.ocauth import parse_result  # noqa
from lintun.profiles import ProfileStore  # noqa
from lintun.tunnel import TunnelConnection  # noqa
from lintun.tunnelcfg import IpsecSettings, TunnelConfig  # noqa

FAKE = ROOT / "tests" / "fakebin"
HRUN = Path(TMP) / "hrun"
PIN = "pin-sha256:EMh/uvg71yjm3mA43QMGXUxBEs79g7eSG1VVztM6fLs="
SHA = "4a5178db2ed4de3e737b62e03592e62a9675bc5a76234f0887c87f96b9b4facc"
app = QCoreApplication.instance() or QCoreApplication([])


def wait_for(pred, timeout=8.0):
    loop = QEventLoop()
    t = QTimer(); t.setInterval(20)
    def check():
        if pred(): loop.quit()
    t.timeout.connect(check); t.start()
    QTimer.singleShot(int(timeout * 1000), loop.quit)
    loop.exec(); t.stop()
    return pred()


PATCHES = {
    "find_pkexec": lambda: str(FAKE / "pkexec"),
    "tunnel_helper": lambda: str(FAKE / "tunnel-helper"),
    "helper_runtime_dir": lambda: HRUN,
    "helper_installed": lambda: False,
    "find_openconnect": lambda: str(FAKE / "oc-auth"),
    "find_openfortivpn": lambda: "/bin/true",
    "find_charon_cmd": lambda: "/bin/true",
}


class TunnelTest(unittest.TestCase):
    def setUp(self):
        self.saved = {k: getattr(paths, k) for k in PATCHES}
        for k, v in PATCHES.items():
            setattr(paths, k, v)
        os.environ["FAKE_HELPER_DIR"] = str(HRUN)
        for var in ("FAKE_TUNNEL_MODE", "FAKE_OC_MODE", "FAKE_OC_PASSWORD", "FAKE_PKEXEC_EXIT",
                    "FAKE_OC_RESOLVE"):
            os.environ.pop(var, None)
        self.store = ProfileStore(Path(tempfile.mkdtemp(dir=TMP)))
        self.conns = []

    def tearDown(self):
        for c in self.conns:
            if c.busy:
                c.disconnect_vpn()
                wait_for(lambda: not c.busy, 5)
        for k, v in self.saved.items():
            setattr(paths, k, v)

    def make(self, cfg: TunnelConfig, **env):
        for k, v in env.items():
            os.environ[k] = v
        prof = self.store.create_tunnel(self._testMethodName, cfg)
        return self.conn(prof)

    def conn(self, prof):
        c = TunnelConnection(prof)
        self.conns.append(c)
        c.states, c.errors, c.forms, c.certs, c.auth_failed = [], [], [], [], []
        c.stateChanged.connect(lambda s, d: c.states.append((s, d, c.replaying)))
        c.errorOccurred.connect(c.errors.append)
        c.formRequested.connect(c.forms.append)
        c.certRequested.connect(c.certs.append)
        c.authFailed.connect(c.auth_failed.append)
        return c

    def secrets(self, c):
        return json.loads((HRUN / f"{c.profile.id}.secrets").read_text())

    def connected(self, c, timeout=8):
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED, timeout), c.log)

    def stop(self, c):
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.detail, "Disconnected")

    # ------------------------------------------------------------------ openconnect
    def test_fortinet_password_and_code(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", port=10443,
                                   networks=["10.20.0.0/16"]), FAKE_OC_MODE="2fa")
        c.connect_vpn()
        self.assertEqual(c.state, cm.STARTING)
        self.assertTrue(wait_for(lambda: c.forms), c.log)
        form = c.forms[0]
        self.assertEqual([f.name for f in form.fields], ["username", "password"])
        c.answer_form(form, {"username": "alice", "password": "good", "remember_username": True})
        self.assertTrue(wait_for(lambda: len(c.forms) == 2), c.log)
        code = c.forms[1]
        self.assertEqual(code.title, "Two-factor authentication")
        self.assertIn("FortiToken", code.message)
        c.answer_form(code, {"value": "123456"})
        self.connected(c)
        self.assertEqual((c.local_ip, c.tun_dev, c.remote_ip, c.remote_port),
                         ("10.11.12.13", "tunlc00", "203.0.113.9", "10443"))
        self.assertIsNotNone(c.connected_since)
        self.assertTrue(wait_for(lambda: c.bytes_in == 4096))
        s = self.secrets(c)
        self.assertEqual(s, {"cookie": "SVPNCOOKIE=AbC123%2Bxyz==", "servercert": PIN,
                             "connect_url": "https://vpn.example.com:10443/",
                             "resolve": "vpn.example.com:127.0.0.1"})
        self.assertFalse(any("good" in l or "AbC123" in l for l in c.log), c.log)   # no secrets in the log
        self.assertEqual(c.profile.username, "alice")
        self.assertFalse(c.full_tunnel)
        self.stop(c)
        self.assertEqual(c.errors, [])

    def test_wrong_password_retry_then_fail(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "bad"})
        self.assertTrue(wait_for(lambda: len(c.forms) == 2), c.log)
        self.assertIn("did not accept", c.forms[1].error)
        c.answer_form(c.forms[1], {"password": "still-bad"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertEqual(c.auth_failed, ["auth"])
        self.assertIn("not accepted", c.errors[0])

    def test_wrong_password_corrected(self):
        c = self.make(TunnelConfig(kind="f5", host="f5.example.com", mode="full"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "bad"})
        self.assertTrue(wait_for(lambda: len(c.forms) == 2), c.log)
        c.answer_form(c.forms[1], {"password": "good"})
        self.connected(c)
        self.assertEqual(self.secrets(c)["cookie"], "MRHSession=pre1; F5_ST=1z1z1z1700000000z604800")
        self.assertTrue(c.full_tunnel and c.expects_full_tunnel and c.config_redirects())
        self.stop(c)

    def test_untrusted_cert_is_pinned(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", networks=["10.0.0.0/8"]),
                      FAKE_OC_MODE="cert", FAKE_OC_RESOLVE="none")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        info = c.certs[0]
        self.assertEqual((info.host, info.pin), ("vpn.example.com", PIN))
        self.assertIn("trust", info.reason)
        c.answer_cert(info, True)
        self.connected(c)
        self.assertEqual(TunnelConfig.load(c.profile.config_path).servercert, PIN)
        self.assertNotIn("resolve", self.secrets(c))        # "RESOLVE=" without a value
        self.stop(c)
        # Next time the pin is passed and nothing is asked.
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: len(c.forms) == 2))
        self.assertEqual(c.forms[1].fields[0].value, "alice")
        c.answer_form(c.forms[1], {"username": "alice", "password": "good"})
        self.connected(c)
        self.assertEqual(len(c.certs), 1)
        self.stop(c)

    def test_cert_declined(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"),
                      FAKE_OC_MODE="cert")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
        self.assertTrue(wait_for(lambda: c.certs))
        c.answer_cert(c.certs[0], False)
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.errors, [])
        self.assertEqual(TunnelConfig.load(c.profile.config_path).servercert, "")

    def test_bad_cookie(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"),
                      FAKE_TUNNEL_MODE="badcookie")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertEqual(c.auth_failed, ["cookie"])
        self.assertIn("sign-in session", c.errors[0])

    def test_cancel_sign_in_form(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], None)
        self.assertEqual(c.state, cm.DISCONNECTED)
        self.assertEqual(c.errors, [])

    # ------------------------------------------------------------------ helper side
    def test_helper_cert_event_stores_fingerprint(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   otp=True, networks=["10.0.0.0/8"]), FAKE_TUNNEL_MODE="cert")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        self.assertEqual([f.name for f in c.forms[0].fields], ["username", "password", "otp"])
        c.answer_form(c.forms[0], {"username": "bob", "password": "pw", "otp": "999111",
                                   "remember_username": False})
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        info = c.certs[0]
        self.assertEqual((info.sha256, info.pin), (SHA, PIN))
        self.assertTrue(wait_for(lambda: "certificate" in c.detail), c.log)   # helper has exited
        self.assertEqual(c.errors, [])
        c.answer_cert(info, True)
        self.connected(c)
        cfg = TunnelConfig.load(c.profile.config_path)
        self.assertEqual(cfg.trusted_cert, SHA)
        self.assertEqual(cfg.username, "")           # not remembered: removed once the helper read it
        self.assertEqual(self.secrets(c), {"password": "pw", "otp": "999111"})
        self.stop(c)

    def test_prompt_relay_and_psk(self):
        cfg = TunnelConfig(kind="fortinet-ipsec", host="203.0.113.7", username="carol",
                           networks=["10.0.0.0/8"], ipsec=IpsecSettings())
        c = self.make(cfg, FAKE_TUNNEL_MODE="prompt")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        form = c.forms[0]
        self.assertEqual([f.name for f in form.fields], ["username", "password", "psk"])
        self.assertTrue(form.fields[2].remember)
        self.assertEqual(form.fields[0].value, "carol")
        c.answer_form(form, {"username": "carol", "password": "pw"})        # PSK missing
        self.assertTrue(wait_for(lambda: len(c.forms) == 2))
        self.assertIn("pre-shared", c.forms[1].error)
        c.answer_form(c.forms[1], {"username": "carol", "password": "pw", "psk": "k3y",
                                   "remember_psk": True})
        self.assertTrue(wait_for(lambda: len(c.forms) == 3), c.log)
        prompt = c.forms[2]
        self.assertEqual(prompt.fields[0].kind, "password")
        self.assertIn("token", prompt.fields[0].label)
        c.answer_form(prompt, {"value": "123456"})
        self.connected(c)
        self.assertEqual(self.secrets(c), {"password": "pw", "psk": "k3y"})
        self.assertEqual(c.profile.saved_psk(), "k3y")
        self.assertEqual(stat.S_IMODE(c.profile.psk_path.stat().st_mode), 0o600)
        self.stop(c)
        # The saved key is used next time.
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: len(c.forms) == 4))
        self.assertEqual([f.name for f in c.forms[3].fields], ["username", "password"])
        c.disconnect_vpn()

    def test_wrong_prompt_answer(self):
        cfg = TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                           auth="cert", client_cert="", mode="full")
        d = Path(tempfile.mkdtemp(dir=TMP))
        (d / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n")
        (d / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n")
        os.environ["FAKE_TUNNEL_MODE"] = "prompt"
        c = self.conn(self.store.create_tunnel("cert", cfg, str(d / "c.pem"), str(d / "k.pem")))
        c.connect_vpn()                               # certificate sign-in: straight to the helper
        self.assertTrue(wait_for(lambda: c.forms), c.log)
        self.assertEqual(self.secrets(c), {})
        c.answer_form(c.forms[0], {"value": "000000"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertEqual(c.auth_failed, ["auth"])

    def test_reattach_after_gui_restart(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
        self.connected(c)
        c.shutdown_detach()                           # GUI quits, tunnel keeps running
        c2 = self.conn(c.profile)
        self.assertTrue(c2.try_reattach())
        self.connected(c2)
        self.assertEqual(c2.states[-1], (cm.CONNECTED, "Connected", True))   # applied during replay
        self.assertFalse(c2.replaying)
        self.assertEqual(c2.local_ip, "10.11.12.13")
        self.assertTrue(any("Tunnel is up" in l for l in c2.log))
        self.assertEqual(sum("Tunnel is up" in l for l in c2.log), 1)
        self.assertTrue(c2.full_tunnel)
        self.stop(c2)
        self.assertFalse((HRUN / f"{c.profile.id}.sock").exists())
        self.assertFalse(c2.try_reattach())

    def test_reattach_stale_files(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        HRUN.mkdir(exist_ok=True)
        (HRUN / f"{c.profile.id}.sock").write_text("")
        (HRUN / f"{c.profile.id}.pid").write_text(str(os.getpid()))     # alive, but not a helper
        self.assertFalse(c.try_reattach())
        self.assertEqual(c.state, cm.DISCONNECTED)

    def test_engine_failure(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   auth="saml", mode="full"), FAKE_TUNNEL_MODE="fail")
        prog = Path(tempfile.mkdtemp(dir=TMP)) / "sso"
        prog.write_text('import json, sys\nprint(json.dumps({"cookies": {"SVPNCOOKIE": "x1"}, "uri": ""}))\n')
        saved = paths.sso_program
        paths.sso_program = lambda: prog
        try:
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        finally:
            paths.sso_program = saved
        self.assertEqual(self.secrets(c), {"cookie": "SVPNCOOKIE=x1"})
        self.assertIn("Unknown error", c.errors[0])
        self.assertEqual(c.auth_failed, [])

    def test_sso_tls_trust_then_openconnect(self):
        research = Path("/tmp/claude-1000/-home-vlad-Desktop-OpenVPNGui/00fdd4c7-effe-4f6b-9a6c-"
                        "fa3c694c32cd/scratchpad/research/exp/cert.pem")
        if not research.is_file():
            self.skipTest("research certificate not available")
        from lintun import certpin
        der = base64.b64encode(certpin.der_from_pem(research.read_text())).decode()
        prog = Path(tempfile.mkdtemp(dir=TMP)) / "sso"
        prog.write_text(
            "import json, sys\n"
            "a = json.loads(sys.argv[1])\n"
            f"der = {der!r}\n"
            "assert a['url'].startswith('https://vpn.example.com/remote/saml/start?redirect=1&realm=staff')\n"
            "if a.get('pin_sha256') != " + repr(SHA) + ":\n"
            "    print(json.dumps({'error': 'tls', 'host': 'vpn.example.com', 'sha256': " + repr(SHA) +
            ", 'flags': 1, 'cert': der})); sys.exit(3)\n"
            "print(json.dumps({'cookies': {'SVPNCOOKIE': 'SeCrEt%2Bvalue=='}, 'uri': '', 'cert': der}))\n")
        saved = paths.sso_program
        paths.sso_program = lambda: prog
        try:
            c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", auth="saml",
                                       realm="staff", mode="full"))
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.certs), c.log)
            info = c.certs[0]
            self.assertEqual((info.sha256, info.pin), (SHA, PIN))
            self.assertIsNotNone(info.der)
            c.answer_cert(info, True)
            self.connected(c)
        finally:
            paths.sso_program = saved
        cfg = TunnelConfig.load(c.profile.config_path)
        self.assertEqual((cfg.trusted_cert, cfg.servercert), (SHA, PIN))
        self.assertEqual(self.secrets(c), {"cookie": "SVPNCOOKIE=SeCrEt%2Bvalue==", "servercert": PIN,
                                           "connect_url": "https://vpn.example.com/"})
        self.stop(c)

    def test_sso_cert_fetched_in_background(self):
        """SSO result without a certificate: the GUI fetches the gateway certificate
        in a worker thread; a self-signed one is offered for pinning."""
        import shutil, socket, ssl, subprocess, threading
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        d = Path(tempfile.mkdtemp(dir=TMP))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(d / "k.pem"), "-out",
                        str(d / "c.pem"), "-days", "1", "-subj", "/CN=127.0.0.1"],
                       check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(d / "c.pem", d / "k.pem")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                try:
                    tls.wrap_socket(conn, server_side=True).close()
                except (OSError, ssl.SSLError):
                    conn.close()
        threading.Thread(target=serve, daemon=True).start()
        prog = d / "sso"
        prog.write_text('import json\nprint(json.dumps({"cookies": {"MRHSession": "m1", "F5_ST": "s1"}}))\n')
        saved = paths.sso_program
        paths.sso_program = lambda: prog
        try:
            c = self.make(TunnelConfig(kind="f5", host="127.0.0.1", port=port, auth="saml", mode="full"))
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.certs, 15), c.log)
            info = c.certs[0]
            from lintun import certpin
            der = certpin.der_from_pem((d / "c.pem").read_text())
            self.assertEqual((info.pin, info.sha256, info.der),
                             (certpin.spki_pin_from_der(der), certpin.sha256_hex(der), der))
            c.answer_cert(info, True)
            self.connected(c)
        finally:
            paths.sso_program = saved
            srv.close()
        self.assertEqual(self.secrets(c), {"cookie": "MRHSession=m1; F5_ST=s1",
                                           "servercert": info.pin,
                                           "connect_url": f"https://127.0.0.1:{port}/"})
        self.assertEqual(TunnelConfig.load(c.profile.config_path).servercert, info.pin)
        self.stop(c)

    def test_sso_sandbox_fallback_and_closed_window(self):
        prog = Path(tempfile.mkdtemp(dir=TMP)) / "sso"
        prog.write_text(
            "import json, os, sys\n"
            "a = json.loads(sys.argv[1])\n"
            "if a['sandbox']:\n"
            "    print(json.dumps({'error': 'webprocess', 'early': True})); sys.exit(5)\n"
            "if os.environ.get('FAKE_SSO_CLOSE'): sys.exit(1)\n"
            "print(json.dumps({'cookies': {'SVPNCOOKIE': 'v'}}))\n")
        saved = paths.sso_program
        paths.sso_program = lambda: prog
        try:
            c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                       auth="saml", mode="full"))
            c.connect_vpn()
            self.connected(c)
            self.assertTrue(any("without the sandbox" in l for l in c.log), c.log)
            self.stop(c)
            os.environ["FAKE_SSO_CLOSE"] = "1"
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
            self.assertEqual(c.detail, "Sign-in cancelled")
            self.assertEqual(c.errors, [])
        finally:
            os.environ.pop("FAKE_SSO_CLOSE", None)
            paths.sso_program = saved

    # ------------------------------------------------------------------ pkexec
    def test_pkexec_dismissed(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   mode="full"), FAKE_PKEXEC_EXIT="126")
        c.connect_vpn()
        c.answer_form(c.forms[0], {"username": "a", "password": "b"})
        self.assertEqual(c.detail, "Waiting for authorisation…")
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.detail, "Authorisation cancelled")
        self.assertEqual(c.errors, [])

    def test_pkexec_denied(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   mode="full"), FAKE_PKEXEC_EXIT="127")
        c.connect_vpn()
        c.answer_form(c.forms[0], {"username": "a", "password": "b"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("Not authorised", c.errors[0])

    def test_cancel_while_waiting_for_polkit(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   mode="full"), FAKE_PKEXEC_EXIT="0")
        c.connect_vpn()
        c.answer_form(c.forms[0], {"username": "a", "password": "b"})
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.errors, [])

    def test_missing_tool_and_bad_config(self):
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"))
        paths.find_openconnect = lambda: None
        c.connect_vpn()
        self.assertEqual(c.state, cm.DISCONNECTED)
        self.assertIn("apt install openconnect", c.errors[0])
        c.profile.config_path.write_text('{"version": 1, "kind": "fortinet", "evil": true}')
        c.connect_vpn()
        self.assertIn("evil", c.errors[1])


    # ------------------------------------------------------------------ review regressions
    def disk(self, c):
        return TunnelConfig.load(c.profile.config_path)

    def test_ofv_cert_retry_keeps_unremembered_username(self):
        """F9/F14: the user name must still be in tunnel.json for the helper run after
        "Trust and connect", and gone once the session is over."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   networks=["10.0.0.0/8"]), FAKE_TUNNEL_MODE="cert")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "bob", "password": "pw", "remember_username": False})
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        self.assertTrue(wait_for(lambda: "certificate" in c.detail), c.log)   # helper has exited
        self.assertEqual(self.disk(c).username, "")      # cleared once the helper read it
        c.answer_cert(c.certs[0], True)
        self.connected(c)                                  # was: "The user name is missing."
        self.assertEqual(c.errors, [])
        self.assertEqual(self.disk(c).username, "")
        self.assertEqual(self.disk(c).trusted_cert, SHA)
        self.stop(c)
        self.assertEqual(self.disk(c).username, "")
        self.assertEqual(c.profile.username, "")

    def test_unremembered_username_removed_when_helper_never_starts(self):
        """F9: polkit cancelled before the helper said hello: the user name the user
        did not want remembered must not stay in tunnel.json."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   mode="full"), FAKE_PKEXEC_EXIT="126")
        c.connect_vpn()
        c.answer_form(c.forms[0], {"username": "bob", "password": "pw", "remember_username": False})
        self.assertEqual(self.disk(c).username, "bob")     # the helper needs it
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.detail, "Authorisation cancelled")
        self.assertEqual(self.disk(c).username, "")

    def test_pkexec_cancel_ignores_log_of_earlier_session(self):
        """F10: the helper's log from the previous session must not be shown as the
        reason why pkexec was cancelled or denied."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   mode="full", username="a"))
        c.connect_vpn()
        c.answer_form(c.forms[0], {"username": "a", "password": "b"})
        self.connected(c)
        self.stop(c)
        self.assertTrue((HRUN / f"{c.profile.id}.log").is_file())    # left by the helper
        os.environ["FAKE_PKEXEC_EXIT"] = "126"
        c.connect_vpn()
        c.answer_form(c.forms[1], {"username": "a", "password": "b"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(c.detail, "Authorisation cancelled")
        self.assertEqual(c.errors, [])
        os.environ["FAKE_PKEXEC_EXIT"] = "127"
        c.connect_vpn()
        c.answer_form(c.forms[2], {"username": "a", "password": "b"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("Not authorised", c.errors[0])

    def test_sso_tls_host_compared_case_insensitively(self):
        """F11: lintun-sso reports the host in lower case."""
        c = self.make(TunnelConfig(kind="fortinet", host="VPN.Example.com", auth="saml", mode="full"))
        c.config = self.disk(c)
        c.state = cm.STARTING
        c._sso_tls({"error": "tls", "host": "vpn.example.com", "sha256": SHA})
        self.assertEqual(c.errors, [])
        self.assertEqual(len(c.certs), 1)
        self.assertEqual(c.certs[0].sha256, SHA)
        c._sso_tls({"error": "tls", "host": "evil.example.com", "sha256": SHA})
        self.assertIn("invalid security certificate", c.errors[0])

    def test_openconnect_cert_changed_after_sign_in(self):
        """F12/F15: the connect step sees another certificate than sign-in did; once
        trusted, the retry must pass the new pin, not the old one from sign-in."""
        pin2 = "pin-sha256:" + "B" * 43 + "="
        sha2 = "ab" * 32
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", mode="full"),
                      FAKE_TUNNEL_MODE="cert", FAKE_GATEWAY_PIN=pin2, FAKE_GATEWAY_SHA=sha2)
        try:
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.forms))
            c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
            self.assertTrue(wait_for(lambda: c.certs), c.log)
            self.assertEqual(c.certs[0].pin, pin2)
            c.answer_cert(c.certs[0], True)
            self.connected(c)
            self.assertEqual(len(c.certs), 1)              # was: asked again and again
            self.assertEqual(self.secrets(c)["servercert"], pin2)
            self.assertEqual(self.disk(c).servercert, pin2)
            self.stop(c)
        finally:
            os.environ.pop("FAKE_GATEWAY_PIN", None)
            os.environ.pop("FAKE_GATEWAY_SHA", None)

    def test_prompt_asked_again_after_cert_retry(self):
        """F16: prompt ids restart at p1 in every helper run; the second run's p1 must
        be shown, not dropped as a duplicate."""
        cfg = TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                           auth="cert", mode="full")
        d = Path(tempfile.mkdtemp(dir=TMP))
        (d / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n")
        (d / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n")
        os.environ["FAKE_TUNNEL_MODE"] = "prompt-cert"
        c = self.conn(self.store.create_tunnel("pc", cfg, str(d / "c.pem"), str(d / "k.pem")))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms), c.log)
        self.assertEqual(c.forms[0].prompt_id, "p1")
        c.answer_form(c.forms[0], {"value": "123456"})
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        c.answer_cert(c.certs[0], True)
        self.assertTrue(wait_for(lambda: len(c.forms) == 2), c.log)
        self.assertEqual(c.forms[1].prompt_id, "p1")
        c.answer_form(c.forms[1], {"value": "123456"})
        self.connected(c)
        self.stop(c)

    def test_unicode_format_characters_rejected_up_front(self):
        """F17: the helper rejects Cc/Cf/Zl/Zp characters in secrets and answers;
        the GUI must show the form again instead of failing after pkexec."""
        cfg = TunnelConfig(kind="fortinet-ipsec", host="203.0.113.7", username="carol",
                           networks=["10.0.0.0/8"], ipsec=IpsecSettings())
        c = self.make(cfg, FAKE_TUNNEL_MODE="prompt")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        for n, bad in enumerate(("pa­ss", "pa​ss", "pa ss", "pa\u0085ss", "x" * 8193)):
            c.answer_form(c.forms[-1], {"username": "carol", "password": bad, "psk": "k"})
            self.assertEqual(len(c.forms), n + 2)
            self.assertIn("printable", c.forms[-1].error)
            self.assertEqual(c.state, cm.STARTING)
        c.answer_form(c.forms[-1], {"username": "caro‎l", "password": "pw", "psk": "k"})
        self.assertIn("control characters", c.forms[-1].error)
        c.answer_form(c.forms[-1], {"username": "carol", "password": "päss \U0001f600", "psk": "k"})
        self.assertTrue(wait_for(lambda: c.forms[-1].purpose == "prompt"), c.log)
        prompt = c.forms[-1]
        count = len(c.forms)
        c.answer_form(prompt, {"value": "12​3456"})
        self.assertEqual(len(c.forms), count + 1)          # asked again, nothing sent
        self.assertIn("printable", c.forms[-1].error)
        c.answer_form(c.forms[-1], {"value": "123456"})
        self.connected(c)
        self.assertEqual(self.secrets(c)["password"], "päss \U0001f600")
        self.stop(c)

    def test_trusting_cert_keeps_settings_saved_meanwhile(self):
        """F19: settings saved while the connection waits for the certificate answer
        must survive the connection storing the trusted certificate."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   username="bob", networks=["10.20.0.0/16"]), FAKE_TUNNEL_MODE="cert")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "bob", "password": "pw", "remember_username": True})
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        edited = self.disk(c)                        # what the settings dialog does meanwhile
        edited.networks = ["10.20.0.0/16", "172.16.0.0/12"]
        edited.dns = False
        self.store.update_tunnel(c.profile.id, edited)
        c.answer_cert(c.certs[0], True)
        self.connected(c)
        cfg = self.disk(c)
        self.assertEqual(cfg.networks, ["10.20.0.0/16", "172.16.0.0/12"])
        self.assertFalse(cfg.dns)
        self.assertEqual((cfg.trusted_cert, cfg.servercert, cfg.username), (SHA, PIN, "bob"))
        self.assertEqual(c.config.networks, ["10.20.0.0/16"])    # the session's own settings
        self.stop(c)
        self.assertEqual(c.config.networks, ["10.20.0.0/16", "172.16.0.0/12"])

    def test_username_written_for_helper_merges_with_disk(self):
        """F19: writing the typed user name must not undo other settings saved
        while the sign-in form was open."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", engine="openfortivpn",
                                   networks=["10.20.0.0/16"]))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        edited = self.disk(c)
        edited.mode, edited.networks = "full", []
        self.store.update_tunnel(c.profile.id, edited)
        c.answer_form(c.forms[0], {"username": "dave", "password": "pw", "remember_username": True})
        self.connected(c)
        cfg = self.disk(c)
        self.assertEqual((cfg.mode, cfg.username), ("full", "dave"))
        self.stop(c)

    def test_full_tunnel_precheck_reads_current_settings(self):
        """F20: after a session, a change to "Everything" saved while connected must be
        seen by expects_full_tunnel (checked before connect_vpn reloads)."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", networks=["10.0.0.0/8"]))
        self.assertFalse(c.expects_full_tunnel)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "good"})
        self.connected(c)
        edited = self.disk(c)
        edited.mode, edited.networks = "full", []
        self.store.update_tunnel(c.profile.id, edited)
        self.assertFalse(c.full_tunnel)            # the running session still is split
        self.stop(c)
        self.assertTrue(c.expects_full_tunnel)
        self.assertTrue(c.config_redirects())
        self.assertEqual(c.config.mode, "full")

    def test_remember_off_forgets_openconnect_username(self):
        """F22: turning "Remember username" off in the sign-in form removes the user
        name from tunnel.json for openconnect profiles too, and it is not pre-filled."""
        c = self.make(TunnelConfig(kind="fortinet", host="vpn.example.com", username="alice",
                                   mode="full"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        self.assertEqual(c.forms[0].fields[0].value, "alice")
        c.profile.remember_username, c.profile.username = False, ""   # as the main window does
        c.answer_form(c.forms[0], {"username": "alice", "password": "good",
                                   "remember_username": False})
        self.connected(c)
        self.assertEqual(self.disk(c).username, "")
        self.stop(c)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: len(c.forms) == 2))
        self.assertEqual(c.forms[1].fields[0].value, "")
        c.answer_form(c.forms[1], None)


CISCO_KNOBS = ("FAKE_OC_GROUPS", "FAKE_OC_2FA", "FAKE_OC_PUSH_DELAY", "FAKE_OC_REDIRECT", "FAKE_OC_SSO",
               "FAKE_OC_SSO_GROUP", "FAKE_SSO_MODE")


class CiscoTunnelTest(unittest.TestCase):
    """TunnelConnection with Cisco AnyConnect profiles: ocauth against the fake
    openconnect's anyconnect sign-in mode, lintun-sso replaced by small scripts."""
    setUp, tearDown, make, conn, secrets, connected, stop = (
        TunnelTest.setUp, TunnelTest.tearDown, TunnelTest.make, TunnelTest.conn, TunnelTest.secrets,
        TunnelTest.connected, TunnelTest.stop)

    def run(self, result=None):
        for k in CISCO_KNOBS:
            os.environ.pop(k, None)
        try:
            return super().run(result)
        finally:
            for k in CISCO_KNOBS:
                os.environ.pop(k, None)

    def cfg(self, **kw):
        kw.setdefault("host", "vpn.example.com")
        kw.setdefault("mode", "full")
        return TunnelConfig(kind="cisco", **kw)

    def watch_groups(self, c):
        c.groups = []
        c.groupChosen.connect(c.groups.append)
        return c

    def test_password_group_and_duo_push(self):
        c = self.watch_groups(self.make(self.cfg(usergroup="staff"), FAKE_OC_GROUPS="Employees|Contractors",
                                        FAKE_OC_2FA="second", FAKE_OC_PUSH_DELAY="1.5"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms), c.log)
        c.answer_form(c.forms[0], {"username": "alice", "password": "secret", "remember_username": True})
        self.assertTrue(wait_for(lambda: len(c.forms) == 2), c.log)
        group = c.forms[1]
        self.assertEqual((group.purpose, group.fields[0].kind, group.fields[0].options),
                         ("ocauth", "select", ["Employees", "Contractors"]))
        c.answer_form(group, {"choice": "Contractors"})
        self.assertTrue(wait_for(lambda: len(c.forms) == 3), c.log)
        code = c.forms[2]
        self.assertEqual(code.title, "Two-factor authentication")
        self.assertIn("Duo", code.message)
        c.answer_form(code, {"value": "push"})
        self.assertEqual(c.detail, "Waiting for the server (approve the sign-in on your phone if asked)…")
        self.connected(c, 15)
        s = self.secrets(c)
        self.assertTrue(s["cookie"].startswith("openconnect_strapkey="))
        self.assertIn("; webvpn=835278264@", s["cookie"])
        self.assertEqual((s["servercert"], s["connect_url"], s["resolve"]),
                         (PIN, "https://vpn.example.com/", "vpn.example.com:203.0.113.10"))
        self.assertEqual(c.groups, ["Contractors"])
        log = "\n".join(c.log)
        for secret in ("secret", "webvpn=", "openconnect_strapkey", "835278264"):
            self.assertNotIn(secret, log)
        self.assertIn("/staff", log)                       # the group URL path was used
        self.stop(c)

    def test_saved_group_is_not_offered_again(self):
        c = self.watch_groups(self.make(self.cfg(authgroup="Employees"), FAKE_OC_GROUPS="Employees|Contractors"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "secret"})
        self.connected(c)
        self.assertEqual((len(c.forms), c.groups), (1, []))
        self.stop(c)

    def test_load_balancing_and_bad_address(self):
        c = self.make(self.cfg(), FAKE_OC_REDIRECT="vpn2.example.com:8443")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "secret"})
        self.connected(c)
        s = self.secrets(c)
        self.assertEqual((s["connect_url"], s["servercert"], s["resolve"]),
                         ("https://vpn2.example.com:8443/", PIN, "vpn2.example.com:203.0.113.10"))
        self.assertTrue(any("vpn2.example.com (load balancing)" in l for l in c.log))
        self.stop(c)
        os.environ["FAKE_OC_REDIRECT"] = "bad_host"
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: len(c.forms) == 2))
        c.answer_form(c.forms[1], {"username": "alice", "password": "secret"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("not valid", c.errors[-1])

    def test_sso_group_is_named_in_the_error(self):
        os.environ.update(FAKE_OC_GROUPS="PW|SAML", FAKE_OC_SSO="embedded", FAKE_OC_SSO_GROUP="SAML")
        c = self.make(self.cfg(authgroup="SAML"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms))
        c.answer_form(c.forms[0], {"username": "alice", "password": "secret"})
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("single sign-on", c.errors[0])
        self.assertEqual(c.auth_failed, [])

    # single sign-on (lintun-sso replaced) ---------------------------------------
    def sso_prog(self, body: str):
        sys.path.insert(0, str(ROOT / "tests"))
        from fakeasa import make_cert
        d = Path(tempfile.mkdtemp(dir=TMP))
        _c, _k, der = make_cert(str(d))
        prog = d / "sso"
        prog.write_text("import json, os, sys\na = json.loads(sys.argv[1])\n"
                        f"der = {base64.b64encode(der).decode()!r}\n" + body)
        saved = paths.sso_program
        paths.sso_program = lambda: prog
        self.addCleanup(setattr, paths, "sso_program", saved)
        from lintun import certpin
        return certpin.spki_pin_from_der(der), d

    def test_sso_group_list_then_session(self):
        pin, d = self.sso_prog(
            "open(os.environ['T_ARGS'], 'a').write(json.dumps(a) + '\\n')\n"
            "if not a['authgroup']:\n"
            "    print(json.dumps({'error': 'group', 'groups': ['PW', 'SAML']})); sys.exit(7)\n"
            "print(json.dumps({'cookies': {'webvpn': 'T0K3N@1', 'openconnect_strapkey': 'A' * 164},\n"
            "                  'host': 'vpn2.example.com', 'port': 8443, 'cert': der, 'uri': ''}))\n")
        os.environ["T_ARGS"] = str(d / "args.jsonl")
        self.addCleanup(os.environ.pop, "T_ARGS", None)
        c = self.watch_groups(self.make(self.cfg(auth="saml", usergroup="employees", useragent="UA 1")))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.forms), c.log)
        form = c.forms[0]
        self.assertEqual((form.purpose, form.fields[0].options), ("ssogroup", ["PW", "SAML"]))
        c.answer_form(form, {"group": "SAML"})
        self.connected(c)
        self.assertEqual(self.secrets(c), {"cookie": "openconnect_strapkey=" + "A" * 164 + "; webvpn=T0K3N@1",
                                           "servercert": pin, "connect_url": "https://vpn2.example.com:8443/"})
        self.assertEqual(c.groups, ["SAML"])
        args = [json.loads(l) for l in (d / "args.jsonl").read_text().splitlines()]
        self.assertEqual([a["authgroup"] for a in args], ["", "SAML"])
        self.assertEqual((args[0]["kind"], args[0]["url"], args[0]["user_agent"]),
                         ("cisco", "https://vpn.example.com/employees", "UA 1"))
        self.assertNotIn("cookies", args[0])
        self.assertFalse(any("T0K3N" in l for l in c.log))
        self.stop(c)

    def test_sso_errors(self):
        self.sso_prog("mode = os.environ['FAKE_SSO_MODE']\n"
                      "print(json.dumps({'error': mode, 'message': 'Access denied by IdP'})); sys.exit(7)\n")
        expect = {"not-sso": ("signs in with a password", False), "hostscan": ("HostScan", False),
                  "client-cert": ("client certificate", False), "denied": ("Access denied by IdP", True),
                  "protocol": ("Access denied by IdP", False)}
        for mode, (text, auth) in expect.items():
            os.environ["FAKE_SSO_MODE"] = mode
            c = self.make(self.cfg(auth="saml"))
            c.connect_vpn()
            self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), (mode, c.log))
            self.assertIn(text, c.errors[0], mode)
            self.assertEqual(c.auth_failed, ["auth"] if auth else [], mode)

    def test_sso_session_on_another_server_needs_its_certificate(self):
        self.sso_prog("print(json.dumps({'cookies': {'webvpn': 'T1', 'openconnect_strapkey': ''},\n"
                      "                  'host': 'vpn2.example.com', 'port': 443}))\n")
        c = self.make(self.cfg(auth="saml"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("did not return its certificate", c.errors[0])

    def test_sso_tls_of_a_cluster_member_is_trusted_for_this_connection(self):
        """Review F4/F5/F11: a gateway the sign-in was sent on to may be trusted, for this
        connection only (passed to lintun-sso as "pins"); the profile's pin is kept."""
        _pin, d = self.sso_prog(
            "open(os.environ['T_ARGS'], 'a').write(json.dumps(a) + '\\n')\n"
            "if not a.get('pins'):\n"
            f"    print(json.dumps({{'error': 'tls', 'host': 'vpn2.example.com', 'sha256': '{SHA}',\n"
            "                      'role': 'gateway'})); sys.exit(3)\n"
            "print(json.dumps({'cookies': {'webvpn': 'T0K3N@1', 'openconnect_strapkey': 'A' * 164},\n"
            "                  'host': 'vpn2.example.com', 'port': 443, 'cert': der, 'uri': ''}))\n")
        os.environ["T_ARGS"] = str(d / "args.jsonl")
        self.addCleanup(os.environ.pop, "T_ARGS", None)
        own = "ab" * 32
        c = self.make(self.cfg(auth="saml", trusted_cert=own))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.certs), c.log)
        self.assertEqual((c.certs[0].host, c.certs[0].sha256), ("vpn2.example.com", SHA))
        c.answer_cert(c.certs[0], True)
        self.connected(c)
        args = [json.loads(l) for l in (d / "args.jsonl").read_text().splitlines()]
        self.assertEqual([(x.get("pin_sha256"), x.get("pins")) for x in args],
                         [(own, None), (own, [SHA])])
        disk = TunnelConfig.load(c.profile.config_path)
        self.assertEqual((disk.trusted_cert, disk.servercert), (own, ""))
        self.assertTrue(any("trusted for this connection only" in l for l in c.log))
        self.stop(c)

    def test_sso_tls_of_an_identity_provider_is_not_offered(self):
        """Review F4: a TLS error on another page (the identity provider) fails; it is
        never stored as the gateway's certificate."""
        c = self.make(self.cfg(auth="saml"))
        c.state = cm.STARTING
        c._sso_tls({"error": "tls", "host": "adfs.corp.local", "sha256": SHA, "role": "page"})
        self.assertEqual(c.certs, [])
        self.assertIn("adfs.corp.local has an invalid security certificate", c.errors[-1])
        # The same certificate again after the user trusted it: fail, do not ask forever.
        c = self.make(self.cfg(auth="saml"))
        c.state = cm.STARTING
        c._session_certs.append(("vpn2.example.com", SHA, ""))
        c._sso_tls({"error": "tls", "host": "vpn2.example.com", "sha256": SHA, "role": "gateway"})
        self.assertEqual(c.certs, [])
        self.assertIn("still fails", c.errors[-1])
        c.state = cm.DISCONNECTED

    def test_member_certificate_is_not_stored_as_the_profiles(self):
        """Review F3: trusting the certificate of another host never replaces the pin of
        the profile's own server."""
        from lintun.tunnel import CertInfo
        c = self.make(self.cfg())
        c._store_cert(CertInfo(host="asa2.example.com", sha256=SHA, pin=PIN, reason=""))
        disk = TunnelConfig.load(c.profile.config_path)
        self.assertEqual((disk.servercert, disk.trusted_cert), ("", ""))
        self.assertEqual(c._session_certs, [("asa2.example.com", SHA, PIN)])
        c._store_cert(CertInfo(host="VPN.example.com", sha256=SHA, pin=PIN, reason=""))
        disk = TunnelConfig.load(c.profile.config_path)
        self.assertEqual((disk.servercert, disk.trusted_cert), (PIN, SHA))

    def test_sso_missing_cryptography(self):
        """Review F8/F19: exit 8 from the Cisco XML part names python3-cryptography."""
        self.sso_prog("print(json.dumps({'error': 'deps', 'message': \"No module named 'cryptography'\",\n"
                      "                  'package': 'python3-cryptography'})); sys.exit(8)\n")
        c = self.make(self.cfg(auth="saml"))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and c.errors), c.log)
        self.assertIn("python3-cryptography", c.errors[0])
        self.assertNotIn("python3-gi", c.errors[0])

    def test_certificate_sign_in_uses_the_saved_user_name(self):
        """Review F14: a certificate group that also asks for a user name gets the saved one."""
        d = Path(tempfile.mkdtemp(dir=TMP))
        (d / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n")
        (d / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\n")
        c = self.conn(self.store.create_tunnel("cert", self.cfg(auth="cert", client_cert=""),
                                               str(d / "c.pem"), str(d / "k.pem")))
        calls = []
        c._start_ocauth = lambda user, password: calls.append((user, password))
        c.profile.username = "alice"
        c.connect_vpn()
        self.assertEqual(calls, [("alice", "")])


REAL_LAUNCHER = r"""#!PYTHON
# Runs the REAL lintun-helper "tunnel" command unprivileged: only the privileged
# actions are replaced (run directory checks, dropping to the user, ip/resolvectl,
# engine and auxiliary file paths), like tests/test_tunnel_helper.py does.
import importlib.machinery, importlib.util, json, os, pwd, sys
root = os.environ["T_ROOT"]
loader = importlib.machinery.SourceFileLoader("lintun_helper_e2e", os.environ["T_HELPER"])
spec = importlib.util.spec_from_loader("lintun_helper_e2e", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)
H.RUN_ROOT = root + "/run"
H.SYS_NET = root + "/sysnet"
def secure_dir(d):
    os.makedirs(d, exist_ok=True)
    return d
H.secure_dir = secure_dir
H._become_user = lambda pw: None
H.find_engine = lambda e: os.environ["T_FAKE"] + "/" + e
aux = json.loads(os.environ["T_AUX"])
H.aux_path = lambda name: aux[name]
def run_cmd(args):
    with open(root + "/cmds.jsonl", "a") as f:
        f.write(json.dumps(args) + "\n")
    if args[:4] == ["ip", "-o", "route", "get"]:
        return 0, "203.0.113.1 via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0 \\    cache"
    return 0, ""
H.run_cmd = run_cmd
fake = {k: v for k, v in os.environ.items() if k.startswith("FAKE_")}
H.base_env = lambda: dict({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}, **fake)
if sys.argv[1:2] != ["tunnel"] or len(sys.argv) != 4:
    sys.exit(2)
try:
    sys.exit(H.cmd_tunnel(pwd.getpwuid(os.getuid()), sys.argv[2], sys.argv[3]))
except H.HelperError as e:
    print("helper error:", e, file=sys.stderr)
    sys.exit(1)
"""


class RealHelperTest(unittest.TestCase):
    """The real TunnelConnection against the real helper supervisor (unprivileged)
    and tests/fakebin/openconnect, so the GUI is not only tested against the fake
    helper: connect -> connected -> disconnect."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=TMP))
        self.rdir = self.tmp / "run" / str(os.getuid())
        self.rdir.mkdir(parents=True)
        (self.tmp / "sysnet").mkdir()
        launcher = self.tmp / "lintun-helper"
        launcher.write_text(REAL_LAUNCHER.replace("PYTHON", sys.executable))
        launcher.chmod(0o755)
        # The real openconnect wrapper script with recorders for vpnc-script, resolvectl, ip.
        self.rec = self.tmp / "wrapper.rec"
        text = (ROOT / "lintun/tunnel-script.sh").read_text()
        for var, body in (("STOCK", 'echo "STOCK $reason" >> REC'), ("RESOLVECTL", 'echo "resolvectl $*" >> REC'),
                          ("IPCMD", 'echo "ip $*" >> REC')):
            tool = self.tmp / var.lower()
            tool.write_text("#!/bin/sh\n" + body.replace("REC", str(self.rec)) + "\n")
            tool.chmod(0o755)
            line = next(l for l in text.splitlines() if l.startswith(f"{var}="))
            text = text.replace(line + "\n", f"{var}={tool}\n")
        script = self.tmp / "tunnel-script.sh"
        script.write_text(text)
        script.chmod(0o755)
        patches = dict(PATCHES, tunnel_helper=lambda: str(launcher),
                       helper_runtime_dir=lambda: self.rdir)
        self.saved = {k: getattr(paths, k) for k in patches}
        for k, v in patches.items():
            setattr(paths, k, v)
        self.env = {"T_ROOT": str(self.tmp), "T_HELPER": str(ROOT / "lintun/helper/lintun-helper"),
                    "T_FAKE": str(FAKE), "FAKE_ARGV_FILE": str(self.tmp / "argv.json"),
                    "T_AUX": json.dumps({"tunnel-script.sh": str(script),
                                         "charon-cmd.conf": str(ROOT / "lintun/helper/charon-cmd.conf")})}
        for var in ("FAKE_TUNNEL_MODE", "FAKE_OC_MODE", "FAKE_OC_PASSWORD", "FAKE_PKEXEC_EXIT",
                    "FAKE_OC_RESOLVE"):
            os.environ.pop(var, None)
        os.environ.update(self.env)
        self.store = ProfileStore(self.tmp / "profiles")
        self.conn = None

    def tearDown(self):
        c = self.conn
        if c is not None and c.busy:
            c.disconnect_vpn()
            wait_for(lambda: not c.busy, 15)
        for k, v in self.saved.items():
            setattr(paths, k, v)
        for k in self.env:
            os.environ.pop(k, None)

    def test_openconnect_connect_and_disconnect(self):
        prof = self.store.create_tunnel("real", TunnelConfig(kind="fortinet", host="vpn.example.com",
                                                             networks=["10.20.0.0/16"]))
        c = self.conn = TunnelConnection(prof)
        forms, errors, states = [], [], []
        c.formRequested.connect(forms.append)
        c.errorOccurred.connect(errors.append)
        c.stateChanged.connect(lambda s, d: states.append(s))
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: forms), c.log)
        c.answer_form(forms[0], {"username": "alice", "password": "good", "remember_username": True})
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED, 20), "\n".join(c.log))
        self.assertEqual(errors, [])
        self.assertEqual(c._hello.get("engine"), "openconnect")
        self.assertEqual((c.local_ip, c.remote_ip, c.remote_port), ("10.212.134.200", "203.0.113.10", "443"))
        self.assertRegex(c.tun_dev, r"^tunlc\d\d$")
        self.assertFalse(c.full_tunnel)
        self.assertTrue(any("Configured as" in l for l in c.log), c.log)
        argv = json.loads((self.tmp / "argv.json").read_text())
        self.assertEqual(argv["env"]["LINTUN_NETWORKS"], "10.20.0.0/16")
        self.assertIn("vpn.example.com:127.0.0.1", " ".join(argv["argv"]))     # --resolve from sign-in
        self.assertFalse(any("AbC123" in l for l in c.log))                    # cookie never logged
        self.assertTrue((self.rdir / f"{prof.id}.sock").exists())
        c.disconnect_vpn()
        self.assertEqual(c.state, cm.DISCONNECTING)
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED, 20), "\n".join(c.log))
        self.assertEqual(c.detail, "Disconnected")
        self.assertEqual(errors, [])
        self.assertIn(cm.CONNECTING, states)
        self.assertFalse((self.rdir / f"{prof.id}.sock").exists())
        self.assertFalse((self.rdir / f"{prof.id}.pid").exists())
        rec = self.rec.read_text()
        self.assertIn("STOCK connect", rec)
        self.assertIn("STOCK disconnect", rec)

    def test_cisco_connect_and_disconnect(self):
        """Cisco: sign-in (fake openconnect --authenticate, a group chosen), then the real
        helper starts the fake openconnect, which gets the STRAP key and token on stdin only."""
        cookie_file = self.tmp / "cookie"
        for k, v in (("FAKE_OC_GROUPS", "Employees|Contractors"), ("FAKE_OC_COOKIE_FILE", str(cookie_file)),
                     ("FAKE_OC_DTLSDPD", "1")):
            os.environ[k] = self.env[k] = v
        prof = self.store.create_tunnel("cisco", TunnelConfig(kind="cisco", host="vpn.example.com",
                                                              usergroup="staff", networks=["10.20.0.0/16"]))
        c = self.conn = TunnelConnection(prof)
        forms, errors, groups = [], [], []
        c.formRequested.connect(forms.append)
        c.errorOccurred.connect(errors.append)
        c.groupChosen.connect(groups.append)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: forms), c.log)
        c.answer_form(forms[0], {"username": "alice", "password": "secret"})
        self.assertTrue(wait_for(lambda: len(forms) == 2), c.log)
        c.answer_form(forms[1], {"choice": "Employees"})
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED, 20), "\n".join(c.log))
        self.assertEqual((errors, groups), ([], ["Employees"]))
        self.assertEqual(c.local_ip, "10.212.134.200")
        self.assertRegex(cookie_file.read_text(), r"^openconnect_strapkey=[A-Za-z0-9+/]+=*; webvpn=835278264@")
        argv = json.loads((self.tmp / "argv.json").read_text())["argv"]
        self.assertIn("--protocol=anyconnect", argv)
        self.assertEqual(argv[-1], "https://vpn.example.com/")          # no group URL path here
        self.assertFalse(any(a.startswith(("--authgroup", "--usergroup", "--csd")) for a in argv))
        self.assertFalse(any("835278264" in a or "strapkey" in a for a in argv))
        self.assertFalse(any("835278264" in l or "strapkey" in l for l in c.log))
        self.assertTrue(wait_for(lambda: any("DTLS Dead Peer" in l for l in c.log), 3), "\n".join(c.log))
        self.assertEqual(c.state, cm.CONNECTED)                          # DTLS DPD is not a reconnect
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED, 20), "\n".join(c.log))
        self.assertEqual((c.detail, errors), ("Disconnected", []))

    def test_openfortivpn_trust_certificate_with_unremembered_username(self):
        """F9/F14 against the real helper: its validate_tunnel needs the user name in
        tunnel.json for both runs (before and after "Trust and connect")."""
        digest = "f58b0087" + "0" * 48 + "deadbeef"
        os.environ["FAKE_OFV_MODE"] = "cert"
        self.env["FAKE_OFV_MODE"] = "cert"
        prof = self.store.create_tunnel("ofv", TunnelConfig(kind="fortinet", host="vpn.example.com",
                                                            engine="openfortivpn", mode="full"))
        c = self.conn = TunnelConnection(prof)
        forms, errors, certs = [], [], []
        c.formRequested.connect(forms.append)
        c.errorOccurred.connect(errors.append)
        c.certRequested.connect(certs.append)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: forms), c.log)
        c.answer_form(forms[0], {"username": "bob", "password": "secret", "remember_username": False})
        self.assertTrue(wait_for(lambda: certs, 20), "\n".join(c.log))
        self.assertEqual(certs[0].sha256, digest)
        c.answer_cert(certs[0], True)
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED, 20), "\n".join(c.log))
        self.assertEqual(errors, [])
        cfg = TunnelConfig.load(prof.config_path)
        self.assertEqual((cfg.trusted_cert, cfg.username), (digest, ""))
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED, 20), "\n".join(c.log))
        self.assertEqual((c.detail, errors), ("Disconnected", []))
        self.assertEqual(TunnelConfig.load(prof.config_path).username, "")


class ParseTest(unittest.TestCase):
    def test_parse_result(self):
        out = ("COOKIE='SVPNCOOKIE=AbC123%2Bxyz=='\nHOST='127.0.0.1'\n"
               "CONNECT_URL='https://vpn.example.com:10443/'\nFINGERPRINT='" + PIN + "'\nRESOLVE=")
        r = parse_result(out)
        self.assertEqual(r["cookie"], "SVPNCOOKIE=AbC123%2Bxyz==")
        self.assertEqual(r["fingerprint"], PIN)
        self.assertEqual(r["resolve"], "")
        self.assertEqual(parse_result("RESOLVE='vpn.example.com:10.0.0.1'\n")["resolve"],
                         "vpn.example.com:10.0.0.1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
