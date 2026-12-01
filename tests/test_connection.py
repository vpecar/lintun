"""End-to-end tests of Connection against a fake openvpn/pkexec."""
import os, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="lintun-test-")
os.environ["XDG_RUNTIME_DIR"] = TMP
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QCoreApplication, QEventLoop, QTimer  # noqa
from lintun import connection as cm  # noqa
from lintun.profiles import Profile  # noqa

FAKE = ROOT / "tests" / "fakebin"
cm.find_pkexec = lambda: str(FAKE / "pkexec")
cm.find_openvpn = lambda: str(FAKE / "openvpn")
cm.find_dns_script = lambda: None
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


class ConnTest(unittest.TestCase):
    def make(self, mode="ok", pkexec_exit=None):
        os.environ["FAKE_MODE"] = mode
        os.environ.pop("FAKE_PKEXEC_EXIT", None)
        if pkexec_exit: os.environ["FAKE_PKEXEC_EXIT"] = str(pkexec_exit)
        cfg = Path(TMP) / "client.ovpn"; cfg.write_text("client\nremote example 1194\n")
        c = cm.Connection(Profile(id=f"t{self._testMethodName[-6:]}", name="T", config=str(cfg)))
        c.use_helper = False          # never touch a real installed helper
        self.states, self.errors, self.reqs = [], [], []
        c.stateChanged.connect(lambda s, d: self.states.append(s))
        c.errorOccurred.connect(self.errors.append)
        c.passwordRequested.connect(self.reqs.append)
        return c

    def test_connect_auth_retry_disconnect(self):
        c = self.make()
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs), c.log)
        c.send_credentials(self.reqs[0], "alice", "bad")
        self.assertTrue(wait_for(lambda: len(self.reqs) == 2), c.log)
        c.send_credentials(self.reqs[1], "alice", "good")
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED), c.log)
        self.assertEqual(c.local_ip, "10.8.0.6")
        self.assertEqual(c.remote_ip, "203.0.113.5")
        self.assertTrue(wait_for(lambda: c.bytes_in == 1234))
        self.assertTrue(any(l.startswith("2") for l in c.log))   # log history arrived
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(self.errors, [])
        self.assertFalse(os.path.exists(c.socket_path))
        self.assertEqual(self.states.count(cm.CONNECTED), 1)

    def test_helper_mode(self):
        from lintun import paths
        hdir = Path(TMP) / "helper-run"
        os.environ["FAKE_HELPER_DIR"] = str(hdir)
        saved = (paths.helper_path, paths.helper_installed, paths.helper_runtime_dir)
        paths.helper_path = lambda: str(FAKE / "helper")
        paths.helper_installed = lambda: True
        paths.helper_runtime_dir = lambda: hdir
        try:
            c = self.make()
            c.use_helper = True
            c.connect_vpn()
            self.assertTrue(c.helper_mode)
            self.assertEqual(c.socket_path, str(hdir / f"{c.profile.id}.sock"))
            self.assertTrue(wait_for(lambda: self.reqs), c.log)
            self.assertTrue(any(l.startswith("[helper] Options not allowed") for l in c.log), c.log)
            c.send_credentials(self.reqs[0], "alice", "good")
            self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED), c.log)
            # A new GUI session finds the tunnel in the helper's directory.
            c.shutdown_detach()
            c2 = cm.Connection(c.profile)
            self.assertTrue(c2.try_reattach())
            self.assertTrue(c2.helper_mode)
            self.assertTrue(wait_for(lambda: c2.state == cm.CONNECTED), c2.log)
            c2.disconnect_vpn()
            self.assertTrue(wait_for(lambda: c2.state == cm.DISCONNECTED), c2.log)
            self.assertEqual(self.errors, [])
        finally:
            paths.helper_path, paths.helper_installed, paths.helper_runtime_dir = saved

    def test_needstr_error_fails(self):
        c = self.make()
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs))
        c.answer_input("name", "value")
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and self.errors), c.log)
        self.assertIn("rejected", self.errors[0])

    def test_pkexec_dismissed(self):
        c = self.make(pkexec_exit=126)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and len(self.states) > 1), c.log)
        self.assertEqual(c.detail, "Authorisation cancelled")
        self.assertEqual(self.errors, [])

    def test_pkexec_denied(self):
        c = self.make(pkexec_exit=127)
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and self.errors), c.log)
        self.assertIn("Not authorised", self.errors[0])

    def test_cancel_at_polkit_dialog(self):
        os.environ["FAKE_MODE"] = "ok"
        c = self.make(pkexec_exit=126)
        os.environ["FAKE_PKEXEC_EXIT"] = "0"   # sleeps 0.3 then exits 0
        c.connect_vpn()
        c.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(self.errors, [])

    def test_daemon_directive_refused(self):
        c = self.make()
        c.profile.config_path.write_text("client\nremote x 1194\ndaemon\n")
        c.connect_vpn()
        self.assertEqual(c.state, cm.DISCONNECTED)
        self.assertIn("daemon", self.errors[0])

    def test_bad_config(self):
        c = self.make(mode="badconfig")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and self.errors), c.log)
        self.assertIn("Options error", self.errors[0])
        self.assertTrue(any("Options error" in l for l in c.log))

    def test_auth_failure_exit(self):
        c = self.make(mode="authexit")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs))
        c.send_credentials(self.reqs[0], "alice", "bad")
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and self.errors), c.log)
        self.assertIn("Authentication failed", self.errors[0])

    def test_unexpected_exit(self):
        c = self.make(mode="drop")
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs))
        c.send_credentials(self.reqs[0], "alice", "good")
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED and self.errors, 10), c.log)
        self.assertIn("server went away", self.errors[0])

    def test_cancel_credentials(self):
        c = self.make()
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs))
        c.cancel_credentials()
        self.assertTrue(wait_for(lambda: c.state == cm.DISCONNECTED), c.log)
        self.assertEqual(self.errors, [])

    def test_reattach(self):
        c = self.make()
        c.connect_vpn()
        self.assertTrue(wait_for(lambda: self.reqs))
        c.send_credentials(self.reqs[0], "alice", "good")
        self.assertTrue(wait_for(lambda: c.state == cm.CONNECTED))
        c.shutdown_detach()   # GUI quits, tunnel keeps running
        c2 = cm.Connection(c.profile)
        s2 = []
        c2.stateChanged.connect(lambda st, d: s2.append((st, c2.replaying)))
        self.assertTrue(c2.try_reattach())
        self.assertTrue(wait_for(lambda: c2.state == cm.CONNECTED), c2.log)
        self.assertEqual(s2[-1], (cm.CONNECTED, True))   # applied once, during replay
        c2.disconnect_vpn()
        self.assertTrue(wait_for(lambda: c2.state == cm.DISCONNECTED), c2.log)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class StaleReattachTest(unittest.TestCase):
    def test_stale_socket_file(self):
        cfg = Path(TMP) / "client.ovpn"; cfg.write_text("client\nremote x 1\n")
        c = cm.Connection(Profile(id="stale1", name="S", config=str(cfg)))
        Path(c.socket_path).write_text("")
        Path(c.pid_path).write_text("999999")
        self.assertFalse(c.try_reattach())
        self.assertFalse(os.path.exists(c.socket_path))
