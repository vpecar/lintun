"""Several VPN connections at once: prompts, routing/overlap warnings, DNS script."""
import ipaddress, os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="lintun-conc-")
os.environ["XDG_RUNTIME_DIR"] = TMP
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QEventLoop, QTimer  # noqa
from PySide6.QtWidgets import QApplication  # noqa
from lintun import connection as cm, mainwindow as mw  # noqa
from lintun.dialogs import CredentialsDialog  # noqa
from lintun.profiles import ProfileStore  # noqa

FAKE = ROOT / "tests" / "fakebin"
cm.find_pkexec = lambda: str(FAKE / "pkexec")
cm.find_openvpn = lambda: str(FAKE / "openvpn")
cm.find_dns_script = lambda: None
app = QApplication.instance() or QApplication([])
HELPER = (ROOT / "lintun/helper/lintun-helper")


def wait_for(pred, timeout=8.0):
    loop = QEventLoop()
    t = QTimer(); t.setInterval(20)
    t.timeout.connect(lambda: pred() and loop.quit()); t.start()
    QTimer.singleShot(int(timeout * 1000), loop.quit)
    loop.exec(); t.stop()
    return pred()


class WindowTest(unittest.TestCase):
    def setUp(self):
        os.environ["FAKE_MODE"] = "ok"
        os.environ.pop("FAKE_PKEXEC_EXIT", None)
        base = Path(tempfile.mkdtemp(dir=TMP))
        os.environ["XDG_CONFIG_HOME"] = str(base / "cfg")
        self.store = ProfileStore()
        for name, extra in (("Alpha", "redirect-gateway def1\n"), ("Beta", "redirect-gateway def1\n"),
                            ("Gamma", "")):
            f = base / f"{name}.ovpn"
            f.write_text(f"client\nremote {name.lower()}.example 1194\n{extra}")
            self.store.import_file(f, name=name)
        self.win = mw.MainWindow(self.store)
        for c in self.win.connections.values():
            c.use_helper = False
        self.win.show()
        self.ids = {p.name: p.id for p in self.store.profiles}

    def tearDown(self):
        for c in self.win.connections.values():
            if c.state != cm.DISCONNECTED:
                c.disconnect_vpn()
        wait_for(lambda: all(c.state == cm.DISCONNECTED for c in self.win.connections.values()))
        for c in self.win.connections.values():
            c._watch_timer.stop()
        self.win._quitting = True
        self.win.close()
        for w in app.topLevelWidgets():
            if isinstance(w, CredentialsDialog):
                w.close()

    def conn(self, name):
        return self.win.connections[self.ids[name]]

    def dialogs(self):
        return [w for w in app.topLevelWidgets() if isinstance(w, CredentialsDialog) and w.isVisible()]

    def test_two_prompts_are_answered_independently(self):
        a, g = self.conn("Alpha"), self.conn("Gamma")
        self.win.connect_profile(a.profile.id)
        self.win.connect_profile(g.profile.id)
        self.assertTrue(wait_for(lambda: len(self.dialogs()) == 2), [c.log for c in (a, g)])
        first = next(d for d in self.dialogs() if d.windowTitle() == "Alpha")
        first.user.setText("alice")
        first.password.setText("good")
        first.accept()
        # Alpha connects while Gamma's dialog is still open.
        self.assertTrue(wait_for(lambda: a.state == cm.CONNECTED), a.log)
        self.assertEqual([d.windowTitle() for d in self.dialogs()], ["Gamma"])
        self.assertNotEqual(g.state, cm.CONNECTED)
        second = self.dialogs()[0]
        second.user.setText("alice")
        second.password.setText("good")
        second.accept()
        self.assertTrue(wait_for(lambda: g.state == cm.CONNECTED), g.log)
        # sidebar lists both
        self.win._update_tray()
        self.assertEqual(self.win.side_status.full_text(), "2 VPNs connected")
        self.assertIn("Alpha: 10.8.0.6", self.win.side_ip.text())
        self.assertEqual(self.win._aggregate(), cm.CONNECTED)

    def test_cancel_one_prompt_keeps_the_other(self):
        a, g = self.conn("Alpha"), self.conn("Gamma")
        self.win.connect_profile(a.profile.id)
        self.win.connect_profile(g.profile.id)
        self.assertTrue(wait_for(lambda: len(self.dialogs()) == 2))
        next(d for d in self.dialogs() if d.windowTitle() == "Alpha").reject()
        self.assertTrue(wait_for(lambda: a.state == cm.DISCONNECTED))
        self.assertEqual([d.windowTitle() for d in self.dialogs()], ["Gamma"])
        self.assertNotEqual(g.state, cm.DISCONNECTED)

    def test_second_full_tunnel_asks_first(self):
        a, b, g = self.conn("Alpha"), self.conn("Beta"), self.conn("Gamma")
        a._set_state(cm.CONNECTED, "Connected")
        asked = []
        with mock.patch.object(mw, "ask", lambda *args, **kw: asked.append(args[2]) or False):
            self.win.connect_profile(b.profile.id)       # full tunnel → warned, cancelled
            self.win.connect_profile(g.profile.id)       # split tunnel → no question
        self.assertEqual(len(asked), 1)
        self.assertIn("Alpha is set to send all your internet traffic", asked[0])
        self.assertEqual(b.state, cm.DISCONNECTED)
        self.assertNotEqual(g.state, cm.DISCONNECTED)
        a._set_state(cm.DISCONNECTED, "")

    def routes(self, devs):
        return mock.patch.object(cm, "route_devices", lambda avoid=(): devs)

    def test_routing_warnings_other_then_direct(self):
        a, b = self.conn("Alpha"), self.conn("Beta")
        for c, dev, t in ((a, "tun0", 1.0), (b, "tun1", 2.0)):
            c.tun_dev, c.connected_since, c.first_up, c.remote_ip = dev, t, t, "203.0.113.9"
            c._set_state(cm.CONNECTED, "Connected")
        notes = []
        self.win._notify = lambda title, msg, warn=False: notes.append(title)
        with self.routes(["tun0", "tun0"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {b.profile.id: ("other", "Alpha")})
        self.assertEqual(self.win._aggregate(), mw.DEGRADED)
        self.assertEqual(self.win._row_text(b), (mw.DEGRADED, "Connected · not carrying traffic"))
        self.win._show_profile(b.profile.id)
        self.assertTrue(self.win.warn_bar.isVisibleTo(self.win))
        self.assertFalse(self.win.warn_btn.isVisibleTo(self.win))      # reconnecting cannot fix it
        self.assertIn("Alpha already carries it", self.win.warn_text.text())
        # Network hiccup: unknown result keeps the warning, and no repeated notification.
        with self.routes(None):
            self.win._check_routes()
        with self.routes(["tun0", "tun0"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {b.profile.id: ("other", "Alpha")})
        # Alpha goes away: Beta's traffic now leaves directly → a second, different alert.
        a._set_state(cm.DISCONNECTED, "")
        with self.routes(["eth0", "eth0"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {b.profile.id: ("direct", "eth0")})
        self.assertEqual([n for n in notes if "traffic" in n], ["Beta: traffic is not going through this VPN"] * 2)
        self.assertIn("goes out directly", self.win.warn_text.text())
        self.assertTrue(self.win.warn_btn.isVisibleTo(self.win))
        with self.routes(["tun1", "tun1"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {})
        b._set_state(cm.DISCONNECTED, "")

    def test_foreign_vpn_owner(self):
        b = self.conn("Beta")
        b.tun_dev = "tun1"
        b._set_state(cm.CONNECTED, "Connected")
        self.win._notify = lambda *a, **k: None
        with self.routes(["wg0", "wg0"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {b.profile.id: ("foreign", "wg0")})
        self.assertIn("does not manage (wg0)", self.win._card_warning(b))
        b._set_state(cm.DISCONNECTED, "")
        self.assertEqual(self.win._route_warned, {})

    def test_reconnecting_lintun_vpn_is_not_foreign(self):
        a, b = self.conn("Alpha"), self.conn("Beta")
        a.tun_dev, b.tun_dev = "tun0", "tun1"
        b._set_state(cm.CONNECTED, "Connected")
        a._set_state(cm.RECONNECTING, "Reconnecting")
        self.win._notify = lambda *x, **k: None
        with self.routes(["tun0", "tun0"]):
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {b.profile.id: ("other", "Alpha")})
        for c in (a, b):
            c._set_state(cm.DISCONNECTED, "")

    def test_one_excluded_probe_is_not_a_leak(self):
        b = self.conn("Beta")
        b.tun_dev = "tun1"
        b._set_state(cm.CONNECTED, "Connected")
        with self.routes(["eth0", "tun1"]):           # one half via LAN (a specific route), one via VPN
            self.win._check_routes()
        self.assertEqual(self.win._route_warned, {})
        b._set_state(cm.DISCONNECTED, "")

    def test_no_reconnect_after_quit(self):
        g = self.conn("Gamma")
        g._set_state(cm.CONNECTED, "Connected")
        self.win._reconnect.add(g.profile.id)
        self.win._quitting = True
        g._set_state(cm.DISCONNECTED, "")
        wait_for(lambda: False, 0.6)
        self.assertEqual(g.state, cm.DISCONNECTED)
        self.win._quitting = False

    def test_hidden_window_prompt_is_attached_on_show(self):
        g = self.conn("Gamma")
        self.win.hide()
        self.win.connect_profile(g.profile.id)
        self.assertTrue(wait_for(lambda: len(self.dialogs()) == 1))
        dlg = self.dialogs()[0]
        self.assertIsNone(dlg.parent())
        self.win.show_window()
        self.assertIs(dlg.parent(), self.win)
        self.assertTrue(dlg.isVisible())
        dlg.reject()

    def test_overlapping_networks(self):
        a, g = self.conn("Alpha"), self.conn("Gamma")
        a.local_net, a.connected_since = ipaddress.ip_network("10.8.0.0/24"), 1.0
        g.local_net, g.connected_since = ipaddress.ip_network("10.8.0.0/24"), 2.0
        a.first_up, g.first_up = 1.0, 2.0
        for c in (a, g):
            c._set_state(cm.CONNECTED, "Connected")
        self.win._notify = lambda *a, **k: None
        with mock.patch.object(cm, "route_devices", lambda avoid=(): None):
            self.win._check_routes()
        self.assertEqual(self.win._overlaps, {g.profile.id: "Alpha"})
        self.assertEqual(self.win._aggregate(), mw.DEGRADED)
        g.local_net = ipaddress.ip_network("10.9.0.0/24")
        with mock.patch.object(cm, "route_devices", lambda avoid=(): None):
            self.win._check_routes()
        self.assertEqual(self.win._overlaps, {})
        for c in (a, g):
            c._set_state(cm.DISCONNECTED, "")

    def test_failed_row_and_toast_queue(self):
        g = self.conn("Gamma")
        self.win._errors[g.profile.id] = "boom"
        self.assertEqual(self.win._row_text(g), (mw.FAILED, "Connection failed"))
        t = self.win.toast
        t.show_text("Alpha: connection failed", "error")
        t.show_text("Beta: connection failed", "error")
        self.assertEqual(t.text(), "Alpha: connection failed")
        self.assertTrue(wait_for(lambda: t.text() == "Beta: connection failed", 3))


class ConnectionFactsTest(unittest.TestCase):
    def test_log_facts_and_full_tunnel(self):
        cfg = Path(TMP) / "split.ovpn"
        cfg.write_text("client\nremote x 1194\n")
        from lintun.profiles import Profile
        c = cm.Connection(Profile(id="facts1", name="F", config=str(cfg)))
        c._note_log_line("TUN/TAP device tun3 opened")
        c._note_log_line("net_addr_v4_add: 10.20.0.6/24 dev tun3")
        self.assertEqual((c.tun_dev, str(c.local_net)), ("tun3", "10.20.0.0/24"))
        self.assertFalse(c.full_tunnel)
        c._note_log_line("PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ping 10'")
        self.assertTrue(c.full_tunnel)
        cfg.write_text('client\nremote x 1194\npull-filter ignore "redirect-gateway"\n')
        self.assertFalse(c.full_tunnel)
        cfg.write_text("client\nremote x 1194\nredirect-gateway def1\n")
        self.assertTrue(c.full_tunnel)
        # IPv6-only redirect does not make it an IPv4 full tunnel
        cfg.write_text("client\nremote x 1194\nredirect-gateway ipv6 !ipv4\n")
        c2 = cm.Connection(Profile(id="facts2", name="F2", config=str(cfg)))
        self.assertFalse(c2.full_tunnel)
        c2._note_log_line("PUSH: Received control message: 'PUSH_REPLY,redirect-gateway ipv6 !ipv4'")
        self.assertFalse(c2.full_tunnel)
        # pushed routes covering everything
        c2._note_log_line("net_route_v4_add: 0.0.0.0/1 via 10.8.0.1 dev [NULL] table 0 metric -1")
        self.assertFalse(c2.full_tunnel)
        c2._note_log_line("net_route_v4_add: 128.0.0.0/1 via 10.8.0.1 dev [NULL] table 0 metric -1")
        self.assertTrue(c2.full_tunnel)
        # DCO device name and net30/p2p addressing
        c2._note_log_line("DCO device tun4 opened")
        c2._note_log_line("net_addr_ptp_v4_add: 10.8.0.6 peer 10.8.0.5 dev tun4")
        self.assertEqual((c2.tun_dev, str(c2.local_net)), ("tun4", "10.8.0.4/30"))

    def test_remembered_full_tunnel_after_rotated_log(self):
        from lintun.profiles import Profile
        cfg = Path(TMP) / "pushed.ovpn"
        cfg.write_text("client\nremote x 1194\n")
        prof = Profile(id="facts3", name="P", config=str(cfg), extra={"full_tunnel": True})
        c = cm.Connection(prof)
        self.assertTrue(c.full_tunnel)            # nothing in the log: use what we saw last time
        c._note_log_line("PUSH: Received control message: 'PUSH_REPLY,route 10.0.0.0 255.0.0.0,ping 10'")
        self.assertFalse(c.full_tunnel)           # the push is known now: it is a split tunnel

    def test_busy_fixed_dev(self):
        with mock.patch("os.path.exists", lambda p: p == "/sys/class/net/tun0"):
            self.assertEqual(cm.busy_fixed_dev("client\ndev tun0\n"), "tun0")
            self.assertIsNone(cm.busy_fixed_dev("client\ndev tun5\n"))
            self.assertIsNone(cm.busy_fixed_dev("client\ndev tun\n"))

    def test_helper_rewrites_busy_dev(self):
        import importlib.machinery, importlib.util
        loader = importlib.machinery.SourceFileLoader("h_conc", str(HELPER))
        spec = importlib.util.spec_from_loader("h_conc", loader)
        H = importlib.util.module_from_spec(spec)
        loader.exec_module(H)
        H.dev_in_use = lambda n: n == "tun0"
        out, notes = H.sanitize("client\ndev tun0\nremote x 1\n", {})
        self.assertIn('dev "tun"', out)
        self.assertTrue(any("tun0 is used by another VPN" in n for n in notes))
        out, _ = H.sanitize("client\ndev tun7\nremote x 1\n", {})
        self.assertIn('dev "tun7"', out)


class DnsScriptTest(unittest.TestCase):
    """dns-resolved.sh with a fake resolvectl."""

    def run_script(self, env, other_links="", d=None):
        d = d or Path(tempfile.mkdtemp(dir=TMP))
        log = d / "calls"
        fake = d / "resolvectl"
        fake.write_text("#!/bin/sh\necho \"$*\" >> %s\n"
                        "[ \"$1\" = domain ] && [ $# = 0 -o $# = 1 ] && printf '%%s' \"$LINKS\"\nexit 0\n" % log)
        fake.chmod(0o755)
        script = d / "dns.sh"
        src = (ROOT / "lintun/dns-resolved.sh").read_text()
        self.state = d / "state"
        src = src.replace("RESOLVECTL=$(command -v resolvectl) || exit 0", f"RESOLVECTL={fake}")
        script.write_text(src.replace("STATE=/run/lintun/dns", f"STATE={self.state}"))
        script.chmod(0o755)
        e = {"dev": "tun1", "script_type": "up", "LINKS": other_links,
             "foreign_option_1": "dhcp-option DNS 10.1.0.1"}
        e.update(env)
        subprocess.run(["/bin/sh", str(script)], env=e, check=True)
        return log.read_text().splitlines() if log.exists() else []

    def test_full_tunnel_takes_all_queries(self):
        calls = self.run_script({"redirect_gateway": "2"},
                                other_links="Link 5 (tun0): ~.\n")
        self.assertIn("domain tun1 ~.", calls)
        self.assertIn("default-route tun1 yes", calls)

    def test_split_tunnel_with_domains_only_its_domains(self):
        calls = self.run_script({"foreign_option_2": "dhcp-option DOMAIN corp.example"})
        self.assertIn("domain tun1 corp.example", calls)
        self.assertIn("default-route tun1 no", calls)
        self.assertFalse(any("~." in c for c in calls))

    def test_split_tunnel_without_domains(self):
        alone = self.run_script({})
        self.assertIn("domain tun1 ~.", alone)
        busy = self.run_script({}, other_links="Link 2 (enp3s0):\nLink 5 (tun0): ~. corp\n")
        self.assertFalse(any(c.startswith("domain tun1") and "~." in c for c in busy), busy)
        self.assertIn("default-route tun1 no", busy)


class DnsHandoverTest(DnsScriptTest):
    def test_full_tunnel_takes_over_and_gives_back(self):
        # split VPN on tun0 has "all queries"; a full tunnel comes up on tun1
        calls = self.run_script({"redirect_gateway": "2"}, other_links="Link 5 (tun0): ~. corp.example\n")
        self.assertIn("domain tun0 corp.example", calls)
        self.assertIn("default-route tun0 no", calls)
        self.assertIn("domain tun1 ~.", calls)
        self.assertEqual((self.state / "tun0.demoted").read_text().split(), ["corp.example"])
        # full tunnel goes down: give it back ("lo" stands in for a link that still exists)
        d = self.state.parent
        (self.state / "tun0.demoted").rename(self.state / "lo.demoted")
        (d / "calls").unlink()
        calls = self.run_script({"script_type": "down"}, other_links="Link 1 (lo):\n", d=d)
        self.assertIn("domain lo ~. corp.example", calls)
        self.assertIn("default-route lo yes", calls)
        self.assertFalse((self.state / "lo.demoted").exists())

    def test_routes_covering_everything_count_as_full(self):
        calls = self.run_script({"route_network_1": "0.0.0.0", "route_netmask_1": "128.0.0.0",
                                 "route_network_2": "128.0.0.0", "route_netmask_2": "128.0.0.0",
                                 "foreign_option_2": "dhcp-option DOMAIN corp.example"})
        self.assertIn("domain tun1 ~. corp.example", calls)

    def test_non_vpn_links_are_ignored(self):
        calls = self.run_script({}, other_links="Link 2 (enp3s0): ~.\n")
        self.assertIn("domain tun1 ~.", calls)

    def test_up_clears_stale_state_for_reused_device(self):
        d = Path(tempfile.mkdtemp(dir=TMP))
        (d / "state").mkdir()
        (d / "state" / "tun1.demoted").write_text("old.example\n")
        self.run_script({"foreign_option_2": "dhcp-option DOMAIN new.example"}, d=d)
        self.assertFalse((d / "state" / "tun1.demoted").exists())

    def test_deferred_split_is_recorded(self):
        self.run_script({}, other_links="Link 5 (tun0): ~.\n")
        self.assertTrue((self.state / "tun1.deferred").exists())


if __name__ == "__main__":
    unittest.main()
