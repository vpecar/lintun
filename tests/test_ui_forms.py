"""Configuration -> VPN: the Type selector, the per-type forms, creating FortiGate /
F5 / IPsec profiles, their settings dialog and the sign-in / certificate prompts."""
import json, os, stat, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="lintun-ui-")
os.environ["XDG_RUNTIME_DIR"] = TMP
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QEventLoop, QObject, QTimer  # noqa
from PySide6.QtWidgets import QApplication  # noqa
from lintun import connection as cm, mainwindow as mw  # noqa
from lintun.dialogs import AuthFormDialog, CertTrustDialog, format_fingerprint, format_pin  # noqa
from lintun.profiles import ProfileStore  # noqa

try:
    from lintun import tunnelcfg  # noqa
    from lintun.tunnel import AuthField, AuthForm, CertInfo  # noqa
    BACKEND = hasattr(ProfileStore, "create_tunnel")
except ImportError:
    BACKEND = False

app = QApplication.instance() or QApplication([])
FAKE = ROOT / "tests" / "fakebin"
cm.find_pkexec = lambda: str(FAKE / "pkexec")
cm.find_openvpn = lambda: str(FAKE / "openvpn")

PEM_CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
PEM_KEY = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"


def wait_for(pred, timeout=3.0):
    loop = QEventLoop()
    t = QTimer(); t.setInterval(20)
    t.timeout.connect(lambda: pred() and loop.quit()); t.start()
    QTimer.singleShot(int(timeout * 1000), loop.quit)
    loop.exec(); t.stop()
    return pred()


class _Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(dir=TMP))
        os.environ["XDG_CONFIG_HOME"] = str(self.base / "cfg")
        self.store = ProfileStore()
        self.win = mw.MainWindow(self.store)
        if self.win.tray:
            self.win.tray.hide()
        self.win.show()
        self.win.show_page(mw.PAGE_ADD)

    def tearDown(self):
        for c in self.win.connections.values():
            t = getattr(c, "_watch_timer", None)
            if t:
                t.stop()
        self.win._quitting = True
        self.win.close()
        for w in app.topLevelWidgets():
            if isinstance(w, (AuthFormDialog, CertTrustDialog)):
                w.close()

    def shown(self, widget) -> bool:
        return widget.isVisibleTo(self.win)

    def set_type(self, kind):
        self.win.set_form_kind(kind)


@unittest.skipUnless(BACKEND, "FortiGate/F5 backend (tunnelcfg, tunnel, create_tunnel) not available yet")
class TypeFormTest(_Base):
    def test_type_switching_shows_the_right_fields(self):
        w = self.win
        self.assertTrue(self.shown(w.ovpn_form))
        self.assertFalse(self.shown(w.tun_form))
        self.assertTrue(self.shown(w.import_card))

        self.set_type("fortinet")
        self.assertFalse(self.shown(w.ovpn_form))
        self.assertTrue(self.shown(w.tun_form))
        self.assertFalse(self.shown(w.import_card))          # importing is for OpenVPN only
        for wdg in (w.n_auth, w.n_realm, w.n_engine, w.n_traffic, w.n_networks, w.n_dns, w.n_port):
            self.assertTrue(self.shown(wdg), wdg)
        for wdg in (w.n_ike, w.n_psk, w.n_localid, w.n_cert, w.n_otp, w.n_otp_ipsec):
            self.assertFalse(self.shown(wdg), wdg)
        w.n_engine.set_value("openfortivpn", emit=True)      # openfortivpn asks for the token up front
        self.assertTrue(self.shown(w.n_otp))
        w.n_auth.set_value("cert", emit=True)
        self.assertTrue(self.shown(w.n_cert) and self.shown(w.n_key))
        w.n_auth.set_value("saml", emit=True)
        self.assertFalse(self.shown(w.n_cert) or self.shown(w.n_user))
        w.n_traffic.set_value("full", emit=True)
        self.assertFalse(self.shown(w.n_networks))

        self.set_type("f5")
        self.assertFalse(self.shown(w.n_realm) or self.shown(w.n_engine) or self.shown(w.n_otp))
        self.assertTrue(self.shown(w.n_auth) and self.shown(w.n_dns))

        self.set_type("fortinet-ipsec")
        for wdg in (w.n_ike, w.n_user, w.n_psk, w.n_localid, w.n_otp_ipsec, w.n_traffic):
            self.assertTrue(self.shown(wdg), wdg)
        for wdg in (w.n_auth, w.n_realm, w.n_engine, w.n_dns, w.n_port):
            self.assertFalse(self.shown(wdg), wdg)
        self.assertFalse(w.n_traffic._buttons["server"].isVisibleTo(w))   # split | full only
        w.n_ike.set_value("ikev2", emit=True)
        self.assertFalse(self.shown(w.n_psk))

        self.set_type("openvpn")
        self.assertTrue(self.shown(w.ovpn_form) and self.shown(w.import_card))
        self.assertTrue(self.shown(w.f_ca) and self.shown(w.f_tls_mode))

    def test_create_fortigate_split_profile(self):
        w = self.win
        self.set_type("fortinet")
        w.n_name.setText("Office Forti")
        w.n_server.setText("vpn.example.com")
        w.n_port.setText("10443")
        w.n_user.setText("alice")
        w.n_realm.setText("staff")
        w.n_networks.setText("10.20.0.5/16, 192.168.50.0/24\nfd00:1::/64")
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        prof = self.store.profiles[-1]
        self.assertEqual((prof.name, prof.kind), ("Office Forti", "fortinet"))
        path = Path(prof.config)
        self.assertEqual(path.name, "tunnel.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        data = json.loads(path.read_text())
        self.assertEqual(data["routing"], {"mode": "split",
                                           "networks": ["10.20.0.0/16", "192.168.50.0/24", "fd00:1::/64"]})
        self.assertEqual((data["host"], data["port"], data["engine"], data["auth"], data["realm"]),
                         ("vpn.example.com", 10443, "openconnect", "password", "staff"))
        self.assertTrue(data["dns"])
        self.assertNotIn("ipsec", data)
        cfg = tunnelcfg.TunnelConfig.load(path)                  # valid for the helper too
        self.assertEqual(cfg.mode, "split")
        # list row and header show the type; the form is cleared
        self.assertEqual(w._rows[prof.id].kind.full_text(), "FortiGate SSL VPN")
        self.assertEqual(w.prof_kind.text(), "FortiGate SSL VPN")
        self.assertEqual(w.n_name.text(), "")
        self.assertIn(prof.id, w.connections)

    def test_invalid_network_shows_inline_error(self):
        w = self.win
        self.set_type("f5")
        w.n_name.setText("Bank")
        w.n_server.setText("f5.example.com")
        w.n_networks.setText("10.0.0.0/8 bogus")
        w._create_clicked()
        self.assertTrue(w.f_err.isVisibleTo(w))
        self.assertIn("bogus", w.f_err_text.text())
        self.assertEqual(self.store.profiles, [])
        w.n_networks.setText("")
        w._create_clicked()
        self.assertIn("network", w.f_err_text.text())
        self.assertEqual(self.store.profiles, [])
        w.n_traffic.set_value("full", emit=True)           # networks not needed now
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        self.assertEqual(json.loads(Path(self.store.profiles[-1].config).read_text())["routing"]["mode"], "full")

    def test_ipsec_profile_keeps_the_psk_out_of_tunnel_json(self):
        w = self.win
        self.set_type("fortinet-ipsec")
        w.n_name.setText("Forti IPsec")
        w.n_server.setText("203.0.113.9")
        w.n_user.setText("bob")
        w.n_localid.setText("dialup")
        w.n_psk.setText("group secret")
        w.n_networks.setText("10.30.0.0/16")
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        prof = self.store.profiles[-1]
        data = json.loads(Path(prof.config).read_text())
        self.assertEqual((data["kind"], data["engine"], data["port"], data["username"]),
                         ("fortinet-ipsec", "charon-cmd", 500, "bob"))
        self.assertEqual(data["ipsec"]["profile"], "ikev1-xauth-psk-am")
        self.assertEqual(data["ipsec"]["identity"], "dialup")
        self.assertNotIn("group secret", Path(prof.config).read_text())
        psk = prof.directory / "ipsec.psk"
        self.assertEqual(psk.read_text(), "group secret")
        self.assertEqual(stat.S_IMODE(psk.stat().st_mode), 0o600)

    def test_certificate_sign_in_copies_the_files(self):
        w = self.win
        cert, key = self.base / "me.crt", self.base / "me.key"
        cert.write_text(PEM_CERT); key.write_text(PEM_KEY)
        self.set_type("fortinet")
        w.n_auth.set_value("cert", emit=True)
        w.n_name.setText("Cert"); w.n_server.setText("vpn.example.com")
        w.n_networks.setText("10.1.0.0/16")
        w._create_clicked()
        self.assertIn("certificate", w.f_err_text.text())       # files not chosen yet
        w.n_cert.edit.setText(str(cert)); w.n_key.edit.setText(str(key))
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        prof = self.store.profiles[-1]
        data = json.loads(Path(prof.config).read_text())
        self.assertEqual((data["client_cert"], data["client_key"]), ("client-cert.pem", "client-key.pem"))
        self.assertTrue((prof.directory / "client-cert.pem").is_file())

    def test_settings_dialog_changes_traffic(self):
        w = self.win
        self.set_type("fortinet")
        w.n_name.setText("Forti"); w.n_server.setText("vpn.example.com")
        w.n_networks.setText("10.20.0.0/16")
        w._create_clicked()
        prof = self.store.profiles[-1]
        data = json.loads(Path(prof.config).read_text())
        data["servercert"] = "pin-sha256:" + "A" * 43 + "="
        tunnelcfg.TunnelConfig.from_json(data).save(prof.config)

        class Dlg(mw.ProfileSettingsDialog):
            def exec(dlg):
                dlg.traffic.set_value("server", emit=True)
                dlg.dns.setChecked(False)
                dlg.forget_cert.setChecked(True)
                dlg.remember.setChecked(True)
                dlg.username.setText("carol")
                return 1

        orig = mw.ProfileSettingsDialog
        mw.ProfileSettingsDialog = Dlg
        try:
            w._show_profile(prof.id)
            w.open_config()                  # "Edit config" opens the settings for these kinds
        finally:
            mw.ProfileSettingsDialog = orig
        data = json.loads(Path(prof.config).read_text())
        self.assertEqual(data["routing"]["mode"], "server")
        self.assertEqual((data["dns"], data["servercert"], data["username"]), (False, "", "carol"))
        self.assertEqual(prof.username, "carol")

    def test_environment_warning_only_for_kinds_in_use(self):
        w = self.win
        orig = (mw.paths.find_openconnect, mw.paths.find_charon_cmd)
        mw.paths.find_openconnect = lambda: None
        mw.paths.find_charon_cmd = lambda: None
        try:
            w._check_environment()
            self.assertNotIn("openconnect", w.env_text.text())
            self.set_type("f5")
            w.n_name.setText("F5"); w.n_server.setText("f5.example.com"); w.n_traffic.set_value("full", emit=True)
            w._create_clicked()
            self.assertIn("openconnect is not installed", w.env_text.text())
            self.assertNotIn("charon-cmd", w.env_text.text())
        finally:
            mw.paths.find_openconnect, mw.paths.find_charon_cmd = orig


class SettingsDialogTest(_Base):
    """Profile settings of the FortiGate / F5 / IPsec kinds (review findings F8, F19, F23, F24)."""

    def make(self, kind="fortinet", **extra):
        w = self.win
        self.set_type(kind)
        w.n_name.setText("P"); w.n_server.setText("vpn.example.com")
        w.n_user.setText(extra.pop("user", "bob"))
        w.n_networks.setText("10.20.0.0/16")
        for name, value in extra.items():
            getattr(w, name).setText(value)
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        return self.store.profiles[-1]

    def edit(self, prof, change):
        """Open the settings, let ``change(dlg)`` fill them, press Save (the real accept)."""
        seen = {}

        class Dlg(mw.ProfileSettingsDialog):
            def exec(dlg):
                if "dlg" in seen:             # the dialog was kept open after an error
                    return 0
                seen["dlg"] = dlg
                change(dlg)
                dlg.accept()
                seen["error"] = dlg.error_text.text() if dlg.error_bar.isVisibleTo(dlg) else ""
                return dlg.result() or (0 if seen["error"] else 1)

        orig = mw.ProfileSettingsDialog
        mw.ProfileSettingsDialog = Dlg
        try:
            self.win._show_profile(prof.id)
            self.win.edit_profile()
        finally:
            mw.ProfileSettingsDialog = orig
        return seen

    def saved(self, prof):
        return json.loads(Path(prof.config).read_text())

    # F24
    def test_hidden_networks_text_does_not_block_save(self):
        prof = self.make("fortinet")

        def change(dlg):
            dlg.networks.setText("10.0.0.0/8 intranet")
            dlg.traffic.set_value("full", emit=True)
        seen = self.edit(prof, change)
        self.assertEqual(seen["error"], "")
        self.assertEqual(self.saved(prof)["routing"], {"mode": "full", "networks": ["10.20.0.0/16"]})

    def test_bad_network_still_rejected_for_split(self):
        prof = self.make("fortinet")
        seen = self.edit(prof, lambda dlg: dlg.networks.setText("10.0.0.0/8 intranet"))
        self.assertIn("intranet", seen["error"])
        self.assertEqual(self.saved(prof)["routing"]["networks"], ["10.20.0.0/16"])

    def test_hidden_ipv6_network_does_not_block_ipsec_save(self):
        prof = self.make("fortinet-ipsec")

        def change(dlg):
            dlg.networks.setText("fd00::/64")
            dlg.traffic.set_value("full", emit=True)
        seen = self.edit(prof, change)
        self.assertEqual(seen["error"], "")
        self.assertEqual(self.saved(prof)["routing"]["mode"], "full")

    # F23
    def test_ipsec_without_remembered_username_saves_and_stays_unremembered(self):
        prof = self.make("fortinet-ipsec")
        prof.remember_username, prof.username = False, ""
        self.store.save()
        cfg = tunnelcfg.TunnelConfig.load(prof.config)
        cfg.username = ""                                  # as the connection leaves it after "hello"
        cfg.save(prof.config)
        seen = self.edit(prof, lambda dlg: dlg.networks.setText("10.20.0.0/16, 10.40.0.0/16"))
        self.assertEqual(seen["error"], "")
        data = self.saved(prof)
        self.assertEqual(data["routing"]["networks"], ["10.20.0.0/16", "10.40.0.0/16"])
        self.assertEqual(data["username"], "")
        self.assertFalse(prof.remember_username)
        self.assertEqual(prof.username, "")
        # Typing a username is a choice to keep it.
        seen = self.edit(prof, lambda dlg: dlg.username.setText("erin"))
        self.assertEqual(seen["error"], "")
        self.assertEqual(self.saved(prof)["username"], "erin")
        self.assertTrue(prof.remember_username)
        self.assertEqual(prof.username, "erin")

    def test_ipsec_remembered_username_is_required(self):
        prof = self.make("fortinet-ipsec")
        seen = self.edit(prof, lambda dlg: dlg.username.setText(""))
        self.assertIn("username", seen["error"])
        self.assertEqual(self.saved(prof)["username"], "bob")

    # F8 (UI part)
    def test_ipsec_proposals_in_form_and_settings(self):
        w = self.win
        self.set_type("fortinet-ipsec")
        self.assertTrue(self.shown(w.n_ike_proposal) and self.shown(w.n_esp_proposal))
        self.set_type("fortinet")
        self.assertFalse(self.shown(w.n_esp_proposal))
        prof = self.make("fortinet-ipsec", n_esp_proposal=" AES256-SHA256-MODP2048 ")
        sec = self.saved(prof)["ipsec"]
        self.assertEqual((sec["ike_proposal"], sec["esp_proposal"]), ("", "aes256-sha256-modp2048"))
        self.assertEqual(w.n_esp_proposal.text(), "")          # cleared with the form

        def change(dlg):
            self.assertEqual(dlg.esp_proposal.text(), "aes256-sha256-modp2048")
            dlg.ike_proposal.setText("aes128-sha1-modp1536")
            dlg.esp_proposal.setText("")
        seen = self.edit(prof, change)
        self.assertEqual(seen["error"], "")
        sec = self.saved(prof)["ipsec"]
        self.assertEqual((sec["ike_proposal"], sec["esp_proposal"]), ("aes128-sha1-modp1536", ""))
        seen = self.edit(prof, lambda dlg: dlg.esp_proposal.setText("-aes; reboot"))
        self.assertIn("ESP proposal", seen["error"])
        self.assertEqual(self.saved(prof)["ipsec"]["esp_proposal"], "")

    def test_invalid_proposal_in_create_form(self):
        w = self.win
        self.set_type("fortinet-ipsec")
        w.n_name.setText("P"); w.n_server.setText("vpn.example.com"); w.n_user.setText("bob")
        w.n_networks.setText("10.20.0.0/16")
        w.n_ike_proposal.setText("--bad")
        w._create_clicked()
        self.assertIn("IKE proposal", w.f_err_text.text())
        self.assertEqual(self.store.profiles, [])

    def test_settings_dialog_hides_proposals_for_other_kinds(self):
        prof = self.make("f5")
        seen = self.edit(prof, lambda dlg: None)
        self.assertIsNone(seen["dlg"].esp_proposal)
        self.assertEqual(seen["error"], "")

    # F19 (GUI side)
    def test_save_keeps_what_a_connection_wrote_meanwhile(self):
        prof = self.make("fortinet")
        pin = "pin-sha256:" + "B" * 43 + "="

        def change(dlg):
            # While the dialog is open, the connecting profile trusts the certificate.
            cfg = tunnelcfg.TunnelConfig.load(prof.config)
            cfg.servercert = pin
            cfg.save(prof.config)
            dlg.networks.setText("10.20.0.0/16\n172.16.0.0/12")
        seen = self.edit(prof, change)
        self.assertEqual(seen["error"], "")
        data = self.saved(prof)
        self.assertEqual(data["servercert"], pin)
        self.assertEqual(data["routing"]["networks"], ["10.20.0.0/16", "172.16.0.0/12"])

    def test_connect_judges_full_tunnel_by_saved_settings(self):
        prof = self.make("fortinet")
        conn = self.win.connections[prof.id]
        self.assertFalse(conn.expects_full_tunnel)             # caches the split config
        cfg = tunnelcfg.TunnelConfig.load(prof.config)
        cfg.mode = "full"
        cfg.save(prof.config)                                  # saved while it was busy

        class Other(QObject):
            def __init__(self):
                super().__init__()
                self.profile = type("P", (), {"name": "Home", "id": "x", "kind": "openvpn"})()
                self.state, self.full_tunnel, self.routing_ok, self.expects_full_tunnel = \
                    cm.CONNECTED, True, True, True
        self.win.connections["x"] = Other()
        asked = []
        orig = mw.ask
        mw.ask = lambda *a, **k: asked.append(a) or False
        try:
            self.win.connect_profile(prof.id)
        finally:
            mw.ask = orig
            self.win.connections.pop("x", None)
        self.assertEqual(len(asked), 1)
        self.assertEqual(conn.state, cm.DISCONNECTED)


@unittest.skipUnless(BACKEND, "Cisco backend not available")
class CiscoFormTest(_Base):
    """Configuration -> VPN for Cisco AnyConnect, its settings and the saved group."""

    def make(self, server="vpn.example.com", **fields):
        w = self.win
        self.set_type("cisco")
        w.n_name.setText("Office Cisco")
        w.n_server.setText(server)
        w.n_traffic.set_value("full", emit=True)
        for name, value in fields.items():
            getattr(w, name).setText(value)
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        prof = self.store.profiles[-1]
        return prof, json.loads(Path(prof.config).read_text())

    def test_rows_and_type_selector_fit(self):
        w = self.win
        w.resize(w.minimumSize())
        app.processEvents()
        self.set_type("cisco")
        app.processEvents()
        for wdg in (w.n_auth, w.n_user, w.n_group, w.n_usergroup, w.n_csd, w.n_useragent, w.n_traffic,
                    w.n_dns, w.n_port):
            self.assertTrue(self.shown(wdg), wdg)
        for wdg in (w.n_realm, w.n_engine, w.n_otp, w.n_ike, w.n_psk, w.n_cert):
            self.assertFalse(self.shown(wdg), wdg)
        w.n_auth.set_value("saml", emit=True)
        self.assertFalse(self.shown(w.n_csd) or self.shown(w.n_user))
        self.assertTrue(self.shown(w.n_group) and self.shown(w.n_usergroup))
        w.n_auth.set_value("cert", emit=True)
        self.assertTrue(self.shown(w.n_cert) and self.shown(w.n_csd))
        self.set_type("f5")
        self.assertFalse(self.shown(w.n_group) or self.shown(w.n_csd) or self.shown(w.n_useragent))
        # Four types (FortiGate with SSL VPN | IPsec tabs) at the minimum window width: every
        # button whole and inside the window.
        for kind in ("fortinet-ipsec", "cisco", "f5", "fortinet", "openvpn"):   # each one selected (bold) once
            self.set_type(kind)
            app.processEvents()
        self.set_type("fortinet-ipsec")
        app.processEvents()
        self.assertEqual([k for k, _ in mw.VPN_TYPES], ["openvpn", "fortigate", "f5", "cisco"])
        self.assertEqual([k for k, _ in mw.FORTIGATE_TABS], ["fortinet", "fortinet-ipsec"])
        self.assertTrue(self.shown(w.f_forti))
        for key, btn in [*w.f_type._buttons.items(), *w.f_forti._buttons.items()]:
            left = btn.mapTo(w, btn.rect().topLeft()).x()
            self.assertTrue(btn.isVisibleTo(w), key)
            self.assertGreaterEqual(btn.width(), btn.sizeHint().width(), key)
            self.assertLessEqual(left + btn.width(), w.width() - 20, key)

    def test_fortigate_tabs_by_clicking(self):
        w = self.win
        self.assertFalse(self.shown(w.f_forti))
        w.f_type._buttons["fortigate"].click()
        self.assertTrue(self.shown(w.f_forti))
        self.assertEqual(w.form_kind(), "fortinet")            # SSL VPN is the first tab
        self.assertTrue(self.shown(w.n_engine) and not self.shown(w.n_ike))
        w.f_forti._buttons["fortinet-ipsec"].click()
        self.assertEqual(w.form_kind(), "fortinet-ipsec")
        self.assertTrue(self.shown(w.n_ike) and not self.shown(w.n_engine))
        w.f_type._buttons["f5"].click()
        self.assertFalse(self.shown(w.f_forti))
        self.assertEqual(w.form_kind(), "f5")
        w.f_type._buttons["fortigate"].click()                 # the tab chosen before is kept
        self.assertEqual(w.form_kind(), "fortinet-ipsec")

    def test_create_with_group_url_split_from_the_server(self):
        prof, data = self.make("https://vpn.example.com/employees", n_group="Employees",
                               n_useragent="AnyConnect Linux 4.10", n_user="alice")
        self.assertEqual((prof.kind, data["kind"], data["engine"], data["host"], data["port"]),
                         ("cisco", "cisco", "openconnect", "vpn.example.com", 443))
        self.assertEqual((data["authgroup"], data["usergroup"], data["useragent"], data["csd"]),
                         ("Employees", "employees", "AnyConnect Linux 4.10", False))
        self.assertEqual(self.win._rows[prof.id].kind.full_text(), "Cisco AnyConnect")
        tunnelcfg.TunnelConfig.load(prof.config)

    def test_hostscan_switch_and_bad_user_agent(self):
        w = self.win
        self.set_type("cisco")
        w.n_csd.setChecked(True)
        _prof, data = self.make()
        self.assertTrue(data["csd"])
        self.set_type("cisco")
        w.n_name.setText("X"); w.n_server.setText("vpn.example.com")
        w.n_traffic.set_value("full", emit=True)
        w.n_useragent.setText("-bad")
        w._create_clicked()
        self.assertIn("user agent", w.f_err_text.text())
        w.n_useragent.setText("")
        w.n_auth.set_value("saml", emit=True)
        w.n_csd.setChecked(True)                           # hidden for single sign-on: not saved
        w._create_clicked()
        data = json.loads(Path(self.store.profiles[-1].config).read_text())
        self.assertEqual((data["auth"], data["csd"]), ("saml", False))

    def test_settings_dialog_edits_the_cisco_fields(self):
        prof, _ = self.make(n_group="Employees")

        def change(dlg):
            dlg.group.setText("")
            dlg.usergroup.setText("/staff/")
            dlg.useragent.setText("UA 2")
            dlg.csd.setChecked(True)
        SettingsDialogTest.edit(self, prof, change)
        data = json.loads(Path(prof.config).read_text())
        self.assertEqual((data["authgroup"], data["usergroup"], data["useragent"], data["csd"]),
                         ("", "staff", "UA 2", True))

    def test_group_chosen_while_signing_in_is_saved(self):
        prof, _ = self.make()
        conn = self.win.connections[prof.id]
        conn.groupChosen.emit("Contractors")
        self.assertTrue(wait_for(lambda: json.loads(Path(prof.config).read_text())["authgroup"]))
        self.assertEqual(json.loads(Path(prof.config).read_text())["authgroup"], "Contractors")
        self.assertIn("[gui] Saved group “Contractors” in the profile", conn.log)
        conn.groupChosen.emit("Employees")                  # a group is set now: kept
        app.processEvents()
        self.assertEqual(json.loads(Path(prof.config).read_text())["authgroup"], "Contractors")

    def test_group_saved_while_the_settings_are_open_is_kept(self):
        """Review F15: Save writes back only the Cisco fields the user changed."""
        prof, _ = self.make()

        def change(dlg):
            self.win._save_group(prof.id, "Employees")    # a sign-in finished meanwhile
            dlg.useragent.setText("UA 3")
        SettingsDialogTest.edit(self, prof, change)
        data = json.loads(Path(prof.config).read_text())
        self.assertEqual((data["authgroup"], data["useragent"]), ("Employees", "UA 3"))

    def test_pasted_addresses_are_split(self):
        """Review F16: scheme, port, [IPv6] and a trailing slash are taken apart."""
        cases = {
            "https://vpn.example.com": ("vpn.example.com", 443, ""),
            "https://vpn.example.com/": ("vpn.example.com", 443, ""),
            "HTTPS://vpn.example.com/employees": ("vpn.example.com", 443, "employees"),
            "vpn.example.com:8443/employees": ("vpn.example.com", 8443, "employees"),
            "http://vpn.example.com/employees": ("vpn.example.com", 443, "employees"),
            "https://[2001:db8::1]/emp": ("2001:db8::1", 443, "emp"),
            "https://[2001:db8::1]:4443/": ("2001:db8::1", 4443, ""),
            "2001:db8::1": ("2001:db8::1", 443, ""),
        }
        for text, want in cases.items():
            with self.subTest(text=text):
                self.win.n_port.setText("443")
                self.win.n_usergroup.setText("")
                _prof, data = self.make(text)
                self.assertEqual((data["host"], data["port"], data["usergroup"]), want)

    def test_conflicting_group_paths_are_reported(self):
        """Review F17: a path in Server that differs from Group URL path is not dropped."""
        w = self.win
        self.set_type("cisco")
        w.n_name.setText("X")
        w.n_usergroup.setText("employees")
        w.n_server.setText("vpn.example.com/contractors")
        w.n_traffic.set_value("full", emit=True)
        n = len(self.store.profiles)
        w._create_clicked()
        self.assertTrue(w.f_err.isVisibleTo(w))
        self.assertIn("contractors", w.f_err_text.text())
        self.assertEqual(len(self.store.profiles), n)
        w.n_server.setText("vpn.example.com/employees")    # the same path: fine
        w._create_clicked()
        self.assertFalse(w.f_err.isVisibleTo(w), w.f_err_text.text())
        data = json.loads(Path(self.store.profiles[-1].config).read_text())
        self.assertEqual((data["host"], data["usergroup"]), ("vpn.example.com", "employees"))

    def test_notification_text_is_plain(self):
        """Review F1: gateway text in a desktop notification cannot carry markup or
        bidi overrides."""
        t = mw.notify_text('VPN unavailable: <a href="https://evil/x">click</a>\u202e & more')
        self.assertNotIn("<a", t)
        self.assertNotIn("\u202e", t)
        self.assertIn("&lt;a href=", t)
        self.assertIn("&amp; more", t)

    def test_environment_warning_and_credits_mention_cisco(self):
        w = self.win
        orig = mw.paths.find_openconnect
        mw.paths.find_openconnect = lambda: None
        try:
            self.make()
            w._check_environment()
            self.assertIn("Cisco AnyConnect", w.env_text.text())
        finally:
            mw.paths.find_openconnect = orig


class _FakeConn(QObject):
    """Stands in for a TunnelConnection waiting for an answer."""

    def __init__(self, profile):
        super().__init__()
        self.profile, self.busy, self.session = profile, True, 1
        self.state = cm.STARTING
        self.answers = []

    def answer_form(self, form, values):
        self.answers.append(("form", values))

    def answer_cert(self, info, trust):
        self.answers.append(("cert", trust))


@unittest.skipUnless(BACKEND, "FortiGate/F5 backend (tunnel data classes) not available yet")
class PromptTest(_Base):
    def setUp(self):
        super().setUp()
        f = self.base / "a.ovpn"
        f.write_text("client\nremote a.example 1194\n")
        self.prof, _ = self.store.import_file(f, name="Alpha")
        self.fake = _FakeConn(self.prof)
        self.win.connections[self.prof.id] = self.fake

    def tearDown(self):
        self.win.connections.pop(self.prof.id, None)
        super().tearDown()

    def dialogs(self, cls):
        return [d for d in self.win._dialogs.get(self.prof.id, []) if isinstance(d, cls)]

    def test_form_answer_and_remember_username(self):
        form = AuthForm("Sign in", "Enter your FortiGate credentials.",
                        [AuthField("username", "Username"), AuthField("password", "Password", "password")],
                        error="Wrong password.")
        self.win._on_form(self.prof.id, form)
        dlg = self.dialogs(AuthFormDialog)[0]
        dlg._inputs["username"].setText("dave")
        dlg._inputs["password"].setText("pw")
        dlg.remember.setChecked(True)
        dlg.accept()
        self.assertTrue(wait_for(lambda: self.fake.answers))
        self.assertEqual(self.fake.answers, [("form", {"username": "dave", "password": "pw"})])
        self.assertEqual(self.prof.username, "dave")

    def test_newer_form_replaces_older_and_cancel_answers_none(self):
        form = AuthForm("Code", "Enter the code.", [AuthField("code", "Code")])
        self.win._on_form(self.prof.id, form)
        self.win._on_form(self.prof.id, form)
        self.assertTrue(wait_for(lambda: len(self.dialogs(AuthFormDialog)) == 1))
        self.assertEqual(self.fake.answers, [])          # the replaced dialog does not answer
        self.dialogs(AuthFormDialog)[0].reject()
        self.assertTrue(wait_for(lambda: self.fake.answers))
        self.assertEqual(self.fake.answers, [("form", None)])

    def test_stale_session_is_not_answered(self):
        self.win._on_cert(self.prof.id, CertInfo("vpn.example.com", "ab" * 32, "", "self-signed", None))
        dlg = self.dialogs(CertTrustDialog)[0]
        self.fake.session = 2                             # the attempt that asked is over
        dlg.accept()
        app.processEvents()
        self.assertEqual(self.fake.answers, [])

    def test_cert_trust(self):
        info = CertInfo("vpn.example.com", "4a5178db" * 8, "pin-sha256:" + "E" * 43 + "=", "unknown issuer",
                        None)
        self.win._on_cert(self.prof.id, info)
        dlg = self.dialogs(CertTrustDialog)[0]
        self.assertFalse(dlg.ok_button.isDefault())        # Enter must not trust a certificate
        dlg.accept()
        self.assertTrue(wait_for(lambda: self.fake.answers))
        self.assertEqual(self.fake.answers, [("cert", True)])


@unittest.skipUnless(BACKEND, "FortiGate/F5 backend (tunnel data classes) not available yet")
class CertTrustLayoutTest(unittest.TestCase):
    """F21: nothing in the certificate dialog may be cut off."""

    def check(self, info):
        from lintun import theme
        from lintun.profiles import Profile
        from PySide6.QtWidgets import QLabel
        old = app.styleSheet()
        app.setStyleSheet(theme.qss())             # the real paddings and fonts
        prof = Profile.__new__(Profile)
        prof.name = "Office"
        dlg = CertTrustDialog(prof, info)
        try:
            dlg.show()
            app.processEvents()
            lay = dlg.layout()
            self.assertGreaterEqual(dlg.width(), lay.minimumSize().width())
            self.assertGreaterEqual(dlg.height(), lay.totalHeightForWidth(dlg.width()))
            for lbl in dlg.findChildren(QLabel):
                if lbl.isVisible() and lbl.wordWrap() and lbl.text():
                    self.assertGreaterEqual(lbl.height(), lbl.heightForWidth(lbl.width()), lbl.text())
                    self.assertGreaterEqual(lbl.width(), lbl.minimumSizeHint().width(), lbl.text())
            return dlg
        finally:
            dlg.close()
            app.setStyleSheet(old)

    def test_long_reason_host_and_unbreakable_pin(self):
        info = CertInfo("very-long-gateway-hostname.internal.corporate-network.example.com", "4a5178db" * 8,
                        "pin-sha256:" + "AbCdEfGhIj" * 4 + "xyz=",
                        "The certificate is not signed by an authority your system trusts.", None)
        self.check(info)

    def test_pin_only(self):
        self.check(CertInfo("vpn.example.com", "", "pin-sha256:" + "QwErTyUiOp" * 4 + "abc=",
                            "The certificate has expired.", None))


class FingerprintTest(unittest.TestCase):
    def test_pin_in_two_lines(self):
        pin = "pin-sha256:" + "AbCdEfGhIj" * 4 + "xyz="
        text = format_pin(pin)
        self.assertEqual(text.replace("\n", ""), pin)
        self.assertEqual(len(text.split("\n")), 2)
        self.assertTrue(all(len(line) <= 34 for line in text.split("\n")))
        self.assertEqual(format_pin("pin-sha256:short"), "pin-sha256:short")

    def test_pairs_in_two_lines(self):
        fp = format_fingerprint("4a5178db" * 8)
        lines = fp.split("\n")
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("4A:51:78:DB:"))
        self.assertEqual(len(lines[0].split(":")), 16)


if __name__ == "__main__":
    unittest.main()
