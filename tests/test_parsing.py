"""Unit tests for protocol parsing and profile import."""
import os, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
TMP = tempfile.mkdtemp(prefix="lintun-parse-")
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"

from lintun import management as mg  # noqa
from lintun.profiles import ProfileStore, _split_args, referenced_files  # noqa


class ManagementTest(unittest.TestCase):
    def test_quote(self):
        self.assertEqual(mg.quote('a"b\\c'), '"a\\"b\\\\c"')
        with self.assertRaises(ValueError):
            mg.quote("a\nb")

    def test_state(self):
        st = mg.parse_state("1700000000,CONNECTED,SUCCESS,10.8.0.2,1.2.3.4,1194,192.168.1.5,50000,fd00::2")
        self.assertEqual((st.name, st.local_ip, st.remote_ip, st.remote_port, st.local_ipv6),
                         ("CONNECTED", "10.8.0.2", "1.2.3.4", "1194", "fd00::2"))
        self.assertIsNone(mg.parse_state("1700000000,I,some log"))

    def test_need(self):
        r = mg.parse_need("Need 'Auth' username/password")
        self.assertTrue(r.need_username)
        self.assertEqual(r.kind, "Auth")
        r = mg.parse_need("Need 'Private Key' password")
        self.assertFalse(r.need_username)
        r = mg.parse_need("Need 'Auth' username/password SC:1,Enter PIN")
        self.assertEqual((r.static_challenge, r.challenge_echo), ("Enter PIN", True))
        cmds = mg.credential_commands(r, "bob", "pw", "123")
        self.assertEqual(cmds[1], 'password "Auth" "SCRV1:%s:%s"' % (mg.b64("pw"), mg.b64("123")))

    def test_crv1(self):
        m = mg.VERIFY_FAILED_RE.match(
            "Verification Failed: 'Auth' ['CRV1:R,E:Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l:Y3Ix:Please enter token PIN']")
        flags, sid, user, text = mg.parse_crv1(m.group(2))
        self.assertEqual((flags, sid, user, text),
                         ("R,E", "Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l", "cr1", "Please enter token PIN"))
        req = mg.PasswordRequest("Auth", True, crv1_state=sid, crv1_username=user)
        self.assertEqual(mg.credential_commands(req, "", "", "8675309"),
                         ['username "Auth" "cr1"',
                          'password "Auth" "CRV1::Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l::8675309"'])

    def test_infomsg(self):
        self.assertEqual(mg.parse_infomsg("WEB_AUTH::https://x/y?a=b"), ("url", "https://x/y?a=b"))
        self.assertEqual(mg.parse_infomsg("WEB_AUTH:external:https://x"), ("url", "https://x"))
        self.assertEqual(mg.parse_infomsg("WEB_AUTH:https://x"), ("url", "https://x"))
        self.assertEqual(mg.parse_infomsg("OPEN_URL:https://x"), ("url", "https://x"))
        self.assertEqual(mg.parse_infomsg("CR_TEXT:R,E:Enter code"), ("crtext", (True, "Enter code")))
        self.assertIsNone(mg.parse_infomsg("OpenVPN Management Interface"))


class ProfileTest(unittest.TestCase):
    def test_split(self):
        self.assertEqual(_split_args('ca "my ca.crt" # c'), ["ca", "my ca.crt"])
        self.assertEqual(_split_args("remote host 1194 udp"), ["remote", "host", "1194", "udp"])

    def test_referenced(self):
        text = "client\nca ca.crt\n<cert>\nfoo\n</cert>\n;key old.key\ntls-auth ta.key 1\nauth-user-pass\n"
        self.assertEqual(referenced_files(text), ["ca.crt", "ta.key"])

    def test_import(self):
        src = Path(TMP) / "src"; (src / "k").mkdir(parents=True)
        (src / "k" / "ca.crt").write_text("CA")
        (src / "vpn.ovpn").write_text("client\nremote x 1\nca k/ca.crt\ncert ../escape.crt\nkey missing.key\n")
        store = ProfileStore(Path(TMP) / "cfg-store")
        prof, warnings = store.import_file(src / "vpn.ovpn")
        self.assertTrue((prof.directory / "k" / "ca.crt").is_file())
        self.assertEqual(oct(prof.directory.stat().st_mode & 0o777), "0o700")
        self.assertTrue(any("outside" in w for w in warnings))
        self.assertTrue(any("missing.key" in w for w in warnings))
        prof2, _ = store.import_file(src / "vpn.ovpn")
        self.assertEqual(prof2.name, "vpn (2)")
        store.remove(prof.id)
        self.assertFalse(prof.directory.exists())

    def test_reject_non_client(self):
        p = Path(TMP) / "notes.txt"; p.write_text("hello world\n")
        with self.assertRaises(ValueError):
            ProfileStore(Path(TMP) / "cfg-store2").import_file(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class CreateProfileTest(unittest.TestCase):
    CA = "-----BEGIN CERTIFICATE-----\nMIIBca\n-----END CERTIFICATE-----\n"

    def _pem(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".pem", dir=TMP, delete=False)
        f.write(text)
        f.close()
        return f.name

    def test_build_and_store(self):
        from lintun.profiles import build_config, parse_directives, read_pem
        ca = read_pem(self._pem(self.CA), "CA certificate")
        tls = read_pem(self._pem("-----BEGIN OpenVPN Static key V1-----\nab\n-----END OpenVPN Static key V1-----"),
                       "TLS key")
        text = build_config("vpn.example.com", 443, "tcp", ca, tls_key=tls, tls_mode="tls-auth")
        names = [n for n, _, _ in parse_directives(text)]
        for d in ("client", "proto", "remote", "auth-user-pass", "key-direction", "remote-cert-tls"):
            self.assertIn(d, names)
        self.assertIn("remote vpn.example.com 443", text)
        self.assertIn("<ca>\n" + self.CA.strip() + "\n</ca>", text)
        self.assertIn("<tls-auth>", text)
        self.assertEqual(referenced_files(text), [])
        store = ProfileStore()
        prof = store.create("Made", text)
        self.assertEqual(Path(prof.config).read_text(), text)
        self.assertEqual(os.stat(prof.config).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(prof.directory).st_mode & 0o777, 0o700)
        self.assertEqual(ProfileStore().get(prof.id).name, "Made")

    def test_validation(self):
        from lintun.profiles import build_config, read_pem
        ca = self.CA
        for bad in ("vpn example.com", "-x", "a\nb", "", "host;rm"):
            with self.assertRaises(ValueError):
                build_config(bad, 1194, "udp", ca)
        with self.assertRaises(ValueError):
            build_config("h", 0, "udp", ca)
        with self.assertRaises(ValueError):
            build_config("h", 1194, "udp", "")                       # no CA
        with self.assertRaises(ValueError):
            build_config("h", 1194, "udp", ca, cert=ca)              # cert without key
        with self.assertRaises(ValueError):
            build_config("h", 1194, "udp", ca, password_auth=False)  # no way to authenticate
        build_config("2001:db8::1", 1194, "udp", ca, cert=ca, key=ca, password_auth=False)
        with self.assertRaises(ValueError):
            read_pem(self._pem("hello"), "CA")
        with self.assertRaises(ValueError):
            read_pem(self._pem(self.CA + "</ca>\nup /bin/sh\n<ca>"), "CA")   # block injection
        with self.assertRaises(ValueError):
            read_pem(TMP + "/missing.pem", "CA")
        with self.assertRaises(ValueError):
            ProfileStore().create("x", "just text")


class MigrationTest(unittest.TestCase):
    def test_legacy_config_is_copied_and_paths_rewritten(self):
        import json
        from lintun import paths
        base = Path(tempfile.mkdtemp(prefix="lintun-mig-"))
        old = base / "openvpn-gui"
        (old / "profiles" / "abc").mkdir(parents=True)
        (old / "profiles" / "abc" / "client.ovpn").write_text("client\nremote a 1\n")
        (old / "profiles.json").write_text(json.dumps({"profiles": [
            {"id": "abc", "name": "Office", "config": str(old / "profiles/abc/client.ovpn")},
            {"id": "ext", "name": "Ext", "config": "/elsewhere/x.ovpn"}], "settings": {"dark": False}}))
        saved = os.environ["XDG_CONFIG_HOME"]
        os.environ["XDG_CONFIG_HOME"] = str(base)
        try:
            self.assertTrue(paths.migrate_legacy_config())
            self.assertFalse(paths.migrate_legacy_config())          # only once
            store = ProfileStore()
            self.assertEqual(store.get("abc").config, str(base / "lintun/profiles/abc/client.ovpn"))
            self.assertTrue(store.get("abc").exists())
            self.assertEqual(store.get("ext").config, "/elsewhere/x.ovpn")
            self.assertFalse(store.settings["dark"])
            self.assertTrue((old / "profiles.json").exists())           # old copy kept
            self.assertEqual(os.stat(base / "lintun").st_mode & 0o777, 0o700)
        finally:
            os.environ["XDG_CONFIG_HOME"] = saved

    def test_helper_path_from_policy(self):
        from lintun import paths
        pol = Path(tempfile.mkdtemp()) / "p.policy"
        src = (Path(__file__).resolve().parent.parent / "lintun/helper/org.lintun.helper.policy.in").read_text()
        pol.write_text(src.replace("@HELPER_PATH@", "/usr/libexec/lintun/lintun-helper"))
        saved = paths.HELPER_POLICY
        paths.HELPER_POLICY = str(pol)
        try:
            self.assertEqual(paths.helper_path(), "/usr/libexec/lintun/lintun-helper")
        finally:
            paths.HELPER_POLICY = saved
        self.assertIsNone(paths.helper_path() if not os.path.exists(saved) else None)
