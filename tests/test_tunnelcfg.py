"""tunnel.json validation, profile storage of the new VPN types, certificate pins."""
import base64, json, os, shutil, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = tempfile.mkdtemp(prefix="lintun-cfgtest-")
os.environ["XDG_CONFIG_HOME"] = TMP + "/cfg"
os.environ["XDG_DATA_HOME"] = TMP + "/data"
os.environ["XDG_CACHE_HOME"] = TMP + "/cache"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from lintun import certpin  # noqa
from lintun.paths import profiles_dir  # noqa
from lintun.profiles import Profile, ProfileStore  # noqa
from lintun import tunnelcfg  # noqa
from lintun.tunnelcfg import (IpsecSettings, KIND_LABELS, KINDS, TunnelConfig,  # noqa
                              parse_networks)

PIN = "pin-sha256:EMh/uvg71yjm3mA43QMGXUxBEs79g7eSG1VVztM6fLs="
SHA = "4a5178db2ed4de3e737b62e03592e62a9675bc5a76234f0887c87f96b9b4facc"


def forti(**kw):
    base = dict(kind="fortinet", host="vpn.example.com", networks=["10.20.0.0/16"])
    base.update(kw)
    return TunnelConfig(**base)


def cisco(**kw):
    base = dict(kind="cisco", host="asa.example.com", networks=["10.20.0.0/16"])
    base.update(kw)
    return TunnelConfig(**base)


def ipsec(**kw):
    base = dict(kind="fortinet-ipsec", host="203.0.113.7", username="bob",
                networks=["10.0.0.0/8"])
    base.update(kw)
    return TunnelConfig(**base)


class ValidationTest(unittest.TestCase):
    def ok(self, cfg):
        cfg.validate()
        return cfg

    def bad(self, cfg, text=""):
        with self.assertRaises(ValueError) as cm:
            cfg.validate()
        if text:
            self.assertIn(text, str(cm.exception))
        return str(cm.exception)

    def test_defaults(self):
        c = self.ok(forti())
        self.assertEqual((c.engine, c.port, c.mode, c.ipsec), ("openconnect", 443, "split", None))
        i = self.ok(ipsec())
        self.assertEqual((i.engine, i.port, i.ipsec.profile), ("charon-cmd", 500, "ikev1-xauth-psk-am"))
        self.assertTrue(i.ipsec.uses_psk)
        self.ok(TunnelConfig(kind="f5", host="f5.example.com", mode="full"))
        self.assertEqual(KIND_LABELS["openvpn"], "OpenVPN")
        self.assertEqual(set(KINDS), {"fortinet", "f5", "cisco", "fortinet-ipsec"})
        self.assertEqual(KINDS["cisco"], "Cisco AnyConnect")
        c = self.ok(cisco())
        self.assertEqual((c.engine, c.port, c.authgroup, c.usergroup, c.useragent, c.csd),
                         ("openconnect", 443, "", "", "", False))
        self.assertEqual(tunnelcfg.OC_PROTOCOLS,
                         {"fortinet": "fortinet", "f5": "f5", "cisco": "anyconnect"})
        self.assertEqual(forti().routing.mode, "split")

    def test_hosts(self):
        for host in ("vpn.example.com", "10.0.0.1", "2001:db8::1", "localhost", "a-b.c"):
            self.ok(forti(host=host))
        for host in ("", " ", "vpn example.com", "https://vpn.example.com", "vpn.example.com/x",
                     "-oProxyCommand=x", ".example.com", "example.com.", "a..b", "vpn\nexample",
                     "x" * 300, "vpn.example.com:443", "ü.example.com", "[::1]"):
            self.bad(forti(host=host))

    def test_ports_and_types(self):
        for port in (0, 65536, -1, True, "443", 443.0, None):
            self.bad(forti(port=port))
        self.ok(forti(port=10443))
        self.bad(ipsec(port=4500), "500")
        self.bad(forti(otp="yes"))
        self.bad(forti(dns=1))
        self.bad(forti(kind=["fortinet"]))                    # never a TypeError
        self.bad(forti(mode={"x": 1}))
        self.bad(forti(networks="10.0.0.0/8"))

    def test_engine_and_auth(self):
        self.ok(forti(engine="openfortivpn", auth="saml"))
        self.bad(TunnelConfig(kind="f5", host="h", engine="openfortivpn", mode="full"))
        self.bad(forti(engine="charon-cmd"))
        self.bad(ipsec(engine="openconnect"))
        self.bad(ipsec(auth="saml"), "IPsec")
        self.bad(forti(auth="kerberos"))
        self.bad(forti(auth="cert"), "certificate")
        self.ok(forti(auth="cert", client_cert="client-cert.pem", client_key="client-key.pem"))
        self.bad(forti(auth="cert", client_cert="../../etc/shadow", client_key="client-key.pem"))
        self.bad(forti(client_cert="client-cert.pem"))

    def test_hostile_text(self):
        self.bad(forti(username="alice\n--script=/tmp/x"), "control")
        self.bad(forti(username="-u root"), "'-'")
        self.bad(forti(username="a" * 257), "long")
        self.ok(forti(username="ålice@example.com"))
        self.bad(forti(realm="a/../b"))
        self.bad(forti(realm="a b"))
        self.ok(forti(realm="Staff_2"))
        self.bad(TunnelConfig(kind="f5", host="h", realm="x", mode="full"), "realm")
        self.bad(forti(servercert="pin-sha256:EMh/"))             # openconnect prefix-matches
        self.bad(forti(servercert=PIN + "\n"))
        self.ok(forti(servercert=PIN))
        self.bad(forti(trusted_cert=SHA.upper()))                 # openfortivpn compares lowercase
        self.ok(forti(trusted_cert=SHA))
        self.bad(ipsec(ipsec=IpsecSettings(identity="x\ny")))
        self.bad(ipsec(ipsec=IpsecSettings(ike_proposal="aes256;rm -rf /")))
        self.bad(ipsec(ipsec=IpsecSettings(profile="ikev2-psk")))
        self.ok(ipsec(ipsec=IpsecSettings(profile="ikev2-eap", ike_proposal="aes256-sha256-modp2048")))
        self.bad(forti(ipsec=IpsecSettings()), "IPsec")

    def test_routing(self):
        self.bad(forti(networks=[]), "at least one")
        self.bad(forti(networks=["0.0.0.0/0"]), "Everything")
        self.bad(forti(networks=["::/0"]))
        self.bad(forti(networks=["10.0.0.0/8,0.0.0.0/0"]))
        self.bad(forti(networks=["banana"]), "banana")
        self.bad(forti(networks=[f"10.{i}.0.0/16" for i in range(65)]), "64")
        c = self.ok(forti(networks=["10.20.1.7/16", "10.20.0.0/16", "FD00:1::5/64"]))
        self.assertEqual(c.networks, ["10.20.0.0/16", "fd00:1::/64"])
        self.ok(forti(mode="server", networks=[]))
        self.ok(forti(mode="full", networks=[]))
        self.bad(forti(mode="all"))
        self.bad(ipsec(mode="server"), "IPsec")
        self.bad(ipsec(networks=["fd00::/8"]), "IPv4")

    def test_cisco_settings(self):
        for auth, files in (("password", {}), ("saml", {}),
                            ("cert", dict(client_cert="client-cert.pem", client_key="client-key.pem"))):
            self.ok(cisco(auth=auth, **files))
        self.bad(cisco(engine="openfortivpn"))
        self.ok(cisco(authgroup="Employees (Duo)", usergroup="employees", useragent="AnyConnect Linux_64 4.10.07061",
                      csd=True, username="alice", servercert=PIN))
        self.ok(cisco(authgroup="Ünïcödé group", usergroup="a.b_c~d-e", useragent="x"))
        self.bad(cisco(authgroup="-x"), "'-'")
        self.bad(cisco(authgroup="a\nb"), "control")
        self.bad(cisco(authgroup="a\u200eb"), "control")
        self.bad(cisco(authgroup="g" * 257), "long")
        for ug in ("a/b", "/employees", "a b", ".", "..", "x" * 65, "é", "a?b", "a%2fb"):
            self.bad(cisco(usergroup=ug), "group URL path")
        self.ok(cisco(usergroup="..a"))
        for ua in (" x", "x ", "-x", "a\tb", "ä", "x" * 129, "a\nb", "\x7f"):
            self.bad(cisco(useragent=ua), "user agent")
        self.ok(cisco(useragent="x" * 128))
        self.bad(cisco(auth="saml", csd=True), "HostScan")
        self.ok(cisco(auth="cert", csd=True, client_cert="client-cert.pem", client_key="client-key.pem"))
        for kw in (dict(csd=1), dict(csd="yes"), dict(authgroup=5), dict(usergroup=None), dict(useragent=[])):
            self.bad(cisco(**kw), "Invalid")
        # They belong to Cisco only; the realm stays FortiGate only.
        for kw in (dict(authgroup="g"), dict(usergroup="g"), dict(useragent="g"), dict(csd=True)):
            self.bad(forti(**kw), "Cisco")
            self.bad(TunnelConfig(kind="f5", host="h", mode="full", **kw), "Cisco")
            self.bad(ipsec(**kw), "Cisco")
        self.bad(cisco(realm="staff"), "realm")

    def test_cisco_cookie(self):
        key = "MHcCAQEEI" + "A" * 155
        for value, want in (("abc123@x==", "webvpn=abc123@x=="),
                            ("webvpn=835278264@921600@1221512527@6B9E", "webvpn=835278264@921600@1221512527@6B9E"),
                            (f"openconnect_strapkey={key}; webvpn=T0k", f"openconnect_strapkey={key}; webvpn=T0k"),
                            (f"openconnect_strapkey={key}==; webvpn=T", f"openconnect_strapkey={key}==; webvpn=T")):
            self.assertEqual(tunnelcfg.cisco_cookie(value), want)
        for bad in ("", "webvpn=", "webvpn=a b", "webvpn=a;b", "a;b", "webvpn=ä", "webvpn=x\n",
                    f"openconnect_strapkey={key}", f"openconnect_strapkey={key};webvpn=x",
                    f"webvpn=x; openconnect_strapkey={key}", "openconnect_strapkey=short; webvpn=x",
                    f"openconnect_strapkey={key}===; webvpn=x", "webvpn=" + "a" * 3001,
                    "SVPNCOOKIE=abc; x", "SVPNCOOKIE=abc", "MRHSession=a; F5_ST=b", "MRHSession=a",
                    5, None):
            with self.assertRaises(ValueError, msg=repr(bad)) as cm:
                tunnelcfg.cisco_cookie(bad)
            if isinstance(bad, str) and len(bad) > 3:
                self.assertNotIn(bad[3:], str(cm.exception))         # never echoes the secret

    def test_parse_networks(self):
        self.assertEqual(parse_networks("10.20.1.5/16, fd00:1::1/64\n192.168.1.1;10.20.0.0/16"),
                         ["10.20.0.0/16", "fd00:1::/64", "192.168.1.1/32"])
        self.assertEqual(parse_networks("  \n"), [])
        with self.assertRaises(ValueError) as cm:
            parse_networks("10.0.0.0/8 10.0.0.0/33")
        self.assertIn("10.0.0.0/33", str(cm.exception))


class FileTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=TMP))

    def test_round_trip_and_modes(self):
        c = forti(engine="openfortivpn", otp=True, username="alice", realm="staff",
                  trusted_cert=SHA, mode="split", networks=["10.1.0.0/16", "fd00::/8"], dns=False)
        p = self.dir / "prof" / "tunnel.json"
        c.save(p)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(p.parent.stat().st_mode), 0o700)
        d = TunnelConfig.load(p)
        self.assertEqual(d, c)
        self.assertEqual(d.to_json()["routing"], {"mode": "split", "networks": ["10.1.0.0/16", "fd00::/8"]})
        i = ipsec(ipsec=IpsecSettings(profile="ikev2-eap", identity="me@corp", remote_identity="fgt"))
        i.save(self.dir / "i.json")
        self.assertEqual(TunnelConfig.load(self.dir / "i.json"), i)
        self.assertEqual(json.loads((self.dir / "i.json").read_text())["ipsec"]["identity"], "me@corp")

    def write(self, data):
        p = self.dir / "t.json"
        p.write_text(json.dumps(data) if not isinstance(data, str) else data)
        return p

    def load_error(self, data) -> str:
        with self.assertRaises(ValueError) as cm:
            TunnelConfig.load(self.write(data))
        return str(cm.exception)

    def test_cisco_json(self):
        c = cisco(authgroup="Staff", usergroup="staff", useragent="UA 1", csd=True, username="bob")
        data = c.to_json()
        self.assertEqual({k: data[k] for k in tunnelcfg.CISCO_KEYS},
                         {"authgroup": "Staff", "usergroup": "staff", "useragent": "UA 1", "csd": True})
        p = self.dir / "c" / "tunnel.json"
        c.save(p)
        self.assertEqual(TunnelConfig.load(p), c)
        # Written only for Cisco, and refused for every other kind (an older helper
        # would refuse them too).
        for other in (forti(), TunnelConfig(kind="f5", host="h", mode="full"), ipsec()):
            data = other.to_json()
            self.assertFalse(set(tunnelcfg.CISCO_KEYS) & set(data))
            TunnelConfig.load(self.write(data))
            for key, value in (("authgroup", ""), ("usergroup", ""), ("useragent", ""), ("csd", False)):
                self.assertIn(key, self.load_error({**data, key: value}))
        # Missing keys mean the defaults (profiles written before a key existed).
        data = cisco().to_json()
        for key in tunnelcfg.CISCO_KEYS:
            del data[key]
        self.assertEqual(TunnelConfig.load(self.write(data)), cisco())
        self.load_error({**cisco().to_json(), "csd": "false"})
        self.load_error({**cisco(auth="saml").to_json(), "csd": True})

    def test_strict_json(self):
        good = forti().to_json()
        TunnelConfig.load(self.write(good))
        self.assertIn("evil", self.load_error({**good, "evil": 1}))
        self.load_error({**good, "routing": {"mode": "split", "networks": ["10.0.0.0/8"], "x": 1}})
        self.load_error({**good, "version": 2})
        self.load_error({**good, "ipsec": {"profile": "ikev1-xauth-psk-am"}})
        self.load_error({**good, "kind": "openvpn"})
        self.load_error({**good, "client_cert": "client-cert.pem", "client_key": "client-key.pem",
                         "auth": "cert"})                          # files must exist
        self.load_error("{not json")
        self.load_error("[]")
        self.load_error(" " * (70 * 1024))
        ip = ipsec().to_json()
        TunnelConfig.load(self.write(ip))
        self.load_error({**ip, "ipsec": {**ip["ipsec"], "plugins": "x"}})
        del ip["ipsec"]
        self.load_error(ip)
        link = self.dir / "link.json"
        link.symlink_to(self.write(good))
        with self.assertRaises(ValueError):
            TunnelConfig.load(link)                                # O_NOFOLLOW


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(dir=TMP))

    def test_old_profiles_are_openvpn(self):
        (self.base / "profiles.json").write_text(json.dumps({"profiles": [
            {"id": "abc", "name": "Old", "config": "/x/client.ovpn", "username": "u",
             "remember_username": True, "apply_dns": True, "extra": {}}], "settings": {}}))
        store = ProfileStore(self.base)
        self.assertEqual(store.get("abc").kind, "openvpn")
        from lintun.connection import Connection, make_connection
        self.assertIsInstance(make_connection(store.get("abc")), Connection)
        store.save()
        self.assertEqual(json.loads((self.base / "profiles.json").read_text())["profiles"][0]["kind"],
                         "openvpn")

    def test_create_update_remove_tunnel(self):
        store = ProfileStore(self.base)
        cert, key = self.base / "c.pem", self.base / "k.pem"
        cert.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        key.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
        prof = store.create_tunnel("Work", forti(auth="cert"), str(cert), str(key))
        self.assertEqual(prof.kind, "fortinet")
        self.assertEqual(prof.config_path.name, "tunnel.json")
        self.assertTrue(prof.exists())
        for name in ("client-cert.pem", "client-key.pem", "tunnel.json"):
            self.assertEqual(stat.S_IMODE((prof.directory / name).stat().st_mode), 0o600, name)
        cfg = TunnelConfig.load(prof.config_path)
        self.assertEqual((cfg.client_cert, cfg.client_key), ("client-cert.pem", "client-key.pem"))
        from lintun.connection import make_connection
        from lintun.tunnel import TunnelConnection
        self.assertIsInstance(make_connection(prof), TunnelConnection)
        # Switching to password sign-in drops the copies.
        cfg.auth = "password"
        store.update_tunnel(prof.id, cfg)
        self.assertFalse((prof.directory / "client-cert.pem").exists())
        self.assertEqual(TunnelConfig.load(prof.config_path).client_cert, "")
        with self.assertRaises(ValueError):
            store.update_tunnel(prof.id, ipsec())                 # kind cannot change
        # Bad input never leaves a half-made profile behind.
        n = len(list(profiles_dir().iterdir()))
        with self.assertRaises(ValueError):
            store.create_tunnel("Bad", forti(networks=[]))
        with self.assertRaises(ValueError):
            store.create_tunnel("Bad", forti(auth="cert"), str(self.base / "missing.pem"), str(key))
        self.assertEqual(len(list(profiles_dir().iterdir())), n)
        d = prof.directory
        store.remove(prof.id)
        self.assertFalse(d.exists())

    def test_psk(self):
        store = ProfileStore(self.base)
        prof = store.create_tunnel("IPsec", ipsec(), psk="s3cret key")
        self.assertEqual(prof.psk_path.read_bytes(), b"s3cret key")
        self.assertEqual(stat.S_IMODE(prof.psk_path.stat().st_mode), 0o600)
        self.assertNotIn("s3cret", prof.config_path.read_text())
        self.assertEqual(prof.saved_psk(), "s3cret key")
        cfg = TunnelConfig.load(prof.config_path)
        store.update_tunnel(prof.id, cfg, psk="new")
        self.assertEqual(prof.saved_psk(), "new")
        with self.assertRaises(ValueError):
            store.update_tunnel(prof.id, cfg, psk="bad\nkey")
        store.update_tunnel(prof.id, cfg, forget_psk=True)
        self.assertFalse(prof.has_saved_psk())
        self.assertIsNone(prof.saved_psk())


class CertPinTest(unittest.TestCase):
    RESEARCH = Path("/tmp/claude-1000/-home-vlad-Desktop-OpenVPNGui/00fdd4c7-effe-4f6b-9a6c-fa3c694c32cd/"
                    "scratchpad/research/exp/cert.pem")

    def test_research_certificate(self):
        # Pin and fingerprint verified against openconnect's FINGERPRINT output.
        if not self.RESEARCH.is_file():
            self.skipTest("research certificate not available")
        der = certpin.der_from_pem(self.RESEARCH.read_text())
        self.assertEqual(certpin.spki_pin_from_der(der), PIN)
        self.assertEqual(certpin.sha256_hex(der), SHA)

    def test_against_openssl(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl not installed")
        d = Path(tempfile.mkdtemp(dir=TMP))
        for alg in (["-newkey", "rsa:2048"], ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]):
            pem = d / "c.pem"
            subprocess.run([openssl, "req", "-x509", *alg, "-nodes", "-keyout", str(d / "k.pem"),
                            "-out", str(pem), "-days", "1", "-subj", "/CN=vpn.example.com"],
                           check=True, capture_output=True)
            pub = subprocess.run([openssl, "x509", "-in", str(pem), "-pubkey", "-noout"],
                                 check=True, capture_output=True).stdout
            spki = subprocess.run([openssl, "pkey", "-pubin", "-outform", "der"], input=pub,
                                  check=True, capture_output=True).stdout
            digest = subprocess.run([openssl, "dgst", "-sha256", "-binary"], input=spki,
                                    check=True, capture_output=True).stdout
            der = subprocess.run([openssl, "x509", "-in", str(pem), "-outform", "der"],
                                 check=True, capture_output=True).stdout
            self.assertEqual(certpin.spki_pin_from_der(der),
                             "pin-sha256:" + base64.b64encode(digest).decode())
            self.assertEqual(certpin.spki_der(der), spki)
            self.assertEqual(certpin.der_from_pem(pem.read_text()), der)

    def test_garbage(self):
        for bad in (b"", b"\x30", b"\x30\x82\xff\xff", b"\x02\x01\x00", b"\x30\x03\x02\x01\x00" * 3):
            with self.assertRaises(ValueError):
                certpin.spki_pin_from_der(bad)
        self.assertEqual(certpin.pretty_fingerprint("ab12cd"), "AB:12:CD")


class HelperParityTest(unittest.TestCase):
    """The GUI must refuse every tunnel.json the root helper refuses (its
    validate_tunnel), or a profile saves fine and only fails after the admin
    password. The helper is loaded from the source tree and fed the same files."""

    @classmethod
    def setUpClass(cls):
        import importlib.machinery, importlib.util
        path = str(ROOT / "lintun/helper/lintun-helper")
        loader = importlib.machinery.SourceFileLoader("lintun_helper_parity", path)
        spec = importlib.util.spec_from_loader("lintun_helper_parity", loader)
        cls.H = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.H)

    BASE = {"version": 1, "kind": "fortinet", "host": "vpn.example.com", "port": 443,
            "engine": "openconnect", "auth": "password", "otp": False, "username": "alice",
            "realm": "", "servercert": "", "trusted_cert": "", "client_cert": "", "client_key": "",
            "routing": {"mode": "split", "networks": ["10.20.0.0/16"]}, "dns": True}
    IPSEC = {"profile": "ikev1-xauth-psk-am", "identity": "", "remote_identity": "",
             "ike_proposal": "", "esp_proposal": ""}

    def corpus(self):
        def c(**kw):
            d = json.loads(json.dumps(self.BASE))
            d.update(kw)
            return d

        def ip(ipsec=None, **kw):
            d = c(**dict({"kind": "fortinet-ipsec", "engine": "charon-cmd", "port": 500}, **kw))
            d["ipsec"] = dict(self.IPSEC, **(ipsec or {}))
            return d
        out = [c(), ip(), c(kind="f5")]
        for host in ("VPN.Example.com", "2001:db8::1", "192.0.2.1", "fe80::1%eth0", "fe80::1%25eth0",
                     "-x", "x.", ".x", "vpn example.com", "é.example.com", "a" * 254, "", 5,
                     "vpn.example.com\n", "vpn.exam­ple.com", "a..b", "vpn..example.com"):
            out += [c(host=host), c(host=host, engine="openfortivpn")]
        for user in ("bob", "Ünïcödé", "a­b", "a​b", "a‎b", "a b", "a b",
                     "a\u0085b", "a\x7fb", "a\tb", "-x", "x" * 256, "x" * 257, "﻿bob",
                     "user@example.com", "DOMAIN\\user", 7, "a\ue000b", "a\U000f0000b", "a\u0378b",
                     "a\U0001F600b"):
            out += [c(username=user), ip(username=user)]
        for nets in (["fe80::%eth0/64"], ["fe80::/64"], ["10.0.0.0/8"] * 65, ["10.0.0.0/8"] * 3,
                     ["10.1.2.3/16"], ["10.0.0.0/33"], ["0.0.0.0/0"], ["::/0"], ["1"], ["10/8"],
                     ["010.0.0.0/8"], [" 10.0.0.0/8"], ["10.0.0.0/8\n"], [], [5], "10.0.0.0/8",
                     ["fd00::/8"], ["10.2.0.0/16\x85"], ["10.2.0.0/16\u2028"], ["10.2.0.0/16\xa0"],
                     ["10.2.0.0/16", ""], ["10.0.0.0/8 10.1.0.0/16"]):
            out += [c(routing={"mode": "split", "networks": nets}),
                    c(routing={"mode": "full", "networks": nets}),
                    ip(routing={"mode": "split", "networks": nets})]
        for ident in ("", "client1", "user@example.com", "10.0.0.1", "-x", "a b", "a‎b",
                      "x" * 257, "fqdn:vpn.example.com", "keyid:abc"):
            for prof in ("ikev1-xauth-psk-am", "ikev1-xauth-psk", "ikev2-eap"):
                out += [ip({"profile": prof, "identity": ident}),
                        ip({"profile": prof, "remote_identity": ident})]
        for prop in ("aes256-sha256-modp2048", "-aes", "AES", "a b", "x" * 201, "a;b"):
            out += [ip({"ike_proposal": prop}), ip({"esp_proposal": prop})]
        for kw in ({"version": True}, {"version": 1.0}, {"version": 2}, {"engine": ""},
                   {"engine": "openfortivpn"}, {"engine": "charon-cmd"}, {"port": True},
                   {"port": 0}, {"port": 65535}, {"port": "443"}, {"otp": 1}, {"dns": None},
                   {"realm": "Staff_1"}, {"realm": "a b"}, {"servercert": PIN},
                   {"servercert": PIN + "\n"}, {"trusted_cert": SHA}, {"trusted_cert": SHA.upper()},
                   {"auth": "saml"}, {"auth": "cert"}, {"auth": "token"}, {"ipsec": None},
                   {"routing": {"mode": "server", "networks": []}},
                   {"routing": {"mode": "all", "networks": []}}, {"evil": 1}):
            out += [c(**kw)]
        out += [ip(routing={"mode": "server", "networks": []}), ip(port=443), ip(auth="saml"),
                ip(engine="openconnect")]
        # Cisco AnyConnect: its own keys (optional), refused for every other kind.
        cs = dict(kind="cisco", authgroup="", usergroup="", useragent="", csd=False)
        out += [c(**cs), c(kind="cisco"), c(**dict(cs, engine="openfortivpn")),
                c(**dict(cs, realm="staff")), c(**dict(cs, port=8443, host="2001:db8::1"))]
        for auth in ("password", "saml", "cert"):
            for csd in (False, True, 1, "true", None):
                out += [c(**dict(cs, auth=auth, csd=csd))]
        for group in ("", "Employees", "Ünïcödé (Duo)", "-x", "a\nb", "a\u200eb", "a\ue000b", "g" * 256,
                      "g" * 257, " lead", 5, None):
            out += [c(**dict(cs, authgroup=group))]
        for ug in ("", "employees", "a.b_c~d-e", ".", "..", "...", "..a", "a/b", "/x", "a b", "x" * 64,
                   "x" * 65, "é", "a%2f", 0):
            out += [c(**dict(cs, usergroup=ug))]
        for ua in ("", "AnyConnect Linux_64 4.10.07061", "Open AnyConnect VPN Agent v9.12", "x" * 128,
                   "x" * 129, " x", "x ", "-x", "x-", "a\tb", "a\x7fb", "ä", "a\u00a0b", True):
            out += [c(**dict(cs, useragent=ua))]
        for other in (c(), c(kind="f5"), ip()):
            for key, value in (("authgroup", ""), ("authgroup", "g"), ("usergroup", ""),
                               ("useragent", ""), ("csd", False), ("csd", True)):
                out.append(dict(other, **{key: value}))
        for d in list(out):
            if "engine" in d:
                e = dict(d)
                del e["engine"]
                out.append(e)
        return out

    def check(self, raw, tmp):
        path = Path(tmp) / "tunnel.json"
        path.write_text(json.dumps(raw))
        try:
            TunnelConfig.load(path)
            gui = None
        except ValueError as e:
            gui = str(e)
        try:
            self.H.validate_tunnel(raw, {})
            helper = None
        except self.H.TunnelError as e:
            helper = str(e)
        return gui, helper

    # Where the GUI is deliberately different. A missing user name is fine on disk
    # (it is asked when connecting and written for the helper run, see tunnel.py).
    def gui_may_accept(self, raw, helper_error):
        return helper_error == "The user name is missing."

    def test_same_tables(self):
        self.assertEqual({k: tuple(v) for k, v in tunnelcfg.ENGINES.items()}, self.H.KIND_ENGINES)
        self.assertEqual(tunnelcfg.OC_PROTOCOLS, self.H.OC_PROTOCOLS)
        self.assertEqual(set(tunnelcfg.CISCO_KEYS), self.H.CISCO_KEYS)
        self.assertEqual(set(tunnelcfg.TOP_KEYS), self.H.TUNNEL_KEYS)
        self.assertEqual(tunnelcfg.MAX_COOKIE, self.H.MAX_COOKIE)

    def test_same_cisco_cookie(self):
        """GUI and helper accept exactly the same Cisco session cookies."""
        key = "MHcCAQEEI" + "Ab+/" * 38 + "x"
        values = ["webvpn=x", "webvpn=" + "a" * 3000, "webvpn=" + "a" * 3001, f"openconnect_strapkey={key}; webvpn=t",
                  f"openconnect_strapkey={key}=; webvpn=t", f"openconnect_strapkey={key}===; webvpn=t",
                  f"openconnect_strapkey={'k' * 19}; webvpn=t", f"openconnect_strapkey={'k' * 600}; webvpn=t",
                  f"openconnect_strapkey={'k' * 601}; webvpn=t", f"openconnect_strapkey={key}; webvpn=" + "w" * 3000,
                  f"openconnect_strapkey={key};  webvpn=t", f"openconnect_strapkey={key}; webvpn=t; x=y",
                  "webvpn=a=b@c", "webvpn=a b", "webvpn=a\x7f", "webvpn=ä", "webvpn=\n", "webvpn=x\n",
                  "x=1; webvpn=t", "webvpn=t; webvpn=t", "webvpn=", "WEBVPN=x", " webvpn=x", "webvpn=x "]
        for v in values:
            gui = len(v) <= tunnelcfg.MAX_COOKIE and bool(tunnelcfg.CISCO_COOKIE_RE.match(v))
            try:
                self.H.engine_cookie({"kind": "cisco"}, {"cookie": v})
                helper = True
            except self.H.TunnelError:
                helper = False
            self.assertEqual(gui, helper, repr(v[:80]))
            if gui:
                self.assertEqual(tunnelcfg.cisco_cookie(v), v)

    def test_gui_rejects_what_the_helper_rejects(self):
        tmp = tempfile.mkdtemp(dir=TMP)
        both_ok = 0
        for raw in self.corpus():
            gui, helper = self.check(raw, tmp)
            if helper is not None and not self.gui_may_accept(raw, helper):
                self.assertIsNotNone(gui, f"GUI accepts what the helper rejects ({helper}): {raw!r}")
            if helper is None:
                both_ok += 1
                self.assertIsNone(gui, f"GUI rejects what the helper accepts: {raw!r}")
        self.assertGreater(both_ok, 30)


if __name__ == "__main__":
    unittest.main(verbosity=2)
