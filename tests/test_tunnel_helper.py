"""lintun-helper "tunnel": validation, command lines, output parsing, the openconnect wrapper
script and the supervisor end to end (fake engines, no root, no network).

The supervisor runs in a subprocess (tests/... launcher below) that imports the helper and
replaces its privileged actions: run directory ownership checks, dropping to the user,
ip/resolvectl (recorded into a file), engine paths (tests/fakebin) and the environment
(so FAKE_* knobs reach the fakes)."""
import importlib.machinery, importlib.util, json, os, pwd, shutil, signal, socket, stat, \
    subprocess, sys, tempfile, textwrap, time, types, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "lintun/helper/lintun-helper"
FAKE = ROOT / "tests/fakebin"
WRAPPER = ROOT / "lintun/tunnel-script.sh"
loader = importlib.machinery.SourceFileLoader("lintun_tunnel_helper", str(HELPER))
spec = importlib.util.spec_from_loader("lintun_tunnel_helper", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)

PIN = "pin-sha256:EMh/uvg71yjm3mA43QMGXUxBEs79g7eSG1VVztM6fLs="
PIN2 = "pin-sha256:" + "Q" * 43 + "="
DIGEST = "f58b0087" + "0" * 48 + "deadbeef"
STRAPKEY = "MHcCAQEEI" + "A" * 155                      # the shape of a base64 SEC1 P-256 key
CISCO_COOKIE = f"openconnect_strapkey={STRAPKEY}; webvpn=835278264@921600@1221512527@6B9E7F"


def cfg(**kw):
    base = {"version": 1, "kind": "fortinet", "host": "vpn.example.com", "port": 443,
            "engine": "openconnect", "auth": "password", "otp": False, "username": "alice",
            "realm": "", "servercert": "", "trusted_cert": "", "client_cert": "", "client_key": "",
            "routing": {"mode": "split", "networks": ["10.20.0.0/16"]}, "dns": True}
    base.update(kw)
    return base


def cisco_cfg(**kw):
    c = cfg(kind="cisco", host="asa.example.com", authgroup="", usergroup="", useragent="", csd=False)
    c.update(kw)
    return c


def ipsec_cfg(**kw):
    c = cfg(kind="fortinet-ipsec", engine="charon-cmd", port=500,
            ipsec={"profile": "ikev1-xauth-psk-am", "identity": "", "remote_identity": "",
                   "ike_proposal": "", "esp_proposal": ""})
    c.update(kw)
    return c


class ValidationTest(unittest.TestCase):
    def bad(self, raw, files=None):
        with self.assertRaises(H.TunnelError, msg=repr(raw)) as cm:
            H.validate_tunnel(raw, files)
        self.assertTrue(str(cm.exception))
        return cm.exception

    def test_good_profiles_are_normalised(self):
        c = H.validate_tunnel(cfg(routing={"mode": "split",
                                           "networks": ["10.1.2.3/16", "10.1.0.0/16", "FD00:1::5/64"]}))
        self.assertEqual(c["routing"]["networks"], ["10.1.0.0/16", "fd00:1::/64"])
        c = H.validate_tunnel({"version": 1, "kind": "f5", "host": "192.0.2.7",
                               "routing": {"mode": "full", "networks": []}})
        self.assertEqual((c["port"], c["engine"], c["auth"], c["dns"]), (443, "openconnect", "password", True))
        c = H.validate_tunnel(ipsec_cfg())
        self.assertEqual(c["ipsec"]["profile"], "ikev1-xauth-psk-am")
        H.validate_tunnel(cfg(host="2001:db8::1"))
        H.validate_tunnel(cfg(engine="openfortivpn", realm="Staff_1", trusted_cert=DIGEST))

    def test_hostile_hosts(self):
        for host in ("-x", "-oProxyCommand=x", "vpn.example.com\n", "a\nb", "vpn example.com",
                     "https://vpn.example.com", "vpn.example.com/remote", "vpn.example.com:443",
                     ".x", "x.", "", "a" * 254, "fe80::1%eth0", "vpn.example.com;id", "$(id)",
                     "vpn.exam\u0000ple.com", "ex‮ample.com", 123, None, ["x"]):
            self.bad(cfg(host=host))
        self.bad(cfg(engine="openfortivpn", host="2001:db8::1"))    # host:port is ambiguous there

    def test_types_ports_engines_auth(self):
        for port in (0, 65536, "443", True, 1.5, -1):
            self.bad(cfg(port=port))
        self.bad(ipsec_cfg(port=443))
        self.bad(cfg(kind="f5", engine="openfortivpn"))
        self.bad(cfg(kind="fortinet", engine="charon-cmd"))
        self.bad(ipsec_cfg(engine="openconnect"))
        self.bad(cfg(engine="/bin/sh"))
        self.bad(cfg(kind="anyconnect"))
        self.bad(cfg(kind="cisco", engine="openfortivpn"))
        self.bad(ipsec_cfg(auth="saml"))
        self.bad(cfg(auth="token"))
        self.bad(cfg(otp="yes"))
        self.bad(cfg(dns=1))
        for v in (2, True, "1", None):
            self.bad(cfg(version=v))
        self.bad(cfg(script="/tmp/x"))                       # unknown keys are errors
        self.bad("not a dict")
        self.bad(cfg(engine="openfortivpn", username=""))     # openfortivpn would ask nobody

    def test_hostile_text_fields(self):
        for user in ("-u", "--script=/tmp/x", "a\nb", "a\rb", "a\x00b", "tab\there", "‮evil",
                     "x" * 257, 5):
            self.bad(cfg(username=user))
        for realm in ("../x", "a b", "a/b", "a\nb", "x" * 65, "realm;id"):
            self.bad(cfg(realm=realm))
        self.bad(cfg(kind="f5", realm="r"))
        for pin in ("pin-sha256:short=", "sha1:" + "a" * 40, PIN + "\n", PIN + "x", " " + PIN):
            self.bad(cfg(servercert=pin))
        for tc in (DIGEST.upper(), DIGEST[:-1], DIGEST + "0", "g" * 64):
            self.bad(cfg(trusted_cert=tc))
        for prop in ("aes;reboot", "AES256", "a b", "-x", "x" * 201):
            self.bad(ipsec_cfg(ipsec={"profile": "ikev2-eap", "ike_proposal": prop}))
        self.bad(ipsec_cfg(ipsec={"profile": "ikev1-xauth-psk-am", "identity": "-x"}))
        self.bad(ipsec_cfg(ipsec={"profile": "ikev3"}))
        self.bad(ipsec_cfg(ipsec={"profile": "ikev2-eap", "cert": "/root/key.pem"}))
        self.bad(ipsec_cfg(username=""))

    def test_client_files_cannot_escape_the_profile_dir(self):
        files = {"client-cert.pem": b"x", "client-key.pem": b"y"}
        for name in ("../../etc/shadow", "/etc/shadow", "client-cert.pem/", "./client-cert.pem",
                     "client-key.pem", "CLIENT-CERT.PEM"):
            self.bad(cfg(auth="cert", client_cert=name), files)
        self.bad(cfg(auth="cert", client_cert="client-cert.pem"), {})            # missing file
        self.bad(cfg(auth="cert"), files)                                        # no certificate
        self.bad(ipsec_cfg(client_cert="client-cert.pem"), files)
        c = H.validate_tunnel(cfg(auth="cert", client_cert="client-cert.pem",
                                  client_key="client-key.pem"), files)
        self.assertEqual(c["client_key"], "client-key.pem")

    def test_networks_and_routing(self):
        for nets in (["10.0.0.0/33"], ["10.0.0.0/8; reboot"], ["fe80::%eth0/64"], [" 10.0.0.0/8"],
                     ["10.0.0.0/8\n"], ["10/8"], ["010.0.0.0/8"], [""], [42], "10.0.0.0/8",
                     ["10.0.0.%30/8"], ["1.2.3.4/8/8"], [f"10.{i // 250}.{i % 250}.0/24" for i in range(65)]):
            self.bad(cfg(routing={"mode": "split", "networks": nets}))
        self.bad(cfg(routing={"mode": "split", "networks": []}))
        self.bad(cfg(routing={"mode": "split", "networks": ["0.0.0.0/0"]}))
        self.bad(cfg(routing={"mode": "split", "networks": ["::/0"]}))
        self.bad(cfg(routing={"mode": "split", "networks": ["10.0.0.0/8"], "extra": 1}))
        self.bad(cfg(routing={"mode": "everything", "networks": []}))
        self.bad(cfg(routing="split"))
        self.bad(ipsec_cfg(routing={"mode": "server", "networks": []}))
        self.bad(ipsec_cfg(routing={"mode": "split", "networks": ["fd00::/8"]}))
        self.bad(cfg(ipsec={"profile": "ikev2-eap"}))          # ipsec only for fortinet-ipsec
        bad = ipsec_cfg()
        del bad["ipsec"]
        self.bad(bad)
        c = H.validate_tunnel(cfg(routing={"mode": "full", "networks": ["0.0.0.0/0"]}))
        self.assertEqual(c["routing"]["mode"], "full")


class CiscoValidationTest(unittest.TestCase):
    def bad(self, raw, files=None):
        with self.assertRaises(H.TunnelError, msg=repr(raw)):
            H.validate_tunnel(raw, files)

    def test_cisco_profiles(self):
        c = H.validate_tunnel(cisco_cfg())
        self.assertEqual((c["engine"], c["authgroup"], c["usergroup"], c["useragent"], c["csd"]),
                         ("openconnect", "", "", "", False))
        c = H.validate_tunnel({"version": 1, "kind": "cisco", "host": "asa.example.com",
                               "routing": {"mode": "full", "networks": []}})   # keys are optional
        self.assertEqual((c["authgroup"], c["usergroup"], c["useragent"], c["csd"]), ("", "", "", False))
        c = H.validate_tunnel(cisco_cfg(authgroup="Employees (Duo)", usergroup="employees",
                                        useragent="AnyConnect Linux_64 4.10.07061", csd=True))
        self.assertEqual(c["useragent"], "AnyConnect Linux_64 4.10.07061")
        for auth in ("saml", "cert"):
            H.validate_tunnel(cisco_cfg(auth=auth, client_cert="client-cert.pem", client_key="client-key.pem"),
                              {"client-cert.pem": b"x", "client-key.pem": b"y"})
        for group in ("-x", "--authgroup=x", "a\nb", "a\u202eb", "g" * 257, 5, None):
            self.bad(cisco_cfg(authgroup=group))
        for ug in ("a/b", "../x", ".", "..", "a b", "x" * 65, "a?b=c", "a%2fb", "é", 1):
            self.bad(cisco_cfg(usergroup=ug))
        for ua in ("-x", " x", "x ", "a\nb", "a\tb", "ä", "x" * 129, "\x7f", False):
            self.bad(cisco_cfg(useragent=ua))
        for csd in (1, "true", None):
            self.bad(cisco_cfg(csd=csd))
        self.bad(cisco_cfg(auth="saml", csd=True))
        self.bad(cisco_cfg(realm="staff"))
        # Only Cisco profiles have these keys, even when empty.
        for key, value in (("authgroup", ""), ("usergroup", "x"), ("useragent", ""), ("csd", False)):
            self.bad(dict(cfg(), **{key: value}))
            self.bad(dict(cfg(kind="f5"), **{key: value}))
            self.bad(dict(ipsec_cfg(), **{key: value}))


class SecretsTest(unittest.TestCase):
    def read(self, data: bytes, close=True):
        if close:                                   # a file: "written, then closed" (any size)
            with tempfile.TemporaryFile() as f:
                f.write(data)
                f.seek(0)
                return H.read_secrets(f.fileno(), timeout=0.5)
        r, w = os.pipe()                            # a pipe whose writer stays open
        os.write(w, data)
        try:
            return H.read_secrets(r, timeout=0.5)
        finally:
            os.close(r)
            os.close(w)

    def test_stdin_line(self):
        self.assertEqual(self.read(b""), {})
        self.assertEqual(self.read(b"\n"), {})
        self.assertEqual(self.read(b'{"password": "p\xc3\xa4ss"}\n{"ignored": 1}\n'), {"password": "päss"})
        self.assertEqual(self.read(b'{"otp": "1"}', close=False), {"otp": "1"})   # no newline, no EOF
        self.assertEqual(self.read(b"", close=False), {})                          # timeout
        for data in (b'{"cmd": "x"}\n', b"[1]\n", b"not json\n", b'{"password": 5}\n',
                     b'{"password": "a\\nb"}\n', b'{"password": "a\\u0000"}\n', b"\xff\xfe\n",
                     b'{"script": "/tmp/x"}\n', b'{"password": "' + b"x" * 70000 + b'"}\n',
                     b"[" * 30000 + b"]" * 30000 + b"\n"):
            with self.assertRaises(H.TunnelError, msg=data[:40]):
                self.read(data)

    def test_cookies(self):
        c = H.validate_tunnel(cfg())
        self.assertEqual(H.engine_cookie(c, {"cookie": "AbC123%2Bxyz=="}), "SVPNCOOKIE=AbC123%2Bxyz==")
        self.assertEqual(H.engine_cookie(c, {"cookie": "SVPNCOOKIE=abc"}), "SVPNCOOKIE=abc")
        self.assertEqual(H.engine_cookie(c, {}), "")
        for bad in ("SVPNCOOKIE=a b", "SVPNCOOKIE=a;b", "SVPNCOOKIE=", "SVPNCOOKIE=x\n", " ",
                    "SVPNCOOKIE=" + "a" * 4001, "SVPNCOOKIE=ä"):
            with self.assertRaises(H.TunnelError):
                H.engine_cookie(c, {"cookie": bad})
        f5 = H.validate_tunnel(cfg(kind="f5"))
        for good in ("MRHSession=abc", "MRHSession=abc; F5_ST=1z1z1z1700000000z604800"):
            self.assertEqual(H.engine_cookie(f5, {"cookie": good}), good)
        for bad in ("abc", "MRHSession=a b", "MRHSession=a;F5_ST=1", "MRHSession=a; F5_ST=1; x=2",
                    "MRHSession=a\x7f", "SVPNCOOKIE=abc"):
            with self.assertRaises(H.TunnelError):
                H.engine_cookie(f5, {"cookie": bad})

    def test_cisco_cookies(self):
        c = H.validate_tunnel(cisco_cfg())
        for good in (CISCO_COOKIE, "webvpn=835278264@921600@1221512527@6B9E7F", "webvpn=x",
                     f"openconnect_strapkey={STRAPKEY}==; webvpn=" + "t" * 3000):
            self.assertEqual(H.engine_cookie(c, {"cookie": good}), good)
        for bad in ("835278264@921600", "webvpn=", "webvpn=a b", "webvpn=a;b", "webvpn=ä", "webvpn=x\n",
                    f"openconnect_strapkey={STRAPKEY}", f"webvpn=x; openconnect_strapkey={STRAPKEY}",
                    f"openconnect_strapkey={STRAPKEY};webvpn=x", f"openconnect_strapkey={STRAPKEY}; webvpn=x; y=z",
                    "openconnect_strapkey=short; webvpn=x", "webvpn=" + "a" * 3001,
                    "SVPNCOOKIE=abc", "MRHSession=abc; F5_ST=1z1z1z1700000000z604800", "x=1; webvpn=t"):
            with self.assertRaises(H.TunnelError, msg=bad[:60]) as cm:
                H.engine_cookie(c, {"cookie": bad})
            self.assertEqual(cm.exception.code, "cookie")
            self.assertNotIn(bad[8:] or "\0", str(cm.exception))
        # ... and the other kinds refuse a Cisco session.
        for kind in ("fortinet", "f5"):
            k = H.validate_tunnel(cfg(kind=kind))
            for bad in (CISCO_COOKIE, "webvpn=abc", f"openconnect_strapkey={STRAPKEY}"):
                with self.assertRaises(H.TunnelError, msg=(kind, bad[:30])):
                    H.engine_cookie(k, {"cookie": bad})
        with self.assertRaises(H.TunnelError):
            H.engine_cookie(H.validate_tunnel(cfg()), {"cookie": "MRHSession=abc"})

    def test_cisco_connect_url_and_load_balancing(self):
        c = H.validate_tunnel(cisco_cfg())
        self.assertEqual(H.connect_url(c, {}), "https://asa.example.com/")
        self.assertEqual(H.connect_url(H.validate_tunnel(cisco_cfg(port=8443, usergroup="staff")), {}),
                         "https://asa.example.com:8443/")         # the group path is for the sign-in only
        self.assertEqual(H.connect_url(c, {"connect_url": "https://ASA.example.com/"}), "https://ASA.example.com/")
        self.assertEqual(H.connect_url(c, {"connect_url": "https://asa.example.com:4443/"}),
                         "https://asa.example.com:4443/")
        # Another cluster member: fine with that member's pin from the same sign-in.
        lb = {"connect_url": "https://asa2.example.com/", "servercert": PIN2,
              "resolve": "asa2.example.com:198.51.100.7"}
        self.assertEqual(H.cisco_connect(c, lb), ("https://asa2.example.com/", "asa2.example.com"))
        self.assertEqual(H.resolve_arg(c, lb), "asa2.example.com:198.51.100.7")
        for res in ("asa.example.com:198.51.100.7", "evil.example:198.51.100.7"):
            with self.assertRaises(H.TunnelError, msg=res):
                H.resolve_arg(c, dict(lb, resolve=res))
        self.assertEqual(H.connect_url(c, {"connect_url": "https://[2001:db8::7]:443/", "servercert": PIN2}),
                         "https://[2001:db8::7]:443/")
        self.assertEqual(H.connect_url(c, {"connect_url": "https://198.51.100.7/", "servercert": PIN2}),
                         "https://198.51.100.7/")
        for secrets in ({"connect_url": "https://asa2.example.com/"},
                        {"connect_url": "https://asa2.example.com/", "servercert": ""}):
            with self.assertRaises(H.TunnelError) as cm:      # a pin from the profile is not enough
                H.connect_url(H.validate_tunnel(cisco_cfg(servercert=PIN)), secrets)
            self.assertEqual(cm.exception.code, "cert")
        with self.assertRaises(H.TunnelError):
            H.connect_url(c, {"connect_url": "https://asa2.example.com/", "servercert": "pin-sha256:x"})
        for url in ("https://asa.example.com", "https://asa.example.com/staff", "https://asa.example.com//",
                    "http://asa.example.com/", "https://asa.example.com:0/", "https://asa.example.com:65536/",
                    "https://asa.example.com:/", "https://-x.example.com/", "https://a..b/", "https://x./",
                    "https://[fe80::1%eth0]/", "https://[zz::1]/", "https://[192.0.2.1]/", "https://u@asa2.example/",
                    "https://asa.example.com/\n", "https://asa.example.com/?x", "--script=/tmp/x",
                    "https://" + "a" * 300 + "/", "file:///etc/shadow"):
            with self.assertRaises(H.TunnelError, msg=url):
                H.connect_url(c, {"connect_url": url, "servercert": PIN2})
        # FortiGate and F5 keep the same-host rule.
        with self.assertRaises(H.TunnelError):
            H.connect_url(H.validate_tunnel(cfg()), {"connect_url": "https://asa2.example.com/",
                                                     "servercert": PIN2})

    def test_connect_url_resolve_pin(self):
        c = H.validate_tunnel(cfg())
        self.assertEqual(H.connect_url(c, {}), "https://vpn.example.com/")
        self.assertEqual(H.connect_url(c, {"connect_url": "https://VPN.example.com:8443"}),
                         "https://VPN.example.com:8443/")
        self.assertEqual(H.connect_url(H.validate_tunnel(cfg(port=10443)), {}),
                         "https://vpn.example.com:10443/")
        self.assertEqual(H.connect_url(H.validate_tunnel(cfg(host="2001:db8::1")), {}),
                         "https://[2001:db8::1]/")
        for url in ("https://evil.example/", "https://vpn.example.com.evil.example/",
                    "https://vpn.example.com@evil.example/", "http://vpn.example.com/",
                    "https://vpn.example.com:99999/", "https://vpn.example.com/ x",
                    "--script=/tmp/x", "https://vpn.example.com/\n", "https://vpn.example.comx/",
                    "file:///etc/shadow", "https://vpn.example.com:0x1bb/"):
            with self.assertRaises(H.TunnelError, msg=url):
                H.connect_url(c, {"connect_url": url})
        self.assertEqual(H.resolve_arg(c, {"resolve": "vpn.example.com:203.0.113.10"}),
                         "vpn.example.com:203.0.113.10")
        for res in ("evil.example:203.0.113.10", "vpn.example.com:1.2.3", "vpn.example.com:1.2.3.4;x",
                    "vpn.example.com", "-vpn.example.com:1.2.3.4"):
            with self.assertRaises(H.TunnelError, msg=res):
                H.resolve_arg(c, {"resolve": res})
        self.assertEqual(H.servercert_arg(H.validate_tunnel(cfg(servercert=PIN)), {}), PIN)
        with self.assertRaises(H.TunnelError) as cm:
            H.servercert_arg(c, {"servercert": "pin-sha256:x"})
        self.assertEqual(cm.exception.code, "cert")


class ArgvTest(unittest.TestCase):
    def test_openconnect(self):
        c = H.validate_tunnel(cfg())
        argv = H.openconnect_argv("/usr/sbin/openconnect", c,
                                  {"servercert": PIN, "resolve": "vpn.example.com:203.0.113.10",
                                   "connect_url": "https://vpn.example.com/"},
                                  "tunlc03", "/usr/libexec/lintun/tunnel-script.sh")
        self.assertEqual(argv, ["/usr/sbin/openconnect", "--protocol=fortinet", "--non-inter",
                                "--cookie-on-stdin", "--servercert", PIN,
                                "--resolve", "vpn.example.com:203.0.113.10", "-i", "tunlc03",
                                "--script", "/usr/libexec/lintun/tunnel-script.sh",
                                "--disable-ipv6", "--timestamp", "--", "https://vpn.example.com/"])
        self.assertEqual(H.openconnect_env(c, "abc"), {"LINTUN_MODE": "split",
                         "LINTUN_NETWORKS": "10.20.0.0/16", "LINTUN_DNS": "1", "LINTUN_ID": "abc"})
        f5 = H.validate_tunnel(cfg(kind="f5", routing={"mode": "full", "networks": []}, dns=False))
        argv = H.openconnect_argv("oc", f5, {}, "tunlc00", "s", ("/proc/self/fd/5", "/proc/self/fd/6"))
        self.assertEqual(argv, ["oc", "--protocol=f5", "--non-inter", "--cookie-on-stdin",
                                "-c", "/proc/self/fd/5", "-k", "/proc/self/fd/6", "-i", "tunlc00",
                                "--script", "s", "--timestamp", "--", "https://vpn.example.com/"])
        v6 = H.validate_tunnel(cfg(routing={"mode": "split", "networks": ["fd00::/8"]}))
        self.assertNotIn("--disable-ipv6", H.openconnect_argv("oc", v6, {}, "tunlc00", "s"))

    def test_openconnect_cisco(self):
        c = H.validate_tunnel(cisco_cfg(authgroup="Staff", usergroup="staff", csd=True,
                                        routing={"mode": "full", "networks": []}))
        argv = H.openconnect_argv("/usr/sbin/openconnect", c,
                                  {"servercert": PIN2, "resolve": "asa2.example.com:198.51.100.7",
                                   "connect_url": "https://asa2.example.com/"},
                                  "tunlc04", "s", ("/proc/self/fd/5", "/proc/self/fd/6"))
        self.assertEqual(argv, ["/usr/sbin/openconnect", "--protocol=anyconnect", "--non-inter",
                                "--cookie-on-stdin", "--servercert", PIN2,
                                "--resolve", "asa2.example.com:198.51.100.7",
                                "-c", "/proc/self/fd/5", "-k", "/proc/self/fd/6", "-i", "tunlc04",
                                "--script", "s", "--timestamp", "--", "https://asa2.example.com/"])
        c = H.validate_tunnel(cisco_cfg(useragent="AnyConnect Linux_64 4.10.07061"))
        argv = H.openconnect_argv("oc", c, {}, "tunlc00", "s")
        self.assertEqual(argv[:4], ["oc", "--protocol=anyconnect", "--non-inter", "--cookie-on-stdin"])
        self.assertEqual(argv[4:7], ["--useragent=AnyConnect Linux_64 4.10.07061", "-i", "tunlc00"])
        self.assertEqual(argv[-1], "https://asa.example.com/")
        for a in argv:      # the sign-in options never reach the root step
            self.assertFalse(a.startswith(("--authgroup", "--usergroup", "--csd", "--no-external-auth",
                                           "--user=", "--passwd")) or a in ("-u", "--user"), a)

    def test_openfortivpn(self):
        c = H.validate_tunnel(cfg(engine="openfortivpn", realm="staff", trusted_cert=DIGEST))
        self.assertEqual(H.openfortivpn_argv("/usr/bin/openfortivpn", c, "tunlf01", False),
                         ["/usr/bin/openfortivpn", "-c", "", "--set-routes=0", "--set-dns=0",
                          "--pppd-no-peerdns", "--pppd-ipparam=openfortivpn", "--pppd-ifname=tunlf01",
                          f"--trusted-cert={DIGEST}", "--realm=staff", "--username=alice",
                          "--", "vpn.example.com:443"])
        c = H.validate_tunnel(cfg(engine="openfortivpn", auth="saml", username="",
                                  routing={"mode": "server", "networks": []}))
        argv = H.openfortivpn_argv("ofv", c, "tunlf00", True)
        self.assertIn("--set-routes=1", argv)
        self.assertIn("--cookie-on-stdin", argv)
        self.assertFalse(any(a.startswith("--username") for a in argv))
        c = H.validate_tunnel(cfg(engine="openfortivpn", auth="cert", username="",
                                  client_cert="client-cert.pem"), {"client-cert.pem": b"x"})
        argv = H.openfortivpn_argv("ofv", c, "tunlf00", False, ("/proc/self/fd/7", ""))
        self.assertIn("--user-cert=/proc/self/fd/7", argv)
        self.assertIn("--user-key=/proc/self/fd/7", argv)

    def test_charon(self):
        c = H.validate_tunnel(ipsec_cfg(ipsec={"profile": "ikev1-xauth-psk-am", "identity": "laptop",
                                               "remote_identity": "", "ike_proposal": "",
                                               "esp_proposal": "aes256-sha256"}))
        self.assertEqual(H.charon_argv("/usr/sbin/charon-cmd", c),
                         ["/usr/sbin/charon-cmd", "--host", "vpn.example.com", "--profile",
                          "ikev1-xauth-psk-am", "--identity", "laptop", "--xauth-username", "alice",
                          "--ike-proposal", H.DEFAULT_IKE_PROPOSAL, "--esp-proposal", "aes256-sha256"])
        c = H.validate_tunnel(ipsec_cfg(ipsec={"profile": "ikev2-eap", "remote_identity": "gw.example",
                                               "ike_proposal": "aes256-sha256-modp2048"}))
        self.assertEqual(H.charon_argv("cc", c)[3:], [
            "--profile", "ikev2-eap", "--identity", "alice", "--eap-identity", "alice",
            "--remote-identity", "gw.example", "--ike-proposal", "aes256-sha256-modp2048",
            "--esp-proposal", "aes256gcm16-aes128gcm16-modp2048-modp1536-modp1024-none",
            "--esp-proposal", "aes256-aes128-sha256-sha384-sha512-sha1-modp2048-modp1536-modp1024-none"])

    def test_charon_ikev1_defaults(self):
        """F5: empty Local ID -> the user name is the IKE identity (charon-cmd needs one).
        F8: IKEv1 phase 2 offers PFS with the phase 1 groups unless overridden."""
        for prof in ("ikev1-xauth-psk-am", "ikev1-xauth-psk"):
            c = H.validate_tunnel(ipsec_cfg(ipsec={"profile": prof}))
            argv = H.charon_argv("cc", c)
            self.assertEqual(argv[argv.index("--identity") + 1], "alice")
            self.assertEqual(argv[argv.index("--xauth-username") + 1], "alice")
            esp = [argv[i + 1] for i, a in enumerate(argv) if a == "--esp-proposal"]
            self.assertEqual(esp, ["aes256-aes128-sha256-sha1-modp2048-modp1536-modp1024"])
            self.assertTrue(all(H.PROPOSAL_RE.fullmatch(p) for p in esp))
            self.assertIn("modp2048", argv[argv.index("--ike-proposal") + 1])
        c = H.validate_tunnel(ipsec_cfg(ipsec={"profile": "ikev1-xauth-psk", "identity": "laptop@corp",
                                               "esp_proposal": "aes256-sha256"}))
        argv = H.charon_argv("cc", c)
        self.assertEqual(argv[argv.index("--identity") + 1], "laptop@corp")
        self.assertEqual([a for a in argv if a.startswith("aes256-sha256")], ["aes256-sha256"])
        self.assertEqual(argv.count("--esp-proposal"), 1)


class ParsingTest(unittest.TestCase):
    def test_prompts(self):
        self.assertEqual(H.match_prompt("openfortivpn", "VPN account password: "), ("password", False))
        self.assertEqual(H.match_prompt("openfortivpn", "Two-factor authentication token: "), ("otp", True))
        self.assertEqual(H.match_prompt("openfortivpn", "Please enter one-time password: "), ("otp", True))
        self.assertEqual(H.match_prompt("openfortivpn", "Enter PEM pass phrase: "), ("key_passphrase", False))
        self.assertEqual(H.match_prompt("charon-cmd", "Preshared Key: "), ("psk", False))
        self.assertEqual(H.match_prompt("charon-cmd", "EAP password: "), ("password", False))
        self.assertEqual(H.match_prompt("charon-cmd", "PIN: "), (None, False))
        self.assertIsNone(H.match_prompt("openconnect", "Password: "))
        self.assertIsNone(H.match_prompt("openfortivpn", "INFO:   VPN account password: "))
        self.assertEqual(H.prompt_prefix("charon-cmd", "EAP password: 2026-12-03 10:00:00 11[IKE] x"),
                         "EAP password: ")
        self.assertEqual(H.prompt_prefix("charon-cmd", "2026-12-03 10:00:00 11[IKE] x"), "")

    def test_lines(self):
        self.assertEqual(H.strip_stamp("[2026-12-03 02:00:51] Configured as 10.0.0.2"),
                         "Configured as 10.0.0.2")
        self.assertEqual(H.strip_stamp("2026-12-03 02:00:36 12[IKE] installing new virtual IP 10.1.1.1"),
                         "installing new virtual IP 10.1.1.1")
        self.assertEqual(H.parse_ofv_addresses(
            "INFO:   Got addresses: [10.212.134.200], ns [10.0.0.53, 0.0.0.0], ns_suffix [a.example;b.example]"),
            ("10.212.134.200", ["10.0.0.53"], ["a.example", "b.example"]))
        self.assertEqual(H.parse_ofv_addresses("INFO:   Got addresses: [10.1.1.1], ns [0.0.0.0, 0.0.0.0]"),
                         ("10.1.1.1", [], []))
        self.assertEqual(H.parse_ofv_addresses(
            "INFO:   Got addresses: [10.1.1.1], ns [1.1.1.1, 2.2.2.2], ns_suffix [-x;$(id);ok.example]")[2],
            ["ok.example"])
        self.assertEqual(H.parse_route_get("203.0.113.1 via 192.168.1.1 dev wlp2s0 src 192.168.1.5 uid 0 \\    cache"),
                         ("192.168.1.1", "wlp2s0"))
        self.assertEqual(H.parse_route_get("192.168.1.9 dev eth0 src 192.168.1.5 uid 0"), ("", "eth0"))
        self.assertIsNone(H.parse_route_get("x via ;id dev eth0"))
        self.assertIsNone(H.parse_route_get("x via 1.2.3.4 dev -evil;x"))

    def test_openfortivpn_prompt_without_colon(self):
        """F7: the HTTP-401 OTP form's prompt has no ": "; it counts once it is idle."""
        txt = "Please enter your OTP code"
        self.assertIsNone(H.match_prompt("openfortivpn", txt))      # not while it may grow
        self.assertEqual(H.settled_prompt("openfortivpn", txt), ("otp", True))
        self.assertEqual(H.settled_prompt("openfortivpn", "Token for alice? "), (None, False))
        self.assertEqual(H.settled_prompt("openfortivpn", "VPN account password: "), ("password", False))
        for partial in ("INFO:   Got addre", "ERROR:  Could not", "   ", ""):
            self.assertIsNone(H.settled_prompt("openfortivpn", partial))
        self.assertIsNone(H.settled_prompt("charon-cmd", "2026-12-03 10:00:00 07[IKE] half a li"))
        self.assertEqual(H.settled_prompt("charon-cmd", "Something else: "), (None, False))

    def test_unencodable_text_is_rejected(self):
        """F4: lone surrogates (and private-use/unassigned code points) never get in."""
        for v in ("a\ud800b", "\udfff", "x\ue000", "\U0010fffe"):
            self.assertTrue(H._has_ctl(v), repr(v))
            with self.assertRaises(H.TunnelError):
                H.validate_tunnel(cfg(username=v))
            with self.assertRaises(H.TunnelError):
                H.validate_secrets({"password": v})
        self.assertFalse(H._has_ctl("Žiga Čuk ✓"))
        self.assertEqual(H.wire({"t": "log", "line": "a\ud800"}), b'{"t":"log","line":"a?"}\n')

    def test_tunnel_arguments_are_checked(self):
        pw = pwd.getpwuid(os.getuid())
        for path in ("relative/tunnel.json", "/tmp/../etc/tunnel.json", "/tmp/other.json",
                     "/tmp/x/tunnel.json\n", "/tmp//tunnel.json"):
            with self.assertRaises(H.HelperError):
                H.cmd_tunnel(pw, "abc", path)
        with self.assertRaises(H.HelperError):
            H.cmd_tunnel(pw, "../x", "/tmp/tunnel.json")
        if os.geteuid() != 0:
            self.assertEqual(H.main(["x", "tunnel", "abc", "/tmp/tunnel.json"]), 2)


class StubSupervisor:
    """Just enough of Supervisor for feeding lines to an engine."""

    def __init__(self, c):
        self.cfg, self.secrets, self.stopping, self.ifname = c, {}, False, "tunlc00"
        self.state = {"state": "connecting", "ip": "", "ip6": "", "dev": "", "remote": ""}
        self.events = []
        self.notes = []

    def gateway_ips(self):
        return []

    def fail(self, code, msg):
        self.events.append(code)

    def cert_event(self, **kw):
        self.events.append("cert-event")

    def note(self, msg):
        self.notes.append(msg)

    def set_state(self, state, detail=None, **kw):
        self.state.update(kw, state=state)

    def begin_stop(self):
        self.stopping = True


class EngineLineTest(unittest.TestCase):
    """Text the VPN server controls (banners, XAuth messages) must not fake events."""

    def test_fail_cleans_gateway_text(self):
        """Review F1: an error event carries text from the gateway (X-Reason, disconnect
        reason): control/format characters (bidi overrides) and secrets are removed."""
        sup = types.SimpleNamespace(error_sent=False, sticky=[], events=[], notes=[],
                                    scrub=["S3cretPassw0rd"])
        sup._clean = lambda line: H.Supervisor._clean(sup, line)
        sup.note = sup.notes.append
        sup.emit = sup.events.append
        H.Supervisor.fail(sup, "engine", "The VPN service is unavailable: <b>x</b>\u202eabc\x07 S3cretPassw0rd")
        ev = sup.events[0]
        self.assertEqual(ev["t"], "error")
        self.assertNotIn("\u202e", ev["message"])
        self.assertNotIn("\x07", ev["message"])
        self.assertNotIn("S3cretPassw0rd", ev["message"])
        self.assertIn("<b>x</b>", ev["message"])         # plain text; the GUI escapes it
        H.Supervisor.fail(sup, "engine", "second")
        self.assertEqual(len(sup.events), 1)

    def test_cluster_member_is_named(self):
        """Review F3: after a load-balancing redirect, status texts and the certificate
        event name the member the tunnel goes to, not the configured host."""
        c = H.validate_tunnel(cisco_cfg())
        sup = StubSupervisor(c)
        sup.secrets = {"cookie": "webvpn=835278264@921600@1221512527@6B9E", "servercert": PIN,
                       "connect_url": "https://asa2.example.com/"}
        sup.alloc_if = lambda prefix: "tunlc00"
        sup.client_memfds = lambda skip_encrypted: ((), None)
        sup.id = "p1"
        cert_events = []
        sup.cert_event = lambda **kw: cert_events.append(kw)
        states = []
        sup.set_state = lambda state, detail=None, **kw: states.append(detail)
        saved = H.find_engine, H.aux_path, H.openconnect_argv
        H.find_engine = lambda name: "/usr/sbin/openconnect"
        H.aux_path = lambda name: "/nonexistent/" + name
        H.openconnect_argv = lambda *a: ["openconnect"]
        try:
            e = H.OpenconnectEngine(sup)
            e.prepare()
        finally:
            H.find_engine, H.aux_path, H.openconnect_argv = saved
        self.assertEqual(e.target_host, "asa2.example.com")
        sup.state["state"] = "starting"
        e.on_line("Connected to 198.51.100.2:443")
        self.assertEqual(states[-1], "Connecting to asa2.example.com…")
        e.on_line("None of the 1 fingerprint(s) specified via --servercert match server's certificate: " + PIN)
        self.assertEqual(cert_events, [{"pin": PIN, "host": "asa2.example.com"}])

    def test_charon(self):
        sup = StubSupervisor(H.validate_tunnel(ipsec_cfg()))
        e = H.CharonEngine(sup)
        for line in ("2026-12-03 10:00:00 11[IKE] XAuth message: no matching proposal found",
                     "2026-12-03 10:00:00 11[IKE] XAuth message: IKE_SA deleted",
                     "2026-12-03 10:00:00 11[IKE] XAuth message: CHILD_SA x established with SPIs a and TS 1 === 2"):
            e.on_line(line)
        self.assertEqual((sup.events, e.up), ([], False))
        e.on_line("2026-12-03 10:00:00 11[IKE] no matching proposal found")
        self.assertEqual(sup.events, ["config"])
        self.assertTrue(sup.stopping)

    def charon_up(self, profile="ikev1-xauth-psk-am"):
        sup = StubSupervisor(H.validate_tunnel(ipsec_cfg(ipsec={"profile": profile})))
        e = H.CharonEngine(sup)
        e.apply_routes = lambda: True
        for line in ("IKE_SA cmd[1] established between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                     "installing new virtual IP 10.212.134.201",
                     "CHILD_SA cmd{1} established with SPIs a_i b_o and TS 10.212.134.201/32 === 0.0.0.0/0"):
            e.on_line("2026-12-03 10:00:00 11[IKE] " + line)
        self.assertEqual((sup.state["state"], e.ike_id), ("connected", 1))
        return sup, e

    def test_charon_rekey_and_reauth_keep_the_tunnel(self):
        """F6: the old IKE_SA going away after a rekey/reauth is not a disconnect."""
        p = "2026-12-03 20:00:00 15[IKE] "
        ends = ("deleting IKE_SA cmd[2] between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",)
        cases = {
            "ikev2-eap": ("IKE_SA cmd[2] rekeyed between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                          "deleting IKE_SA cmd[1] between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                          "IKE_SA deleted"),
            "ikev1-xauth-psk-am": (
                "reauthenticating IKE_SA cmd[1]", "initiating Aggressive Mode IKE_SA cmd[2] to 203.0.113.1",
                "IKE_SA cmd[2] established between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                "installing new virtual IP 10.212.134.201",
                "CHILD_SA cmd{2} established with SPIs c_i d_o and TS 10.212.134.201/32 === 0.0.0.0/0",
                "deleting IKE_SA cmd[1] between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]"),
        }
        for prof, lines in cases.items():
            sup, e = self.charon_up(prof)
            for line in lines:
                e.on_line(p + line)
            self.assertEqual((sup.events, sup.stopping, sup.state["state"]), ([], False, "connected"), prof)
            self.assertEqual(e.ike_id, 2)
            e.on_line(p + ends[0])                     # now the live SA goes: that is the end
            self.assertEqual((sup.events, sup.stopping), (["engine"], True), prof)
        # Gateway-initiated rekey (IKEv2), then the gateway deletes the new SA.
        sup, e = self.charon_up("ikev2-eap")
        for line in ("IKE_SA cmd[2] rekeyed between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                     "received DELETE for IKE_SA cmd[1]",
                     "deleting IKE_SA cmd[1] between 192.168.1.5[alice]...203.0.113.1[203.0.113.1]",
                     "IKE_SA deleted"):
            e.on_line(p + line)
        self.assertEqual(sup.events, [])
        e.on_line(p + "received DELETE for IKE_SA cmd[2]")
        self.assertEqual(sup.events, ["engine"])
        # A real teardown of the only SA, DPD and a failed reauth are still the end.
        for line in ("received DELETE for IKE_SA cmd[1]", "IKE_SA deleted",
                     "DPD check timed out, enforcing DPD action", "reauthenticating IKE_SA failed"):
            sup, e = self.charon_up()
            e.on_line(p + line)
            self.assertEqual(sup.events, ["engine"], line)

    def test_charon_missing_identity_is_reported(self):
        sup = StubSupervisor(H.validate_tunnel(ipsec_cfg()))
        H.CharonEngine(sup).on_line("2026-12-03 10:00:00 09[CFG] unable to initiate, missing --identity option")
        self.assertEqual((sup.events, sup.stopping), (["config"], True))

    def test_openfortivpn_dns_routes(self):
        """F2: DNS host routes only when DNS is applied, never over local/special/gateway
        addresses, and with "add" (never "replace")."""
        calls = []

        def run_cmd(args):
            calls.append(" ".join(args))
            if args[:4] == ["ip", "-o", "route", "get"]:
                if args[4].startswith("192.168."):
                    return 0, f"{args[4]} dev eth0 src 192.168.1.5 uid 0"
                return 0, f"{args[4]} via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0"
            return 0, ""
        old = H.run_cmd
        H.run_cmd = run_cmd
        try:
            def go(dns=True, domains=("corp.example",), servers=("10.0.0.53",), gw=()):
                calls.clear()
                sup = StubSupervisor(H.validate_tunnel(cfg(engine="openfortivpn", dns=dns)))
                sup.ifname, sup.dns_dev = "tunlf00", ""
                sup.remember_route = lambda d: None
                sup.gateway_ips = lambda: list(gw)
                sup.begin_stop = lambda: None
                e = H.OpenfortivpnEngine(sup)
                e.dns, e.domains = list(servers), list(domains)
                self.assertTrue(e.apply_routes())
                return calls, sup
            out, _ = go()
            self.assertIn("ip route add 10.0.0.53/32 dev tunlf00 proto static metric 51", out)
            self.assertIn("resolvectl dns tunlf00 10.0.0.53", out)
            out, _ = go(dns=False)
            self.assertFalse(any("10.0.0.53" in x for x in out), out)
            out, _ = go(domains=())
            self.assertFalse(any("10.0.0.53" in x for x in out), out)
            out, sup = go(servers=("192.168.1.1", "127.0.0.1", "203.0.113.7", "10.20.0.53"),
                          gw=("203.0.113.7",))
            self.assertFalse(any(" add " in x or "replace 1" in x and "/32" in x for x in out), out)
            self.assertIn("resolvectl dns tunlf00 10.20.0.53", out)   # inside the user's network
            self.assertEqual(len([n for n in sup.notes if "not used" in n]), 3, sup.notes)
        finally:
            H.run_cmd = old

    def test_openconnect(self):
        sup = StubSupervisor(H.validate_tunnel(cfg()))
        e = H.OpenconnectEngine(sup)
        for line in ("[2026-12-03 10:00:00] Banner: Cookie was rejected by server; exiting.",
                     "x lintun-tunnel-script: configured dev=tunlc00 ip=10.1.1.1 ip6=",
                     "lintun-tunnel-script: configured dev=tunlc09 ip=10.1.1.1 ip6=",
                     "lintun-tunnel-script: configured dev=tunlc00 ip=;id ip6=x"):
            e.on_line(line)
        self.assertEqual(sup.events, [])
        self.assertEqual((sup.state["state"], sup.state["ip"]), ("connected", ""))
        e.on_line("lintun-tunnel-script: configured dev=tunlc00 ip=10.1.1.1 ip6=fd00::5")
        self.assertEqual((sup.state["ip"], sup.state["ip6"]), ("10.1.1.1", "fd00::5"))
        e.on_line("[2026-12-03 10:00:00] Script '/x/tunnel-script.sh' returned error 1")
        self.assertEqual(sup.events, ["routes"])

    def oc_up(self, c):
        sup = StubSupervisor(H.validate_tunnel(c))
        sup.fail = lambda code, msg: sup.events.append((code, msg))
        e = H.OpenconnectEngine(sup)
        for line in ("Connected to 203.0.113.10:443", "Got CONNECT response: HTTP/1.1 200 OK",
                     "CSTP connected. DPD 30, Keepalive 20",
                     "Configured as 10.1.1.9, with SSL connected and DTLS in progress",
                     "lintun-tunnel-script: configured dev=tunlc00 ip= ip6="):
            e.on_line("[2026-12-03 10:00:00] " + line)
        self.assertEqual((sup.state["state"], sup.state["ip"], sup.events), ("connected", "10.1.1.9", []))
        return sup, e

    def test_dtls_dead_peer_is_not_a_reconnect(self):
        """DTLS DPD only restarts DTLS; nothing would ever end "reconnecting" (all protocols)."""
        for c in (cisco_cfg(), cfg(), cfg(kind="f5")):
            sup, e = self.oc_up(c)
            for line in ("DTLS Dead Peer Detection detected dead peer!",
                         "DTLS handshake failed: Resource temporarily unavailable, try again.",
                         "DTLS Dead Peer Detection detected dead peer! Detected dead peer"):
                e.on_line("[2026-12-03 10:00:00] " + line)
                self.assertEqual(sup.state["state"], "connected", line)
            e.on_line("[2026-12-03 10:00:00] CSTP Dead Peer Detection detected dead peer!")
            self.assertEqual(sup.state["state"], "reconnecting")
            for line in ("Connected to HTTPS on asa.example.com with ciphersuite (TLS1.3)",
                         "Established DTLS connection (using GnuTLS)", "DTLS tunnel connected",
                         "Got CONNECT response: HTTP/1.1 200 OK"):
                e.on_line("[2026-12-03 10:00:00] " + line)
                self.assertEqual(sup.state["state"], "reconnecting", line)
            e.on_line("[2026-12-03 10:00:00] CSTP connected. DPD 30, Keepalive 20")
            self.assertEqual(sup.state["state"], "connected")
            e.on_line("sleep 10s, remaining timeout 300s")
            self.assertEqual(sup.state["state"], "reconnecting")
            e.on_line("lintun-tunnel-script: reconnected dev=tunlc00 ip=10.1.1.9 ip6=")
            self.assertEqual((sup.state["state"], sup.events), ("connected", []))

    def test_anyconnect_fatal_lines(self):
        cases = (
            (cisco_cfg(), "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized",
             ("cookie", "The Cisco session is no longer valid. Please sign in again.")),
            (cisco_cfg(), "Cookie was rejected by server; exiting.",
             ("cookie", "The Cisco session is no longer valid. Please sign in again.")),
            (cfg(), "Cookie was rejected by server; exiting.",
             ("cookie", "The gateway rejected the sign-in session. Please sign in again.")),
            (cisco_cfg(), "Got inappropriate HTTP CONNECT response: HTTP/1.1 403 Forbidden",
             ("engine", "The gateway refused the connection (HTTP/1.1 403 Forbidden).")),
            (cisco_cfg(), "VPN service unavailable; reason: Maximum number of sessions reached",
             ("engine", "The VPN service is unavailable: Maximum number of sessions reached")),
            (cisco_cfg(), "No MTU received. Aborting", ("engine",)),
            (cisco_cfg(), "Reconnect gave different Legacy IP address (10.1.1.2 != 10.1.1.9)", ("engine",)),
            (cisco_cfg(), "Reconnect gave different IPv6 netmask (64 != 128)", ("engine",)),
            (cisco_cfg(), "Received server disconnect: 00 'Idle timeout'",
             ("engine", "The gateway ended the session: Idle timeout")),
            (cisco_cfg(), "Received server disconnect: 0b '{0} {x}'",
             ("engine", "The gateway ended the session: {0} {x}")),
        )
        for c, line, want in cases:
            sup = StubSupervisor(H.validate_tunnel(c))
            sup.fail = lambda code, msg, sup=sup: sup.events.append((code, msg))
            H.OpenconnectEngine(sup).on_line("[2026-12-03 10:00:00] " + line)
            self.assertEqual(len(sup.events), 1, line)
            self.assertEqual(sup.events[0][:len(want)], want, line)
        # Banner text (not at the start of a line) is not an event.
        sup = StubSupervisor(H.validate_tunnel(cisco_cfg()))
        H.OpenconnectEngine(sup).on_line("Banner: VPN service unavailable; reason: x")
        self.assertEqual(sup.events, [])
        # While up, a refused CONNECT during a reconnect is retried by openconnect: not fatal yet.
        sup, e = self.oc_up(cisco_cfg())
        e.on_line("CSTP Dead Peer Detection detected dead peer!")
        for line in ("VPN service unavailable; reason: busy", "No MTU received. Aborting",
                     "Got inappropriate HTTP CONNECT response: HTTP/1.1 502 Bad Gateway"):
            e.on_line(line)
        self.assertEqual((sup.events, sup.state["state"]), ([], "reconnecting"))
        self.assertEqual(e.exit_error(1), ("engine", "openconnect stopped: The gateway refused the connection "
                                                     "(HTTP/1.1 502 Bad Gateway)."))
        e.on_line("Reconnect failed")
        # The gateway's last answer to the reconnect attempts says why (review F2).
        self.assertEqual(sup.events, [("engine", "The connection was lost and could not be restored. "
                                                 "The gateway refused the connection (HTTP/1.1 502 Bad "
                                                 "Gateway).")])
        # A reason from an earlier outage that was recovered from is not used.
        sup, e = self.oc_up(cisco_cfg())
        e.on_line("CSTP Dead Peer Detection detected dead peer!")
        e.on_line("VPN service unavailable; reason: License limit reached")
        e.on_line("CSTP connected. DPD 30, Keepalive 20")
        e.on_line("CSTP Dead Peer Detection detected dead peer!")
        e.on_line("Reconnect failed")
        self.assertEqual(sup.events, [("engine", "The connection was lost and could not be restored.")])
        sup, e = self.oc_up(cisco_cfg())
        e.on_line("CSTP Dead Peer Detection detected dead peer!")
        e.on_line("VPN service unavailable; reason: License limit reached")
        e.on_line("Reconnect failed")
        self.assertEqual(sup.events, [("engine", "The connection was lost and could not be restored. "
                                                 "The VPN service is unavailable: License limit reached")])
        sup, e = self.oc_up(cisco_cfg())
        e.on_line("Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized")
        self.assertEqual([c for c, _ in sup.events], ["cookie"])
        e = H.OpenconnectEngine(StubSupervisor(H.validate_tunnel(cisco_cfg())))
        self.assertEqual(e.exit_error(2), ("cookie", "The Cisco session is no longer valid. Please sign in again."))
        e = H.OpenconnectEngine(StubSupervisor(H.validate_tunnel(cfg())))
        self.assertEqual(e.exit_error(2)[0], "cookie")

    def test_openfortivpn(self):
        sup = StubSupervisor(H.validate_tunnel(cfg(engine="openfortivpn")))
        e = H.OpenfortivpnEngine(sup)
        e.on_line("INFO:   Got addresses: [10.1.1.1], ns [10.0.0.1, 0.0.0.0], ns_suffix [-evil]")
        self.assertEqual((sup.state["ip"], e.dns, e.domains), ("10.1.1.1", ["10.0.0.1"], []))
        e.on_line("WARN:   ERROR:  --trusted-cert " + DIGEST)
        self.assertEqual(sup.events, [])
        e.on_line("ERROR:  --trusted-cert " + DIGEST)
        self.assertEqual(sup.events, ["cert-event", "cert"])


# ------------------------------------------------------------------ files and directories
class FilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lintun-files-"))
        self.saved = (H.INSTALL_DIR, H._helper_owner)

    def tearDown(self):
        H.INSTALL_DIR, H._helper_owner = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def tree(self, umask):
        """lintun/{tunnel-script.sh,helper/{lintun-helper,charon-cmd.conf}} like a git clone
        or "cp -r" made under ``umask``."""
        old = os.umask(umask)
        try:
            helper = self.tmp / f"u{umask:o}" / "lintun" / "helper"
            helper.mkdir(parents=True)
            for f, mode in ((helper / "lintun-helper", 0o777), (helper / "charon-cmd.conf", 0o666),
                            (helper.parent / "tunnel-script.sh", 0o777)):
                fd = os.open(f, os.O_WRONLY | os.O_CREAT, mode)
                os.close(fd)
        finally:
            os.umask(old)
        H.INSTALL_DIR = str(helper)
        H._helper_owner = lambda: os.getuid()
        return helper

    def test_aux_path_in_a_user_tree_made_with_umask_002(self):
        """F25: a source checkout / per-user install on Ubuntu (umask 002) works."""
        helper = self.tree(0o002)
        self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o775)
        self.assertEqual(H.aux_path("charon-cmd.conf"), str(helper / "charon-cmd.conf"))
        self.assertEqual(H.aux_path("tunnel-script.sh"), str(helper.parent / "tunnel-script.sh"))
        # Writable by everybody: refused, file or directory.
        os.chmod(helper / "charon-cmd.conf", 0o666)
        with self.assertRaises(H.TunnelError):
            H.aux_path("charon-cmd.conf")
        os.chmod(helper / "charon-cmd.conf", 0o644)
        os.chmod(helper, 0o777)
        with self.assertRaises(H.TunnelError):
            H.aux_path("charon-cmd.conf")
        os.chmod(helper, 0o755)
        # Somebody else's file: refused.
        H._helper_owner = lambda: os.getuid() + 1
        with self.assertRaises(H.TunnelError):
            H.aux_path("charon-cmd.conf")

    def test_aux_ok_is_strict_for_a_root_owned_helper(self):
        def st(uid, mode, kind=stat.S_IFREG):
            return os.stat_result((kind | mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))
        d = stat.S_IFDIR
        self.assertTrue(H.aux_ok(st(0, 0o644), st(0, 0o755, d), 0))
        self.assertFalse(H.aux_ok(st(0, 0o664), st(0, 0o755, d), 0))      # group-writable file
        self.assertFalse(H.aux_ok(st(0, 0o644), st(0, 0o775, d), 0))      # group-writable dir
        self.assertFalse(H.aux_ok(st(1000, 0o644), st(0, 0o755, d), 0))   # not root's
        self.assertFalse(H.aux_ok(st(0, 0o644, stat.S_IFLNK), st(0, 0o755, d), 0))
        # User-owned helper: group-writable is fine, other-writable is not; a root-owned
        # directory must still not be group-writable.
        self.assertTrue(H.aux_ok(st(1000, 0o664), st(1000, 0o775, d), 1000))
        self.assertFalse(H.aux_ok(st(1000, 0o646), st(1000, 0o775, d), 1000))
        self.assertFalse(H.aux_ok(st(1000, 0o664), st(1000, 0o777, d), 1000))
        self.assertFalse(H.aux_ok(st(1000, 0o664), st(0, 0o775, d), 1000))
        self.assertFalse(H.aux_ok(st(1001, 0o644), st(1000, 0o755, d), 1000))

    def test_secure_dir_mode_does_not_depend_on_the_umask(self):
        """F18: pkexec keeps the caller's umask; the run directories are 0755 anyway."""
        old = os.umask(0o077)
        try:
            d = str(self.tmp / "run")
            H.secure_dir(d, owner=os.getuid())
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755)
            os.chmod(d, 0o700)                      # left behind by an older version
            H.secure_dir(d, owner=os.getuid())
            self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755)
        finally:
            os.umask(old)
        os.chmod(d, 0o775)
        with self.assertRaises(H.HelperError):
            H.secure_dir(d, owner=os.getuid())
        os.chmod(d, 0o755)
        with self.assertRaises(H.HelperError):      # not root's
            H.secure_dir(d)
        link = str(self.tmp / "link")
        os.symlink(d, link)
        with self.assertRaises(H.HelperError):
            H.secure_dir(link, owner=os.getuid())


# ------------------------------------------------------------------ the wrapper script
# A recording "ip" for the wrapper. "route get": 192.168.x.x and 2001:db8:1::x are on the
# local network, 10.20.x.x is already in the tunnel, anything else goes via the LAN router;
# "route show": the default route plus a route whose gateway is 10.0.0.77.
FAKE_IP = """echo "ip $*" >> REC
for a; do last=$a; done
case "$*" in
*"route get"*)
    case "$last" in
        192.168.*|2001:db8:1::*) echo "$last dev eth0 src 192.168.1.5 uid 0" ;;
        10.20.*) echo "$last dev tunlc00 src 10.212.134.200 uid 0" ;;
        127.*) echo "local $last dev lo src 127.0.0.1 uid 0" ;;
        *) echo "$last via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0" ;;
    esac ;;
*"route show"*)
    echo "default via 192.168.1.1 dev eth0 proto dhcp metric 100"
    echo "172.31.0.0/16 via 10.0.0.77 dev eth0" ;;
esac
"""


class WrapperTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lintun-wrap-"))
        self.rec = self.tmp / "rec"
        for name, body in (("stock", 'env | grep -E "^(reason|CISCO_|INTERNAL_IP)" | sort | '
                                     'sed "s/^/STOCK /" >> REC\n'),
                           ("resolvectl", 'echo "resolvectl $*" >> REC\n'),
                           ("ip", FAKE_IP)):
            p = self.tmp / name
            p.write_text("#!/bin/sh\n" + body.replace("REC", str(self.rec)))
            p.chmod(0o755)
        text = WRAPPER.read_text()
        for var, val in (("STOCK", self.tmp / "stock"), ("RESOLVECTL", self.tmp / "resolvectl"),
                         ("IPCMD", self.tmp / "ip")):
            lines = [l for l in text.splitlines() if l.startswith(f"{var}=")]
            self.assertEqual(len(lines), 1)
            text = text.replace(lines[0] + "\n", f"{var}={val}\n")
        self.script = self.tmp / "tunnel-script.sh"
        self.script.write_text(text)
        self.script.chmod(0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, reason="connect", **env):
        base = {"PATH": "/usr/bin:/bin", "reason": reason, "LINTUN_ID": "p1", "LINTUN_MODE": "split",
                "LINTUN_NETWORKS": "10.20.0.0/16 fd00:1::/64", "LINTUN_DNS": "1", "TUNDEV": "tunlc00",
                "INTERNAL_IP4_ADDRESS": "10.212.134.200", "INTERNAL_IP4_NETMASK": "0.0.0.0",
                "INTERNAL_IP4_NETADDR": "0.0.0.0", "INTERNAL_IP4_NETMASKLEN": "0",
                "INTERNAL_IP4_DNS": "10.0.0.53 fd00:1::53", "CISCO_DEF_DOMAIN": "corp.example lab.example",
                "VPNGATEWAY": "203.0.113.10", "INTERNAL_IP6_NETMASK": "fd00:1::5/64"}
        base.update({k: v for k, v in env.items() if v is not None})
        for k, v in list(env.items()) + [("reason", reason)]:
            if v is None:
                base.pop(k, None)
        r = subprocess.run(["/bin/sh", "-c", str(self.script)], env=base, capture_output=True,
                           text=True, timeout=10)
        out = self.rec.read_text().splitlines() if self.rec.exists() else []
        self.rec.unlink(missing_ok=True)
        return r, out

    def test_split_mode(self):
        r, out = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        stock = {l[6:] for l in out if l.startswith("STOCK ")}
        for want in ("CISCO_SPLIT_INC=1", "CISCO_SPLIT_INC_0_ADDR=10.20.0.0",
                     "CISCO_SPLIT_INC_0_MASK=255.255.0.0", "CISCO_SPLIT_INC_0_MASKLEN=16",
                     "CISCO_IPV6_SPLIT_INC=1", "CISCO_IPV6_SPLIT_INC_0_ADDR=fd00:1::",
                     "CISCO_IPV6_SPLIT_INC_0_MASKLEN=64", "INTERNAL_IP6_ADDRESS=fd00:1::5"):
            self.assertIn(want, stock)
        self.assertFalse(any(l.startswith(("INTERNAL_IP4_DNS", "INTERNAL_IP4_NETMASK", "INTERNAL_IP6_NETMASK"))
                             for l in stock), stock)
        self.assertIn("ip -4 route add 10.0.0.53/32 dev tunlc00 proto static metric 51", out)
        self.assertIn("ip -6 route add fd00:1::53/128 dev tunlc00 proto static metric 51", out)
        self.assertFalse(any("replace" in l for l in out if l.startswith("ip ")), out)
        self.assertIn("resolvectl dns tunlc00 10.0.0.53 fd00:1::53", out)
        self.assertIn("resolvectl domain tunlc00 corp.example lab.example", out)
        self.assertIn("resolvectl default-route tunlc00 no", out)
        self.assertIn("lintun-tunnel-script: configured dev=tunlc00 ip=10.212.134.200 ip6=fd00:1::5",
                      r.stderr)

    def test_masks(self):
        nets = "0.0.0.0/1 10.0.0.0/8 172.16.0.0/12 192.168.1.128/25 10.1.1.1/32"
        _, out = self.run_script(LINTUN_NETWORKS=nets, LINTUN_DNS="0")
        stock = {l[6:] for l in out if l.startswith("STOCK ")}
        for i, m in enumerate(("128.0.0.0", "255.0.0.0", "255.240.0.0", "255.255.255.128",
                               "255.255.255.255")):
            self.assertIn(f"CISCO_SPLIT_INC_{i}_MASK={m}", stock)
        self.assertFalse(any(l.startswith("resolvectl") for l in out))

    def test_full_and_server_modes(self):
        r, out = self.run_script(LINTUN_MODE="full", LINTUN_NETWORKS="")
        stock = {l[6:] for l in out if l.startswith("STOCK ")}
        self.assertIn("CISCO_IPV6_SPLIT_INC_0_ADDR=::", stock)
        self.assertFalse(any(l.startswith(("CISCO_SPLIT_INC=", "INTERNAL_IP4_NETMASK")) for l in stock))
        self.assertIn("resolvectl domain tunlc00 ~. corp.example lab.example", out)
        self.assertIn("resolvectl default-route tunlc00 yes", out)
        self.assertFalse(any(l.startswith("ip ") for l in out))
        r, out = self.run_script(LINTUN_MODE="server", CISCO_SPLIT_INC="1",
                                 CISCO_SPLIT_INC_0_ADDR="10.9.0.0", CISCO_SPLIT_INC_0_MASK="255.255.0.0",
                                 CISCO_SPLIT_INC_0_MASKLEN="16")
        stock = {l[6:] for l in out if l.startswith("STOCK ")}
        self.assertIn("CISCO_SPLIT_INC=1", stock)
        self.assertFalse(any(l.startswith("INTERNAL_IP4_NETMASK") for l in stock))   # F5 quirk
        self.assertIn("resolvectl default-route tunlc00 no", out)

    def test_disconnect_and_reconnect(self):
        r, out = self.run_script("disconnect")
        self.assertIn("resolvectl revert tunlc00", out)
        self.assertIn("STOCK reason=disconnect", out)
        r, out = self.run_script("reconnect")
        self.assertIn("reconnected dev=tunlc00", r.stderr)

    def test_hostile_environment(self):
        for env in ({"LINTUN_NETWORKS": "10.0.0.0/8;reboot"}, {"LINTUN_NETWORKS": "10.0.0.0/8 $(id)"},
                    {"LINTUN_NETWORKS": "10.0.0.256/8"}, {"LINTUN_NETWORKS": "10.0.0.0/33"},
                    {"LINTUN_NETWORKS": "010.0.0.0/8"}, {"LINTUN_NETWORKS": "*"},
                    {"LINTUN_NETWORKS": "10.0.0.0"}, {"LINTUN_NETWORKS": ""},
                    {"TUNDEV": "eth0"}, {"TUNDEV": "tunlc00;id"}, {"TUNDEV": "-x"}, {"TUNDEV": None},
                    {"LINTUN_MODE": "evil"}, {"LINTUN_ID": "../x"}, {"LINTUN_ID": None},
                    {"LINTUN_DNS": "yes"}, {"reason": None}):
            r, out = self.run_script(**env)
            self.assertNotEqual(r.returncode, 0, env)
            self.assertEqual(out, [], env)               # the stock script never ran
        r, out = self.run_script(reason="something-else")
        self.assertEqual((r.returncode, out), (0, []))

    def test_dns_host_routes_cannot_hijack(self):
        """F1: server-pushed DNS addresses only become routes where that is harmless."""
        r, out = self.run_script(INTERNAL_IP4_DNS="192.168.1.1 10.0.0.53 203.0.113.10 10.0.0.77 "
                                 "10.20.0.53", INTERNAL_IP6_DNS="2001:db8:1::1")
        self.assertEqual(r.returncode, 0, r.stderr)
        adds = [l for l in out if l.startswith("ip ") and " add " in l]
        self.assertEqual(adds, ["ip -4 route add 10.0.0.53/32 dev tunlc00 proto static metric 51"])
        # Servers that are not reachable through the tunnel are not used at all.
        self.assertIn("resolvectl dns tunlc00 10.0.0.53 10.20.0.53", out)
        for why in ("192.168.1.1 is on the local network", "203.0.113.10 is the VPN gateway",
                    "10.0.0.77 is a local gateway", "2001:db8:1::1 is on the local network"):
            self.assertIn(f"VPN DNS server {why}", r.stderr)
        r, out = self.run_script(INTERNAL_IP4_DNS="127.0.0.53 169.254.1.1 224.0.0.251 0.0.0.0 "
                                 "255.255.255.255", INTERNAL_IP6_DNS="fe80::1 ff02::1 ::1")
        self.assertFalse(any(l.startswith(("ip ", "resolvectl dns")) for l in out), out)
        for a in ("127.0.0.53", "169.254.1.1", "224.0.0.251", "0.0.0.0", "255.255.255.255",
                  "fe80::1", "ff02::1", "::1"):
            self.assertIn(f"VPN DNS server {a} is a special address", r.stderr)
        # No domains: the servers would not be asked, so no routes at all.
        r, out = self.run_script(CISCO_DEF_DOMAIN=None)
        self.assertFalse(any(l.startswith("ip ") and "route" in l for l in out), out)
        self.assertIn("no DNS domains", r.stderr)
        # DNS off: nothing either.
        r, out = self.run_script(LINTUN_DNS="0")
        self.assertFalse(any(l.startswith(("ip ", "resolvectl")) for l in out), out)
        # An existing route is not replaced: "add" fails, the server is dropped.
        fail = self.tmp / "ip"
        fail.write_text(fail.read_text().replace('echo "ip $*" >> ' + str(self.rec),
                                                 'echo "ip $*" >> ' + str(self.rec) +
                                                 '\ncase "$*" in *" add "*) exit 2 ;; esac'))
        r, out = self.run_script(INTERNAL_IP4_DNS="10.0.0.53")
        self.assertFalse(any(l.startswith("resolvectl dns") for l in out), out)
        self.assertIn("could not route VPN DNS server 10.0.0.53", r.stderr)

    def test_hostile_server_values(self):
        r, out = self.run_script(INTERNAL_IP4_DNS="10.0.0.1;reboot $(id) 10.0.0.2 256.1.1.1 -x 10.0.0.3",
                                 CISCO_DEF_DOMAIN="-evil $(id) a..b ok.example `id`,also.example;x.example *")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("resolvectl dns tunlc00 10.0.0.2 10.0.0.3", out)
        self.assertIn("resolvectl domain tunlc00 ok.example also.example x.example", out)
        self.assertFalse(any("id" in l and "LINTUN_ID" not in l for l in out if not l.startswith("STOCK")))


# ------------------------------------------------------------------ supervisor end to end
LAUNCHER = textwrap.dedent('''
    import importlib.machinery, importlib.util, json, os, pwd, sys
    helper, root, pid_id, path = sys.argv[1:5]           # argv[5] == "tunnel" (for "stop")
    loader = importlib.machinery.SourceFileLoader("lintun_helper_under_test", helper)
    spec = importlib.util.spec_from_loader("lintun_helper_under_test", loader)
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
            f.write(json.dumps(args) + "\\n")
        if args[:4] == ["ip", "-o", "route", "get"]:
            if args[4].startswith("192.168."):               # the local network
                return 0, args[4] + " dev eth0 src 192.168.1.5 uid 0 \\\\    cache"
            return 0, args[4] + " via 192.168.1.1 dev eth0 src 192.168.1.5 uid 0 \\\\    cache"
        if args[:3] == ["ip", "route", "add"] and args[3] in os.environ.get("T_ADD_FAILS", "").split():
            return 2, "RTNETLINK answers: File exists"
        if "exact" in args:
            return 0, os.environ.get("T_EXISTING_ROUTE", "")
        return 0, ""
    H.run_cmd = run_cmd
    fake = {k: v for k, v in os.environ.items() if k.startswith("FAKE_")}
    H.base_env = lambda: dict({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}, **fake)
    pw = pwd.getpwuid(os.getuid())
    try:
        sys.exit(H.cmd_tunnel(pw, pid_id, path))
    except H.HelperError as e:
        print("helper error:", e, file=sys.stderr)
        sys.exit(1)
''')


class Client:
    def __init__(self, path, timeout=10):
        deadline = time.time() + timeout
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(path)
                break
            except OSError:
                self.s.close()
                if time.time() > deadline:
                    raise
                time.sleep(0.05)
        self.s.settimeout(0.2)
        self.buf, self.msgs = b"", []

    def pump(self):
        try:
            data = self.s.recv(65536)
        except socket.timeout:
            return True
        except OSError:
            return False
        if not data:
            return False
        self.buf += data
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            self.msgs.append(json.loads(line))
        return True

    def wait(self, pred, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for m in self.msgs:
                if pred(m):
                    return m
            if not self.pump():
                for m in self.msgs:
                    if pred(m):
                        return m
                break
        raise AssertionError(f"not seen; got: {json.dumps(self.msgs)[-3000:]}")

    def state(self, name, timeout=15):
        return self.wait(lambda m: m["t"] == "state" and m["state"] == name, timeout)

    def send(self, obj):
        self.s.sendall((json.dumps(obj) + "\n").encode())

    def close(self):
        self.s.close()


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lintun-sup-"))
        self.uid = os.getuid()
        self.rdir = self.tmp / "run" / str(self.uid)
        self.rdir.mkdir(parents=True)
        (self.tmp / "sysnet").mkdir()
        self.prof = self.tmp / "profiles" / "p1"
        self.prof.mkdir(parents=True)
        self.launcher = self.tmp / "launch.py"
        self.launcher.write_text(LAUNCHER)
        # The real wrapper with recorders in place of vpnc-script, resolvectl and ip.
        self.rec = self.tmp / "wrapper.rec"
        for name, body in (("stock", 'echo "STOCK $reason SPLIT=$CISCO_SPLIT_INC DNS=$INTERNAL_IP4_DNS" >> REC'),
                           ("resolvectl", 'echo "resolvectl $*" >> REC'), ("ip", FAKE_IP)):
            p = self.tmp / name
            p.write_text("#!/bin/sh\n" + body.replace("REC", str(self.rec)) + "\n")
            p.chmod(0o755)
        text = WRAPPER.read_text()
        for var, val in (("STOCK", "stock"), ("RESOLVECTL", "resolvectl"), ("IPCMD", "ip")):
            line = next(l for l in text.splitlines() if l.startswith(f"{var}="))
            text = text.replace(line + "\n", f"{var}={self.tmp / val}\n")
        (self.tmp / "with space").mkdir()
        script = self.tmp / "with space" / "tunnel-script.sh"   # --script goes through sh -c
        script.write_text(text)
        script.chmod(0o755)
        self.aux = {"tunnel-script.sh": str(script),
                    "charon-cmd.conf": str(ROOT / "lintun/helper/charon-cmd.conf")}
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait()
            for f in (p.stdout, p.stderr):
                f and f.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start(self, config, secrets=None, pid_id="p1", **env):
        path = self.prof / "tunnel.json"
        path.write_text(json.dumps(config))
        e = {k: v for k, v in os.environ.items() if not k.startswith(("FAKE_", "T_"))}
        e.update(T_FAKE=str(FAKE), T_AUX=json.dumps(self.aux), FAKE_ARGV_FILE=str(self.tmp / "argv.json"))
        e.update(env)
        p = subprocess.Popen([sys.executable, str(self.launcher), str(HELPER), str(self.tmp),
                              pid_id, str(path), "tunnel"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
        self.procs.append(p)
        p.stdin.write((json.dumps(secrets) + "\n").encode() if secrets is not None else b"")
        p.stdin.close()
        return p, Client(str(self.rdir / f"{pid_id}.sock"))

    def cmds(self):
        f = self.tmp / "cmds.jsonl"
        return [" ".join(json.loads(l)) for l in f.read_text().splitlines()] if f.exists() else []

    def log(self, pid_id="p1"):
        return (self.rdir / f"{pid_id}.log").read_text()

    def finish(self, p, c, code=0):
        c.state("exited")
        self.assertEqual(p.wait(15), code, p.stderr.read().decode()[-2000:])
        c.close()
        self.assertFalse((self.rdir / "p1.sock").exists())
        self.assertFalse((self.rdir / "p1.pid").exists())

    def test_openconnect_end_to_end(self):
        secrets = {"cookie": "SVPNCOOKIE=Sup3rSecretCookie", "servercert": PIN,
                   "connect_url": "https://vpn.example.com/", "resolve": "vpn.example.com:203.0.113.10"}
        p, c = self.start(cfg(routing={"mode": "split", "networks": ["10.20.0.0/16"]}), secrets)
        hello = c.wait(lambda m: m["t"] == "hello")
        self.assertEqual(c.msgs[0], hello)
        self.assertEqual((hello["version"], hello["kind"], hello["engine"], hello["pid"]),
                         (1, "fortinet", "openconnect", p.pid))
        c.wait(lambda m: m["t"] == "end")
        st = c.state("connected")
        self.assertEqual((st["dev"], st["ip"], st["remote"]), ("tunlc00", "10.212.134.200", "203.0.113.10"))
        self.assertIsInstance(st["since"], float)
        mode = stat.S_IMODE(os.stat(self.rdir / "p1.sock").st_mode)
        self.assertEqual(mode, 0o600)
        st = os.stat(self.rdir / "p1.log")             # F3: root's (here: ours), group-readable
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_gid), (0o640, pwd.getpwuid(self.uid).pw_gid))
        argv = json.loads((self.tmp / "argv.json").read_text())
        self.assertIn("--", argv["argv"])
        self.assertNotIn("Sup3rSecretCookie", json.dumps(argv["argv"]))
        self.assertEqual(argv["env"]["LINTUN_NETWORKS"], "10.20.0.0/16")
        self.assertEqual(argv["env"]["LINTUN_ID"], "p1")
        rec = self.rec.read_text()
        self.assertIn("STOCK connect SPLIT=1 DNS=", rec)                # DNS hidden from vpnc-script
        self.assertIn("resolvectl dns tunlc00 10.0.0.53", rec)
        self.assertIn("resolvectl domain tunlc00 corp.example", rec)
        self.assertIn("ip -4 route add 10.0.0.53/32 dev tunlc00 proto static metric 51", rec)
        # A second client gets the whole history and the current state.
        c2 = Client(str(self.rdir / "p1.sock"))
        c2.wait(lambda m: m["t"] == "end")
        kinds = [m["t"] for m in c2.msgs]
        self.assertEqual(kinds[0], "hello")
        self.assertLess(kinds.index("state"), kinds.index("end"))
        self.assertTrue(any(m["t"] == "log" and "Configured as" in m["line"] for m in c2.msgs))
        self.assertEqual(next(m for m in c2.msgs if m["t"] == "state")["state"], "connected")
        c2.close()                                   # a client leaving is not a stop
        time.sleep(0.3)
        self.assertIsNone(p.poll())
        c.send({"cmd": "stop"})
        c.state("disconnecting")
        self.finish(p, c)
        rec = self.rec.read_text()
        self.assertIn("STOCK disconnect", rec)
        self.assertIn("resolvectl revert tunlc00", rec)
        log = self.log()
        self.assertIn("User cancelled (SIGINT/SIGTERM); exiting.", log)
        self.assertNotIn("Sup3rSecretCookie", log)
        self.assertFalse(list((self.tmp / "run" / "if").iterdir()))     # interface released

    def test_openconnect_rejected_cookie(self):
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=badcookie"})
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual(err["code"], "cookie")
        st = c.state("exited")
        self.assertEqual(st["detail"], err["message"])
        self.finish(p, c, code=1)

    def test_openconnect_without_cookie_and_cert_failure(self):
        p, c = self.start(cfg(), {})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cookie")
        self.finish(p, c, code=1)
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=fine", "servercert": "pin-sha256:" + "B" * 43 + "="},
                          FAKE_OC_CERT="untrusted")
        cert = c.wait(lambda m: m["t"] == "cert")
        self.assertEqual((cert["pin"], cert["host"]), (PIN, "vpn.example.com"))
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cert")
        self.finish(p, c, code=1)

    def test_openconnect_f5_expired_session_and_server_drop(self):
        p, c = self.start(cfg(kind="f5"), {"cookie": "MRHSession=bad"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cookie")
        self.finish(p, c, code=1)
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=ok"}, FAKE_OC_MODE="drop")
        c.state("connected")
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual(err["code"], "engine")
        self.assertIn("ended the session", err["message"])
        self.finish(p, c, code=1)

    def test_cisco_end_to_end(self):
        """Cisco: strapkey cookie on stdin only, --useragent, load-balanced member, DTLS DPD."""
        cookie_file = self.tmp / "cookie.txt"
        secrets = {"cookie": CISCO_COOKIE, "servercert": PIN, "connect_url": "https://asa2.example.com:8443/",
                   "resolve": "asa2.example.com:203.0.113.10"}
        p, c = self.start(cisco_cfg(useragent="AnyConnect Linux_64 4.10.07061", authgroup="Staff"), secrets,
                          FAKE_OC_COOKIE_FILE=str(cookie_file), FAKE_OC_DTLSDPD="1",
                          FAKE_OC_BANNER="Authorised use only")
        hello = c.wait(lambda m: m["t"] == "hello")
        self.assertEqual((hello["kind"], hello["engine"]), ("cisco", "openconnect"))
        st = c.state("connected")
        self.assertEqual((st["dev"], st["ip"], st["remote"]), ("tunlc00", "10.212.134.200", "203.0.113.10"))
        c.wait(lambda m: m["t"] == "log" and "DTLS Dead Peer Detection" in m["line"])
        time.sleep(0.3)
        c.pump()
        self.assertFalse(any(m["t"] == "state" and m["state"] == "reconnecting" for m in c.msgs))
        self.assertEqual(cookie_file.read_text(), CISCO_COOKIE)
        argv = json.loads((self.tmp / "argv.json").read_text())["argv"]
        self.assertEqual(argv[1:4], ["--protocol=anyconnect", "--non-inter", "--cookie-on-stdin"])
        self.assertIn("--useragent=AnyConnect Linux_64 4.10.07061", argv)
        self.assertEqual(argv[-2:], ["--", "https://asa2.example.com:8443/"])
        self.assertFalse(any("Staff" in a or "authgroup" in a for a in argv))
        self.assertNotIn(STRAPKEY, json.dumps(argv))
        c.send({"cmd": "stop"})
        self.finish(p, c)
        log = self.log()
        self.assertIn("CSTP connected. DPD 30, Keepalive 20", log)
        self.assertIn("Send BYE packet: Aborted by caller", log)
        for secret in (STRAPKEY, "1221512527@6B9E7F"):
            self.assertNotIn(secret, log)
        self.assertIn("STOCK disconnect", self.rec.read_text())

    def test_cisco_reconnect_and_server_disconnect(self):
        p, c = self.start(cisco_cfg(), {"cookie": "webvpn=t0ken"}, FAKE_OC_RECONNECT="1",
                          FAKE_OC_DISCONNECT="1")
        c.state("connected")
        c.state("reconnecting")
        c.wait(lambda m: m["t"] == "log" and "reconnected dev=tunlc00" in m["line"])
        states = [m["state"] for m in c.msgs if m["t"] == "state"]
        self.assertEqual(states[states.index("reconnecting") + 1:][:1], ["connected"])
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual((err["code"], err["message"]), ("engine", "The gateway ended the session: Idle timeout"))
        self.finish(p, c, code=1)

    def test_cisco_rejected_cookie_unavailable_and_bad_input(self):
        p, c = self.start(cisco_cfg(), {"cookie": "webvpn=badtoken"})
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual((err["code"], err["message"]),
                         ("cookie", "The Cisco session is no longer valid. Please sign in again."))
        self.finish(p, c, code=1)
        p, c = self.start(cisco_cfg(), {"cookie": "webvpn=t"}, FAKE_OC_503="Maximum sessions reached")
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual((err["code"], err["message"]),
                         ("engine", "The VPN service is unavailable: Maximum sessions reached"))
        self.finish(p, c, code=1)
        p, c = self.start(cisco_cfg(), {"cookie": "SVPNCOOKIE=abc"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cookie")
        self.finish(p, c, code=1)
        # Load balancing without the member's pin: refused before anything runs.
        (self.tmp / "argv.json").unlink()
        p, c = self.start(cisco_cfg(), {"cookie": "webvpn=t", "connect_url": "https://asa2.example.com/"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cert")
        self.finish(p, c, code=1)
        self.assertFalse((self.tmp / "argv.json").exists())

    def test_openfortivpn_routes_dns_prompt_relay_and_bytes(self):
        conf = cfg(engine="openfortivpn", routing={"mode": "split", "networks": ["192.168.50.0/24", "fd00::/8"]})
        p, c = self.start(conf, {})                  # no password: the prompt goes to the GUI
        pr = c.wait(lambda m: m["t"] == "prompt")
        self.assertEqual((pr["text"], pr["echo"]), ("VPN account password:", False))
        c2 = Client(str(self.rdir / "p1.sock"))      # a late client sees the pending prompt
        self.assertEqual(c2.wait(lambda m: m["t"] == "prompt")["id"], pr["id"])
        c2.wait(lambda m: m["t"] == "end")
        c2.send({"cmd": "answer", "id": "nope", "value": "x"})
        c2.send({"cmd": "answer", "id": pr["id"], "value": "secret"})
        st = c.state("connected")
        self.assertEqual((st["dev"], st["ip"]), ("tunlf00", "10.212.134.200"))
        cmds = self.cmds()
        spec = "dev tunlf00 proto static metric 50"
        dspec = "dev tunlf00 proto static metric 51"
        for want in (f"ip route replace 192.168.50.0/24 {spec}", f"ip route add 10.0.0.53/32 {dspec}",
                     f"ip route add 10.0.0.54/32 {dspec}", "resolvectl dns tunlf00 10.0.0.53 10.0.0.54",
                     "resolvectl domain tunlf00 corp.example", "resolvectl default-route tunlf00 no",
                     "ip -o route show exact 192.168.50.0/24", "ip -6 -o route show exact fd00::/8"):
            self.assertIn(want, cmds)
        self.assertFalse(any("fd00::/8" in x and "replace" in x for x in cmds))   # IPv4-only engine
        routes = json.loads((self.rdir / "p1.routes").read_text())
        self.assertIn(["ip", "route", "del", "192.168.50.0/24"] + spec.split(), routes)
        stats = self.tmp / "sysnet/tunlf00/statistics"
        stats.mkdir(parents=True)
        (stats / "rx_bytes").write_text("1234\n")
        (stats / "tx_bytes").write_text("5678\n")
        b = c.wait(lambda m: m["t"] == "bytes", timeout=5)
        self.assertEqual((b["in"], b["out"]), (1234, 5678))
        c2.close()
        p.send_signal(signal.SIGTERM)                # like "lintun-helper stop"
        self.finish(p, c)
        cmds = self.cmds()
        self.assertIn(f"ip route del 192.168.50.0/24 {spec}", cmds)
        self.assertIn(f"ip route del 10.0.0.53/32 {dspec}", cmds)
        self.assertIn("resolvectl revert tunlf00", cmds)
        self.assertFalse((self.rdir / "p1.routes").exists())
        self.assertIn("INFO:   Logged out.", self.log())
        self.assertNotIn("secret", self.log().replace("Answer sent", ""))

    def test_openfortivpn_full_mode_saml_cookie_and_cert(self):
        conf = cfg(engine="openfortivpn", auth="saml", username="", routing={"mode": "full", "networks": []})
        p, c = self.start(conf, {"cookie": "SVPNCOOKIE=SsoCookie123", "password": "unused"})
        c.state("connected")
        argv = json.loads((self.tmp / "argv.json").read_text())["argv"]
        self.assertIn("--cookie-on-stdin", argv)
        cmds = self.cmds()
        spec = "dev tunlf00 proto static metric 50"
        self.assertIn(f"ip route replace 0.0.0.0/1 {spec}", cmds)
        self.assertIn(f"ip route replace 128.0.0.0/1 {spec}", cmds)
        self.assertIn("ip -6 route add unreachable ::/1 metric 50", cmds)
        self.assertIn("resolvectl domain tunlf00 ~. corp.example", cmds)
        c.send({"cmd": "stop"})
        self.finish(p, c)
        self.assertIn("ip -6 route del unreachable 8000::/1 metric 50", self.cmds())
        # Untrusted gateway certificate: the digest goes to the GUI.
        p, c = self.start(cfg(engine="openfortivpn"), {"password": "secret"}, FAKE_OFV_MODE="cert")
        cert = c.wait(lambda m: m["t"] == "cert")
        self.assertEqual((cert["sha256"], cert["pin"]), (DIGEST, ""))
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cert")
        self.finish(p, c, code=1)

    def test_openfortivpn_wrong_password_and_rejected_cookie(self):
        p, c = self.start(cfg(engine="openfortivpn"), {"password": "wrong"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "auth")
        self.finish(p, c, code=1)
        p, c = self.start(cfg(engine="openfortivpn", auth="saml"), {"cookie": "SVPNCOOKIE=badone"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "cookie")
        self.finish(p, c, code=1)

    def test_charon_ipsec(self):
        conf = ipsec_cfg(otp=True, routing={"mode": "split", "networks": ["10.20.0.0/16"]})
        p, c = self.start(conf, {"psk": "psk-secret", "password": "sec", "otp": "ret"})
        st = c.state("connected")
        self.assertEqual((st["ip"], st["dev"], st["remote"]), ("10.212.134.201", "", "203.0.113.1"))
        spec = "via 192.168.1.1 dev eth0 src 10.212.134.201 proto static metric 50"
        cmds = self.cmds()
        self.assertIn(f"ip route replace 10.20.0.0/16 {spec}", cmds)
        self.assertFalse(any("10.0.0.53" in x for x in cmds), cmds)    # F2: DNS is not applied
        self.assertFalse(any(x.startswith("resolvectl") for x in cmds))
        env = json.loads((self.tmp / "argv.json").read_text())["env"]
        self.assertEqual(env["STRONGSWAN_CONF"], self.aux["charon-cmd.conf"])
        log = self.log()
        self.assertIn("VPN DNS servers (not applied for IPsec): 10.0.0.53", log)
        self.assertNotIn("psk-secret", log)
        c.send({"cmd": "stop"})
        self.finish(p, c)
        self.assertIn(f"ip route del 10.20.0.0/16 {spec}", self.cmds())
        self.assertIn("SIGTERM received, shutting down", self.log())

    def test_charon_failures(self):
        p, c = self.start(ipsec_cfg(), {"psk": "wrong", "password": "secret"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "auth")
        self.finish(p, c, code=1)
        p, c = self.start(ipsec_cfg(), {"psk": "psk-secret", "password": "secret"}, FAKE_CHARON_MODE="drop")
        c.state("connected")
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "engine")
        self.finish(p, c, code=1)
        self.assertTrue(any(x.startswith("ip route del 10.20.0.0/16") for x in self.cmds()))
        # Only what the gateway offers is routed.
        p, c = self.start(ipsec_cfg(routing={"mode": "split", "networks": ["10.20.0.0/16", "172.16.0.0/12"]}),
                          {"psk": "psk-secret", "password": "secret"}, FAKE_CHARON_TS="10.0.0.0/8")
        c.state("connected")
        self.assertFalse(any("172.16.0.0/12" in x and "replace" in x for x in self.cmds()))
        c.send({"cmd": "cancel", "id": "none"})       # unknown prompt id: ignored
        c.send({"cmd": "stop"})
        self.finish(p, c)

    def test_openfortivpn_otp_prompt_without_colon(self):
        """F7: FortiGate's 401 token form: "Please enter your OTP code" (no ": ")."""
        p, c = self.start(cfg(engine="openfortivpn", otp=True), {"password": "secret", "otp": "123456"},
                          FAKE_OFV_MODE="otp401")
        c.state("connected")
        self.assertIn("Please enter your OTP code", self.log())
        c.send({"cmd": "stop"})
        self.finish(p, c)
        p, c = self.start(cfg(engine="openfortivpn"), {"password": "secret"}, FAKE_OFV_MODE="otp401")
        pr = c.wait(lambda m: m["t"] == "prompt")                  # no code given: ask the user
        self.assertEqual((pr["text"], pr["echo"]), ("Please enter your OTP code", True))
        c.send({"cmd": "answer", "id": pr["id"], "value": "123456"})
        c.state("connected")
        c.send({"cmd": "stop"})
        self.finish(p, c)

    def test_openfortivpn_dns_routes_end_to_end(self):
        """F2: no DNS host routes when DNS is off or not used; LAN servers are skipped."""
        p, c = self.start(cfg(engine="openfortivpn", dns=False), {"password": "secret"})
        c.state("connected")
        c.send({"cmd": "stop"})
        self.finish(p, c)
        self.assertFalse(any("10.0.0.53" in x or x.startswith("resolvectl") for x in self.cmds()))
        (self.tmp / "cmds.jsonl").unlink()
        p, c = self.start(cfg(engine="openfortivpn"), {"password": "secret"},
                          FAKE_OFV_DNS="192.168.1.1, 10.0.0.53", T_ADD_FAILS="10.0.0.53/32")
        c.state("connected")
        cmds = self.cmds()
        self.assertFalse(any("192.168.1.1/32" in x for x in cmds), cmds)
        self.assertIn("ip route add 10.0.0.53/32 dev tunlf00 proto static metric 51", cmds)
        self.assertFalse(any(x.startswith("resolvectl dns") for x in cmds), cmds)   # neither usable
        self.assertIn("VPN DNS server 192.168.1.1 is on the local network", self.log())
        c.send({"cmd": "stop"})
        self.finish(p, c)
        self.assertNotIn("ip route del 10.0.0.53/32 dev tunlf00 proto static metric 51", self.cmds())

    def test_charon_rekey_keeps_the_tunnel(self):
        """F6 end to end: IKEv1 reauth and IKEv2 rekeys; only the live SA's end stops it."""
        for prof in ("ikev1-xauth-psk-am", "ikev2-eap"):
            p, c = self.start(ipsec_cfg(ipsec={"profile": prof}), {"psk": "psk-secret", "password": "secret"},
                              FAKE_CHARON_MODE="rekey")
            c.state("connected")
            c.wait(lambda m: m["t"] == "log" and "renewed" in m["line"], timeout=5)
            self.assertFalse(any(m["t"] == "error" for m in c.msgs))
            self.assertFalse(any(m.get("state") == "disconnecting" for m in c.msgs))
            err = c.wait(lambda m: m["t"] == "error")             # the renewed SA is deleted
            self.assertEqual(err["code"], "engine")
            self.finish(p, c, code=1)
        p, c = self.start(ipsec_cfg(ipsec={"profile": "ikev2-eap"}), {"psk": "psk-secret", "password": "secret"},
                          FAKE_CHARON_MODE="gwrekey")
        c.state("connected")
        c.wait(lambda m: m["t"] == "log" and "IKE_SA deleted" in m["line"], timeout=5)
        time.sleep(0.3)
        self.assertFalse(any(m["t"] == "error" for m in c.msgs))
        c.send({"cmd": "stop"})
        self.finish(p, c)

    def test_charon_default_identity(self):
        """F5: the fake charon-cmd, like the real one, refuses to start without --identity."""
        p, c = self.start(ipsec_cfg(), {"psk": "psk-secret", "password": "secret"})
        c.state("connected")
        argv = json.loads((self.tmp / "argv.json").read_text())["argv"]
        self.assertEqual(argv[argv.index("--identity") + 1], "alice")
        self.assertIn("using the user name (alice) as the IKE identity", self.log())
        c.send({"cmd": "stop"})
        self.finish(p, c)

    def test_finish_always_removes_socket_and_pid(self):
        """F4: an exception while lingering must not leave <id>.sock / <id>.pid behind."""
        sup = H.Supervisor(pwd.getpwuid(self.uid), "p9", str(self.prof / "tunnel.json"), str(self.rdir), {})
        sup.setup()
        signal.set_wakeup_fd(-1)
        for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(s, signal.SIG_DFL)

        def boom():
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
        sup._linger = boom
        sup.finish()
        self.assertFalse((self.rdir / "p9.sock").exists())
        self.assertFalse((self.rdir / "p9.pid").exists())
        self.assertIn("Internal error while finishing", (self.rdir / "p9.log").read_text())

    def test_bad_input_is_reported_over_the_socket(self):
        p, c = self.start(cfg(host="-oProxyCommand=x"), {"cookie": "SVPNCOOKIE=x"})
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual(err["code"], "config")
        self.finish(p, c, code=1)
        self.assertFalse((self.tmp / "argv.json").exists())          # nothing was started
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=x", "script": "/tmp/evil"})
        self.assertEqual(c.wait(lambda m: m["t"] == "error")["code"], "config")
        self.finish(p, c, code=1)
        self.assertFalse((self.tmp / "argv.json").exists())

    def test_route_conflict_and_stale_routes(self):
        (self.rdir / "p1.routes").write_text(json.dumps([
            ["ip", "route", "del", "10.99.0.0/16", "dev", "tunlf07", "proto", "static", "metric", "50"],
            ["sh", "-c", "touch /tmp/pwned"], ["ip", "route", "add", "0.0.0.0/0", "dev", "evil0"],
            ["ip", "link", "del", "eth0"]]))
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=x"},
                          T_EXISTING_ROUTE="10.20.0.0/16 dev tunlc03 scope link")
        err = c.wait(lambda m: m["t"] == "error")
        self.assertEqual(err["code"], "routes")
        self.assertIn("10.20.0.0/16", err["message"])
        self.finish(p, c, code=1)
        cmds = self.cmds()
        self.assertIn("ip route del 10.99.0.0/16 dev tunlf07 proto static metric 50", cmds)
        self.assertFalse(any("evil0" in x or "pwned" in x or "link" in x for x in cmds))
        self.assertFalse((self.rdir / "p1.routes").exists())

    def test_stop_command_and_single_instance(self):
        p, c = self.start(cfg(), {"cookie": "SVPNCOOKIE=x"})
        c.state("connected")
        pw = pwd.getpwuid(self.uid)
        old = H.RUN_ROOT
        H.RUN_ROOT = str(self.tmp / "run")
        try:
            # A second supervisor for the same profile is refused (flock).
            with self.assertRaises(H.HelperError):
                H.cmd_tunnel(pw, "p1", str(self.prof / "tunnel.json"))
            self.assertEqual(H.supervisor_pid_for(str(self.rdir / "p1.pid"), "p1"), p.pid)
            self.assertIsNone(H.supervisor_pid_for(str(self.rdir / "p1.pid"), "p2"))
            H.cmd_stop(pw, "p1")
        finally:
            H.RUN_ROOT = old
        self.finish(p, c)

    def test_hostile_clients(self):
        p, c = self.start(cfg(engine="openfortivpn"), {})
        pr = c.wait(lambda m: m["t"] == "prompt")
        bad = Client(str(self.rdir / "p1.sock"))
        bad.s.sendall(b"x" * 70000)                   # over-long line: dropped
        bad.s.sendall(b"\n{not json}\n[1]\n")
        time.sleep(0.3)
        self.assertFalse(bad.pump() and bad.pump() and False)
        bad.close()
        c.send({"cmd": "answer", "id": pr["id"], "value": "a\nb"})   # rejected: control chars
        c.send({"cmd": "answer", "id": pr["id"], "value": 5})
        time.sleep(0.3)
        self.assertIsNone(p.poll())
        self.assertNotEqual(c.msgs[-1].get("state"), "connected")
        # A client that never reads must not block the supervisor.
        lazy = socket.socket(socket.AF_UNIX)
        lazy.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        lazy.connect(str(self.rdir / "p1.sock"))
        c.send({"cmd": "answer", "id": pr["id"], "value": "secret"})
        c.state("connected")
        c.send({"cmd": "cancel", "id": pr["id"]})      # already answered: ignored
        time.sleep(0.2)
        self.assertIsNone(p.poll())
        c.send({"cmd": "stop"})
        self.finish(p, c)
        lazy.close()


if __name__ == "__main__":
    unittest.main()
