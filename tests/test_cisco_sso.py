"""lintun-sso kind "cisco": the aggregate-auth XML client, STRAP/DH keys, group
handling, the done/error decision of the sign-in window and the external-browser
token decryption, against the local fake ASA (tests/fakeasa.py). No GTK window,
no network beyond 127.0.0.1."""
import base64
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fakeasa import FakeASA, FakeBrowser, encrypt_ext_token, make_client_ca  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

SSO_PROG = ROOT / "lintun" / "sso" / "lintun-sso"
EXT_PROG = ROOT / "lintun" / "sso" / "lintun-ext-browser"
VER = "v9.12-test"

_gi_before = "gi" in sys.modules
_loader = importlib.machinery.SourceFileLoader("lintun_sso", str(SSO_PROG))
_spec = importlib.util.spec_from_loader("lintun_sso", _loader)
sso = importlib.util.module_from_spec(_spec)
_loader.exec_module(sso)

PW = {"value": "pw_tg", "label": "PW", "auth": "password"}
SAML = {"value": "saml_tg", "label": "SAML", "auth": "saml"}
SAML_EXT = dict(SAML, external=True)


def client(asa, path="/", group="", pin=True, host="127.0.0.1", **kw):
    return sso.CiscoClient(asa.url(path, host=host), group, version=VER,
                           pin=asa.sha256 if pin else None, **kw)


def sign_in(c, asa):
    """init -> scripted browser -> auth-reply. Returns (result, sso info)."""
    info = c.start()
    watch = sso.SsoWatch(info)
    r = FakeBrowser(asa.sha256).open(info["login"], watch=watch.update)
    if isinstance(r, tuple):
        kind, value = r[1]
        assert kind == "done", r
        token = value
    else:
        token = c.ext_token(sso.ext_blob(r))
    return c.finish(token), info


def xml_posts(asa):
    return [r for r in asa.requests if r["method"] == "POST" and r["path"] != "/idp/submit"]


def quiet():
    return contextlib.redirect_stderr(io.StringIO())


class Base(unittest.TestCase):
    def assertExit(self, cm, code, error):
        self.assertEqual(cm.exception.code, code)
        self.assertEqual(cm.exception.payload["error"], error)
        return cm.exception.payload


class ModuleTest(Base):
    def test_importable_without_gi(self):
        if not _gi_before:
            self.assertNotIn("gi", sys.modules)
        self.assertTrue(callable(sso.main))

    def test_parse_args_cisco(self):
        cfg = sso.parse_args(json.dumps({"kind": "cisco", "url": "https://vpn.example.com/employees",
                                         "authgroup": "Staff VPN", "user_agent": None,
                                         "pin_sha256": "AB" * 32, "profile": "p1", "timeout": 5}))
        self.assertEqual((cfg["kind"], cfg["authgroup"], cfg["pin"]), ("cisco", "Staff VPN", "ab" * 32))
        self.assertIsNone(cfg["user_agent"])
        for bad in ({"url": "http://vpn.example.com/"}, {"url": "https://vpn.example.com/a/b"},
                    {"url": "https://vpn.example.com/?x=1"}, {"url": "https://vpn.example.com/.."},
                    {"url": "https://u@vpn.example.com/"}, {"url": "https://vpn.example.com:99999/"},
                    {"url": "https://vpn.example.com/", "authgroup": "-x"},
                    {"url": "https://vpn.example.com/", "authgroup": "a\nb"},
                    {"url": "https://vpn.example.com/", "authgroup": "x" * 257},
                    {"url": "https://vpn.example.com/", "user_agent": " AnyConnect"},
                    {"url": "https://vpn.example.com/", "user_agent": "xé"},
                    {"url": "https://vpn.example.com/", "kind": "anyconnect"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sso.parse_args(json.dumps(dict({"kind": "cisco"}, **bad)))

    def test_parse_args_other_kinds_unchanged(self):
        cfg = sso.parse_args(json.dumps({"kind": "f5", "url": "https://f5.example.com/",
                                         "cookies": ["MRHSession", "F5_ST"]}))
        self.assertEqual(cfg["cookie_origin"], "https://f5.example.com/")
        with self.assertRaises(ValueError):
            sso.parse_args(json.dumps({"kind": "fortinet", "url": "https://x.example.com/"}))

    def test_openconnect_version(self):
        v = sso.openconnect_version()
        self.assertRegex(v, r"^\S{1,128}$")
        if not os.access("/usr/sbin/openconnect", os.X_OK) and not shutil.which("openconnect"):
            self.assertEqual(v, "v9.12")

    def test_ext_browser_marker(self):
        self.assertTrue(os.access(EXT_PROG, os.X_OK))
        self.assertTrue(EXT_PROG.read_text().startswith("#!/bin/sh\n"))
        r = subprocess.run([str(EXT_PROG), "https://vpn.example.com/+CSCOE+/saml/sp/login?secret=1"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "lintun-external-browser: requested\n", ""))


class XmlTest(Base):
    def test_init_request_exact(self):
        with FakeASA(groups=[SAML]) as asa, quiet():
            c = client(asa)
            c.start()
            req = asa.requests[0]
        self.assertEqual(req["path"], "/")
        self.assertEqual(req["body"], (
            '<?xml version="1.0" encoding="UTF-8"?>\n<config-auth client="vpn" type="init" '
            'aggregate-auth-version="2"><version who="vpn">%s</version><device-id>linux-64</device-id>'
            '<capabilities><auth-method>single-sign-on-v2</auth-method><auth-method>'
            'single-sign-on-external-browser</auth-method></capabilities><group-access>%s</group-access>'
            '</config-auth>' % (VER, asa.url("/"))))
        h = req["headers"]
        self.assertEqual(h["User-Agent"], "Open AnyConnect VPN Agent " + VER)
        for k, v in (("Accept", "*/*"), ("Accept-Encoding", "identity"), ("X-Transcend-Version", "1"),
                     ("X-Aggregate-Auth", "1"), ("Content-Type", "application/xml; charset=utf-8"),
                     ("X-AnyConnect-STRAP-Pubkey", c.strap_pub), ("X-AnyConnect-STRAP-DH-Pubkey", c.dh_pub)):
            self.assertEqual(h.get(k), v, k)
        self.assertNotIn("X-Support-HTTP-Auth", h)
        self.assertNotIn("Cookie", h)

    def test_strap_keys(self):
        with FakeASA() as asa:
            c = client(asa)
        priv = serialization.load_der_private_key(base64.b64decode(c.strapkey), None)
        self.assertIsInstance(priv, ec.EllipticCurvePrivateKey)
        self.assertEqual(priv.curve.name, "secp256r1")
        self.assertEqual(len(base64.b64decode(c.strapkey)), 121)          # SEC1 / RFC 5915 DER
        spki = priv.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(base64.b64encode(spki).decode(), c.strap_pub)
        self.assertNotEqual(c.strap_pub, c.dh_pub)
        self.assertRegex(c.strapkey, r"^[A-Za-z0-9+/]{20,600}={0,2}$")    # the shared cookie rule

    def test_custom_user_agent(self):
        with FakeASA(groups=[SAML]) as asa, quiet():
            client(asa, user_agent="AnyConnect Linux_64 4.10.07061").start()
            self.assertEqual(asa.requests[0]["headers"]["User-Agent"], "AnyConnect Linux_64 4.10.07061")
            self.assertIn("<version who=\"vpn\">%s</version>" % VER, asa.requests[0]["body"])

    def test_reply_body(self):
        resp = sso.parse_response((
            '<?xml version="1.0" encoding="UTF-8"?>\n<config-auth client="vpn" type="auth-request" '
            'aggregate-auth-version="2"><opaque is-for="sg"><tunnel-group>T &amp; G</tunnel-group>'
            '<aggauth-handle>42</aggauth-handle></opaque>\n<auth id="main">'
            '<sso-v2-login>https://h/+CSCOE+/saml/sp/login</sso-v2-login>'
            '<sso-v2-login-final>https://h/+CSCOE+/saml_ac_login.html</sso-v2-login-final>'
            '<form><input type="sso" name="sso-token"/><input type="hidden" name="tgcookie" value="a&lt;b"/>'
            '<input type="hidden" name="bad name" value="x"/>'
            '<select name="group_list" label="GROUP:"><option value="v1">One</option>'
            '<option value="v2" selected="true">Two</option></select></form></auth></config-auth>').encode())
        kind, info = sso.decide_init(resp, "", None, "h", 443)
        self.assertEqual((kind, info["group"], info["mode"]), ("sso", "v2", "embedded"))
        self.assertEqual(info["hidden"], [("tgcookie", "a<b")])
        with FakeASA() as asa:
            c = client(asa)
        body = c.reply_body(info, "TOKEN123").decode()
        self.assertEqual(body, (
            '<?xml version="1.0" encoding="UTF-8"?>\n<config-auth client="vpn" type="auth-reply" '
            'aggregate-auth-version="2"><version who="vpn">%s</version><device-id>linux-64</device-id>'
            '<capabilities><auth-method>single-sign-on-v2</auth-method><auth-method>'
            'single-sign-on-external-browser</auth-method></capabilities><opaque is-for="sg"><tunnel-group>'
            'T &amp; G</tunnel-group><aggauth-handle>42</aggauth-handle></opaque><auth><sso-token>TOKEN123'
            '</sso-token><tgcookie>a&lt;b</tgcookie></auth><group-select>v2</group-select></config-auth>' % VER))

    def test_error_params_and_bad_documents(self):
        r = sso.parse_response(b'<?xml version="1.0"?><config-auth type="auth-request"><auth id="main">'
                               b'<error id="1" param1="alice" param2="3">User %s locked for %s minutes</error>'
                               b'</auth></config-auth>')
        with self.assertRaises(sso.CiscoExit) as cm:
            sso.decide_init(r, "", None, "h", 443)
        self.assertEqual(self.assertExit(cm, 7, "denied")["message"], "User alice locked for 3 minutes")
        for body in (b"<html>x</html>", b'<?xml version="1.0"?><!DOCTYPE x><config-auth/>',
                     b'<?xml version="1.0"?><other/>', b'<?xml version="1.0"?><config-auth>',
                     b'<?xml version="1.0"?><config-auth>' + b"x" * (1 << 20) + b"</config-auth>"):
            with self.subTest(body=body[:40]), self.assertRaises(sso.CiscoExit) as cm:
                sso.parse_response(body)
            self.assertExit(cm, 7, "protocol")
        r = sso.parse_response(b'<?xml version="1.0"?><config-auth type="auth-request"/>')
        with self.assertRaises(sso.CiscoExit) as cm:
            sso.decide_init(r, "", None, "h", 443)
        self.assertExit(cm, 7, "protocol")

    def test_sso_urls_must_stay_on_the_gateway(self):
        def doc(login, final):
            return sso.parse_response((
                '<?xml version="1.0"?><config-auth type="auth-request"><auth id="main">'
                '<sso-v2-login>%s</sso-v2-login><sso-v2-login-final>%s</sso-v2-login-final>'
                '<form><input type="sso" name="sso-token"/></form></auth></config-auth>' % (login, final)).encode())
        ok = sso.decide_init(doc("https://VPN.example.com/a", "https://vpn.example.com/b"), "", None,
                             "vpn.example.com", 443)
        self.assertEqual(ok[0], "sso")
        # Review F6: the ASA builds both from its SAML base URL, which may name the gateway
        # differently than the client did (an address, an alias, the cluster name).
        for host in ("203.0.113.10", "asa2.corp.com"):
            ok = sso.decide_init(doc("https://vpn.corp.com/+CSCOE+/saml/sp/login?tgname=x",
                                     "https://vpn.corp.com/+CSCOE+/saml_ac_login.html"), "", None, host, 443)
            self.assertEqual(ok[0], "sso", host)
        for login, final in (("http://vpn.example.com/a", "https://vpn.example.com/b"),
                             ("https://vpn.example.com:8443/a", "https://vpn.example.com/b"),
                             ("https://vpn.example.com/a", "https://idp.example.com/b"),
                             ("https://vpn.example.com/a", "http://vpn.example.com/b"),
                             ("https://vpn.example.com/a", "")):
            with self.subTest(login=login, final=final), self.assertRaises(sso.CiscoExit) as cm:
                sso.decide_init(doc(login, final), "", None, "vpn.example.com", 443)
            self.assertExit(cm, 7, "protocol")

    def test_match_group(self):
        opts = [{"label": "PW", "value": "a"}, {"label": "PW2", "value": "b"}, {"label": "SAML", "value": "c"}]
        self.assertEqual(sso.match_group(opts, "pw")["value"], "a")      # exact wins over the prefix
        self.assertEqual(sso.match_group(opts, "sa")["value"], "c")
        self.assertIsNone(sso.match_group(opts, "P"))                     # ambiguous
        self.assertIsNone(sso.match_group(opts, "X"))
        self.assertIsNone(sso.match_group(opts, ""))


class FlowTest(Base):
    def check_result(self, res, asa, host="127.0.0.1"):
        self.assertEqual(set(res), {"cookies", "host", "port", "cert", "uri"})
        self.assertIn(res["cookies"]["webvpn"], asa.session_tokens)
        self.assertEqual((res["host"], res["port"]), (host, asa.port))
        self.assertEqual(base64.b64decode(res["cert"]), asa.der)
        self.assertEqual(res["uri"], "https://%s:%d/" % (host, asa.port))
        self.assertEqual(asa.problems, [])

    def test_embedded_with_group_selection(self):
        with FakeASA(groups=[PW, SAML]) as asa, quiet():
            c = client(asa, group="saml")
            res, info = sign_in(c, asa)
            self.check_result(res, asa)
            self.assertEqual(info["mode"], "embedded")
            posts = xml_posts(asa)
            self.assertEqual(len(posts), 3)                   # init, init + group-select, auth-reply
            self.assertNotIn("group-select", posts[0]["body"])
            self.assertIn("<group-select>saml_tg</group-select>", posts[1]["body"])   # the value, not the label
            self.assertIn("<group-select>saml_tg</group-select>", posts[2]["body"])
            self.assertIn("<aggauth-handle>2</aggauth-handle>", posts[2]["body"])
            self.assertIn("webvpncontext=", posts[2]["headers"]["Cookie"])
            self.assertEqual(res["cookies"]["openconnect_strapkey"], c.strapkey)
            # The strapkey is the private half of the STRAP pubkey the server saw.
            priv = serialization.load_der_private_key(base64.b64decode(c.strapkey), None)
            spki = priv.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
            self.assertEqual(posts[2]["headers"]["X-AnyConnect-STRAP-Pubkey"], base64.b64encode(spki).decode())

    def test_external_mode(self):
        with FakeASA(groups=[PW, SAML_EXT]) as asa, quiet():
            res, info = sign_in(client(asa, group="SAML"), asa)
            self.assertEqual(info["mode"], "external")
            self.check_result(res, asa)

    def test_default_group_is_sso_no_group_needed(self):
        with FakeASA(groups=[SAML, PW]) as asa, quiet():
            res, info = sign_in(client(asa), asa)
            self.check_result(res, asa)
            self.assertEqual(info["group"], "saml_tg")
            self.assertEqual(len(xml_posts(asa)), 2)

    def test_group_url_path(self):
        with FakeASA(groups=[PW, dict(SAML, alias="employees")]) as asa, quiet():
            res, info = sign_in(client(asa, path="/employees"), asa)
            self.check_result(res, asa)
            self.assertIsNone(info["group"])
            posts = [r["path"] for r in xml_posts(asa)]
            self.assertEqual(posts, ["/employees", "/employees"])   # no action: reply to the same path

    def test_group_needed(self):
        with FakeASA(groups=[PW, SAML]) as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                client(asa).start()
        p = self.assertExit(cm, 7, "group")
        self.assertEqual(p["groups"], ["PW", "SAML"])
        self.assertNotIn("message", p)

    def test_group_missing_or_ambiguous(self):
        with FakeASA(groups=[PW, dict(PW, value="pw2", label="PW2"), SAML]) as asa, quiet():
            for name in ("Nope", "P"):
                with self.subTest(name=name), self.assertRaises(sso.CiscoExit) as cm:
                    client(asa, group=name).start()
                p = self.assertExit(cm, 7, "group")
                self.assertEqual(p["groups"], ["PW", "PW2", "SAML"])
                self.assertEqual(p["message"], "The group “%s” does not exist on this server." % name)

    def test_not_sso(self):
        with FakeASA(groups=[PW, SAML]) as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                client(asa, group="PW").start()
        self.assertExit(cm, 7, "not-sso")
        with FakeASA(groups=[PW]) as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                client(asa).start()
        self.assertExit(cm, 7, "not-sso")

    def test_hostscan_and_client_cert(self):
        for kw, err in (({"groups": [dict(SAML, hostscan=True)]}, "hostscan"),
                        ({"groups": [SAML], "mode": "client-cert"}, "client-cert")):
            with self.subTest(err=err), FakeASA(**kw) as asa, quiet():
                with self.assertRaises(sso.CiscoExit) as cm:
                    client(asa).start()
                self.assertExit(cm, 7, err)

    def test_error_only_answer(self):
        with FakeASA(mode="error-only") as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                client(asa).start()
        self.assertEqual(self.assertExit(cm, 7, "denied")["message"], "Login denied by policy.")

    def test_broken_servers(self):
        for mode in ("same-host-redirect", "non-xml", "doctype", "oversize", "http-error"):
            with self.subTest(mode=mode), FakeASA(groups=[SAML], mode=mode) as asa, quiet():
                with self.assertRaises(sso.CiscoExit) as cm:
                    client(asa).start()
                self.assertExit(cm, 7, "protocol")
                self.assertEqual(len(asa.requests), 1)       # no fallback GET, no retry

    def test_cluster_redirect(self):
        with FakeASA(groups=[SAML], foreign_group_access=True) as b:
            with FakeASA(groups=[SAML], redirect=b.url("/", host="localhost"),
                         cert=(b.certfile, b.keyfile, b.der)) as a, quiet():
                res, info = sign_in(client(a), b)
                self.check_result(res, b, host="localhost")
                self.assertTrue(info["login"].startswith("https://localhost:%d/" % b.port))
                self.assertEqual(len(a.requests), 1)
                self.assertNotIn("Cookie", b.requests[0]["headers"])         # cookies cleared on a new host

    def test_cluster_redirect_other_certificate(self):
        with FakeASA(groups=[SAML], foreign_group_access=True) as b:
            with FakeASA(groups=[SAML], redirect=b.url("/", host="localhost")) as a, quiet():
                with self.assertRaises(sso.CiscoExit) as cm:
                    client(a).start()
        p = self.assertExit(cm, 3, "tls")
        self.assertEqual((p["host"], p["sha256"], p["role"]), ("localhost", b.sha256, "gateway"))
        self.assertEqual(base64.b64decode(p["cert"]), b.der)
        self.assertEqual(b.requests, [])                     # nothing sent before the check
        # Review F5/F11: once trusted for the connection (the GUI passes it in "pins"), both
        # members are accepted; the profile's pin still applies to the first one.
        with FakeASA(groups=[SAML], foreign_group_access=True) as b:
            with FakeASA(groups=[SAML], redirect=b.url("/", host="localhost")) as a, quiet():
                res, _info = sign_in(client(a, pins=[b.sha256]), b)
                self.check_result(res, b, host="localhost")

    def test_saml_base_url_names_the_gateway_differently(self):
        """Review F6: the client used 127.0.0.1, the ASA's SAML base URL says localhost."""
        with FakeASA(groups=[SAML]) as asa:
            asa.base_host = "localhost:%d" % asa.port
            with quiet():
                res, info = sign_in(client(asa), asa)
            self.check_result(res, asa)
            self.assertTrue(info["login"].startswith("https://localhost:%d/" % asa.port))

    def test_redirect_to_a_name_that_is_not_valid(self):
        """Review F7: a server-controlled name that is not valid IDNA is a protocol error
        (exit 7), never a traceback with exit 1 (which means "closed by the user")."""
        for bad in ("https://a..b/", "https://%s.example.com/" % ("x" * 64)):
            with self.subTest(bad=bad), FakeASA(groups=[SAML], redirect=bad) as a, quiet():
                with self.assertRaises(sso.CiscoExit) as cm:
                    client(a).start()
                self.assertExit(cm, 7, "protocol")

    def test_untrusted_certificate(self):
        with FakeASA(groups=[SAML]) as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                client(asa, pin=False).start()
            self.assertEqual(asa.requests, [])
        p = self.assertExit(cm, 3, "tls")
        self.assertEqual((p["host"], p["sha256"], p["flags"]), ("127.0.0.1", asa.sha256, 0))
        self.assertEqual(base64.b64decode(p["cert"]), asa.der)

    def test_network_error(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with quiet():
            c = sso.CiscoClient("https://127.0.0.1:%d/" % port, version=VER, pin="0" * 64, timeout=5)
            with self.assertRaises(sso.CiscoExit) as cm:
                c.start()
        self.assertExit(cm, 7, "network")

    def test_reply_rejected(self):
        with FakeASA(groups=[SAML], reply_fail=True) as asa, quiet():
            with self.assertRaises(sso.CiscoExit) as cm:
                sign_in(client(asa), asa)
        self.assertEqual(self.assertExit(cm, 7, "denied")["message"], "Login failed.")

    def test_reply_with_wrong_token(self):
        with FakeASA(groups=[SAML]) as asa, quiet():
            c = client(asa)
            c.start()
            with self.assertRaises(sso.CiscoExit) as cm:
                c.finish("0123456789ABCDEF")
        self.assertExit(cm, 7, "denied")

    def test_session_token_from_set_cookie(self):
        with FakeASA(groups=[SAML], token_in_cookie=True) as asa, quiet():
            res, _info = sign_in(client(asa), asa)
            self.check_result(res, asa)

    def test_no_secrets_logged(self):
        err = io.StringIO()
        with FakeASA(groups=[PW, SAML_EXT]) as asa, contextlib.redirect_stderr(err):
            c = client(asa, group="SAML")
            res, _info = sign_in(c, asa)
        text = err.getvalue()
        for secret in (res["cookies"]["webvpn"], c.strapkey, *[t for s in asa.issued.values() for t in s]):
            self.assertNotIn(secret, text)


class BrowserDecisionTest(Base):
    """The done/error rules of the sign-in window (cstp_sso_detect_done)."""

    def info(self, **kw):
        d = {"final": "https://vpn.example.com/+CSCOE+/saml_ac_login.html",
             "token_cookie": "acSamlv2Token", "error_cookie": "acSamlv2Error"}
        d.update(kw)
        return d

    def test_done_only_at_the_final_url(self):
        w = sso.SsoWatch(self.info())
        self.assertIsNone(w.update("https://idp.example.com/login", {}))
        self.assertIsNone(w.update("https://vpn.example.com/idp/done", {"acSamlv2Token": "ABC123"}))
        self.assertIsNone(w.update("https://vpn.example.com/+CSCOE+/saml_ac_login.html?x=1", {}))
        self.assertEqual(w.update("https://VPN.example.com:443/+CSCOE+/saml_ac_login.html#top", {}),
                         ("done", "ABC123"))       # the token seen earlier is kept

    def test_empty_token_is_ignored(self):
        w = sso.SsoWatch(self.info())
        final = self.info()["final"]
        self.assertIsNone(w.update(final, {"acSamlv2Token": ""}))
        self.assertEqual(w.update(final, {"acSamlv2Token": "XYZ"}), ("done", "XYZ"))

    def test_error_cookie_ends_at_once(self):
        w = sso.SsoWatch(self.info())
        self.assertEqual(w.update("https://idp.example.com/x", {"acSamlv2Error": "Access%20denied",
                                                                "acSamlv2Token": "T"}),
                         ("error", "Access denied"))
        self.assertIsNone(sso.SsoWatch(self.info()).update("https://idp.example.com/x", {"acSamlv2Error": ""}))

    def test_invalid_token(self):
        w = sso.SsoWatch(self.info())
        self.assertEqual(w.update(self.info()["final"], {"acSamlv2Token": "a;b"})[0], "error")

    def test_custom_cookie_names(self):
        w = sso.SsoWatch(self.info(token_cookie="tok", error_cookie="err"))
        self.assertIsNone(w.update(self.info()["final"], {"acSamlv2Token": "T"}))
        self.assertEqual(w.update(self.info()["final"], {"tok": "T"}), ("done", "T"))

    def test_same_url(self):
        f = "https://vpn.example.com/+CSCOE+/saml_ac_login.html"
        for u, ok in ((f, True), ("https://vpn.example.com:443/+CSCOE+/saml_ac_login.html", True),
                      ("https://vpn.example.com/%2BCSCOE%2B/saml_ac_login.html", True),
                      ("http://vpn.example.com/+CSCOE+/saml_ac_login.html", False),
                      ("https://vpn.example.com:8443/+CSCOE+/saml_ac_login.html", False),
                      ("https://vpn.example.com/+CSCOE+/saml_ac_login.html/", False),
                      ("https://evil.example.com/+CSCOE+/saml_ac_login.html", False),
                      ("https://vpn.example.com/+CSCOE+/saml_ac_login.html?a=b", False),
                      ("https://vpn.example.com:bad/", False)):
            with self.subTest(u=u):
                self.assertEqual(sso.same_url(u, f), ok)

    def test_browser_flows_against_the_fake(self):
        for idp in ("ok", "early", "empty-first"):
            with self.subTest(idp=idp), FakeASA(groups=[SAML], idp=idp) as asa, quiet():
                res, _info = sign_in(client(asa), asa)
                self.assertIn(res["cookies"]["webvpn"], asa.session_tokens)
                self.assertEqual(asa.problems, [])
        with FakeASA(groups=[SAML], idp="error") as asa, quiet():
            info = client(asa).start()
            r = FakeBrowser(asa.sha256).open(info["login"], watch=sso.SsoWatch(info).update)
        self.assertEqual(r, ("watch", ("error", "Access denied")))


class ExternalTokenTest(Base):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        pub = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pub = base64.b64encode(pub).decode()

    def test_roundtrip(self):
        blob = encrypt_ext_token("ABCdef0123", self.pub)
        self.assertEqual(sso.decrypt_ext_token(blob, self.key), "ABCdef0123")
        self.assertEqual(sso.decrypt_ext_token(blob.rstrip("="), self.key), "ABCdef0123")

    def test_ext_blob(self):
        blob = encrypt_ext_token("T0K3N", self.pub)
        ret = "?return=" + quote("https://vpn.example.com/+CSCOE+/saml_ac_login.html", safe="")
        for host in ("localhost", "127.0.0.1", "[::1]", "LOCALHOST"):
            u = "http://%s:29786/api/sso/%s%s" % (host, quote(blob, safe=""), ret)
            with self.subTest(host=host):
                self.assertEqual(sso.decrypt_ext_token(sso.ext_blob(u), self.key), "T0K3N")
        for u in ("https://localhost:29786/api/sso/AAEC", "http://localhost:29787/api/sso/AAEC",
                  "http://evil.example.com:29786/api/sso/AAEC", "http://localhost:29786/api/other/AAEC",
                  "http://localhost:29786/api/sso/", "http://localhost/api/sso/AAEC", "about:blank"):
            with self.subTest(u=u):
                self.assertIsNone(sso.ext_blob(u))

    def test_rejects_bad_blobs(self):
        good = base64.b64decode(encrypt_ext_token("TOKEN", self.pub))
        other = ec.generate_private_key(ec.SECP256R1())

        def b(data):
            return base64.b64encode(data).decode()

        def tlv(t, v):
            return t.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v

        flipped = bytearray(good)
        flipped[-20] ^= 1
        for name, blob, key in (
                ("wrong key", b(good), other),
                ("tampered", b(bytes(flipped)), self.key),
                ("no header", b(good[2:]), self.key),
                ("truncated", b(good[:-3]), self.key),
                ("duplicate tag", b(good + tlv(4, b"x" * 12)), self.key),
                ("unknown tag", b(good + tlv(9, b"")), self.key),
                ("missing parts", b(b"\x00\x01" + tlv(4, b"x" * 12)), self.key),
                ("not base64", "!!!", self.key),
                ("not alnum", encrypt_ext_token("abc-def", self.pub), self.key)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                sso.decrypt_ext_token(blob, key)


class ProgramTest(Base):
    """lintun-sso as a program: the errors that come before any window opens."""

    def run_sso(self, args):
        return subprocess.run([sys.executable, "-I", str(SSO_PROG), json.dumps(args)],
                              capture_output=True, text=True, timeout=60)

    def test_group_error_exit(self):
        with FakeASA(groups=[PW, SAML]) as asa:
            r = self.run_sso({"kind": "cisco", "url": asa.url("/"), "pin_sha256": asa.sha256,
                              "user_agent": None, "authgroup": ""})
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(r.stdout.count("\n"), 1)
        self.assertEqual(json.loads(r.stdout), {"error": "group", "groups": ["PW", "SAML"]})
        ua = asa.requests[0]["headers"]["User-Agent"]
        self.assertRegex(ua, r"^Open AnyConnect VPN Agent \S+$")
        self.assertIn('<version who="vpn">%s</version>' % ua.rsplit(" ", 1)[1], asa.requests[0]["body"])

    def test_tls_and_args_exits(self):
        with FakeASA(groups=[SAML]) as asa:
            r = self.run_sso({"kind": "cisco", "url": asa.url("/")})
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(json.loads(r.stdout)["sha256"], asa.sha256)
        self.assertEqual(json.loads(r.stdout)["role"], "gateway")
        for bad in ({"pins": ["xyz"]}, {"pins": "ab" * 32}, {"pins": ["ab" * 32] * 9}):
            r = self.run_sso(dict({"kind": "cisco", "url": "https://vpn.example.com/"}, **bad))
            self.assertEqual((r.returncode, r.stdout), (2, ""), bad)
        r = self.run_sso({"kind": "f5", "url": "https://vpn.example.com/", "cookies": ["MRHSession"],
                          "pins": ["ab" * 32]})
        self.assertEqual((r.returncode, r.stdout), (2, ""))

    def test_redirect_to_a_bad_name_exits_7(self):
        """Review F7, as a program."""
        with FakeASA(groups=[SAML], redirect="https://a..b/") as asa:
            r = self.run_sso({"kind": "cisco", "url": asa.url("/"), "pin_sha256": asa.sha256})
        self.assertEqual(r.returncode, 7, r.stderr)
        self.assertEqual(json.loads(r.stdout)["error"], "protocol")
        self.assertNotIn("Traceback", r.stderr)
        r = self.run_sso({"kind": "cisco", "url": "https://vpn.example.com/a/b"})
        self.assertEqual((r.returncode, r.stdout), (2, ""))


@unittest.skipUnless(os.access("/usr/sbin/openconnect", os.X_OK), "openconnect is not installed")
class RealOpenconnectTest(Base):
    """The fake ASA drives the real openconnect --authenticate (classic password XML flow)."""

    def oc(self, asa, args, stdin, timeout=20):
        argv = ["/usr/sbin/openconnect", "--protocol=anyconnect", "--authenticate", "--servercert=" + asa.pin,
                "--external-browser=" + str(EXT_PROG)] + args + [asa.url("/")]
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
        try:
            out, err = p.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        return p.returncode, out, err

    def test_password_with_group_and_second_password(self):
        with FakeASA(groups=[dict(PW, second="second"), SAML]) as asa:
            rc, out, err = self.oc(asa, ["--user=alice"], "PW\nsecret\npush\n")
            self.assertEqual(rc, 0, err)
            self.assertIn("GROUP: [PW|SAML]:", err)
            self.assertIn("Second Password:", err)
            self.assertRegex(out, r"COOKIE='openconnect_strapkey=[A-Za-z0-9+/]+={0,2}; webvpn=[^']+'")
            self.assertIn("webvpn=" + asa.session_tokens[-1] + "'", out)
            self.assertEqual(asa.problems, [])

    def test_challenge_and_external_sso_marker(self):
        with FakeASA(groups=[dict(PW, second="challenge")]) as asa:
            rc, _out, err = self.oc(asa, ["--user=alice"], "secret\n123456\n")
            self.assertEqual(rc, 0, err)
            self.assertIn("Enter '0' to abort.\nResponse:", err)
        with FakeASA(groups=[SAML_EXT]) as asa:
            rc, out, err = self.oc(asa, [], "", timeout=4)       # blocks in accept() until killed
            if "Failed to listen on local port 29786" in err:
                self.skipTest("[::1]:29786 is in use by another program (e.g. another test run)")
            self.assertIn("lintun-external-browser: requested\n", err)
            self.assertNotIn("+CSCOE+", err)
            self.assertEqual(out, "")

    def test_client_certificate_group(self):
        d = tempfile.mkdtemp(prefix="lintun-cisco-")
        try:
            ca = make_client_ca(d)
            g = {"value": "cert_tg", "label": "CERT", "auth": "cert"}
            with FakeASA(groups=[g], client_ca=ca["ca"]) as asa:
                rc, _out, err = self.oc(asa, [], "")
                self.assertEqual(rc, 1)
                self.assertIn("Server requested SSL client certificate; none was configured", err)
                rc, out, err = self.oc(asa, ["--certificate=" + ca["cert"], "--sslkey=" + ca["key"]], "")
                self.assertEqual(rc, 0, err)
                self.assertIn("COOKIE=", out)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
