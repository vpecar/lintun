"""A fake Cisco ASA (AnyConnect aggregate-auth over HTTPS) for Lintun's tests.

Local only: it listens on 127.0.0.1 (random port) with a self-signed
certificate generated at start (python3-cryptography), so clients pin it.
It speaks enough of the aggregate-auth XML protocol for

* lintun-sso's own XML client (kind "cisco"): init, group selection,
  single sign-on in embedded and external browser mode (the external-mode
  token is encrypted to the client's X-AnyConnect-STRAP-DH-Pubkey like a real
  ASA), auth-reply, HostScan, client certificate, redirects, broken answers;
* the REAL /usr/sbin/openconnect --authenticate (classic password forms:
  group_list, username, password, secondary_password, a challenge form, a
  client-certificate group, HostScan).

    with FakeASA(groups=[...]) as asa:
        asa.url("/")       https://127.0.0.1:PORT/
        asa.sha256         sha256 of the certificate DER (lintun-sso pin_sha256)
        asa.pin            pin-sha256:... (openconnect --servercert)
        asa.problems       protocol violations seen (tests assert it stays empty)
        asa.requests       every request (method, path, headers, body)

A group is a dict: {"value": "pw_tg", "label": "PW", "auth": "password" | "saml" | "cert",
"second": None | "second" | "challenge", "external": bool (saml), "alias": "employees"
(group URL path), "hostscan": bool, "aaa": bool (cert + password)}.

Run by hand (prints {"port":..,"pin":..,"sha256":..} and serves until killed):
    python3 tests/fakeasa.py '{"groups": [{"value": "pw_tg", "label": "PW"}]}'
"""
import atexit
import base64
import datetime
import hashlib
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from http.client import HTTPSConnection
from urllib.parse import parse_qs, quote, urljoin, urlsplit
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

XML_HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n'
LOGIN_PATH = "/+CSCOE+/saml/sp/login"
FINAL_PATH = "/+CSCOE+/saml_ac_login.html"
DEFAULT_USERS = {"alice": "secret"}
DEFAULT_CODES = ("push", "123456")
DEFAULT_GROUPS = [{"value": "pw_tg", "label": "PW", "auth": "password"}]


# ---- certificates -----------------------------------------------------------
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(directory, cn="fake-asa", names=("localhost", "127.0.0.1"), issuer=None):
    """Writes <cn>.pem / <cn>.key (EC P-256) into directory; self-signed unless
    issuer=(cert, key). Returns (cert path, key path, DER)."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    sans = []
    for n in names:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            sans.append(x509.DNSName(n))
    icert, ikey = issuer if issuer else (None, key)
    b = (x509.CertificateBuilder().subject_name(_name(cn))
         .issuer_name(icert.subject if icert else _name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=365)))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if issuer is None and not sans:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    cert = b.sign(ikey, hashes.SHA256())
    cpath = os.path.join(directory, cn + ".pem")
    kpath = os.path.join(directory, cn + ".key")
    with open(cpath, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kpath, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    os.chmod(kpath, 0o600)
    return cpath, kpath, cert.public_bytes(serialization.Encoding.DER)


def make_client_ca(directory):
    """A CA plus a client certificate signed by it (for the certificate group).
    Returns {"ca": path, "cert": path, "key": path}."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(_name("fake-client-ca")).issuer_name(_name("fake-client-ca"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(ca_key, hashes.SHA256()))
    capath = os.path.join(directory, "client-ca.pem")
    with open(capath, "wb") as f:
        f.write(ca.public_bytes(serialization.Encoding.PEM))
    cpath, kpath, _der = make_cert(directory, "client", names=(), issuer=(ca, ca_key))
    return {"ca": capath, "cert": cpath, "key": kpath}


def spki_pin(der):
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return "pin-sha256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


# ---- external browser mode: what the ASA does with the client's DH key -------
def encrypt_ext_token(token, dh_pub_b64):
    """openconnect hpke.c in reverse: blob = 00 01 + TLVs (1 server DH SPKI, 2 tag (12),
    3 ciphertext, 4 IV (12)); key = HKDF-SHA256(ECDH x, salt none, info "AC_ECIES")."""
    client = serialization.load_der_public_key(base64.b64decode(dh_pub_b64))
    eph = ec.generate_private_key(ec.SECP256R1())
    secret = eph.exchange(ec.ECDH(), client)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AC_ECIES").derive(secret)
    iv = os.urandom(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    ct = enc.update(token.encode()) + enc.finalize()
    tag = enc.tag[:12]
    spki = eph.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)

    def tlv(t, v):
        return t.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v

    return base64.b64encode(b"\x00\x01" + tlv(1, spki) + tlv(2, tag) + tlv(3, ct) + tlv(4, iv)).decode()


# ---- the server ---------------------------------------------------------------
class FakeASA:
    def __init__(self, groups=None, users=None, codes=DEFAULT_CODES, show_groups=None, mode=None,
                 redirect=None, idp="ok", reply_fail=False, token_in_cookie=False, client_ca=None,
                 cert=None, banner="", foreign_group_access=False, base_host=None):
        self.groups = [dict({"auth": "password"}, **g) for g in (groups or DEFAULT_GROUPS)]
        self.users = dict(users or DEFAULT_USERS)
        self.codes = tuple(codes)
        self.show_groups = len(self.groups) > 1 if show_groups is None else show_groups
        self.mode = mode                # None | same-host-redirect | non-xml | doctype | oversize |
        #                                 error-only | http-error | client-cert
        self.redirect = redirect        # absolute URL: 302 every init there (cluster)
        self.idp = idp                  # ok | early | empty-first | error
        self.reply_fail = reply_fail
        self.token_in_cookie = token_in_cookie
        self.client_ca = client_ca
        self.banner = banner
        self.base_host = base_host      # host[:port] of the SAML base URL (default: the Host header)
        self.foreign_group_access = foreign_group_access   # True on a cluster member: the client
        #                                                    re-POSTs the init body meant for another host
        self.requests = []
        self.problems = []
        self.sessions = {}              # aggauth-handle -> state
        self.issued = {}                # aggauth-handle -> SSO tokens given to the browser
        self.session_tokens = []
        self.csd_token = "CSDTOKEN" + secrets.token_hex(8).upper()
        self.scan_posted = False
        self._n = 0
        self._lock = threading.Lock()
        self._dir = tempfile.mkdtemp(prefix="fakeasa-")
        # The key files may be shared with another FakeASA (cert=...): remove them at exit.
        atexit.register(shutil.rmtree, self._dir, True)
        if cert:
            self.certfile, self.keyfile, self.der = cert
        else:
            self.certfile, self.keyfile, self.der = make_cert(self._dir)
        self.sha256 = hashlib.sha256(self.der).hexdigest()
        self.sha1 = hashlib.sha1(self.der).hexdigest().upper()
        self.pin = spki_pin(self.der)
        self.httpd = None
        self.port = None

    # -- life cycle ----------------------------------------------------------
    def start(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.certfile, self.keyfile)
        if self.client_ca:
            ctx.verify_mode = ssl.CERT_OPTIONAL
            ctx.load_verify_locations(self.client_ca)
        asa = self

        class Handler(_Handler):
            pass
        Handler.asa = asa
        self.httpd = _Server(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True,
                                            do_handshake_on_connect=False)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_a):
        self.stop()

    def url(self, path="/", host="127.0.0.1"):
        return "https://%s:%d%s" % (host, self.port, path)

    def problem(self, msg):
        with self._lock:
            self.problems.append(msg)

    def new_handle(self):
        with self._lock:
            self._n += 1
            return self._n

    # -- group / form helpers --------------------------------------------------
    def group_by_value(self, value):
        return next((g for g in self.groups if g["value"] == value), None)

    def group_by_alias(self, path):
        alias = path.strip("/")
        return next((g for g in self.groups if alias and g.get("alias") == alias), None)

    def opaque(self, g, handle):
        return ('<opaque is-for="sg"><tunnel-group>%s</tunnel-group><aggauth-handle>%d</aggauth-handle>'
                '<auth-method>%s</auth-method><config-hash>1595829378234</config-hash></opaque>'
                % (escape(g["label"]), handle,
                   "single-sign-on-v2" if g["auth"] == "saml" else "password"))

    def select(self, g, locked=False):
        if not self.show_groups or locked:
            return ""
        opts = "".join('<option value=%s%s>%s</option>' % (
            quoteattr(o["value"]), ' selected="true"' if o is g else "", escape(o["label"]))
            for o in self.groups)
        return '<select name="group_list" label="GROUP:">%s</select>' % opts

    def doc(self, typ, inner):
        return (XML_HEAD + '<config-auth client="vpn" type="%s" aggregate-auth-version="2">\n%s\n'
                '</config-auth>\n' % (typ, inner))

    def password_form(self, g, handle, error="", locked=False):
        fields = ('<input type="text" name="username" label="Username:"></input>'
                  '<input type="password" name="password" label="Password:"></input>')
        if g.get("second") == "second":
            fields += '<input type="password" name="secondary_password" label="Second Password:"></input>'
        err = '<error id="13" param1="" param2="">%s</error>' % escape(error) if error else ""
        return self.doc("auth-request", "%s<auth id=\"main\"><title>Login</title>"
                        "<message>Please enter your username and password.</message><banner>%s</banner>%s"
                        "<form>%s%s</form></auth>" % (self.opaque(g, handle), escape(self.banner), err,
                                                      fields, self.select(g, locked)))

    def challenge_form(self, g, handle):
        msg = ("Please select your second authentication method [num]:\n1 - Push\n2 - Phone call\n"
               "3 - SMS passcodes\nEnter '0' to abort.")
        return self.doc("auth-request", '%s<auth id="challenge"><title>Login</title><message>%s</message>'
                        '<form><input type="password" name="answer" label="Response:"></input></form></auth>'
                        % (self.opaque(g, handle), escape(msg)))

    def sso_form(self, g, handle, host, locked=False):
        base = "https://" + (self.base_host or host)
        ext = "<sso-v2-browser-mode>external</sso-v2-browser-mode>" if g.get("external") else ""
        return self.doc("auth-request", (
            '%s<auth id="main"><title>Login</title>'
            '<message>Please complete the authentication process in the AnyConnect Login window.</message>'
            '<banner></banner><sso-v2-login>%s%s?tg=%d</sso-v2-login>'
            '<sso-v2-login-final>%s%s</sso-v2-login-final><sso-v2-logout>%s/+CSCOE+/saml/sp/logout'
            '</sso-v2-logout><sso-v2-logout-final>%s/+CSCOE+/logon.html#form_title_text'
            '</sso-v2-logout-final>%s<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>'
            '<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>'
            '<form><input type="sso" name="sso-token"></input>%s</form></auth>')
            % (self.opaque(g, handle), base, LOGIN_PATH, handle, base, FINAL_PATH, base, base, ext,
               self.select(g, locked)))

    def error_doc(self, g, handle, error):
        op = self.opaque(g, handle) if g else ""
        return self.doc("auth-request", '%s<auth id="main"><title>Login</title>'
                        '<error id="13" param1="" param2="">%s</error></auth>' % (op, escape(error)))

    def complete(self, handle):
        token = "%08X@%d@%04X@%s" % (secrets.randbits(32), 12288 + handle, secrets.randbits(16),
                                      secrets.token_hex(20).upper())
        with self._lock:
            self.session_tokens.append(token)
        inner = ("<session-id>%d</session-id>%s<auth id=\"success\"><message id=\"0\" param1=\"\" "
                 "param2=\"\"></message></auth><capabilities><crypto-supported>ssl-dhe</crypto-supported>"
                 "</capabilities><config client=\"vpn\" type=\"private\"><vpn-base-config>"
                 "<server-cert-hash>%s</server-cert-hash></vpn-base-config></config>"
                 % (handle, "" if self.token_in_cookie else "<session-token>%s</session-token>" % token,
                    self.sha1))
        return self.doc("complete", inner), token

    # -- requests ----------------------------------------------------------------
    def handle_init(self, h, root, path, hosthdr):
        if h.headers.get("X-Aggregate-Auth") != "1":
            self.problem("init without X-Aggregate-Auth: 1")
        if root.get("client") != "vpn" or root.get("aggregate-auth-version") != "2":
            self.problem("init: bad config-auth attributes")
        caps = [e.text for e in root.iter("auth-method")]
        if "single-sign-on-v2" not in caps:
            self.problem("init without the single-sign-on-v2 capability")
        ga = root.findtext("group-access") or ""
        if ga != "https://%s%s" % (hosthdr, path) and not self.foreign_group_access:
            self.problem("init group-access %r is not https://%s%s" % (ga, hosthdr, path))
        if self.mode == "same-host-redirect":
            return h.reply(302, b"", location="/+webvpn+/index.html")
        if self.redirect:
            return h.reply(302, b"", location=self.redirect)
        if self.mode == "non-xml":
            return h.reply(200, b"<html><body>Hello</body></html>", ctype="text/html")
        if self.mode == "doctype":
            return h.reply(200, (XML_HEAD + '<!DOCTYPE config-auth [<!ENTITY x "y">]>'
                                 '<config-auth client="vpn" type="auth-request"/>').encode())
        if self.mode == "oversize":
            return h.reply(200, (XML_HEAD + "<config-auth>" + "<x/>" * 300000 + "</config-auth>").encode())
        if self.mode == "http-error":
            return h.reply(500, b"")
        if self.mode == "error-only":
            return h.reply(200, self.error_doc(None, 0, "Login denied by policy.").encode())
        sel = root.findtext("group-select")
        g = None
        if sel is not None:
            g = self.group_by_value(sel)
            if g is None:
                self.problem("init: unknown group-select %r" % sel)
        alias = self.group_by_alias(path) if g is None else None
        locked = alias is not None          # a group URL: no group list (like a real ASA)
        g = g or alias or self.groups[0]
        handle = self.new_handle()
        with self._lock:
            self.sessions[handle] = {"group": g, "stage": "main",
                                     "strap": h.headers.get("X-AnyConnect-STRAP-Pubkey"),
                                     "dh": h.headers.get("X-AnyConnect-STRAP-DH-Pubkey"),
                                     "host": hosthdr, "locked": locked}
        cookies = h.cookies()
        if g.get("hostscan") and cookies.get("sdesktop") != self.csd_token:
            return h.reply(200, self.doc("auth-request", (
                '%s<auth id="main"><title>Login</title><message>Waiting for HostScan</message></auth>'
                '<host-scan><host-scan-ticket>TICKET42</host-scan-ticket><host-scan-token>%s</host-scan-token>'
                '<host-scan-base-uri>/+CSCOE+/sdesktop/scan.html</host-scan-base-uri>'
                '<host-scan-wait-uri>/+CSCOE+/sdesktop/wait.html</host-scan-wait-uri></host-scan>')
                % (self.opaque(g, handle), self.csd_token)).encode())
        if g["auth"] == "cert" or self.mode == "client-cert":
            if root.find("client-cert-fail") is not None:
                return h.reply(200, self.error_doc(g, handle, "Certificate Validation Failure").encode())
            if not h.peer_cert():
                return h.reply(200, self.doc("auth-request", self.opaque(g, handle)
                                             + "<client-cert-request></client-cert-request>").encode())
            if not g.get("aaa"):
                body, _tok = self.complete(handle)
                return h.reply(200, body.encode())
        if g["auth"] == "saml":
            return h.reply(200, self.sso_form(g, handle, hosthdr, locked).encode())
        return h.reply(200, self.password_form(g, handle, locked=locked).encode())

    def handle_reply(self, h, root):
        try:
            handle = int(root.findtext("opaque/aggauth-handle") or "")
        except ValueError:
            handle = None
        st = self.sessions.get(handle)
        if st is None:
            self.problem("auth-reply without a known opaque/aggauth-handle")
            return h.reply(200, self.error_doc(None, 0, "Login failed.").encode())
        g = st["group"]
        if st["strap"] and h.headers.get("X-AnyConnect-STRAP-Pubkey") != st["strap"]:
            self.problem("auth-reply with a different STRAP pubkey")
        if "webvpncontext" not in h.cookies():
            self.problem("auth-reply without the webvpncontext cookie")
        auth = root.find("auth")
        val = (lambda n: auth.findtext(n) if auth is not None else None)
        if g["auth"] == "saml":
            token = val("sso-token")
            if self.reply_fail or not token or token not in self.issued.get(handle, ()):
                return h.reply(200, self.error_doc(g, handle, "Login failed.").encode())
            self.issued[handle].discard(token)
            body, tok = self.complete(handle)
            return h.reply(200, body.encode(), session=tok)
        if st["stage"] == "challenge":
            if val("password") in self.codes:
                body, tok = self.complete(handle)
                return h.reply(200, body.encode(), session=tok)
            st["stage"] = "main"
            return h.reply(200, self.password_form(g, handle, "Login failed.", st["locked"]).encode())
        user, pw = val("username"), val("password")
        ok = user in self.users and self.users[user] == pw
        if ok and g.get("second") == "second":
            ok = val("secondary_password") in self.codes
        if not ok or self.reply_fail:
            return h.reply(200, self.password_form(g, handle, "Login failed.", st["locked"]).encode())
        if g.get("second") == "challenge":
            st["stage"] = "challenge"
            return h.reply(200, self.challenge_form(g, handle).encode())
        body, tok = self.complete(handle)
        return h.reply(200, body.encode(), session=tok)

    def handle_get(self, h, path, query):
        q = parse_qs(query)
        if path == LOGIN_PATH:
            tg = (q.get("tg") or [""])[0]
            return h.reply(302, b"", location="/idp?tg=" + quote(tg))
        if path == "/idp":
            tg = (q.get("tg") or [""])[0]
            page = ('<!DOCTYPE html><html><body><h1>Fake IdP</h1><form method="post" action="/idp/submit">'
                    '<input type="hidden" name="tg" value="%s"><input type="submit" value="Sign in">'
                    '</form><script>document.forms[0].submit();</script></body></html>' % escape(tg))
            extra = ["acSamlv2Token=; path=/; Secure"] if self.idp == "empty-first" else []
            return h.reply(200, page.encode(), ctype="text/html", cookies=extra)
        if path == "/idp/done":
            return h.reply(302, b"", location=FINAL_PATH)
        if path == FINAL_PATH:
            return h.reply(200, b"<html><body>Signed in</body></html>", ctype="text/html")
        if path == "/+CSCOE+/sdesktop/wait.html":
            return h.reply(200, (XML_HEAD + "<hostscan><status>done</status></hostscan>").encode())
        if path == "/+CSCOE+/sdesktop/token.xml":
            return h.reply(200, (XML_HEAD + "<hostscan><token>%s</token></hostscan>" % self.csd_token).encode())
        if path == "/CACHE/sdesktop/data.xml":
            return h.reply(200, (XML_HEAD + "<data></data>").encode())
        return h.reply(404, b"not found", ctype="text/plain")

    def handle_idp_submit(self, h, form, hosthdr):
        try:
            handle = int((form.get("tg") or [""])[0])
        except ValueError:
            handle = None
        st = self.sessions.get(handle)
        final = "https://%s%s" % (hosthdr, FINAL_PATH)
        if st is None:
            self.problem("IdP sign-in without a known tg")
            return h.reply(400, b"bad tg", ctype="text/plain")
        if self.idp == "error":
            return h.reply(302, b"", location=final, cookies=["acSamlv2Error=Access%20denied; path=/; Secure"])
        token = secrets.token_hex(32).upper()
        with self._lock:
            self.issued.setdefault(handle, set()).add(token)
        if st["group"].get("external"):
            blob = encrypt_ext_token(token, st["dh"])
            loc = "http://localhost:29786/api/sso/%s?return=%s" % (quote(blob, safe=""), quote(final, safe=""))
            return h.reply(302, b"", location=loc)
        cookie = ["acSamlv2Token=%s; path=/; Secure" % token]
        if self.idp == "early":
            return h.reply(302, b"", location="/idp/done", cookies=cookie)
        return h.reply(302, b"", location=final, cookies=cookie)


class _Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ssl.SSLError, ConnectionError)):
            super().handle_error(request, client_address)    # TLS refusals are expected in tests


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    asa = None

    def setup(self):
        try:
            self.request.do_handshake()
        except (ssl.SSLError, OSError):
            self.request.close()
            raise
        super().setup()

    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, ConnectionError):
            pass

    def log_message(self, *_a):
        pass

    def peer_cert(self):
        try:
            return self.request.getpeercert(binary_form=True)
        except (ssl.SSLError, ValueError):
            return None

    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name:
                out[name] = value
        return out

    def reply(self, status, body, ctype="text/xml", location=None, cookies=(), session=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Transcend-Version", "1")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        if self.command == "POST" and status == 200 and ctype == "text/xml":
            self.send_header("Set-Cookie", "webvpncontext=00@abc; path=/; Secure")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        if session and self.asa.token_in_cookie:
            self.send_header("Set-Cookie", "webvpn=%s; path=/; Secure" % session)
        self.end_headers()
        self.wfile.write(body)

    def _record(self, body=b""):
        rec = {"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
               "body": body.decode("utf-8", "replace")}
        with self.asa._lock:
            self.asa.requests.append(rec)
        return rec

    def do_GET(self):
        self._record()
        u = urlsplit(self.path)
        self.asa.handle_get(self, u.path, u.query)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 1 << 20))
        self._record(body)
        u = urlsplit(self.path)
        hosthdr = self.headers.get("Host") or "127.0.0.1:%d" % self.asa.port
        if u.path == "/idp/submit":
            return self.asa.handle_idp_submit(self, parse_qs(body.decode("utf-8", "replace")), hosthdr)
        if u.path == "/+CSCOE+/sdesktop/scan.xml":
            self.asa.scan_posted = True
            return self.reply(200, (XML_HEAD + "<hostscan><status>TOKEN_SUCCESS</status></hostscan>").encode())
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            self.asa.problem("POST %s with a body that is not XML" % self.path)
            return self.reply(400, b"bad request", ctype="text/plain")
        if root.tag != "config-auth":
            self.asa.problem("POST %s: root is not config-auth" % self.path)
            return self.reply(400, b"bad request", ctype="text/plain")
        typ = root.get("type")
        if typ == "init":
            return self.asa.handle_init(self, root, u.path, hosthdr)
        if typ == "auth-reply":
            return self.asa.handle_reply(self, root)
        self.asa.problem("POST %s: unknown config-auth type %r" % (self.path, typ))
        return self.reply(400, b"bad request", ctype="text/plain")


# ---- a scripted "browser" for the IdP part (no WebKit in tests) ----------------
class FakeBrowser:
    """Follows the SSO pages like the sign-in window would: GETs with redirects,
    submits the fake IdP form, keeps the cookies of the ASA, and stops at the first
    non-https URL (the external-browser redirect). `steps` lists (url, cookies)
    after every response."""

    def __init__(self, der_sha256=None):
        self.cookies = {}
        self.steps = []
        self.sha256 = der_sha256

    def _conn(self, u):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        conn = HTTPSConnection(u.hostname, u.port or 443, timeout=10, context=tls)
        conn.connect()
        if self.sha256 and hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != self.sha256:
            raise ssl.SSLError("certificate mismatch")
        return conn

    def open(self, url, watch=None, max_steps=10):
        """-> the last URL. watch(url, cookies) is called after each step; a non-None
        result stops and is returned as ("watch", result)."""
        method, body = "GET", None
        for _ in range(max_steps):
            u = urlsplit(url)
            if u.scheme != "https":
                return url
            conn = self._conn(u)
            headers = {"Cookie": "; ".join("%s=%s" % kv for kv in self.cookies.items())} if self.cookies else {}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request(method, (u.path or "/") + ("?" + u.query if u.query else ""), body=body, headers=headers)
            resp = conn.getresponse()
            page = resp.read().decode("utf-8", "replace")
            for sc in resp.headers.get_all("Set-Cookie") or []:
                name, _, rest = sc.partition("=")
                self.cookies[name.strip()] = rest.split(";", 1)[0]
            conn.close()
            loc = resp.getheader("Location")
            if resp.status in (301, 302, 303, 307):
                self.steps.append((url, dict(self.cookies)))
                if watch:
                    r = watch(url, dict(self.cookies))
                    if r is not None:
                        return ("watch", r)
                url, method, body = urljoin(url, loc), "GET", None
                continue
            self.steps.append((url, dict(self.cookies)))
            if watch:
                r = watch(url, dict(self.cookies))
                if r is not None:
                    return ("watch", r)
            m = re.search(r'<form method="post" action="([^"]+)">', page)
            if m:
                fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', page))
                url, method = urljoin(url, m.group(1)), "POST"
                body = "&".join("%s=%s" % (k, quote(v)) for k, v in fields.items())
                continue
            return url
        raise RuntimeError("too many steps")


def main(argv):
    cfg = json.loads(argv[1]) if len(argv) > 1 else {}
    asa = FakeASA(**cfg).start()
    print(json.dumps({"port": asa.port, "pin": asa.pin, "sha256": asa.sha256, "url": asa.url("/")}), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        if asa.problems:
            print(json.dumps({"problems": asa.problems}), file=sys.stderr)
        asa.stop()


if __name__ == "__main__":
    main(sys.argv)
