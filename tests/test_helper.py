"""Tests for the password-free helper's profile sanitiser (no root needed)."""
import base64, importlib.machinery, importlib.util, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("ovg_helper", str(ROOT / "lintun/helper/lintun-helper"))
spec = importlib.util.spec_from_loader("ovg_helper", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)

PEM = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def opts(text):
    return [(n, a) for k, n, a in H.parse(text) if k == "opt"]


class SanitizeTest(unittest.TestCase):
    def test_typical_provider_profile(self):
        cfg = ("client\ndev tun\nproto udp\nremote vpn.example.com 1194\nresolv-retry infinite\n"
               "nobind\npersist-key\npersist-tun\nca ca.crt\ncert client.crt\nkey client.key\n"
               "tls-auth ta.key 1\nremote-cert-tls server\ncipher AES-256-GCM\nverb 3\n"
               "auth-user-pass /etc/shadow\nscript-security 2\nup /etc/openvpn/update-resolv-conf\n"
               "down /etc/openvpn/update-resolv-conf\nsetenv CLIENT_CERT 0\nblock-outside-dns\n")
        files = {"ca.crt": PEM, "client.crt": PEM, "client.key": PEM, "ta.key": PEM}
        out, notes = H.sanitize(cfg, files)
        names = [n for n, _ in opts(out)]
        for bad in ("script-security", "up", "down", "setenv", "block-outside-dns"):
            self.assertNotIn(bad, names)
        self.assertIn(("auth-user-pass", []), opts(out))          # file argument removed
        self.assertIn(("key-direction", ["1"]), opts(out))
        self.assertIn(("remote", ["vpn.example.com", "1194"]), opts(out))
        for tag in ("ca", "cert", "key", "tls-auth"):
            self.assertIn(f"<{tag}>\n" + PEM.decode().strip() + f"\n</{tag}>", out)
        self.assertFalse(any(n in ("ca", "cert", "key", "tls-auth") for n in names))
        self.assertEqual(names[-1], "nobind")
        self.assertTrue(any("script-security" in n and "up" in n for n in notes))
        self.assertTrue(any("auth-user-pass" in n for n in notes))
        self.assertNotIn("block-outside-dns", " ".join(notes))     # quietly dropped

    def test_dangerous_options_dropped(self):
        cfg = ("client\nremote h 1\nplugin /tmp/x.so\nconfig /root/other.conf\nlog /etc/passwd\n"
               "status /etc/shadow\nwritepid /etc/x\ncd /\nchroot /\nuser root\ndaemon\n"
               "management 0.0.0.0 7505\niproute /tmp/evil\ntls-verify /tmp/x\nroute-up /tmp/x\n"
               "learn-address /tmp/x\ndev-node /dev/sda\nlport 53\nlocal 0.0.0.0\nprovider legacy\n"
               "pkcs11-providers /tmp/x.so\naskpass /etc/shadow\nreplay-persist /etc/x\n"
               "tmp-dir /etc\nengine dynamic\ndns-updown /tmp/x\n")
        out, _ = H.sanitize(cfg, {})
        self.assertEqual([n for n, _ in opts(out)], ["client", "remote", "nobind"])
        self.assertNotIn("/tmp", out)
        self.assertNotIn("/etc", out)

    def test_quoting_round_trips(self):
        # tokens with quotes, backslashes and comment characters survive re-quoting unchanged
        out, _ = H.sanitize('client\nremote "h \\"x\\" #;" 1194\nverify-x509-name \'CN=a b\' name\n', {})
        once = opts(out)
        self.assertEqual(once[1], ("remote", ['h "x" #;', "1194"]))
        self.assertEqual(once[2], ("verify-x509-name", ["CN=a b", "name"]))
        self.assertEqual(opts(H.sanitize(out, {})[0])[:-1], once)   # a second pass only adds nobind
        with self.assertRaises(H.HelperError):
            H.emit("remote", ["a\nup /tmp/x"])
        with self.assertRaises(H.HelperError):
            H.sanitize('client\nremote "unterminated\n', {})

    def test_inline_and_connection_blocks(self):
        cfg = ("client\n<ca>\n" + PEM.decode() + "</ca>\n<connection>\nremote a 1194\nup /tmp/x\n"
               "</connection>\n<dh>\nx\n</dh>\n<tls-crypt>\n<script>\n</tls-crypt>\n")
        with self.assertRaises(H.HelperError):                       # markup inside a key block
            H.sanitize(cfg, {})
        cfg = cfg.replace("<tls-crypt>\n<script>\n</tls-crypt>\n", "")
        out, notes = H.sanitize(cfg, {})
        self.assertIn("<connection>\nremote \"a\" \"1194\"\n</connection>", out)
        self.assertNotIn("/tmp/x", out)
        self.assertNotIn("<dh>", out)
        self.assertIn("<ca>", out)

    def test_missing_or_binary_files(self):
        with self.assertRaises(H.HelperError):
            H.sanitize("client\nca /root/ca.crt\n", {})
        with self.assertRaises(H.HelperError):
            H.sanitize("client\nca ca.crt\n", {"ca.crt": b"\xff\xfe\x00"})
        out, _ = H.sanitize("client\npkcs12 id.p12\n", {"id.p12": b"\x00\x01binary"})
        self.assertIn("<pkcs12>\n" + base64.b64encode(b"\x00\x01binary").decode() + "\n</pkcs12>", out)
        with self.assertRaises(H.HelperError):
            H.sanitize("client\ndev ../../x\n", {})
        with self.assertRaises(H.HelperError):
            H.sanitize("client\ntls-auth ta.key 7\n", {"ta.key": PEM})

    def test_file_refs_only_for_file_options(self):
        refs = H.file_refs(H.parse("ca a.crt\ncert [inline]\nup /x\nkey k.key\n"))
        self.assertEqual(refs, ["a.crt", "k.key"])

    def test_requires_pkexec(self):
        self.assertEqual(H.main(["x", "version"]), 0)
        if H.os.geteuid() != 0:
            self.assertEqual(H.main(["x", "connect", "a", "/b", "--dns"]), 2)


if __name__ == "__main__":
    unittest.main()
