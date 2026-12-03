"""Packaging: install.sh file modes and the .deb's control file. No root, no network."""
import importlib.util
import os
import site
import stat
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(name: str, path: Path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class InstallShModes(unittest.TestCase):
    """A per-user ./install.sh run under the common desktop umask 002 must give a tree the
    root-run helper accepts (it refuses group/other-writable tunnel-script.sh and
    charon-cmd.conf, and their directories)."""

    def test_user_install_under_umask_002(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Keep the developer's user site-packages (PySide6) visible with the fake HOME,
            # so install.sh does not try to download PySide6 into a virtualenv.
            env = dict(os.environ, HOME=tmp, PYTHONUSERBASE=site.getuserbase(),
                       XDG_DATA_HOME=os.path.join(tmp, ".local", "share"))
            probe = subprocess.run(
                ["python3", "-c", "import PySide6.QtWidgets, PySide6.QtNetwork, PySide6.QtSvg"],
                env=env, capture_output=True)
            if probe.returncode != 0:
                self.skipTest("PySide6 not importable; install.sh would need the network")
            old = os.umask(0o002)
            try:
                r = subprocess.run(["sh", str(ROOT / "install.sh")], env=env,
                                   capture_output=True, text=True, timeout=120)
            finally:
                os.umask(old)
            self.assertEqual(r.returncode, 0, r.stderr)
            share = Path(tmp) / ".local" / "share" / "lintun"
            self.assertFalse((share / "venv").exists())
            bad = [str(p) for p in [share, *share.rglob("*")]
                   if not p.is_symlink() and p.lstat().st_mode & 0o022]
            self.assertEqual(bad, [], "group/other-writable after install")
            helper_dir = share / "lintun" / "helper"
            for rel, mode in (("lintun/helper/lintun-helper", 0o755),
                              ("lintun/tunnel-script.sh", 0o755),
                              ("lintun/dns-resolved.sh", 0o755),
                              ("lintun/sso/lintun-sso", 0o755),
                              ("lintun/sso/lintun-ext-browser", 0o755),
                              ("lintun/helper/charon-cmd.conf", 0o644)):
                self.assertEqual(stat.S_IMODE((share / rel).stat().st_mode), mode, rel)
            helper = load("lintun_helper_installed", helper_dir / "lintun-helper")
            self.assertEqual(helper.aux_path("tunnel-script.sh"),
                             str(share / "lintun" / "tunnel-script.sh"))
            self.assertEqual(helper.aux_path("charon-cmd.conf"),
                             str(helper_dir / "charon-cmd.conf"))


class DebControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bd = load("lintun_build_deb", ROOT / "packaging" / "build-deb.py")

    @staticmethod
    def field(text: str, name: str) -> list:
        line = next(l for l in text.splitlines() if l.startswith(name + ": "))
        return [p.strip() for p in line.split(": ", 1)[1].split(",")]

    def test_systemd_resolved_is_recommended_not_required(self):
        # A hard dependency would make apt remove resolvconf (systemd-resolved conflicts with it).
        text = self.bd.control_text(1, ["libfoo1"])
        depends, recommends = self.field(text, "Depends"), self.field(text, "Recommends")
        self.assertFalse([d for d in depends if "systemd-resolved" in d or "resolvconf" in d])
        self.assertIn("systemd-resolved", recommends)
        self.assertIn("polkitd | policykit-1", recommends)
        self.assertIn("libfoo1", depends)
        self.assertIn("openconnect (>= 9.12)", depends)

    def test_cisco_packaging(self):
        # lintun-sso's Cisco sign-in needs python3-cryptography; openconnect's csd-post.sh
        # (the optional HostScan report) needs curl, and xmlstarlet for a complete report.
        depends = self.field(self.bd.control_text(1, []), "Depends")
        for pkg in ("python3-cryptography", "curl", "xmlstarlet"):
            self.assertIn(pkg, depends)
        self.assertIn("lintun/sso/lintun-ext-browser", self.bd.APP_EXECUTABLES)
        for rel in self.bd.APP_EXECUTABLES:
            self.assertTrue(os.access(ROOT / rel, os.X_OK), rel)
        text = self.bd.control_text(1, [])
        self.assertIn("Cisco AnyConnect", text)
        self.assertIn("Cisco, AnyConnect and Cisco Secure Client are", text)

    def test_version_and_changelog(self):
        self.assertEqual(self.bd.__version__, "1.2.0")   # build-deb.py imports it from lintun
        self.assertEqual(self.bd.CHANGELOG[0][0], self.bd.__version__)
        log = self.bd.changelog_text()
        self.assertTrue(log.startswith("lintun (1.2.0) stable; urgency=medium\n"))
        self.assertTrue(all(len(l) <= 80 for l in log.splitlines()))


class DesktopEntry(unittest.TestCase):
    def test_cisco_keywords(self):
        text = (ROOT / "data" / "lintun.desktop").read_text()
        comment = next(l for l in text.splitlines() if l.startswith("Comment="))
        keywords = next(l for l in text.splitlines() if l.startswith("Keywords=")).split("=", 1)[1]
        self.assertIn("Cisco AnyConnect", comment)
        for word in ("cisco", "anyconnect", "secure client"):
            self.assertIn(word, keywords.split(";"))


if __name__ == "__main__":
    unittest.main()
