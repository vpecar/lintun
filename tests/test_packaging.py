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


if __name__ == "__main__":
    unittest.main()
