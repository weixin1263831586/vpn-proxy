import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from client import proxy_settings as settings


@unittest.skipIf(os.name == "nt", "Linux shell transaction")
class ProxySettingsTests(unittest.TestCase):
    def test_restore_preserves_unrelated_user_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / "runtime"
            root.mkdir()
            rc = home / ".bashrc"
            rc.write_bytes(b"# original\n")
            original_mode = rc.stat().st_mode
            def write(path, data):
                path.write_bytes(data)
            with patch.object(Path, "home", return_value=home):
                settings.manage_proxy(root, True, write)
                self.assertTrue(settings.has_proxy_journal(root))
                self.assertIn(settings.BLOCK, rc.read_bytes())
                with rc.open("ab") as stream:
                    stream.write(b"# later edit\n")
                settings.manage_proxy(root, False, write)
                self.assertEqual(rc.read_bytes(), b"# original\n# later edit\n")
                self.assertEqual(rc.stat().st_mode, original_mode)
                self.assertFalse((home / ".profile").exists())
                self.assertFalse(settings.has_proxy_journal(root))

    def test_partial_write_recovers_from_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / "runtime"
            root.mkdir()
            rc = home / ".bashrc"
            rc.write_bytes(b"# original\n")
            def broken(path, data):
                if path.name == ".profile":
                    raise OSError("injected")
                path.write_bytes(data)
            with patch.object(Path, "home", return_value=home):
                with self.assertRaises(OSError):
                    settings.manage_proxy(root, True, broken)
                self.assertTrue(settings.has_proxy_journal(root))
                settings.manage_proxy(root, False, lambda p, d: p.write_bytes(d))
                self.assertEqual(rc.read_bytes(), b"# original\n")
                self.assertFalse(settings.has_proxy_journal(root))


    def test_exact_legacy_block_migrates_and_never_returns_on_uninstall(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / "runtime"
            root.mkdir()
            legacy = home / ".config/rk-vpn-proxy"
            legacy.mkdir(parents=True)
            (legacy / "env.sh").write_bytes(b"old proxy, do not execute")
            rc = home / ".bashrc"
            rc.write_bytes(b"# original\n" + settings.LEGACY_BLOCK + b"# user addition\n")
            with patch.object(Path, "home", return_value=home):
                settings.manage_proxy(root, True, lambda p, d: p.write_bytes(d))
                self.assertNotIn(settings.LEGACY_MARKER, rc.read_bytes())
                self.assertFalse((legacy / "env.sh").exists())
                self.assertEqual((legacy / "env.sh.migrated").read_bytes(), b"old proxy, do not execute")
                settings.manage_proxy(root, False, lambda p, d: p.write_bytes(d))
                self.assertEqual(rc.read_bytes(), b"# original\n# user addition\n")
                self.assertFalse((root / "legacy-shell-migration.json").exists())

    def test_modified_legacy_block_refused_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / "runtime"
            root.mkdir()
            rc = home / ".bashrc"
            content = b"# rk-vpn-proxy environment\n# customized\n"
            rc.write_bytes(content)
            with patch.object(Path, "home", return_value=home):
                with self.assertRaises(ValueError):
                    settings.manage_proxy(root, True, lambda p, d: p.write_bytes(d))
            self.assertEqual(rc.read_bytes(), content)
            self.assertFalse(settings.has_proxy_journal(root))
