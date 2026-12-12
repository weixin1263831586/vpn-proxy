"""Unit tests for individual Squid ACL enables/disables."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("client_control", ROOT / "scripts/client_control.py")
CC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CC)

SAMPLE = """acl allowed_clients src 172.16.0.0/16
# rk-vpn-client-control BEGIN
acl disabled_clients src 0.0.0.0/32
# rk-vpn-client-control END
http_access deny disabled_clients
http_access allow allowed_clients
"""


class ClientControl(unittest.TestCase):
    def test_exact_ip_and_allowlist(self):
        self.assertEqual(CC.ip_value("172.16.14.66"), "172.16.14.66")
        for bad in ("127.0.0.1", "172.16.0.0/16", "1.2.3.4; rm -rf /",
                    "0.0.0.0", "172.16.014.66"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                CC.ip_value(bad)
        self.assertTrue(CC.allowed("172.16.14.66", {"allowed_clients": ["172.16.0.0/16"]}))
        self.assertFalse(CC.allowed("10.10.10.10", {"allowed_clients": ["172.16.0.0/16"]}))

    def test_denies_precede_allow_with_correct_ip(self):
        applied = CC.make_acl(SAMPLE, {"172.16.14.66", "172.16.14.68"})
        self.assertIn("acl disabled_clients src 0.0.0.0/32 172.16.14.66 172.16.14.68", applied)
        self.assertLess(applied.index("http_access deny disabled_clients"),
                        applied.index("http_access allow allowed_clients"))
        self.assertEqual(CC.make_acl(applied, set()), SAMPLE)
        with self.assertRaises(ValueError):
            CC.make_acl("acl allowed_clients src 172.16.0.0/16", set())

    def test_persisted_disable_can_be_enabled_after_disconnect(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            config = home / "config.json"
            squid = home / "squid.conf"
            disabled = home / "disabled_clients.json"
            lock = home / "lock"
            config.write_text(json.dumps({"allowed_clients": ["172.16.0.0/16"]}))
            squid.write_text(SAMPLE)
            with patch.object(CC, "CONFIGFILE", config), patch.object(CC, "SQUIDFILE", squid), \
                    patch.object(CC, "STATEFILE", disabled), patch.object(CC, "DEPLOY_LOCK", lock), \
                    patch.object(CC, "validate_and_reload") as reload:
                result = CC.set_access("disable", "172.16.14.66")
                self.assertTrue(result["disabled"])
                self.assertIn("172.16.14.66", squid.read_text())
                self.assertEqual(CC.read_disabled(), {"172.16.14.66"})
                self.assertFalse(CC.set_access("enable", "172.16.14.66")["disabled"])
                self.assertEqual(CC.read_disabled(), set())
                self.assertEqual(squid.read_text(), SAMPLE)
                self.assertEqual(reload.call_count, 2)

    def test_reload_failure_rolls_back_acl_and_state(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            config = home / "config.json"
            squid = home / "squid.conf"
            disabled = home / "disabled_clients.json"
            lock = home / "lock"
            config.write_text(json.dumps({"allowed_clients": ["10.0.0.0/8"]}))
            squid.write_text(SAMPLE)
            with patch.object(CC, "CONFIGFILE", config), patch.object(CC, "SQUIDFILE", squid), \
                    patch.object(CC, "STATEFILE", disabled), patch.object(CC, "DEPLOY_LOCK", lock), \
                    patch.object(CC, "validate_and_reload", side_effect=[RuntimeError("fail"), None]):
                with self.assertRaises(RuntimeError):
                    CC.set_access("disable", "10.10.10.10")
                self.assertEqual(squid.read_text(), SAMPLE)
                self.assertFalse(disabled.exists())

    def test_state_rejects_duplicates_invalid_addresses_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "clients.json"
            path.write_text('{"version":1,"disabled_clients":["10.0.0.2","10.0.0.2"]}')
            with self.assertRaises(ValueError):
                CC.read_disabled(path)
            path.write_text('{"version":1,"disabled_clients":["not-an-ip"]}')
            with self.assertRaises(ValueError):
                CC.read_disabled(path)
            link = Path(directory) / "alias.json"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                CC.read_disabled(link)


class Renderer:
    """Stand-in for the deployed build-installer.py renderer."""

    @staticmethod
    def render_controller(config):
        clients = " ".join(config["allowed_clients"])
        return {
            "squid.conf": SAMPLE.replace("acl allowed_clients src 172.16.0.0/16",
                                         f"acl allowed_clients src {clients}"),
            "runtime.env": f"ALLOWED_CLIENTS='{clients}'\n",
        }


class AllowlistEditing(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        home = Path(self.directory.name)
        self.config = home / "config.json"
        self.squid = home / "squid.conf"
        self.runtime = home / "runtime.env"
        self.state = home / "disabled_clients.json"
        self.lock = home / "lock"
        self.config.write_text(json.dumps({"allowed_clients": ["172.16.0.0/16"]}))
        self.squid.write_text(SAMPLE)
        self.runtime.write_text("ALLOWED_CLIENTS='172.16.0.0/16'\n")
        self.patches = [
            patch.object(CC, "CONFIGFILE", self.config),
            patch.object(CC, "SQUIDFILE", self.squid),
            patch.object(CC, "RUNTIMEFILE", self.runtime),
            patch.object(CC, "STATEFILE", self.state),
            patch.object(CC, "DEPLOY_LOCK", self.lock),
            patch.object(CC, "load_renderer", return_value=Renderer),
            patch.object(CC, "run"),
            patch.object(CC, "sync_ufw"),
            patch.object(CC, "restart_proxy_stack"),
            patch.object(CC, "STAGING_ROOT", Path(self.directory.name)),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.directory.cleanup()

    def test_exact_ip_is_normalized_and_written_to_every_artifact(self):
        result = CC.set_allow("allow-add", "172.16.14.138")
        self.assertEqual(result["client"], "172.16.14.138/32")
        self.assertEqual(result["allowed_clients"], ["172.16.0.0/16", "172.16.14.138/32"])
        self.assertIn("acl allowed_clients src 172.16.0.0/16 172.16.14.138/32",
                      self.squid.read_text())
        self.assertIn("ALLOWED_CLIENTS='172.16.0.0/16 172.16.14.138/32'",
                      self.runtime.read_text())
        self.assertEqual(json.loads(self.config.read_text())["allowed_clients"],
                         ["172.16.0.0/16", "172.16.14.138/32"])
        CC.sync_ufw.assert_called_once()
        CC.restart_proxy_stack.assert_called_once()

    def test_render_restores_the_deny_block_from_persisted_state(self):
        self.state.write_text('{"version":1,"disabled_clients":["172.16.14.66"]}')
        CC.set_allow("allow-add", "172.16.14.138/32")
        text = self.squid.read_text()
        self.assertIn("acl disabled_clients src 0.0.0.0/32 172.16.14.66", text)
        self.assertLess(text.index("http_access deny disabled_clients"),
                        text.index("http_access allow allowed_clients"))

    def test_duplicate_add_and_missing_remove_are_refused(self):
        with self.assertRaises(ValueError):
            CC.set_allow("allow-add", "172.16.0.0/16")
        with self.assertRaises(ValueError):
            CC.set_allow("allow-remove", "10.9.9.9")
        CC.restart_proxy_stack.assert_not_called()

    def test_removing_the_last_network_is_refused(self):
        with self.assertRaises(ValueError):
            CC.set_allow("allow-remove", "172.16.0.0/16")
        self.assertEqual(json.loads(self.config.read_text())["allowed_clients"],
                         ["172.16.0.0/16"])

    def test_dangerous_networks_are_refused(self):
        for bad in ("0.0.0.0/0", "127.0.0.1", "0.0.0.0", "8.8.8.8",
                    "8.8.0.0/16", "1.2.3.4", "172.16.14.138/33", "nonsense"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                CC.set_allow("allow-add", bad)
        self.assertEqual(json.loads(self.config.read_text())["allowed_clients"],
                         ["172.16.0.0/16"])

    def test_parse_failure_logs_stage_and_does_not_mutate(self):
        before = (self.config.read_text(), self.squid.read_text(), self.runtime.read_text())
        CC.run.side_effect = RuntimeError("private detail")
        from io import StringIO
        from contextlib import redirect_stderr
        log = StringIO()
        with redirect_stderr(log), self.assertRaises(RuntimeError):
            CC.set_allow("allow-add", "172.16.14.138")
        self.assertIn("Allowlist stage=squid-parse failed: RuntimeError", log.getvalue())
        self.assertNotIn("private detail", log.getvalue())
        self.assertEqual((self.config.read_text(), self.squid.read_text(),
                          self.runtime.read_text()), before)
        CC.sync_ufw.assert_not_called()
        CC.restart_proxy_stack.assert_not_called()

    def test_failed_restart_restores_every_artifact_and_brings_the_proxy_back(self):
        before = (self.config.read_text(), self.squid.read_text(), self.runtime.read_text())
        CC.restart_proxy_stack.side_effect = RuntimeError("proxy did not start")
        from contextlib import redirect_stderr
        from io import StringIO
        log = StringIO()
        with patch.object(CC, "stack_running", return_value=False), \
                patch.object(CC, "start_proxy_stack", return_value=True) as start, \
                patch.object(CC.subprocess, "run") as command, \
                redirect_stderr(log), self.assertRaises(RuntimeError):
            CC.set_allow("allow-add", "172.16.14.138")
        # BindsTo stopped the proxy with the firewall; the restored policy is
        # served again instead of leaving every client without a proxy.
        start.assert_called_once()
        command.assert_not_called()
        self.assertIn("Allowlist rollback activate step failed: RuntimeError", log.getvalue())
        self.assertNotIn("proxy did not start", log.getvalue())
        self.assertEqual((self.config.read_text(), self.squid.read_text(),
                          self.runtime.read_text()), before)

    def test_ufw_failure_logs_the_real_error_and_keeps_the_previous_policy(self):
        before = (self.config.read_text(), self.squid.read_text(), self.runtime.read_text())
        CC.sync_ufw.side_effect = subprocess.CalledProcessError(
            1, ["ufw"], output="", stderr="ERROR: Could not fetch rule set generation id")
        from contextlib import redirect_stderr
        from io import StringIO
        log = StringIO()
        with patch.object(CC, "stack_running", return_value=True), \
                patch.object(CC.subprocess, "run") as command, \
                redirect_stderr(log), self.assertRaises(subprocess.CalledProcessError):
            CC.set_allow("allow-add", "172.16.14.138")
        self.assertIn("Allowlist stage=ufw-sync failed: CalledProcessError exit=1", log.getvalue())
        self.assertIn("Could not fetch rule set generation id", log.getvalue())
        # The running proxy already serves the restored rules: no stop, no restart.
        command.assert_not_called()
        CC.restart_proxy_stack.assert_not_called()
        self.assertEqual((self.config.read_text(), self.squid.read_text(),
                          self.runtime.read_text()), before)

    def test_unverified_snapshot_stops_the_proxy_instead_of_serving_unknown_rules(self):
        write = CC.atomic_write
        restored = []

        def flaky(path, text, mode=0o644):
            if path == self.runtime:
                restored.append(path)
                if len(restored) > 1:
                    raise OSError("no space left on device")
            write(path, text, mode)

        CC.sync_ufw.side_effect = subprocess.CalledProcessError(1, ["ufw"], stderr="rejected")
        from contextlib import redirect_stderr
        from io import StringIO
        log = StringIO()
        with patch.object(CC, "atomic_write", side_effect=flaky), \
                patch.object(CC, "stack_running", return_value=True), \
                patch.object(CC.subprocess, "run") as command, \
                redirect_stderr(log), self.assertRaises(subprocess.CalledProcessError):
            CC.set_allow("allow-add", "172.16.14.138")
        self.assertIn("Allowlist rollback could not restore runtime.env: OSError", log.getvalue())
        self.assertIn("WARNING: allowlist rollback failed; proxy stopped", log.getvalue())
        command.assert_called_once_with([CC.SYSTEMCTL, "stop", CC.SERVICE], check=False, timeout=20)


class BandwidthEditing(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.config = root / "config.json"
        self.runtime = root / "runtime.env"
        self.config.write_text(json.dumps({"allowed_clients": ["10.0.0.0/24"]}))
        self.runtime.write_text("old runtime")
        class BudgetRenderer:
            @staticmethod
            def render_controller(config):
                from configuration import bandwidth_rules
                return {"runtime.env": bandwidth_rules({"proxy_port": 7897, **config})}
        for name, value in (("CONFIGFILE", self.config), ("RUNTIMEFILE", self.runtime),
                            ("DEPLOY_LOCK", root / "lock"), ("STAGING_ROOT", root)):
            p = patch.object(CC, name, value)
            p.start()
            self.addCleanup(p.stop)
        for name, value in (("load_renderer", BudgetRenderer), ("run", None)):
            p = patch.object(CC, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(CC.subprocess, "run", return_value=SimpleNamespace(returncode=0))
        self.command = p.start()
        self.addCleanup(p.stop)
        self.args = ["100", "20", "20", "30", "10", "128"]

    def test_persist_restore_default_and_preserve_stopped_service(self):
        self.command.return_value = SimpleNamespace(returncode=3)
        CC.set_bandwidth("bandwidth-set", self.args)
        self.assertIn("10000000 bytes/second", self.runtime.read_text())
        CC.run.assert_any_call(CC.SYSTEMCTL, "stop", CC.SERVICE)
        self.assertNotIn(((CC.SYSTEMCTL, "start", CC.SERVICE),), CC.run.call_args_list)
        result = CC.set_bandwidth("client-limit", ["10.0.0.2", "5", "2"])
        self.assertEqual(result["policy"]["clients"]["10.0.0.2"], {"down": 5, "up": 2})
        self.assertEqual(json.loads(self.config.read_text())["bandwidth_policy"], result["policy"])
        result = CC.set_bandwidth("client-limit", ["10.0.0.2", "0", "0"])
        self.assertEqual(result["policy"]["clients"], {})
        with self.assertRaises(ValueError):
            CC.set_bandwidth("client-limit", ["10.1.0.2", "5", "2"])

    def test_failed_apply_restores_both_files(self):
        before = (self.config.read_bytes(), self.runtime.read_bytes())
        CC.run.side_effect = [RuntimeError("apply failed"), None, None, None, None]
        with self.assertRaises(RuntimeError):
            CC.set_bandwidth("bandwidth-set", self.args)
        self.assertEqual((self.config.read_bytes(), self.runtime.read_bytes()), before)

    def test_failed_preflight_does_not_write_or_restart(self):
        before = (self.config.read_bytes(), self.runtime.read_bytes())
        self.command.side_effect = RuntimeError("invalid nft rules")
        with self.assertRaises(RuntimeError):
            CC.set_bandwidth("bandwidth-set", self.args)
        self.assertEqual((self.config.read_bytes(), self.runtime.read_bytes()), before)
        CC.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
