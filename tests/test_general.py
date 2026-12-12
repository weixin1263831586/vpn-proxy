import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from configuration import client_allowed, load_config
from importlib.util import module_from_spec, spec_from_file_location

ROOT = Path(__file__).resolve().parents[1]
SPEC = spec_from_file_location("builder", ROOT / "build-installer.py")
BUILDER = module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class GeneralDeploymentTests(unittest.TestCase):
    def test_private_networks_and_public_denial(self):
        config = load_config()
        # The shipped default explicitly authorizes only the known compile servers.
        for address in ("10.10.10.206", "172.16.14.66"):
            self.assertTrue(client_allowed(address, config))
        for address in ("10.10.10.207", "172.16.14.67", "192.168.8.20", "203.0.113.8"):
            self.assertFalse(client_allowed(address, config))
        config["allowed_clients"] = ["192.168.8.0/24"]
        self.assertTrue(client_allowed("192.168.8.70", config))
        self.assertFalse(client_allowed("192.168.9.70", config))
        self.assertFalse(client_allowed("10.2.3.4", config))

    def test_all_outputs_follow_alternate_deployment(self):
        config = load_config()
        config.update(listen_host="192.168.50.1", advertise_host="vpn.example.test",
                      proxy_port=8765, health_port=18765, installer_port=8090,
                      vpn_interface="tun8", allowed_clients=["192.168.50.0/24"],
                      installer_enabled=False,
                      no_proxy=["localhost", "127.0.0.1", "::1", "198.18.0.0/15"])
        outputs = BUILDER.render(config)
        self.assertIn("http_port 192.168.50.1:8765", outputs["squid.conf"])
        self.assertIn("acl allowed_clients src 192.168.50.0/24", outputs["squid.conf"])
        self.assertIn("http://vpn.example.test:8090/policy.json", outputs["client-install.sh"])
        self.assertIn("http://vpn.example.test:8090/policy.json", outputs["client-install.ps1"])
        self.assertNotIn("http://vpn.example.test:8765", outputs["client-install.sh"])
        self.assertIn("VPN_INTERFACE=tun8", outputs["runtime.env"])
        self.assertIn("INSTALLER_ENABLED=0", outputs["runtime.env"])
        self.assertIn("ALLOWED_CLIENTS=192.168.50.0/24", outputs["runtime.env"])
        for content in outputs.values():
            self.assertNotIn("10.10.10.206", content)
            self.assertNotIn("172.16.14.233", content)
            self.assertNotIn("@@", content)

    def test_installer_does_not_embed_legacy_proxy_settings(self):
        config = load_config()
        config["test_url"] = "https://example.test/it's-here"
        config["no_proxy"] = ["one'entry.internal"]
        for name in ("client-install.sh", "client-install.ps1"):
            output = BUILDER.render(config)[name]
            self.assertNotIn("it's-here", output)
            self.assertNotIn("one'entry.internal", output)
            self.assertIn("service-install", output)

    def test_invalid_config_fails_before_rendering(self):
        for updates in ({"proxy_port": 70000}, {"allowed_clients": ["invalid"]},
                        {"vpn_interface": 'tun0"; reject'}, {"proxy_port": 8089},
                        {"allowed_clients": ["0.0.0.0/0"], "allow_public_clients": True},
                        {"allowed_clients": ["::/0"]}, {"allowed_clients": ["8.8.8.8/32"]},
                        {"allow_public_clients": "true"}, {"installer_enabled": "true"},
                        {"allowed_clients": ["8.8.8.8/32"], "allow_public_clients": True},
                        {"allowed_clients": ["2606:4700:4700::1111/128"], "allow_public_clients": True}):
            config = copy.deepcopy(load_config())
            config.update(updates)
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(config))
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_public_clients_need_explicit_opt_in(self):
        config = load_config()
        config.update(allowed_clients=["203.0.113.7/32"], allow_public_clients=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config))
            self.assertEqual(load_config(path)["allowed_clients"], ["203.0.113.7/32"])

    def test_config_rejects_wrong_types_and_invalid_test_urls(self):
        for updates in ({"no_proxy": "localhost"}, {"allowed_clients": {}},
                        {"dns_nameservers": [134744072]}, {"listen_host": 123},
                        {"proxy_port": None}, {"test_url": "https://example.org:bad"},
                        {"test_url": "https://example.org:0"},
                        {"test_url": "https://example.org/\npath"},
                        {"test_url": "https://user:secret@example.org"}):
            with self.subTest(updates=updates), tempfile.TemporaryDirectory() as directory:
                config = load_config()
                config.update(updates)
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(config))
                with self.assertRaises(ValueError):
                    load_config(path)

    def test_config_rejects_windows_style_no_proxy_entries(self):
        # "10.*" and "<local>" match on Windows but never on Linux clients;
        # accepting them would advertise a bypass that silently does not work.
        for entry in ("10.*", "172.16.*", "<local>", "<-loopback>"):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as directory:
                config = load_config()
                config["no_proxy"] = ["localhost", entry]
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(config))
                with self.assertRaises(ValueError):
                    load_config(path)
        for entry in (".rock-chips.com", "192.168.0.0/16", "git.internal", "::1"):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as directory:
                config = load_config()
                config["no_proxy"] = ["localhost", entry]
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(config))
                self.assertIn(entry, load_config(path)["no_proxy"])

    def test_duplicate_client_networks_are_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            config = load_config()
            config["allowed_clients"] = ["10.1.2.3/24", "10.1.2.0/24", "10.2.0.1"]
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config))
            self.assertEqual(load_config(path)["allowed_clients"], ["10.1.2.0/24", "10.2.0.1/32"])

    def test_installer_entry_defaults_to_disabled(self):
        config = load_config()
        self.assertTrue(config["installer_enabled"])  # this repository explicitly opts in
        del config["installer_enabled"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config))
            loaded = load_config(path)
            self.assertFalse(loaded["installer_enabled"])
            self.assertIn("INSTALLER_ENABLED=0", BUILDER.render(loaded)["runtime.env"])

    def test_installer_delegates_without_shell_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            stub = root / "bin/python3"
            stub.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$HOME/args"\nexit "${INSTALL_RESULT:-0}"\n')
            stub.chmod(0o755)
            (root / "client").mkdir()
            (root / "client/mihomo-client.py").touch()
            (root / "trusted-public.pem").touch()
            installer = root / "install.sh"
            installer.write_text(BUILDER.render(load_config())["client-install.sh"])
            rc = root / ".bashrc"
            rc.write_text("# existing\n")
            env = dict(os.environ, HOME=str(root), PATH=f"{root / 'bin'}:{os.environ['PATH']}")
            result = subprocess.run(["bash", str(installer)], cwd=root, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            args = (root / "args").read_text().splitlines()
            self.assertEqual(args[:3], ["client/mihomo-client.py", "service-install", "--profile-url"])
            self.assertTrue(args[3].endswith("/policy.json"))
            self.assertEqual(args[4:], ["--public-key", "trusted-public.pem", "--configure-proxy"])
            result = subprocess.run(["bash", str(installer)], cwd=root, env=dict(env, INSTALL_RESULT="7"))
            self.assertEqual(result.returncode, 7)
            self.assertEqual(rc.read_text(), "# existing\n")
            self.assertFalse((root / ".config/rk-vpn-proxy").exists())
            (root / "trusted-public.pem").unlink()
            (root / "args").unlink()
            result = subprocess.run(["bash", str(installer)], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / "args").exists())


if __name__ == "__main__":
    unittest.main()


class ControllerArtifactTests(unittest.TestCase):
    def test_controller_renderer_does_not_read_client_templates(self):
        from unittest.mock import patch
        real = Path.read_text
        def read(path, *args, **kwargs):
            if path.name.startswith('client-install.'):
                raise AssertionError('Controller must not load local client wrappers')
            return real(path, *args, **kwargs)
        with patch.object(Path, 'read_text', read):
            outputs = BUILDER.render_controller(load_config())
        self.assertEqual(set(outputs), {'squid.conf', 'runtime.env'})
