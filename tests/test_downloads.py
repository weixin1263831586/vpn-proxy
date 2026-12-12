from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import threading
import unittest
import logging
import socket
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
SPEC = spec_from_file_location("downloader", ROOT / "serve-installer.py")
DOWNLOADER = module_from_spec(SPEC)
SPEC.loader.exec_module(DOWNLOADER)


class InstallerDownloads(unittest.TestCase):
    def test_policy_delivery_and_retired_executable_paths_share_access_control(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        config = DOWNLOADER.load_config()
        from configuration import mihomo_profile_bytes
        bundle = DOWNLOADER.policy_protocol.sign(mihomo_profile_bytes(config), 1, private)
        config["signed_routing_policy"] = bundle
        with patch.object(DOWNLOADER, "load_config", return_value=config), \
             patch.object(DOWNLOADER.Handler, "log_message"), \
             DOWNLOADER.InstallerServer(("127.0.0.1", 0), DOWNLOADER.Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            opener = build_opener(ProxyHandler({}))
            base = f"http://127.0.0.1:{server.server_port}"

            def status(path, expected):
                with self.assertRaises(HTTPError) as error:
                    opener.open(base + path)
                with error.exception:
                    self.assertEqual(error.exception.code, expected)

            try:
                with opener.open(base + "/policy.json") as response:
                    self.assertEqual(response.read(), DOWNLOADER.policy_protocol.canonical(bundle))
                for path in ("/install.sh", "/install.ps1", "/mihomo.json"):
                    status(path, 410)
                status("/../config.json", 404)
                with patch.object(DOWNLOADER, "load_config", return_value=dict(config, installer_enabled=False)):
                    status("/policy.json", 403)
                    status("/install.sh", 403)
                for failure in (ValueError("broken config"), OSError("unreadable config")):
                    with patch.object(DOWNLOADER, "load_config", side_effect=failure), self.assertLogs(level=logging.ERROR):
                        status("/policy.json", 503)
                unsigned = dict(config)
                unsigned.pop("signed_routing_policy")
                with patch.object(DOWNLOADER, "load_config", return_value=unsigned):
                    status("/policy.json", 404)
                    status("/mihomo.json", 410)
                with patch.object(DOWNLOADER, "client_allowed", return_value=False):
                    status("/policy.json", 403)
                    status("/install.sh", 403)
                    status("/mihomo.json", 403)
            finally:
                server.shutdown()
                thread.join()

    def test_idle_connections_are_bounded_and_slots_recover(self):
        started, finished = threading.Event(), threading.Event()

        class LimitedServer(DOWNLOADER.InstallerServer):
            max_connections = 1
            connection_timeout = 1

            def process_request_thread(self, request, address):
                started.set()
                try:
                    super().process_request_thread(request, address)
                finally:
                    finished.set()

        with patch.object(DOWNLOADER.Handler, "log_message"), \
             LimitedServer(("127.0.0.1", 0), DOWNLOADER.Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with socket.create_connection(server.server_address, timeout=3) as idle:
                    self.assertTrue(started.wait(3))
                    with socket.create_connection(server.server_address, timeout=3) as excess:
                        self.assertEqual(excess.recv(1), b"")
                    # The admitted idle connection must time out and release its slot.
                    self.assertEqual(idle.recv(1), b"")
                    self.assertTrue(finished.wait(3))
                opener = build_opener(ProxyHandler({}))
                with self.assertRaises(HTTPError) as response:
                    opener.open(f"http://127.0.0.1:{server.server_port}/missing", timeout=3)
                with response.exception:
                    self.assertEqual(response.exception.code, 404)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
