import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from configuration import load_config, mihomo_profile_bytes

spec = importlib.util.spec_from_file_location("mihomo_client", Path(__file__).resolve().parents[1] / "client/mihomo-client.py")
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


class ClientProfileTests(unittest.TestCase):
    def test_validated_stage_without_unsigned_rollback_snapshot(self):
        cfg = load_config()
        cfg["routing_policy"]["geodata"] = False
        data = mihomo_profile_bytes(cfg)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            core = root / "mihomo"
            with patch.object(client.subprocess, "run") as run:
                client.apply_profile(root, core, data)
                self.assertEqual((root / "config.yaml").read_bytes(), data)
                profile = json.loads(data)
                profile["rules"][-1] = "MATCH,VPN-PROXY"
                next_data = json.dumps(profile).encode()
                client.apply_profile(root, core, next_data)
                self.assertFalse((root / "config.previous.yaml").exists())
                self.assertEqual((root / "config.yaml").read_bytes(), next_data)
                self.assertEqual(run.call_count, 2)
                profile["allow-lan"] = True
                with self.assertRaises(ValueError):
                    client.apply_profile(root, core, json.dumps(profile).encode())
                self.assertEqual((root / "config.yaml").read_bytes(), next_data)

    def test_untrusted_digest_rejected(self):
        with self.assertRaises(ValueError):
            client.verified_download("http://localhost/profile", "not-a-digest", 100)


class LinuxServiceTests(unittest.TestCase):
    def test_managed_unit_lifecycle_and_foreign_unit_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "client space"
            root.mkdir()
            core = root / "mihomo"
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            key = Ed25519PrivateKey.generate()
            private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            bundle = client.policy_protocol.sign(b"{}", 1, private)
            (root / "policy-public.pem").write_bytes(public)
            (root / "policy.accepted.json").write_bytes(client.policy_protocol.canonical(bundle))
            (root / "config.yaml").write_bytes(b"{}")
            unit = Path(directory) / "systemd/user" / client.SERVICE_NAME
            with patch.dict(client.os.environ, {"XDG_CONFIG_HOME": directory}), \
                    patch.object(client.platform, "system", return_value="Linux"), \
                    patch.object(client.os, "geteuid", return_value=1000, create=True), \
                    patch.object(client, "validate_profile") as validate, \
                    patch.object(client, "systemctl_user") as ctl:
                client.manage_linux_service(root, core, "service-install")
                validate.assert_called_once_with(root, core, b"{}")
                self.assertIn(b"Restart=on-failure", unit.read_bytes())
                self.assertIn(b"KillMode=control-group", unit.read_bytes())
                self.assertIn(client.systemd_argument(core).encode(), unit.read_bytes())
                ctl.assert_called_with("enable", "--now", client.SERVICE_NAME)
                client.manage_linux_service(root, core, "service-stop")
                ctl.assert_called_with("stop", client.SERVICE_NAME)
                client.manage_linux_service(root, core, "service-uninstall")
                self.assertFalse(unit.exists())
                self.assertTrue((root / "config.yaml").exists())
                unit.write_text("unrelated unit")
                ctl.reset_mock()
                with self.assertRaises(ValueError):
                    client.manage_linux_service(root, core, "service-uninstall")
                ctl.assert_not_called()
                self.assertEqual(unit.read_text(), "unrelated unit")

    def test_literal_service_arguments(self):
        self.assertEqual(client.systemd_argument('/tmp/a%H/$HOME/"x"'),
                         '"/tmp/a%%H/$$HOME/\\"x\\""')
        with self.assertRaises(ValueError):
            client.systemd_argument("invalid\npath")


class RuntimeTests(unittest.TestCase):
    def test_exclusive_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with client.runtime_lock(root):
                with self.assertRaises(ValueError):
                    with client.runtime_lock(root):
                        self.fail("second writer entered")
            with client.runtime_lock(root):
                pass

    def test_offline_recovery_from_accepted_envelope(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
        cfg = load_config()
        cfg["routing_policy"]["geodata"] = False
        data = mihomo_profile_bytes(cfg)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policy-public.pem").write_bytes(public)
            bundle = client.policy_protocol.sign(data, 42, private)
            (root / "policy.accepted.json").write_bytes(client.policy_protocol.canonical(bundle))
            (root / "config.yaml").write_bytes(b"interrupted write")
            with patch.object(client.subprocess, "run"):
                self.assertEqual(client.recover_prepared(root, root / "mihomo"), 42)
            self.assertEqual((root / "config.yaml").read_bytes(), data)
            self.assertEqual(client.require_signed_consistency(root), 42)

    def test_service_runs_shared_supervisor(self):
        unit = client.service_unit(Path("/tmp/client"), Path("/tmp/client/mihomo"))
        self.assertIn(b"mihomo-client.py", unit)
        self.assertIn(b'"run"', unit)
        self.assertNotIn(b"ExecStartPre=", unit)


class GeoStoreTests(unittest.TestCase):
    def test_complete_pair_publication_and_failed_stage_cleanup(self):
        assets = {"geoip.dat": b"ip", "geosite.dat": b"site"}
        digests = {name: hashlib.sha256(data).hexdigest() for name, data in assets.items()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(client, "GEO_ASSETS", digests), \
                    patch.object(client, "verified_download", side_effect=[b"ip", OSError("interrupted")]):
                with self.assertRaises(OSError):
                    client.install_geodata(root)
                self.assertFalse(client.geo_directory(root).exists())
                self.assertEqual(list((root / "geo").iterdir()), [])
            with patch.object(client, "GEO_ASSETS", digests), \
                    patch.object(client, "verified_download", side_effect=[b"ip", b"site"]) as download:
                client.install_geodata(root)
                client.install_geodata(root)
                self.assertEqual(download.call_count, 2)
                self.assertEqual((client.geo_directory(root) / "geoip.dat").read_bytes(), b"ip")
                self.assertEqual((client.geo_directory(root) / "geosite.dat").read_bytes(), b"site")
                (client.geo_directory(root) / "geosite.dat").write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    client.install_geodata(root)


class SignedGeoGenerationTests(unittest.TestCase):
    def test_signed_manifest_uses_immutable_generation(self):
        assets = {"geoip.dat": b"new-ip", "geosite.dat": b"new-site"}
        manifest = {"revision": "c" * 40, "assets": {k: hashlib.sha256(v).hexdigest() for k, v in assets.items()}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(client, "verified_download", side_effect=list(assets.values())) as download:
                client.install_geodata(root, manifest=manifest)
                client.verify_geo_directory(client.geo_directory(root, manifest), manifest)
                self.assertTrue(all(manifest["revision"] in call.args[0] for call in download.call_args_list))
                self.assertNotEqual(client.geo_directory(root), client.geo_directory(root, manifest))


class SignedOnlyMigrationTests(unittest.TestCase):
    def test_unsigned_configuration_is_not_runnable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.yaml").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "Signed enrollment"):
                client.require_signed_consistency(root)
            with self.assertRaisesRegex(ValueError, "Signed enrollment"):
                client.recover_prepared(root, root / "mihomo")


class LegacyGeoCleanupTests(unittest.TestCase):
    def test_retire_only_verified_duplicate_after_complete_generation(self):
        assets = {"geoip.dat": b"ip", "geosite.dat": b"site"}
        manifest = {"revision": "a" * 40,
                    "assets": {name: hashlib.sha256(data).hexdigest() for name, data in assets.items()}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "geoip.dat").write_bytes(b"ip")
            (root / "geosite.dat").write_bytes(b"unrelated")
            with self.assertRaises(ValueError):
                client.retire_migrated_geo(root, manifest)
            self.assertTrue((root / "geoip.dat").exists())
            target = client.geo_directory(root, manifest)
            target.mkdir(parents=True)
            for name, data in assets.items():
                (target / name).write_bytes(data)
            client.retire_migrated_geo(root, manifest)
            self.assertFalse((root / "geoip.dat").exists())
            self.assertEqual((root / "geosite.dat").read_bytes(), b"unrelated")
            client.verify_geo_directory(target, manifest)
            client.retire_migrated_geo(root, manifest)
