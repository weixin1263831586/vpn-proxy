import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from client import policy_protocol as protocol
from configuration import load_config, mihomo_profile_bytes, signed_policy_bundle


class SignedPolicyTests(unittest.TestCase):
    def setUp(self):
        key = Ed25519PrivateKey.generate()
        self.private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
        self.public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)

    def test_signed_update_and_replay(self):
        old = protocol.sign(b"old", 1, self.private)
        new = protocol.sign(b"new", 2, self.private)
        self.assertEqual(protocol.verify(new, self.public, old), (2, b"new"))
        self.assertEqual(protocol.verify(new, self.public, new), (2, b"new"))
        with self.assertRaises(ValueError):
            protocol.verify(old, self.public, new)
        with self.assertRaises(ValueError):
            protocol.verify(protocol.sign(b"different", 2, self.private), self.public, new)

    def test_tampering_wrong_key_and_schema(self):
        bundle = protocol.sign(b"profile", 5, self.private)
        for field, value in (("version", 6), ("schema", True), ("sha256", "0" * 64)):
            bad = dict(bundle, **{field: value})
            with self.assertRaises(ValueError):
                protocol.verify(bad, self.public)
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):
            protocol.verify(bundle, other)
        self.assertEqual(protocol.parse(protocol.canonical(bundle)), bundle)
        with self.assertRaises(ValueError):
            protocol.parse(b'{"schema":1,"schema":1}')

    def test_server_refuses_stale_profile(self):
        config = load_config()
        bundle = protocol.sign(mihomo_profile_bytes(config), 1, self.private)
        config["signed_routing_policy"] = bundle
        self.assertEqual(signed_policy_bundle(config), bundle)
        config["routing_policy"] = {**config["routing_policy"], "mode": "direct" if config["routing_policy"]["mode"] != "direct" else "global"}
        with self.assertRaises(ValueError):
            signed_policy_bundle(config)


    def test_delegation_rotation_and_signed_geo(self):
        def make_key():
            key = Ed25519PrivateKey.generate()
            return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()),
                    key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
        a, ap = make_key()
        b, bp = make_key()
        ca = protocol.delegate(self.private, ap, 1, 2, 10)
        cb = protocol.delegate(self.private, bp, 2, 11, 20)
        geo = {"revision": "a" * 40, "assets": {"geoip.dat": "b" * 64, "geosite.dat": "c" * 64}}
        old = protocol.sign(b"old", 2, a, geo=geo, delegation=ca)
        new = protocol.sign(b"new", 11, b, geo=geo, delegation=cb)
        self.assertEqual(protocol.verify(new, self.public, old), (11, b"new"))
        with self.assertRaises(ValueError):
            protocol.verify(protocol.sign(b"rollback", 12, self.private), self.public, new)
        with self.assertRaises(ValueError):
            protocol.sign(b"expired", 12, a, delegation=ca)
        tampered = copy.deepcopy(new)
        tampered["geo"]["assets"]["geoip.dat"] = "d" * 64
        with self.assertRaises(ValueError):
            protocol.verify(tampered, self.public)


    def test_identity_and_receipt_signature(self):
        bundle = protocol.sign(b"profile", 7, self.private)
        receipt = protocol.sign_receipt(bundle, self.private, 1, 100)
        self.assertEqual(protocol.verify_receipt(receipt, self.public), receipt)
        with self.assertRaises(ValueError):
            protocol.verify_receipt(dict(receipt, sequence=2), self.public)
        self.assertEqual(receipt["release"], protocol.release_digest(bundle))
