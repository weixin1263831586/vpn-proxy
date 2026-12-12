import base64
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from client import policy_protocol as protocol
from receipt_store import ReceiptStore


class ReceiptStoreTests(unittest.TestCase):
    def test_registration_replay_current_release_and_expiry(self):
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        client_id = protocol.identity_id(key.public_key())
        cfg = {"client_identities": {client_id: base64.b64encode(public).decode("ascii")}}
        bundle = protocol.sign(b"profile", 1, private)
        receipt = protocol.sign_receipt(bundle, private, 1, 100)
        with tempfile.TemporaryDirectory() as directory:
            store = ReceiptStore(Path(directory))
            with self.assertRaises(PermissionError):
                store.accept({}, bundle, receipt, 100)
            store.accept(cfg, bundle, receipt, 100)
            with self.assertRaises(ValueError):
                store.accept(cfg, bundle, receipt, 100)
            self.assertEqual(store.summary(cfg, bundle, 101)["observed_current"], 1)
            self.assertEqual(store.summary(cfg, bundle, 251)["observed_current"], 0)
            new = protocol.sign(b"new", 2, private)
            self.assertEqual(store.summary(cfg, new, 101)["observed_current"], 0)
            with self.assertRaises(ValueError):
                store.accept(cfg, new, receipt, 101)
