"""Authenticated client receipts in the existing installer service."""
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
from configuration import _policy_protocol

FRESH_SECONDS = 150
_PROTOCOL = _policy_protocol()


class ReceiptStore:
    def __init__(self, directory):
        self.directory = directory
        self.lock = threading.Lock()

    def read(self, client_id):
        path = self.directory / (client_id + ".json")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError("Invalid receipt state")
            data = handle.read(_PROTOCOL.RECEIPT_LIMIT + 1)
            if len(data) > _PROTOCOL.RECEIPT_LIMIT:
                raise ValueError("Receipt state too large")
            return json.loads(data)

    def accept(self, config, bundle, value, now):
        _PROTOCOL.receipt_fields(value)
        keys = _PROTOCOL.registered_identities(config)
        key = keys.get(value["client_id"])
        if key is None:
            raise PermissionError("Unregistered client")
        _PROTOCOL.verify_receipt(value, key)
        if (value["version"] != bundle["version"] or value["release"] != _PROTOCOL.release_digest(bundle)
                or abs(now - value["observed_at"]) > 120):
            raise ValueError("Receipt not current")
        with self.lock:
            previous = self.read(value["client_id"])
            if previous:
                _PROTOCOL.verify_receipt(previous, key)
                if value["sequence"] <= previous["sequence"]:
                    raise ValueError("Replayed receipt")
            with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as handle:
                temp = Path(handle.name)
                handle.write(_PROTOCOL.canonical(value))
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.replace(temp, self.directory / (value["client_id"] + ".json"))
                fd = os.open(self.directory, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                temp.unlink(missing_ok=True)

    def summary(self, config, bundle, now):
        keys = _PROTOCOL.registered_identities(config)
        fresh = 0
        release = _PROTOCOL.release_digest(bundle)
        for client_id, key in keys.items():
            try:
                value = self.read(client_id)
                if value is None:
                    continue
                _PROTOCOL.verify_receipt(value, key)
                if (value["version"] == bundle["version"] and value["release"] == release
                        and -120 <= now - value["observed_at"] <= FRESH_SECONDS):
                    fresh += 1
            except (OSError, ValueError, TypeError, KeyError):
                continue
        return {"registered": len(keys), "observed_current": fresh,
                "evidence": _PROTOCOL.RECEIPT_EVIDENCE}
