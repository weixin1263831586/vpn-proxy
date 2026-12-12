#!/usr/bin/env python3
"""Serve signed policy and authenticated receipts to selected client networks."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import logging
import json
import os
import time
from client import policy_protocol
from receipt_store import ReceiptStore
import threading
from configuration import client_allowed, load_config, signed_policy_bundle

class InstallerServer(ThreadingHTTPServer):
    """Bound concurrent connections, including clients that never send headers."""

    max_connections = 32
    connection_timeout = 10

    def __init__(self, *args, **kwargs):
        self.connection_slots = threading.BoundedSemaphore(self.max_connections)
        self.receipts = ReceiptStore(Path(os.environ.get("RK_VPN_RECEIPT_DIRECTORY", "/var/lib/rk-vpn-client-receipts")))
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(self.connection_timeout)
            super().process_request(request, client_address)
        except Exception:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connection_slots.release()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/policy/receipt":
            self.send_error(404)
            return
        try:
            config = load_config()
            if not config["installer_enabled"] or not client_allowed(self.client_address[0], config):
                self.send_error(403)
                return
            if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
                self.send_error(400)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= policy_protocol.RECEIPT_LIMIT:
                self.send_error(413)
                return
            data = self.rfile.read(length)
            if len(data) != length:
                self.send_error(400)
                return
            value = json.loads(data)
            if policy_protocol.canonical(value) != data:
                raise ValueError("Noncanonical receipt")
            bundle = signed_policy_bundle(config)
            if bundle is None:
                self.send_error(409)
                return
            self.server.receipts.accept(config, bundle, value, int(time.time()))
        except PermissionError:
            self.send_error(403)
            return
        except ValueError:
            self.send_error(409, "Invalid, stale or replayed receipt")
            return
        except (OSError, TypeError, KeyError, ImportError):
            logging.exception("Receipt processing unavailable")
            self.send_error(503)
            return
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        try:
            config = load_config()
            allowed = config["installer_enabled"] and client_allowed(self.client_address[0], config)
        except (OSError, ValueError, KeyError, TypeError):
            logging.exception("Cannot load installer access policy")
            self.send_error(503, "Installer configuration unavailable")
            return
        if not allowed:
            self.send_error(403)
            return
        if self.path == "/policy.json":
            try:
                bundle = signed_policy_bundle(config)
                if bundle is None:
                    self.send_error(404, "Signed policy not provisioned")
                    return
                data = policy_protocol.canonical(bundle)
            except (ValueError, TypeError, KeyError, ImportError):
                self.send_error(503, "Signed policy unavailable")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path in ("/install.sh", "/install.ps1", "/mihomo.json"):
            self.send_error(410, "Use a trusted local signed-policy client")
            return
        self.send_error(404)


if __name__ == "__main__":
    config = load_config()
    InstallerServer((config["listen_host"], config["installer_port"]), Handler).serve_forever()
