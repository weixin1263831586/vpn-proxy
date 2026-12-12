"""Exercise real Mihomo with two independently observable local egress paths.

Run only on disposable CI hosts: the profile uses the production local port.
The upstream double intentionally does not contact the Internet.
"""
import http.client
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from pathlib import Path
import socket
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from configuration import load_config, mihomo_profile_bytes

spec = importlib.util.spec_from_file_location("mihomo_client", ROOT / "client/mihomo-client.py")
client = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client)


class Origin(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"DIRECT")


class Upstream(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"PROXY")

    def do_CONNECT(self):
        type(self).hits += 1
        assert self.path in ("routing-probe.invalid:80", "www.google.com:80"), self.path
        self.send_response(200)
        self.end_headers()
        self.connection.settimeout(5)
        while True:
            line = self.rfile.readline(8192)
            if line in (b"\r\n", b"\n", b""):
                break
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nPROXY")
        self.wfile.flush()


def start(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def request(url):
    connection = http.client.HTTPConnection("127.0.0.1", 17890, timeout=6)
    try:
        connection.request("GET", url)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def main():
    # Do not accidentally test an already running proxy.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 17890))
    direct = start(Origin)
    upstream = start(Upstream)
    try:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            client.install_core(root)
            client.install_geodata(root)
            core = client.core_path(root)
            config = load_config()
            config.update(advertise_host="127.0.0.1", proxy_port=upstream.server_port,
                          routing_policy={"mode": "smart", "geodata": True,
                                          "proxy_domains": ["routing-probe.invalid"]})
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization

            key = Ed25519PrivateKey.generate()
            private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
            public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
            data = mihomo_profile_bytes(config)
            bundle = client.policy_protocol.sign(data, 1, private)
            client.atomic_write(root / "policy-public.pem", public)
            client.atomic_write(root / "policy.accepted.json", client.policy_protocol.canonical(bundle))
            with client.runtime_lock(root):
                assert client.recover_prepared(root, core) == 1
                process, revision = client.start_child(root, core)
                try:
                    assert revision == hashlib.sha256(data).hexdigest()
                    assert (root / "config.running.yaml").read_bytes() == data
                    observation = json.loads((root / "policy.last-start.json").read_bytes())
                    assert observation["version"] == "1" and observation["revision"] == revision
                    url = f"http://127.0.0.1:{direct.server_port}/direct"
                    assert request(url) == (200, b"DIRECT")
                    assert Origin.hits == 1 and Upstream.hits == 0
                    assert request("http://routing-probe.invalid/proxy") == (200, b"PROXY")
                    assert Upstream.hits == 1 and Origin.hits == 1
                    assert request("http://www.google.com/proxy") == (200, b"PROXY")
                    assert Upstream.hits == 2 and Origin.hits == 1
                    upstream.shutdown()
                    upstream.server_close()
                    assert request(url) == (200, b"DIRECT")
                    assert Origin.hits == 2
                    try:
                        status, body = request("http://routing-probe.invalid/proxy")
                    except (OSError, http.client.HTTPException):
                        pass
                    else:
                        assert status >= 400 and body != b"PROXY"
                finally:
                    client.stop_child(process)
                    assert process.poll() is not None
    finally:
        direct.shutdown()
        direct.server_close()
        upstream.server_close()
    print("Real Mihomo direct/proxy paths and upstream failure isolation passed")


if __name__ == "__main__":
    main()
