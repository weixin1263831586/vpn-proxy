#!/bin/bash
# Isolated namespace test; never touches the host firewall or production proxy.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Root required for disposable namespaces.' >&2; exit 1; }
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
srv="rk-bs-$$"
cli="rk-bc-$$"
server_pid=
cleanup() {
    [[ -z "$server_pid" ]] || kill "$server_pid" 2>/dev/null || true
    ip netns del "$srv" 2>/dev/null || true
    ip netns del "$cli" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
ip netns add "$srv"
ip netns add "$cli"
ip link add "bs$$" type veth peer name "bc$$"
ip link set "bs$$" netns "$srv"
ip link set "bc$$" netns "$cli"
ip -n "$srv" addr add 10.200.0.1/24 dev "bs$$"
for n in 2 3 4 5; do ip -n "$cli" addr add "10.200.0.$n/24" dev "bc$$"; done
ip -n "$srv" link set "bs$$" up
ip -n "$cli" link set "bc$$" up
ip -n "$srv" link set lo up
ip -n "$cli" link set lo up
python3 - > "$tmp/rules" <<'PY'
from configuration import bandwidth_rules
config = {"proxy_port": 7897, "vpn_download_mbps": 10, "vpn_upload_mbps": 10,
          "bandwidth_policy": {"reserve_percent": 20, "client_down_mbps": 8,
                               "client_up_mbps": 8, "max_connections": 3,
                               "clients": {"10.200.0.2": {"down": 2, "up": 2}}}}
print("table inet rk_vpn_proxy {")
print(bandwidth_rules(config))
print("}")
PY
ip netns exec "$srv" nft --check -f "$tmp/rules"
ip netns exec "$srv" nft -f "$tmp/rules"
ip netns exec "$srv" nft --stateless --json --numeric list table inet rk_vpn_proxy |
    python3 -I configuration.py --firewall-snapshot > "$tmp/before"
cat > "$tmp/probe.py" <<'PY'
import socket
import socketserver
import sys
import threading
import time

BLOCK = b"x" * 16384

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if self.request.recv(1) == b"u":
                received = 0
                deadline = time.monotonic() + 8
                while True:
                    data = self.request.recv(65536)
                    if not data:
                        break
                    if time.monotonic() <= deadline:
                        received += len(data)
                self.request.sendall(str(received).encode())
            else:
                while True:
                    self.request.sendall(BLOCK)
        except OSError:
            pass

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

if sys.argv[1] == "server":
    servers = [Server(("10.200.0.1", port), Handler) for port in (7897, 7898)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()
elif sys.argv[1] == "connections":
    sockets = []
    try:
        for _ in range(3):
            sockets.append(socket.create_connection(("10.200.0.1", 7897), timeout=2,
                                                    source_address=("10.200.0.5", 0)))
        try:
            extra = socket.create_connection(("10.200.0.1", 7897), timeout=2,
                                             source_address=("10.200.0.5", 0))
        except TimeoutError:
            pass
        else:
            extra.close()
            raise AssertionError("Fourth concurrent connection exceeded cap")
        with socket.create_connection(("10.200.0.1", 7897), timeout=2,
                                      source_address=("10.200.0.2", 0)):
            pass
        with socket.create_connection(("10.200.0.1", 7898), timeout=2,
                                      source_address=("10.200.0.5", 0)):
            pass
        print("PASS: three tracked connections allowed, fourth blocked, other IP/port unaffected")
    finally:
        for conn in sockets:
            conn.close()
else:
    port, direction = int(sys.argv[2]), sys.argv[3]
    addresses = ["10.200.0.2", "10.200.0.3", "10.200.0.4"]
    results = {}
    errors = []
    duration = 8
    barrier = threading.Barrier(len(addresses))
    def transfer(ip):
        try:
            with socket.create_connection(("10.200.0.1", port), timeout=3, source_address=(ip, 0)) as conn:
                conn.settimeout(.2)
                barrier.wait(timeout=5)
                start = time.monotonic()
                received = 0
                conn.sendall(b"u" if direction == "up" else b"d")
                if direction == "up":
                    # Use nonblocking writes; count only bytes actually received by the server.
                    conn.setblocking(False)
                    while time.monotonic() - start < duration:
                        try:
                            conn.send(BLOCK)
                        except BlockingIOError:
                            time.sleep(.005)
                    conn.shutdown(socket.SHUT_WR)
                    conn.settimeout(15)
                    chunks = []
                    while True:
                        data = conn.recv(1024)
                        if not data:
                            break
                        chunks.append(data)
                    received = int(b"".join(chunks))
                else:
                    while time.monotonic() - start < duration:
                        try:
                            data = conn.recv(65536)
                        except socket.timeout:
                            continue
                        if not data:
                            break
                        received += len(data)
                results[ip] = received * 8 / duration / 1e6
        except Exception as error:
            errors.append(str(error))
    threads = [threading.Thread(target=transfer, args=(ip,)) for ip in addresses]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(direction, port, results, errors, flush=True)
    assert not errors and len(results) == 3 and all(v > 0 for v in results.values()), results
    if port == 7897:
        # Token bucket and TCP retransmissions allow short bursts, not sustained overshoot.
        assert sum(results.values()) < 9.6, results
        assert results[addresses[0]] < 3.0, results
    else:
        assert sum(results.values()) > 12, results
PY
ip netns exec "$srv" python3 "$tmp/probe.py" server &
server_pid=$!
sleep 1
ip netns exec "$cli" python3 "$tmp/probe.py" connections
ip netns exec "$cli" python3 "$tmp/probe.py" client 7897 down
ip netns exec "$cli" python3 "$tmp/probe.py" client 7897 up
ip netns exec "$cli" python3 "$tmp/probe.py" client 7898 down
ip netns exec "$srv" nft --stateless --json --numeric list table inet rk_vpn_proxy |
    python3 -I configuration.py --firewall-snapshot > "$tmp/after"
diff -u "$tmp/before" "$tmp/after"
echo "PASS: scoped bidirectional policing, concurrent clients, unrelated port and policy integrity"
