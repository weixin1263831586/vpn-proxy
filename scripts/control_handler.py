#!/usr/bin/python3
"""Fixed local control protocol. No shell evaluation or sudo."""
import fcntl
import ipaddress
import json
import os
import re
from pathlib import Path
import signal
import stat
import subprocess
import sys

HELPER = Path("/usr/local/libexec/rk-vpn-proxy-client-control")
CONFIG = Path("/etc/rk-vpn-proxy")
LOCK = Path("/run/lock/rk-vpn-proxy-deploy.lock")
SYSTEMCTL = "/usr/bin/systemctl"
CLIENT_ACTIONS = ("enable", "disable", "allow-add", "allow-remove")
POLICY_ACTIONS = ("bandwidth-set", "client-limit", "routing-set", "routing-get",
                  "routing-domain-add", "routing-domain-remove")
# Bounded tail of a failed command's own output, one journal line.
OUTPUT_LIMIT = 400


def trusted(path):
    try:
        meta = path.lstat()
        return stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022
    except OSError:
        return False


def capabilities():
    actions = ["start", "stop"] if trusted(LOCK) and os.access(LOCK, os.W_OK) else []
    if not actions:
        return {"version": 2, "actions": actions}
    if (trusted(HELPER) and os.access(HELPER, os.X_OK)
            and os.access(CONFIG, os.W_OK) and os.access(LOCK, os.W_OK)
            and all(trusted(CONFIG / name) for name in ("config.json", "squid.conf"))):
        actions.extend(CLIENT_ACTIONS[:2])
        if (trusted(CONFIG / "runtime.env")
                and trusted(Path("/usr/local/lib/rk-vpn-proxy/build-installer.py"))
                and trusted(Path("/usr/local/libexec/rk-vpn-proxy-deployment"))
                and (not Path("/etc/ufw").exists() or os.access("/etc/ufw", os.W_OK))):
            actions.extend(CLIENT_ACTIONS[2:])
        if trusted(CONFIG / "runtime.env") and trusted(Path("/usr/local/lib/rk-vpn-proxy/build-installer.py")):
            actions.extend(POLICY_ACTIONS)
    return {"version": 2, "actions": actions}


def parse_request(raw):
    domain_action = raw.startswith((b"routing-domain-add ", b"routing-domain-remove "))
    if len(raw) > (280 if domain_action else 128) or not raw.endswith(b"\n"):
        raise ValueError("Invalid control frame")
    words = raw[:-1].decode("ascii").split(" ")
    if len(words) == 1 and words[0] in ("start", "stop", "capabilities", "routing-get"):
        return words[0], None
    if len(words) == 2 and words[0] == "routing-set":
        if words[1] not in ("smart", "global", "specified", "direct"):
            raise ValueError("Invalid routing mode")
        return words[0], words[1]
    if len(words) == 2 and words[0] in ("routing-domain-add", "routing-domain-remove"):
        domain = words[1]
        if len(domain) > 253 or "." not in domain or not re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+", domain):
            raise ValueError("Invalid domain suffix")
        return words[0], domain.lower()
    if words[0] == "bandwidth-set" and len(words) == 7:
        if not all(word.isascii() and word.isdecimal() and len(word) <= 7 for word in words[1:]):
            raise ValueError("Invalid bandwidth parameters")
        return words[0], " ".join(words[1:])
    if words[0] == "client-limit" and len(words) == 4:
        ip = ipaddress.ip_address(words[1])
        if str(ip) != words[1] or ip.is_loopback or ip.is_unspecified or "%" in words[1]:
            raise ValueError("Invalid client")
        if not all(word.isascii() and word.isdecimal() and len(word) <= 7 for word in words[2:]):
            raise ValueError("Invalid client ceiling")
        return words[0], " ".join(words[1:])
    if len(words) != 2 or words[0] not in CLIENT_ACTIONS:
        raise ValueError("Invalid control action")
    action, client = words
    if action in ("enable", "disable"):
        value = ipaddress.ip_address(client)
    else:
        value = ipaddress.ip_network(client, strict=True)
        if not value.prefixlen:
            raise ValueError("Default route forbidden")
    if str(value) != client or value.is_loopback or value.is_unspecified or "%" in client:
        raise ValueError("Invalid client")
    return action, client


def execute(action, client):
    if action == "capabilities":
        return capabilities()
    if action not in capabilities()["actions"]:
        raise RuntimeError("Proxy control unavailable")
    if action in ("start", "stop"):
        with LOCK.open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if action == "start":
                subprocess.run([SYSTEMCTL, "start", "rk-vpn-proxy-firewall.service"],
                               check=True, timeout=60, stdout=subprocess.DEVNULL)
            subprocess.run([SYSTEMCTL, action, "rk-vpn-proxy.service"], check=True,
                           timeout=60, stdout=subprocess.DEVNULL)
        return None
    # The existing helper owns validation, locking, transaction and rollback.
    args = [] if action == "routing-get" else client.split(" ") if action in POLICY_ACTIONS else [client]
    result = subprocess.run([str(HELPER), action, *args], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    payload = json.loads(result.stdout)
    if (not isinstance(payload, dict) or payload.get("action") != action
            or payload.get("client") != client):
        raise RuntimeError("Helper response mismatch")
    return payload


def output_of(error):
    """Captured output of a failed privileged command, or "".

    The helper's stderr is piped into this process, so without this the journal
    would record only an exit status and lose the reason a ufw rule or a Squid
    policy was rejected. The reply on stdout stays the fixed envelope.
    """
    if not isinstance(error, subprocess.SubprocessError):
        return ""
    for name in ("stderr", "output", "stdout"):
        value = getattr(error, name, None)
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if value and str(value).strip():
            return " ".join(str(value).split())[-OUTPUT_LIMIT:]
    return ""


def journal_line(action, error):
    """One journal line per failed request: class, exit status and command output."""
    output = output_of(error)
    return (f"Control {action} failed: {type(error).__name__} "
            f"exit={getattr(error, 'returncode', '-')}"
            + (f" detail={output}" if output else ""))


def read_timeout(*_args):
    raise TimeoutError("Control request deadline")


def main():
    if os.geteuid() != 0:
        return 1
    action = "invalid"
    try:
        signal.signal(signal.SIGALRM, read_timeout)
        signal.alarm(3)
        try:
            raw = sys.stdin.buffer.readline(281)
        finally:
            signal.alarm(0)
        action, client = parse_request(raw)
        result = execute(action, client)
        print("OK" if result is None else json.dumps(result, ensure_ascii=True), flush=True)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(journal_line(action, error), file=sys.stderr)
        # Fixed error envelope: distinguish a handler failure from a broken
        # transport. The journal keeps the cause; the caller never receives raw
        # helper stderr, host paths or exception text.
        code = ("invalid_request" if action == "invalid" else
                "busy" if isinstance(error, BlockingIOError) else
                "helper_failed" if isinstance(error, subprocess.CalledProcessError) else
                "operation_failed")
        try:
            print(json.dumps({"ok": False, "action": action, "error_code": code}), flush=True)
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
