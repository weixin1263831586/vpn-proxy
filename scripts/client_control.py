#!/usr/bin/env python3
"""Manage the installed proxy's client authorization and deny ACLs.

Only root can change the installed configuration. Arguments are always a single
client address (or, for the allowlist actions, one private network in CIDR
notation); no shell metacharacters, unit names or arbitrary commands are
accepted. Allowlist changes restart the firewall and the proxy because the
per-client policy routing is loaded when the firewall starts.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CONFIGFILE = Path("/etc/rk-vpn-proxy/config.json")
SQUIDFILE = Path("/etc/rk-vpn-proxy/squid.conf")
RUNTIMEFILE = Path("/etc/rk-vpn-proxy/runtime.env")
STATEFILE = Path("/etc/rk-vpn-proxy/disabled_clients.json")
DEPLOY_LOCK = Path("/run/lock/rk-vpn-proxy-deploy.lock")
# Scratch space for a Squid policy that has not been parsed yet; the deployed
# file is only replaced after the staged copy parses cleanly.
STAGING_ROOT = Path("/run")
SQUID = "/usr/sbin/squid"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "rk-vpn-proxy.service"
FIREWALL_SERVICE = "rk-vpn-proxy-firewall.service"
# Shared deployment modules installed next to the helper's build inputs.
LIBDIR = Path("/usr/local/lib/rk-vpn-proxy")
DEPLOYMENT = Path("/usr/local/libexec/rk-vpn-proxy-deployment")
BEGIN = "# rk-vpn-client-control BEGIN"
END = "# rk-vpn-client-control END"
DUMMY = "0.0.0.0/32"
MAX_CLIENTS = 256
# The firewall proves the effective route through these addresses; a client
# network covering one would return that probe via the main table and fail the
# check permanently, so configuration.py rejects them and this helper must too.
ROUTE_PROBES = (ipaddress.ip_address("8.8.8.8"),
                ipaddress.ip_address("2606:4700:4700::1111"))
PRIVATE_RANGES = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "fc00::/7", "::1/128"))


def ip_value(value: str) -> str:
    address = ipaddress.ip_address(value)
    if value != str(address) or address.is_loopback or address.is_unspecified:
        raise ValueError("An exact non-loopback client IP is required")
    return str(address)


def network_value(value: str, config: dict | None = None) -> str:
    """Normalize one authorized client network to a CIDR string.

    An exact address becomes ``<ip>/32`` (or ``/128``). Ranges are accepted so
    an administrator can authorize a subnet, but never a default route, a
    loopback/unspecified range, a route-probe address, or a public range unless
    the deployment explicitly opted into public clients.
    """
    text = str(value or "").strip()
    if not text:
        raise ValueError("A client IP or network is required")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as error:
            raise ValueError("Invalid client IP or network") from error
    else:
        network = ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
    if network.prefixlen == 0:
        raise ValueError("Unrestricted client networks are forbidden")
    if network.is_loopback or network.is_unspecified:
        raise ValueError("Loopback and unspecified networks are forbidden")
    for probe in ROUTE_PROBES:
        if probe.version == network.version and probe in network:
            raise ValueError("The route-probe address cannot be authorized")
    if not (config or {}).get("allow_public_clients", False) and not any(
            network.version == private.version and network.subnet_of(private)
            for private in PRIVATE_RANGES):
        raise ValueError("Public client networks require allow_public_clients=true")
    return str(network)


def allowed(ip: str, config: dict) -> bool:
    address = ipaddress.ip_address(ip)
    networks = config.get("allowed_clients")
    if not isinstance(networks, list):
        return False
    return any(address in ipaddress.ip_network(net, strict=False)
               for net in networks)


def read_disabled(path: Path | None = None) -> set[str]:
    # Resolve the installed path at call time; also permits an isolated
    # temporary directory in regression tests and future relocations.
    path = path if path is not None else STATEFILE
    if not path.exists():
        return set()
    if path.is_symlink() or path.stat().st_size > 32768:
        raise ValueError("Invalid disabled-client state file")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(payload, dict) or payload.get("version") != 1
            or not isinstance(payload.get("disabled_clients"), list)):
        raise ValueError("Invalid disabled-client state format")
    entries = payload["disabled_clients"]
    if len(entries) > MAX_CLIENTS or len(set(map(str, entries))) != len(entries):
        raise ValueError("Invalid disabled-client state size or duplicates")
    if not all(isinstance(ip, str) for ip in entries):
        raise ValueError("Disabled-client entries must be IP addresses")
    result = {ip_value(ip) for ip in entries}
    return result


def make_acl(config_text: str, disabled: set[str]) -> str:
    if len(disabled) > MAX_CLIENTS:
        raise ValueError("Too many disabled client addresses")
    if config_text.count(BEGIN) != 1 or config_text.count(END) != 1:
        raise ValueError("Installed Squid config lacks a unique managed ACL block")
    pattern = re.compile(re.escape(BEGIN) + r"\n[\s\S]*?\n" + re.escape(END))
    addresses = sorted(disabled, key=lambda ip: (ipaddress.ip_address(ip).version,
                                                  int(ipaddress.ip_address(ip))))
    rule = "acl disabled_clients src " + " ".join([DUMMY, *addresses])
    next_text, replacements = pattern.subn(BEGIN + "\n" + rule + "\n" + END,
                                            config_text)
    if replacements != 1 or "http_access deny disabled_clients" not in next_text:
        raise ValueError("Missing deny-before-allow Squid ACL rule")
    return next_text


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    if path.is_symlink():
        raise ValueError("Refusing to replace a symlink")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8",
                                         dir=path.parent, prefix=".rk-client-",
                                         delete=False) as handle:
            temporary = Path(handle.name)
            os.fchmod(handle.fileno(), mode)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def run(*argv: str) -> None:
    subprocess.run(argv, check=True, capture_output=True, text=True, timeout=20)


def validate_and_reload() -> None:
    run(SQUID, "-n", "rkvpnproxy", "-k", "parse", "-f", str(SQUIDFILE))
    # When the proxy is stopped, keep the policy on disk for its next start.
    result = subprocess.run([SYSTEMCTL, "is-active", "--quiet", SERVICE],
                            capture_output=True, check=False, timeout=4)
    if result.returncode == 0:
        run(SYSTEMCTL, "reload", SERVICE)


def set_access(action: str, client: str) -> dict:
    if action not in {"enable", "disable"}:
        raise ValueError("Unsupported client access action")
    client = ip_value(client)
    if not CONFIGFILE.is_file() or not SQUIDFILE.is_file():
        raise ValueError("vpn-proxy must be installed before client control")
    with DEPLOY_LOCK.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Read the deployed allowlist only after taking the same lock used by
        # install.sh, so a concurrent redeploy cannot replace our policy.
        config = json.loads(CONFIGFILE.read_text(encoding="utf-8"))
        if not isinstance(config, dict) or not allowed(client, config):
            raise ValueError("Client does not belong to an authorized network")
        old = read_disabled()
        updated = set(old)
        if action == "disable":
            updated.add(client)
        else:
            updated.discard(client)
        if len(updated) > MAX_CLIENTS:
            raise ValueError("Too many disabled client addresses")
        current = SQUIDFILE.read_text(encoding="utf-8")
        target = make_acl(current, updated)
        if updated == old and target == current:
            return {"action": action, "client": client,
                    "disabled": client in updated, "changed": False}

        atomic_write(SQUIDFILE, target)
        try:
            validate_and_reload()
            atomic_write(STATEFILE, json.dumps({
                "version": 1, "disabled_clients": sorted(updated)
            }, ensure_ascii=True, indent=2) + "\n", mode=0o644)
        except Exception:
            atomic_write(SQUIDFILE, current)
            try:
                validate_and_reload()
            except Exception:
                # Fail clearly: never report a successful client toggle.
                print("WARNING: Squid rollback reload also failed", file=sys.stderr)
            raise
        return {"action": action, "client": client,
                "disabled": client in updated, "changed": True}


def sync_from_state() -> None:
    if not SQUIDFILE.is_file():
        raise ValueError("Missing installed squid.conf")
    current = SQUIDFILE.read_text(encoding="utf-8")
    updated = make_acl(current, read_disabled())
    if updated != current:
        atomic_write(SQUIDFILE, updated)


def load_renderer():
    """Import the deployed build renderer so one module owns the artifact layout.

    ``install.sh`` installs build-installer.py and its templates next to
    configuration.py. Importing the deployed copy keeps squid.conf/runtime.env
    rendering identical to a full deployment; re-deriving the templates here
    would let the two drift.
    """
    renderer = LIBDIR / "build-installer.py"
    if not renderer.is_file():
        raise ValueError("Deployed renderer missing; reinstall vpn-proxy")
    sys.path.insert(0, str(LIBDIR))
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("rk_vpn_build_installer", renderer)
        if spec is None or spec.loader is None:
            raise ValueError("Deployed renderer is unusable; reinstall vpn-proxy")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        with contextlib.suppress(ValueError):
            sys.path.remove(str(LIBDIR))


def restart_proxy_stack() -> None:
    """Restart the firewall, then the proxy, and require both to be running.

    Per-client policy routing is cached by the firewall's watch loop, so an
    allowlist change only takes effect after this restart (install.sh uses the
    same order). rk-vpn-proxy.service is bound to the firewall unit and is
    stopped by BindsTo while the firewall restarts, hence the second restart.
    """
    run(SYSTEMCTL, "restart", FIREWALL_SERVICE)
    run(SYSTEMCTL, "restart", SERVICE)
    for unit in (FIREWALL_SERVICE, SERVICE):
        result = subprocess.run([SYSTEMCTL, "is-active", "--quiet", unit],
                                capture_output=True, check=False, timeout=4)
        if result.returncode != 0:
            raise RuntimeError(f"{unit} did not reach the active state")


def sync_ufw(config_path: Path) -> None:
    if not DEPLOYMENT.is_file():
        raise ValueError("Deployed ufw synchronization helper missing")
    subprocess.run([sys.executable, "-B", str(DEPLOYMENT), "ufw-sync", str(config_path)],
                   check=True, capture_output=True, text=True, timeout=60)


def set_allow(action: str, client: str) -> dict:
    """Add or remove one authorized client network.

    Rewrites the deployed configuration in place, then re-renders squid.conf and
    runtime.env from it so the proxy, the firewall and the installer downloader
    agree. The managed deny block is re-applied afterwards because rendering
    restores the template's dummy entry. Every mutated file is snapshotted and
    restored if any later step fails.
    """
    if action not in {"allow-add", "allow-remove"}:
        raise ValueError("Unsupported allowlist action")
    if not CONFIGFILE.is_file() or not SQUIDFILE.is_file() or not RUNTIMEFILE.is_file():
        raise ValueError("vpn-proxy must be installed before editing its allowlist")
    config_text = CONFIGFILE.read_text(encoding="utf-8")
    config = json.loads(config_text)
    if not isinstance(config, dict):
        raise ValueError("Installed configuration is not an object")
    network = network_value(client, config)
    networks = config.get("allowed_clients")
    if not isinstance(networks, list):
        raise ValueError("Installed configuration has no allowed_clients list")
    current_networks = [str(value) for value in networks]
    if action == "allow-add":
        if network in current_networks:
            raise ValueError("Client network is already authorized")
        updated_networks = [*current_networks, network]
    else:
        if network not in current_networks:
            raise ValueError("Client network is not authorized")
        updated_networks = [value for value in current_networks if value != network]
    if len(updated_networks) > MAX_CLIENTS:
        raise ValueError("Too many authorized client networks")
    if not updated_networks:
        raise ValueError("At least one authorized client network must remain")

    with DEPLOY_LOCK.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Re-read under the deployment lock: a concurrent install.sh must not
        # be overwritten with a configuration derived from a stale snapshot.
        config_text = CONFIGFILE.read_text(encoding="utf-8")
        config = json.loads(config_text)
        if not isinstance(config, dict):
            raise ValueError("Installed configuration is not an object")
        if [str(value) for value in config.get("allowed_clients") or []] != current_networks:
            raise ValueError("Allowlist changed concurrently; retry the operation")
        config["allowed_clients"] = updated_networks

        original = {path: path.read_text(encoding="utf-8")
                    for path in (CONFIGFILE, SQUIDFILE, RUNTIMEFILE)}
        renderer = load_renderer()
        rendered = renderer.render(config)
        target_squid = make_acl(rendered["squid.conf"], read_disabled())
        # Parse the new Squid policy from a scratch file before touching the
        # deployed one, so a rejected configuration leaves the proxy untouched.
        staging = Path(tempfile.mkdtemp(prefix="rk-allow-", dir=str(STAGING_ROOT)))
        try:
            staged_squid = staging / "squid.conf"
            staged_squid.write_text(target_squid, encoding="utf-8")
            run(SQUID, "-n", "rkvpnproxy", "-k", "parse", "-f", str(staged_squid))
        finally:
            for path in staging.glob("*"):
                path.unlink(missing_ok=True)
            staging.rmdir()

        atomic_write(CONFIGFILE, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
        atomic_write(SQUIDFILE, target_squid)
        atomic_write(RUNTIMEFILE, rendered["runtime.env"])
        try:
            sync_ufw(CONFIGFILE)
            restart_proxy_stack()
        except Exception:
            for path, text in original.items():
                atomic_write(path, text)
            try:
                sync_ufw(CONFIGFILE)
                restart_proxy_stack()
            except Exception:
                print("WARNING: allowlist rollback did not fully recover", file=sys.stderr)
            raise
        return {"action": action, "client": network,
                "allowed_clients": updated_networks, "changed": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",
                        choices=("disable", "enable", "sync", "allow-add", "allow-remove"))
    parser.add_argument("client", nargs="?")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Root privileges are required")
    if args.action == "sync":
        if args.client is not None:
            parser.error("sync does not accept a client address")
        sync_from_state()
    else:
        if args.client is None:
            parser.error("Client IP is required")
        if args.action in {"allow-add", "allow-remove"}:
            result = set_allow(args.action, args.client)
        else:
            result = set_access(args.action, args.client)
        print(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        # Do not expose privileged command stderr to a remote web caller.
        print(f"Client control failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1)
