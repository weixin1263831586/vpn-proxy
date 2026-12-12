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
POLICY_KEY = Path("/var/lib/rk-vpn-proxy-deploy/policy-signing.pem")
POLICY_COUNTER = Path("/var/lib/rk-vpn-proxy-deploy/policy-version")
SQUIDFILE = Path("/etc/rk-vpn-proxy/squid.conf")
RUNTIMEFILE = Path("/etc/rk-vpn-proxy/runtime.env")
STATEFILE = Path("/etc/rk-vpn-proxy/disabled_clients.json")
DEPLOY_LOCK = Path("/run/lock/rk-vpn-proxy-deploy.lock")
# Scratch space for a Squid policy that has not been parsed yet; the deployed
# file is only replaced after the staged copy parses cleanly.
STAGING_ROOT = Path("/tmp")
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
# Journal lines keep one bounded tail of a failed command's own output.
OUTPUT_LIMIT = 400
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


def failure(error: BaseException) -> str:
    """One-line journal form of a failed step: class, status and command output.

    ``subprocess.run(check=True)`` keeps the captured output on the exception, so
    a rejected ufw rule or a Squid parse error reaches the journal instead of a
    bare exit status. Other exceptions stay class-only: their messages can carry
    policy and host detail that the journal does not need.
    """
    text = (f"{type(error).__name__} exit={getattr(error, 'returncode', '-')} "
            f"errno={getattr(error, 'errno', '-')}")
    if not isinstance(error, subprocess.SubprocessError):
        return text
    for name in ("stderr", "output", "stdout"):
        value = getattr(error, name, None)
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if value and str(value).strip():
            return f"{text} detail={' '.join(str(value).split())[-OUTPUT_LIMIT:]}"
    return text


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
            except Exception as error:
                # Fail clearly: never report a successful client toggle.
                print(f"WARNING: Squid rollback reload also failed: {failure(error)}",
                      file=sys.stderr)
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


def stack_running() -> bool:
    """True when both units are active; the proxy is bound to the firewall unit."""
    return all(subprocess.run([SYSTEMCTL, "is-active", "--quiet", unit],
                              capture_output=True, check=False, timeout=4).returncode == 0
               for unit in (FIREWALL_SERVICE, SERVICE))


def start_proxy_stack() -> bool:
    """Start the firewall and then the proxy; True when both are active.

    A restart that failed partway leaves the proxy stopped, because BindsTo stops
    it with the firewall unit. This brings service back from the files on disk
    without changing the policy they describe.
    """
    subprocess.run([SYSTEMCTL, "start", FIREWALL_SERVICE], check=False,
                   capture_output=True, text=True, timeout=60)
    subprocess.run([SYSTEMCTL, "start", SERVICE], check=False,
                   capture_output=True, text=True, timeout=60)
    return stack_running()


def sync_ufw(config_path: Path) -> None:
    if not DEPLOYMENT.is_file():
        raise ValueError("Deployed ufw synchronization helper missing")
    subprocess.run([sys.executable, "-B", str(DEPLOYMENT), "ufw-sync", str(config_path)],
                   check=True, capture_output=True, text=True, timeout=60)


def activate_allowlist() -> None:
    """Make the deployed allowlist effective in ufw, the firewall and the proxy."""
    sync_ufw(CONFIGFILE)
    restart_proxy_stack()


def rollback(original: dict, activate, running: bool, label: str) -> bool:
    """Undo a failed deployment step; True when the previous policy is serving.

    ``activate`` re-applies the restored files. Everything after restoring the
    snapshots is best effort: the snapshots are the policy that was already
    running, so a failed ufw synchronization must not leave clients without a
    proxy. False is returned only when that policy cannot be served -- a snapshot
    that does not verify (an unverified allowlist is never served) or a stack that
    refuses to come back up at the requested state.
    """
    intact = True
    for path, text in original.items():
        try:
            atomic_write(path, text)
            if path.read_text(encoding="utf-8") != text:
                raise RuntimeError(f"{path.name} does not hold the restored content")
        except Exception as error:
            intact = False
            print(f"{label} rollback could not restore {path.name}: {failure(error)}",
                  file=sys.stderr)
    try:
        activate()
    except Exception as error:
        print(f"{label} rollback activate step failed: {failure(error)}", file=sys.stderr)
    if not intact:
        return False
    if stack_running() == running:
        return True
    return start_proxy_stack() if running else False


@contextlib.contextmanager
def allow_stage(stage):
    """Record the failing stage and the command output behind it in the journal."""
    try:
        yield
    except Exception as error:
        print(f"Allowlist stage={stage} failed: {failure(error)}", file=sys.stderr)
        raise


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
        policy = config.get("bandwidth_policy")
        if policy:
            policy["clients"] = {ip: limit for ip, limit in policy.get("clients", {}).items()
                                 if allowed(ip, config)}

        original = {path: path.read_text(encoding="utf-8")
                    for path in (CONFIGFILE, SQUIDFILE, RUNTIMEFILE)}
        with allow_stage("render"):
            renderer = load_renderer()
            rendered = renderer.render_controller(config)
            target_squid = make_acl(rendered["squid.conf"], read_disabled())
        # Parse the new Squid policy from a scratch file before touching the
        # deployed one, so a rejected configuration leaves the proxy untouched.
        staging = Path(tempfile.mkdtemp(prefix="rk-allow-", dir=str(STAGING_ROOT)))
        try:
            staged_squid = staging / "squid.conf"
            staged_squid.write_text(target_squid, encoding="utf-8")
            with allow_stage("squid-parse"):
                run(SQUID, "-n", "rkvpnproxy", "-k", "parse", "-f", str(staged_squid))
        finally:
            for path in staging.glob("*"):
                path.unlink(missing_ok=True)
            staging.rmdir()

        try:
            with allow_stage("persist"):
                atomic_write(CONFIGFILE, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
                atomic_write(SQUIDFILE, target_squid)
                atomic_write(RUNTIMEFILE, rendered["runtime.env"])
            with allow_stage("ufw-sync"):
                sync_ufw(CONFIGFILE)
            with allow_stage("restart"):
                restart_proxy_stack()
        except Exception:
            if not rollback(original, activate_allowlist, True, "Allowlist"):
                subprocess.run([SYSTEMCTL, "stop", SERVICE], check=False, timeout=20)
                print("WARNING: allowlist rollback failed; proxy stopped", file=sys.stderr)
            raise
        return {"action": action, "client": network,
                "allowed_clients": updated_networks, "changed": True}


def set_bandwidth(action: str, values: list[str]) -> dict:
    with DEPLOY_LOCK.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config = json.loads(CONFIGFILE.read_text(encoding="utf-8"))
        renderer = load_renderer()
        from configuration import bandwidth_policy
        policy = dict(config.get("bandwidth_policy") or {})
        if action == "bandwidth-set" and len(values) == 6:
            down, up, reserve, client_down, client_up, connections = map(int, values)
            config.update(vpn_download_mbps=down, vpn_upload_mbps=up)
            policy.update(reserve_percent=reserve, client_down_mbps=client_down,
                          client_up_mbps=client_up, max_connections=connections)
        elif action == "client-limit" and len(values) == 3 and policy:
            ip = ip_value(values[0])
            if not allowed(ip, config):
                raise ValueError("Client is not authorized")
            down, up = map(int, values[1:])
            clients = dict(policy.get("clients", {}))
            if down == up == 0:
                clients.pop(ip, None)
            else:
                clients[ip] = {"down": down, "up": up}
            policy["clients"] = clients
        else:
            raise ValueError("Invalid bandwidth action")
        config["bandwidth_policy"] = bandwidth_policy({**config, "bandwidth_policy": policy})
        original = {path: path.read_text(encoding="utf-8") for path in (CONFIGFILE, RUNTIMEFILE)}
        rendered = renderer.render_controller(config)
        # Check the entire firewall policy before replacing a running policy.
        with tempfile.TemporaryDirectory(prefix="rk-bandwidth-", dir=STAGING_ROOT) as temporary:
            staged = Path(temporary) / "runtime.env"
            staged.write_text(rendered["runtime.env"], encoding="utf-8")
            subprocess.run(["/usr/local/libexec/rk-vpn-proxy-firewall", "--validate"],
                           env={**os.environ, "RK_VPN_RUNTIME": str(staged)}, check=True,
                           capture_output=True, text=True, timeout=30)
        running = subprocess.run([SYSTEMCTL, "is-active", "--quiet", SERVICE],
                                 check=False, timeout=4).returncode == 0
        def apply():
            run(SYSTEMCTL, "restart", FIREWALL_SERVICE)
            if running:
                run(SYSTEMCTL, "start", SERVICE)
            else:
                run(SYSTEMCTL, "stop", SERVICE)
            run(SYSTEMCTL, "is-active", "--quiet", FIREWALL_SERVICE)
            if running:
                run(SYSTEMCTL, "is-active", "--quiet", SERVICE)
        try:
            atomic_write(CONFIGFILE, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
            atomic_write(RUNTIMEFILE, rendered["runtime.env"])
            apply()
        except Exception:
            if not rollback(original, apply, running, "Bandwidth"):
                subprocess.run([SYSTEMCTL, "stop", SERVICE], check=False, timeout=20)
                print("WARNING: bandwidth rollback failed; proxy stopped", file=sys.stderr)
            raise
        return {"action": action, "client": " ".join(values), "policy": config["bandwidth_policy"],
                "download_capacity_mbps": config["vpn_download_mbps"],
                "upload_capacity_mbps": config["vpn_upload_mbps"]}


def set_routing(value, action="routing-set"):
    """Publish new client policy atomically; do not restart the proxy/firewall."""
    with DEPLOY_LOCK.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        load_renderer()
        from configuration import load_config, routing_policy, mihomo_profile_bytes
        import hashlib
        config = load_config(CONFIGFILE)
        policy = routing_policy(config)
        if policy is None:
            raise ValueError("Routing policy not deployed")
        if action == "routing-set":
            policy = {**policy, "mode": value}
        elif action in ("routing-domain-add", "routing-domain-remove"):
            from configuration import _domain
            domain = _domain(value)
            if "." not in domain:
                raise ValueError("A fully qualified domain suffix is required")
            domains = policy["proxy_domains"]
            if action == "routing-domain-add":
                domains = list(dict.fromkeys([*domains, domain]))
            else:
                domains = [entry for entry in domains if entry != domain]
            policy = {**policy, "proxy_domains": domains}
        else:
            raise ValueError("Unsupported routing mutation")
        config["routing_policy"] = policy
        digest = hashlib.sha256(mihomo_profile_bytes(config)).hexdigest()
        root_public_path = POLICY_KEY.with_name("policy-root-public.pem")
        cert_path = POLICY_KEY.with_name("policy-delegation.json")
        release_path = POLICY_KEY.with_name("policy-release.pem")
        if any(path.exists() or path.is_symlink() for path in (POLICY_KEY, root_public_path, cert_path, release_path)):
            from configuration import sign_routing_policy, _policy_protocol
            import stat
            from cryptography.hazmat.primitives import serialization

            def trusted_key(path, private=False):
                meta = path.lstat()
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                        or meta.st_mode & (0o077 if private else 0o022)):
                    raise ValueError("Policy key files must be root-owned protected regular files")
                return path.read_bytes()

            old = config.get("signed_routing_policy") or {}
            counter = int(POLICY_COUNTER.read_text()) if POLICY_COUNTER.exists() else 0
            version = max(counter, old.get("version", 0)) + 1
            protocol = _policy_protocol()
            cert = None
            if cert_path.exists() or release_path.exists():
                cert = json.loads(trusted_key(cert_path))
                signing_key = trusted_key(release_path, private=True)
                if root_public_path.exists():
                    root_public = trusted_key(root_public_path)
                else:
                    # Compatibility with the first release: migrate to an offline root.
                    root_public = protocol.private_key(trusted_key(POLICY_KEY, private=True)).public_key().public_bytes(
                        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            else:
                signing_key = trusted_key(POLICY_KEY, private=True)
                root_public = protocol.private_key(signing_key).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                if root_public_path.exists() and protocol.identity_id(protocol.public_key(trusted_key(root_public_path))) != protocol.identity_id(protocol.public_key(root_public)):
                    raise ValueError("Root public key mismatch")
            bundle = sign_routing_policy(config, version, signing_key, cert)
            protocol.verify(bundle, root_public, old or None)
            # Reserve monotonically before publishing; a failed write may skip a version.
            atomic_write(POLICY_COUNTER, str(version) + "\n", mode=0o600)
            history = config.get("routing_history", [])
            if not isinstance(history, list):
                raise ValueError("Invalid routing history")
            config["routing_history"] = (history + [{"version": str(version), "revision": digest}])[-32:]
            config["signed_routing_policy"] = bundle
        elif POLICY_COUNTER.exists() or config.get("signed_routing_policy") is not None:
            raise ValueError("Previously signed policy requires the signing key")
        atomic_write(CONFIGFILE, json.dumps(config, ensure_ascii=False, indent=2) + "\n")
        return {"action": action, "client": value,
                "policy": routing_policy(config), "revision": digest}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",
                        choices=("disable", "enable", "sync", "allow-add", "allow-remove", "bandwidth-set", "client-limit", "routing-set", "routing-get", "routing-domain-add", "routing-domain-remove"))
    parser.add_argument("client", nargs="?")
    parser.add_argument("values", nargs="*")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Root privileges are required")
    if args.action == "routing-get":
        if args.client is not None or args.values:
            parser.error("Routing read takes no arguments")
        with DEPLOY_LOCK.open("a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            load_renderer()
            from configuration import load_config, routing_policy, mihomo_profile_bytes, signed_policy_bundle
            import hashlib
            config = load_config(CONFIGFILE)
            policy = routing_policy(config)
            if policy is None:
                raise ValueError("Routing policy not deployed")
            try:
                bundle = signed_policy_bundle(config)
            except (ValueError, TypeError, KeyError):
                bundle = None
            evidence = None
            if bundle:
                import time
                import importlib.util
                spec = importlib.util.spec_from_file_location("rk_vpn_receipt_store", LIBDIR / "receipt_store.py")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                evidence = module.ReceiptStore(Path("/var/lib/rk-vpn-client-receipts")).summary(config, bundle, int(time.time()))
            print(json.dumps({"action": "routing-get", "client": None, "policy": policy,
                              "revision": hashlib.sha256(mihomo_profile_bytes(config)).hexdigest(),
                              "policy_version": str(bundle["version"]) if bundle else None,
                              "history": config.get("routing_history", []) if bundle else [],
                              "receipt_summary": evidence}))
        return 0
    if args.action in ("routing-set", "routing-domain-add", "routing-domain-remove"):
        if args.values or args.client is None:
            parser.error("Exactly one routing argument is required")
        print(json.dumps(set_routing(args.client, args.action), ensure_ascii=True))
        return 0
    if args.action in ("bandwidth-set", "client-limit"):
        print(json.dumps(set_bandwidth(args.action, [args.client, *args.values]), ensure_ascii=True))
        return 0
    if args.values:
        parser.error("Unexpected arguments")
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
        # The JSON reply on stdout never carries privileged output; the local
        # journal records the cause, including a failed command's own output.
        print(f"Client control failed: {failure(exc)}", file=sys.stderr)
        raise SystemExit(1)
