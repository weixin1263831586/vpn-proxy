#!/usr/bin/env python3
"""Unprivileged signed-policy Mihomo client.

Obtain the complete runtime and pinned root public key through a trusted channel.
No system route changes or privileged commands are performed.
"""
import argparse
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import signal
import shutil
import socket
import time
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request
import zipfile

# The protocol module is shipped with this trusted client, not downloaded as policy.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy_protocol

VERSION = "v1.19.34"
ASSETS = {
    ("Linux", "x86_64"): ("mihomo-linux-amd64-v1-v1.19.34.gz", "0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c"),
    ("Linux", "aarch64"): ("mihomo-linux-arm64-v1.19.34.gz", "daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f"),
    ("Windows", "amd64"): ("mihomo-windows-amd64-v1-v1.19.34.zip", "703e325bfeee582f874b06d054eaae55ab7c194645d1835411685aafa85da5ea"),
    ("Windows", "arm64"): ("mihomo-windows-arm64-v1.19.34.zip", "076cb04a21377675bcf009b8d1dd83006ce2464aa537e37bce1faf6d3504f554"),
}
BASE = "https://github.com/MetaCubeX/mihomo/releases/download/" + VERSION + "/"
GEO_REVISION = "9c863de0decbc42a03b2e75fcb69b7cedb24487b"
GEO_ASSETS = {
    "geoip.dat": "ac3e7bb90566c300e97c7f24028636391726958ee0d566410d7db27310517f68",
    "geosite.dat": "b4a0b15a3f66de28a7f8f6c7bc58e2009c2497b324e6ab853483613b286ce2b8",
}
ARCHIVE_LIMIT = 64 * 1024 * 1024
CORE_LIMIT = 128 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Profile redirects are forbidden")


def verified_download(url, digest, limit, proxy=None, redirect=False):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("A trusted SHA-256 digest is required")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
        raise ValueError("Invalid download URL")
    handlers = [ProxyHandler({"https": proxy} if proxy else {})]
    if not redirect:
        handlers.append(NoRedirect())
    with build_opener(*handlers).open(Request(url), timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Download size or trusted digest mismatch")
    return data


def atomic_write(path, data, executable=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    try:
        os.chmod(temporary, 0o700 if executable else 0o600)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def runtime_lock(root, filename="runtime.lock"):
    """One writer/supervisor per client root; OS releases the lock on process exit."""
    path = root / filename
    with path.open("a+b") as handle:
        if handle.seek(0, os.SEEK_END) == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise ValueError("Client runtime already owns this directory; stop the managed service first") from error
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def core_path(root):
    return root / ("mihomo.exe" if platform.system() == "Windows" else "mihomo")


def install_core(root, proxy=None):
    machine = platform.machine().lower()
    if platform.system() == "Windows" and machine == "x86_64":
        machine = "amd64"
    if platform.system() == "Linux" and machine == "arm64":
        machine = "aarch64"
    asset = ASSETS.get((platform.system(), machine))
    if asset is None:
        raise ValueError("Unsupported OS/architecture")
    name, digest = asset
    data = verified_download(BASE + name, digest, ARCHIVE_LIMIT, proxy, redirect=True)
    if name.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as archive:
            binary = archive.read(CORE_LIMIT + 1)
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            executables = [info for info in archive.infolist()
                           if not info.is_dir() and info.filename.lower().endswith(".exe")]
            if len(executables) != 1 or executables[0].file_size > CORE_LIMIT:
                raise ValueError("Unexpected release archive contents")
            binary = archive.read(executables[0])
    if not binary or len(binary) > CORE_LIMIT:
        raise ValueError("Unexpected release binary size")
    destination = core_path(root)
    if destination.exists():
        raise ValueError("Core already installed; stop it and use a new client directory for upgrade")
    atomic_write(destination, binary, executable=True)
    subprocess.run([str(destination), "-v"], check=True, timeout=15)


def file_digest(path):
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def geo_manifest(bundle=None):
    return (bundle or {}).get("geo") or {"revision": GEO_REVISION, "assets": GEO_ASSETS}


def accepted_bundle(root):
    path = root / "policy.accepted.json"
    if not path.is_file():
        return None
    bundle = policy_protocol.parse(path.read_bytes())
    policy_protocol.verify(bundle, (root / "policy-public.pem").read_bytes())
    return bundle


def geo_directory(root, manifest=None):
    return root / "geo" / (manifest or geo_manifest())["revision"]


def verify_geo_directory(directory, manifest=None):
    if any(file_digest(directory / name) != digest for name, digest in (manifest or geo_manifest())["assets"].items()):
        raise ValueError("Geo dataset incomplete or differs from the pinned revision")


def install_geodata(root, proxy=None, manifest=None):
    """Publish a complete, verified dataset as one immutable directory."""
    manifest = manifest or geo_manifest()
    policy_protocol.geo_manifest(manifest)
    destination = geo_directory(root, manifest)
    if destination.exists():
        verify_geo_directory(destination, manifest)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staged-", dir=destination.parent))
    try:
        for name, digest in manifest["assets"].items():
            legacy = root / name
            if not legacy.is_symlink() and legacy.is_file() and file_digest(legacy) == digest:
                data = legacy.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError("Legacy geodata changed during migration")
            else:
                url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/" + manifest["revision"] + "/" + name
                data = verified_download(url, digest, ARCHIVE_LIMIT, proxy)
            atomic_write(staging / name, data)
        verify_geo_directory(staging, manifest)
        # Only a complete pair becomes visible under the versioned path.
        os.rename(staging, destination)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def retire_migrated_geo(root, manifest):
    """Only retire byte-identical legacy files after a verified generation has started."""
    destination = geo_directory(root, manifest)
    verify_geo_directory(destination, manifest)
    for name, digest in manifest["assets"].items():
        legacy = root / name
        if not legacy.is_symlink() and legacy.is_file() and file_digest(legacy) == digest:
            legacy.unlink()


def data_directory(root, data, manifest=None):
    if not profile_needs_geo(data):
        return root
    manifest = manifest or geo_manifest(accepted_bundle(root))
    directory = geo_directory(root, manifest)
    verify_geo_directory(directory, manifest)
    return directory


def profile_needs_geo(data):
    profile = json.loads(data)
    rules = profile.get("rules", [])
    return any(isinstance(rule, str) and rule.startswith(("GEOSITE,", "GEOIP,"))
               for rule in rules)


def validate_profile(root, core, data, manifest=None):
    profile = json.loads(data)
    if (not isinstance(profile, dict) or profile.get("mode") != "rule"
            or profile.get("port") != 17890 or profile.get("bind-address") != "127.0.0.1"
            or profile.get("geo-auto-update") is not False
            or profile.get("allow-lan") is not False or profile.get("tun") != {"enable": False}
            or profile.get("dns") != {"enable": False} or "external-controller" in profile
            or set(profile) != {"mode", "port", "allow-lan", "bind-address", "log-level",
                                "ipv6", "geodata-mode", "geo-auto-update", "tun", "dns",
                                "proxies", "rules"}):
        raise ValueError("Unexpected client profile shape")
    rules = profile.get("rules")
    if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
        raise ValueError("Invalid rules")
    directory = data_directory(root, data, manifest)
    with tempfile.NamedTemporaryFile(dir=root, suffix=".yaml", delete=False) as staged:
        staged.write(data)
        path = Path(staged.name)
    try:
        subprocess.run([str(core), "-t", "-d", str(directory), "-f", str(path)],
                       check=True, timeout=60)
    finally:
        path.unlink(missing_ok=True)


def apply_profile(root, core, data, manifest=None):
    if manifest is None:
        validate_profile(root, core, data)
    else:
        validate_profile(root, core, data, manifest)
    active = root / "config.yaml"
    if active.is_file() and active.read_bytes() == data:
        return
    # Only the accepted signed envelope is a recovery source. Never create
    # another unsigned rollback snapshot.
    atomic_write(active, data)


SERVICE_NAME = "rk-vpn-mihomo.service"


def systemd_argument(value):
    """Quote a literal ExecStart argument; prevent specifier/env expansion."""
    value = str(value)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Control characters are not supported in service paths")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def legacy_service_unit(root, core):
    args = " ".join(systemd_argument(v) for v in
                    (core, "-d", root, "-f", root / "config.yaml"))
    check = " ".join(systemd_argument(v) for v in
                     (core, "-t", "-d", root, "-f", root / "config.yaml"))
    return (
        "# Managed by rk-vpn-mihomo client\n"
        "[Unit]\nDescription=RK VPN Mihomo client\n"
        "StartLimitIntervalSec=60\nStartLimitBurst=5\n"
        "[Service]\nType=exec\n"
        f"ExecStartPre={check}\nExecStart={args}\n"
        "Restart=on-failure\nRestartSec=3s\n"
        "KillMode=control-group\nTimeoutStopSec=15s\n"
        "NoNewPrivileges=yes\nUMask=0077\n"
        "[Install]\nWantedBy=default.target\n"
    ).encode()


def service_unit(root, core):
    """The platform manager supervises the shared runtime, not policy logic."""
    args = " ".join(systemd_argument(v) for v in
                    (sys.executable, Path(__file__).resolve(), "--root", root,
                     "--core", core, "run"))
    return (
        "# Managed by rk-vpn-mihomo client\n"
        "[Unit]\nDescription=RK VPN Mihomo client\n"
        "StartLimitIntervalSec=60\nStartLimitBurst=5\n"
        "[Service]\nType=exec\n"
        f"ExecStart={args}\n"
        "Restart=on-failure\nRestartSec=3s\n"
        "KillMode=control-group\nTimeoutStopSec=45s\n"
        "NoNewPrivileges=yes\nUMask=0077\n"
        "[Install]\nWantedBy=default.target\n"
    ).encode()


def systemctl_user(*args):
    return subprocess.run(["systemctl", "--user", *args], check=True, timeout=75)


def manage_linux_service(root, core, action):
    if platform.system() != "Linux" or os.geteuid() == 0:
        raise ValueError("A non-root Linux user with a running systemd user manager is required")
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    if not config_home.is_absolute():
        raise ValueError("XDG_CONFIG_HOME must be absolute")
    unit = config_home / "systemd/user" / SERVICE_NAME
    expected = service_unit(root, core)
    exists = unit.exists()
    old_unit = exists and not unit.is_symlink() and unit.read_bytes() == legacy_service_unit(root, core)
    if unit.is_symlink() or (exists and not old_unit and unit.read_bytes() != expected):
        raise ValueError("Refusing to modify an unrelated or differently configured service")
    if action == "service-install":
        # The running supervisor owns configuration while the existing unit is active.
        if not exists or old_unit:
            with runtime_lock(root):
                recover_prepared(root, core)
                require_signed_consistency(root)
                data = (root / "config.yaml").read_bytes()
                manifest = geo_manifest(accepted_bundle(root))
                if profile_needs_geo(data) and not geo_directory(root, manifest).exists():
                    install_geodata(root, manifest=manifest)
                validate_profile(root, core, data, manifest) if profile_needs_geo(data) else validate_profile(root, core, data)
        if old_unit:
            systemctl_user("stop", SERVICE_NAME)
        if not exists or old_unit:
            atomic_write(unit, expected)
        systemctl_user("daemon-reload")
        # Retain the managed unit if activation fails: a subsequent stop,
        # uninstall or install retry can reconcile without orphaning a process.
        systemctl_user("enable", "--now", SERVICE_NAME)
    elif action == "service-uninstall":
        if exists:
            systemctl_user("disable", "--now", SERVICE_NAME)
            unit.unlink()
            systemctl_user("daemon-reload")
    else:
        if not exists:
            raise ValueError("Install the managed user service first")
        verb = action.removeprefix("service-")
        if old_unit and verb in ("start", "restart"):
            raise ValueError("Re-run service-install with a signed policy to migrate the legacy unit")
        if verb in ("start", "restart"):
            if not accepted_bundle(root):
                raise ValueError("Signed enrollment required")
        systemctl_user(verb, SERVICE_NAME)


def signed_prepare(root, core, url, public_key, proxy=None):
    """Prepare a signed profile; persist the verified high-water mark before its derivative."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
        raise ValueError("Invalid signed policy URL")
    trust = root / "policy-public.pem"
    state = root / "policy.accepted.json"
    public_pem = public_key.read_bytes()
    if trust.exists() and trust.read_bytes() != public_pem:
        raise ValueError("Policy key differs from the pinned key; explicit re-enrollment required")
    if state.exists() and not trust.exists():
        raise ValueError("Missing pinned policy key")
    previous = policy_protocol.parse(state.read_bytes()) if state.exists() else None
    with build_opener(ProxyHandler({}), NoRedirect()).open(Request(url), timeout=30) as response:
        bundle = policy_protocol.parse(response.read(policy_protocol.BUNDLE_LIMIT + 1))
    version, data = policy_protocol.verify(bundle, public_pem, previous)
    manifest = geo_manifest(bundle)
    if profile_needs_geo(data):
        install_geodata(root, proxy, manifest)
    validate_profile(root, core, data, manifest)
    if not trust.exists():
        atomic_write(trust, public_pem)
    if previous != bundle:
        atomic_write(state, policy_protocol.canonical(bundle))
    # Persist the source only after its signature has been verified. Store no bootstrap proxy credentials.
    source = root / "policy.source.json"
    encoded_source = policy_protocol.canonical({"url": url})
    if not source.is_file() or source.read_bytes() != encoded_source:
        atomic_write(source, encoded_source)
    # The accepted signed envelope is authoritative; retrying the same version
    # can repair an interrupted materialization without lowering the high-water mark.
    apply_profile(root, core, data, manifest)
    return version


def require_signed_consistency(root):
    trust = root / "policy-public.pem"
    state = root / "policy.accepted.json"
    if not trust.exists() and not state.exists():
        raise ValueError("Signed enrollment required before starting the client")
    if not trust.exists() or not state.exists():
        raise ValueError("Incomplete signed policy state; repeat trusted prepare")
    version, profile = policy_protocol.verify(policy_protocol.parse(state.read_bytes()), trust.read_bytes())
    if (root / "config.yaml").read_bytes() != profile:
        raise ValueError("Prepared profile differs from accepted signed policy; repeat trusted prepare")
    return version


def recover_prepared(root, core):
    """Repair only from the locally accepted signed envelope, even when offline."""
    trust = root / "policy-public.pem"
    state = root / "policy.accepted.json"
    if not trust.exists() and not state.exists():
        raise ValueError("Signed enrollment required; prepare a trusted policy first")
    if not trust.exists() or not state.exists():
        raise ValueError("Incomplete signed enrollment; repeat trusted prepare")
    bundle = policy_protocol.parse(state.read_bytes())
    version, data = policy_protocol.verify(bundle, trust.read_bytes())
    manifest = geo_manifest(bundle)
    active = root / "config.yaml"
    if profile_needs_geo(data) and not geo_directory(root, manifest).exists():
        install_geodata(root, manifest=manifest)
    if not active.is_file() or active.read_bytes() != data:
        apply_profile(root, core, data, manifest)
    return version


def stop_child(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def start_child(root, core):
    """Start an owned child from a stable snapshot, never a mutable staged profile."""
    version = require_signed_consistency(root)
    data = (root / "config.yaml").read_bytes()
    manifest = geo_manifest(accepted_bundle(root))
    if profile_needs_geo(data) and not geo_directory(root, manifest).exists():
        install_geodata(root, manifest=manifest)
    validate_profile(root, core, data, manifest)
    revision = hashlib.sha256(data).hexdigest()
    snapshot = root / "config.running.yaml"
    # Fail rather than treating another program's listener as evidence.
    with socket.socket() as probe:
        if os.name == "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", 17890))
    atomic_write(snapshot, data)
    process = subprocess.Popen([str(core), "-d", str(data_directory(root, data, manifest)), "-f", str(snapshot)])
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Mihomo exited before listener readiness")
            try:
                with socket.create_connection(("127.0.0.1", 17890), timeout=0.5):
                    pass
            except OSError:
                time.sleep(0.2)
                continue
            if process.poll() is not None:
                raise RuntimeError("Mihomo exited during readiness")
            # Historical observation only; not remote attestation or proof of every routing rule.
            atomic_write(root / "policy.last-start.json", policy_protocol.canonical({
                "version": str(version) if version is not None else None,
                "revision": revision, "geo_revision": manifest["revision"] if profile_needs_geo(data) else None,
                "observed_at": int(time.time()),
                "evidence": "owned-child-listener-observed"}))
            if profile_needs_geo(data):
                try:
                    retire_migrated_geo(root, manifest)
                except (OSError, ValueError) as error:
                    # The active signed generation remains authoritative.
                    print("Legacy Geo cleanup deferred:", type(error).__name__, file=sys.stderr, flush=True)
            return process, revision
        raise RuntimeError("Mihomo listener did not become ready")
    except BaseException:
        stop_child(process)
        raise


def ensure_identity(root):
    """Generate a local identity; a Controller administrator must approve its public key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    private = root / "client-identity.pem"
    if not private.exists():
        key = Ed25519PrivateKey.generate()
        atomic_write(private, key.private_bytes(serialization.Encoding.PEM,
                     serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key = policy_protocol.private_key(private.read_bytes())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    target = root / "client-identity-public.pem"
    if not target.is_file() or target.read_bytes() != public:
        atomic_write(target, public)
    return policy_protocol.identity_id(key.public_key())


def report_receipt(root, process, bundle):
    if bundle is None or process.poll() is not None:
        return
    source = json.loads((root / "policy.source.json").read_bytes())["url"]
    url = urlsplit(source)
    if url.path != "/policy.json" or url.query or url.fragment:
        raise ValueError("Receipt requires the standard policy endpoint")
    with socket.create_connection(("127.0.0.1", 17890), timeout=0.5):
        pass
    if process.poll() is not None:
        return
    sequence_file = root / "client-receipt.sequence"
    sequence = int(sequence_file.read_text()) + 1 if sequence_file.is_file() else 1
    receipt = policy_protocol.sign_receipt(bundle, (root / "client-identity.pem").read_bytes(),
                                           sequence, int(time.time()))
    atomic_write(sequence_file, str(sequence).encode("ascii"))
    endpoint = url._replace(path="/policy/receipt").geturl()
    request = Request(endpoint, data=policy_protocol.canonical(receipt),
                      headers={"Content-Type": "application/json"}, method="POST")
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=5) as response:
        if response.status != 204:
            raise ValueError("Receipt not accepted")


def run_supervisor(root, core):
    """Shared foreground supervisor; callers must hold runtime_lock."""
    if os.name == "nt":
        from windows_adapter import own_process_tree
        own_process_tree()
    stopping = False
    def request_stop(signum, frame):
        nonlocal stopping
        stopping = True

    handlers = {sig: signal.signal(sig, request_stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    process = None
    revision = None
    next_sync = 0
    retry = 5
    next_receipt = 0
    try:
        while not stopping:
            if time.monotonic() >= next_sync:
                try:
                    recover_prepared(root, core)
                    source = root / "policy.source.json"
                    if source.is_file():
                        settings = json.loads(source.read_bytes())
                        signed_prepare(root, core, settings["url"], root / "policy-public.pem")
                    retry = 5
                    next_sync = time.monotonic() + 300
                except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
                    # Keep a previously running, verified child on download/validation failure.
                    print("Policy sync failed:", type(error).__name__, file=sys.stderr, flush=True)
                    next_sync = time.monotonic() + retry
                    retry = min(retry * 2, 300)
            if stopping:
                break
            try:
                # A partially materialized accepted version must never be launched.
                recover_prepared(root, core)
                require_signed_consistency(root)
                bundle = accepted_bundle(root)
                desired = (file_digest(root / "config.yaml"), hashlib.sha256(policy_protocol.canonical(bundle)).hexdigest() if bundle else None)
                if process is not None and process.poll() is not None:
                    process = None
                if process is None or desired != revision:
                    stop_child(process)
                    process = None
                    process, _ = start_child(root, core)
                    revision = desired
                    next_receipt = 0
                if bundle is not None and (root / "policy.source.json").is_file() and time.monotonic() >= next_receipt:
                    next_receipt = time.monotonic() + 60
                    try:
                        ensure_identity(root)
                        report_receipt(root, process, bundle)
                    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
                        print("Client receipt failed:", type(error).__name__, file=sys.stderr, flush=True)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                print("Client activation failed:", type(error).__name__, file=sys.stderr, flush=True)
                # OS-level supervisor handles an unrecoverable startup failure. Never
                # automatically launch a lower signed version after accepting a newer one.
                if process is None:
                    raise
            time.sleep(1)
    finally:
        stop_child(process)
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.home() / ".config/rk-vpn-mihomo")
    parser.add_argument("--core", type=Path, help="Use a separately verified local binary")
    sub = parser.add_subparsers(dest="action", required=True)
    bootstrap = sub.add_parser("install-core")
    bootstrap.add_argument("--bootstrap-proxy", help="Explicit authorized HTTP proxy for HTTPS release download")
    geo = sub.add_parser("install-geodata")
    geo.add_argument("--bootstrap-proxy")
    sync = sub.add_parser("prepare")
    sync.add_argument("--bootstrap-proxy")
    sync.add_argument("--profile-url", required=True)
    sync.add_argument("--public-key", type=Path, required=True, help="Trusted Ed25519 public PEM for a signed policy URL")
    sub.add_parser("run")
    sub.add_parser("status")
    for action in ("install", "start", "stop", "restart", "uninstall"):
        service = sub.add_parser("service-" + action)
        if action == "install":
            service.add_argument("--profile-url")
            service.add_argument("--public-key", type=Path)
            service.add_argument("--bootstrap-proxy")
            service.add_argument("--configure-proxy", action="store_true")
    args = parser.parse_args()
    root = args.root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    core = args.core.expanduser().resolve() if args.core else core_path(root)
    active = root / "config.yaml"
    if args.action.startswith("service-"):
        service_action(args, root, core)
        return
    if args.action == "status":
        observation = root / "policy.last-start.json"
        try:
            last = json.loads(observation.read_bytes()) if observation.is_file() else None
        except (OSError, ValueError):
            last = None
        public = root / "client-identity-public.pem"
        client_id = policy_protocol.identity_id(policy_protocol.public_key(public.read_bytes())) if public.is_file() else None
        print(json.dumps({"client_id": client_id, "core_installed": core.is_file(),
                          "prepared_revision": file_digest(active), "running_revision": None,
                          "last_start_observation": last}))
        return
    with runtime_lock(root):
        run_action(args, root, core, active)


def platform_service(root, core, action):
    if platform.system() == "Windows":
        from windows_adapter import manage_service
        manage_service(root, core, action, sys.executable, Path(__file__).resolve())
    else:
        manage_linux_service(root, core, action)


def service_action(args, root, core):
    from proxy_settings import manage_proxy, has_proxy_journal

    action = args.action
    if action == "service-install":
        if bool(args.profile_url) != bool(args.public_key):
            raise ValueError("Enrollment requires both --profile-url and a separately trusted --public-key")
        if args.profile_url:
            # Do not bootstrap over an existing running instance or replace a trusted binary.
            with runtime_lock(root):
                if not core.is_file():
                    if args.core is not None:
                        raise ValueError("Explicit trusted core does not exist")
                    install_core(root, args.bootstrap_proxy)
                signed_prepare(root, core, args.profile_url, args.public_key, args.bootstrap_proxy)
                ensure_identity(root)
        if not accepted_bundle(root):
            raise ValueError("Signed enrollment required before installing the service")
        if args.configure_proxy:
            # Check historical ownership before starting a service; migration itself
            # is journaled and performed only after the new listener is ready.
            from proxy_settings import check_available
            check_available(root)
        platform_service(root, core, action)
        if args.configure_proxy:
            try:
                observed_after = time.time()
                platform_service(root, core, "service-restart")
                wait_managed_ready(root, observed_after)
                with settings_lock(root):
                    manage_proxy(root, True, atomic_write)
            except BaseException:
                # Preserve the journal if recovery cannot safely complete. Do not
                # stop an otherwise healthy pre-existing service on settings conflict.
                with settings_lock(root):
                    manage_proxy(root, False, atomic_write)
                raise
    elif action in ("service-stop", "service-uninstall"):
        # Restore before stopping to avoid intentionally leaving applications pointing
        # at a disabled listener. If conflicting user edits exist, fail visibly.
        if has_proxy_journal(root):
            with settings_lock(root):
                manage_proxy(root, False, atomic_write)
        platform_service(root, core, action)
    else:
        platform_service(root, core, action)


@contextmanager
def settings_lock(root):
    # Separate from the lifetime lock: the running supervisor must not be stopped
    # just to reconcile user settings.
    with runtime_lock(root, filename="proxy-settings.lock"):
        yield


def wait_managed_ready(root, observed_after):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            state = json.loads((root / "policy.last-start.json").read_bytes())
            desired = file_digest(root / "config.yaml")
            if state["revision"] == desired and state["version"] is not None and int(observed_after) <= state["observed_at"] <= int(time.time()):
                # This is a bounded startup check, not remote attestation.
                with socket.create_connection(("127.0.0.1", 17890), timeout=0.5):
                    return
        except (OSError, ValueError, KeyError, TypeError):
            pass
        time.sleep(.25)
    raise RuntimeError("Managed proxy startup not observed; user settings unchanged")


def run_action(args, root, core, active):
    if args.action == "install-core":
        install_core(root, args.bootstrap_proxy)
    elif args.action == "install-geodata":
        install_geodata(root, args.bootstrap_proxy, geo_manifest(accepted_bundle(root)))
    elif args.action == "prepare":
        version = signed_prepare(root, core, args.profile_url, args.public_key, args.bootstrap_proxy)
        print("Prepared signed policy version", version, "(restart managed core to apply)")
    else:
        run_supervisor(root, core)


if __name__ == "__main__":
    main()
