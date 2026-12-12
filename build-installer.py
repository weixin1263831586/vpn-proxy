#!/usr/bin/env python3
"""Render deployment and client files from one validated configuration."""
import argparse
from pathlib import Path
import shlex
from configuration import load_config, bandwidth_rules, bandwidth_policy, bandwidth_revision

ROOT = Path(__file__).resolve().parent


def render_client_wrappers(config):
    installer = (ROOT / "templates/client-install.sh.in").read_text(encoding="utf-8")
    windows_installer = (ROOT / "templates/client-install.ps1.in").read_text(encoding="utf-8")
    policy_url = f"http://{config['advertise_host']}:{config['installer_port']}/policy.json"
    windows_installer = windows_installer.replace("@@POLICY_URL@@", "'" + policy_url.replace("'", "''") + "'")
    installer = installer.replace("@@POLICY_URL@@", shlex.quote(policy_url))
    return {"client-install.sh": installer, "client-install.ps1": windows_installer}


def render_controller(config):
    """Only the artifacts the Controller actually runs."""
    squid = (ROOT / "templates/squid.conf.in").read_text(encoding="utf-8")
    for key in ("listen_host", "proxy_port", "health_port", "allowed_clients", "dns_nameservers"):
        value = config[key]
        if isinstance(value, list):
            value = " ".join(value)
        squid = squid.replace("@@" + key.upper() + "@@", str(value))
    ident_block = ""
    if config.get("ident_lookup"):
        # Ask the source host's ident daemon who owns each connection, so a
        # multi-user build server shows up as user@ip instead of one IP.
        ident_block = "ident_lookup_access allow allowed_clients\n"
    squid = squid.replace("@@IDENT_LOOKUP@@", ident_block)
    runtime = {
        "VPN_INTERFACE": config["vpn_interface"],
        "BANDWIDTH_RULES": bandwidth_rules(config),
        "BANDWIDTH_REVISION": bandwidth_revision(config),
        "VPN_PROXY_UP_BPS": int(config["vpn_upload_mbps"] * (100-bandwidth_policy(config)["reserve_percent"]) * 1250) if bandwidth_policy(config) else 0,
        "PROXY_BIND_ADDRESS": config["listen_host"],
        "PROXY_PORT": config["proxy_port"],
        "HEALTH_PORT": config["health_port"],
        "INSTALLER_PORT": config["installer_port"],
        "INSTALLER_ENABLED": int(config["installer_enabled"]),
        "STATS_PORT": config.get("stats_port", 17898) if config.get("stats_enabled", True) else 0,
        "ALLOWED_CLIENTS": " ".join(config["allowed_clients"]),
        "DNS_CHECK_ADDRESS": config["dns_nameservers"][0],
        "PROXY_TEST_URL": config["test_url"],
    }
    runtime_text = "".join(f"{key}={shlex.quote(str(value))}\n" for key, value in runtime.items())
    return {"squid.conf": squid, "runtime.env": runtime_text}


def render(config):
    """Local checkout build; client wrappers are not deployed to the Controller."""
    return {**render_controller(config), **render_client_wrappers(config)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", help="Deployment JSON configuration")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "build")
    parser.add_argument("--controller-only", action="store_true", help="Render only Controller runtime artifacts")
    args = parser.parse_args()
    config = load_config(args.config)
    outputs = render_controller(config) if args.controller_only else render(config)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in outputs.items():
        destination = args.output_dir / name
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(destination)


if __name__ == "__main__":
    main()
