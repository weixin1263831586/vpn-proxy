"""Shared, validated deployment configuration for the proxy and downloader."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit


def bandwidth_policy(config):
    """Validate optional explicit link budget, client ceilings and connection cap."""
    raw = config.get("bandwidth_policy", {})
    if not isinstance(raw, dict) or set(raw) - {"reserve_percent", "client_down_mbps",
            "client_up_mbps", "max_connections", "clients"}:
        raise ValueError("Invalid bandwidth policy")
    down, up = config.get("vpn_download_mbps"), config.get("vpn_upload_mbps")
    if not raw:
        return {}
    if any(type(v) not in (int, float) or not 1 <= v <= 1000000 for v in (down, up)):
        raise ValueError("Configure both measured VPN capacities")
    reserve = raw.get("reserve_percent", 20)
    connections = raw.get("max_connections", 128)
    if type(reserve) is not int or not 10 <= reserve <= 90:
        raise ValueError("Reserve must be 10–90 percent")
    if type(connections) is not int or not 1 <= connections <= 4096:
        raise ValueError("Invalid connection cap")
    def ceiling(value, capacity):
        if type(value) not in (int, float) or not 0.1 <= value <= capacity:
            raise ValueError("Invalid client ceiling")
        return value
    default_down = ceiling(raw.get("client_down_mbps", down), down)
    default_up = ceiling(raw.get("client_up_mbps", up), up)
    clients = raw.get("clients", {})
    if not isinstance(clients, dict) or len(clients) > 256:
        raise ValueError("Invalid client ceilings")
    normalized = {}
    for ip, limits in clients.items():
        address = ipaddress.ip_address(ip)
        if str(address) != ip or address.is_loopback or address.is_unspecified or "%" in ip:
            raise ValueError("Invalid client IP")
        if not isinstance(limits, dict) or set(limits) != {"down", "up"}:
            raise ValueError("Invalid client ceiling")
        normalized[ip] = {"down": ceiling(limits["down"], down), "up": ceiling(limits["up"], up)}
    return {"reserve_percent": reserve, "client_down_mbps": default_down,
            "client_up_mbps": default_up, "max_connections": connections, "clients": normalized}


def bandwidth_revision(config):
    """Identity of the configured limits and the protected proxy/VPN endpoints."""
    policy = bandwidth_policy(config)
    if not policy:
        return ""
    payload = {"policy": policy, "down": config["vpn_download_mbps"],
               "up": config["vpn_upload_mbps"], "port": config["proxy_port"],
               "interface": config["vpn_interface"]}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def bandwidth_rules(config):
    """Static rules plus bounded dynamic per-IP buckets, scoped to proxy TCP.
    Values are bytes/second; ingress policing is not lossless shaping.
    """
    policy = bandwidth_policy(config)
    if not policy:
        return ""
    port = config["proxy_port"]
    down = config["vpn_download_mbps"] * (100-policy["reserve_percent"]) / 100
    up = config["vpn_upload_mbps"] * (100-policy["reserve_percent"]) / 100
    def limit(mbps):
        rate = int(mbps * 125000)
        return f"limit rate over {rate} bytes/second burst {max(16384, rate//20)} bytes"
    lines = []
    for family, datatype in (("ip", "ipv4_addr"), ("ip6", "ipv6_addr")):
        lines.append(f"set connections_{family} {{ type {datatype}; flags dynamic; size 65536; }}")
        for direction in ("down", "up"):
            lines.append(f"set rate_{direction}_{family} {{ type {datatype}; flags dynamic,timeout; timeout 60s; size 65536; }}")
    lines.extend(["chain bandwidth_input {", "type filter hook input priority 20; policy accept;",
        f'tcp dport {port} ct direction original jump bandwidth_up',
        "}", "chain bandwidth_output {", "type filter hook output priority 20; policy accept;",
        f'tcp sport {port} ct direction reply jump bandwidth_down', "}"])
    for direction, cap, field in (("down", down, "daddr"), ("up", up, "saddr")):
        lines += [f"chain bandwidth_{direction} {{", f"{limit(cap)} counter drop"]
        for family, version in (("ip", 4), ("ip6", 6)):
            if direction == "up":
                lines.append(f"meta nfproto ipv{version} ct state new tcp flags & (syn|ack) == syn add @connections_{family} {{ {family} saddr ct count over {policy['max_connections']} }} counter drop")
            for ip, limits in policy["clients"].items():
                if ipaddress.ip_address(ip).version == version:
                    # One bucket per exact client; return avoids the default meter.
                    lines.append(f"{family} {field} {ip} {limit(min(cap, limits[direction]))} counter drop")
                    lines.append(f"{family} {field} {ip} return")
            default = min(cap, policy[f"client_{direction}_mbps"])
            lines.append(f"meta nfproto ipv{version} update @rate_{direction}_{family} {{ {family} {field} {limit(default)} }} counter drop")
        lines.append("}")
    return "\n".join(lines)



ROUTING_MODES = ("smart", "global", "specified", "direct")
DEFAULT_PROXY_DOMAINS = (
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "github.com", "githubusercontent.com", "githubassets.com", "openai.com",
    "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "x.ai", "grok.com",
)
PRIVATE_NETWORKS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
)


def _domain(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*", value
    ) or len(value) > 253:
        raise ValueError("Invalid routing domain")
    return value.lower()


def routing_policy(config):
    """One validated policy; no raw Mihomo directives accepted from callers."""
    raw = config.get("routing_policy")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - {"mode", "proxy_domains", "geodata"}:
        raise ValueError("Invalid routing policy")
    mode = raw.get("mode", "smart")
    geo = raw.get("geodata", False)
    domains = raw.get("proxy_domains", list(DEFAULT_PROXY_DOMAINS))
    if mode not in ROUTING_MODES or type(geo) is not bool:
        raise ValueError("Invalid routing mode or geodata setting")
    if not isinstance(domains, list) or len(domains) > 128:
        raise ValueError("Invalid proxy domains")
    return {"mode": mode, "geodata": geo,
            "proxy_domains": list(dict.fromkeys(_domain(value) for value in domains))}


def mihomo_profile(config):
    """Render JSON (valid YAML) for a local HTTP listener, never a TUN or LAN listener."""
    policy = routing_policy(config)
    if policy is None:
        raise ValueError("Client routing not configured")
    rules = []
    def add(rule):
        if rule not in rules:
            rules.append(rule)
    for value in [config["advertise_host"], *config["no_proxy"], *PRIVATE_NETWORKS]:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            domain = _domain(value.lstrip("."))
            add(f"DOMAIN-SUFFIX,{domain},DIRECT")
        else:
            if not network.prefixlen:
                raise ValueError("Default bypass network forbidden")
            kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
            add(f"{kind},{network},DIRECT,no-resolve")
    mode = policy["mode"]
    if mode in ("smart", "specified"):
        for domain in policy["proxy_domains"]:
            add(f"DOMAIN-SUFFIX,{domain},VPN-PROXY")
    if mode == "smart" and policy["geodata"]:
        for category in ("google", "github", "openai", "gfw"):
            add(f"GEOSITE,{category},VPN-PROXY")
        add("GEOSITE,cn,DIRECT")
        add("GEOIP,CN,DIRECT")
    # Resolve unmatched domains for private-address protection before the global catch-all.
    if mode == "global":
        for value in PRIVATE_NETWORKS:
            network = ipaddress.ip_network(value)
            kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
            add(f"{kind},{network},DIRECT")
    add("MATCH,VPN-PROXY" if mode == "global" else "MATCH,DIRECT")
    return {"mode": "rule", "port": 17890, "allow-lan": False,
            "bind-address": "127.0.0.1", "log-level": "warning",
            "ipv6": True, "geodata-mode": True, "geo-auto-update": False,
            "tun": {"enable": False}, "dns": {"enable": False},
            "proxies": [{"name": "VPN-PROXY", "type": "http",
                         "server": config["advertise_host"], "port": config["proxy_port"]}],
            "rules": rules}


def mihomo_profile_bytes(config):
    return (json.dumps(mihomo_profile(config), ensure_ascii=True, sort_keys=True,
                       indent=2) + "\n").encode("utf-8")


def _policy_protocol():
    """Load the sibling protocol only for policy operations, including under -I."""
    import importlib.util
    path = Path(__file__).resolve().parent / "client" / "policy_protocol.py"
    spec = importlib.util.spec_from_file_location("rk_vpn_policy_protocol", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signed_policy_bundle(config):
    """Return only a signed artifact matching the current rendered profile."""
    bundle = config.get("signed_routing_policy")
    if bundle is None:
        return None
    _, profile, _, _ = _policy_protocol().fields(bundle)
    if profile != mihomo_profile_bytes(config) or bundle.get("geo") != config.get("geo_manifest"):
        raise ValueError("Signed policy does not match current routing configuration")
    return bundle


def sign_routing_policy(config, version, private_pem, delegation=None):
    return _policy_protocol().sign(mihomo_profile_bytes(config), version, private_pem,
                                   geo=config.get("geo_manifest"), delegation=delegation)


def load_config(path=None):
    path = path or os.environ.get("RK_VPN_PROXY_CONFIG") or Path(__file__).with_name("config.json")
    config = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")
    for key in ("listen_host", "advertise_host", "vpn_interface", "test_url"):
        if not isinstance(config.get(key), str) or not config[key]:
            raise ValueError(f"{key} must be a non-empty string")
    for key in ("allowed_clients", "dns_nameservers", "no_proxy"):
        if not isinstance(config.get(key), list) or any(
                not isinstance(value, str) or not value for value in config[key]):
            raise ValueError(f"{key} must be a list of non-empty strings")
    ipaddress.IPv4Address(config["listen_host"])
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", config["advertise_host"]):
        raise ValueError("advertise_host must be an IPv4 address or hostname")
    for key in ("proxy_port", "health_port", "installer_port"):
        if type(config.get(key)) is not int or not 1 <= config[key] <= 65535:
            raise ValueError(f"Invalid {key}")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", config["vpn_interface"]):
        raise ValueError("Invalid VPN interface name")
    for key in ("vpn_download_mbps", "vpn_upload_mbps"):
        value = config.get(key)
        if value is not None and (type(value) not in (int, float) or not 0 < value <= 1000000):
            raise ValueError(f"Invalid {key}; specify positive Mbps or null")
    networks = [ipaddress.ip_network(value, strict=False) for value in config["allowed_clients"]]
    if not networks:
        raise ValueError("Configure at least one allowed client network")
    if type(config.get("allow_public_clients", False)) is not bool:
        raise ValueError("allow_public_clients must be a boolean")
    if type(config.get("installer_enabled", False)) is not bool:
        raise ValueError("installer_enabled must be a boolean")
    if type(config.get("stats_enabled", True)) is not bool:
        raise ValueError("stats_enabled must be a boolean")
    if type(config.get("ident_lookup", False)) is not bool:
        raise ValueError("ident_lookup must be a boolean")
    config["ident_lookup"] = config.get("ident_lookup", False)
    ports = {key: config[key] for key in ("proxy_port", "health_port", "installer_port")}
    if config.get("stats_enabled", True):
        if type(config.get("stats_port", 17898)) is not int or not 1 <= config.get("stats_port", 17898) <= 65535:
            raise ValueError("Invalid stats_port")
        ports["stats_port"] = config.get("stats_port", 17898)
    if len(set(ports.values())) != len(ports):
        raise ValueError("Proxy, health, installer and stats ports must differ")
    private_ranges = [ipaddress.ip_network(value) for value in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")]
    for network in networks:
        if network.prefixlen == 0:
            raise ValueError("Unrestricted client networks are forbidden")
        if not config.get("allow_public_clients", False) and not any(
                network.version == private.version and network.subnet_of(private)
                for private in private_ranges):
            raise ValueError("Public client networks require allow_public_clients=true")
        # firewall.sh resolves these addresses under the proxy UID to verify
        # the effective route (must answer via the VPN table). A client
        # network covering a probe address would return the traffic via the
        # main table and permanently fail that check, so reject it here.
        for probe in (ipaddress.ip_address("8.8.8.8"),
                      ipaddress.ip_address("2606:4700:4700::1111")):
            if probe.version == network.version and probe in network:
                raise ValueError(f"allowed_clients must not contain {probe}: "
                                 "it is the effective-route probe address")
    config["allowed_clients"] = list(dict.fromkeys(str(network) for network in networks))
    config["installer_enabled"] = config.get("installer_enabled", False)
    for address in config["dns_nameservers"]:
        ipaddress.IPv4Address(address)
    if not config["dns_nameservers"]:
        raise ValueError("Configure at least one DNS nameserver")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in config["test_url"]):
        raise ValueError("test_url must not contain whitespace or control characters")
    url = urlsplit(config["test_url"])
    if url.scheme != "https" or not url.hostname or url.username is not None:
        raise ValueError("test_url must be an HTTPS URL")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("test_url has an invalid port")
    for host in config["no_proxy"]:
        if (not isinstance(host, str) or any(char.isspace() for char in host)
                or "," in host):
            raise ValueError("no_proxy must contain individual hosts or networks")
        # Windows/WinINet wildcards ("10.*") and "<local>" never match in curl,
        # Chromium or Python, so accepting them would advertise a bypass that
        # silently does not exist on Linux clients. Use ".example.com" suffix
        # form for domains and real addresses or CIDRs for networks.
        if "*" in host or (host.startswith("<") and host.endswith(">")):
            raise ValueError(f"no_proxy entry {host!r} uses Windows-style syntax "
                             "that Linux clients cannot match; use .example.com "
                             "or an address/CIDR instead")
    bandwidth_policy(config)
    if routing_policy(config) is not None:
        mihomo_profile(config)
    return config


def proxy_url(config):
    return f"http://{config['advertise_host']}:{config['proxy_port']}"


def client_allowed(address, config):
    address = ipaddress.ip_address(address)
    return address.is_loopback or any(
        address in ipaddress.ip_network(network) for network in config["allowed_clients"]
    )


def firewall_policy_snapshot(payload):
    """Canonical rules; only runtime contents of our dynamic meters are excluded.

    Preserve ordered rules, chains, set declarations and static elements.
    A changed rule, missing set, or changed configured limit remains drift.
    """
    names = {f"connections_{family}" for family in ("ip", "ip6")}
    names.update(f"rate_{direction}_{family}" for family in ("ip", "ip6")
                 for direction in ("up", "down"))
    if not isinstance(payload, dict) or not isinstance(payload.get("nftables"), list):
        raise ValueError("Invalid nftables policy snapshot")
    result = []
    for entry in payload["nftables"]:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise ValueError("Invalid nftables policy object")
        kind, obj = next(iter(entry.items()))
        if kind == "metainfo":
            continue
        if (kind in ("set", "element") and isinstance(obj, dict)
                and obj.get("family") == "inet" and obj.get("table") == "rk_vpn_proxy"
                and obj.get("name") in names):
            if kind == "element":
                continue
            obj = {key: value for key, value in obj.items() if key != "elem"}
        if kind == "rule":
            # nft versions differ in whether -s omits counter numbers in JSON.
            obj = dict(obj)
            expr = []
            for expression in obj.get("expr", []):
                if isinstance(expression, dict) and isinstance(expression.get("counter"), dict):
                    expression = {**expression, "counter": {key: value for key, value in
                                  expression["counter"].items() if key not in ("packets", "bytes")}}
                expr.append(expression)
            obj["expr"] = expr
        result.append({kind: obj})
    if not result:
        raise ValueError("Empty nftables policy snapshot")
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["--firewall-snapshot"]:
        raise SystemExit("Unsupported configuration command")
    print(firewall_policy_snapshot(json.load(sys.stdin)))
