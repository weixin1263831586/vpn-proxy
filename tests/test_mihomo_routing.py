import json
import unittest
from configuration import load_config, mihomo_profile, mihomo_profile_bytes, routing_policy


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config()

    def profile(self, mode, geo=False):
        return mihomo_profile({**self.config, "routing_policy": {
            "mode": mode, "geodata": geo, "proxy_domains": ["github.com"]}})

    def test_local_listener_and_direct_bypass(self):
        p = self.profile("smart")
        self.assertEqual(p["bind-address"], "127.0.0.1")
        self.assertFalse(p["allow-lan"])
        self.assertFalse(p["tun"]["enable"])
        self.assertEqual(p["proxies"][0]["port"], self.config["proxy_port"])
        rules = p["rules"]
        self.assertLess(rules.index("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"),
                        rules.index("DOMAIN-SUFFIX,github.com,VPN-PROXY"))
        self.assertIn("DOMAIN-SUFFIX,rock-chips.com,DIRECT", rules)
        self.assertEqual(rules[-1], "MATCH,DIRECT")

    def test_modes(self):
        self.assertEqual(self.profile("global")["rules"][-1], "MATCH,VPN-PROXY")
        self.assertFalse(any("VPN-PROXY" in rule for rule in self.profile("direct")["rules"]))
        self.assertIn("GEOSITE,cn,DIRECT", self.profile("smart", True)["rules"])
        self.assertNotIn("GEOSITE,cn,DIRECT", self.profile("specified", True)["rules"])

    def test_invalid_policy(self):
        for raw in ({"mode": "bad"}, {"proxy_domains": ["x,DIRECT"]}, {"geodata": 1},
                    {"extra": "arbitrary directives"}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                routing_policy({**self.config, "routing_policy": raw})

    def test_deterministic(self):
        self.assertEqual(mihomo_profile_bytes(self.config), mihomo_profile_bytes(self.config))
        self.assertEqual(json.loads(mihomo_profile_bytes(self.config)), mihomo_profile(self.config))
