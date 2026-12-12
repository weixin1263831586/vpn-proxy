import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

CONTROL = load("control_handler")
STATS = load("client_stats")


class ControlProtocol(unittest.TestCase):
    def test_actions_and_rejections(self):
        for action in ("start", "stop", "capabilities"):
            self.assertEqual(CONTROL.parse_request((action + "\n").encode()), (action, None))
        for action, client in (("disable", "10.0.0.2"), ("enable", "10.0.0.2"),
                               ("allow-add", "10.0.0.0/24"), ("allow-remove", "10.0.0.0/24")):
            self.assertEqual(CONTROL.parse_request(f"{action} {client}\n".encode()), (action, client))
        for frame in (b"startxxx\n", b"start", b"disable 10.0.0.2;id\n", b"sync\n",
                      b"allow-add 0.0.0.0/0\n", b"enable 127.0.0.1\n", b"x"*129+b"\n"):
            with self.subTest(frame=frame), self.assertRaises(ValueError):
                CONTROL.parse_request(frame)

    def test_stop_keeps_firewall(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                CONTROL, "LOCK", Path(directory) / "lock"), patch.object(CONTROL.subprocess, "run") as run, \
                patch.object(CONTROL, "capabilities", return_value={"actions": ["start", "stop"]}):
            CONTROL.LOCK.touch()
            CONTROL.execute("start", None)
            self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                             ["rk-vpn-proxy-firewall.service", "rk-vpn-proxy.service"])
            run.reset_mock()
            CONTROL.execute("stop", None)
            self.assertEqual(run.call_args.args[0], [CONTROL.SYSTEMCTL, "stop", "rk-vpn-proxy.service"])

    def test_helper_output_reaches_the_journal_without_reaching_the_caller(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                CONTROL, "LOCK", Path(directory) / "lock"), patch.object(
                CONTROL.subprocess, "run") as run, patch.object(
                CONTROL, "capabilities", return_value={"actions": ["allow-add"]}):
            CONTROL.LOCK.touch()
            run.side_effect = CONTROL.subprocess.CalledProcessError(
                1, ["helper"], stderr="ufw: ERROR: rule rejected\n")
            with self.assertRaises(CONTROL.subprocess.CalledProcessError) as caught:
                CONTROL.execute("allow-add", "10.0.0.0/24")
            # Helper stderr must be captured, otherwise the journal shows only an exit status.
            self.assertEqual(run.call_args.kwargs.get("stderr"), CONTROL.subprocess.PIPE)
            self.assertIn("detail=ufw: ERROR: rule rejected",
                          CONTROL.journal_line("allow-add", caught.exception))
            # Exceptions from our own code stay class-only in the journal.
            self.assertEqual(CONTROL.journal_line("allow-add", RuntimeError("secret path")),
                             "Control allow-add failed: RuntimeError exit=-")


class Bandwidth(unittest.TestCase):
    def test_rate_reset_and_unknown_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            interface = root / "ppp0"
            (interface / "statistics").mkdir(parents=True)
            (interface / "ifindex").write_text("4")
            config = {"vpn_interface": "ppp0", "vpn_download_mbps": 10, "vpn_upload_mbps": 5}
            def counters(rx, tx):
                (interface / "statistics/rx_bytes").write_text(str(rx))
                (interface / "statistics/tx_bytes").write_text(str(tx))
            ticks = iter([0, 5, 10, 15])
            sampler = STATS.BandwidthSampler(root, lambda: next(ticks))
            counters(0, 0)
            self.assertIsNone(sampler.sample(config)["rx_bps"])
            counters(5000000, 1250000)
            actual = sampler.sample(config)
            self.assertEqual(actual["rx_bps"], 8000000)
            self.assertEqual(actual["tx_bps"], 2000000)
            self.assertEqual(actual["utilization_percent"], 80)
            counters(1, 1)
            self.assertEqual(sampler.sample(config)["state"], "sampling")
            counters(2, 2)
            self.assertIsNone(sampler.sample({"vpn_interface": "ppp0"})["utilization_percent"])
            (interface / "ifindex").unlink()
            self.assertEqual(sampler.sample(config)["state"], "unavailable")

class ResourcePolicy(unittest.TestCase):
    def test_policy_rules_and_validation(self):
        from configuration import bandwidth_rules
        config = {"proxy_port": 7897, "vpn_download_mbps": 100, "vpn_upload_mbps": 20,
                  "bandwidth_policy": {"reserve_percent": 20, "client_down_mbps": 30,
                      "client_up_mbps": 10, "max_connections": 128,
                      "clients": {"10.0.0.2": {"down": 5, "up": 2}}}}
        rules = bandwidth_rules(config)
        self.assertIn("10000000 bytes/second", rules)
        self.assertIn("2000000 bytes/second", rules)
        self.assertIn("ip daddr 10.0.0.2 limit rate over 625000", rules)
        self.assertIn("ct count over 128", rules)
        self.assertIn('tcp dport 7897 ct direction original', rules)
        self.assertNotIn('iifname != "lo"', rules)
        self.assertEqual(bandwidth_rules({}), "")
        config["bandwidth_policy"]["reserve_percent"] = 0
        with self.assertRaises(ValueError):
            bandwidth_rules(config)

    def test_policy_protocol_frames(self):
        self.assertEqual(CONTROL.parse_request(b"bandwidth-set 100 20 20 30 10 128\n"),
                         ("bandwidth-set", "100 20 20 30 10 128"))
        self.assertEqual(CONTROL.parse_request(b"client-limit 10.0.0.2 5 2\n"),
                         ("client-limit", "10.0.0.2 5 2"))
        for frame in (b"client-limit 10.0.0.2 5;id 2\n", b"bandwidth-set 100 20 0 30 10\n"):
            with self.assertRaises(ValueError):
                CONTROL.parse_request(frame)

    def test_capability_requires_writable_shared_lock(self):
        with patch.object(CONTROL, 'trusted', return_value=False):
            self.assertEqual(CONTROL.capabilities()['actions'], [])
            for action in ("start", "stop", "disable", "bandwidth-set", "client-limit"):
                with patch.object(CONTROL.subprocess, "run") as run, self.assertRaises(RuntimeError):
                    CONTROL.execute(action, None)
                run.assert_not_called()

    def test_firewall_snapshot_only_ignores_dynamic_elements_and_counters(self):
        from configuration import firewall_policy_snapshot
        import copy
        dynamic = {"family": "inet", "table": "rk_vpn_proxy", "name": "rate_down_ip",
                   "type": "ipv4_addr", "flags": ["dynamic", "timeout"]}
        static = {"family": "inet", "table": "rk_vpn_proxy", "name": "static_allowed",
                  "type": "ipv4_addr", "elem": ["10.0.0.2"]}
        rule = {"family": "inet", "table": "rk_vpn_proxy", "chain": "bandwidth_down",
                "expr": [{"limit": {"rate": 1000000}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}
        original = {"nftables": [{"set": dynamic}, {"set": static}, {"rule": rule}]}
        live = copy.deepcopy(original)
        live["nftables"][0]["set"]["elem"] = ["10.0.0.2"]
        live["nftables"][2]["rule"]["expr"][1]["counter"]["bytes"] = 900
        self.assertEqual(firewall_policy_snapshot(original), firewall_policy_snapshot(live))
        for index, key, value in ((0, "type", "ipv6_addr"), (1, "elem", ["10.0.0.3"])):
            changed = copy.deepcopy(live)
            changed["nftables"][index]["set"][key] = value
            self.assertNotEqual(firewall_policy_snapshot(original), firewall_policy_snapshot(changed))
        live["nftables"][2]["rule"]["expr"][0]["limit"]["rate"] = 2000000
        self.assertNotEqual(firewall_policy_snapshot(original), firewall_policy_snapshot(live))

    def test_proxy_resources_and_health_unknown_when_missing_or_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "memory.current").write_text("1048576")
            (root / "cpu.stat").write_text("usage_usec 1000000\n")
            ticks = iter([0, 5])
            sampler = STATS.ProxyResourceSampler(root, lambda: next(ticks))
            self.assertIsNone(sampler.sample()["cpu_percent"])
            (root / "cpu.stat").write_text("usage_usec 2000000\n")
            self.assertEqual(sampler.sample(), {"cpu_percent": 20.0, "memory_bytes": 1048576})
            probe = root / "probe"
            probe.write_text("100 1 0.250")
            self.assertEqual(STATS.health_metrics(probe, 101)["latency_ms"], 250)
            self.assertEqual(STATS.health_metrics(probe, 300)["state"], "unavailable")
            probe.write_text("100 0 0")
            self.assertEqual(STATS.health_metrics(probe, 101)["state"], "failed")

    def test_guard_attestation_requires_matching_fresh_policy(self):
        from configuration import bandwidth_revision
        config = {"proxy_port": 7897, "vpn_interface": "ppp0", "vpn_download_mbps": 100,
                  "vpn_upload_mbps": 20, "bandwidth_policy": {"reserve_percent": 20}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bandwidth-enforced"
            self.assertEqual(STATS.bandwidth_protection(config, path, 100)["state"], "unverified")
            path.write_text("100 " + bandwidth_revision(config))
            self.assertEqual(STATS.bandwidth_protection(config, path, 101)["state"], "enforced")
            self.assertEqual(STATS.bandwidth_protection(config, path, 104)["state"], "unverified")
            changed = {**config, "vpn_download_mbps": 90}
            self.assertEqual(STATS.bandwidth_protection(changed, path, 101)["state"], "unverified")
            self.assertEqual(STATS.bandwidth_protection({}, path, 101)["state"], "unconfigured")


class RoutingDomainFrames(unittest.TestCase):
    def test_bounded_domain_mutations(self):
        self.assertEqual(CONTROL.parse_request(b"routing-domain-add Example.COM\n"),
                         ("routing-domain-add", "example.com"))
        self.assertEqual(CONTROL.parse_request(b"routing-domain-remove example.com\n"),
                         ("routing-domain-remove", "example.com"))
        for frame in (b"routing-domain-add a.com,DIRECT\n", b"routing-domain-add *.com\n",
                      b"routing-domain-add x\n", b"routing-domain-add x.com extra\n",
                      b"routing-domain-add " + b"a" * 254 + b".com\n"):
            with self.assertRaises(ValueError):
                CONTROL.parse_request(frame)
