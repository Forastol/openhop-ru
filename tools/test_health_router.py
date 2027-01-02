"""Offline tests for the health-scored proxy router and proxy-pool checks (proxy_chain + egress_router)."""

import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import egress_router  # noqa: E402
import ouc_common as oc  # noqa: E402
import proxy_chain as chain  # noqa: E402


def reset_router():
    egress_router._STATE = None
    egress_router._STATE_PATH = ""
    egress_router._DIRTY = False
    egress_router._LAST_SAVE = 0.0


class HealthRouterTests(unittest.TestCase):
    PROXIES = "203.0.113.1:1001\n203.0.113.2:1002\n203.0.113.3:1003"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lane = self.root / "lane"
        self.dest = self.root / "dest"
        self.lane.mkdir()
        self.dest.mkdir()
        self.enterContext(patch.multiple(
            chain, LANE_DIR=self.lane, ensure_dirs=lambda: None,
            EGRESS_CONFIG_FILE=self.lane / "egress_mode.json",
            PROXY_INDEX_FILE=self.lane / "custom_proxy_index.txt",
        ))
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        reset_router()

    def configure_custom(self, raw: str = PROXIES, index: int = 0):
        chain.set_egress_config("custom", raw, "socks5")
        (self.lane / "custom_proxy_index.txt").write_text(str(index), encoding="utf-8")

    def fake_proxy(self, fail_hosts, sock_factory=None):
        def fake(host, port, entry, list_type, timeout=None):
            if entry["host"] in fail_hosts:
                raise OSError(f"{entry['host']} refused")
            if sock_factory:
                return sock_factory()
            return Mock()
        return fake

    def test_custom_candidates_put_healthy_nodes_first(self):
        self.configure_custom(index=0)
        ok = Mock()
        ok.close = Mock()
        entries = chain.parse_proxy_entries(self.PROXIES)
        for _ in range(3):
            egress_router.note("custom:203.0.113.1:1001", False, 400.0)
        egress_router.note("custom:203.0.113.2:1002", True, 30.0)
        egress_router.note("custom:203.0.113.3:1003", True, 900.0)
        self.assertEqual(chain._custom_candidates(entries), [1, 2, 0])

    def test_custom_candidates_keep_current_node_on_ties(self):
        self.configure_custom(index=2)
        entries = chain.parse_proxy_entries(self.PROXIES)
        self.assertEqual(chain._custom_candidates(entries), [2, 0, 1])

    def test_custom_candidates_without_health_keep_list_order(self):
        self.configure_custom(index=2)
        (self.dest / "app_settings.json").write_text(json.dumps({"egress_health": False}), encoding="utf-8")
        entries = chain.parse_proxy_entries(self.PROXIES)
        self.assertEqual(chain._custom_candidates(entries), [0, 1, 2])

    def test_custom_mode_fails_over_to_the_healthy_proxy(self):
        self.configure_custom(index=0)
        sock = Mock()
        fallback = Mock()
        with patch.object(chain, "_open_custom_entry", side_effect=self.fake_proxy({"203.0.113.1"}, lambda: sock)):
            result = chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        self.assertIs(result, sock)
        fallback.assert_not_called()
        self.assertEqual((self.lane / "custom_proxy_index.txt").read_text(encoding="utf-8"), "1")
        snap = egress_router.snapshot()
        self.assertIn("custom:203.0.113.1:1001", snap)
        self.assertIn("custom:203.0.113.2:1002", snap)
        self.assertEqual(snap["custom:203.0.113.1:1001"]["fail"], 1)
        self.assertEqual(snap["custom:203.0.113.2:1002"]["ok"], 1)

    def test_strict_mode_never_falls_back_to_warp(self):
        self.configure_custom("203.0.113.1:1001", index=0)
        fallback = Mock(return_value="warp-sock")
        with patch.object(chain, "_open_custom_entry", side_effect=OSError("dead")):
            with patch.dict(os.environ, {"OUC_STRICT_PROXY": "1"}):
                with self.assertRaises(ConnectionError):
                    chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
            (self.lane / "strict_proxy.flag").write_text("1", encoding="utf-8")
            with patch.dict(os.environ, {"OUC_STRICT_PROXY": ""}):
                with self.assertRaises(ConnectionError):
                    chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        fallback.assert_not_called()

    def test_non_strict_mode_falls_back_to_warp(self):
        self.configure_custom("203.0.113.1:1001", index=0)
        fallback = Mock(return_value="warp-sock")
        with patch.object(chain, "_open_custom_entry", side_effect=OSError("dead")), \
                patch.dict(os.environ, {"OUC_STRICT_PROXY": ""}):
            result = chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        self.assertEqual(result, "warp-sock")
        fallback.assert_called_once_with("opencode.ai", 443)

    def test_custom_attempts_respect_the_fallback_deadline(self):
        raw = "\n".join(f"203.0.113.{i}:100{i}" for i in range(1, 11))
        self.configure_custom(raw, index=0)
        (self.lane / "strict_proxy.flag").write_text("1", encoding="utf-8")
        clock = {"t": 1000.0}

        def monotonic():
            clock["t"] += 0.4
            return clock["t"]

        attempts = []

        def dead(host, port, entry, list_type, timeout=None):
            attempts.append(entry["host"])
            raise OSError("dead")

        fake_time = types.SimpleNamespace(monotonic=monotonic, sleep=time.sleep, time=time.time)
        fallback = Mock()
        with patch.object(chain, "_open_custom_entry", side_effect=dead), \
                patch.object(chain, "time", fake_time), \
                patch.object(egress_router, "fallback_seconds", return_value=0.5), \
                patch.dict(os.environ, {"OUC_STRICT_PROXY": ""}):
            with self.assertRaises(ConnectionError):
                chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        fallback.assert_not_called()
        self.assertGreaterEqual(len(attempts), 1)
        self.assertLess(len(attempts), 10)

    def test_pool_check_scores_nodes_and_switches_off_a_dead_current_node(self):
        self.configure_custom(index=0)
        sock = Mock()
        fake = self.fake_proxy({"203.0.113.1", "203.0.113.3"}, lambda: sock)
        with patch.object(chain, "_open_custom_entry", side_effect=fake):
            results = chain.check_custom_proxy_pool(self.PROXIES, "socks5", timeout=0.2)
        self.assertEqual(len(results), 3)
        self.assertEqual([r["ok"] for r in results], [False, True, False])
        self.assertEqual(results[1]["label"], "203.0.113.2:1002")
        self.assertEqual((self.lane / "custom_proxy_index.txt").read_text(encoding="utf-8"), "1")
        sock.close.assert_called_once()
        snap = egress_router.snapshot()
        self.assertEqual(snap["custom:203.0.113.2:1002"]["ok"], 1)
        self.assertEqual(snap["custom:203.0.113.1:1001"]["fail"], 1)
        self.assertIn("custom-pool-check", snap)

    def test_pool_check_leaves_a_healthy_current_node_selected(self):
        self.configure_custom(index=1)
        fake = self.fake_proxy({"203.0.113.1", "203.0.113.3"})
        with patch.object(chain, "_open_custom_entry", side_effect=fake):
            chain.check_custom_proxy_pool(self.PROXIES, "socks5", timeout=0.2)
        self.assertEqual((self.lane / "custom_proxy_index.txt").read_text(encoding="utf-8"), "1")

    def test_pool_check_honours_max_nodes(self):
        self.configure_custom(index=0)
        fake = self.fake_proxy(set())
        with patch.object(chain, "_open_custom_entry", side_effect=fake) as tunnel:
            results = chain.check_custom_proxy_pool(self.PROXIES, "socks5", timeout=0.2, max_nodes=2)
        self.assertEqual(len(results), 2)
        self.assertEqual(tunnel.call_count, 2)

    def test_custom_mode_uses_health_scores_before_list_order(self):
        self.configure_custom(index=0)
        for _ in range(3):
            egress_router.note("custom:203.0.113.1:1001", False, 400.0)
        egress_router.note("custom:203.0.113.3:1003", True, 20.0)
        fallback = Mock()
        with patch.object(chain, "_open_custom_entry", return_value=Mock()) as tunnel:
            chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        self.assertEqual(tunnel.call_args.args[2]["host"], "203.0.113.3")

    def test_explicit_rotation_is_honoured_when_an_older_node_scores_higher(self):
        self.configure_custom(index=0)
        entries = chain.parse_proxy_entries(self.PROXIES)
        for _ in range(5):
            egress_router.note("custom:203.0.113.1:1001", True, 20.0)
        self.assertGreater(egress_router.score("custom:203.0.113.1:1001"),
                           egress_router.score("custom:203.0.113.2:1002"))
        ok, msg = chain.rotate_custom_proxy()
        self.assertTrue(ok)
        self.assertIn("2/3", msg)
        self.assertEqual(chain._custom_candidates(entries), [1, 0, 2])
        fallback = Mock()
        with patch.object(chain, "_open_custom_entry", return_value=Mock()) as tunnel:
            chain.open_multi_egress_upstream("opencode.ai", 443, fallback)
        self.assertEqual(tunnel.call_args.args[2]["host"], "203.0.113.2")
        self.assertEqual((self.lane / "custom_proxy_index.txt").read_text(encoding="utf-8"), "1")
        fallback.assert_not_called()

    def test_rotation_pin_is_dropped_after_the_pinned_node_fails(self):
        self.configure_custom(index=0)
        egress_router.note("custom:203.0.113.1:1001", True, 20.0)
        chain.rotate_custom_proxy()
        sock = Mock()
        with patch.object(chain, "_open_custom_entry", side_effect=self.fake_proxy({"203.0.113.2"}, lambda: sock)):
            result = chain.open_multi_egress_upstream("opencode.ai", 443, Mock())
        self.assertIs(result, sock)
        self.assertEqual((self.lane / "custom_proxy_index.txt").read_text(encoding="utf-8"), "0")
        self.assertFalse(chain._pin_file().exists())

    def test_explicit_rotation_is_honoured_without_health_scoring(self):
        self.configure_custom(index=0)
        (self.dest / "app_settings.json").write_text(json.dumps({"egress_health": False}), encoding="utf-8")
        entries = chain.parse_proxy_entries(self.PROXIES)
        chain.rotate_custom_proxy()
        self.assertEqual(chain._custom_candidates(entries), [1, 0, 2])

    def test_saving_config_clears_the_rotation_pin(self):
        self.configure_custom(index=0)
        chain.rotate_custom_proxy()
        self.assertTrue(chain._pin_file().is_file())
        chain.set_egress_config("custom", self.PROXIES, "socks5")
        self.assertFalse(chain._pin_file().exists())


class DynamicLaneDirTests(unittest.TestCase):
    """Patching only proxy_chain.LANE_DIR must be enough for config and index files."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lane = self.root / "lane"
        self.dest = self.root / "dest"
        self.lane.mkdir()
        self.dest.mkdir()
        self.enterContext(patch.multiple(chain, LANE_DIR=self.lane, ensure_dirs=lambda: None))
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        reset_router()

    def test_config_and_index_follow_the_patched_lane_dir(self):
        chain.set_egress_config("custom", "203.0.113.7:1080", "socks5")
        cfg_file = self.lane / "egress_mode.json"
        idx_file = self.lane / "custom_proxy_index.txt"
        self.assertTrue(cfg_file.is_file())
        self.assertEqual(idx_file.read_text(encoding="utf-8"), "0")
        self.assertEqual(chain.get_egress_config()["custom_proxy"], "203.0.113.7:1080")
        idx_file.write_text("1", encoding="utf-8")
        self.assertEqual(chain.get_current_custom_entry()[1], 0)  # one entry -> modulo 1
        self.assertTrue(chain._proxy_index_file().samefile(idx_file) if idx_file.exists() else False)

    def test_strict_flag_follows_the_patched_lane_dir(self):
        with patch.dict(os.environ, {"OUC_STRICT_PROXY": ""}):
            self.assertFalse(chain._strict_proxy())
            (self.lane / "strict_proxy.flag").write_text("1", encoding="utf-8")
            self.assertTrue(chain._strict_proxy())


if __name__ == "__main__":
    unittest.main()
