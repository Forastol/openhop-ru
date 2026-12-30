"""Offline tests for the health-scored egress route registry (egress_router.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import egress_router  # noqa: E402
import ouc_common as oc  # noqa: E402
import proxy_chain as chain  # noqa: E402


class EgressRouterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lane = self.root / "lane"
        self.dest = self.root / "dest"
        self.lane.mkdir()
        self.dest.mkdir()
        self.settings = self.dest / "app_settings.json"
        self.enterContext(patch.multiple(chain, LANE_DIR=self.lane, ensure_dirs=lambda: None))
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        self.reset_router()

    def reset_router(self):
        egress_router._STATE = None
        egress_router._STATE_PATH = ""
        egress_router._DIRTY = False
        egress_router._LAST_SAVE = 0.0

    def write_settings(self, data: dict):
        self.settings.write_text(json.dumps(data), encoding="utf-8")

    def test_unknown_routes_are_neutral_and_rank_keeps_order(self):
        self.assertEqual(egress_router.score("warp"), 50.0)
        self.assertEqual(egress_router.score("tor"), 50.0)
        self.assertEqual(egress_router.rank(["warp", "tor", "clean"]), ["warp", "tor", "clean"])
        self.assertEqual(egress_router.best(["warp", "tor"]), "warp")
        self.assertEqual(egress_router.best([]), "")

    def test_fast_reliable_route_ranks_above_slow_one(self):
        egress_router.note("warp", True, 40.0)
        egress_router.note("warp", True, 45.0)
        egress_router.note("tor", True, 2500.0)
        egress_router.note("tor", True, 2600.0)
        egress_router.flush()
        self.assertGreater(egress_router.score("warp"), egress_router.score("tor"))
        self.assertEqual(egress_router.rank(["tor", "warp"]), ["warp", "tor"])
        self.assertEqual(egress_router.best(["tor", "warp"]), "warp")
        snap = egress_router.snapshot()
        self.assertEqual(snap["warp"]["ok"], 2)
        self.assertEqual(snap["tor"]["ok"], 2)
        self.assertGreater(snap["warp"]["score"], snap["tor"]["score"])
        self.assertTrue((self.lane / "egress_health.json").is_file())

    def test_failures_penalize_and_route_recovers_after_success(self):
        egress_router.note("custom:dead:1", False, 500.0)
        self.assertFalse(egress_router.penalized("custom:dead:1"))
        egress_router.note("custom:dead:1", False, 500.0)
        self.assertTrue(egress_router.penalized("custom:dead:1"))
        self.assertLess(egress_router.score("custom:dead:1"), 50.0)
        self.assertEqual(egress_router.rank(["custom:dead:1", "custom:ok:2"]),
                         ["custom:ok:2", "custom:dead:1"])
        egress_router.note("custom:dead:1", True, 120.0)
        self.assertFalse(egress_router.penalized("custom:dead:1"))
        self.assertGreater(egress_router.score("custom:dead:1"), 50.0)

    def test_health_scoring_can_be_disabled(self):
        self.write_settings({"egress_health": False})
        self.assertFalse(egress_router.health_enabled())
        egress_router.note("warp", True, 10.0)
        self.assertEqual(egress_router.score("warp"), 50.0)

    def test_fallback_seconds_is_clamped_and_configurable(self):
        self.assertEqual(egress_router.fallback_seconds(), 4.0)
        self.write_settings({"egress_fallback_seconds": 7.5})
        self.assertEqual(egress_router.fallback_seconds(), 7.5)
        self.write_settings({"egress_fallback_seconds": 0.01})
        self.assertEqual(egress_router.fallback_seconds(), 0.5)
        self.write_settings({"egress_fallback_seconds": 999})
        self.assertEqual(egress_router.fallback_seconds(), 30.0)
        self.write_settings({"egress_fallback_seconds": "oops"})
        self.assertEqual(egress_router.fallback_seconds(), 4.0)

    def test_route_key_helpers(self):
        self.assertEqual(egress_router.warp_route(), "warp")
        self.assertEqual(egress_router.tor_route(), "tor")
        self.assertEqual(egress_router.clean_route(), "clean")
        self.assertEqual(egress_router.clean_route("1.2.3.4:2408"), "clean:1.2.3.4:2408")
        self.assertEqual(egress_router.custom_route("host:1080"), "custom:host:1080")
        self.assertEqual(egress_router.vpn_route("norton"), "vpn:norton")
        self.assertEqual(egress_router.vpn_route(), "vpn")

    def test_state_file_follows_a_newly_patched_lane_dir(self):
        egress_router.note("warp", True, 20.0)
        egress_router.flush()
        self.assertTrue((self.lane / "egress_health.json").is_file())

        other = self.root / "lane2"
        other.mkdir()
        with patch.object(chain, "LANE_DIR", other):
            self.assertEqual(egress_router.score("warp"), 50.0)
            egress_router.note("tor", True, 100.0)
            egress_router.flush()
            self.assertTrue((other / "egress_health.json").is_file())
            self.assertIn("tor", egress_router.snapshot())
            self.assertNotIn("warp", egress_router.snapshot())

    def test_reset_clears_scores(self):
        egress_router.note("warp", True, 20.0)
        self.assertGreater(egress_router.score("warp"), 50.0)
        egress_router.reset()
        self.assertEqual(egress_router.score("warp"), 50.0)


if __name__ == "__main__":
    unittest.main()
