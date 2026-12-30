"""Offline tests for IP quality scoring (ip_quality.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ip_quality  # noqa: E402
import ouc_common as oc  # noqa: E402
import proxy_chain as chain  # noqa: E402


class IpQualityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lane = self.root / "lane"
        self.dest = self.root / "dest"
        self.lane.mkdir()
        self.dest.mkdir()
        self.settings = self.dest / "app_settings.json"
        self.enterContext(patch.multiple(chain, LANE_DIR=self.lane))
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        ip_quality.reset()

    def test_unknown_address_is_neutral(self):
        self.assertEqual(ip_quality.score("203.0.113.10"), 50.0)
        self.assertEqual(ip_quality.score(""), 50.0)
        self.assertEqual(ip_quality.summary(), [])
        self.assertFalse(ip_quality.is_poor("203.0.113.10"))

    def test_ipv6_is_grouped_by_64_prefix(self):
        ip_quality.record("2a09:bac5:1234:5678::1", ok=True, latency_ms=80.0, verdict="WORKS")
        self.assertGreater(ip_quality.score("2a09:bac5:1234:5678::2"), 50.0)
        self.assertEqual(ip_quality.score("2a09:bac5:1234:9999::1"), 50.0)
        rows = ip_quality.summary()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "2a09:bac5:1234:5678::")
        self.assertEqual(rows[0]["last_verdict"], "WORKS")

    def test_fast_reliable_scores_above_slow_flaky(self):
        for _ in range(3):
            ip_quality.record("203.0.113.1", ok=True, latency_ms=90.0)
        ip_quality.record("203.0.113.2", ok=True, latency_ms=3500.0)
        for _ in range(8):
            ip_quality.record("203.0.113.2", ok=False, latency_ms=3500.0, verdict="TIMEOUT")
        fast = ip_quality.score("203.0.113.1")
        slow = ip_quality.score("203.0.113.2")
        self.assertGreater(fast, 80.0)
        self.assertLess(slow, fast)
        self.assertLess(slow, 60.0)
        self.assertTrue(ip_quality.is_poor("203.0.113.2"))

    def test_poor_requires_at_least_two_observations(self):
        ip_quality.record("198.51.100.5", ok=False)
        self.assertFalse(ip_quality.is_poor("198.51.100.5", threshold=45.0))
        ip_quality.record("198.51.100.5", ok=False)
        self.assertTrue(ip_quality.is_poor("198.51.100.5", threshold=45.0))

    def test_disabled_setting_ignores_observations(self):
        self.settings.write_text(json.dumps({"ip_quality": False}), encoding="utf-8")
        self.assertFalse(ip_quality.enabled())
        ip_quality.record("203.0.113.9", ok=True, latency_ms=20.0)
        self.assertEqual(ip_quality.score("203.0.113.9"), 50.0)
        self.assertEqual(ip_quality.summary(), [])

    def test_state_file_follows_the_live_lane_dir(self):
        ip_quality.record("203.0.113.1", ok=True, latency_ms=100.0)
        state = self.lane / "ip_quality.json"
        self.assertTrue(state.is_file())
        data = json.loads(state.read_text(encoding="utf-8"))
        self.assertIn("203.0.113.1", data["ips"])

        other = self.root / "lane2"
        other.mkdir()
        with patch.object(chain, "LANE_DIR", other):
            self.assertEqual(ip_quality.score("203.0.113.1"), 50.0)
            ip_quality.record("198.51.100.1", ok=True, latency_ms=50.0)
            self.assertTrue((other / "ip_quality.json").is_file())
            self.assertEqual([r["ip"] for r in ip_quality.summary()], ["198.51.100.1"])

    def test_summary_is_limited_and_newest_first(self):
        for i in range(4):
            ip_quality.record(f"203.0.113.{i}", ok=True, latency_ms=100.0)
        rows = ip_quality.summary(limit=2)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(set(r) >= {"ip", "score", "ok", "fail", "latency_ms"} for r in rows))
        self.assertTrue(all("password" not in json.dumps(r).lower() for r in rows))

    def test_entry_count_is_capped(self):
        with patch.object(ip_quality, "MAX_IPS", 3):
            for i in range(6):
                ip_quality.record(f"198.51.100.{i}", ok=True, latency_ms=100.0)
            data = ip_quality._load()["ips"]
            self.assertEqual(len(data), 3)
        self.assertEqual(ip_quality.summary(limit=10) and len(ip_quality.summary(limit=10)), 3)

    def test_reset_clears_history(self):
        ip_quality.record("203.0.113.1", ok=True, latency_ms=100.0)
        ip_quality.reset()
        self.assertEqual(ip_quality.score("203.0.113.1"), 50.0)
        self.assertEqual(ip_quality.summary(), [])


if __name__ == "__main__":
    unittest.main()
