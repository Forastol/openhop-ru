"""Offline tests for optional parallel WARP profiles (warp_profiles.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ouc_common as oc  # noqa: E402
import proxy_chain as chain  # noqa: E402
import warp_profiles as wp  # noqa: E402


class WarpProfilesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.lane = self.root / "lane"
        self.dest = self.root / "dest"
        self.live = self.root / "live"
        for p in (self.lane, self.dest, self.live):
            p.mkdir()
        self.settings = self.dest / "app_settings.json"
        self.enterContext(patch.multiple(chain, LANE_DIR=self.lane))
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        self.enterContext(patch.object(wp, "_find_live_dir", return_value=self.live))
        self.write_live("v0")

    def write_settings(self, data: dict):
        self.settings.write_text(json.dumps(data), encoding="utf-8")

    def write_live(self, value: str, name: str = "conf.json"):
        (self.live / name).write_text(value, encoding="utf-8")

    def saved_value(self, index: int) -> str:
        return (self.lane / "warp_profiles" / f"profile_{index}" / "conf.json").read_text(encoding="utf-8")

    def test_disabled_by_default(self):
        self.assertFalse(wp.enabled())
        self.assertEqual(wp.profile_count(), 2)
        self.assertEqual(wp.before_hop("warp-cli.exe"), "")
        self.assertFalse((self.lane / "warp_profiles").exists())
        status = wp.status()
        self.assertEqual(status, {"enabled": False, "count": 2, "current": 0,
                                  "slots": [{"index": 0, "saved": False}, {"index": 1, "saved": False}]})

    def test_count_is_clamped(self):
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": 1})
        self.assertTrue(wp.enabled())
        self.assertEqual(wp.profile_count(), 2)
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": 9})
        self.assertEqual(wp.profile_count(), 4)
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": "bad"})
        self.assertEqual(wp.profile_count(), 2)

    def test_capture_and_restore_skip_logs_and_large_files(self):
        self.write_live("small")
        self.write_live("log", "warp.log")
        self.write_live("x" * 300, "big.dat")
        (self.live / "nested").mkdir()
        (self.live / "nested" / "inner.txt").write_text("inner", encoding="utf-8")
        with patch.object(wp, "MAX_PROFILE_FILE_BYTES", 100):
            self.assertTrue(wp.capture_profile(0))
            prof = self.lane / "warp_profiles" / "profile_0"
            self.assertEqual((prof / "conf.json").read_text(encoding="utf-8"), "small")
            self.assertEqual((prof / "nested" / "inner.txt").read_text(encoding="utf-8"), "inner")
            self.assertFalse((prof / "warp.log").exists())
            self.assertFalse((prof / "big.dat").exists())

        self.write_live("changed")
        self.assertTrue(wp.restore_profile(0))
        self.assertEqual((self.live / "conf.json").read_text(encoding="utf-8"), "small")

    def test_hop_cycle_saves_creates_and_cycles_profiles(self):
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": 3})
        calls = []

        def fake_warp(args, **kwargs):
            calls.append(list(args))
            if args == ["registration", "new"]:
                n = sum(1 for c in calls if c == ["registration", "new"])
                self.write_live(f"new{n}")
            return 0, ""

        with patch.object(oc, "run_warp", side_effect=fake_warp):
            first = wp.before_hop("warp-cli.exe")
            self.assertIn("1/3", first)
            self.assertEqual(self.saved_value(0), "v0")
            state = json.loads((self.lane / "warp_profiles" / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["current"], 0)

            second = wp.before_hop("warp-cli.exe")
            self.assertIn("2/3", second)
            self.assertEqual(self.saved_value(1), "new1")
            state = json.loads((self.lane / "warp_profiles" / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["current"], 1)
            self.assertEqual(calls, [["registration", "new"]])

            third = wp.before_hop("warp-cli.exe")
            self.assertIn("3/3", third)
            self.assertEqual(self.saved_value(2), "new2")

            fourth = wp.before_hop("warp-cli.exe")
            self.assertIn("1/3", fourth)
            self.assertEqual((self.live / "conf.json").read_text(encoding="utf-8"), "v0")
            state = json.loads((self.lane / "warp_profiles" / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["current"], 0)
            self.assertEqual(len(calls), 2)

            wp.after_hop(True)
            state = json.loads((self.lane / "warp_profiles" / "state.json").read_text(encoding="utf-8"))
            self.assertTrue(state["profiles"]["0"].get("ok"))
            wp.after_hop(False)

        status = wp.status()
        self.assertTrue(status["enabled"])
        self.assertEqual(status["count"], 3)
        self.assertEqual(status["current"], 0)
        self.assertTrue(all(slot["saved"] for slot in status["slots"]))

    def test_failed_registration_keeps_current_profile(self):
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": 2})
        with patch.object(oc, "run_warp", return_value=(1, "blocked")) as run:
            self.assertIn("1/2", wp.before_hop("warp-cli.exe"))
            self.assertEqual(wp.before_hop("warp-cli.exe"), "")
        run.assert_called_once_with(["registration", "new"], warp_bin="warp-cli.exe", timeout=10.0)
        state = json.loads((self.lane / "warp_profiles" / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["current"], 0)
        self.assertFalse((self.lane / "warp_profiles" / "profile_1").exists())

    def test_no_live_client_means_no_profile_work(self):
        self.write_settings({"parallel_warp_profiles": True})
        with patch.object(wp, "_find_live_dir", return_value=None):
            self.assertEqual(wp.before_hop("warp-cli.exe"), "")
            self.assertFalse(wp.capture_profile(0))

    def test_state_follows_the_live_lane_dir(self):
        self.write_settings({"parallel_warp_profiles": True, "warp_profiles_count": 2})
        with patch.object(oc, "run_warp", return_value=(0, "")):
            wp.before_hop("warp-cli.exe")
        self.assertTrue((self.lane / "warp_profiles" / "profile_0").is_dir())
        other = self.root / "lane2"
        other.mkdir()
        with patch.object(chain, "LANE_DIR", other):
            self.assertEqual(wp.profile_count(), 2)
            self.assertTrue(wp.status()["enabled"])
            self.assertFalse(any(slot["saved"] for slot in wp.status()["slots"]))
            self.assertTrue(wp.capture_profile(0))
            self.assertTrue((other / "warp_profiles" / "profile_0").is_dir())


if __name__ == "__main__":
    unittest.main()
