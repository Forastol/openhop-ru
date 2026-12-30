"""Offline tests for the improved Tor status/blocked hint and prefetch (tor_manager + zen_guard)."""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

with patch.object(sys, "argv", [sys.argv[0], "--doctor"]):
    import tor_manager as tm  # noqa: E402
    import zen_guard as guard  # noqa: E402


class TorStatusTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "tor.log"
        self.enterContext(patch.object(tm, "TOR_LOG_FILE", self.log))
        self.enterContext(patch.object(tm, "find_tor_exe", return_value=Path("tor.exe")))
        self.enterContext(patch.object(tm, "is_portable_tor_running", return_value=True))
        self.enterContext(patch.object(tm, "get_active_tor_target", return_value=None))

    def write_log(self, text: str, age: float = 0.0):
        self.log.write_text(text, encoding="utf-8")
        if age:
            old = time.time() - age
            os.utime(self.log, (old, old))

    def test_stale_bootstrap_is_reported_as_blocked(self):
        self.write_log("Nov 01 10:00:00 [notice] Bootstrapped 10% (conn_done)\n", age=60)
        info = tm.tor_status_info()
        self.assertTrue(info["installed"])
        self.assertTrue(info["running"])
        self.assertFalse(info["active"])
        self.assertEqual(info["bootstrapped"], 10)
        self.assertTrue(info["blocked"])
        self.assertIn("Tor", info["message"])
        self.assertIn("10", info["message"])

    def test_recent_bootstrap_is_not_blocked_yet(self):
        self.write_log("Nov 01 10:00:00 [notice] Bootstrapped 25% (handshake)\n", age=0)
        info = tm.tor_status_info()
        self.assertFalse(info["blocked"])
        self.assertEqual(info["bootstrapped"], 25)
        self.assertIn("Tor", info["message"])

    def test_problem_bootstrapping_is_blocked_immediately(self):
        self.write_log("Nov 01 10:00:00 [warn] Problem bootstrapping. Stopping.\n", age=0)
        info = tm.tor_status_info()
        self.assertTrue(info["blocked"])
        self.assertIn("Tor", info["message"])

    def test_active_tor_is_never_reported_as_blocked(self):
        self.write_log("Nov 01 10:00:00 [notice] Bootstrapped 100% (done)\n", age=0)
        with patch.object(tm, "get_active_tor_target", return_value=("127.0.0.1", 9050)):
            info = tm.tor_status_info()
        self.assertTrue(info["active"])
        self.assertFalse(info["blocked"])
        self.assertEqual(info["message"], "")

    def test_stopped_tor_reports_not_running(self):
        self.enterContext(patch.object(tm, "is_portable_tor_running", return_value=False))
        info = tm.tor_status_info()
        self.assertFalse(info["running"])
        self.assertFalse(info["blocked"])


class TorPrefetchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(guard, "GUARD_LOG_FILE", self.root / "guard.log"))
        self.enterContext(patch.object(guard, "_tor_dl", {"thread": None, "ok": None, "msg": "", "at": 0}))

    def test_early_switch_thresholds(self):
        self.assertEqual(guard.TOR_PREFETCH_AT, 2)
        self.assertEqual(guard.TOR_EARLY_AT, 6)
        self.assertLess(guard.TOR_PREFETCH_AT, guard.TOR_EARLY_AT)
        self.assertLessEqual(guard.TOR_EARLY_AT, guard.FAILED_HOPS_MAX)

    def test_prefetch_starts_a_background_download_when_enabled(self):
        done = Mock(return_value=(True, "downloaded"))
        with patch.object(guard, "_tor_downloading", return_value=False), \
                patch.object(guard, "_auto_tor_enabled", return_value=True), \
                patch.object(guard, "_egress_mode", return_value="warp"), \
                patch.object(guard, "_tor_available", return_value=(False, "missing")), \
                patch("tor_manager.download_and_extract_tor", done):
            guard._prefetch_tor("test reason")
            thread = guard._tor_dl.get("thread")
            self.assertIsNotNone(thread)
            thread.join(3.0)
        done.assert_called_once()
        self.assertTrue(guard._tor_dl["ok"])
        self.assertEqual(guard._tor_dl["msg"], "downloaded")

    def test_prefetch_is_skipped_when_disabled_or_already_available(self):
        done = Mock(return_value=(True, "downloaded"))
        with patch.object(guard, "_auto_tor_enabled", return_value=False), \
                patch.object(guard, "_egress_mode", return_value="warp"), \
                patch.object(guard, "_tor_available", return_value=(False, "missing")), \
                patch("tor_manager.download_and_extract_tor", done):
            guard._prefetch_tor("off")
        with patch.object(guard, "_auto_tor_enabled", return_value=True), \
                patch.object(guard, "_egress_mode", return_value="tor"), \
                patch.object(guard, "_tor_available", return_value=(False, "missing")), \
                patch("tor_manager.download_and_extract_tor", done):
            guard._prefetch_tor("not warp")
        with patch.object(guard, "_auto_tor_enabled", return_value=True), \
                patch.object(guard, "_egress_mode", return_value="warp"), \
                patch.object(guard, "_tor_available", return_value=(True, "")), \
                patch("tor_manager.download_and_extract_tor", done):
            guard._prefetch_tor("already there")
        self.assertIsNone(guard._tor_dl.get("thread"))
        done.assert_not_called()

    def test_failed_prefetch_is_not_retried_for_ten_minutes(self):
        done = Mock(return_value=(False, "blocked"))
        with patch.object(guard, "_auto_tor_enabled", return_value=True), \
                patch.object(guard, "_egress_mode", return_value="warp"), \
                patch.object(guard, "_tor_available", return_value=(False, "missing")), \
                patch("tor_manager.download_and_extract_tor", done):
            guard._prefetch_tor("fail once")
            guard._tor_dl["thread"].join(3.0)
            self.assertFalse(guard._tor_dl["ok"])
            guard._prefetch_tor("too soon")
        done.assert_called_once()


if __name__ == "__main__":
    unittest.main()
