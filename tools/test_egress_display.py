"""Exit-IP card in custom-proxy mode: stays visible without WARP and follows background node rotations.

Offline: network and proxy entry are mocked.
"""

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
with patch.object(sys, "argv", [sys.argv[0], "--doctor"]):
    import openhop_app as app
    import proxy_chain as chain


def _fresh_api():
    api = object.__new__(app.AvatarControlApi)
    api._egress_lock = threading.Lock()
    api._egress_v6 = ""
    api._egress_checking = False
    api._egress_refresh_pending = False
    api._egress_failed = False
    api._last_egress_ts = 0.0
    api._last_egress_node = ""
    api._last_local_v6 = ""
    return api


def _entry(idx: int, total: int = 3):
    hosts = (("proxy.example", 6500), ("second.example", 6501), ("third.example", 6502))
    host, port = hosts[idx % len(hosts)]
    return {"host": host, "port": port, "user": "", "password": "", "scheme": ""}, idx, total


class EgressDisplayTests(unittest.TestCase):
    def setUp(self):
        self.api = _fresh_api()
        self.api._refresh_egress_async = Mock()

    def _update(self, force=False, scope="isolated", warp_connected=False, local_v6=""):
        self.api._update_egress_check(force, scope, warp_connected, local_v6)

    def _patch_node(self, idx):
        entry, i, total = _entry(idx)
        return patch.multiple(chain, get_egress_config=Mock(return_value={"mode": "custom"}),
                              get_current_custom_entry=Mock(return_value=(entry, i, total)))

    def test_custom_exit_is_checked_even_when_warp_is_disconnected(self):
        with self._patch_node(0):
            self._update(warp_connected=False)
        self.api._refresh_egress_async.assert_called_once_with(force=True)
        self.assertEqual(self.api._last_egress_node, "proxy.example:6500#0/3")

    def test_custom_exit_is_not_cleared_by_a_disconnected_warp(self):
        self.api._last_egress_node = "proxy.example:6500#0/3"
        self.api._egress_v6 = "203.0.113.12"
        self.api._last_egress_ts = time.time()
        with self._patch_node(0):
            self._update(warp_connected=False)
        self.assertEqual(self.api._egress_v6, "203.0.113.12")
        # Periodic re-check is requested without forcing (it is throttled to ~25 s).
        self.api._refresh_egress_async.assert_called_once_with(force=False)

    def test_guard_rotation_to_the_next_node_forces_a_new_check(self):
        self.api._last_egress_node = "proxy.example:6500#0/3"
        self.api._egress_v6 = "203.0.113.12"
        with self._patch_node(1):
            self._update(warp_connected=False)
        self.assertEqual(self.api._egress_v6, "", "the previous node's IP must not stay on screen")
        self.assertEqual(self.api._last_egress_node, "second.example:6501#1/3")
        self.api._refresh_egress_async.assert_called_once_with(force=True)

    def test_warp_mode_still_clears_the_ip_when_warp_is_down(self):
        self.api._egress_v6 = "2a09:bac5:1111:2::7"
        with patch.object(chain, "get_egress_config", return_value={"mode": "warp"}):
            self._update(scope="isolated", warp_connected=False)
        self.assertEqual(self.api._egress_v6, "")

    def test_tor_exit_is_not_cleared_by_a_disconnected_warp(self):
        self.api._egress_v6 = "185.220.101.1"
        with patch.object(chain, "get_egress_config", return_value={"mode": "tor"}):
            self._update(warp_connected=False)
        self.assertEqual(self.api._egress_v6, "185.220.101.1")


class EgressRefreshTests(unittest.TestCase):
    def test_force_during_an_inflight_check_runs_again_and_skips_the_stale_result(self):
        api = _fresh_api()
        first_started = threading.Event()
        release_first = threading.Event()
        calls = []

        def fake_get(timeout=6.0):
            calls.append(timeout)
            if len(calls) == 1:
                first_started.set()
                release_first.wait(5)
                return "198.51.100.1"
            return "198.51.100.2"

        with patch.object(app, "get_egress_v6", fake_get):
            api._refresh_egress_async(force=True)
            self.assertTrue(first_started.wait(5))
            api._refresh_egress_async(force=True)  # node changed while the old check was running
            release_first.set()
            deadline = time.time() + 5
            while api._egress_checking and time.time() < deadline:
                time.sleep(0.01)

        self.assertFalse(api._egress_checking)
        self.assertEqual(len(calls), 2)
        self.assertEqual(api._egress_v6, "198.51.100.2")
        self.assertFalse(api._egress_failed)

    def test_failed_check_marks_failure_and_clears_the_ip(self):
        api = _fresh_api()
        api._egress_v6 = "198.51.100.1"
        with patch.object(app, "get_egress_v6", side_effect=OSError("boom")):
            api._refresh_egress_async(force=True)
            deadline = time.time() + 5
            while api._egress_checking and time.time() < deadline:
                time.sleep(0.01)
        self.assertEqual(api._egress_v6, "")
        self.assertTrue(api._egress_failed)
        self.assertFalse(api._egress_checking)


if __name__ == "__main__":
    unittest.main()
