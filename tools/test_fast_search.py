"""Stage 1 of the faster, clearer IP search: quick WARP hop, cache of spent addresses, fast probe,
progress stages in the guard state / app health, and the aggressive mode switch.

    python tools\\test_fast_search.py     (temp LOCALAPPDATA, no network, no WARP, no OpenCode)
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ["LOCALAPPDATA"] = TMP.name
os.environ["USERPROFILE"] = TMP.name
os.environ["XDG_DATA_HOME"] = TMP.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ip_probe  # noqa: E402
import ouc_common  # noqa: E402
import pacing  # noqa: E402
import zen_guard as g  # noqa: E402

assert str(ip_probe.STATE_FILE).startswith(TMP.name), "must never use the real openhop folder"
assert str(g.GUARD_STATE_FILE).startswith(TMP.name)

SETTINGS = ouc_common.DEST_DIR / "app_settings.json"


class SettingsMixin:
    def write_settings(self, **data):
        SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS.write_text(json.dumps(data), encoding="utf-8")

    def clear_settings(self):
        SETTINGS.unlink(missing_ok=True)


class HopSpeed(unittest.TestCase):
    """hop_once: fast polling, short timeouts, rotate-keys only when needed."""

    def setUp(self):
        ouc_common._hop_state.update(last_ip="", keys_at=0.0)
        self.calls: list[tuple[str, ...]] = []
        self.status: list[tuple[bool, str, str]] = []
        self.sleeps: list[float] = []

    def fake_run(self, args, warp_bin=None, timeout=15.0):
        self.calls.append(tuple(args))
        if tuple(args) == ("-j", "status"):
            return 0, ""
        return 0, ""

    def fake_status(self, warp_bin=None):
        self.calls.append(("-j", "status"))
        return self.status.pop(0) if self.status else (True, "warp", "Connected")

    def hop(self, new_ip="2a09:bac5:1:1::1"):
        with patch.object(ouc_common, "run_warp", self.fake_run), \
                patch.object(ouc_common, "warp_status", self.fake_status), \
                patch.object(ouc_common, "get_egress_v6", lambda timeout=5.0: new_ip), \
                patch.object(ouc_common, "apply_warp_mode", lambda *a, **k: None), \
                patch.object(ouc_common, "bump_egress_epoch", lambda: None), \
                patch.object(ouc_common.time, "sleep", lambda s: self.sleeps.append(s)):
            return ouc_common.hop_once("warp-cli")

    def test_fast_connected_hop_polls_often_and_uses_short_timeouts(self):
        self.status = [(False, "", "Connecting"), (True, "warp", "Connected")]
        ip = self.hop()
        self.assertEqual(ip, "2a09:bac5:1:1::1")
        self.assertIn(("tunnel", "rotate-keys"), self.calls)
        self.assertIn(("tunnel", "endpoint", "reset"), self.calls)
        self.assertIn(("connect",), self.calls)
        self.assertTrue(self.sleeps and max(self.sleeps) <= 0.6, self.sleeps)
        self.assertLess(len(self.sleeps), 6, self.sleeps)

    def test_rotate_keys_is_not_repeated_for_every_fast_hop(self):
        self.status = [(True, "warp", "Connected")]
        self.hop("2a09:bac5:1:1::1")
        self.calls.clear()
        self.status = [(True, "warp", "Connected")]
        self.hop("2a09:bac5:2:2::1")
        self.assertNotIn(("tunnel", "rotate-keys"), self.calls)
        self.assertIn(("tunnel", "endpoint", "reset"), self.calls)

    def test_same_address_again_rotates_keys_next_time(self):
        self.status = [(True, "warp", "Connected")]
        self.hop("2a09:bac5:1:1::1")
        self.calls.clear()
        self.status = [(True, "warp", "Connected")]
        self.hop("2a09:bac5:1:1::1")   # same /64: the easy reset was not enough
        self.calls.clear()
        self.status = [(True, "warp", "Connected")]
        self.hop("2a09:bac5:3:3::1")
        self.assertIn(("tunnel", "rotate-keys"), self.calls)

    def test_missing_registration_is_detected_at_once(self):
        self.status = [(False, "", "Registration missing"), (True, "warp", "Connected")]
        ip = self.hop("2a09:bac5:4:4::1")
        self.assertEqual(ip, "2a09:bac5:4:4::1")
        self.assertIn(("registration", "new"), self.calls)
        self.assertLess(len(self.sleeps), 8, self.sleeps)


class SpentCache(unittest.TestCase):
    """ip_probe cache: remember used-up /64s and their return time."""

    def setUp(self):
        ip_probe.STATE_FILE.unlink(missing_ok=True)

    def test_remembered_spent_prefix_is_not_probed_again_until_back(self):
        back = time.time() + 3600
        ip_probe._remember_spent("2a09:bac5:1:2::99", back)
        self.assertTrue(ip_probe.is_spent("2a09:bac5:1:2::1"))
        self.assertFalse(ip_probe.is_spent("2a09:bac5:1:3::1"))
        self.assertAlmostEqual(ip_probe.spent_back_at("2a09:bac5:1:2::1"), back, places=3)

        with patch.object(ip_probe, "find_opencode_cli", side_effect=AssertionError("must not launch OpenCode")):
            t0 = time.time()
            verdict, note = ip_probe.check_ip("opencode/model", ip="2a09:bac5:1:2::1", wait=5)
        self.assertEqual(verdict, ip_probe.SPENT)
        self.assertTrue(note)
        self.assertLess(time.time() - t0, 0.5)
        self.assertAlmostEqual(ip_probe.last_back_at(), back, places=1)

    def test_expired_spent_entry_is_forgotten(self):
        ip_probe._remember_spent("2a09:bac5:9:9::1", time.time() - 1)
        self.assertFalse(ip_probe.is_spent("2a09:bac5:9:9::1"))
        self.assertEqual(ip_probe.spent_back_at("2a09:bac5:9:9::1"), 0.0)

    def test_unknown_back_time_is_kept_until_the_daily_reset(self):
        now = time.time()
        ip_probe._remember_spent("2a09:bac5:8:8::1", 0.0)
        until = ip_probe.spent_back_at("2a09:bac5:8:8::1")
        self.assertGreater(until, now)
        self.assertLessEqual(until, ouc_common.next_free_reset(now) + 1)

    def test_guard_skips_addresses_from_the_spent_cache(self):
        ip_probe._remember_spent("2a09:bac5:7:7::1", time.time() + 3600)
        state = g._default_state()
        self.assertTrue(g._is_burnt(state, "2a09:bac5:7:7::2"))
        self.assertFalse(g._is_burnt(state, "2a09:bac5:7:8::1"))


class ProbeSpeed(unittest.TestCase):
    def test_probe_defaults_are_fast(self):
        self.assertLessEqual(ip_probe.WAIT_SECONDS, 20)
        self.assertLessEqual(ip_probe.POLL_SECONDS, 0.3)


class Progress(SettingsMixin, unittest.TestCase):
    """The guard writes what stage the search is in; the app puts it in health.incident."""

    def setUp(self):
        self.state = g._default_state()
        g.GUARD_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.clear_settings()

    def tearDown(self):
        self.clear_settings()

    def rotate_warp(self, state):
        with patch.object(g, "_turbo_report", lambda m, a: None), \
                patch.object(g, "_turbo_sync", lambda _m: None), \
                patch.object(g, "get_egress_v6", lambda timeout=8.0: "2a09:bac5:1:1::1"), \
                patch.object(g, "hop_once", lambda _b: "2a09:bac5:2:2::1"), \
                patch.object(g, "warp_service_state", lambda: "running"), \
                patch.object(g, "keeper_pause_ctx", lambda *a, **k: contextlib.nullcontext()), \
                patch.object(g, "bump_egress_epoch", lambda: None), \
                patch.object(g, "_count_new_ip", lambda *a: None), \
                patch.object(g, "_dispatch_auto_resume", lambda _s: None), \
                patch.object(g, "_failed_in_a_row", lambda s, m: 2), \
                patch.object(g, "_hops_max", lambda *a, **k: 15), \
                patch.object(g, "_test_ip_first", lambda s, sids: self._probe(s, "spent")), \
                patch.object(g.time, "sleep", lambda _s: None):
            g._rotate_connection(state, "warp-cli", "warp", False, True)
        return state

    def _probe(self, state, verdict):
        g._note_progress(state, "probing", ip=str(state.get("current") or ""))
        g._note_progress(state, verdict, ip=str(state.get("current") or ""))
        return verdict

    def test_warp_rotation_sets_stage_ip_and_attempt(self):
        self.rotate_warp(self.state)
        p = self.state.get("progress") or {}
        self.assertEqual(p.get("ip"), "2a09:bac5:2:2::1")
        self.assertIn(p.get("stage"), ("spent", "connected"))
        self.assertEqual(p.get("attempt"), 3)
        self.assertEqual(p.get("max"), 15)

    def test_probe_sets_probing_then_result(self):
        self.state["current"] = "2a09:bac5:2:2::1"
        self.state["last_ok_hop"] = time.time()
        with patch.object(g, "_probe_model", lambda sids: "opencode/model"), \
                patch.object(ip_probe, "check_ip", lambda *a, **k: (ip_probe.SPENT, "used up")), \
                patch.object(g, "append_log", lambda *a, **k: None), \
                patch.object(g, "_usage_verdict", lambda v: None), \
                patch.object(g, "_heartbeat", lambda: None):
            verdict = g._test_ip_first(self.state, ["ses_a"])
        self.assertEqual(verdict, "spent")
        p = self.state.get("progress") or {}
        self.assertEqual(p.get("stage"), "spent")
        self.assertEqual(p.get("ip"), "2a09:bac5:2:2::1")

    def test_app_health_exposes_guard_progress(self):
        import openhop_app as app

        api = app.AvatarControlApi.__new__(app.AvatarControlApi)
        api._incident, api._incident_lock = {}, threading.Lock()
        api._startup_note = None
        now = int(time.time())
        walls = [now - 5]
        args = dict(warp_installed=True, warp_connected=False, rotating=True, spacing=False,
                    egress={"mode": "warp"}, keeper_running=True, guard_running=True, proxy_listening=True,
                    svc_wired=True, installed=True, recent_errors=[], last_hop=0, probe={"ok": True},
                    desktop_installed=True, cli_installed=False, path_wired=True, guard_hops_max=15,
                    guard_progress={"stage": "probing", "ip": "2a09:bac5:2:2::1", "attempt": 3, "max": 15,
                                    "at": now - 1})
        with patch.object(app, "_recent_wall_times", return_value=walls), \
                patch.object(api, "_failed_continues", return_value={}), \
                patch.object(api, "_stuck_chats", return_value=[]):
            health = api._build_health(**args)
        p = (health.get("incident") or {}).get("progress") or {}
        self.assertEqual(p.get("stage"), "probing")
        self.assertEqual(p.get("ip"), "2a09:bac5:2:2::1")
        self.assertEqual(p.get("attempt"), 3)


class AggressiveMode(SettingsMixin, unittest.TestCase):
    def tearDown(self):
        self.clear_settings()

    def test_pacing_is_unchanged_by_default(self):
        self.clear_settings()
        self.assertFalse(pacing.aggressive_enabled())
        with patch.object(pacing, "PACING_FILE", Path(TMP.name) / "pacing-test.db"), \
                patch.object(pacing.time, "time", return_value=1_800_000_000):
            now = 1_800_000_000
            for i in range(20):
                pacing.note_working(now - 100 + i)
            self.assertEqual(pacing.next_address_at("warp", now), now - 81 + 300)

    def test_aggressive_mode_shortens_pacing_and_pauses(self):
        self.write_settings(aggressive_mode=True)
        self.assertTrue(pacing.aggressive_enabled())
        with patch.object(pacing, "PACING_FILE", Path(TMP.name) / "pacing-test2.db"), \
                patch.object(pacing.time, "time", return_value=1_800_000_000):
            now = 1_800_000_000
            for i in range(20):
                pacing.note_working(now - 30 + i)
            self.assertEqual(pacing.next_address_at("warp", now), now - 11 + 60)

        state = {"last_ok_hop": now - 1, "hop_counted": now - 2, "failed_hops": 14, "failed_kind": "warp"}
        with patch.object(g, "_egress_mode", lambda: "warp"), \
                patch.object(g, "_hops_max", lambda *a, **k: 15), \
                patch.object(g, "append_log", lambda *a, **k: None), \
                patch.object(g, "_save_state", lambda s: None), \
                patch.object(g, "_usage", lambda *a, **k: None), \
                patch.object(g, "_uncount_unverified_ip", lambda *a: None):
            self.assertTrue(g._note_wall(state, now))
        self.assertEqual(state["backoff_until"], now + g.AGGRESSIVE_BACKOFF_SECONDS)
        self.assertLess(g.AGGRESSIVE_BACKOFF_SECONDS, g.BACKOFF_SECONDS)
        self.assertLess(g._hunt_gap_seconds(), g.HUNT_GAP_SECONDS)

    def test_search_harder_action_enables_aggressive_mode_and_kicks_the_guard(self):
        self.clear_settings()
        import openhop_app as app
        api = app.AvatarControlApi.__new__(app.AvatarControlApi)
        api._state_cache = {}
        kick = g.KICK_FILE
        kick.unlink(missing_ok=True)
        res = api.fix_issue("search_harder")
        self.assertTrue(res.get("ok"), res)
        data = json.loads(SETTINGS.read_text(encoding="utf-8"))
        self.assertTrue(data.get("aggressive_mode"))
        self.assertTrue(kick.is_file())
        kick.unlink(missing_ok=True)


class UiStrings(unittest.TestCase):
    def test_new_keys_exist_in_every_language(self):
        html = (Path(__file__).resolve().parents[1] / "src" / "ui" / "index.html").read_text(encoding="utf-8")
        keys = ["inc.stRotating", "inc.stProbing", "inc.stWorks", "inc.stSpent", "inc.stPaused",
                "inc.stIp", "ctl.aggressive", "ctl.aggressiveDesc"]
        for key in keys:
            self.assertEqual(html.count(f'"{key}":'), 3, key)
        self.assertIn('id="chkAggressive"', html)
        self.assertIn('id="btnKeepLooking"', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
