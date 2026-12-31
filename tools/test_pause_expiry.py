"""Pause end time, turning openhop off while workers run, and the pause file keeping what was on.

Offline: temp LOCALAPPDATA, no workers or network are started.

    python tools\\test_pause_expiry.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

TMP = Path(tempfile.mkdtemp(prefix="openhop-pause-expiry-"))
os.environ["LOCALAPPDATA"] = str(TMP)
os.environ["USERPROFILE"] = str(TMP)
os.environ["XDG_DATA_HOME"] = str(TMP)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import openhop_app as app  # noqa: E402
import ouc_common as common  # noqa: E402
import warp_keeper as keeper  # noqa: E402
import zen_guard as guard  # noqa: E402

assert str(common.OFF_FILE).startswith(str(TMP)), "must never use the real openhop folder"


class PauseFile(unittest.TestCase):
    def setUp(self):
        common.OFF_FILE.parent.mkdir(parents=True, exist_ok=True)
        common.OFF_FILE.unlink(missing_ok=True)

    def tearDown(self):
        common.OFF_FILE.unlink(missing_ok=True)

    def write(self, data: dict) -> None:
        common.OFF_FILE.write_text(json.dumps(data), encoding="utf-8")

    def test_off_without_end_time_stays_off(self):
        self.write({"since": time.time()})
        self.assertTrue(common.is_openhop_off())

    def test_pause_ends_even_when_nobody_cleared_the_file(self):
        self.write({"since": time.time() - 120, "until": time.time() - 1})
        self.assertFalse(common.is_openhop_off())

    def test_active_pause_is_off(self):
        self.write({"since": time.time(), "until": time.time() + 600})
        self.assertTrue(common.is_openhop_off())


class Resume(unittest.TestCase):
    def setUp(self):
        common.OFF_FILE.parent.mkdir(parents=True, exist_ok=True)
        common.OFF_FILE.unlink(missing_ok=True)
        self.api = object.__new__(app.AvatarControlApi)
        self.api.set_openhop_on = Mock(return_value={"ok": True, "off": False, "message": "on"})

    def tearDown(self):
        common.OFF_FILE.unlink(missing_ok=True)

    def test_an_ended_pause_is_restored(self):
        common.OFF_FILE.write_text(json.dumps({"since": time.time() - 120, "until": time.time() - 1}), encoding="utf-8")
        res = self.api.resume_if_pause_over()
        self.assertEqual(res, {"ok": True, "off": False, "message": "on"})
        self.api.set_openhop_on.assert_called_once_with(True)

    def test_an_active_pause_waits(self):
        common.OFF_FILE.write_text(json.dumps({"since": time.time(), "until": time.time() + 600}), encoding="utf-8")
        self.assertIsNone(self.api.resume_if_pause_over())
        self.api.set_openhop_on.assert_not_called()

    def test_a_plain_off_is_never_auto_restored(self):
        common.OFF_FILE.write_text(json.dumps({"since": time.time()}), encoding="utf-8")
        self.assertIsNone(self.api.resume_if_pause_over())

    def test_turning_off_again_keeps_what_was_on_before(self):
        # Expired pause file still knows keeper was on and guard was off before the pause.
        common.OFF_FILE.write_text(json.dumps({"since": 111.0, "was_on": {"keeper": True, "guard": False},
                                               "until": time.time() - 10}), encoding="utf-8")
        api = object.__new__(app.AvatarControlApi)
        api._action_lock = threading.Lock()
        api._fallback_proxy = None
        api.toggle_worker = Mock(return_value={"ok": True})
        api.toggle_desktop_service_proxy = Mock(return_value={"ok": True})
        with patch.object(app, "is_killswitch_installed", return_value=False):
            res = api.set_openhop_on(False, until=time.time() + 600)
        self.assertTrue(res.get("ok"))
        saved = json.loads(common.OFF_FILE.read_text(encoding="utf-8"))
        self.assertEqual(saved["was_on"], {"keeper": True, "guard": False})
        self.assertEqual(saved["since"], 111.0)


class WorkerStops(unittest.TestCase):
    def setUp(self):
        common.OFF_FILE.parent.mkdir(parents=True, exist_ok=True)
        common.OFF_FILE.unlink(missing_ok=True)
        (common.DEST_DIR / "guard.disabled").unlink(missing_ok=True)
        (common.DEST_DIR / "keeper.disabled").unlink(missing_ok=True)

    def tearDown(self):
        common.OFF_FILE.unlink(missing_ok=True)

    def test_guard_exits_when_turned_off_while_running(self):
        def sleep_and_switch_off(_seconds):
            common.OFF_FILE.write_text(json.dumps({"since": time.time()}), encoding="utf-8")

        with patch.object(guard, "acquire_mutex", return_value=object()), \
                patch.object(guard, "_load_state", return_value=guard._default_state()), \
                patch.object(guard, "_backfill_good_hops", lambda _s: None), \
                patch.object(guard, "_rescue_stuck_at_start", lambda *a, **k: None), \
                patch.object(guard, "find_warp_cli", lambda: None), \
                patch.object(guard.time, "sleep", sleep_and_switch_off), \
                patch.object(guard, "append_log", lambda _f, m: logs.append(m)):
            logs = []
            self.assertEqual(guard.main(), 0)
        self.assertIn("turned off", " ".join(logs))

    def test_keeper_exits_when_turned_off_while_running(self):
        logs = []

        class NoThread:
            def __init__(self, *a, **k):
                pass

            def start(self):
                pass

        # First call is the start-up check (on), second is the loop (turned off meanwhile).
        with patch.object(common, "is_openhop_off", side_effect=[False, True]), \
                patch.object(keeper, "acquire_mutex", return_value=object()), \
                patch.object(keeper, "find_warp_cli", lambda: None), \
                patch.object(keeper, "_heartbeat", lambda: None), \
                patch.object(keeper, "_port_listening", lambda _p: True), \
                patch.object(keeper.threading, "Thread", NoThread), \
                patch.object(keeper, "append_log", lambda _f, m: logs.append(m)), \
                patch("service_wiring.install_session_end_cleanup", lambda *a, **k: None):
            self.assertEqual(keeper.main(), 0)
        self.assertIn("turned off", " ".join(logs))


if __name__ == "__main__":
    unittest.main(verbosity=1)
