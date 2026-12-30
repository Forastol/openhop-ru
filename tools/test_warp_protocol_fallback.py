"""Offline tests for automatic WARP protocol fallback (MASQUE <-> WireGuard)."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import ouc_common as oc  # noqa: E402
import warp_keeper  # noqa: E402


class ProtocolFallbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "dest"
        self.guard = self.root / "guard"
        self.dest.mkdir()
        self.guard.mkdir()
        self.enterContext(patch.object(oc, "DEST_DIR", self.dest))
        self.enterContext(patch.object(oc, "GUARD_DIR", self.guard))
        oc._protocol_fallback.update(protocol="", until=0.0)
        oc._hop_state.update(last_ip="", keys_at=0.0)
        self.addCleanup(lambda: oc._protocol_fallback.update(protocol="", until=0.0))

    def set_fallback_enabled(self, enabled: bool):
        (self.dest / "app_settings.json").write_text(
            json.dumps({"warp_protocol_fallback": enabled}), encoding="utf-8")

    def test_setting_defaults_on_and_can_be_turned_off(self):
        self.assertTrue(oc.protocol_fallback_allowed())
        self.set_fallback_enabled(False)
        self.assertFalse(oc.protocol_fallback_allowed())
        self.set_fallback_enabled(True)
        self.assertTrue(oc.protocol_fallback_allowed())

    def test_remembered_choice_expires_and_can_be_reset(self):
        self.assertEqual(oc.protocol_fallback_choice(), "")
        oc._protocol_fallback.update(protocol="wireguard", until=time.time() + 60)
        self.assertEqual(oc.protocol_fallback_choice(), "wireguard")
        oc.reset_warp_protocol_choice()
        self.assertEqual(oc.protocol_fallback_choice(), "")
        self.assertEqual(oc._protocol_fallback["protocol"], "")
        oc._protocol_fallback.update(protocol="masque", until=time.time() - 1)
        self.assertEqual(oc.protocol_fallback_choice(), "")

    def test_timeouts_are_short_for_fallback(self):
        self.assertLess(oc.PROTOCOL_FALLBACK_CONNECT_TIMEOUT, oc.HOP_CONNECT_TIMEOUT)
        self.assertLess(oc.PROTOCOL_FALLBACK_FINAL_TIMEOUT, oc.HOP_FINAL_TIMEOUT)

    def test_alternate_protocol_is_the_other_one(self):
        with patch.object(oc, "preferred_warp_protocol", return_value="masque"), \
                patch.object(oc, "get_warp_protocol", return_value="masque"):
            self.assertEqual(oc.alternate_warp_protocol(), "wireguard")
        with patch.object(oc, "preferred_warp_protocol", return_value="wireguard"), \
                patch.object(oc, "get_warp_protocol", return_value="wireguard"):
            self.assertEqual(oc.alternate_warp_protocol(), "masque")

    def test_preferred_success_does_not_switch_protocol(self):
        calls = []

        def inner(warp_bin, max_reg_tries=3, protocol=None, **kw):
            calls.append((protocol, kw))
            return "2a09:1::1"

        with patch.object(oc, "_hop_once_inner", side_effect=inner), \
                patch.object(oc, "preferred_warp_protocol", return_value="masque"), \
                patch.object(oc, "get_warp_protocol", return_value="masque"), \
                patch.object(oc, "apply_warp_mode") as apply, \
                patch.object(oc, "bump_egress_epoch"):
            self.assertEqual(oc.hop_once("warp-cli.exe"), "2a09:1::1")
        self.assertEqual(len(calls), 1)
        self.assertIsNone(calls[0][0])
        apply.assert_not_called()
        self.assertEqual(oc.protocol_fallback_choice(), "")

    def test_failed_protocol_falls_back_to_the_other(self):
        calls = []

        def inner(warp_bin, max_reg_tries=3, protocol=None, **kw):
            calls.append((protocol, kw))
            return "" if protocol is None else "2a09:1::2"

        with patch.object(oc, "_hop_once_inner", side_effect=inner), \
                patch.object(oc, "preferred_warp_protocol", return_value="masque"), \
                patch.object(oc, "get_warp_protocol", return_value="masque"), \
                patch.object(oc, "current_warp_scope", return_value="isolated"), \
                patch.object(oc, "apply_warp_mode") as apply, \
                patch.object(oc, "bump_egress_epoch"):
            self.assertEqual(oc.hop_once("warp-cli.exe"), "2a09:1::2")

        self.assertEqual([c[0] for c in calls], [None, "wireguard"])
        self.assertEqual(calls[1][1]["connect_timeout"], oc.PROTOCOL_FALLBACK_CONNECT_TIMEOUT)
        self.assertEqual(calls[1][1]["final_timeout"], oc.PROTOCOL_FALLBACK_FINAL_TIMEOUT)
        apply.assert_called_once_with("isolated", warp_bin="warp-cli.exe", protocol="wireguard")
        self.assertEqual(oc.protocol_fallback_choice(), "wireguard")

    def test_fallback_can_be_disabled(self):
        self.set_fallback_enabled(False)
        calls = []
        with patch.object(oc, "_hop_once_inner", side_effect=lambda *a, **k: calls.append(k) or ""), \
                patch.object(oc, "preferred_warp_protocol", return_value="masque"), \
                patch.object(oc, "get_warp_protocol", return_value="masque"), \
                patch.object(oc, "apply_warp_mode") as apply, \
                patch.object(oc, "bump_egress_epoch"):
            self.assertEqual(oc.hop_once("warp-cli.exe"), "")
        self.assertEqual(len(calls), 1)
        apply.assert_not_called()
        self.assertEqual(oc.protocol_fallback_choice(), "")

    def test_remembered_fallback_is_used_first_on_the_next_hop(self):
        oc._protocol_fallback.update(protocol="wireguard", until=time.time() + 60)
        calls = []

        def inner(warp_bin, max_reg_tries=3, protocol=None, **kw):
            calls.append(protocol)
            return "2a09:1::3"

        with patch.object(oc, "_hop_once_inner", side_effect=inner), \
                patch.object(oc, "preferred_warp_protocol", return_value="masque"), \
                patch.object(oc, "get_warp_protocol", return_value="masque"), \
                patch.object(oc, "apply_warp_mode") as apply, \
                patch.object(oc, "bump_egress_epoch"):
            self.assertEqual(oc.hop_once("warp-cli.exe"), "2a09:1::3")
        self.assertEqual(calls, ["wireguard"])
        apply.assert_not_called()

    def test_keeper_fallback_respects_the_setting(self):
        with patch.object(warp_keeper, "protocol_fallback_allowed", return_value=False), \
                patch.object(warp_keeper, "is_keeper_paused", return_value=False), \
                patch.object(warp_keeper, "ensure_warp_protocol") as ensure, \
                patch.object(warp_keeper, "apply_warp_mode") as apply, \
                patch.object(warp_keeper, "run_warp") as run:
            self.assertFalse(warp_keeper._try_protocol_fallback("warp-cli.exe", "isolated"))
        ensure.assert_not_called()
        apply.assert_not_called()
        run.assert_not_called()

    def test_keeper_fallback_switches_and_connects(self):
        log = self.root / "keeper.log"
        with patch.object(warp_keeper, "protocol_fallback_allowed", return_value=True), \
                patch.object(warp_keeper, "is_keeper_paused", return_value=False), \
                patch.object(warp_keeper, "preferred_warp_protocol", return_value="masque"), \
                patch.object(warp_keeper, "get_warp_protocol", return_value="masque"), \
                patch.object(warp_keeper, "ensure_warp_protocol") as ensure, \
                patch.object(warp_keeper, "apply_warp_mode") as apply, \
                patch.object(warp_keeper, "run_warp") as run, \
                patch.object(warp_keeper, "warp_status", return_value=(True, "", "Connected")), \
                patch.object(warp_keeper, "append_log"), \
                patch.object(warp_keeper, "KEEPER_LOG_FILE", log), \
                patch("egress_router.note") as note, \
                patch("time.sleep"):
            self.assertTrue(warp_keeper._try_protocol_fallback("warp-cli.exe", "isolated"))
        ensure.assert_called_once_with("wireguard", warp_bin="warp-cli.exe")
        apply.assert_called_once_with("isolated", warp_bin="warp-cli.exe", protocol="wireguard")
        run.assert_called_once_with(["connect"], warp_bin="warp-cli.exe")
        note.assert_called_once()


if __name__ == "__main__":
    unittest.main()
