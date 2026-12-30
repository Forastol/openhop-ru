"""The report's leak check: "IP LEAK" only when OpenCode itself leaves with the PC's own address.
No network: every route is faked.

    python tools\\test_report_leak.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TMP = Path(tempfile.mkdtemp(prefix="openhop-report-leak-"))
os.environ["LOCALAPPDATA"] = str(TMP)
os.environ["USERPROFILE"] = str(TMP)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import report_bundle as rb  # noqa: E402

OWN = {"ok": True, "ip": "198.51.100.7", "warp": "off"}
WARP = {"ok": True, "ip": "2a09:bac1:1::1", "warp": "on"}
DOWN = {"ok": False, "error": "x"}


class Leak(unittest.TestCase):
    def check(self, proxy, opencode, connect=True, socks=WARP):
        def http(route, url=""):
            if url == rb.OPENCODE_TRACE_URL:
                self.asked = True
                return dict(opencode)
            return dict(proxy if route else OWN)

        self.asked = False
        with patch.object(rb, "_trace_http", http), patch.object(rb, "_trace_socks5", lambda _p: dict(socks)), \
                patch.object(rb, "_proxy_connect_ok", lambda *_a, **_k: connect):
            return rb.egress_check()

    def test_protected_route(self):
        out = self.check(WARP, WARP)
        self.assertIs(out["real_ip_leak"], False)
        self.assertFalse(self.asked, "no extra request when there's nothing to doubt")

    def test_slow_warp_other_sites_direct_opencode_protected(self):
        out = self.check(OWN, WARP)
        self.assertIs(out["real_ip_leak"], False)
        self.assertIs(out["other_sites_go_direct"], True)
        self.assertIs(out["opencode_held_back"], False)
        self.assertEqual(out["routes"]["opencode_ai"]["warp"], "on")

    def test_opencode_blocked(self):
        out = self.check(OWN, DOWN, connect=False, socks=DOWN)
        self.assertIs(out["real_ip_leak"], False)
        self.assertIs(out["opencode_held_back"], True)

    def test_a_real_leak_is_still_a_leak(self):
        self.assertIs(self.check(OWN, OWN)["real_ip_leak"], True)

    def test_let_out_but_unreadable_is_unknown(self):
        self.assertIsNone(self.check(OWN, DOWN, connect=True)["real_ip_leak"])

    def test_egress_info_never_includes_proxy_urls_or_configs(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "egress_mode.json"
            cfg.write_text(json.dumps({"mode": "custom",
                                       "custom_proxy": "http://user:secret@proxy.example:6500"}),
                           encoding="utf-8")
            with patch.object(rb, "EGRESS_FILE", cfg), patch.object(rb, "STRICT_FLAG", Path(td) / "nope"):
                out = rb.egress_info()
        self.assertEqual(out["custom_proxy_count"], 1)
        self.assertNotIn("secret", json.dumps(out))
        self.assertNotIn("proxy.example", json.dumps(out))

    def test_report_omits_wireguard_configs_and_redacts_current_ip(self):
        conf = rb.DEST_DIR / "wireguard" / "configs" / "x.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text("[Interface]\nPrivateKey = SUPERSECRETKEY1234567890\n[Peer]\n"
                        "Endpoint = 45.83.220.15:51820\n", encoding="utf-8")
        fake_egress = {"mode": "vpn", "warp_scope": "isolated", "custom_type": "", "custom_proxy_count": 0,
                       "strict_proxy_flag": False, "vpn_app": "wireguard"}
        fake_guard = {"found": True, "hops": 0, "failed_hops": 0, "backoff_until": 0, "backoff_active": False,
                      "backoff_left_s": 0, "blacklist_count": 0, "blacklist_families": {},
                      "current": "45.83.220.15", "last_hop": 0, "last_hop_age": "", "last_ok_hop_age": "",
                      "pending_count": 0, "resumed_count": 0}
        warp = {"found": False, "status": "warp-cli not found", "settings": [], "mode": "", "protocol": "",
                "service": ""}
        with patch.object(rb, "warp_info", lambda: dict(warp)), \
                patch.object(rb, "egress_info", lambda: dict(fake_egress)), \
                patch.object(rb, "guard_summary", lambda: dict(fake_guard)), \
                patch.object(rb, "tor_info", lambda: {}), patch.object(rb, "heartbeat_ages", lambda: {}), \
                patch.object(rb, "free_limit_rows", lambda n=20: []), patch.object(rb, "sign_in_tasks", lambda: {}), \
                patch.object(rb, "_opencode_install", lambda: ""), patch.object(rb, "_continue_info", lambda: ""), \
                patch.object(rb, "opencode_errors", lambda n=80: []), patch.object(rb, "_tail", lambda *a, **k: []):
            rep = rb.collect(live=False)
        self.assertNotIn("SUPERSECRETKEY", rep["text"])
        self.assertNotIn("45.83.220.15", rep["text"])
        self.assertNotIn("45.83.220.15", json.dumps(rep["summary"]))


if __name__ == "__main__":
    unittest.main(verbosity=1)
