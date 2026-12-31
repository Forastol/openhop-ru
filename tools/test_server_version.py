"""Offline tests: the Russian build reports its upstream version to openhop.cfd (ranking + notices gate)."""

import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import notices  # noqa: E402
import ouc_common as oc  # noqa: E402
import rank  # noqa: E402


class FakeResponse:
    def __init__(self, body: bytes, url: str = "https://openhop.cfd/api/test"):
        self._body = body
        self._url = url
        self.status = 200

    def read(self, n: int = -1) -> bytes:
        return self._body if n is None or n < 0 else self._body[:n]

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ServerVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_display_version_stays_russian_build_version(self):
        self.assertEqual(oc.VERSION, "2.0.1")
        self.assertEqual(oc.SERVER_VERSION, "4.1.4")
        self.assertGreaterEqual(tuple(int(x) for x in oc.SERVER_VERSION.split(".")), (4, 1, 4))

    def test_rank_uses_upstream_version_in_user_agent(self):
        seen = {}

        def fake_open(req, timeout=None):
            seen["ua"] = req.get_header("User-agent")
            return FakeResponse(json.dumps({"ok": True}).encode("utf-8"))

        with patch.object(rank.urllib.request, "urlopen", side_effect=fake_open):
            out = rank._call("GET", "/board?kind=nocache&period=week", auth=False)
        self.assertTrue(out["ok"])
        self.assertEqual(seen["ua"], f"openhop/{oc.SERVER_VERSION}")
        self.assertNotEqual(seen["ua"], f"openhop/{oc.VERSION}")

    def test_rank_passes_update_required_error_through(self):
        class Err(Exception):
            code = 426

        body = json.dumps({"ok": False, "code": "update_required", "message": "Update openhop"}).encode()
        err = rank.urllib.error.HTTPError("u", 426, "Upgrade Required", {}, io.BytesIO(body))
        with patch.object(rank.urllib.request, "urlopen", side_effect=err):
            out = rank._call("GET", "/board?kind=nocache&period=week", auth=False)
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "update_required")

    def test_notices_download_uses_upstream_version(self):
        seen = {}
        payload = {"v": 1, "maintenance": {"mode": "off"}, "notices": []}

        def fake_open(req, timeout=None):
            seen["ua"] = req.get_header("User-agent")
            return FakeResponse(json.dumps(payload).encode("utf-8"), req.full_url)

        with patch.object(notices.urllib.request, "urlopen", side_effect=fake_open):
            data = notices._download(notices.NOTICES_URL, 5.0)
        self.assertEqual(seen["ua"], f"openhop/{oc.SERVER_VERSION}")
        self.assertEqual(data["notices"], [])

    def test_old_update_notice_is_filtered_for_the_upstream_version(self):
        cache = self.root / "notices.json"
        state = self.root / "notices_state.json"
        data = {
            "v": 1, "updated": 1, "next_check_s": 900, "maintenance": {"mode": "off"},
            "notices": [
                {"id": "rank-update-4-1-4", "title": "Update openhop to use the ranking",
                 "body": "Install the latest version", "max_version": "4.1.0",
                 "min_version": "4.1.0", "dismissible": False},
                {"id": "n_regular", "title": "Hello", "body": "World", "dismissible": True},
            ],
        }
        cache.write_text(json.dumps({"fetched": int(time.time()), "data": data}), encoding="utf-8")
        with patch.multiple(notices, CACHE_FILE=cache, STATE_FILE=state, SKIP_FILE=self.root / "none.flag"):
            ids = [n["id"] for n in notices.current()["notices"]]
        self.assertIn("n_regular", ids)
        self.assertNotIn("rank-update-4-1-4", ids)

    def test_notices_version_filter_matches_min_and_max(self):
        item = {"min_version": "4.1.0", "max_version": "4.1.3"}
        self.assertFalse(notices._for_version(item, "4.1.4"))
        self.assertTrue(notices._for_version(item, "4.1.3"))
        self.assertTrue(notices._for_version({"min_version": "4.1.4", "max_version": ""}, "4.1.4"))


if __name__ == "__main__":
    unittest.main()
