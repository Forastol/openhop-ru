"""GitHub Releases check for the Russian build (src/updater.py).

    python tools\\test_github_update.py

Nothing leaves this PC: LOCALAPPDATA points at a temp folder and HTTP is replaced by a fake.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

with tempfile.TemporaryDirectory(prefix="openhop-github-update-") as test_dir:
    with patch.dict(os.environ, {"LOCALAPPDATA": test_dir, "XDG_DATA_HOME": test_dir}):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        import updater  # noqa: E402


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, limit: int = -1) -> bytes:
        return self.body if limit < 0 else self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, answer=None, fail: Exception | None = None) -> None:
        self.answer = answer
        self.fail = fail
        self.calls: list[tuple[str, dict]] = []

    def open(self, req, timeout=10):
        self.calls.append((req.full_url, dict(req.header_items())))
        if self.fail is not None:
            raise self.fail
        return FakeResponse(json.dumps(self.answer).encode("utf-8"))


def release(tag: str, url: str = "", draft: bool = False, prerelease: bool = False) -> dict:
    return {"tag_name": tag, "html_url": url or f"https://github.com/Forastol/openhop-ru/releases/tag/{tag}",
            "draft": draft, "prerelease": prerelease}


class GithubUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="openhop-gh-state-")))
        self.enterContext(patch.multiple(
            updater, UPDATE_DIR=self.tmp, LOG_FILE=self.tmp / "update.log",
            _gh={"checked": 0, "latest": "", "url": updater.RU_RELEASES_URL, "error": ""},
            _gh_cache_loaded=False,
            _state={"checked": 0, "latest": "", "available": False, "ready": False, "error": "", "busy": False},
        ))

    def test_auto_updates_stay_disabled(self) -> None:
        self.assertFalse(updater.AUTO_UPDATES_ENABLED)
        self.assertTrue(updater.GITHUB_UPDATES_ENABLED)
        self.assertFalse(updater.state()["can_install"])
        self.assertFalse(updater.state()["updates_enabled"])
        ok, msg = updater.install([])
        self.assertFalse(ok)
        self.assertIn("github.com/forastol/openhop-ru", msg.lower())
        self.assertNotIn("openhop.cfd", msg.lower())

    def test_newer_release_available(self) -> None:
        fake = FakeOpener(release("v9.9.9"))
        with patch.object(updater, "_opener", return_value=fake):
            s = updater.check(download=True)
        self.assertEqual([c[0] for c in fake.calls], [updater.RU_RELEASE_API])
        self.assertTrue(fake.calls[0][0].startswith("https://api.github.com/repos/Forastol/openhop-ru/"))
        self.assertNotIn("openhop.cfd", fake.calls[0][0])
        self.assertTrue(s["available"])
        self.assertEqual(s["latest"], "9.9.9")
        self.assertEqual(s["release_url"], "https://github.com/Forastol/openhop-ru/releases/tag/v9.9.9")
        self.assertEqual(s["release_error"], "")
        self.assertFalse(s["ready"])
        self.assertFalse(s["can_install"])
        cache = json.loads((self.tmp / "last_release.json").read_text(encoding="utf-8"))
        self.assertEqual(cache["latest"], "9.9.9")

    def test_same_or_older_release_not_available(self) -> None:
        for tag in ("v2.0.1", "v2.0.0", "v1.9.9"):
            with patch.object(updater, "_opener", return_value=FakeOpener(release(tag))):
                s = updater.check(download=False)
            self.assertFalse(s["available"], tag)
            self.assertEqual(s["latest"], tag.lstrip("v"))

    def test_version_compare_is_numeric(self) -> None:
        self.assertTrue(updater._vtuple("2.10.0") > updater._vtuple("2.9.9"))
        self.assertTrue(updater._vtuple("2.0.10") > updater._vtuple("2.0.9"))
        self.assertFalse(updater._vtuple("2.0") > updater._vtuple("2.0.0"))

    def test_bad_release_rejected(self) -> None:
        for answer in (release("vNext"), release("v9.9.9", draft=True), release("v9.9.9", prerelease=True), []):
            fake = FakeOpener(answer)
            with patch.object(updater, "_opener", return_value=fake):
                s = updater.check(download=False)
            self.assertFalse(s["available"], answer)
            self.assertTrue(s["release_error"], answer)

    def test_network_error_is_reported_without_touching_previous_version(self) -> None:
        with patch.object(updater, "_opener", return_value=FakeOpener(release("v9.9.9"))):
            updater.check()
        with patch.object(updater, "_opener", return_value=FakeOpener(fail=OSError("offline"))):
            s = updater.check()
        self.assertTrue(s["available"])          # last known release is kept
        self.assertEqual(s["latest"], "9.9.9")
        self.assertIn("offline", s["release_error"])

    def test_untrusted_release_url_is_replaced(self) -> None:
        info = updater._release_info(release("v9.9.9", url="https://evil.example/release"))
        self.assertEqual(info["url"], updater.RU_RELEASES_URL)
        info = updater._release_info(release("v9.9.9", url="https://github.com/other/repo/releases/tag/v9.9.9"))
        self.assertEqual(info["url"], updater.RU_RELEASES_URL)
        info = updater._release_info(release("v9.9.9"))
        self.assertTrue(info["url"].startswith(updater.RU_RELEASES_PREFIX))

    def test_cache_survives_restart(self) -> None:
        (self.tmp / "last_release.json").write_text(json.dumps({
            "checked": 1_800_000_000, "latest": "9.9.9",
            "url": "https://evil.example/release",
        }), encoding="utf-8")
        s = updater.state()
        self.assertTrue(s["available"])
        self.assertEqual(s["latest"], "9.9.9")
        self.assertEqual(s["release_url"], updater.RU_RELEASES_URL)

    def test_stale_check_is_cached(self) -> None:
        fake = FakeOpener(release("v9.9.9"))
        with patch.object(updater, "_opener", return_value=fake), patch.object(updater.time, "time", lambda: 1000.0):
            updater.github_check_if_stale(3600)
            updater.github_check_if_stale(3600)
        self.assertEqual(len(fake.calls), 1)
        with patch.object(updater, "_opener", return_value=fake), patch.object(updater.time, "time", lambda: 5000.0):
            updater.github_check_if_stale(3600)
        self.assertEqual(len(fake.calls), 2)


if __name__ == "__main__":
    try:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(GithubUpdateTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        sys.exit(0 if result.wasSuccessful() else 1)
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
