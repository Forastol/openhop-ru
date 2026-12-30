"""Offline regressions for housekeeping and safe defaults (temp folders only, no real installs touched)."""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
with patch.object(sys, "argv", [__file__, "--doctor"]):
    import openhop_app as app  # noqa: F401  (imports ouc_common with safe paths)
import cleanup
import desktop_brand


def touch(path: Path, data: bytes = b"x", age_seconds: float = 7200) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    when = time.time() - age_seconds
    os.utime(path, (when, when))
    return path


class TestCleanup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "openhop"
        self.guard = self.dest / "guard"
        self.logs = self.dest / "logs"
        for p in (
            patch.object(cleanup, "DEST_DIR", self.dest),
            patch.object(cleanup, "GUARD_DIR", self.guard),
            patch.object(cleanup, "LOG_FILE", self.logs / "cleanup.log"),
            patch.object(cleanup, "opencode_desktop_dirs", lambda: []),
            patch.object(cleanup, "_live_referenced_paths", return_value=[]),
        ):
            p.start()
            self.addCleanup(p.stop)

    def make_mei(self, name: str, openhop: bool = True, age: float = 7200) -> Path:
        d = self.root / name
        if openhop:
            touch(d / "src" / "openhop_app.py", age_seconds=age)
            touch(d / "src" / "assets" / "openhop.ico", age_seconds=age)
        else:
            touch(d / "base_library.zip", age_seconds=age)
            touch(d / "other_app.py", age_seconds=age)
        os.utime(d, (time.time() - age, time.time() - age))
        return d

    def test_orphan_mei_removed_but_recent_foreign_and_live_kept(self):
        old = self.make_mei("_MEIold")
        fresh = self.make_mei("_MEIfresh", age=10)
        foreign = self.make_mei("_MEIother", openhop=False)
        live = self.make_mei("_MEIlive")
        refs = [os.path.normcase(str(live / "src" / "openhop_app.py"))]
        count, freed = cleanup.cleanup_orphan_mei(temp_dir=self.root, refs=refs)
        self.assertEqual(count, 1)
        self.assertGreater(freed, 0)
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(foreign.exists())
        self.assertTrue(live.exists())

    def test_desktop_backup_and_stale_asar_temps_removed(self):
        touch(self.dest / "desktop_backup" / "app.asar", b"old backup")
        oc_dir = self.root / "OpenCode"
        res = oc_dir / "resources"
        stale = touch(res / "app.asar.openhop-new", b"tmp")
        fresh = touch(res / "app.asar.openhop-restore", b"tmp", age_seconds=10)
        with patch.object(cleanup, "opencode_desktop_dirs", lambda: [oc_dir]):
            count, freed = cleanup.cleanup_desktop_leftovers()
        self.assertEqual(count, 2)
        self.assertGreater(freed, 0)
        self.assertFalse((self.dest / "desktop_backup").exists())
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())

    def test_guard_logs_pruned_by_age_and_count(self):
        folder = self.guard / "continue"
        for i in range(cleanup.LOG_KEEP_FILES + 5):
            touch(folder / f"s{i:04d}.log", age_seconds=100 + i)
        old = touch(folder / "ancient.log", age_seconds=30 * 86400)
        count, _freed = cleanup.cleanup_guard_logs()
        self.assertGreaterEqual(count, 6)
        remaining = list(folder.glob("*.log"))
        self.assertLessEqual(len(remaining), cleanup.LOG_KEEP_FILES)
        self.assertFalse(old.exists())

    def test_stale_downloads_cleaned_but_fresh_kept(self):
        touch(self.dest / "voice" / "model.bin.part")
        touch(self.dest / "voice" / "whisper-bin-x64.zip")
        bin_new = touch(self.dest / "voice" / "bin.new" / "whisper-cli.exe").parent
        when = time.time() - 7200
        os.utime(bin_new, (when, when))
        fresh = touch(self.dest / "voice" / "other.bin.part", age_seconds=10)
        touch(self.dest / "tor" / "tor-expert-bundle-123.tar.gz")
        touch(self.dest / "update" / "openhop-new.exe")
        touch(self.dest / "update" / "staged.json")
        touch(self.dest / "update" / "x.part")
        touch(self.dest / "update" / "last_check.json")   # kept
        count, _freed = cleanup.cleanup_stale_downloads()
        self.assertEqual(count, 7)
        self.assertFalse((self.dest / "voice" / "model.bin.part").exists())
        self.assertFalse((self.dest / "voice" / "whisper-bin-x64.zip").exists())
        self.assertFalse((self.dest / "voice" / "bin.new").exists())
        self.assertTrue(fresh.exists())
        self.assertFalse((self.dest / "tor" / "tor-expert-bundle-123.tar.gz").exists())
        self.assertFalse((self.dest / "update" / "openhop-new.exe").exists())
        self.assertFalse((self.dest / "update" / "staged.json").exists())
        self.assertTrue((self.dest / "update" / "last_check.json").exists())

    def test_oversized_logs_are_capped(self):
        crash = touch(self.logs / "crash.log", b"A" * (500 * 1024), age_seconds=0)
        wp = touch(self.logs / "wireproxy.log", b"B" * (3 * 1024 * 1024), age_seconds=0)
        count, _freed = cleanup.cap_oversized_logs()
        self.assertEqual(count, 2)
        self.assertLessEqual(crash.stat().st_size, 64 * 1024)
        self.assertFalse(wp.exists())
        self.assertTrue((self.logs / "wireproxy.log.1").is_file())

    def test_wireguard_configs_and_tor_data_untouched(self):
        conf = touch(self.dest / "wireguard" / "configs" / "my.conf", b"[Interface]\nPrivateKey = secret\n")
        tor = touch(self.dest / "tor" / "data" / "state", b"data")
        cleanup.run_all(temp_dir=self.root)
        self.assertTrue(conf.exists())
        self.assertTrue(tor.exists())


class TestSafeDefaults(unittest.TestCase):
    def test_desktop_brand_switches_default_off(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        with patch.object(desktop_brand, "DEST_DIR", base):
            self.assertFalse(desktop_brand.setting_enabled())
            self.assertFalse(desktop_brand.banner_setting_enabled())
            self.assertFalse(desktop_brand.extras_setting_enabled())
            (base / "app_settings.json").write_text("{broken", encoding="utf-8")
            self.assertFalse(desktop_brand.banner_setting_enabled())
            self.assertFalse(desktop_brand.extras_setting_enabled())
            (base / "app_settings.json").write_text('{"hide_limit_banner": true, "opencode_extras": true}',
                                                    encoding="utf-8")
            self.assertTrue(desktop_brand.banner_setting_enabled())
            self.assertTrue(desktop_brand.extras_setting_enabled())
            self.assertFalse(desktop_brand.setting_enabled())   # wordmark is never enabled

    def test_plugin_has_no_wordmark_patch(self):
        import oc_plugin
        self.assertNotIn("openhop.cfd", oc_plugin.PACKAGE)
        self.assertNotIn("WORDMARK", oc_plugin.GUI_JS)
        self.assertNotIn("openhop.cfd", oc_plugin.GUI_JS)
        self.assertNotIn("openhop.cfd", oc_plugin.SERVER_JS)


if __name__ == "__main__":
    unittest.main()
