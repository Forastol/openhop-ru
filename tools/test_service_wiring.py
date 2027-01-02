"""OpenCode service.json proxy wiring must never leave a dead openhop proxy behind."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
with patch.object(sys, "argv", [__file__, "--doctor"]):
    import openhop_app as app
import ouc_common as common
import service_wiring as sw


class TestServiceWiring(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root / "service.json"

    def write(self, data: dict) -> None:
        self.cfg.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.write_text(json.dumps(data), encoding="utf-8")

    def read(self) -> dict:
        return json.loads(self.cfg.read_text(encoding="utf-8"))

    def test_wire_and_unwire_preserve_password_and_other_env(self):
        self.write({"password": "keep-me", "env": {"CUSTOM": "1"}})
        res = sw.wire_own_proxy(41987, self.cfg)
        self.assertTrue(res["ok"])
        cfg = self.read()
        self.assertEqual(cfg["password"], "keep-me")
        for k in sw.PROXY_KEYS:
            self.assertEqual(cfg["env"][k], "http://127.0.0.1:41987")
        for k in sw.NO_PROXY_KEYS:
            self.assertEqual(cfg["env"][k], sw.NO_PROXY_VALUE)
        self.assertEqual(cfg["env"]["CUSTOM"], "1")

        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["ok"])
        self.assertTrue(res["changed"])
        cfg = self.read()
        self.assertEqual(cfg["password"], "keep-me")
        self.assertEqual(cfg["env"], {"CUSTOM": "1"})

    def test_unwire_drops_empty_env_but_keeps_password(self):
        self.write({"password": "secret"})
        sw.wire_own_proxy(41987, self.cfg)
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["changed"])
        cfg = self.read()
        self.assertEqual(cfg, {"password": "secret"})

    def test_unwire_never_touches_another_apps_proxy(self):
        original = {
            "password": "secret",
            "env": {
                "HTTPS_PROXY": "http://127.0.0.1:42987",
                "HTTP_PROXY": "http://127.0.0.1:42987",
                "NO_PROXY": "localhost,corp.local",
            },
        }
        self.write(original)
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["ok"])
        self.assertFalse(res["changed"])
        self.assertEqual(self.read(), original)

    def test_mixed_proxy_keeps_other_proxy_and_its_no_proxy(self):
        self.write({
            "env": {
                "HTTPS_PROXY": "http://127.0.0.1:41987",
                "HTTP_PROXY": "http://127.0.0.1:42987",
                "NO_PROXY": sw.NO_PROXY_VALUE,
            }
        })
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["changed"])
        cfg = self.read()
        self.assertNotIn("HTTPS_PROXY", cfg["env"])
        self.assertEqual(cfg["env"]["HTTP_PROXY"], "http://127.0.0.1:42987")
        self.assertEqual(cfg["env"]["NO_PROXY"], sw.NO_PROXY_VALUE)

    def test_unwire_keeps_custom_no_proxy(self):
        self.write({
            "env": {
                "HTTPS_PROXY": "http://127.0.0.1:41987",
                "NO_PROXY": "localhost,internal.local",
            }
        })
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["changed"])
        cfg = self.read()
        self.assertNotIn("HTTPS_PROXY", cfg["env"])
        self.assertEqual(cfg["env"]["NO_PROXY"], "localhost,internal.local")

    def test_unwire_missing_and_corrupt_file(self):
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertTrue(res["ok"])
        self.assertFalse(res["changed"])
        self.cfg.parent.mkdir(parents=True, exist_ok=True)
        self.cfg.write_text("{broken", encoding="utf-8")
        res = sw.unwire_own_proxy(41987, self.cfg)
        self.assertFalse(res["ok"])
        self.assertEqual(self.cfg.read_text(encoding="utf-8"), "{broken")

    def test_is_own_proxy_url(self):
        self.assertTrue(sw.is_own_proxy_url("http://127.0.0.1:41987", 41987))
        self.assertTrue(sw.is_own_proxy_url("http://localhost:41987/", 41987))
        self.assertTrue(sw.is_own_proxy_url("127.0.0.1:41987", 41987))
        self.assertFalse(sw.is_own_proxy_url("http://127.0.0.1:42987", 41987))
        self.assertFalse(sw.is_own_proxy_url("http://example.com:41987", 41987))
        self.assertFalse(sw.is_own_proxy_url(None, 41987))

    def test_unwire_if_dead(self):
        self.write({"password": "p", "env": {k: "http://127.0.0.1:41987" for k in sw.PROXY_KEYS}})
        with patch.object(sw, "port_is_listening", return_value=True):
            res = sw.unwire_if_dead(41987, self.cfg)
        self.assertFalse(res["changed"])
        self.assertIn("HTTPS_PROXY", self.read()["env"])
        with patch.object(sw, "port_is_listening", return_value=False):
            res = sw.unwire_if_dead(41987, self.cfg)
        self.assertTrue(res["changed"])
        self.assertNotIn("env", self.read())

    def test_toggle_desktop_service_proxy_disables_only_own_port(self):
        fake_home = self.root / "home"
        cfg = fake_home / ".config" / "opencode" / "service.json"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(json.dumps({
            "password": "secret",
            "env": {
                "HTTPS_PROXY": "http://127.0.0.1:41987",
                "HTTP_PROXY": "http://127.0.0.1:41987",
                "NO_PROXY": sw.NO_PROXY_VALUE,
            },
        }), encoding="utf-8")
        with patch.object(Path, "home", return_value=fake_home), \
             patch.object(app, "find_opencode_cli", return_value=None), \
             patch.object(app.psutil, "process_iter", return_value=[]):
            res = app.AvatarControlApi.toggle_desktop_service_proxy(SimpleNamespace(), False)
            self.assertTrue(res["ok"])
            saved = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertEqual(saved, {"password": "secret"})

            # Another app's proxy is left alone.
            cfg.write_text(json.dumps({"password": "secret", "env": {
                "HTTPS_PROXY": "http://127.0.0.1:42987",
                "HTTP_PROXY": "http://127.0.0.1:42987",
            }}), encoding="utf-8")
            res = app.AvatarControlApi.toggle_desktop_service_proxy(SimpleNamespace(), False)
            self.assertTrue(res["ok"])
            saved = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertEqual(saved["env"]["HTTPS_PROXY"], "http://127.0.0.1:42987")
            self.assertEqual(saved["env"]["HTTP_PROXY"], "http://127.0.0.1:42987")
            # The second call had nothing of ours to remove: no CLI/process restart.
            self.assertEqual(app.find_opencode_cli.call_count, 1)

    def test_wire_is_idempotent_and_keeps_custom_no_proxy(self):
        self.write({"env": {"NO_PROXY": "localhost,corp.local"}})
        res = sw.wire_own_proxy(41987, self.cfg)
        self.assertTrue(res["changed"])
        cfg = self.read()
        self.assertEqual(cfg["env"]["NO_PROXY"], "localhost,corp.local")
        self.assertEqual(cfg["env"]["HTTPS_PROXY"], "http://127.0.0.1:41987")
        before = self.cfg.read_bytes()
        res = sw.wire_own_proxy(41987, self.cfg)
        self.assertTrue(res["ok"])
        self.assertFalse(res["changed"])
        self.assertEqual(self.cfg.read_bytes(), before)

    def _api(self, proxy_active: bool = True):
        api = object.__new__(app.AvatarControlApi)
        api._ensure_proxy_active = Mock(return_value=proxy_active)
        return api

    def test_startup_wires_missing_proxy_and_reloads_service(self):
        self.write({"password": "secret"})
        api = self._api()
        reload_mock = Mock()
        with patch.object(sw, "service_config_path", return_value=self.cfg), \
             patch.object(app, "find_opencode_cli", return_value=None), \
             patch.object(app, "find_opencode_desktop", return_value=None), \
             patch.object(common, "is_openhop_off", return_value=False), \
             patch.object(app, "append_log"), \
             patch.object(app, "_reload_opencode_service", reload_mock):
            api._ensure_service_proxy_wiring()
        cfg = self.read()
        self.assertEqual(cfg["password"], "secret")
        self.assertEqual(cfg["env"]["HTTPS_PROXY"], "http://127.0.0.1:41987")
        reload_mock.assert_called_once_with(True)

    def test_startup_leaves_wired_file_alone(self):
        self.write({
            "password": "secret",
            "env": {
                **{k: "http://127.0.0.1:41987" for k in sw.PROXY_KEYS},
                "NO_PROXY": "localhost,internal.local",
                "no_proxy": "localhost,internal.local",
            },
        })
        before = self.cfg.read_bytes()
        api = self._api()
        reload_mock = Mock()
        with patch.object(sw, "service_config_path", return_value=self.cfg), \
             patch.object(common, "is_openhop_off", return_value=False), \
             patch.object(app, "append_log"), \
             patch.object(app, "_reload_opencode_service", reload_mock):
            api._ensure_service_proxy_wiring()
        self.assertEqual(self.cfg.read_bytes(), before)
        reload_mock.assert_not_called()

    def test_startup_off_unwires_own_proxy_without_starting_it(self):
        self.write({"password": "secret", "env": {
            "HTTPS_PROXY": "http://127.0.0.1:41987",
            "NO_PROXY": sw.NO_PROXY_VALUE,
        }})
        api = self._api()
        reload_mock = Mock()
        with patch.object(sw, "service_config_path", return_value=self.cfg), \
             patch.object(common, "is_openhop_off", return_value=True), \
             patch.object(app, "append_log"), \
             patch.object(app, "_reload_opencode_service", reload_mock):
            api._ensure_service_proxy_wiring()
        self.assertEqual(self.read(), {"password": "secret"})
        api._ensure_proxy_active.assert_not_called()
        reload_mock.assert_not_called()

    def test_startup_proxy_down_unwires_own_proxy(self):
        self.write({"password": "secret", "env": {
            "HTTPS_PROXY": "http://127.0.0.1:41987",
            "NO_PROXY": sw.NO_PROXY_VALUE,
        }})
        api = self._api(proxy_active=False)
        reload_mock = Mock()
        with patch.object(sw, "service_config_path", return_value=self.cfg), \
             patch.object(common, "is_openhop_off", return_value=False), \
             patch.object(app, "append_log"), \
             patch.object(app, "_reload_opencode_service", reload_mock):
            api._ensure_service_proxy_wiring()
        self.assertEqual(self.read(), {"password": "secret"})
        reload_mock.assert_not_called()

    def test_startup_skips_when_opencode_is_not_installed(self):
        api = self._api()
        reload_mock = Mock()
        with patch.object(sw, "service_config_path", return_value=self.cfg), \
             patch.object(app, "find_opencode_cli", return_value=None), \
             patch.object(app, "find_opencode_desktop", return_value=None), \
             patch.object(common, "is_openhop_off", return_value=False), \
             patch.object(app, "append_log"), \
             patch.object(app, "_reload_opencode_service", reload_mock):
            api._ensure_service_proxy_wiring()
        self.assertFalse(self.cfg.exists())
        reload_mock.assert_not_called()

    def test_reload_opencode_service_restarts_cli_daemon(self):
        calls = []

        def fake_run(cmd, timeout=None):
            calls.append(cmd)
            return SimpleNamespace(returncode=0)

        with patch.object(app, "find_opencode_cli", return_value=r"C:\oc\opencode-cli.exe"), \
             patch.object(app, "run_hidden", side_effect=fake_run), \
             patch.object(app.psutil, "process_iter", return_value=[]):
            app._reload_opencode_service(True)
        self.assertIn([r"C:\oc\opencode-cli.exe", "service", "restart"], calls)

    @unittest.skipUnless(sys.platform == "win32", "Windows session messages")
    def test_windows_session_end_unwires_service_proxy(self):
        self.write({"password": "secret", "env": {
            k: "http://127.0.0.1:41987" for k in sw.PROXY_KEYS
        }})
        ok = sw.install_session_end_cleanup(
            41987, path=self.cfg, log_file=self.root / "session.log",
            register_atexit=False)
        self.assertTrue(ok)
        self.assertTrue(sw._session_state.get("installed"))
        hwnd = sw._session_state.get("hwnd")
        self.assertTrue(hwnd)
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SendMessageW.restype = ctypes.c_ssize_t
        # WM_ENDSESSION with wParam=TRUE means the session really ends.
        user32.SendMessageW(hwnd, 0x0016, 1, 0)
        saved = json.loads(self.cfg.read_text(encoding="utf-8"))
        self.assertEqual(saved, {"password": "secret"})


if __name__ == "__main__":
    unittest.main()
