"""Keep OpenCode's service.json proxy wiring safe when openhop starts or stops.

openhop points OpenCode's background service at its local proxy on 127.0.0.1:41987.
If that process disappears (keeper stopped, Windows logoff/shutdown, crash), the
stale proxy URL makes OpenCode fail with ECONNREFUSED even though normal internet
works.  These helpers only touch openhop's own port, so another local proxy
(e.g. a different app on another port) is left intact.
"""

from __future__ import annotations

import atexit
import json
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PORT = 41987
PROXY_KEYS = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")
NO_PROXY_KEYS = ("NO_PROXY", "no_proxy")
SERVICE_ENV_KEYS = PROXY_KEYS + NO_PROXY_KEYS
NO_PROXY_VALUE = "127.0.0.1,localhost,::1"


def service_config_path() -> Path:
    """OpenCode's persistent service settings (contains the service password)."""
    return Path.home() / ".config" / "opencode" / "service.json"


def own_proxy_url(port: int | None = None) -> str:
    return f"http://127.0.0.1:{int(DEFAULT_PORT if port is None else port)}"


def is_own_proxy_url(value: object, port: int | None = None) -> bool:
    """True only for a loopback URL on openhop's service proxy port."""
    if not isinstance(value, str):
        return False
    raw = value.strip()
    if not raw:
        return False
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1") and parsed.port == int(
            DEFAULT_PORT if port is None else port
        )
    except (ValueError, TypeError):
        return False


def _read_config(path: Path) -> tuple[dict | None, str]:
    if not path.is_file():
        return {}, ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, str(exc)
    if not isinstance(data, dict):
        return None, "service.json is not a JSON object"
    return data, ""


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    payload = json.dumps(data, indent=2)
    try:
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass


def wire_own_proxy(port: int | None = None, path: Path | None = None) -> dict:
    """Point OpenCode's background service at openhop's local proxy.

    Idempotent: when the proxy entries are already in place nothing is rewritten
    (and ``changed`` is False), so background re-checks don't needlessly restart
    OpenCode's service or touch a custom NO_PROXY list.
    """
    cfg_path = Path(path) if path is not None else service_config_path()
    port_num = int(DEFAULT_PORT if port is None else port)
    cfg, err = _read_config(cfg_path)
    if cfg is None:
        return {"ok": False, "error": err or "invalid service.json", "changed": False}
    env = cfg.get("env")
    if not isinstance(env, dict):
        env = {}
        cfg["env"] = env
    url = own_proxy_url(port_num)
    before = dict(env)
    for key in PROXY_KEYS:
        env[key] = url
    for key in NO_PROXY_KEYS:
        current = env.get(key)
        if not isinstance(current, str) or not current.strip():
            env[key] = NO_PROXY_VALUE
    if env == before:
        return {"ok": True, "changed": False, "removed": []}
    try:
        _atomic_write(cfg_path, cfg)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "changed": False}
    return {"ok": True, "changed": True, "removed": []}


def unwire_own_proxy(port: int | None = None, path: Path | None = None) -> dict:
    """Remove only openhop's proxy URLs from service.json; keep everything else."""
    cfg_path = Path(path) if path is not None else service_config_path()
    port_num = int(DEFAULT_PORT if port is None else port)
    if not cfg_path.is_file():
        return {"ok": True, "changed": False, "removed": []}
    cfg, err = _read_config(cfg_path)
    if cfg is None:
        return {"ok": False, "error": err or "invalid service.json", "changed": False, "removed": []}
    env = cfg.get("env")
    if not isinstance(env, dict):
        return {"ok": True, "changed": False, "removed": []}

    removed: list[str] = []
    for key in PROXY_KEYS:
        if key in env and is_own_proxy_url(env.get(key), port_num):
            env.pop(key, None)
            removed.append(key)
    if not removed:
        return {"ok": True, "changed": False, "removed": []}

    # Only clean NO_PROXY when no other proxy settings remain, and only if the
    # value is the one openhop writes (don't wipe a custom bypass list).
    if not any(key in env for key in PROXY_KEYS):
        for key in NO_PROXY_KEYS:
            if str(env.get(key, "")).strip() == NO_PROXY_VALUE:
                env.pop(key, None)
                removed.append(key)
    if not env:
        cfg.pop("env", None)
    try:
        _atomic_write(cfg_path, cfg)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "changed": False, "removed": []}
    return {"ok": True, "changed": True, "removed": removed}


def port_is_listening(port: int | None = None, timeout: float = 0.6) -> bool:
    port_num = int(DEFAULT_PORT if port is None else port)
    try:
        with socket.create_connection(("127.0.0.1", port_num), timeout=timeout):
            return True
    except OSError:
        return False


def unwire_if_dead(port: int | None = None, path: Path | None = None) -> dict:
    """Self-heal a stale openhop proxy entry when nothing listens on our port."""
    port_num = int(DEFAULT_PORT if port is None else port)
    if port_is_listening(port_num):
        return {"ok": True, "changed": False, "removed": [], "reason": "port-open"}
    return unwire_own_proxy(port_num, path)


def _append_note(log_file: Path | None, text: str) -> None:
    if log_file is None:
        return
    try:
        p = Path(log_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%m-%d %H:%M:%S')} {text}\n")
    except Exception:
        pass


# Keep ctypes callbacks referenced for the life of the process.
_session_callback = None
_console_callback = None
_session_state: dict = {"installed": False, "hwnd": 0}


def install_session_end_cleanup(
    port: int | None = None,
    *,
    path: Path | None = None,
    log_file: Path | None = None,
    register_atexit: bool = False,
    install_console_handler: bool = False,
    register_signals: bool = False,
) -> bool:
    """Unwire our proxy when Windows ends the session or this process exits.

    GUI process: only the real session-end notification (WM_ENDSESSION with
    wParam=TRUE) unwires, so closing the window while the keeper still runs
    keeps OpenCode protected.  Keeper process: also atexit/console/signal
    handlers clean up when the keeper itself stops.
    """
    port_num = int(DEFAULT_PORT if port is None else port)
    cfg_path = Path(path) if path is not None else None

    def _cleanup(reason: str) -> dict:
        try:
            res = unwire_own_proxy(port_num, cfg_path)
            if res.get("changed"):
                _append_note(log_file, f"unwired OpenCode service proxy ({reason})")
            elif not res.get("ok"):
                _append_note(log_file, f"could not unwire OpenCode proxy ({reason}): {res.get('error')}")
            return res
        except Exception as exc:
            _append_note(log_file, f"unwire OpenCode proxy failed ({reason}): {exc}")
            return {"ok": False, "error": str(exc)}

    if register_atexit:
        atexit.register(_cleanup, "process-exit")

    if register_signals and threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                def _handler(signum, _frame, _sig=sig):
                    _cleanup(f"signal-{_sig}")
                    raise SystemExit(0)
                signal.signal(sig, _handler)
            except Exception:
                pass

    if sys.platform != "win32":
        return register_atexit

    global _session_callback, _console_callback
    if install_console_handler:
        try:
            from ctypes import wintypes
            kernel32 = __import__("ctypes").windll.kernel32
            HANDLER = __import__("ctypes").WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

            def _console_handler(event):
                if event in (2, 5, 6):  # CLOSE, LOGOFF, SHUTDOWN
                    _cleanup(f"console-event-{event}")
                return False

            _console_callback = HANDLER(_console_handler)
            kernel32.SetConsoleCtrlHandler(_console_callback, True)
        except Exception as exc:
            _append_note(log_file, f"console cleanup handler not installed: {exc}")

    if _session_state.get("installed"):
        return True

    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HANDLE),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = LRESULT

    WM_QUERYENDSESSION = 0x0011
    WM_ENDSESSION = 0x0016

    def _wndproc(hwnd, msg, wparam, lparam):
        try:
            if msg == WM_QUERYENDSESSION:
                return 1  # allow Windows to continue shutting down
            if msg == WM_ENDSESSION:
                if wparam:
                    _cleanup("windows-session-end")
                return 0
        except Exception:
            pass
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    _session_callback = WNDPROC(_wndproc)
    class_name = f"OpenhopSessionCleanup_{os.getpid()}_{int(time.time() * 1000)}"
    ready = threading.Event()
    result: dict = {"ok": False}

    def _pump() -> None:
        try:
            hinst = kernel32.GetModuleHandleW(None)
            wc = WNDCLASSW()
            wc.lpfnWndProc = _session_callback
            wc.hInstance = hinst
            wc.lpszClassName = class_name
            if not user32.RegisterClassW(ctypes.byref(wc)):
                raise OSError(f"RegisterClassW failed: {ctypes.get_last_error()}")
            hwnd = user32.CreateWindowExW(
                0x00000080 | 0x08000000,  # WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
                class_name, "openhop-session-cleanup", 0x80000000,  # WS_POPUP, hidden
                0, 0, 0, 0, None, None, hinst, None,
            )
            if not hwnd:
                raise OSError(f"CreateWindowExW failed: {ctypes.get_last_error()}")
            result["hwnd"] = int(hwnd)
            _session_state.update(installed=True, hwnd=int(hwnd))
            result["ok"] = True
            ready.set()
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:
            _append_note(log_file, f"session-end cleanup window not installed: {exc}")
            result["error"] = str(exc)
            ready.set()

    threading.Thread(target=_pump, name="openhop-session-end", daemon=True).start()
    ready.wait(2.0)
    return bool(result.get("ok"))
