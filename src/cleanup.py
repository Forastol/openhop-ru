"""Housekeeping: remove leftovers from previous runs so openhop doesn't grow to gigabytes.

Everything here is best-effort and safe to call at any time (the app starts it in the background and the
keeper repeats it every few hours):
- orphaned PyInstaller `_MEI*` folders in %TEMP% that belong to openhop (marked by src/openhop_app.py +
  assets/openhop.ico), older than 10 minutes and not referenced by any live process. A rename guard catches
  folders that are still in use even when the process list came up empty.
- the old `desktop_backup` folder (hundreds of MB) and stale `app.asar.openhop-*` temp files.
- old `guard/continue` and `guard/handoff` logs (by age and count).
- half-finished voice downloads (`*.part`, `whisper-bin-x64.zip`, `bin.new`) and Tor tarballs.
- stale updater files (`update/*.part`, `openhop-new.exe`, `staged.json`, `*.tmp`) and old `*.old` exes.
- oversized `logs/crash.log` / `logs/wireproxy.log` (the latter is also rotated by wg_manager before start).

Tor data, WireGuard configs, settings and anything the user downloaded on purpose are never touched.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

from ouc_common import DEST_DIR, GUARD_DIR, append_log, opencode_desktop_dirs

LOG_FILE = DEST_DIR / "logs" / "cleanup.log"
MEI_MIN_AGE = 600          # 10 minutes: never race with a just-started process
VOICE_STALE_AGE = 3600     # 1 hour: installs in progress are left alone
TOR_STALE_AGE = 1800
LOG_KEEP_FILES = 200
LOG_MAX_AGE_DAYS = 14
UPDATE_STALE_AGE = 3600
STARTED = threading.Event()


def _log(msg: str) -> None:
    append_log(LOG_FILE, msg)


def _fmt(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.0f} KB"
    return f"{n} B"


def _dir_size(path: Path) -> int:
    total = 0
    try:
        for root, _dirs, files in os.walk(path):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(root, name))
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _remove(path: Path) -> int:
    """Delete a file or folder; returns freed bytes (0 if nothing was removed)."""
    try:
        if not path.exists() and not path.is_symlink():
            return 0
        size = _dir_size(path) if path.is_dir() and not path.is_symlink() else (path.stat().st_size if path.is_file() else 0)
    except OSError:
        size = 0
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    except OSError:
        return 0
    exists = path.exists()
    return 0 if exists else size


def _older_than(path: Path, seconds: float) -> bool:
    try:
        return time.time() - path.stat().st_mtime >= seconds
    except OSError:
        return False


# ---------------------------------------------------------------------------------------------- _MEI* folders
def _is_openhop_mei(path: Path) -> bool:
    """PyInstaller bundles of openhop contain the app script plus its icon."""
    try:
        if not (path / "src" / "openhop_app.py").is_file():
            return False
        return (path / "src" / "assets" / "openhop.ico").is_file() or (path / "assets" / "openhop.ico").is_file()
    except OSError:
        return False


def _live_referenced_paths() -> list[str]:
    """Lower-case paths (exe, cwd, open files) of all live processes, used to skip folders still in use."""
    refs: list[str] = []
    try:
        import psutil
        for p in psutil.process_iter(["exe", "cwd"]):
            try:
                exe = p.info.get("exe") or ""
                if exe:
                    refs.append(os.path.normcase(exe))
                cwd = p.info.get("cwd") or ""
                if cwd:
                    refs.append(os.path.normcase(cwd))
            except Exception:
                pass
            try:
                for f in p.open_files():
                    refs.append(os.path.normcase(f.path))
            except Exception:
                pass
    except Exception:
        pass
    # Our own process is obviously using its own bundle.
    try:
        if getattr(sys, "frozen", False) and getattr(sys, "_MEIPASS", None):
            refs.append(os.path.normcase(str(sys._MEIPASS)))
    except Exception:
        pass
    return refs


def _in_use(path: Path, refs: list[str]) -> bool:
    prefix = os.path.normcase(str(path))
    try:
        prefix = prefix.rstrip("\\/") + os.sep
    except Exception:
        pass
    for r in refs:
        if r == prefix[:-1] or r.startswith(prefix):
            return True
    return False


def cleanup_orphan_mei(temp_dir: Path | None = None, min_age: int = MEI_MIN_AGE,
                       refs: list[str] | None = None) -> tuple[int, int]:
    """Delete orphaned openhop `_MEI*` folders. Returns (count, bytes freed)."""
    temp = Path(temp_dir) if temp_dir is not None else Path(tempfile.gettempdir())
    try:
        entries = list(temp.iterdir())
    except OSError:
        return 0, 0
    candidates = [p for p in entries if p.is_dir() and p.name.startswith("_MEI") and _is_openhop_mei(p)]
    if not candidates:
        return 0, 0
    refs = _live_referenced_paths() if refs is None else refs
    count = freed = 0
    for path in candidates:
        try:
            if not _older_than(path, min_age):
                continue
            if _in_use(path, refs):
                continue
            # Rename guard: if any handle is open inside, Windows refuses the rename and we leave it alone.
            moved = path.with_name(f".openhop-del-{path.name}-{os.getpid()}")
            try:
                os.rename(path, moved)
            except OSError:
                continue
            size = _dir_size(moved)
            _remove(moved)
            if not moved.exists():
                count += 1
                freed += size
                _log(f"removed orphaned runtime folder {path.name} ({_fmt(size)})")
            else:
                try:
                    os.rename(moved, path)
                except OSError:
                    pass
        except Exception:
            continue
    return count, freed


# ---------------------------------------------------------------------------------------------- old backups / temp files
def cleanup_desktop_leftovers() -> tuple[int, int]:
    """Remove the legacy desktop_backup folder and abandoned app.asar.openhop-* temp files."""
    count = freed = 0
    legacy = DEST_DIR / "desktop_backup"
    if legacy.exists():
        size = _remove(legacy)
        if size or not legacy.exists():
            count += 1
            freed += size
            _log(f"removed legacy desktop_backup ({_fmt(size)})")
    try:
        dirs = list(opencode_desktop_dirs())
    except Exception:
        dirs = []
    for d in dirs:
        res = Path(d) / "resources"
        try:
            for pat in ("app.asar.openhop-new", "app.asar.openhop-restore"):
                f = res / pat
                if f.is_file() and _older_than(f, MEI_MIN_AGE):
                    size = _remove(f)
                    if not f.exists():
                        count += 1
                        freed += size
        except OSError:
            pass
    return count, freed


def cleanup_guard_logs() -> tuple[int, int]:
    """Prune old guard/continue and guard/handoff logs by age and count."""
    count = freed = 0
    now = time.time()
    for sub in ("continue", "handoff"):
        folder = GUARD_DIR / sub
        if not folder.is_dir():
            continue
        try:
            files = sorted((p for p in folder.iterdir() if p.is_file()),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            continue
        keep = []
        for i, p in enumerate(files):
            try:
                age_days = (now - p.stat().st_mtime) / 86400.0
            except OSError:
                continue
            if i >= LOG_KEEP_FILES or age_days > LOG_MAX_AGE_DAYS:
                size = _remove(p)
                if not p.exists():
                    count += 1
                    freed += size
            else:
                keep.append(p)
    if count:
        _log(f"pruned {count} old guard log(s) ({_fmt(freed)})")
    return count, freed


# ---------------------------------------------------------------------------------------------- downloads / updater
def cleanup_stale_downloads() -> tuple[int, int]:
    """Half-finished or abandoned downloads: voice extras, Tor tarballs, updater staging."""
    count = freed = 0
    voice = DEST_DIR / "voice"
    if voice.is_dir():
        try:
            for p in list(voice.iterdir()):
                name = p.name.lower()
                if name.endswith(".part") or name == "whisper-bin-x64.zip" or name == "bin.new":
                    if _older_than(p, VOICE_STALE_AGE):
                        size = _remove(p)
                        if not p.exists():
                            count += 1
                            freed += size
        except OSError:
            pass
    tor = DEST_DIR / "tor"
    if tor.is_dir():
        try:
            for p in tor.glob("tor-expert-bundle-*.tar.gz"):
                if p.is_file() and _older_than(p, TOR_STALE_AGE):
                    size = _remove(p)
                    if not p.exists():
                        count += 1
                        freed += size
        except OSError:
            pass
    upd = DEST_DIR / "update"
    if upd.is_dir():
        try:
            # Automatic updates are disabled in this build: old staged installers are never used.
            for name in ("openhop-new.exe", "staged.json", "openhop-new.exe.part"):
                p = upd / name
                if p.is_file() and _older_than(p, UPDATE_STALE_AGE):
                    size = _remove(p)
                    if not p.exists():
                        count += 1
                        freed += size
            for pat in ("*.part", "*.tmp"):
                for p in upd.glob(pat):
                    if p.is_file() and _older_than(p, UPDATE_STALE_AGE):
                        size = _remove(p)
                        if not p.exists():
                            count += 1
                            freed += size
        except OSError:
            pass
    # Old exe left by an update in the install folder ("openhop.exe.old", "openhop.exe.<ts>.old").
    try:
        exe = Path(sys.executable)
        if getattr(sys, "frozen", False):
            for p in exe.parent.glob(exe.name + "*.old"):
                if p.is_file() and _older_than(p, UPDATE_STALE_AGE):
                    size = _remove(p)
                    if not p.exists():
                        count += 1
                        freed += size
    except Exception:
        pass
    if count:
        _log(f"removed {count} stale download/update leftover(s) ({_fmt(freed)})")
    return count, freed


def cap_oversized_logs() -> tuple[int, int]:
    """Keep crash.log and wireproxy.log from growing without bound."""
    count = freed = 0
    logs = DEST_DIR / "logs"
    crash = logs / "crash.log"
    try:
        if crash.is_file() and crash.stat().st_size > 384 * 1024:
            before = crash.stat().st_size
            tail = crash.read_bytes()[-64 * 1024:]
            crash.write_bytes(tail)
            freed += max(0, before - len(tail))
            count += 1
    except OSError:
        pass
    wp = logs / "wireproxy.log"
    try:
        if wp.is_file() and wp.stat().st_size > 2 * 1024 * 1024:
            before = wp.stat().st_size
            bak = wp.with_name(wp.name + ".1")
            if bak.is_file():
                bak.unlink(missing_ok=True)
            os.replace(wp, bak)
            freed += 0  # the backup stays (one generation), prevents unbounded growth
            count += 1
            _log(f"rotated wireproxy.log ({_fmt(before)})")
    except OSError:
        pass  # in use by a running wireproxy: wg_manager rotates it next time it starts
    return count, freed


def cleanup_webview_cache(max_mb: int = 150) -> tuple[int, int]:
    """Only when WebView's cache outgrows max_mb, drop its disposable cache subfolders."""
    cache = DEST_DIR / "webview_cache"
    if not cache.is_dir():
        return 0, 0
    try:
        total = _dir_size(cache)
    except Exception:
        return 0, 0
    if total < max_mb * 1024 * 1024:
        return 0, 0
    count = freed = 0
    root = cache / "EBWebView"
    for rel in ("Default/Cache", "Default/Code Cache", "Default/GPUCache", "Default/DawnGraphiteCache",
                "Default/DawnWebGPUCache", "GPUCache", "ShaderCache", "GrShaderCache", "GraphiteDawnCache"):
        target = root / rel
        if target.exists():
            size = _remove(target)
            if not target.exists():
                count += 1
                freed += size
    if count:
        _log(f"pruned WebView cache folders ({_fmt(freed)})")
    return count, freed


def run_all(temp_dir: Path | None = None) -> dict:
    """Run every cleanup step. Returns counts and freed bytes; never raises."""
    result = {"mei_count": 0, "mei_bytes": 0, "items": 0, "bytes": 0}
    try:
        c, b = cleanup_orphan_mei(temp_dir=temp_dir)
        result["mei_count"], result["mei_bytes"] = c, b
        result["items"] += c
        result["bytes"] += b
    except Exception as exc:
        _log(f"orphan _MEI cleanup failed: {exc}")
    for fn in (cleanup_desktop_leftovers, cleanup_guard_logs, cleanup_stale_downloads, cap_oversized_logs,
               cleanup_webview_cache):
        try:
            c, b = fn()
            result["items"] += c
            result["bytes"] += b
        except Exception as exc:
            _log(f"{fn.__name__} failed: {exc}")
    if result["items"]:
        _log(f"cleanup done: {result['items']} item(s), {_fmt(result['bytes'])} freed "
             f"(runtime folders: {result['mei_count']}, {_fmt(result['mei_bytes'])})")
    return result


def start_background(delay: float = 3.0) -> bool:
    """Start one cleanup pass in a daemon thread (only once per process). Returns False if already started."""
    if STARTED.is_set():
        return False
    STARTED.set()

    def run() -> None:
        try:
            if delay:
                time.sleep(delay)
            run_all()
        except Exception as exc:
            try:
                _log(f"background cleanup failed: {exc}")
            except Exception:
                pass

    threading.Thread(target=run, daemon=True, name="openhop-cleanup").start()
    return True


if __name__ == "__main__":
    import json
    print(json.dumps(run_all(), ensure_ascii=False))
