"""Optional parallel WARP profiles (several WARP registrations cycled between hops).

Off by default: openhop keeps using the single WARP registration exactly as before.  When the
user turns on "parallel_warp_profiles" in app_settings.json, openhop snapshots WARP's local
configuration into small profile folders and cycles through them while hopping, creating a new
registration only for slots that don't have one yet.  All operations are best-effort and never
block or crash the guard/keeper: any error simply falls back to the normal single profile.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from ouc_common import DEST_DIR, L

MAX_PROFILE_FILE_BYTES = 5 * 1024 * 1024
_SKIP_SUFFIXES = {".log", ".etl", ".dmp", ".tmp"}


def _candidate_data_dirs() -> list[Path]:
    out: list[Path] = []
    if os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        out += [base / "Cloudflare" / "warp", base / "Cloudflare" / "Cloudflare WARP"]
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        if str(local):
            out.append(local / "Cloudflare" / "warp")
    else:
        out += [Path("/var/lib/cloudflare-warp"), Path("/etc/cloudflare-warp")]
    return out


def _profiles_dir() -> Path:
    """Resolve the profiles folder at call time so a patched proxy_chain.LANE_DIR is honoured."""
    try:
        import proxy_chain
        return Path(proxy_chain.LANE_DIR) / "warp_profiles"
    except Exception:
        return DEST_DIR / "warp_profiles"


def _state_file() -> Path:
    return _profiles_dir() / "state.json"


def _settings() -> dict:
    try:
        import ouc_common
        raw = json.loads((Path(ouc_common.DEST_DIR) / "app_settings.json").read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def enabled() -> bool:
    try:
        return bool(_settings().get("parallel_warp_profiles", False))
    except Exception:
        return False


def profile_count() -> int:
    try:
        value = int(_settings().get("warp_profiles_count", 2) or 2)
    except (TypeError, ValueError):
        value = 2
    return max(2, min(4, value))


def _state() -> dict:
    try:
        raw = json.loads(_state_file().read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw.setdefault("profiles", {})
            raw.setdefault("current", 0)
            return raw
    except Exception:
        pass
    return {"profiles": {}, "current": 0, "updated": 0}


def _save_state(state: dict) -> None:
    try:
        folder = _profiles_dir()
        folder.mkdir(parents=True, exist_ok=True)
        state["updated"] = time.time()
        path = _state_file()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(path)
    except Exception:
        pass


def _profile_dir(index: int) -> Path:
    return _profiles_dir() / f"profile_{int(index)}"


def _find_live_dir() -> Path | None:
    for cand in _candidate_data_dirs():
        try:
            if cand.is_dir() and any(cand.iterdir()):
                return cand
        except Exception:
            continue
    return None


def _copy_tree(src: Path, dst: Path) -> int:
    """Copy small configuration files (skip logs/dumps) from src to dst. Returns file count."""
    copied = 0
    for root, dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        target_root = dst / rel
        try:
            target_root.mkdir(parents=True, exist_ok=True)
        except Exception:
            continue
        for name in files:
            p = Path(root) / name
            if p.suffix.lower() in _SKIP_SUFFIXES:
                continue
            try:
                if p.stat().st_size > MAX_PROFILE_FILE_BYTES:
                    continue
                shutil.copy2(p, target_root / name)
                copied += 1
            except Exception:
                continue
    return copied


def capture_profile(index: int, live_dir: Path | None = None) -> bool:
    live = live_dir or _find_live_dir()
    if not live:
        return False
    target = _profile_dir(index)
    try:
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        return _copy_tree(live, target) > 0
    except Exception:
        return False


def restore_profile(index: int, live_dir: Path | None = None) -> bool:
    src = _profile_dir(index)
    live = live_dir or _find_live_dir()
    if not live or not src.is_dir():
        return False
    try:
        return _copy_tree(src, live) > 0
    except Exception:
        return False


def _slot_exists(index: int) -> bool:
    try:
        return _profile_dir(index).is_dir() and any(_profile_dir(index).iterdir())
    except Exception:
        return False


def before_hop(warp_bin: str | None = None) -> str:
    """Cycle WARP's local profile before a rotation. Returns a short log label."""
    if not enabled():
        return ""
    try:
        count = profile_count()
        state = _state()
        profiles = state.setdefault("profiles", {})
        cur_raw = state.get("current", 0)
        try:
            current = int(cur_raw) % count
        except (TypeError, ValueError):
            current = 0
        captured = [i for i in range(count) if _slot_exists(i)]
        if not captured:
            if capture_profile(0):
                profiles["0"] = {"at": time.time()}
                state["current"] = 0
                _save_state(state)
                return L(f"WARP profile 1/{count} saved", f"Perfil WARP 1/{count} guardado", f"Профиль WARP 1/{count} сохранён")
            return ""
        nxt = (current + 1) % count
        if _slot_exists(nxt):
            if restore_profile(nxt):
                state["current"] = nxt
                profiles[str(nxt)] = {"at": time.time(), "used": True}
                _save_state(state)
                return L(f"WARP profile {nxt + 1}/{count}", f"Perfil WARP {nxt + 1}/{count}", f"Профиль WARP {nxt + 1}/{count}")
            return ""
        # Empty slot: save the current one if needed, then create a fresh registration for this slot.
        if not _slot_exists(current):
            capture_profile(current)
        if warp_bin:
            try:
                from ouc_common import run_warp
                rc, _ = run_warp(["registration", "new"], warp_bin=warp_bin, timeout=10.0)
            except Exception:
                rc = 1
            if rc == 0 and capture_profile(nxt):
                state["current"] = nxt
                profiles[str(nxt)] = {"at": time.time(), "new": True}
                _save_state(state)
                return L(f"WARP profile {nxt + 1}/{count} (new registration)",
                         f"Perfil WARP {nxt + 1}/{count} (registro nuevo)",
                         f"Профиль WARP {nxt + 1}/{count} (новая регистрация)")
        # Registration new failed: keep the live/current profile and let the normal hop continue.
        state["current"] = current
        _save_state(state)
        return ""
    except Exception:
        return ""


def after_hop(ok: bool) -> None:
    """Refresh the active profile backup after a successful hop (best-effort, never raises)."""
    if not enabled() or not ok:
        return
    try:
        state = _state()
        try:
            cur = int(state.get("current", 0)) % profile_count()
        except (TypeError, ValueError):
            cur = 0
        if capture_profile(cur):
            state.setdefault("profiles", {})[str(cur)] = {"at": time.time(), "ok": True}
            _save_state(state)
    except Exception:
        pass


def status() -> dict:
    """Small status dict for the app health/state."""
    try:
        state = _state()
        count = profile_count()
        slots = [{"index": i, "saved": _slot_exists(i)} for i in range(count)]
        return {"enabled": enabled(), "count": count,
                "current": int(state.get("current", 0) or 0) % max(1, count),
                "slots": slots}
    except Exception:
        return {"enabled": False, "count": 2, "current": 0, "slots": []}
