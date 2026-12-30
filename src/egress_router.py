"""Health-scored registry for outbound egress routes.

Routes are ordered by recent success rate and latency instead of blindly trying every node
in list order.  The registry is intentionally small and dependency-free: WARP, Tor, clean
endpoints and every user proxy share the same score, so fallbacks can prefer what actually
works on this network.  Everything is best-effort: any failure to read/write the stats file
is ignored and never affects connectivity.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

_LOCK = threading.RLock()
_STATE: dict[str, dict] | None = None
_STATE_PATH: str = ""
_DIRTY = False
_LAST_SAVE = 0.0
SAVE_INTERVAL = 0.5
MAX_HISTORY = 60.0
FAIL_COOLDOWN_SECONDS = 25.0
FAIL_STREAK_PENALTY = 9.0


def _settings() -> dict:
    try:
        from ouc_common import DEST_DIR
        raw = json.loads((DEST_DIR / "app_settings.json").read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def health_enabled() -> bool:
    """Health scoring can be turned off in app_settings.json ("egress_health": false)."""
    try:
        return bool(_settings().get("egress_health", True))
    except Exception:
        return True


def fallback_seconds() -> float:
    """How long a connection may spend trying failed nodes before falling back (N seconds)."""
    try:
        value = float(_settings().get("egress_fallback_seconds", 4) or 4)
    except (TypeError, ValueError):
        value = 4.0
    return max(0.5, min(30.0, value))


def _stats_path() -> Path:
    try:
        import proxy_chain
        base = proxy_chain.LANE_DIR
    except Exception:
        from ouc_common import LANE_DIR as base
    return Path(base) / "egress_health.json"


def _load_locked() -> dict[str, dict]:
    global _STATE, _STATE_PATH
    path = _stats_path()
    key = str(path)
    if _STATE is not None and _STATE_PATH == key:
        return _STATE
    data: dict[str, dict] = {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
    except Exception:
        data = {}
    _STATE = data
    _STATE_PATH = key
    return data


def _save_locked(force: bool = False) -> None:
    global _DIRTY, _LAST_SAVE
    if not _DIRTY and not force:
        return
    now = time.time()
    if not force and now - _LAST_SAVE < SAVE_INTERVAL:
        return
    try:
        path = _stats_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(_load_locked(), indent=2), encoding="utf-8")
        tmp.replace(path)
        _DIRTY = False
        _LAST_SAVE = now
    except Exception:
        pass


def _empty_stats() -> dict:
    return {
        "ok": 0, "fail": 0, "latency_ms": 0.0, "last_ms": 0.0,
        "last_ok": 0.0, "last_fail": 0.0, "fail_streak": 0, "ok_streak": 0,
    }


def note(route: str, ok: bool, latency_ms: float | None = None) -> None:
    """Record one real connection attempt for a route (best-effort, never raises)."""
    global _DIRTY
    if not route:
        return
    try:
        if not health_enabled():
            return
        with _LOCK:
            state = _load_locked()
            item = state.get(route)
            if not isinstance(item, dict):
                item = _empty_stats()
            now = time.time()
            lat = 0.0
            try:
                if latency_ms is not None:
                    lat = max(0.0, float(latency_ms))
            except (TypeError, ValueError):
                lat = 0.0
            if ok:
                item["ok"] = int(item.get("ok", 0) or 0) + 1
                item["fail_streak"] = 0
                item["ok_streak"] = int(item.get("ok_streak", 0) or 0) + 1
                item["last_ok"] = now
                if lat > 0:
                    old = float(item.get("latency_ms", 0) or 0)
                    item["latency_ms"] = lat if old <= 0 else (old * 0.7 + lat * 0.3)
                    item["last_ms"] = lat
            else:
                item["fail"] = int(item.get("fail", 0) or 0) + 1
                item["fail_streak"] = int(item.get("fail_streak", 0) or 0) + 1
                item["ok_streak"] = 0
                item["last_fail"] = now
                if lat > 0:
                    item["last_ms"] = lat
            total = int(item.get("ok", 0)) + int(item.get("fail", 0))
            if total > 1000:  # keep the file tiny and let old history fade naturally
                item["ok"] = max(0, int(item["ok"]) // 2)
                item["fail"] = max(0, int(item["fail"]) // 2)
            state[route] = item
            _DIRTY = True
            _save_locked()
    except Exception:
        pass


def score(route: str, now: float | None = None) -> float:
    """0..100 score: neutral 50 with no history, higher for success, fast and fresh routes."""
    try:
        with _LOCK:
            state = _load_locked()
            item = state.get(route)
            if not isinstance(item, dict):
                return 50.0
            ok = int(item.get("ok", 0) or 0)
            fail = int(item.get("fail", 0) or 0)
            total = ok + fail
            if total <= 0:
                return 50.0
            now = time.time() if now is None else float(now)
            success = ok / total
            latency = float(item.get("latency_ms", 0) or 0)
            lat_score = 1.0 if latency <= 0 else 1.0 / (1.0 + latency / 250.0)
            value = 60.0 * success + 40.0 * lat_score
            last_ok = float(item.get("last_ok", 0) or 0)
            if last_ok and 0 <= now - last_ok < 300:
                value += 4.0 * (1.0 - (now - last_ok) / 300.0)
            fresh_window = _settings().get("egress_health_window", MAX_HISTORY)
            try:
                window = max(10.0, float(fresh_window))
            except (TypeError, ValueError):
                window = MAX_HISTORY
            last_fail = float(item.get("last_fail", 0) or 0)
            if last_fail and last_ok < last_fail:
                age = max(0.0, now - last_fail)
                if age <= window:
                    value -= 12.0 * (1.0 - age / window)
            streak = int(item.get("fail_streak", 0) or 0)
            if streak > 0:
                value -= min(35.0, FAIL_STREAK_PENALTY * streak)
            if item.get("fail") and not ok:
                value = min(value, 20.0)
            return max(0.0, min(100.0, value))
    except Exception:
        return 50.0


def penalized(route: str, max_streak: int = 2, cooldown: float = FAIL_COOLDOWN_SECONDS) -> bool:
    """True when a route failed repeatedly very recently: skip it while healthier nodes exist."""
    try:
        with _LOCK:
            item = _load_locked().get(route)
            if not isinstance(item, dict):
                return False
            streak = int(item.get("fail_streak", 0) or 0)
            if streak < max_streak:
                return False
            last_fail = float(item.get("last_fail", 0) or 0)
            return bool(last_fail) and time.time() - last_fail <= cooldown
    except Exception:
        return False


def rank(routes: list[str], now: float | None = None) -> list[str]:
    """Sort routes by score (best first). Ties keep their original order."""
    try:
        indexed = list(enumerate(routes))
        indexed.sort(key=lambda pair: (-score(pair[1], now), pair[0]))
        return [route for _, route in indexed]
    except Exception:
        return list(routes)


def best(routes: list[str], now: float | None = None) -> str:
    ranked = rank(routes, now)
    return ranked[0] if ranked else ""


def snapshot() -> dict:
    """Scores and counters for the UI/health panel (never includes proxy credentials)."""
    try:
        with _LOCK:
            state = _load_locked()
            _save_locked(force=True)
            now = time.time()
            out = {}
            for route, item in state.items():
                if not isinstance(item, dict):
                    continue
                out[route] = {
                    "ok": int(item.get("ok", 0) or 0),
                    "fail": int(item.get("fail", 0) or 0),
                    "latency_ms": round(float(item.get("latency_ms", 0) or 0), 1),
                    "fail_streak": int(item.get("fail_streak", 0) or 0),
                    "last_ok": float(item.get("last_ok", 0) or 0),
                    "last_fail": float(item.get("last_fail", 0) or 0),
                    "score": round(score(route, now), 1),
                    "penalized": route in state and penalized(route),
                }
            return out
    except Exception:
        return {}


def flush() -> None:
    try:
        with _LOCK:
            _save_locked(force=True)
    except Exception:
        pass


def reset() -> None:
    global _STATE, _STATE_PATH, _DIRTY, _LAST_SAVE
    try:
        with _LOCK:
            _STATE = {}
            _STATE_PATH = str(_stats_path())
            _DIRTY = True
            _LAST_SAVE = 0.0
            _save_locked(force=True)
    except Exception:
        pass


# ---- route key helpers ----------------------------------------------------
def warp_route() -> str:
    return "warp"


def tor_route() -> str:
    return "tor"


def clean_route(endpoint: str = "") -> str:
    ep = str(endpoint or "").strip()
    return f"clean:{ep}" if ep else "clean"


def custom_route(label: str) -> str:
    return f"custom:{label}"


def vpn_route(vpn_id: str = "") -> str:
    vid = str(vpn_id or "").strip()
    return f"vpn:{vid}" if vid else "vpn"
