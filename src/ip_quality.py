"""IP quality score from response latency and stability (in addition to the free-limit check).

The guard already tests every new address in a hidden chat (ip_probe).  Those results are recorded
here as latency samples (EWMA) and success/failure history, so openhop can tell a fast, reliable
exit from a slow/flaky one.  By default this only feeds the UI/health and proxy ordering; it never
rejects a WARP address that simply works, so the regular search behavior stays unchanged.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from ouc_common import GUARD_DIR, normalize_v6_64

MAX_IPS = 400
MAX_SAMPLES = 12
_LOCK = threading.RLock()


def _state_file() -> Path:
    """Resolve the state file at call time so a patched proxy_chain.LANE_DIR is honoured."""
    try:
        import proxy_chain
        return Path(proxy_chain.LANE_DIR) / "ip_quality.json"
    except Exception:
        return GUARD_DIR / "ip_quality.json"


def _settings() -> dict:
    try:
        import ouc_common
        raw = json.loads((Path(ouc_common.DEST_DIR) / "app_settings.json").read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def enabled() -> bool:
    """IP quality collection can be turned off in app_settings.json ("ip_quality": false)."""
    try:
        return bool(_settings().get("ip_quality", True))
    except Exception:
        return True


def _key(ip: str) -> str:
    s = str(ip or "").strip()
    if not s:
        return ""
    if ":" in s:
        try:
            p = normalize_v6_64(s)
            if p:
                return p
        except Exception:
            pass
    return s


def _load() -> dict:
    try:
        raw = json.loads(_state_file().read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) and isinstance(raw.get("ips"), dict) else {"ips": {}}
    except Exception:
        return {"ips": {}}


def _save(data: dict) -> None:
    try:
        path = _state_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except Exception:
        pass


def record(ip: str, *, ok: bool | None, latency_ms: float | None = None, verdict: str = "") -> None:
    """Record one probe/rotation observation for an address or /64 prefix.

    ok=True: answered/worked; ok=False: timeout/network error; ok=None: neutral (e.g. spent limit).
    """
    key = _key(ip)
    if not key or not enabled():
        return
    try:
        with _LOCK:
            data = _load()
            ips = data.setdefault("ips", {})
            item = ips.get(key)
            if not isinstance(item, dict):
                item = {"samples": [], "ok": 0, "fail": 0, "latency_ms": 0.0, "last_verdict": ""}
            now = time.time()
            lat = None
            try:
                if latency_ms is not None and float(latency_ms) >= 0:
                    lat = float(latency_ms)
            except (TypeError, ValueError):
                lat = None
            if ok is True:
                item["ok"] = int(item.get("ok", 0) or 0) + 1
            elif ok is False:
                item["fail"] = int(item.get("fail", 0) or 0) + 1
            if lat is not None and ok is not False:
                old = float(item.get("latency_ms", 0) or 0)
                item["latency_ms"] = round(lat if old <= 0 else old * 0.7 + lat * 0.3, 1)
            if verdict:
                item["last_verdict"] = str(verdict)[:24]
            item["last_at"] = now
            samples = item.get("samples") if isinstance(item.get("samples"), list) else []
            samples.append([round(now, 1), None if ok is None else bool(ok), None if lat is None else round(lat, 1)])
            item["samples"] = samples[-MAX_SAMPLES:]
            ips[key] = item
            if len(ips) > MAX_IPS:
                keep = sorted(ips.items(), key=lambda kv: float((kv[1] or {}).get("last_at", 0) or 0))[-MAX_IPS:]
                data["ips"] = dict(keep)
            _save(data)
    except Exception:
        pass


def score(ip: str, now: float | None = None) -> float:
    """0..100 quality score: neutral 50 without history, higher for fast reliable addresses."""
    key = _key(ip)
    if not key:
        return 50.0
    try:
        with _LOCK:
            item = _load().get("ips", {}).get(key)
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
            lat_score = 0.5 if latency <= 0 else 1.0 / (1.0 + latency / 4000.0)
            value = 55.0 * success + 35.0 * lat_score + 10.0
            # Stability: penalize swinging latency samples.
            lats = [float(s[2]) for s in (item.get("samples") or [])
                    if isinstance(s, (list, tuple)) and len(s) >= 3 and s[2] is not None]
            if len(lats) >= 2:
                mean = sum(lats) / len(lats)
                var = sum((x - mean) ** 2 for x in lats) / len(lats)
                spread = (var ** 0.5) / max(mean, 1.0)
                value -= min(20.0, spread * 25.0)
            last_at = float(item.get("last_at", 0) or 0)
            if last_at and now - last_at > 3 * 3600:
                # Old observations fade towards neutral.
                fade = min(1.0, (now - last_at - 3 * 3600) / (12 * 3600))
                value = value * (1.0 - fade) + 50.0 * fade
            return max(0.0, min(100.0, value))
    except Exception:
        return 50.0


def is_poor(ip: str, threshold: float = 35.0) -> bool:
    """True when there is enough history and the address is slow/unreliable."""
    try:
        item = _load().get("ips", {}).get(_key(ip)) or {}
        if int(item.get("ok", 0) or 0) + int(item.get("fail", 0) or 0) < 2:
            return False
        return score(ip) < threshold
    except Exception:
        return False


def summary(limit: int = 8) -> list[dict]:
    """Compact quality list for the UI/health panel (addresses/prefixes only, no secrets)."""
    try:
        with _LOCK:
            ips = _load().get("ips", {})
            rows = []
            for key, item in ips.items():
                if not isinstance(item, dict):
                    continue
                rows.append({
                    "ip": key,
                    "score": round(score(key), 1),
                    "ok": int(item.get("ok", 0) or 0),
                    "fail": int(item.get("fail", 0) or 0),
                    "latency_ms": round(float(item.get("latency_ms", 0) or 0), 1),
                    "last_verdict": str(item.get("last_verdict") or ""),
                    "last_at": float(item.get("last_at", 0) or 0),
                })
            rows.sort(key=lambda r: r.get("last_at", 0), reverse=True)
            return rows[:max(1, int(limit))]
    except Exception:
        return []


def reset() -> None:
    try:
        with _LOCK:
            _save({"ips": {}})
    except Exception:
        pass
