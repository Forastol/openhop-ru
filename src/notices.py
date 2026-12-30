"""Announcements and maintenance mode, set by the openhop dev team.

The app reads https://openhop.cfd/api/notices/live every 15 minutes (the server may ask for longer, up to 120):
    {"v": 1, "updated": ts, "next_check_s": 900,
     "maintenance": {"mode": "off|notice|block_soft|block", "title", "message", "title_es", "message_es",
                     "until", "link", "min_version", "max_version"},
     "notices": [{"id", "style", "title", "body", "title_es", "body_es", "link", "link_label",
                  "link_label_es", "show": "banner|popup|both", "dismissible", "start", "end",
                  "min_version", "max_version"}]}

Everything from the server is treated as untrusted: plain text only (the UI never renders it as HTML),
fixed lists for styles and modes, https links only, lengths capped. If the server can't be reached, the
last copy is used for a while and then dropped, so openhop never stays blocked because of a stale copy.

Maintenance modes:
  notice      a popup when the app opens + a banner.
  block_soft  openhop is paused, with a small "continue anyway" (asks once per maintenance).
  block       openhop is paused. "Paused" = the window shows the maintenance screen and Zen Guard stops
              rotating IPs. The proxy keeps running, so OpenCode itself still connects (it just won't
              get new IPs): cutting it would break OpenCode for everyone wired to openhop.
"""

from __future__ import annotations

import ctypes
import json
import random
import re
import threading
import time
import urllib.request
from urllib.parse import urlsplit

from ouc_common import DEST_DIR, SERVER_VERSION, VERSION, append_log

NOTICES_URL = "https://openhop.cfd/api/notices/live"
LEGACY_NOTICES_URL = "https://openhop.cfd/api/notices"
CACHE_FILE = DEST_DIR / "notices.json"
STATE_FILE = DEST_DIR / "notices_state.json"   # dismissed notices, "continue anyway" choices
LOG_FILE = DEST_DIR / "logs" / "notices.log"
# The dev team's own PCs: this file makes maintenance not apply here (announcements still show), so the team can
# keep using and testing openhop while users see the maintenance screen.
SKIP_FILE = DEST_DIR / "skip_maintenance.flag"
# Cloudflare's free plan allows 100k requests a day and /api/notices was most of them. So: every 15 min, longer when
# the server asks (next_check_s, "low-spend mode"), doubled after each failed try, +-10 % so apps don't ask together.
# 4.1.4: up to 2 h (was 1 h), so a site out of its daily quota isn't asked every hour by every app.
REFRESH_EVERY = 15 * 60
MAX_WAIT = 2 * 3600
JITTER = 0.10
TRUST_CACHE_FOR = 6 * 3600     # an old copy older than this is ignored (fail open); well over MAX_WAIT
MAX_BYTES = 64 * 1024
TURBO_MAX_BYTES = 4 * 1024 * 1024   # with the Turbo list (4.0.2+): a full list can be ~1 MB

# Russian build: adverts from openhop.cfd (kind "ad") are cut out completely: they are dropped while parsing, never
# shown, never counted and never sent in the anonymous usage summary.
MODES = ("off", "notice", "block_soft", "block")
STYLES = ("stripes", "info", "success", "warning", "danger", "plain")
SHOWS = ("banner", "popup", "both")
MAX_NOTICES = 10

_lock = threading.Lock()
_VER_RE = re.compile(r"^\d{1,4}(\.\d{1,4}){0,3}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")


# ---------------------------------------------------------------- validation
def _text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return _CTRL_RE.sub("", value).strip()[:limit]


def _link(value) -> str:
    if not isinstance(value, str):
        return ""
    v = value.strip()
    if len(v) > 300 or not v.startswith("https://") or any(c in v for c in " \t\r\n\"'<>\\`"):
        return ""
    return v


# Russian build: the upstream team's own Telegram channel (t.me/openhop and the like) is cut out of everything the
# server sends: sentences that mention Telegram are dropped and Telegram links are ignored.
_TG_LINK_RE = re.compile(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)/[^\s()<>\"']*", re.I)
_TG_WORD_RE = re.compile(r"\b(?:telegram|telegrama|телеграм\w*)\b", re.I)
_TG_HOSTS = ("t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog", "www.telegram.dog")

# Russian build: the upstream server sends its maintenance/notice texts only in English (plus Spanish fields).
# These well-known texts are shown in Russian; anything unknown is left exactly as sent.
_RU_TEXTS = {
    "Maintenance: we're facing attacks every day": "Технические работы: нас ежедневно атакуют",
    "We're working on it, so openhop may be slow or fail now and then.":
        "Мы работаем над этим, поэтому openhop может работать медленно или периодически давать сбои.",
    "openhop is under maintenance": "openhop на техническом обслуживании",
    "openhop is paused for a moment. OpenCode still connects, without new IPs.":
        "openhop ненадолго приостановлен. OpenCode продолжает работать, но без новых IP.",
    "More info": "Подробнее",
}


def _is_tg_link(url: str) -> bool:
    try:
        return (urlsplit(url).hostname or "").lower() in _TG_HOSTS
    except ValueError:
        return False


def _clean_link(value) -> str:
    v = _link(value)
    return "" if _is_tg_link(v) else v


def _no_tg(text: str) -> str:
    """Drop sentences that promote a Telegram channel. Non-strings and empty text give ""."""
    if not isinstance(text, str) or not text:
        return ""
    kept = []
    for part in re.split(r"(?<=[.!?…])\s+|\n+", text):
        part = part.strip()
        if part and not _TG_LINK_RE.search(part) and not _TG_WORD_RE.search(part):
            kept.append(part)
    return " ".join(kept)


def _num(value) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return 0
    return n if 0 <= n < 10_000_000_000 else 0


def _ver(value) -> str:
    return value.strip() if isinstance(value, str) and _VER_RE.match(value.strip()) else ""


def sanitize(raw) -> dict:
    """Keep only well-formed fields. Unknown modes/styles fall back to the safest choice."""
    out = {"v": 1, "updated": 0, "next_check_s": REFRESH_EVERY, "maintenance": {"mode": "off"}, "notices": []}
    if not isinstance(raw, dict):
        return out
    out["updated"] = _num(raw.get("updated"))
    # The server can only make the app wait LONGER, never shorter, and never past MAX_WAIT. 0 or junk -> normal.
    out["next_check_s"] = min(max(_num(raw.get("next_check_s")), REFRESH_EVERY), MAX_WAIT)
    m = raw.get("maintenance")
    if isinstance(m, dict):
        mode = m.get("mode") if m.get("mode") in MODES else "off"
        out["maintenance"] = {
            "mode": mode,
            "title": _text(_no_tg(m.get("title")), 120), "message": _text(_no_tg(m.get("message")), 600),
            "title_es": _text(_no_tg(m.get("title_es")), 120), "message_es": _text(_no_tg(m.get("message_es")), 600),
            "title_ru": _text(_no_tg(m.get("title_ru")), 120), "message_ru": _text(_no_tg(m.get("message_ru")), 600),
            "until": _num(m.get("until")), "link": _clean_link(m.get("link")),
            "min_version": _ver(m.get("min_version")), "max_version": _ver(m.get("max_version")),
        }
    items = raw.get("notices")
    if isinstance(items, list):
        for n in items[:MAX_NOTICES]:
            if not isinstance(n, dict) or not isinstance(n.get("id"), str) or not _ID_RE.match(n["id"]):
                continue
            if n.get("kind") == "ad":
                # Russian build: no adverts from openhop.cfd.
                continue
            item = {
                "kind": "notice",
                "id": n["id"],
                "style": n.get("style") if n.get("style") in STYLES else "info",
                "title": _text(_no_tg(n.get("title")), 120), "body": _text(_no_tg(n.get("body")), 600),
                "title_es": _text(_no_tg(n.get("title_es")), 120), "body_es": _text(_no_tg(n.get("body_es")), 600),
                "title_ru": _text(_no_tg(n.get("title_ru")), 120), "body_ru": _text(_no_tg(n.get("body_ru")), 600),
                "link": _clean_link(n.get("link")),
                "link_label": _text(n.get("link_label"), 40), "link_label_es": _text(n.get("link_label_es"), 40),
                "link_label_ru": _text(n.get("link_label_ru"), 40),
                "show": n.get("show") if n.get("show") in SHOWS else "banner",
                "dismissible": n.get("dismissible") is not False,
                "start": _num(n.get("start")), "end": _num(n.get("end")),
                "min_version": _ver(n.get("min_version")), "max_version": _ver(n.get("max_version")),
            }
            if item["title"] or item["body"]:
                out["notices"].append(item)
    return out


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split(".")) if v else ()


def _for_version(item: dict, version: str = SERVER_VERSION) -> bool:
    cur = _vtuple(_ver(version) or "0")
    lo, hi = item.get("min_version", ""), item.get("max_version", "")
    return (not lo or cur >= _vtuple(lo)) and (not hi or cur <= _vtuple(hi))


def spanish() -> bool:
    """Show the Spanish text? Follows openhop's language setting (auto = Windows language)."""
    try:
        from ouc_common import ui_lang
        return ui_lang() == "es"
    except Exception:
        try:
            return (ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x0A
        except Exception:
            return False


def ui_language() -> str:
    """The app language for server texts. The Russian build defaults to Russian."""
    try:
        from ouc_common import ui_lang
        lang = ui_lang()
        return lang if lang in ("ru", "en", "es") else "ru"
    except Exception:
        return "es" if spanish() else "en"


def _localize(item: dict, keys: tuple[str, ...], lang: str) -> dict:
    out = dict(item)
    for k in keys:
        value = item.get(k, "")
        if lang == "es" and item.get(f"{k}_es"):
            out[k] = item[f"{k}_es"]
        elif lang == "ru":
            ru = item.get(f"{k}_ru") or _RU_TEXTS.get(value)
            if ru:
                out[k] = ru
        out.pop(f"{k}_es", None)
        out.pop(f"{k}_ru", None)
    return out


def _shown(n: dict, lang: str) -> dict:
    """A notice in the app's language."""
    return _localize(n, ("title", "body", "link_label"), lang)


# ---------------------------------------------------------------- storage
def _read_json(path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except Exception as exc:
        append_log(LOG_FILE, f"couldn't save {path.name}: {exc}")


def next_wait(ok: bool, fails: int, hint: int = REFRESH_EVERY, rand: float | None = None) -> float:
    """Seconds until the next check. ok: the last check worked; fails: failed tries in a row; hint: next_check_s.

    Success: the server's hint, kept within 15-120 min. Failure (no network, 503, Cloudflare's limit): 15 min, doubled
    for each failure in a row, up to 120. Then +-10 % at random."""
    if ok:
        base = min(max(int(hint or 0), REFRESH_EVERY), MAX_WAIT)
    else:
        base = min(REFRESH_EVERY * (2 ** min(max(fails - 1, 0), 4)), MAX_WAIT)
    r = random.random() if rand is None else rand
    return base * (1 - JITTER + 2 * JITTER * r)


def _download(url: str, timeout: float, limit: int = MAX_BYTES, extra: dict | None = None) -> dict:
    # The live endpoint filters notices by this version; the Russian build speaks as its upstream base
    # version (SERVER_VERSION), otherwise openhop.cfd sends the "Update openhop to use the ranking" banner.
    req = urllib.request.Request(url, headers={"User-Agent": f"openhop/{SERVER_VERSION}", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200 or urlsplit(resp.geturl())[:2] != urlsplit(url)[:2]:
            raise ValueError(f"unexpected answer ({resp.status})")
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError("answer too big")
    raw = json.loads(body.decode("utf-8"))
    if (not isinstance(raw, dict) or raw.get("v") != 1 or
            not isinstance(raw.get("maintenance"), dict) or not isinstance(raw.get("notices"), list)):
        raise ValueError("unrecognised notices format")
    if extra is not None and isinstance(raw.get("turbo"), dict):
        extra["turbo"] = raw["turbo"]
    return sanitize(raw)


def _turbo_since() -> int:
    try:
        import turbo
        return turbo.feed_since()
    except Exception:
        return -1


# Whether the last fetch() got the live answer. The static copy is served by Cloudflare without running the site's
# code (free), but when only it answers, the live one is failing (often the daily quota): back off as on a failure.
_last_fetch = {"live": False}


def fetch(timeout: float = 10.0) -> bool:
    """Try live notices first, then the static copy. Keep the cache if both fail.
    The live answer also brings the Turbo list when Turbo is on (one request instead of two)."""
    since = _turbo_since()
    extra: dict = {}
    _last_fetch["live"] = False
    for url in (NOTICES_URL, LEGACY_NOTICES_URL):
        try:
            if url == NOTICES_URL and since >= 0:
                data = _download(f"{url}?turbo_since={since}", timeout, TURBO_MAX_BYTES, extra)
            else:
                data = _download(url, timeout)
            _last_fetch["live"] = url == NOTICES_URL
            break
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't read notices from {url}: {exc}")
    else:
        return False
    if extra.get("turbo"):
        try:
            import turbo
            turbo.save_feed(extra["turbo"])
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't keep the Turbo list: {exc}")
    with _lock:
        old = _read_json(CACHE_FILE).get("data") or {}
        _write_json(CACHE_FILE, {"fetched": int(time.time()), "data": data})
    if (old.get("maintenance") or {}).get("mode") != data["maintenance"]["mode"]:
        append_log(LOG_FILE, f"maintenance mode: {data['maintenance']['mode']}")
    return True


def _cached() -> dict:
    with _lock:
        c = _read_json(CACHE_FILE)
    if time.time() - _num(c.get("fetched")) > TRUST_CACHE_FOR:
        return sanitize({})
    return sanitize(c.get("data"))


def _maint_key(m: dict) -> str:
    """Identifies one maintenance, so "continue anyway" isn't remembered into the next one."""
    return f"{m.get('mode')}|{m.get('title')}|{m.get('message')}|{m.get('until')}"


# ---------------------------------------------------------------- what the app shows
def current(version: str = SERVER_VERSION) -> dict:
    """What the window should show right now (already localized, filtered and with dismissals applied)."""
    data = _cached()
    lang = ui_language()
    state = _read_json(STATE_FILE)
    dismissed = set(state.get("dismissed") or [])

    m = data["maintenance"]
    if m["mode"] != "off" and (not _for_version(m, version) or SKIP_FILE.is_file()):
        m = {"mode": "off"}
    m = _localize(m, ("title", "message"), lang)
    m["overridden"] = m["mode"] == "block_soft" and state.get("override") == _maint_key(data["maintenance"])

    notices = []
    now = time.time()
    for n in data["notices"]:
        if (n["start"] and now < n["start"]) or (n["end"] and now > n["end"]) or not _for_version(n, version):
            continue
        if n["dismissible"] and n["id"] in dismissed:
            continue
        notices.append(_shown(n, lang))
    return {"maintenance": m, "notices": notices, "lang": lang}


def blocked(version: str = SERVER_VERSION) -> bool:
    """True while maintenance says openhop must not rotate (read by Zen Guard every tick)."""
    m = current(version)["maintenance"]
    return m["mode"] == "block" or (m["mode"] == "block_soft" and not m.get("overridden"))


def dismiss(notice_id: str, now: float | None = None) -> None:
    """Close a notice for good."""
    if not isinstance(notice_id, str) or not _ID_RE.match(notice_id):
        return
    with _lock:
        state = _read_json(STATE_FILE)
        ids = [i for i in (state.get("dismissed") or []) if isinstance(i, str)][-50:]
        if notice_id not in ids:
            ids.append(notice_id)
        state["dismissed"] = ids
        _write_json(STATE_FILE, state)


def utc_day(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if ts is None else ts))


def ad_seen(notice_id: str, how: str = "banner", now: float | None = None, view_order: str = "") -> None:
    """Russian build: ads are removed, so nothing is counted or stored."""
    return


def ads_seen_on(day: str) -> list[str]:
    """Russian build: ads are removed, so no ad views are ever reported."""
    return []


def ad_orders_seen_on(day: str) -> list[str]:
    """Russian build: ads are removed, so no ad orders are ever reported."""
    return []


def continue_anyway() -> bool:
    """The user chose "continue anyway" during a block_soft maintenance (remembered for this one only)."""
    data = _cached()
    if data["maintenance"]["mode"] != "block_soft":
        return False
    with _lock:
        state = _read_json(STATE_FILE)
        state["override"] = _maint_key(data["maintenance"])
        _write_json(STATE_FILE, state)
    append_log(LOG_FILE, "user chose to continue during maintenance")
    return True


def start_background(on_change=None) -> None:
    """Refresh every few minutes; call on_change(current()) when what's shown changes."""
    def loop() -> None:
        last = ""
        fails = 0
        while True:
            ok = fetch()
            live = ok and _last_fetch["live"]
            fails = 0 if live else fails + 1
            try:
                cur = current()
                key = json.dumps(cur, sort_keys=True)
                if on_change and key != last:
                    last = key
                    on_change(cur)
            except Exception as exc:
                append_log(LOG_FILE, f"notices loop error: {exc}")
            hint = REFRESH_EVERY
            if live:
                try:
                    hint = _cached()["next_check_s"]
                except Exception:
                    pass
            time.sleep(next_wait(live, fails, hint))

    threading.Thread(target=loop, name="openhop-notices", daemon=True).start()
