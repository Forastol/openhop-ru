"""Offline: the notices check waits 15 min, longer only when the server asks (low-spend mode), backs off on failures.

Run: python tools\\test_notices.py <scratch dir>   (fake LOCALAPPDATA, no network)
"""
import io
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

SRC = Path(__file__).resolve().parent.parent / "src"
os.environ["LOCALAPPDATA"] = str(Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp()) / "fake_lad_notices")
sys.path.insert(0, str(SRC))
os.environ["OPENHOP_TURBO"] = "0"   # the plain checks below; the Turbo list part is tested on its own
import notices  # noqa: E402

res = []


def check(name, ok, detail=""):
    res.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


M = 60
S = notices.sanitize
check("normal = 15 min", notices.REFRESH_EVERY == 15 * M)
check("no field -> 15 min", S({})["next_check_s"] == 15 * M)
check("server asks 60 min -> 60", S({"next_check_s": 3600})["next_check_s"] == 60 * M)
check("server asks 30 min -> 30", S({"next_check_s": 1800})["next_check_s"] == 30 * M)
check("server asks 1 min -> still 15 (can't shorten)", S({"next_check_s": 60})["next_check_s"] == 15 * M)
check("0 -> 15", S({"next_check_s": 0})["next_check_s"] == 15 * M)
check("junk -> 15", S({"next_check_s": "x"})["next_check_s"] == 15 * M and S({"next_check_s": -5})["next_check_s"] == 15 * M)
check("server asks 2 h -> 120 (4.1.4)", S({"next_check_s": 7200})["next_check_s"] == 120 * M)
check("huge -> 120 max", S({"next_check_s": 10 ** 8})["next_check_s"] == 120 * M)
check("not a dict -> 15", S(None)["next_check_s"] == 15 * M)

W = notices.next_wait
mid = 0.5  # rand=0.5 -> no jitter
check("ok, normal -> 15 min", W(True, 0, 900, mid) == 15 * M)
check("ok, low-spend -> 60 min", W(True, 0, 3600, mid) == 60 * M)
check("ok, bad hint -> 15", W(True, 0, 5, mid) == 15 * M and W(True, 0, 0, mid) == 15 * M)
check("fail 1 -> 15", W(False, 1, 3600, mid) == 15 * M)
check("fail 2 -> 30", W(False, 2, 900, mid) == 30 * M)
check("fail 3 -> 60", W(False, 3, 900, mid) == 60 * M)
check("fail 4 -> 120", W(False, 4, 900, mid) == 120 * M)
check("fail 9 -> still 120", W(False, 9, 900, mid) == 120 * M)
check("jitter low end -10 %", abs(W(True, 0, 900, 0.0) - 15 * M * 0.9) < 1e-6)
check("jitter high end +10 %", abs(W(True, 0, 900, 1.0) - 15 * M * 1.1) < 1e-6)
rs = [W(True, 0, 900) for _ in range(200)]
check("random waits stay within +-10 %", all(15 * M * 0.9 <= r <= 15 * M * 1.1 for r in rs) and len(set(rs)) > 50)
check("a stale copy is trusted well past the longest wait", notices.TRUST_CACHE_FOR >= 3 * notices.MAX_WAIT)

# ---------------------------------------------------------------- live endpoint and fallback
class Reply(io.BytesIO):
    status = 200

    def __init__(self, url, payload):
        super().__init__(json.dumps(payload).encode("utf-8"))
        self.url = url

    def geturl(self):
        return self.url


live, legacy = notices.NOTICES_URL, notices.LEGACY_NOTICES_URL
live_data = {"v": 1, "updated": 100, "maintenance": {"mode": "off"}, "notices": []}
old_data = {**live_data, "updated": 50, "maintenance": {"mode": "block_soft"}}
urls = []


def serve_response(replies):
    def open_url(req, timeout):
        urls.append(req.full_url)
        response = replies[req.full_url]
        if isinstance(response, Exception):
            raise response
        return response
    return patch.object(notices.urllib.request, "urlopen", side_effect=open_url)


with serve_response({live: Reply(live, live_data)}):
    check("successful live check needs no static request", notices.fetch() and urls == [live])
    check("keeps the live response", notices._cached()["updated"] == 100)
    check("live answer -> normal pace (4.1.4)", notices._last_fetch["live"] is True)
for failed_live in (HTTPError(live, 503, "unavailable", {}, None), Reply(live, {}), Reply("https://example.com", live_data)):
    urls.clear()
    with serve_response({live: failed_live, legacy: Reply(legacy, old_data)}):
        check("failed live check falls back to the static file", notices.fetch() and urls == [live, legacy])
        check("static fallback can carry maintenance", notices._cached()["maintenance"]["mode"] == "block_soft")
        check("only the static copy answered -> back off like a failure (4.1.4)", notices._last_fetch["live"] is False)
with serve_response({live: Reply(live, {}), legacy: Reply(legacy, [])}):
    check("two invalid replies leave the last good copy in place", not notices.fetch() and notices._cached()["updated"] == 50)

# 4.0.2: the live answer also brings the Turbo list (one request instead of two); the guard merges it later.
import turbo  # noqa: E402
turbo_list = {"ok": True, "full": True, "next": 1795700100000, "total": 1, "entries": [["abcdef0123456789", "2026-11-26", "w", 1]]}
asked = f"{live}?turbo_since=1234"
urls.clear()
with patch.object(notices, "_turbo_since", return_value=1234), serve_response({asked: Reply(asked, {**live_data, "updated": 120, "turbo": turbo_list})}):
    check("Turbo on: one request asks for the list too", notices.fetch() and urls == [asked], str(urls))
feed = json.loads(turbo.FEED_FILE.read_text(encoding="utf-8"))
check("the list is kept for the guard", feed["body"]["entries"] == turbo_list["entries"])
check("the notices are read as usual", notices._cached()["updated"] == 120 and "turbo" not in notices._cached())
turbo.FEED_FILE.unlink()
urls.clear()
with patch.object(notices, "_turbo_since", return_value=-1), serve_response({live: Reply(live, live_data)}):
    check("Turbo off: no list asked", notices.fetch() and urls == [live])
check("Turbo off: nothing kept", not turbo.FEED_FILE.exists())

# ---------------------------------------------------------------- ads (Russian build: cut out)
import time  # noqa: E402

GO = "https://openhop.cfd/go/"


def ad(i, **kw):
    return {"kind": "ad", "id": i, "title": "Potato Panic", "body": "A fast game.", "link": GO + i, "show": "banner",
            "min_version": "4.0.0", **kw}


def serve(items):
    notices.CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    notices.CACHE_FILE.write_text(json.dumps({"fetched": int(time.time()), "data": S({"notices": items})}), encoding="utf-8")


d = S({"notices": [ad("n_a1"), ad("n_bad", link="https://evil.example/"), {"id": "n_note", "title": "hi"}]})
ids = [n["id"] for n in d["notices"]]
check("ads from openhop.cfd are dropped", ids == ["n_note"], str(ids))
check("plain notices keep kind notice", d["notices"][0]["kind"] == "notice")
serve([ad("n_p1", show="popup"), ad("n_b1"), {"id": "n_note", "title": "hi"}])
check("no ads are shown, even from an old cache; notices stay",
      [n["id"] for n in notices.current("4.0.0")["notices"]] == ["n_note"])
notices.ad_seen("n_p1", "popup")
notices.ad_seen("n_b1", "banner", view_order="o_1234567890")
today = notices.utc_day()
check("ad views are never stored", notices.ads_seen_on(today) == [] and notices.ad_orders_seen_on(today) == [])
notices.dismiss("n_note")
check("notices can still be closed", [n["id"] for n in notices.current("4.0.0")["notices"]] == [])
import usage_stats  # noqa: E402
check("usage summary has no ad fields or ad helper",
      not hasattr(usage_stats, "_ads_of_day") and "ads" not in usage_stats.summary.__code__.co_names)

# ---------------------------------------------------------------- upstream Telegram promo (Russian build: cut out)
maint = S({"maintenance": {
    "mode": "notice",
    "title": "Maintenance: we're facing attacks every day",
    "message": "We're working on it, so openhop may be slow or fail now and then. "
               "Follow us on Telegram for the latest news. (t.me/openhop)",
    "title_es": "Mantenimiento: estamos sufriendo ataques a diario",
    "message_es": "Estamos trabajando en ello, así que openhop puede ir lento o fallar a ratos. "
                  "Síguenos en Telegram para enterarte de todo. (t.me/openhop)",
    "link": "https://t.me/openhop",
}})
mm = maint["maintenance"]
check("maintenance text keeps the notice, drops the Telegram sentence",
      mm["message"] == "We're working on it, so openhop may be slow or fail now and then." and
      mm["message_es"] == "Estamos trabajando en ello, así que openhop puede ir lento o fallar a ratos.", repr(mm["message"]))
check("maintenance Telegram link is dropped", mm["link"] == "" and mm["mode"] == "notice", repr(mm["link"]))

m2 = S({"maintenance": {"mode": "notice", "title": "Follow us: t.me/openhop", "message": "Plain message.",
                        "link": "https://example.com/help"}})
check("maintenance keeps non-Telegram links and drops Telegram-only titles",
      m2["maintenance"]["link"] == "https://example.com/help" and m2["maintenance"]["title"] == "" and
      m2["maintenance"]["message"] == "Plain message.", str(m2["maintenance"]))

n_tg = S({"notices": [
    {"id": "n_1", "title": "News", "body": "Read more on Telegram: t.me/openhop", "link": "https://t.me/openhop"},
    {"id": "n_2", "title": "News 2", "body": "Normal text", "link": "https://telegram.me/openhop"},
    {"id": "n_3", "title": "News 3", "body": "Normal text. telegram.me/openhop", "link": "https://openhop.cfd/news"},
]})["notices"]
byid = {n["id"]: n for n in n_tg}
check("notice Telegram links and mentions are cut, normal notices stay",
      [n["id"] for n in n_tg] == ["n_1", "n_2", "n_3"] and
      byid["n_1"]["body"] == "" and byid["n_1"]["link"] == "" and
      byid["n_2"]["link"] == "" and byid["n_3"]["body"] == "Normal text." and
      byid["n_3"]["link"] == "https://openhop.cfd/news", str(byid))

# ---------------------------------------------------------------- Russian maintenance texts
def serve_maint(m):
    notices.CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    notices.CACHE_FILE.write_text(json.dumps({"fetched": int(time.time()), "data": S({"maintenance": m})}), encoding="utf-8")


serve_maint({
    "mode": "notice",
    "title": "Maintenance: we're facing attacks every day",
    "message": "We're working on it, so openhop may be slow or fail now and then.",
    "title_es": "Mantenimiento: estamos sufriendo ataques a diario",
    "message_es": "Estamos trabajando en ello, asi que openhop puede ir lento o fallar a ratos.",
})
with patch.object(notices, "ui_language", return_value="ru"):
    cur_ru = notices.current("4.1.4")
check("Russian build: known maintenance text is shown in Russian",
      cur_ru["maintenance"]["title"] == "Технические работы: нас ежедневно атакуют" and
      cur_ru["maintenance"]["message"].startswith("Мы работаем над этим") and cur_ru["lang"] == "ru",
      repr(cur_ru["maintenance"]))
with patch.object(notices, "ui_language", return_value="es"):
    cur_es = notices.current("4.1.4")
check("Spanish maintenance still uses the Spanish fields",
      cur_es["maintenance"]["title"] == "Mantenimiento: estamos sufriendo ataques a diario" and cur_es["lang"] == "es")
serve_maint({"mode": "notice", "title": "Server title", "message": "Server message",
             "title_ru": "Заголовок сервера", "message_ru": "Сообщение сервера"})
with patch.object(notices, "ui_language", return_value="ru"):
    cur_fields = notices.current("4.1.4")
check("explicit Russian fields from the server win over the dictionary",
      cur_fields["maintenance"]["title"] == "Заголовок сервера" and
      cur_fields["maintenance"]["message"] == "Сообщение сервера")
serve_maint({"mode": "notice", "title": "Unknown title", "message": "Unknown message"})
with patch.object(notices, "ui_language", return_value="ru"):
    cur_unknown = notices.current("4.1.4")
check("unknown maintenance text is left untouched",
      cur_unknown["maintenance"]["title"] == "Unknown title" and
      cur_unknown["maintenance"]["message"] == "Unknown message")

print(f"{sum(res)}/{len(res)} passed")
sys.exit(0 if all(res) else 1)
