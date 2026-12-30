"""Optional look changes for old OpenCode Desktop builds (Electron, up to 2.5, with app.asar).

The Russian build keeps this off by default and never puts openhop.cfd on the start screen. The old
wordmark patch from earlier versions is only recognised and removed. Two opt-in extras remain:
- hide OpenCode's "Free limit reached" card that replaces the chat box (because openhop has already moved
  to a new IP), see _banner_js;
- one <script> block with extras (voice typing button, "Edit project" in a tab's menu), see
  opencode_extras_js.

Safety: a working OpenCode always beats a visual change.
- Changed files are appended to app.asar and re-pointed in its header; every other byte stays identical.
  The result is checked before it replaces the original; any failure leaves OpenCode as it was.
- No full copy of app.asar is kept (old builds made a 100+ MB desktop_backup; the cleanup module removes it).
- Never while OpenCode is running (it reads app.asar live). The keeper retries later, when it's closed.
- Skipped when Electron's asar integrity check is enabled in OpenCode.exe (patching would break the app).
- Turning the settings off puts the original files back.
- OpenCode Desktop 2.6 and later is a native app with no app.asar, so none of this applies. status() says so
  ("native": True) instead of claiming that OpenCode isn't installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
from pathlib import Path

from ouc_common import DEST_DIR, ELECTRON_DESKTOP_EXE, L, append_log, desktop_kind, find_opencode_desktop, opencode_desktop_dirs

SETTING_KEY = "desktop_brand"
MARKER = "openhop-wordmark"
LOG_FILE = DEST_DIR / "logs" / "desktop_brand.log"
BACKUP_DIR = DEST_DIR / "desktop_backup"   # legacy: older builds copied app.asar here; now only removed
INDEX_PATH = ("out", "renderer", "index.html")
_FUSE_SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
_ASAR_INTEGRITY_FUSE = 4  # EnableEmbeddedAsarIntegrityValidation


def _log(msg: str) -> None:
    append_log(LOG_FILE, msg)


# ---------------------------------------------------------------------------------------------- asar helpers
def _read_header(fh) -> tuple[dict, int]:
    """Return (header json, offset where file data starts)."""
    fh.seek(0)
    raw = fh.read(16)
    if len(raw) < 16:
        raise ValueError("not an asar file")
    _, header_size, _, json_len = struct.unpack("<IIII", raw)
    if json_len <= 0 or json_len > 64 * 1024 * 1024:
        raise ValueError("bad asar header size")
    header = json.loads(fh.read(json_len).decode("utf-8"))
    return header, 8 + header_size


def _header_bytes(header: dict) -> bytes:
    js = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (4 - len(js) % 4) % 4
    payload = 4 + len(js) + pad
    return struct.pack("<IIII", 4, payload + 4, payload, len(js)) + js + b"\0" * pad


def _entry(header: dict, path: tuple[str, ...]) -> dict:
    node = header
    for part in path:
        node = node["files"][part]
    return node


def _read_entry(fh, data_start: int, entry: dict) -> bytes:
    if entry.get("unpacked"):
        raise ValueError("entry is unpacked")
    fh.seek(data_start + int(entry["offset"]))
    return fh.read(int(entry["size"]))


def _integrity(data: bytes) -> dict:
    block = 4 * 1024 * 1024
    return {
        "algorithm": "SHA256",
        "hash": hashlib.sha256(data).hexdigest(),
        "blockSize": block,
        "blocks": [hashlib.sha256(data[i:i + block]).hexdigest() for i in range(0, max(len(data), 1), block)],
    }


# ---------------------------------------------------------------------------------------------- finding OpenCode
def desktop_dir() -> Path | None:
    """The folder of an OpenCode Desktop that can be changed (Electron, up to 2.5)."""
    if native_desktop():
        return None
    for d in opencode_desktop_dirs():
        if (d / "resources" / "app.asar").is_file() and (d / ELECTRON_DESKTOP_EXE).is_file():
            return d
    return None


def native_desktop() -> bool:
    """True when the OpenCode Desktop on this PC is 2.6 or later, which openhop can't change."""
    return desktop_kind(find_opencode_desktop()) == "native"


def native_message() -> str:
    return L("From OpenCode 2.6 on, openhop's plugin does this.", "Desde OpenCode 2.6 lo hace el complemento de openhop.", "Начиная с OpenCode 2.6 это делает плагин openhop.")


def _asar_integrity_enabled(exe: Path) -> bool | None:
    """True/False from Electron's fuse wire in the exe; None if it can't be read (treated as 'don't patch')."""
    try:
        data = exe.read_bytes()
        i = data.find(_FUSE_SENTINEL)
        if i < 0:
            return None
        length = data[i + len(_FUSE_SENTINEL) + 1]
        fuses = data[i + len(_FUSE_SENTINEL) + 2: i + len(_FUSE_SENTINEL) + 2 + length]
        if len(fuses) <= _ASAR_INTEGRITY_FUSE:
            return False
        return fuses[_ASAR_INTEGRITY_FUSE:_ASAR_INTEGRITY_FUSE + 1] == b"1"
    except Exception:
        return None


def desktop_running() -> bool:
    try:
        import psutil
        d = desktop_dir()
        exe = str(d / "OpenCode.exe").lower() if d else ""
        for p in psutil.process_iter(["name", "exe"]):
            try:
                if (p.info.get("name") or "").lower() == "opencode.exe" and (not exe or (p.info.get("exe") or "").lower() == exe):
                    return True
            except Exception:
                pass
    except Exception:
        return True  # can't tell: assume it is, never patch under it
    return False


def _setting_on(key: str) -> bool:
    """Opt-in switches are off unless explicitly enabled in app_settings.json (fail closed)."""
    try:
        raw = (DEST_DIR / "app_settings.json").read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return False
        return data.get(key) is True
    except Exception:
        return False


def setting_enabled() -> bool:
    # The openhop.cfd wordmark is never added by this build; only an old patch may be removed.
    return False


# ---------------------------------------------------------------------------------------------- the free-limit banner
# When OpenCode Desktop sees a free-limit error it stores a reset time (default: 1 hour) and, until then, shows a
# "Free limit reached" card *instead of* the chat box. openhop has already switched to a new IP and sent "continue"
# by then, so the card is wrong and it hides the prompt. The card's "is it active?" check gets a "false &&" in front:
# the chat box always stays. Only that one expression changes, and it's put back exactly by removing our marker.
BANNER_KEY = "hide_limit_banner"
BANNER_MARK = "/*openhop-nobanner*/!1&&"
_BANNER_ANCHOR = b"data-component=session-free-limit"
_BANNER_RE = re.compile(r"(active:\(\)=>\{let ([\w$]+)=[\w$]+\(\);return)(![\w$]+\(\)&&\2!==null&&\2>[\w$]+\(\)\})")


def banner_setting_enabled() -> bool:
    return _setting_on(BANNER_KEY)


def _find_banner_chunk(fh, header: dict, start: int) -> tuple[tuple[str, ...], str] | None:
    """(asar path, text) of the renderer chunk that holds the free-limit card, or None."""
    try:
        assets = _entry(header, ("out", "renderer", "assets"))["files"]
    except Exception:
        return None
    for name, ent in assets.items():
        if not name.endswith(".js") or "files" in ent or ent.get("unpacked") or int(ent.get("size", 0)) < 50_000:
            continue
        data = _read_entry(fh, start, ent)
        if _BANNER_ANCHOR in data:
            return ("out", "renderer", "assets", name), data.decode("utf-8")
    return None


def _banner_js(text: str, want: bool) -> str | None:
    """The chunk with the banner check switched off (want) or back to OpenCode's own; None if it can't be found."""
    if want:
        if BANNER_MARK in text:
            return text
        # the check sits a few hundred characters after the stored `free-limit` state it reads
        hits = [m for m in _BANNER_RE.finditer(text) if "`free-limit`" in text[max(0, m.start() - 700):m.start()]]
        if len(hits) != 1:
            return None
        m = hits[0]
        return text[:m.end(1)] + BANNER_MARK + text[m.end(1):]
    return text.replace(BANNER_MARK, "")


# ---------------------------------------------------------------------------------------------- the extras script
EXTRAS_KEY = "opencode_extras"
EXTRAS_MARK = "openhop-extras"
_EXTRAS_RE = re.compile(r'<script id="openhop-extras" data-v="(\w+)">.*?</script>\n  ', re.S)


def extras_setting_enabled() -> bool:
    return _setting_on(EXTRAS_KEY)


def _extras_version(html: str) -> str:
    m = _EXTRAS_RE.search(html)
    return m.group(1) if m else ""


def _extras_html(html: str, want: bool) -> str | None:
    html = _EXTRAS_RE.sub("", html)
    if not want:
        return html
    import opencode_extras_js as x
    js = x.script()
    if "</script" in js.lower() or "</body>" not in html:
        return None
    block = f'<script id="{EXTRAS_MARK}" data-v="{x.version()}">{js}</script>\n  '
    return html.replace("</body>", block + "</body>", 1)


def extras_current_version() -> str:
    try:
        import opencode_extras_js as x
        return x.version()
    except Exception:
        return ""


# ---------------------------------------------------------------------------------------------- status / apply / restore
def _inspect(asar: Path) -> dict:
    """What's in the archive now: wordmark/banner patched?, and whether each can be patched."""
    with asar.open("rb") as fh:
        header, start = _read_header(fh)
        html = _read_entry(fh, start, _entry(header, INDEX_PATH)).decode("utf-8", errors="replace")
        chunk = _find_banner_chunk(fh, header, start)
    wordmark = f'<style id="{MARKER}">' in html
    banner = bool(chunk and BANNER_MARK in chunk[1])
    return {
        "wordmark": wordmark,
        "banner": banner,
        "extras": _extras_version(html),
        "wordmark_ok": wordmark or "</head>" in html,
        "banner_ok": banner or bool(chunk and _banner_js(chunk[1], True)),
    }


def status() -> dict:
    d = desktop_dir()
    if not d and native_desktop():
        return {"installed": True, "native": True, "patched": False, "supported": False, "banner_supported": False,
                "reason": "OpenCode Desktop 2.6+ (native app, no app.asar)"}
    if not d:
        return {"installed": False, "patched": False, "supported": False, "reason": "OpenCode Desktop not found"}
    try:
        info = _inspect(d / "resources" / "app.asar")
    except Exception as exc:
        return {"installed": True, "patched": False, "supported": False, "reason": f"unreadable: {exc}"}
    return {"installed": True, "patched": info["wordmark"], "supported": False, "reason": "",
            "banner_hidden": info["banner"], "banner_supported": info["banner_ok"],
            "extras": bool(info["extras"]), "extras_current": info["extras"] == extras_current_version(),
            "running": desktop_running()}


def _set_state(wordmark: bool | None = None, banner: bool | None = None,
               extras: bool | None = None) -> tuple[bool, str]:
    """Rewrite app.asar so the wordmark / banner patches match what's asked (None = leave as it is).

    The wordmark can only be removed (wordmark=False): this build never adds openhop.cfd to OpenCode.
    Changed files are appended at the end of the archive and the header points at the new copies; every other
    byte stays identical. The result is checked before it replaces the original, and any failure leaves OpenCode
    as it was. No backup copy is made.
    """
    d = desktop_dir()
    if not d:
        if native_desktop():
            return False, native_message()
        return False, L("OpenCode Desktop isn't installed.", "OpenCode Desktop no está instalado.", "OpenCode Desktop не установлен.")
    if desktop_running():
        return False, L("OpenCode Desktop is open; it will be done the next time it's closed.",
                        "OpenCode Desktop está abierto; se hará la próxima vez que se cierre.", "OpenCode Desktop открыт; изменение будет применено при следующем закрытии.")
    if _asar_integrity_enabled(d / "OpenCode.exe") is not False:
        return False, L("This OpenCode version protects its files, so openhop leaves it alone.",
                        "Esta versión de OpenCode protege sus archivos, así que openhop no la toca.", "Эта версия OpenCode защищает свои файлы, поэтому openhop её не трогает.")
    asar = d / "resources" / "app.asar"
    tmp = asar.with_name("app.asar.openhop-new")
    try:
        changes: dict[tuple[str, ...], bytes] = {}
        with asar.open("rb") as fh:
            header, start = _read_header(fh)
            html = _read_entry(fh, start, _entry(header, INDEX_PATH)).decode("utf-8")
            chunk = _find_banner_chunk(fh, header, start)
        new_html = html

        if wordmark is False and f'<style id="{MARKER}">' in html:
            new_html = re.sub(r'<style id="' + MARKER + r'">.*?</style>\n  ', "", new_html, flags=re.S)
        if extras is not None and (extras_current_version() if extras else "") != _extras_version(new_html):
            got = _extras_html(new_html, extras)
            if got is None:
                return False, L("This OpenCode version looks different; the extras were left out.",
                                "Esta versión de OpenCode es distinta; los extras no se han puesto.", "Эта версия OpenCode выглядит иначе; дополнения не добавлены.")
            new_html = got
        if new_html != html:
            changes[INDEX_PATH] = new_html.encode("utf-8")
        if banner is not None and chunk and banner != (BANNER_MARK in chunk[1]):
            new_js = _banner_js(chunk[1], banner)
            if new_js is None:
                return False, L("This OpenCode version looks different; the limit card was left alone.",
                                "Esta versión de OpenCode es distinta; el aviso de límite se ha dejado como estaba.", "Эта версия OpenCode выглядит иначе; карточка лимита оставлена как есть.")
            changes[chunk[0]] = new_js.encode("utf-8")
        if not changes:
            return True, _nothing()

        # new archive: same data, changed files appended at the end and re-pointed in the header
        size = asar.stat().st_size
        offset = size - start
        for path, data in changes.items():
            _entry(header, path).update({"offset": str(offset), "size": len(data), "integrity": _integrity(data)})
            offset += len(data)
        with asar.open("rb") as src, tmp.open("wb") as dst:
            dst.write(_header_bytes(header))
            src.seek(start)
            shutil.copyfileobj(src, dst, 8 * 1024 * 1024)
            for data in changes.values():
                dst.write(data)

        # validate before swapping: header parses, our files read back, another file reads the same
        with tmp.open("rb") as fh, asar.open("rb") as orig:
            h2, s2 = _read_header(fh)
            for path, data in changes.items():
                if _read_entry(fh, s2, _entry(h2, path)) != data:
                    raise ValueError(f"{'/'.join(path)} didn't read back")
            h1, s1 = _read_header(orig)
            probe = ("package.json",)
            if _read_entry(fh, s2, _entry(h2, probe)) != _read_entry(orig, s1, _entry(h1, probe)):
                raise ValueError("other files moved")
        if tmp.stat().st_size != s2 + offset:
            raise ValueError("unexpected size")

        if desktop_running():  # it was opened meanwhile
            tmp.unlink(missing_ok=True)
            return False, L("OpenCode Desktop was opened; trying again later.",
                            "Se ha abierto OpenCode Desktop; se volverá a intentar más tarde.", "OpenCode Desktop был открыт; повторим попытку позже.")
        os.replace(tmp, asar)
        _log(f"updated {asar}: wordmark={wordmark} banner={banner} extras={extras}")
        return True, L("Done: OpenCode Desktop picks this up the next time it opens.",
                       "Hecho: OpenCode Desktop lo cogerá la próxima vez que se abra.", "Готово: OpenCode Desktop применит это при следующем открытии.")
    except Exception as exc:
        tmp.unlink(missing_ok=True)
        _log(f"update failed, left OpenCode as it was: {exc}")
        return False, L("Couldn't change OpenCode Desktop; it was left as it was.",
                        "No se pudo cambiar OpenCode Desktop; se ha quedado como estaba.", "Не удалось изменить OpenCode Desktop; он остался как был.")


def _nothing() -> str:
    return L("Nothing to change.", "No hay nada que cambiar.", "Нечего менять.")


def apply() -> tuple[bool, str]:
    """Kept for callers of older builds: never adds the wordmark; syncs the opt-in extras only."""
    ok, msg = _set_state(wordmark=False, banner=banner_setting_enabled(), extras=extras_setting_enabled())
    if ok and msg != _nothing():
        msg = L("Done: OpenCode Desktop picks this up the next time it opens.",
                "Hecho: OpenCode Desktop lo cogerá la próxima vez que se abra.", "Готово: OpenCode Desktop применит это при следующем открытии.")
    return ok, msg


def restore() -> tuple[bool, str]:
    """Take the old wordmark out (the opt-in extras stay if their settings are on)."""
    ok, msg = _set_state(wordmark=False, banner=banner_setting_enabled(), extras=extras_setting_enabled())
    if ok:
        if msg == _nothing():
            return True, L("OpenCode already shows its own wordmark.",
                           "OpenCode ya muestra su propio nombre.", "OpenCode уже показывает собственную надпись.")
        return True, L("OpenCode shows its own wordmark again (from the next time it opens).",
                       "OpenCode vuelve a mostrar su propio nombre (a partir de la próxima vez que se abra).", "OpenCode снова показывает собственную надпись (со следующего открытия).")
    return ok, msg


def remove_legacy_backup() -> None:
    """Delete the old desktop_backup folder (hundreds of MB) left by earlier versions."""
    try:
        if BACKUP_DIR.exists():
            shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    except Exception:
        pass


def restore_all() -> tuple[bool, str]:
    """Put OpenCode back as it was: remove the old wordmark and all patches; never restore a stale backup."""
    remove_legacy_backup()
    d = desktop_dir()
    if not d:
        if native_desktop():
            return True, L("OpenCode is already as it was.", "OpenCode ya está como estaba.", "OpenCode уже в исходном состоянии.")
        return True, L("OpenCode Desktop isn't installed.", "OpenCode Desktop no está instalado.", "OpenCode Desktop не установлен.")
    asar = d / "resources" / "app.asar"
    try:
        info = _inspect(asar)
        if not info["wordmark"] and not info["banner"] and not info["extras"]:
            return True, L("OpenCode is already as it was.", "OpenCode ya está como estaba.", "OpenCode уже в исходном состоянии.")
        if desktop_running():
            return False, L("OpenCode Desktop is open; it will be put back the next time it's closed.",
                            "OpenCode Desktop está abierto; se dejará como estaba la próxima vez que se cierre.", "OpenCode Desktop открыт; всё будет возвращено при следующем закрытии.")
    except Exception as exc:
        _log(f"inspect before restore failed: {exc}")
    ok, msg = _set_state(wordmark=False, banner=False, extras=False)
    if ok:
        return True, L("OpenCode Desktop is back to how it was.", "OpenCode Desktop vuelve a estar como antes.", "OpenCode Desktop возвращён в исходное состояние.")
    return ok, msg


def sync() -> str:
    """Bring OpenCode in line with the settings. Cheap when nothing needs doing; safe to call often."""
    try:
        d = desktop_dir()
        if not d or desktop_running():
            return "skip"
        info = _inspect(d / "resources" / "app.asar")
        want_w, want_b, want_x = setting_enabled(), banner_setting_enabled(), extras_setting_enabled()
        w = False if info["wordmark"] else None   # only ever remove the old wordmark
        b = want_b if want_b != info["banner"] and (not want_b or info["banner_ok"]) else None
        x = want_x if (extras_current_version() if want_x else "") != info["extras"] else None
        if w is None and b is None and x is None:
            return "ok"
        ok, msg = _set_state(wordmark=w, banner=b, extras=x)
        return f"wordmark={w} banner={b} extras={x}: {msg}"
    except Exception as exc:
        _log(f"sync error: {exc}")
    return "ok"


def pending() -> bool:
    """True when OpenCode Desktop is open and some change openhop wants (removing the old wordmark, limit
    card, extras) is still waiting for it to close. Same checks as sync(), minus the writing."""
    try:
        d = desktop_dir()
        if not d or not desktop_running():
            return False
        if _asar_integrity_enabled(d / "OpenCode.exe") is not False:
            return False  # it would never be done, so a restart wouldn't help
        info = _inspect(d / "resources" / "app.asar")
        want_w, want_b, want_x = setting_enabled(), banner_setting_enabled(), extras_setting_enabled()
        if info["wordmark"]:
            return True
        if want_b != info["banner"] and (not want_b or info["banner_ok"]):
            return True
        return (extras_current_version() if want_x else "") != info["extras"]
    except Exception:
        return False


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "apply":
        print(apply())
    elif cmd == "restore":
        print(restore())
    elif cmd == "restore-all":
        print(restore_all())
    elif cmd == "sync":
        print(sync())
    else:
        print(status())
