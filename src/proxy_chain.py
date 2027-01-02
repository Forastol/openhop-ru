"""Multi-egress proxy router: supports Cloudflare WARP, Tor Network, and Custom SOCKS5/HTTP."""

from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path
from typing import Literal

import egress_router
from ouc_common import DEFAULT_WARP_SCOPE, LANE_DIR, L, ensure_dirs
from tor_manager import (
    get_active_tor_target,
    open_socks5_tunnel,
    start_portable_tor,
)

import sys

EgressType = Literal["warp", "tor", "custom", "vpn"]
# Kept across every set_egress_config() call: they're preferences, not part of one connection type.
STICKY_KEYS = ("vpn_id",)
EGRESS_CONFIG_FILE = LANE_DIR / "egress_mode.json"
_IMPORT_LANE_DIR = LANE_DIR
_IMPORT_EGRESS_CONFIG_FILE = LANE_DIR / "egress_mode.json"


def _egress_config_file() -> Path:
    """Use an explicitly patched EGRESS_CONFIG_FILE, otherwise follow the live LANE_DIR."""
    if EGRESS_CONFIG_FILE != _IMPORT_EGRESS_CONFIG_FILE:
        return Path(EGRESS_CONFIG_FILE)
    return Path(LANE_DIR) / "egress_mode.json"


def _proxy_index_file() -> Path:
    if PROXY_INDEX_FILE != _IMPORT_LANE_DIR / "custom_proxy_index.txt":
        return Path(PROXY_INDEX_FILE)
    return Path(LANE_DIR) / "custom_proxy_index.txt"


def get_default_warp_scope() -> str:
    return DEFAULT_WARP_SCOPE


def get_egress_config() -> dict:
    """Read the active egress routing configuration."""
    default_scope = get_default_warp_scope()
    cfg_file = _egress_config_file()
    if cfg_file.is_file():
        try:
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            if "warp_scope" not in cfg:
                cfg["warp_scope"] = default_scope
            return cfg
        except Exception:
            pass
    return {
        "mode": "warp",
        "warp_scope": default_scope,
        "custom_proxy": "127.0.0.1:10808",
        "custom_type": "socks5",
    }


AUTO_TOR_KEYS = ("auto_tor_until", "auto_tor_since")


def set_egress_config(
    mode: EgressType,
    custom_proxy: str = "127.0.0.1:10808",
    custom_type: str = "socks5",
    warp_scope: str | None = None,
    extra: dict | None = None,
) -> dict:
    """Save the active egress configuration.

    Any other key (e.g. the auto-Tor mark) is dropped unless passed in `extra`, so a connection type the
    user picks by hand is never treated as one openhop picked by itself.
    """
    ensure_dirs()
    if warp_scope is None or not warp_scope.strip():
        chosen_scope = get_default_warp_scope()
    else:
        chosen_scope = "tun" if warp_scope.lower().strip() == "tun" else "isolated"
    cfg = {
        "mode": mode,
        "warp_scope": chosen_scope,
        "custom_proxy": custom_proxy.strip(),
        "custom_type": custom_type.lower().strip(),
    }
    old = get_egress_config()
    for key in STICKY_KEYS:
        if key in old:
            cfg[key] = old[key]
    if extra:
        cfg.update(extra)
    cfg_file = _egress_config_file()
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    try:
        idx_file = _proxy_index_file()
        idx_file.parent.mkdir(parents=True, exist_ok=True)
        idx_file.write_text("0", encoding="utf-8")
    except Exception:
        pass
    _clear_proxy_pin()
    return cfg


def switch_to_tor(wait: bool = False, auto_until: float = 0.0) -> tuple[bool, str]:
    """Send OpenCode through Tor. One code path for the app's "Try Tor" fix and Zen Guard's automatic switch.

    wait=True: start Tor first and change nothing if it can't start (Zen Guard then stays on WARP).
    wait=False: switch now and start Tor in the background (the app's button must not block).
    auto_until > 0 marks the switch as automatic: Zen Guard goes back to WARP after that time.
    The custom proxy list and the WARP scope are kept.
    """
    import threading
    import time

    from ouc_common import bump_egress_epoch

    msg = ""
    if wait:
        ok, msg = start_portable_tor()
        if not ok:
            return False, msg
    cfg = get_egress_config()
    extra = {"auto_tor_until": float(auto_until), "auto_tor_since": time.time()} if auto_until else None
    set_egress_config("tor", str(cfg.get("custom_proxy", "127.0.0.1:10808")), str(cfg.get("custom_type", "socks5")),
                      cfg.get("warp_scope"), extra=extra)
    if not wait and not get_active_tor_target():
        threading.Thread(target=start_portable_tor, daemon=True).start()
    bump_egress_epoch()   # close OpenCode's open connections so they reconnect through Tor
    return True, msg


def switch_back_from_auto_tor(now: float | None = None, early: bool = False) -> bool:
    """Back to WARP after an automatic Tor switch, once its time is up. Never touches a Tor mode the user picked.

    Open connections are left to finish on Tor (no epoch bump): nothing is being fixed, so a reply that is
    still streaming shouldn't be cut; new connections go through WARP.
    early=True: Tor is no use any more, so don't wait for that time.
    """
    import time

    now = time.time() if now is None else now
    cfg = get_egress_config()
    until = float(cfg.get("auto_tor_until", 0) or 0)
    if cfg.get("mode") != "tor" or not until or (now < until and not early):
        return False
    set_egress_config("warp", str(cfg.get("custom_proxy", "127.0.0.1:10808")), str(cfg.get("custom_type", "socks5")),
                      cfg.get("warp_scope"))
    return True


PROXY_INDEX_FILE = LANE_DIR / "custom_proxy_index.txt"
PROXY_PIN_FILE = LANE_DIR / "custom_proxy_pin"


def _pin_file() -> Path:
    """Use an explicitly patched PROXY_PIN_FILE, otherwise follow the live LANE_DIR."""
    if PROXY_PIN_FILE != _IMPORT_LANE_DIR / "custom_proxy_pin":
        return Path(PROXY_PIN_FILE)
    return Path(LANE_DIR) / "custom_proxy_pin"


def _pinned_index(total: int) -> int | None:
    """Index chosen by an explicit rotation (None when missing, broken or out of range)."""
    if total <= 0:
        return None
    try:
        idx = int(_pin_file().read_text(encoding="utf-8").strip())
    except Exception:
        return None
    return idx if 0 <= idx < total else None


def _clear_proxy_pin() -> None:
    try:
        _pin_file().unlink()
    except Exception:
        pass


MAX_PROXIES = 5000
_SCHEMES = {"socks5": "socks5", "socks5h": "socks5", "socks": "socks5", "http": "http", "https": "http"}


def _parse_proxy_item(item: str) -> dict | None:
    """One proxy in any of the usual list formats (paid providers hand out the first three):
        host:port                   host:port:user:password          user:password@host:port
        user:password:host:port     socks5://user:password@host:port http://host:port    [ipv6]:port    port
    Returns {"host", "port", "user", "password", "scheme"} (scheme "" = use the list's type), or None."""
    import re
    clean = item.strip().strip("/")
    if not clean or clean.startswith("#"):
        return None
    scheme = ""
    head, sep, rest = clean.partition("://")
    if sep:
        scheme = _SCHEMES.get(head.lower(), "")
        if not scheme:
            return None
        clean = rest.strip("/")
    user = password = ""
    if "@" in clean:
        creds, _, clean = clean.rpartition("@")
        user, _, password = creds.partition(":")
    if clean.startswith("["):                       # [ipv6]:port
        host, _, port_s = clean[1:].partition("]")
        port_s = port_s.lstrip(":")
    else:
        parts = clean.split(":")
        ipv6 = "::" in clean or (len(parts) >= 5 and all(re.fullmatch(r"[0-9A-Fa-f]{0,4}", p) for p in parts))
        if len(parts) == 1 and parts[0].isdigit():
            host, port_s = "127.0.0.1", parts[0]
        elif len(parts) == 2:
            host, port_s = parts
        elif ipv6 or user or len(parts) < 4:        # a bare IPv6 address with the port last
            host, _, port_s = clean.rpartition(":")
        elif parts[1].isdigit() and not (parts[3].isdigit() and "." in parts[2]):
            host, port_s, user, password = parts[0], parts[1], parts[2], ":".join(parts[3:])
        else:                                       # user:password:host:port
            user, password, host, port_s = parts[0], ":".join(parts[1:-2]), parts[-2], parts[-1]
    host = host.strip()
    if not host or not port_s.isdigit() or not 0 < int(port_s) < 65536:
        return None
    return {"host": host, "port": int(port_s), "user": user, "password": password, "scheme": scheme}


def parse_proxy_entries(raw: str) -> list[dict]:
    """Every proxy in a pasted or imported list (one per line, or separated by commas, semicolons or spaces)."""
    import re
    results = []
    for item in re.split(r"[,;\s]+", (raw or "").strip()):
        entry = _parse_proxy_item(item)
        if entry:
            results.append(entry)
            if len(results) >= MAX_PROXIES:
                break
    return results or [{"host": "127.0.0.1", "port": 10808, "user": "", "password": "", "scheme": ""}]


def has_valid_proxy(raw: str) -> bool:
    """True when the list holds at least one real proxy. parse_proxy_entries() falls back to 127.0.0.1:10808
    when nothing parses, which would send OpenCode to a port where nothing listens."""
    import re
    return any(_parse_proxy_item(item) for item in re.split(r"[,;\s]+", (raw or "").strip()))


def parse_proxy_list(raw: str) -> list[tuple[str, int]]:
    """(host, port) of every proxy in the list (no passwords)."""
    return [(e["host"], e["port"]) for e in parse_proxy_entries(raw)]


def proxy_label(entry: dict) -> str:
    """host:port for the screen and the logs. Never the password."""
    host = entry["host"]
    return f"[{host}]:{entry['port']}" if ":" in host else f"{host}:{entry['port']}"


def _current_index(total: int) -> int:
    try:
        return int(_proxy_index_file().read_text(encoding="utf-8").strip()) % total
    except Exception:
        return 0


def get_current_custom_entry() -> tuple[dict, int, int]:
    """(proxy entry, current_index, total_count)."""
    entries = parse_proxy_entries(str(get_egress_config().get("custom_proxy", "127.0.0.1:10808")))
    idx = _current_index(len(entries))
    return entries[idx], idx, len(entries)


def get_current_custom_proxy() -> tuple[str, int, int, int]:
    """Return (host, port, current_index, total_count)."""
    entry, idx, total = get_current_custom_entry()
    return entry["host"], entry["port"], idx, total


def rotate_custom_proxy() -> tuple[bool, str]:
    """Rotate to the next proxy node in the custom proxy pool."""
    ensure_dirs()
    entries = parse_proxy_entries(str(get_egress_config().get("custom_proxy", "127.0.0.1:10808")))
    if len(entries) <= 1:
        one = proxy_label(entries[0])
        return True, L(f"Only one proxy ({one}). Add more (one per line, or import a list) to switch between them automatically.",
                       f"Solo hay un proxy ({one}). Añade más (uno por línea, o importa una lista) para cambiar entre ellos automáticamente.", f"В списке только один прокси ({one}). Добавьте ещё (по одному в строке или импортируйте список), чтобы переключаться между ними автоматически.")
    new_idx = (_current_index(len(entries)) + 1) % len(entries)
    idx_file = _proxy_index_file()
    idx_file.parent.mkdir(parents=True, exist_ok=True)
    idx_file.write_text(str(new_idx), encoding="utf-8")
    try:
        pin = _pin_file()
        pin.parent.mkdir(parents=True, exist_ok=True)
        pin.write_text(str(new_idx), encoding="utf-8")
    except Exception:
        pass
    label = proxy_label(entries[new_idx])
    return True, L(f"Switched to proxy #{new_idx + 1}/{len(entries)}: {label}",
                   f"Cambiado al proxy n.º {new_idx + 1}/{len(entries)}: {label}", f"Выбран прокси №{new_idx + 1}/{len(entries)}: {label}")


def reconnect_custom_proxy() -> tuple[bool, str]:
    """Advance the list if possible and make OpenCode open a fresh tunnel."""
    from ouc_common import bump_egress_epoch

    cfg = get_egress_config()
    raw = str(cfg.get("custom_proxy") or "")
    if cfg.get("mode") != "custom" or not has_valid_proxy(raw):
        return False, L("Save your proxy in My own proxy first.", "Primero guarda tu proxy en Mi propio proxy.", "Сначала сохраните прокси в разделе «Мой прокси».")
    entries = parse_proxy_entries(raw)
    msg = L("Reconnecting through your proxy. Check your OpenCode chat.",
            "Volviendo a conectar por tu proxy. Comprueba tu chat de OpenCode.", "Переподключение через ваш прокси. Проверьте чат OpenCode.")
    if len(entries) > 1:
        ok, msg = rotate_custom_proxy()
        if not ok:
            return ok, msg
    bump_egress_epoch()
    return True, msg


def open_http_proxy_tunnel(dest_host: str, dest_port: int, proxy_host: str, proxy_port: int, timeout: float = 12.0,
                           username: str = "", password: str = "") -> socket.socket:
    """Connect to an upstream HTTP proxy and negotiate CONNECT tunnel (optionally with a user and password)."""
    import base64
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    auth = ""
    if username:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        auth = f"Proxy-Authorization: Basic {token}\r\n"
    req = (
        f"CONNECT {dest_host}:{dest_port} HTTP/1.1\r\n"
        f"Host: {dest_host}:{dest_port}\r\n"
        f"{auth}"
        f"Proxy-Connection: Keep-Alive\r\n\r\n"
    )
    s.sendall(req.encode("ascii"))
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(4096)
        if not chunk:
            s.close()
            raise ConnectionError("Upstream HTTP proxy closed connection.")
        resp += chunk
    status_line = resp.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200 " not in status_line:
        s.close()
        raise ConnectionError(f"Upstream HTTP proxy rejected CONNECT: {status_line}")
    s.settimeout(None)
    return s


def _open_custom_entry(host: str, port: int, entry: dict, list_type: str, timeout: float | None = None) -> socket.socket:
    phost, pport = entry["host"], entry["port"]
    user, password = entry["user"], entry["password"]
    if (entry["scheme"] or list_type) == "http":
        return open_http_proxy_tunnel(host, port, phost, pport, timeout=timeout or 8.0, username=user, password=password)
    try:
        return open_socks5_tunnel(host, port, socks_host=phost, socks_port=pport, timeout=timeout or 4.0,
                                  username=user, password=password)
    except Exception:
        if not entry["scheme"]:
            try:
                return open_http_proxy_tunnel(host, port, phost, pport, timeout=timeout or 5.0, username=user, password=password)
            except Exception:
                pass
        raise


def custom_proxy_exit_ip(timeout: float) -> str:
    """Check the selected proxy directly, without switching entries or falling back to another route."""
    import ipaddress
    import ssl
    from http.client import HTTPSConnection, HTTPException

    cfg = get_egress_config()
    raw = str(cfg.get("custom_proxy") or "")
    if cfg.get("mode") != "custom" or not has_valid_proxy(raw):
        return ""
    entries = parse_proxy_entries(raw)
    host = "api64.ipify.org"
    context = ssl.create_default_context()
    conn = HTTPSConnection(host, timeout=timeout, context=context)
    entry = entries[_current_index(len(entries))]
    started = time.monotonic()
    try:
        with _open_custom_entry(host, 443, entry, cfg.get("custom_type", "socks5").lower(), timeout) as sock:
            sock.settimeout(timeout)
            with context.wrap_socket(sock, server_hostname=host) as conn.sock:
                conn.request("GET", "/")
                with conn.getresponse() as response:
                    if response.status == 200:
                        ip = str(ipaddress.ip_address(response.read(64).decode("ascii").strip()))
                        egress_router.note(egress_router.custom_route(proxy_label(entry)), True,
                                           (time.monotonic() - started) * 1000.0)
                        return ip
    except (OSError, HTTPException, ValueError):
        pass
    finally:
        conn.close()
    egress_router.note(egress_router.custom_route(proxy_label(entry)), False,
                       (time.monotonic() - started) * 1000.0)
    return ""


def check_custom_proxy_pool(raw: str, list_type: str = "socks5", timeout: float = 4.0,
                            max_nodes: int = 50) -> list[dict]:
    """Test proxy list nodes (TCP/proxy handshake only) and record their health scores.

    Dead nodes are penalised so the router skips them; if the currently selected node is dead
    and a healthy one exists, the list index moves to the best working node.
    """
    entries = parse_proxy_entries(raw)
    if not entries:
        return []
    results: list[dict] = []
    started_all = time.monotonic()
    for idx, entry in enumerate(entries[:max_nodes]):
        route = egress_router.custom_route(proxy_label(entry))
        t0 = time.monotonic()
        ok = False
        err = ""
        try:
            sock = _open_custom_entry("api64.ipify.org", 443, entry, list_type, timeout=timeout)
            ok = True
            try:
                sock.close()
            except Exception:
                pass
        except Exception as exc:
            err = str(exc)[:160]
        ms = (time.monotonic() - t0) * 1000.0
        egress_router.note(route, ok, ms)
        results.append({"index": idx, "label": proxy_label(entry), "ok": ok,
                        "latency_ms": round(ms, 1), "error": err if not ok else ""})
    # Pick the best healthy node if the current one is unusable.
    if len(entries) > 1:
        current = _current_index(len(entries))
        cur_entry = entries[current]
        cur_route = egress_router.custom_route(proxy_label(cur_entry))
        healthy = [r for r in results if r["ok"]]
        if healthy and (egress_router.penalized(cur_route) or not any(r["index"] == current and r["ok"] for r in results)):
            healthy.sort(key=lambda r: (-egress_router.score(egress_router.custom_route(r["label"])),
                                        r["latency_ms"], r["index"]))
            best_idx = int(healthy[0]["index"])
            if best_idx != current:
                try:
                    ensure_dirs()
                    idx_file = _proxy_index_file()
                    idx_file.parent.mkdir(parents=True, exist_ok=True)
                    idx_file.write_text(str(best_idx), encoding="utf-8")
                    _clear_proxy_pin()
                except Exception:
                    pass
    egress_router.note("custom-pool-check", bool(results and any(r["ok"] for r in results)),
                       (time.monotonic() - started_all) * 1000.0)
    return results


def _strict_proxy() -> bool:
    return os.environ.get("OUC_STRICT_PROXY") == "1" or (LANE_DIR / "strict_proxy.flag").is_file()


def _custom_candidates(entries: list[dict]) -> list[int]:
    """Indices in health order; ties keep the current node first, then list order.

    After an explicit rotation the selected node is pinned first, so the health score of an older
    (previously working) node cannot silently undo the switch and keep the used-up exit.
    """
    total = len(entries)
    if not total:
        return []
    current = _current_index(total) % total
    pinned = _pinned_index(total)
    if pinned != current:
        pinned = None
    labels = [proxy_label(e) for e in entries]
    if not egress_router.health_enabled() or total == 1:
        order = list(range(total))
    else:
        ranked = egress_router.rank([egress_router.custom_route(lb) for lb in labels])
        order = []
        for route in ranked:
            try:
                order.append(labels.index(route.split("custom:", 1)[1]))
            except (ValueError, IndexError):
                continue
        # Ensure every index is present even if labels collided.
        for i in range(total):
            if i not in order:
                order.append(i)
    if pinned is not None:
        order.remove(pinned)
        order.insert(0, pinned)
        return order
    if not egress_router.health_enabled() or total == 1:
        return order
    # Prefer the current node among equally scored ones (already stable via rank, but be explicit).
    if current in order:
        cur_score = egress_router.score(egress_router.custom_route(labels[current]))
        if not order or egress_router.score(egress_router.custom_route(labels[order[0]])) <= cur_score:
            order.remove(current)
            order.insert(0, current)
    return order


def open_multi_egress_upstream(host: str, port: int, warp_fallback_fn) -> socket.socket:
    """Route an outbound connection according to the active egress mode with auto-healing and failover.

    Every attempt is scored in egress_router (success/failure/latency).  Failed nodes are skipped
    in favour of healthier ones, and a whole attempt spends at most `egress_fallback_seconds`
    before falling back, so OpenCode isn't left waiting minutes on dead proxies.
    """
    cfg = get_egress_config()
    mode = cfg.get("mode", "warp")
    fallback_budget = egress_router.fallback_seconds()

    if mode == "tor":
        started = time.monotonic()
        deadline = started + max(fallback_budget, 10.0)
        target = get_active_tor_target()
        if not target:
            ok, msg = start_portable_tor()
            if not ok:
                egress_router.note(egress_router.tor_route(), False, (time.monotonic() - started) * 1000.0)
                if warp_fallback_fn and not _strict_proxy():
                    return warp_fallback_fn(host, port)
                raise ConnectionError(f"Could not connect via Tor: {msg}")
            target = get_active_tor_target() or ("127.0.0.1", 9050)
        try:
            remaining = max(1.0, min(10.0, deadline - time.monotonic()))
            sock = open_socks5_tunnel(host, port, socks_host=target[0], socks_port=target[1], timeout=remaining)
            egress_router.note(egress_router.tor_route(), True, (time.monotonic() - started) * 1000.0)
            return sock
        except Exception:
            egress_router.note(egress_router.tor_route(), False, (time.monotonic() - started) * 1000.0)
            if warp_fallback_fn and not _strict_proxy():
                return warp_fallback_fn(host, port)
            raise

    if mode == "custom":
        list_type = cfg.get("custom_type", "socks5").lower()
        entries = parse_proxy_entries(str(cfg.get("custom_proxy", "127.0.0.1:10808")))
        order = _custom_candidates(entries)
        # A long list isn't walked in full on one connection: up to 10 tries and at most
        # the fallback budget, so OpenCode isn't left waiting minutes.
        order = order[:min(len(order), 10)]
        if len(order) == 1 and egress_router.health_enabled():
            # A single-node pool still gets its health tracked; no extra attempts are made.
            pass
        deadline = time.monotonic() + max(0.5, fallback_budget)
        last_err = None
        tried = 0
        current_index = order[0] if order else 0
        for idx in order:
            remaining = deadline - time.monotonic()
            if tried and remaining <= 0.05:
                break
            entry = entries[idx]
            route = egress_router.custom_route(proxy_label(entry))
            if tried and egress_router.health_enabled() and egress_router.penalized(route):
                continue
            tried += 1
            attempt_timeout = max(0.5, min(8.0 if list_type == "http" else 4.0, max(0.5, remaining)))
            t0 = time.monotonic()
            try:
                sock = _open_custom_entry(host, port, entry, list_type, timeout=attempt_timeout)
                egress_router.note(route, True, (time.monotonic() - t0) * 1000.0)
                current_index = idx
                try:
                    if idx != _current_index(len(entries)):
                        idx_file = _proxy_index_file()
                        idx_file.parent.mkdir(parents=True, exist_ok=True)
                        idx_file.write_text(str(idx), encoding="utf-8")
                except Exception:
                    pass
                return sock
            except Exception as exc:
                last_err = exc
                egress_router.note(route, False, (time.monotonic() - t0) * 1000.0)
                # Remember the next candidate as the active node (keeps the old rotation behavior).
                if len(entries) > 1:
                    try:
                        nxt = order[(order.index(idx) + 1) % len(order)] if idx in order else idx
                        idx_file = _proxy_index_file()
                        idx_file.parent.mkdir(parents=True, exist_ok=True)
                        idx_file.write_text(str(nxt), encoding="utf-8")
                        _clear_proxy_pin()
                    except Exception:
                        pass
        if warp_fallback_fn and not _strict_proxy():
            try:
                return warp_fallback_fn(host, port)
            except Exception:
                pass
        raise ConnectionError(f"All proxies in pool failed (last error: {last_err})")

    if mode == "vpn":
        # A VPN app the user has (Norton, Proton VPN, ...): bind to its adapter. No fallback here: if the VPN
        # is off, the caller decides (OpenCode must never go out with the user's own IP).
        from vpn_detect import open_via_vpn
        try:
            vpn_id = str(cfg.get("vpn_id") or "")
            t0 = time.monotonic()
            sock = open_via_vpn(host, port, vpn_id)
            egress_router.note(egress_router.vpn_route(vpn_id), True, (time.monotonic() - t0) * 1000.0)
            return sock
        except Exception:
            try:
                egress_router.note(egress_router.vpn_route(str(cfg.get("vpn_id") or "")), False)
            except Exception:
                pass
            raise

    # Default: Cloudflare WARP IPv6 socket binding (or a clean WARP endpoint in "clean" mode)
    t0 = time.monotonic()
    route_key = egress_router.clean_route() if mode == "clean" else egress_router.warp_route()
    try:
        sock = warp_fallback_fn(host, port)
        egress_router.note(route_key, True, (time.monotonic() - t0) * 1000.0)
        return sock
    except Exception:
        egress_router.note(route_key, False, (time.monotonic() - t0) * 1000.0)
        raise
