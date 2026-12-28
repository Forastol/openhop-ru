"""Doctor for Windows: health check for WARP tunnel, background tasks, and lane shim."""

from __future__ import annotations

import ctypes
import json
import shutil
import socket
import sys
from pathlib import Path

from ouc_common import (
    BIN_DIR,
    GUARD_STATE_FILE,
    L,
    MUTEX_GUARD,
    MUTEX_KEEPER,
    VERSION,
    SERVICE_PROXY_PORT,
    TASK_GUARD,
    TASK_KEEPER,
    find_opencode_cli,
    find_warp_cli,
    get_egress_v6,
    get_warp_local_v6,
    is_cloudflare_v6,
    normalize_v6_64,
    run_hidden,
    warp_status,
)
from ouc_firewall import is_killswitch_installed


def _ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def _warn(msg: str) -> None:
    print(f"  [!]  {msg}")


def _bad(msg: str) -> None:
    print(f"  [X]  {msg}")


def _is_mutex_held(name: str) -> bool:
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    SYNCHRONIZE = 0x00100000
    handle = kernel32.OpenMutexW(SYNCHRONIZE, False, f"Local\\{name}")
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    return False


def _task_exists(task_name: str) -> bool:
    try:
        res = run_hidden(["schtasks", "/Query", "/TN", task_name], timeout=6.0)
        return res.returncode == 0
    except Exception:
        return False


def main() -> int:
    # Force UTF-8 output safely on Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    print("")
    print("  ======================================")
    print(L(f"  openhop {VERSION} — doctor · openhop.cfd", f"  openhop {VERSION} — doctor · openhop.cfd",
            f"  openhop {VERSION} — диагностика · openhop.cfd"))
    print("  ======================================")
    print("")

    # 1. Keeper status
    if _is_mutex_held(MUTEX_KEEPER):
        _ok(L("warp-keeper process: running", "warp-keeper process: running", "процесс warp-keeper: запущен"))
    elif _task_exists(TASK_KEEPER):
        _bad(L(f"warp-keeper down (task installed) — run: schtasks /Run /TN {TASK_KEEPER}",
               f"warp-keeper down (task installed) — run: schtasks /Run /TN {TASK_KEEPER}",
               f"warp-keeper не запущен (задача установлена) — выполните: schtasks /Run /TN {TASK_KEEPER}"))
    else:
        _bad(L("warp-keeper not running & scheduled task missing — re-run install.ps1",
               "warp-keeper not running & scheduled task missing — re-run install.ps1",
               "warp-keeper не запущен и задача в планировщике отсутствует — запустите install.ps1 заново"))

    # 2. Egress Mode Check (WARP, Tor, or Custom Proxy)
    mode = "warp"
    from ouc_common import current_warp_scope
    warp_scope = current_warp_scope()
    try:
        from proxy_chain import get_egress_config
        mode = get_egress_config().get("mode", "warp")
    except Exception:
        pass

    print(L(f"  [i]  active egress mode: {mode.upper()} (scope: {warp_scope})",
            f"  [i]  active egress mode: {mode.upper()} (scope: {warp_scope})",
            f"  [i]  активный режим выхода: {mode.upper()} (область: {warp_scope})"))

    if mode == "tor":
        try:
            from tor_manager import get_active_tor_target, is_portable_tor_running, test_socks5_alive
            tor_target = get_active_tor_target()
            if tor_target:
                alive = test_socks5_alive(tor_target[1], host=tor_target[0])
                if alive:
                    _ok(L(f"Tor SOCKS5 listening on {tor_target[0]}:{tor_target[1]}",
                          f"Tor SOCKS5 listening on {tor_target[0]}:{tor_target[1]}",
                          f"Tor SOCKS5 слушает на {tor_target[0]}:{tor_target[1]}"))
                else:
                    _warn(L(f"Tor process detected on {tor_target[0]}:{tor_target[1]}, but SOCKS5 probe failed",
                            f"Tor process detected on {tor_target[0]}:{tor_target[1]}, but SOCKS5 probe failed",
                            f"процесс Tor найден на {tor_target[0]}:{tor_target[1]}, но проверка SOCKS5 не удалась"))
            elif is_portable_tor_running():
                _warn(L("Tor is starting up — establishing circuit...", "Tor is starting up — establishing circuit...",
                        "Tor запускается — устанавливается соединение..."))
            else:
                _bad(L("Tor daemon not running — click 'Start Portable Tor' in app",
                       "Tor daemon not running — click 'Start Portable Tor' in app",
                       "демон Tor не запущен — нажмите «Запустить переносной Tor» в приложении"))
        except Exception as exc:
            _bad(L(f"Tor check error: {exc}", f"Tor check error: {exc}", f"ошибка проверки Tor: {exc}"))

    elif mode == "vpn":
        try:
            from proxy_chain import get_egress_config
            from vpn_detect import get_vpn, vpn_bind_address, vpn_exit_ip
            vid = str(get_egress_config().get("vpn_id") or "")
            name = (get_vpn(vid) or {}).get("name", vid or "?")
            if vpn_bind_address(vid, max_age=0):
                _ok(L(f"VPN app: {name} connected (exit IP {vpn_exit_ip(vid) or '?'})",
                      f"VPN app: {name} connected (exit IP {vpn_exit_ip(vid) or '?'})",
                      f"VPN-приложение {name}: подключено (выходной IP {vpn_exit_ip(vid) or '?'})"))
            else:
                _bad(L(f"VPN app: {name} is not connected — connect it in its app",
                       f"VPN app: {name} is not connected — connect it in its app",
                       f"VPN-приложение {name} не подключено — подключите его в самом приложении"))
        except Exception as exc:
            _bad(L(f"VPN check error: {exc}", f"VPN check error: {exc}", f"ошибка проверки VPN: {exc}"))

    elif mode == "custom":
        try:
            from proxy_chain import get_current_custom_proxy, parse_proxy_list
            phost, pport, idx, total = get_current_custom_proxy()
            _ok(L(f"custom proxy pool active: node #{idx+1}/{total} ({phost}:{pport})",
                  f"custom proxy pool active: node #{idx+1}/{total} ({phost}:{pport})",
                  f"пул пользовательских прокси активен: узел №{idx+1}/{total} ({phost}:{pport})"))
        except Exception as exc:
            _bad(L(f"custom proxy configuration error: {exc}", f"custom proxy configuration error: {exc}",
                   f"ошибка настройки пользовательского прокси: {exc}"))

    else:
        # WARP Mode Check
        warp_bin = find_warp_cli()
        if not warp_bin:
            _warn(L("warp-cli.exe not found — install Cloudflare WARP, or switch to Tor / Custom Proxy mode",
                    "warp-cli.exe not found — install Cloudflare WARP, or switch to Tor / Custom Proxy mode",
                    "warp-cli.exe не найден — установите Cloudflare WARP или переключитесь на режим Tor / пользовательского прокси"))
        else:
            connected, warp_m, raw = warp_status(warp_bin)
            if connected:
                mode_tag = L(f" (mode: {warp_m})", f" (mode: {warp_m})", f" (режим: {warp_m})") if warp_m else ""
                _ok(L(f"warp tunnel: connected{mode_tag}", f"warp tunnel: connected{mode_tag}",
                      f"туннель WARP: подключён{mode_tag}"))
            else:
                _bad(L(f"warp not connected ({raw or 'unknown'}) — run: openhop-hop, or press Fix everything in the app",
                       f"warp not connected ({raw or 'unknown'}) — run: openhop-hop, or press Fix everything in the app",
                       f"WARP не подключён ({raw or 'неизвестно'}) — выполните openhop-hop или нажмите «Исправить всё» в приложении"))

        if warp_scope == "isolated":
            try:
                from tor_manager import test_socks5_alive
                if test_socks5_alive(40000, host="127.0.0.1"):
                    _ok(L("WARP isolated SOCKS5 proxy: active on 127.0.0.1:40000 (app-only mode)",
                          "WARP isolated SOCKS5 proxy: active on 127.0.0.1:40000 (app-only mode)",
                          "изолированный SOCKS5-прокси WARP: активен на 127.0.0.1:40000 (режим только для приложения)"))
                elif connected:
                    _ok(L("WARP running in Full TUN mode (adapter-bound IPv6 active) — port 40000 proxy bypassed",
                          "WARP running in Full TUN mode (adapter-bound IPv6 active) — port 40000 proxy bypassed",
                          "WARP работает в режиме Full TUN (активен привязанный к адаптеру IPv6) — прокси на порту 40000 обойдён"))
                else:
                    _warn(L("WARP isolated port 40000 not responding — click Auto-Heal or Rotate in app",
                            "WARP isolated port 40000 not responding — click Auto-Heal or Rotate in app",
                            "изолированный порт WARP 40000 не отвечает — нажмите «Автовосстановление» или «Сменить IP» в приложении"))
            except Exception:
                pass
        else:
            local_v6 = get_warp_local_v6()
            if local_v6:
                _ok(L(f"WARP adapter IPv6: {local_v6}", f"WARP adapter IPv6: {local_v6}",
                      f"IPv6 адаптера WARP: {local_v6}"))
            else:
                _warn(L("CloudflareWARP adapter IPv6 missing — switch to App-Only (Isolated) mode or check WARP TUN adapter",
                        "CloudflareWARP adapter IPv6 missing — switch to App-Only (Isolated) mode or check WARP TUN adapter",
                        "у адаптера CloudflareWARP нет IPv6 — переключитесь в режим «Только приложение (изолированный)» или проверьте TUN-адаптер WARP"))

    # 4. External egress check
    egress = get_egress_v6(timeout=8.0)
    if egress:
        prefix = normalize_v6_64(egress)
        if is_cloudflare_v6(egress):
            _ok(L(f"egress is cloudflare (warp): {prefix}/64", f"egress is cloudflare (warp): {prefix}/64",
                  f"выход через Cloudflare (WARP): {prefix}/64"))
        else:
            _ok(L(f"egress IP verified: {egress}", f"egress IP verified: {egress}",
                  f"выходной IP подтверждён: {egress}"))
    else:
        _warn(L("no external egress check response (offline, tunnel still connecting, or IPv4 only)",
                "no external egress check response (offline, tunnel still connecting, or IPv4 only)",
                "нет ответа при проверке выхода во внешнюю сеть (нет сети, туннель ещё подключается или только IPv4)"))

    # 5. Guard status
    if _is_mutex_held(MUTEX_GUARD):
        _ok(L("zen-guard process: running", "zen-guard process: running", "процесс zen-guard: запущен"))
    elif _task_exists(TASK_GUARD):
        _bad(L(f"zen-guard down (task installed) — run: schtasks /Run /TN {TASK_GUARD}",
               f"zen-guard down (task installed) — run: schtasks /Run /TN {TASK_GUARD}",
               f"zen-guard не запущен (задача установлена) — выполните: schtasks /Run /TN {TASK_GUARD}"))
    else:
        _bad(L("zen-guard not running & scheduled task missing — re-run install.ps1",
               "zen-guard not running & scheduled task missing — re-run install.ps1",
               "zen-guard не запущен и задача в планировщике отсутствует — запустите install.ps1 заново"))

    if GUARD_STATE_FILE.is_file():
        try:
            data = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
            hops = data.get("hops", 0)
            bl_count = len([x for x in data.get("blacklist", []) if x])
            print(L(f"       rotations so far: {hops} · blacklisted /64s: {bl_count}",
                    f"       rotations so far: {hops} · blacklisted /64s: {bl_count}",
                    f"       смен адреса пока: {hops} · заблокированных /64: {bl_count}"))
            import time
            if float(data.get("backoff_until", 0) or 0) > time.time():
                try:
                    from zen_guard import used_up_line
                    _warn(L(f"auto-rotation is paused for a few minutes: {used_up_line()}",
                            f"auto-rotation is paused for a few minutes: {used_up_line()}",
                            f"автосмена адреса приостановлена на несколько минут: {used_up_line()}"))
                except Exception:
                    _warn(L("auto-rotation is paused for a few minutes: every address tried today is used up",
                            "auto-rotation is paused for a few minutes: every address tried today is used up",
                            "автосмена адреса приостановлена на несколько минут: все опробованные сегодня адреса исчерпаны"))
        except Exception as exc:
            print(L(f"       guard state unreadable: {exc}", f"       guard state unreadable: {exc}",
                    f"       не удалось прочитать состояние zen-guard: {exc}"))

    # 6. Firewall kill-switch (optional admin rule)
    if is_killswitch_installed():
        _ok(L("firewall kill-switch (leak blocker): installed", "firewall kill-switch (leak blocker): installed",
              "сетевой предохранитель брандмауэра (защита от утечек): установлен"))
    else:
        _warn(L("firewall kill-switch not installed (proxy still fails closed via WARP IPv6 bind; run install.bat as Admin to add firewall rule)",
                "firewall kill-switch not installed (proxy still fails closed via WARP IPv6 bind; run install.bat as Admin to add firewall rule)",
                "сетевой предохранитель брандмауэра не установлен (прокси всё равно блокирует соединения при сбое через привязку IPv6 WARP; запустите install.bat от имени администратора, чтобы добавить правило брандмауэра)"))

    # 7. Real opencode binary + PATH shim check
    real_oc = find_opencode_cli()
    if real_oc:
        _ok(L(f"real opencode CLI: {real_oc}", f"real opencode CLI: {real_oc}", f"настоящий opencode CLI: {real_oc}"))
    else:
        _bad(L("real opencode CLI not found", "real opencode CLI not found", "настоящий opencode CLI не найден"))

    # 8. OpenCode Desktop / background service proxy integration
    proxy_up = False
    try:
        with socket.create_connection(("127.0.0.1", SERVICE_PROXY_PORT), timeout=1.5):
            proxy_up = True
    except OSError:
        pass
    svc_cfg = Path.home() / ".config" / "opencode" / "service.json"
    svc_proxied = False
    if svc_cfg.is_file():
        try:
            cfg = json.loads(svc_cfg.read_text(encoding="utf-8"))
            env_map = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
            svc_proxied = f"127.0.0.1:{SERVICE_PROXY_PORT}" in str(env_map.get("HTTPS_PROXY", ""))
        except Exception:
            pass
    if proxy_up and svc_proxied:
        _ok(L(f"OpenCode Desktop & background service -> WARP lane (127.0.0.1:{SERVICE_PROXY_PORT})",
              f"OpenCode Desktop & background service -> WARP lane (127.0.0.1:{SERVICE_PROXY_PORT})",
              f"OpenCode Desktop и фоновая служба -> канал WARP (127.0.0.1:{SERVICE_PROXY_PORT})"))
    elif proxy_up:
        _warn(L(f"service proxy listening on 127.0.0.1:{SERVICE_PROXY_PORT}, but service.json not wired — re-run install.bat",
                f"service proxy listening on 127.0.0.1:{SERVICE_PROXY_PORT}, but service.json not wired — re-run install.bat",
                f"прокси службы слушает на 127.0.0.1:{SERVICE_PROXY_PORT}, но service.json не настроен — запустите install.bat заново"))
    else:
        _warn(L(f"Desktop/service proxy not listening on 127.0.0.1:{SERVICE_PROXY_PORT} — restart {TASK_KEEPER} (or press Fix everything in the app)",
                f"Desktop/service proxy not listening on 127.0.0.1:{SERVICE_PROXY_PORT} — restart {TASK_KEEPER} (or press Fix everything in the app)",
                f"прокси для Desktop и службы не слушает на 127.0.0.1:{SERVICE_PROXY_PORT} — перезапустите {TASK_KEEPER} (или нажмите «Исправить всё» в приложении)"))

    which_oc = shutil.which("opencode")
    expected_shim = str(BIN_DIR / "opencode.cmd").lower()
    if which_oc and which_oc.lower() == expected_shim:
        _ok(L(f"opencode on PATH -> lane ({which_oc})", f"opencode on PATH -> lane ({which_oc})",
              f"opencode в PATH -> канал ({which_oc})"))
    elif which_oc:
        _warn(L(f"opencode on PATH resolves to {which_oc} instead of {BIN_DIR / 'opencode.cmd'} — open a new terminal or move {BIN_DIR} earlier in PATH",
                f"opencode on PATH resolves to {which_oc} instead of {BIN_DIR / 'opencode.cmd'} — open a new terminal or move {BIN_DIR} earlier in PATH",
                f"opencode в PATH указывает на {which_oc} вместо {BIN_DIR / 'opencode.cmd'} — откройте новый терминал или переместите {BIN_DIR} выше в PATH"))
    else:
        _warn(L(f"opencode not on PATH — add {BIN_DIR} to User PATH",
                f"opencode not on PATH — add {BIN_DIR} to User PATH",
                f"opencode отсутствует в PATH — добавьте {BIN_DIR} в пользовательский PATH"))

    print("")
    print(L("  all [OK] = ready. run `opencode` from a fresh terminal.",
            "  all [OK] = ready. run `opencode` from a fresh terminal.",
            "  все [OK] = всё готово. запустите `opencode` в новом терминале."))
    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
