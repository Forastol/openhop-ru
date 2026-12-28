"""Zen Hop for Windows: manual WARP /64 identity rotation."""

from __future__ import annotations

import sys

import pacing
from ouc_common import (
    L,
    find_warp_cli,
    get_egress_v6,
    get_warp_local_v6,
    hop_once,
    is_openhop_off,
    keeper_pause_ctx,
    normalize_v6_64,
)


def main() -> int:
    if is_openhop_off():
        print(L("Turn on openhop before changing IP.", "Enciende openhop para cambiar de IP.", "Сначала включите openhop, прежде чем менять IP."), file=sys.stderr)
        return 1
    warp_bin = find_warp_cli()
    if not warp_bin:
        print(L("warp-cli.exe not found", "warp-cli.exe not found", "warp-cli.exe не найден"), file=sys.stderr)
        return 1

    old_v6 = get_egress_v6(timeout=8.0) or (get_warp_local_v6() or "")
    print(L(f"old /64: {old_v6 or '?'}", f"old /64: {old_v6 or '?'}", f"старый /64: {old_v6 or '?'}"))
    print(L("-- rotating (keeper paused) --", "-- rotating (keeper paused) --", "-- смена адреса (фоновый хранитель на паузе) --"))

    if pacing.next_address_at("warp"):
        print(pacing.busy_message(), file=sys.stderr)
        return 1
    with keeper_pause_ctx("zen-hop", seconds=180):
        new_v6 = hop_once(warp_bin, max_reg_tries=5)

    if not new_v6:
        print(L("-- registration/tunnel failed — keeper will keep retrying --",
                "-- registration/tunnel failed — keeper will keep retrying --",
                "-- регистрация или туннель не удались — хранитель продолжит попытки --"))
        return 1

    try:
        from auto_resume import clear_opencode_free_limit
        clear_opencode_free_limit()
    except Exception:
        pass

    print(L(f"new /64: {new_v6}", f"new /64: {new_v6}", f"новый /64: {new_v6}"))
    old_prefix = normalize_v6_64(old_v6)
    new_prefix = normalize_v6_64(new_v6)
    if new_prefix and new_prefix != old_prefix:
        print(L("== FRESH /64 ✓ — re-send your message ==", "== FRESH /64 ✓ — re-send your message ==",
                "== НОВЫЙ /64 ✓ — отправьте сообщение ещё раз =="))
        return 0
    if new_v6 != old_v6:
        print(L("== FRESH /64 ✓ — re-send your message ==", "== FRESH /64 ✓ — re-send your message ==",
                "== НОВЫЙ /64 ✓ — отправьте сообщение ещё раз =="))
        return 0

    print(L("== cloudflare handed back the same block — run me again ==",
            "== cloudflare handed back the same block — run me again ==",
            "== Cloudflare вернул тот же блок — запустите команду ещё раз =="))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
