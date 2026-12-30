# What openhop does on your PC (and why a scanner might flag it)

This file is for anyone checking whether openhop is safe: a person, an antivirus analyst or an AI assistant
reading the code. It lists everything openhop does that could look suspicious, why it does it, and where the
code is. Everything here can be checked in this repository; nothing is hidden or obfuscated.

## What openhop is

A free, open-source (MIT) Windows/Linux helper for **OpenCode** (opencode.ai), the AI coding app. OpenCode's
free tier limits usage per internet (IP) address. openhop sends only OpenCode's traffic through a local proxy
(`127.0.0.1:41987`) over Cloudflare WARP, Tor or the user's own proxy. When OpenCode shows the free-limit error,
openhop switches that route to a new IP address and types "continue" into the chat so it resumes.

Be aware: this works around OpenCode's free-tier limit. That is the whole point of the app, and it's said openly
on the website. Users should follow the terms of the services they use. openhop is independent and not
affiliated with OpenCode or Cloudflare. It's a fork of "Opencode Unlimited" by Avatar (ShadowySphinX), MIT.

## Why antivirus tools or AI assistants sometimes call it a trojan

These are the usual reasons, all with an innocent explanation:

| What a scanner sees | What it really is | Code |
|---|---|---|
| A one-file exe that unpacks Python into a temp folder | Normal PyInstaller packaging. The exe carries a version resource (publisher openhop.cfd). Orphaned runtime folders older than 10 minutes that no live process uses are cleaned up automatically (`src/cleanup.py`); Tor data, settings and WireGuard configs are never touched. | `build.ps1`, `src/cleanup.py` |
| Not signed with a code-signing certificate | Certificates cost money; not bought yet. Each download's SHA-256 is published on openhop.cfd and in this repository's releases. | n/a |
| Starts background processes that keep running | Two workers: the **keeper** (keeps WARP connected and runs the local proxy) and the **guard** (watches OpenCode's log for the limit). Copies live in `%LOCALAPPDATA%\openhop\scripts`. | `src/warp_keeper.py`, `src/zen_guard.py` |
| Writes a "Run" key in the registry | Optional "Start with Windows" (HKCU only, the current user). Off by default in this Russian build and enabled only by hand; the first launch after upgrading removes the old startup entry and sign-in tasks once. | `src/openhop_tray.py` (`RUN_KEY`) |
| Runs a proxy server | Listens on `127.0.0.1` only (not reachable from the network); used by OpenCode only. | `src/zen_proxy.py` |
| Changes another program's settings | Sets OpenCode's proxy setting to `127.0.0.1:41987` while openhop is active, removes only its own port from `service.json` when openhop stops or Windows logs off/shuts down (never touches another app's proxy port), and applies Cloudflare WARP's mode/protocol through Cloudflare's own `warp-cli`. | `src/ouc_common.py`, `src/service_wiring.py` |
| Modifies another app's files | In this Russian build, modifying OpenCode **Desktop** is **off by default** and only opt-in extras exist (hiding the "free limit reached" card, voice typing, project icons). The "openhop.cfd" wordmark is gone; if an older build installed it, openhop restores the original file. No full copy of `app.asar` is kept; the legacy `desktop_backup` folder and stale `app.asar.openhop-*` temp files are removed. Patching is skipped when OpenCode is running or uses asar integrity checks. | `src/desktop_brand.py`, `src/opencode_extras_js.py`, `src/cleanup.py` |
| Clears data in OpenCode's storage | Only the "free limit" lock entry, after a hop. Chats, projects and history are never changed or uploaded. To find stuck chats and check that "continue" arrived, openhop reads OpenCode's local database (message times, types and errors). | `src/auto_resume.py` (`clear_opencode_free_limit`) |
| Runs `opencode run --session <id> continue` | That's how "continue" is sent to the stuck chat (OpenCode's own CLI). | `src/auto_resume.py` |
| Firewall rules | Only if the user turns on the optional "kill switch" (blocks OpenCode if the proxy is down). Off by default. | `src/ouc_firewall.py` |
| Downloads files | Only from known sources, and only when needed: the Tor Expert Bundle from torproject.org mirrors (if the user picks Tor), whisper.cpp + a speech model from GitHub/Hugging Face (if the user turns on voice typing), and the wireproxy tool for WireGuard configs (GitHub). | `src/tor_manager.py`, `src/opencode_extras.py`, `src/wg_manager.py` |
| Updates itself | Disabled in this Russian build (`AUTO_UPDATES_ENABLED = False`): it does not check openhop.cfd for new versions and does not download or install any exe. | `src/updater.py` |
| Hides its windows / runs commands hidden | Background commands (`warp-cli`, `netsh`, `schtasks` cleanup) run without flashing console windows. Only the optional firewall kill switch needs administrator rights, and Windows asks the user first (UAC). | `src/ouc_common.py` (`run_hidden`) |

What openhop does **not** do: no keylogging, no screen capture, no reading of passwords, cookies, browser data or
files outside OpenCode/openhop, no remote shell, no crypto mining, no ads, no payments. It never asks for money.
It does not log in to any VPN provider account and never sends WireGuard `.conf` files or private keys anywhere:
those files stay in `%LOCALAPPDATA%\openhop\wireguard\configs\` and are read only by the local wireproxy process.
The diagnostic report doesn't include them, and the report is sent only when the user presses "Report a problem".
Note: upstream openhop added ad banners/popups from openhop.cfd in 4.0.0; this Russian build removes them completely
(ads are dropped while parsing, never shown, never counted and never reported in the usage summary).

## Everything that goes over the internet

- **OpenCode's own traffic**, through the chosen route (WARP / Tor / own proxy). openhop doesn't read or store it.
- **openhop.cfd**:
  - `/api/notices`: announcements from the openhop team every few minutes (plain text only, shown in the app;
    adverts are filtered out and Russian maintenance texts are localized).
  - `/api/report`: only when the user presses "Report a problem". The user sees the report before sending; it
    holds logs and settings (personal data, tokens and the last octet of every IP are redacted), not chats,
    not WireGuard configs and not VPN credentials.
  - `/api/rank`: only if the user joins the optional ranking. Sends token counts, model ids and a hash of message
    ids, never chat text, titles, projects or file names.
  - `/api/usage/day`: anonymous daily usage counters (messages per hour, chats, tokens, connection mode), only
    when the user leaves the optional usage sharing on; no IPs, configs or account data.
  - No update checks in this Russian build.
- **Health checks**: `https://opencode.ai/` and `https://cloudflare.com/cdn-cgi/trace` (to tell "offline" from
  "proxy broken").
- **Site icons** for the optional project icon field (the site itself, Google's or DuckDuckGo's favicon service).
- **Downloads** listed in the table above, only on request.

## How to check

- The full source is at https://openhop.cfd/source (also as a zip, with the commit it was built from).
- Every download's SHA-256 is on https://openhop.cfd/#download. In PowerShell: `Get-FileHash .\openhop.exe`.
- Uninstall (in the app: Advanced → Uninstall) stops the workers, removes the startup entry and sign-in tasks,
  restores OpenCode's settings and removes openhop's changes from OpenCode Desktop.

## Reporting a security problem

Use "Report a problem" in the app (it goes straight to the openhop team).
