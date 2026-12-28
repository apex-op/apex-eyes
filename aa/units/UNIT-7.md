# UNIT-7: Toolbar-first Brave widget redesign, Apex Slate eye icon, & airtight setup docs

## Goal
1. `UNIT-7: Toolbar-first Brave widget redesign, Apex Slate eye icon, & airtight setup docs`

## Plan
Implement `UNIT-7` across `browser-badge/`, `tests/test_browser_badge.py`, and `README.md`, with zero edits to protected paths (`SPEC.md`, `DESIGN.md`, `AGENTS.md`, `aa/**`, `scripts/check.sh`) and zero new dependencies.

### 1. Remove Legacy In-Page Injection & Wire Manifest V3 Icons (`browser-badge/`)
- Delete obsolete third-party DOM injection files: `browser-badge/content.js` and `browser-badge/adapters.js` (`DEC-011`).
- Update `browser-badge/manifest.json`:
  - Remove `"content_scripts"` entirely (zero JavaScript injected into `gemini.google.com`, `claude.ai`, `chatgpt.com`, or any third-party page).
  - Set `"name": "apex-eyes"`, `"version": "0.1.0"` (matching `pyproject.toml`), and concise toolbar-first description.
  - Keep least-privilege `"permissions": ["storage"]`, `"optional_host_permissions": ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"]`, zero `host_permissions`, zero `<all_urls>`, and hardened `content_security_policy.extension_pages`.
  - Wire `"icons"` and `"action.default_icon"` for `"16"`, `"32"`, `"48"`, and `"128"` pointing to `icons/icon-16.png`, `icons/icon-32.png`, `icons/icon-48.png`, and `icons/icon-128.png`.
- Generate the 4 Apex Slate glowing greenish-blue eye PNG icons (`browser-badge/icons/icon-{16,32,48,128}.png`) using pure Python stdlib (`math`, `struct`, `zlib`) with 4× supersampled SDF rendering (zero external dependencies):
  - Minimal monoline neon eye motif with rounded caps/joins and zero text inside the mark.
  - Luminous diagonal emerald/mint-teal (`#34D399` / `#2DD4BF`) → cyan (`#22D3EE`) → sky blue (`#76B9FF`) stroke gradient with restrained outer glow over a deep midnight-slate radial vignette (`#091020` / `#0B0F17`) and subtle border highlight; proportionally tuned stroke thickness at `16px`/`32px` for crisp toolbar rendering on Retina/1x displays.
  - Inspect the generated PNGs via `read_file` to verify crisp visual quality before finishing.

### 2. Streamline Shared State & Service Worker (`browser-badge/shared.js`, `browser-badge/service_worker.js`)
- `browser-badge/shared.js`:
  - Remove dead in-page badge/stamp/title/LRU helpers (`THREAD_REPO_STORAGE_KEY`, `THREAD_REPO_MAX_ENTRIES`, `STAMP_RE`, `TITLE_PREFIX_RE`, `sanitizeBranch`, `parseApexEyesStamps`, `pickActiveStamp`, `stripTitlePrefix`, `formatPrefixedTitle`, `createThreadRepoStore`).
  - Keep `CONFIRM_WINDOW_MS = 3000`, `SHUTDOWN_TIMEOUT_MS = 8000`, `ERROR_RESET_MS = 4000`, `MAX_KILL_TOKEN_LENGTH = 512`, `MAX_SLUG_LENGTH = 128`, and add `STATUS_TIMEOUT_MS = 5000` (bounded timeout for on-demand `GET /status`).
  - Add `MSG.CHECK_DAEMON_STATUS` alongside `MSG.GET_STATUS` (local config/permission state) and `MSG.KILL_FUNNEL`.
  - Keep `isValidRepoSlug`, `validateOrigin`, `validateKillToken`, `mapKillFailureStatus`, and `createKillSwitchController`.
  - Update `createKillSwitchController` labels per `SPEC.md`/`DEC-011`:
    - Idle label: `"Kill Switch"` (replaces `"Off"`).
    - Confirming label: `"Confirm Kill?"` (replaces `"Kill Funnel?"`) with 3-second timeout and `Esc` cancel returning to `"Kill Switch"`.
    - Stopping / Stopped labels: `"Stopping…"` / `"Stopped"`.
- `browser-badge/service_worker.js`:
  - Remove `adapters.js` import/require (`importScripts("shared.js")` only).
  - Tighten message sender authorization: accept ONLY `isExtensionPageSender(sender, chrome.runtime.id)` (`chrome-extension://<runtimeId>/...`) for all message types (`GET_STATUS`, `CHECK_DAEMON_STATUS`, `KILL_FUNNEL`), rejecting all web tab senders.
  - Add `handleLiveStatusRequest({ storage, permissions, fetchImpl, timeoutMs })`:
    - Runs strictly on-demand when invoked by the popup (zero `chrome.alarms`, zero `setInterval`, zero background polling).
    - Validates stored `origin` + `kill_token` (`NOT_CONFIGURED`) and checks `permissions.contains` (`PERMISSION_DENIED`) before calling `fetch`.
    - Sends `GET ${origin}/status` with `Authorization: Bearer ${token}`, `Accept: application/json`, `cache: "no-store"`, `credentials: "omit"`, `redirect: "error"`, and `AbortController` timeout (`STATUS_TIMEOUT_MS`).
    - On `200`: validates `typeof payload.active === "boolean"` and `Array.isArray(payload.repos)`, keeping only `shared.isValidRepoSlug` entries; returns `{ ok: true, active: payload.active, repos, status: 200 }` (or `HTTP_ERROR` on malformed JSON).
    - On `401` / `403`: returns `{ ok: false, code: AUTH_ERROR, status, error }` (never masked as offline).
    - On other non-200 HTTP statuses (including `502`/`503`/`504`): returns `{ ok: false, code: HTTP_ERROR, status, error }`.
    - On network failure or `AbortError`: returns `{ ok: false, code: NETWORK_ERROR, error }`.
  - Keep `handleGetStatus` (local config + permission summary, never echoing plaintext `kill_token`) and `handleKillRequest` (`POST /shutdown`, validating `200 {"status": "shutting_down"}`).

### 3. Apex Slate Toolbar-First Popup UI & 1-Click Save (`browser-badge/popup.html`, `browser-badge/popup.js`)
- `browser-badge/popup.html`:
  - Style with `aa-design` `apex-slate` dark-first CSS custom properties in `:root` (`#0B0F17` / `#0F172A -> #090D14` backdrop, `#131A26` surfaces, `#0E1420` inset fields, `#2B3A52`/`#243044` borders, `#F1F5F9`/`#94A3B8`/`#7E90A8` typography, `#76B9FF` Crisp Sky Blue focus/accent, `#2E70EB -> #1D58D8` primary Save CTA with `rgba(255,255,255,0.24)` top highlight, `#34D399`/`#0D2B24`/`#165344` emerald ON state, `#FBBF24`/`#2B210E`/`#5C4315` amber Confirm Kill state, `#FB7185`/`#E11D48`/`#2E141B`/`#632436` danger/error state, radii `6/10/14/999px`, `120ms` tactile press feedback with `@media (prefers-reduced-motion: reduce)` fallback, zero external URLs/CDNs, zero inline `<script>` or `on*` handlers).
  - Header lockup: leading framed `24x24` `icons/icon-48.png` badge (`rounded-sm` + `1px solid var(--border-subtle)`), `10px` gap, uppercase tracked `APEX-EYES` wordmark (`font-variant-numeric: lining-nums`), and a compact Settings toggle button (`aria-expanded`, `aria-controls="settings-panel"`).
  - Live Status card: live ON/OFF status pill + indicator dot, on-demand Refresh button, configured origin caption, and mounted repository chips container (renders sorted repo slugs returned by `GET /status`, or calm empty/offline text).
  - Collapsible Settings panel (`#settings-panel`, wrapping `#config-form` with Origin input, Kill-Only Bearer Token password input, Save, and Clear): collapsed (`hidden`) by default when `configured && hasPermission`, expanded automatically when unconfigured or missing host permission.
  - Kill Switch card: full-width `Kill Switch` button (`#kill-btn`) + live status/feedback line (`#status-message`, `role="status" aria-live="polite"`).
- `browser-badge/popup.js`:
  - **1-click Save ordering (`DEC-011`):** on submit, validate `origin` and `kill_token` (allowing blank token when `hasStoredToken` is true), then call `await chrome.storage.local.set(toStore)` **strictly BEFORE** `await chrome.permissions.request({ origins: [originCheck.permissionPattern] })` so Brave closing the popup on the native host-permission dialog never discards entered credentials. Cache `storedPermissionPattern` during `refreshStatus()` to avoid extra awaits before `permissions.request`, and remove any superseded previous host permission afterward.
  - On popup open: fetch local config via `MSG.GET_STATUS`; if `configured && hasPermission`, collapse `#settings-panel` and immediately dispatch one on-demand `MSG.CHECK_DAEMON_STATUS` to render live `ON` + mounted repo slugs, `OFF` (when `active === false`, `NETWORK_ERROR`, or `502`/`503`/`504`), or honest `Auth error` / `Error` states.
  - Wire the manual Refresh button to re-run `MSG.CHECK_DAEMON_STATUS` on demand and reset a previously `"stopped"` kill controller to idle if the daemon is back `ON`.
  - Wire the two-click `Kill Switch` -> `Confirm Kill?` (3s timeout or `Esc` cancels); on confirmed `200` shutdown, immediately update the live status panel to `OFF` and clear displayed mounted repo chips.

### 4. Airtight Setup, Daily Workflow, & Migration Docs (`README.md`)
- Rewrite `README.md` with placeholders only (`<APEX_MINI_TS_FQDN>`, `<APEX_MINI_TS_IP>`, `<MAC_USER>`, `<OAUTH_REDIRECT_URI>` — zero real IPs, MACs, tailnet FQDNs, personal usernames, or tokens) covering:
  - Product summary aligned with the toolbar-first Brave popup widget (`DEC-011`) and 5 read-only MCP tools.
  - **First-Time Setup:**
    1. One-time host networking prerequisites (`sudo ufw allow in on tailscale0 to any port 443 proto tcp` on `apex-mini` + Tailscale ACL allowing `apex-air` → `apex-mini:443` and Funnel enabled).
    2. Absolute-path root install on `apex-mini` preserving `/home/apexdev` `700`: `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /home/apexdev/.local/bin/uv` (plus `--public-origin` / `--offline` notes and `/etc/apex-eyes/apex-eyes.env` check).
    3. 1-command MCP client onboarding (`sudo /usr/local/sbin/apex-eyes setup client "Gemini" --redirect-uri <OAUTH_REDIRECT_URI>`) plus `client add-redirect` / `pair` fallback if a client uses an additional callback URI.
    4. 1-command Brave widget onboarding (`sudo /usr/local/sbin/apex-eyes setup widget`), loading unpacked `browser-badge/` in `brave://extensions`, pinning the eye icon, and 1-click Save + collapsed Settings + live `GET /status` + two-click `Kill Switch` → `Confirm Kill?`.
    5. `apex-air` `macOS` `zsh` shortcuts (`source deploy/apex-air/apex-eyes.zsh` in `~/.zshrc`, `apex-eyes-on`, `apex-eyes-drop`, `apex-eyes-status`, `apex-eyes-off`).
  - **Daily Workflow:** Funnel mode (`apex-eyes-on <slug...>`), loopback-only mode (`--no-funnel` + `apex-fwd 8788`), live widget inspection, `apex-eyes-drop`, and terminal/widget stop (`RuntimeMaxSec=7200` auto-expiry).
  - **Google-Account / Client Migration Guide:** `client list` → `client revoke <client_id>` → `setup client` → re-pair in the new account (plus optional kill-token rotation).
  - **Local Development & Verification:** `uv sync --offline --python /usr/bin/python3`, `bash scripts/check.sh`, and loopback dev daemon with explicit `APEX_EYES_DB_PATH=/tmp/apex-eyes-dev.sqlite3 uv run --offline --frozen python -m apex_eyes`.
  - **Upgrade & Clean Uninstall:** re-running absolute-path `deploy/install.sh` + reloading unpacked widget, and `sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh` (`--purge` option, Core Bus untouched).

### 5. Offline Verification Suite (`tests/test_browser_badge.py`)
- Update `tests/test_browser_badge.py` to verify all `UNIT-7` contracts deterministically offline via Node + Python:
  - Manifest V3 schema: zero `content_scripts`, `content.js`/`adapters.js` removed, `icons` and `action.default_icon` wired for `16`/`32`/`48`/`128`, valid PNG signature and exact `IHDR` dimensions for all 4 generated icons.
  - Static security & theme invariants: `node --check` on `shared.js`, `service_worker.js`, `popup.js`; zero forbidden DOM sinks, zero inline scripts/handlers, zero external URLs/third-party chat domains, outbound `fetch()` only in `service_worker.js`, zero `setInterval`/`chrome.alarms`, and Apex Slate palette tokens present in `popup.html`.
  - `shared.js`: `validateOrigin`, `validateKillToken`, `isValidRepoSlug`, and `createKillSwitchController` (`Kill Switch` → `Confirm Kill?` → 3s timeout / `Esc` cancel / confirm → `Stopped` + error mappings).
  - `service_worker.js`: strict extension-page-only sender checks (rejecting web tabs and foreign extension IDs for all message types), `handleLiveStatusRequest` (`NOT_CONFIGURED`, `PERMISSION_DENIED`, `200` active + slug filtering, malformed `200`, `401`/`403` `AUTH_ERROR`, `502` `HTTP_ERROR`, network/timeout `NETWORK_ERROR`), `handleGetStatus` (no token leak), and `handleKillRequest` (`POST /shutdown`).
  - `popup.js` in Node `vm`: 1-click Save calling `chrome.storage.local.set` strictly BEFORE `chrome.permissions.request` (including simulated popup close mid-prompt verifying credentials remain saved), Settings collapsed when configured+permitted and expanded when unconfigured/missing-permission + manual toggle, on-demand `GET /status` rendering ON+repos vs OFF vs auth error, and two-click `Kill Switch` → `Confirm Kill?` (timeout, `Esc`, and confirmed shutdown flipping live status to OFF).
- Run canonical check gate: `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, and sensitive-data leak scan).

### Non-Blocking Follow-up Note
- Self-hosted `Syne-Bold` (`syne-latin-700-normal.woff2` + `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/`) is omitted from `UNIT-7` because copying binary font files outside the workspace is blocked under standard sandbox boundaries; `popup.html` uses an uppercase tracked system-sans wordmark with `lining-nums` and zero external font calls, and the `.woff2` + `OFL.txt` can optionally be copied in later by the operator if desired.

## Changes
- README.md
- browser-badge/adapters.js
- browser-badge/content.js
- browser-badge/icons/icon-128.png
- browser-badge/icons/icon-16.png
- browser-badge/icons/icon-32.png
- browser-badge/icons/icon-48.png
- browser-badge/manifest.json
- browser-badge/popup.html
- browser-badge/popup.js
- browser-badge/service_worker.js
- browser-badge/shared.js
- tests/test_browser_badge.py

## Decisions
- DEC-016: Removed legacy third-party chat content_scripts (browser-badge/content.js and browser-badge/adapters.js) and restricted service_worker.js message handlers strictly to extension-page senders (chrome-extension://<runtimeId>/).
- DEC-017: Generated 4x-supersampled SDF Apex Slate glowing greenish-blue eye PNG icons (browser-badge/icons/icon-{16,32,48,128}.png) using pure Python stdlib with zero external dependencies and wired them into manifest.json icons and action.default_icon.
- DEC-018: Persisted origin and kill_token to chrome.storage.local strictly before calling chrome.permissions.request(...) in browser-badge/popup.js (caching storedPermissionPattern during refreshStatus) so Brave closing the popup for the native host-permission prompt never discards entered credentials.
- DEC-019: Used system-sans tracked uppercase wordmark with font-variant-numeric: lining-nums in popup.html instead of copying binary Syne-Bold .woff2 from outside the workspace under sandbox boundaries.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: UNIT-7 cleanly delivers the toolbar-first Brave MV3 widget redesign, Apex Slate dark-first palette and glowing greenish-blue eye PNG icons (16/32/48/128px), removal of third-party chat content_scripts/content.js/adapters.js, 1-click Save persisting credentials to chrome.storage.local strictly before chrome.permissions.request(...), auto-collapsed Settings once configured and permitted, on-demand GET /status rendering live ON/OFF state and mounted repo chips with zero background polling, two-click Kill Switch -> Confirm Kill? (3s/Esc) flow, and a comprehensive placeholder-only README.md matching all real CLI/installer/zsh contracts. All verification checks in scripts/check.sh pass (ruff, mypy, 52/52 pytest, sensitive-data leak scan) with only minor non-blocking UI edge-case polish noted.

## Follow-ups
- Optional operator follow-up: copy self-hosted syne-latin-700-normal.woff2 and OFL.txt from aa-design/themes/apex-slate/assets/fonts/ into browser-badge/ if Syne-Bold rendering is desired for the APEX-EYES popup wordmark.
- Post-UNIT-7 Milestone Gate: re-deploy apex-eyes on apex-mini via absolute-path sudo deploy/install.sh, reload unpacked browser-badge/ in Brave on apex-air to verify live 1-click Save + GET /status + Kill Switch, and run whole-repo goaudit before production use.
