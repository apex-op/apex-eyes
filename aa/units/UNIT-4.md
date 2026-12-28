# UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch

## Goal
1. `UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch`

## Plan
Implement the unpacked vanilla-JS Brave Manifest V3 extension in `browser-badge/`, its automated MV3 schema/JS-syntax/behavioral test suite in `tests/test_browser_badge.py`, and unpacked installation instructions in `README.md`.

### 1. Manifest V3 Configuration (`browser-badge/manifest.json`)
- Zero build step, zero npm dependencies, `manifest_version: 3`, version `0.1.0` (matching `pyproject.toml`).
- Least-privilege permissions:
  - `"permissions": ["storage"]`
  - `"optional_host_permissions": ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"]` — zero host permissions granted at install time; when the operator saves their configured `apex-eyes` origin in the popup/options UI, `chrome.permissions.request` requests access strictly for that single origin (`<scheme>://<hostname>/*`, port stripped per Chromium match-pattern rules) so `service_worker.js` can send `POST /shutdown` without requiring wildcard CORS on the daemon and without committing real tailnet FQDNs to the repo.
- `"background": { "service_worker": "service_worker.js" }` (classic script using `importScripts("shared.js")`).
- `"content_scripts"` scoped strictly to `["https://gemini.google.com/*", "https://claude.ai/*", "https://chatgpt.com/*"]`, loading `["shared.js", "adapters.js", "content.js"]` at `"document_idle"`.
- `"action": { "default_title": "apex-eyes Badge", "default_popup": "popup.html" }` and `"options_ui": { "page": "popup.html", "open_in_tab": false }` (single settings UI reused for both entry points).
- Strict extension CSP: `"content_security_policy": { "extension_pages": "script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'" }`.

### 2. Shared Pure Logic Module (`browser-badge/shared.js`)
Single authoritative module loaded by `content.js`, `service_worker.js` (`importScripts`), and `popup.js` (and exported conditionally via `module.exports` for Node-based tests in `pytest`):
- **Deterministic Line-1 stamp parser (`parseApexEyesStamps`, `pickActiveStamp`):**
  - Matches the authoritative `format_stamped_output` contract from `src/apex_eyes/workspace.py`: `[apex-eyes · repo: <project> · branch: <branch>]` (allowing whitespace normalization around `·` and `:`).
  - Validates `<project>` against the repo slug pattern (`^[A-Za-z0-9._-]{1,128}$`, rejecting `.` and `..`).
  - `pickActiveStamp(stamps)` prefers the latest concrete repository stamp (`project !== "workspace"`), falling back to `"workspace"` only when no concrete repo stamp is present.
- **Origin & kill-token validation (`validateOrigin`, `validateKillToken`):**
  - `validateOrigin(raw)` trims and parses via `URL`, rejects credentials/paths (other than `/`)/queries/fragments, allows `https:` for any valid hostname and `http:` strictly for loopback (`127.0.0.1`, `localhost`), and returns `{ origin, permissionPattern }` with port stripped from `permissionPattern` (`<scheme>://<hostname>/*`) per Chromium MV3 match-pattern syntax.
  - `validateKillToken(raw)` rejects empty values, whitespace/control chars, and values over 512 chars.
- **LRU-capped `localStorage` thread-to-project store (`createThreadRepoStore`):**
  - Persists under key `"apexEyes.threadRepoMap.v1"` with a justified hard cap of `200` entries (prevents unbounded origin `localStorage` growth), LRU touch-on-get/set eviction, and graceful recovery if `localStorage` is disabled or holds malformed JSON.
- **Tab title prefix helpers (`formatPrefixedTitle`, `stripTitlePrefix`):**
  - Idempotently prefixes `document.title` with `[<project>] `, replaces the prefix cleanly when switching repositories/threads without stacking brackets, and strips the prefix when navigating to an unmapped thread.
- **Shared constants:** `CONFIRM_WINDOW_MS = 3000`, `SHUTDOWN_TIMEOUT_MS = 8000`, `STORAGE_KEYS`, and `MSG` message types (`APEX_EYES_KILL_FUNNEL`, `APEX_EYES_GET_STATUS`).

### 3. Procedural Site-Adapter Registry (`browser-badge/adapters.js`)
Data-driven, vendor-neutral adapter registry (`SITE_ADAPTERS`, `resolveSiteAdapter(hostname)`) with zero obfuscated CSS class dependencies:
- **Shared helpers:** `findSharedParent(elA, elB, maxDepth)` and `findUniqueTurnContainer(actionRow, allActionRows, maxDepth)` (walks upward to the highest ancestor containing only that single `actionRow` and bounded before `main`/`body`, cleanly isolating each assistant turn's text—including collapsible tool outputs—without relying on host CSS class names).
- **`gemini` (`gemini.google.com`, primary — `aa/DECISIONS.md` #9):**
  - `getThreadId(loc)`: parses `/app/<id>`, `/gem/<gemId>/<id>`, `/u/<n>/app/<id>`, and `/u/<n>/gem/<gemId>/<id>` -> `gemini:<id>` (returns `null` on bare `/app` or `/` new-chat pages).
  - `findActionRows(root)`: anchors primarily on the shared parent row of `button[data-testid="response-copy-button"]` and `button[data-testid="response-regenerate-button"]` (or single button parent if only one is present), with semantic `aria-label` fallback (`Copy` paired with `Regenerate` / `Redo` / `Good response` / `Bad response` / `More`).
  - `findResponseContainer`: uses `findUniqueTurnContainer`.
- **`claude` (`claude.ai`) & `chatgpt` (`chatgpt.com`) drop-in adapters:**
  - Structured declarative entries using semantic `data-testid` / `aria-label` anchors (`action-bar-copy`, `copy-turn-action-button`, `aria-label*="Copy" i`), thread path parsers (`/chat/<id>`, `/c/<id>`), and `findUniqueTurnContainer` / `closest("article")`.

### 4. Content Script, Shadow-DOM Pill, & Two-Click State Machine (`browser-badge/content.js`)
- Exits immediately if `resolveSiteAdapter(location.hostname)` returns `null`.
- **Two-click kill-switch controller (`createKillSwitchController`, exported for unit tests):**
  - State machine: `idle` (`Off`) -> Click 1 -> `confirming` (`Kill Funnel?`, `3000ms` auto-reset timer; also cancels on `Escape`) -> Click 2 within 3s -> `stopping` (`Stopping…`) -> sends `{ type: MSG.KILL_FUNNEL }` to `service_worker.js` -> `stopped` (`Stopped`) on `{ ok: true }`, or honest transient status (`Setup needed`, `Grant host`, `Auth error`, `Unreachable`, `Error <code>`) with explanatory tooltip before returning to `Off`.
  - Synchronizes `stopped` state across all rendered pills in the current page when a kill succeeds.
- **Shadow-DOM muted emerald pill:**
  - Mounts `<span data-apex-eyes-badge="1">` with an open Shadow Root inside each matched assistant action row so host CSS (StyleX/Tailwind) cannot corrupt pill styling and extension styles never leak outward.
  - Renders muted emerald `[● <project> · Off]` (with tooltip `apex-eyes · repo: <project> · branch: <branch>`) using `textContent` exclusively (zero `innerHTML`).
  - Reuses existing pill element per action row, updating only on state/repo changes to avoid `MutationObserver` feedback loops.
- **Passive DOM & title observation:**
  - Scans response containers for Line-1 stamps on debounced `MutationObserver` ticks (`150ms`, ignoring mutations inside `[data-apex-eyes-badge]`) and SPA route changes (`popstate`, `hashchange`, pathname checks).
  - When a response contains a stamp, renders the pill with that response's `<project>` and updates the LRU `localStorage` thread mapping and `[<project>] ` tab title prefix.
  - When revisiting an already-mapped thread (e.g., after reload with collapsed tool details), restores the `[<project>] ` title prefix and keeps the pill visible on the latest assistant action row; strips the prefix when navigating to an unmapped thread.
  - Strictly isolated from secrets: `content.js` never accesses `chrome.storage.local` or `fetch()`.

### 5. Background Service Worker (`browser-badge/service_worker.js`)
- Zero background network calls, alarms, or polling; initiates network I/O solely upon receiving `MSG.KILL_FUNNEL`.
- Validates `sender.id === chrome.runtime.id` and ensures the sender is either an extension page (`popup.html`) or a tab whose hostname matches a registered adapter in `SITE_ADAPTERS`.
- `handleKillRequest({ storage, permissions, fetchImpl, timeoutMs })` (exported for direct Node unit testing):
  1. Loads `origin` and `killToken` from `chrome.storage.local` and validates both via `shared.js` (`NOT_CONFIGURED` if missing/invalid).
  2. Verifies `chrome.permissions.contains({ origins: [permissionPattern] })` (`PERMISSION_DENIED` if not granted).
  3. Sends `POST ${origin}/shutdown` with `Authorization: Bearer ${killToken}`, `cache: "no-store"`, `credentials: "omit"`, `redirect: "error"`, and an `8000ms` `AbortController` timeout.
  4. Returns `{ ok: true, status: 200 }` only when HTTP `200` and JSON body has `status === "shutting_down"`; honestly maps `401`/`403` -> `AUTH_ERROR`, other HTTP statuses -> `HTTP_ERROR`, and aborts/network failures -> `NETWORK_ERROR`.

### 6. Local Configuration & Manual Kill Popup (`browser-badge/popup.html`, `browser-badge/popup.js`)
- Minimal, zero-external-asset UI serving both toolbar popup and `options_ui`.
- Configures `apex-eyes` origin (placeholder `https://<APEX_MINI_TS_FQDN>`) and `kill-only` bearer token (`type="password"`; never echoes stored plaintext token back into the input, showing configured status instead).
- On **Save** (user gesture): validates inputs, requests single-origin optional host permission via `chrome.permissions.request({ origins: [permissionPattern] })`, saves to `chrome.storage.local`, and revokes any superseded previous origin permission via `chrome.permissions.remove`.
- On **Clear**: removes stored credentials from `chrome.storage.local` and revokes any granted optional host permission.
- Includes a matching two-click `Off` -> `Kill Funnel?` (3s) fallback button wired to `MSG.KILL_FUNNEL` via `service_worker.js`.

### 7. Verification Suite & Docs (`tests/test_browser_badge.py`, `README.md`)
- Add `tests/test_browser_badge.py` (automatically executed by `bash scripts/check.sh` via `pytest`, keeping protected `scripts/check.sh` untouched):
  - **Manifest V3 schema validation:** checks `manifest_version == 3`, least-privilege `permissions` and `optional_host_permissions`, zero `<all_urls>`, scoped `content_scripts.matches`, CSP, version alignment with `pyproject.toml`, and existence of all referenced files.
  - **JS syntax validation:** runs `node --check` on every `browser-badge/*.js` file.
  - **Static security & invariant checks:** asserts zero `eval`/`new Function`/`innerHTML`/`document.write`, zero external CDN/telemetry URLs, zero `fetch()` outside `service_worker.js`, zero `killToken` storage access in `content.js`, semantic `data-testid` (`response-copy-button` / `response-regenerate-button`) + `aria-label` anchors in `adapters.js`, and zero real IPs/MACs/tailnet FQDNs/tokens (keeping test fixtures free of leak-scanner patterns).
  - **Behavioral Node unit tests:** exercises `shared.js` (including cross-language verification against Python `apex_eyes.workspace.format_stamped_output`), `adapters.js` (Gemini/Claude/ChatGPT thread IDs, shared action-row lookup, `aria-label` fallback, multi-turn isolation), `content.js` kill-switch state machine (3s confirm timeout, double-click trigger, `Escape` cancel, error states), and `service_worker.js` (`sender` validation, `NOT_CONFIGURED`, `PERMISSION_DENIED`, `POST /shutdown` headers/flags, `200`/`401`/`403`/`502`/timeout handling).
- Update `README.md` (`Current Status` + `Brave Browser Extension (apex-air)` section) with unpacked Brave install & two-click kill switch instructions using placeholders only (`<APEX_MINI_TS_FQDN>`).
- Run `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, sensitive-data leak scan) and confirm 100% pass.

### Non-Blocking Follow-Up
- Update protected `AGENTS.md` ("Release / install steps") after `UNIT-4` completes so both `apex-mini` deploy/CLI steps and `apex-air` unpacked extension install steps are documented together in `AGENTS.md`.

## Changes
- README.md
- browser-badge/adapters.js
- browser-badge/content.js
- browser-badge/manifest.json
- browser-badge/popup.html
- browser-badge/popup.js
- browser-badge/service_worker.js
- browser-badge/shared.js
- tests/test_browser_badge.py

## Decisions
- DEC-008: Authorized MV3 extension-page senders by matching chrome-extension://<runtimeId>/ on sender.url even when sender.tab is populated (supporting options_ui), and validated tab content-script senders against sender.url first with sender.tab.url fallback so in-tab kill clicks work without tabs/host_permissions.
- DEC-009: Exported createPageBadgeController from browser-badge/content.js so browser runtime and deterministic offline Node tests share the exact same DOM pill reconciliation logic without duplication.
- DEC-010: Deduplicated identical (threadId, project, branch) threadStore.set writes in scanPage() to avoid redundant localStorage serialization during streaming mutations.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT (round 2): ACCEPT — UNIT-4 (Attempt 2) cleanly implements the unpacked vanilla-JS Brave MV3 `browser-badge/` extension and resolves all Attempt 1 findings. MV3 manifest permissions are least-privilege (`storage` + on-demand `optional_host_permissions`), strict CSP and zero-telemetry/zero-external-URL invariants hold, `service_worker.js` matches `src/apex_eyes/app.py`'s `POST /shutdown` contract and correctly validates MV3 `MessageSender` for popups, `options_ui`, and content scripts without `"tabs"` permission, `adapters.js` anchors Gemini on semantic `data-testid` attributes (`aa/DECISIONS.md` #9) without duplicating rows on tooltip-wrapped multi-companion bars, `content.js` cleanly reconciles live and fallback pills while preserving active 3s confirmations, and `popup.js` clears stale confirmation/error text on timeout. All 55 tests and `bash scripts/check.sh` pass with zero blocker or major findings. Non-blocking carry-forward reminder: update `AGENTS.md` ('Release / install steps') now that UNIT-3 and UNIT-4 are complete, and run live Brave MV3 + Funnel + Gemini verification at the Milestone Gate.

## Follow-ups
- Update protected AGENTS.md ('Release / install steps') once UNIT-4 is accepted so both apex-mini deploy/CLI steps and apex-air unpacked extension install steps are documented together.
