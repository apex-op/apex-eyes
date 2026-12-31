# UNIT-17: Polish Brave popup layout, alignment, and Grant Host UX

## Goal
- UNIT-17: Polish Brave popup layout, alignment, and Grant Host UX
  - Merge status, mounted repositories, and Kill Switch into one unified card (348px fixed width, smooth vertical growth for multi-row repo chips) with a subtle hairline divider above the Kill Switch footer and zero dead space when `#status-message` is empty (collapse/hide empty message; clear stale stopped message when Refresh transitions stopped to idle).
  - Match `.app-header` left/right inner padding to the card border+padding inset so the header underline stays full-width while `APEX-EYES`/status pill (left) and `Settings`/`Refresh`/`Kill Switch` (right) align on one clean vertical grid.
  - Remove the Tailscale origin caption from the main status view (keep origin editing strictly inside collapsible Settings) and use calm OFF copy ("No active session.").
  - Improve Grant Host and saved-token UX: when credentials are saved and only host permission is missing, keep Settings collapsed and show a direct inline `Grant Host Permission` button inside the card triggering `chrome.permissions.request` for the stored origin; when a token is saved, set the Settings token input placeholder to `"Saved — leave blank to keep"`.
  - Update offline regression tests in `tests/test_browser_badge.py` to cover the unified layout, hidden origin caption on main view, inline Grant Host Permission button, saved-token placeholder, and stale stopped-message clearing on Refresh; keep zero external network/font fetches (`DEC-019`).

## Plan
### Goal & Non-Goals
- **Goal:** Polish the unpacked Brave MV3 popup (`browser-badge/popup.html`, `browser-badge/popup.js`) into a single unified status/repos/kill-switch card aligned on one clean vertical grid, remove the main-view Tailscale origin caption, adopt calm OFF copy (`"No active session."`), add a direct inline `Grant Host Permission` CTA (keeping Settings collapsed when only host permission is missing), set the saved-token placeholder (`"Saved — leave blank to keep"`), collapse empty `#status-message` dead space, and clear stale stopped messages on Refresh, backed by offline Node regression tests in `tests/test_browser_badge.py`.
- **Non-Goals:** No changes to `manifest.json`, `service_worker.js`, `shared.js`, Python daemon/CLI, or protected docs; zero external font/CDN fetches (`DEC-019`).

### Ordered Steps
1. **Unify card layout, header grid alignment, and CSS (`browser-badge/popup.html`):**
   - Keep `body` fixed at `width: 348px` with unconstrained vertical height for multi-row `.repo-chips`.
   - Derive shared layout tokens (`--card-border: 1px`, `--card-pad: 14px`, `--card-inset: calc(var(--card-border) + var(--card-pad))`), apply them to `.card`, and set `.app-header` padding to `0 var(--card-inset) 12px` so the `border-bottom` stays full-width while `APEX-EYES` / `#status-chip` (left) and `Settings` / `Refresh` / `#kill-btn` (right) align vertically.
   - Remove `#origin-caption` markup and `.origin-caption` CSS completely.
   - Merge status header, `Mounted Repositories`, inline `<button id="grant-host-btn" type="button" class="btn-primary btn-grant-host" hidden>Grant Host Permission</button>`, and `.kill-footer` (`border-top: 1px solid var(--border-subtle)`, `#kill-btn`, and `<p id="status-message" ... hidden>`) into one primary `<section class="card">`, with collapsible `#settings-panel` directly below it in `main.stack`.
   - Remove `min-height: 16px` from `.message` and add explicit `.message[hidden], .message:empty, .btn-grant-host[hidden] { display: none; }` rules so empty messages consume zero height or flex gap.

2. **Wire Grant Host CTA, saved-token placeholder, calm OFF copy, and message cleanup (`browser-badge/popup.js`):**
   - Remove all `originCaption` lookups and writes.
   - Update `setMessage(text, tone)` to set `statusMessage.hidden = normalized.length === 0` and omit `data-tone` when empty.
   - Update `killController` `onStateChange` to clear `#status-message` on `stopped`/`stopping` -> `idle` in addition to `confirming`/`error` -> `idle`.
   - Use `"No active session."` for all OFF states (`onGlobalStopped`, `live.active === false`, `NETWORK_ERROR`, HTTP `502`/`504`).
   - Add `syncTokenInputState(saved)` setting `#token-input` `placeholder` to `"Saved — leave blank to keep"` when `hasStoredToken` is true and `"Paste kill-only token"` when cleared/unconfigured, called across `refreshStatus`, Save, and Clear.
   - Add `setGrantHostVisible(visible)` and wire `#grant-host-btn` `click` handler: guard on `configMutationInFlight` (include `grantHostBtn` in `setConfigMutationBusy`), invoke `chrome.permissions.request({ origins: [storedPermissionPattern] })` as the first `await` to preserve Brave's user-gesture token, revoke orphaned permissions and call `refreshStatus({ focusToggleOnCollapse: true })` on grant, or report denial error and keep `#grant-host-btn` visible on deny.
   - In `refreshStatus` (`status.configured && !status.hasPermission`) and `refreshLiveStatus` (`PERMISSION_DENIED`), keep `#settings-panel` collapsed (`setSettingsExpanded(false)` when `!preserveSettingsState`, restoring `#settings-toggle` focus if Save just collapsed it) and reveal `#grant-host-btn`.

3. **Update offline regression tests (`tests/test_browser_badge.py`):**
   - Update `_POPUP_HARNESS_JS`: remove `origin-caption`, add `grant-host-btn` (`hidden = true`), initialize `status-message.hidden = true` and `token-input.placeholder = "Paste kill-only token"`.
   - Extend `test_static_security_invariants_and_apex_slate_theme` to assert the 2-section unified card layout, aligned `.app-header` inset, removed `#origin-caption`, hidden initial `#status-message` / `#grant-host-btn`, hairline `.kill-footer` divider, and zero external font/CDN references (`DEC-019`).
   - Update permission-denied Save expectations (`hFocusDenied`, `hSaveSwitchEmpty`) to reflect collapsed Settings + visible `#grant-host-btn`, preserving a separate Settings-stays-open focus-non-steal check (validation error).
   - Add focused Node popup tests covering: calm `"No active session."` OFF copy, direct `#grant-host-btn` grant/deny flows (plus orphan revocation & busy lock), saved-token placeholder toggling across load/Save/Clear, collapsed empty `#status-message` (`hidden === true`), and direct `stopped` -> Refresh ON clearing stale stopped message.

### Spec-Derived Tests
- `uv run --offline --frozen pytest tests/test_browser_badge.py`
- `bash scripts/check.sh` (ruff check, ruff format --check, mypy, full pytest suite, tracked-repo sensitive-data leak scan)

### Risks / Follow-Ups
- **Risk:** Calling any `await` before `chrome.permissions.request` in `#grant-host-btn` would forfeit Brave's user-gesture activation; mitigated by caching `storedPermissionPattern` and invoking `permissions.request` synchronously as the first async call.
- **Operator follow-up (post-merge):** Click **Reload** on the unpacked `browser-badge/` extension in `brave://extensions` on `apex-air` to verify visual alignment and native permission prompt flow.

## Changes
- browser-badge/popup.html
- browser-badge/popup.js
- tests/test_browser_badge.py

## Decisions
- DEC-046: Derived .app-header horizontal inset from shared --card-border (1px) and --card-pad (14px) CSS custom properties (--card-inset: calc(var(--card-border) + var(--card-pad))) so the header bottom border remains full-width while header and unified card controls align on one vertical grid.
- DEC-047: Invoked chrome.permissions.request({ origins: [targetPattern] }) synchronously as the first await inside the #grant-host-btn click handler (reading cached storedPermissionPattern) to preserve Brave's user-gesture activation token, sharing the configMutationInFlight lock across Save, Clear, and Grant Host Permission.
- DEC-048: Collapsed #settings-panel (restoring focus to #settings-toggle when Save just collapsed it) and revealed the inline #grant-host-btn whenever credentials are saved and only host permission is missing (both on initial refreshStatus and on live PERMISSION_DENIED), leaving Settings expanded only when unconfigured or on form validation errors.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: UNIT-17 cleanly implements all queued Brave MV3 popup layout, alignment, copy, and Grant Host UX improvements strictly within the planned files (browser-badge/popup.html, browser-badge/popup.js, tests/test_browser_badge.py) with zero protected-path edits and zero external network/font fetches (DEC-019). Verified: (1) unified 348px-wide primary card combining status, multi-row repo chips, inline #grant-host-btn, hairline .kill-footer divider, and collapsed empty #status-message (hidden attribute + :empty/[hidden] display:none rules removing the old min-height: 16px dead space); (2) .app-header horizontal padding derived from shared --card-border/--card-pad/--card-inset CSS tokens so the bottom border remains full-width while header and card controls align on one vertical grid; (3) complete removal of #origin-caption/.origin-caption/originCaption from main view and calm "No active session." copy across all OFF paths; (4) inline Grant Host Permission CTA keeping #settings-panel collapsed when credentials are saved and only host permission is missing (both on initial load and live PERMISSION_DENIED), invoking chrome.permissions.request synchronously as the first await under the shared configMutationInFlight busy lock, and revoking orphaned host permissions on grant; (5) saved-token #token-input placeholder toggling cleanly between "Saved — leave blank to keep" and "Paste kill-only token"; (6) stale stopped message cleared when Refresh transitions killController from stopped/stopping to idle; and (7) offline Node regression tests updated and expanded with all 103 pytest tests and scripts/check.sh gates passing.

## Follow-ups
- Operator follow-up on apex-air: click Reload on the unpacked browser-badge/ extension in brave://extensions to visually verify the unified card alignment and native Grant Host Permission dialog flow.
