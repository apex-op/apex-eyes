# UNIT-11: Brave MV3 widget races, host permissions, & accessibility

## Goal
Resolve the remaining `goaudit` findings (P1/P2/P3) in the toolbar-first Brave Manifest V3 widget (`browser-badge/`): eliminate async race conditions in live status checks and kill-switch execution, revoke orphaned optional host permissions, stop mapping `HTTP 503` saturation to `OFF`, clear stale auth errors on recovery, harden overlapping Save/Clear and `chrome.storage.local` failures, and tighten keyboard/screen-reader accessibility.

## Plan
1. **`browser-badge/shared.js` (`createKillSwitchController`):** Add monotonic `runId` generation guard (bumped on `resetToIdle()`, `markStopped()`, `destroy()`, click-1, and click-2) so late `sendKill()` resolutions or rejections cannot mutate state, call `onGlobalStopped()`, or schedule `errorTimerId`.
2. **`browser-badge/popup.html`:** Add `role="status" aria-live="polite" aria-atomic="true"` to `#status-chip` and initial `hidden` attribute to `#settings-panel`.
3. **`browser-badge/popup.js`:**
   - Replace `liveCheckInFlight` with monotonic `statusRequestSeq` across `refreshStatus()`, `refreshLiveStatus()`, `onGlobalStopped()`, Save, and Clear so stale/superseded checks cannot mutate DOM or toggle `refreshBtn.disabled`.
   - Remove `HTTP 503` from the `"OFF"` mapping (keep only `NETWORK_ERROR`, `502`, and `504` as `"OFF"`), letting `503` render `Error 503` (`data-state="error"`).
   - Track `liveStatusErrorShown` (reset in `setMessage()`, set on `AUTH_ERROR`) so stale `401`/`403` error messages clear on recovery (`200 ON`, `OFF`, or non-auth errors) while preserving Save/Clear/Kill messages.
   - Reset `killController` to idle on Save (`killController.resetToIdle()`), guard overlapping Save/Clear clicks with `setConfigMutationBusy(busy)` released immediately after storage + permission updates (before `await refreshStatus({ focusToggleOnCollapse: true })`), wrap `chrome.storage.local.{get,set,remove}` in `try/catch` (preserving `DEC-018` `storage.local.set` strictly before `permissions.request`), revoke orphaned host permissions via `chrome.permissions.getAll()` (falling back to known patterns only if `getAll()` is unavailable or fails), restore focus to `#settings-toggle` synchronously upon Save collapsing `#settings-panel` (before `await refreshLiveStatus()`), and call `event.preventDefault()` on `Escape` only while `confirming`.
4. **`tests/test_browser_badge.py`:** Add static HTML accessibility/`hidden` checks, 9-case `createKillSwitchController` `runId` race matrix, and offline Node VM tests covering out-of-order `statusRequestSeq`, orphaned host-permission revocation (`getAll()` + fallback), `HTTP 503` vs `OFF`, stale auth-error recovery, kill controller reset on Save, `Escape` `preventDefault()`, immediate focus restoration & form unlock before live status probe, overlapping Save/Clear clicks, and `chrome.storage.local` failures.

## Changes
- `browser-badge/popup.html` (`4 +-`)
- `browser-badge/popup.js` (`323 +++++++---`)
- `browser-badge/shared.js` (`13 +`)
- `tests/test_browser_badge.py` (`1410 +++++++++++++++++++++++++++++++++++++------`)
- Total: `4 files changed, 1488 insertions(+), 262 deletions(-)`

## Decisions
- **DEC-028:** Guard Brave widget async flows with monotonic `statusRequestSeq` / `runId` counters, map `HTTP 503` saturation to `Error 503` (not `OFF`), enumerate and revoke orphaned host permissions via `chrome.permissions.getAll()` (merging fallback patterns only when `getAll()` fails), and release Save/Clear busy state and restore focus to `#settings-toggle` immediately when `#settings-panel` collapses before the live `GET /status` probe runs.

## Checks & Results
- `node --check browser-badge/shared.js && node --check browser-badge/popup.js` — PASS (exit 0)
- `bash scripts/check.sh` — PASS (exit 0):
  - `ruff check`: `All checks passed!`
  - `ruff format --check`: `20 files already formatted`
  - `mypy`: `Success: no issues found in 20 source files`
  - `pytest`: `89 passed in 6.99s` (`14 passed` in `tests/test_browser_badge.py`)
  - `sensitive-data leak scan`: `Sensitive-data leak scan passed.`

## Review
- **Round 1 (`REJECT`):** Caught 1 `major` (`Save` held `configMutationBusy` and delayed `settingsToggle.focus()` across the 5s `GET /status` network probe) and 1 `minor` (`revokeHostPermissions` unconditionally merged `fallbackPatterns` even when `chrome.permissions.getAll()` succeeded).
- **Round 2 (`ACCEPT`):** Verified both fixes and dedicated regression tests with `0` blockers, `0` majors, `0` minors.

## Follow-ups
- Optional pre-existing polish noted during review: `browser-badge/popup.js` `onStateChange` clears `#status-message` when returning to `idle` from `confirming`/`error`, but not from `stopped` (e.g., clicking `Refresh` after daemon restart).
- Proceed to the `Milestone Gate: Live re-verification on apex-mini & apex-air (post-hardening)`.
