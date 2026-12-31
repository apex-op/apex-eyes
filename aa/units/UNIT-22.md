# UNIT-22: Harden Brave widget error honesty, permissions, A11y, and public-repo checks

## Goal
- UNIT-22: Harden Brave widget error honesty, permissions, A11y, and public-repo checks [ALLOW: scripts/check.sh]
  - Add `INTERNAL_ERROR` and `TIMEOUT_ERROR` to `KILL_ERROR_CODES` in `browser-badge/shared.js`, emit them for `chrome.runtime.lastError`, unexpected `service_worker.js` handler/storage errors, and 5s `AbortError` timeouts (`browser-badge/service_worker.js`, `browser-badge/popup.js`), and render honest `Error` / `Timed out` states instead of false-safe `OFF` while keeping fast connection failures (`NETWORK_ERROR`) and `502`/`504` mapped to `OFF` (P1).
  - Reconcile orphaned host permissions against `status.permissionPattern` on `refreshStatus()` and/or `chrome.permissions.onAdded` in `browser-badge/service_worker.js`, and check `revokeHostPermissions()` return value so `Clear` reports partial cleanup honestly when revocation fails (P2).
  - Keep `#status-message` (`role="status" aria-live="polite"`) mounted in the accessibility tree in `browser-badge/popup.html` and `browser-badge/popup.js` (collapsing empty height via CSS instead of `hidden`/`display: none`), restore focus to `#settings-toggle` when `#grant-host-btn` hides, and focus `#origin-input` after `Clear` (P2).
  - Fix `README.md` Quick Local Verification to use `uv sync --frozen` (noting `--offline --python /usr/bin/python3` for offline Debian 13 hosts), use `uv run --offline --frozen python` (or `python3`) in `scripts/check.sh`, and broaden `scripts/check.sh` leak-scan patterns for hyphenated `sk-*` keys (`[A-Za-z0-9_-]{20,}`), PGP `PRIVATE KEY BLOCK` headers, and Tailscale IPv6 ULAs (`fd7a:115c:a1e0:`) (P2).
  - Add/update offline regression tests in `tests/test_browser_badge.py` (and leak-scan coverage if applicable) and pass `bash scripts/check.sh`.

## Plan
### Goal & Non-Goals
- **Goal:** Harden `browser-badge/` error honesty (`INTERNAL_ERROR` / `TIMEOUT_ERROR` vs. `OFF`), orphaned host-permission reconciliation + honest `Clear` partial-cleanup reporting, popup accessibility (always-mounted `#status-message` live region, `#grant-host-btn` and `Clear` focus management), and public-repo onboarding/check portability (`README.md`, `scripts/check.sh` Python invocation and leak-scan patterns).
- **Non-Goals:** No MCP server/OAuth/CLI runtime changes, no `SPEC.md`/`AGENTS.md` edits, no new dependencies or background polling.

### Ordered Steps
1. **Error codes & kill-switch error mapping (`browser-badge/shared.js`)**
   - Add `TIMEOUT_ERROR` and `INTERNAL_ERROR` to `KILL_ERROR_CODES` (`shared.js:28-35`).
   - Map `TIMEOUT_ERROR` -> `Timed out` and `INTERNAL_ERROR` -> `Error` in `mapKillFailureStatus` (`shared.js:130-169`).
   - In `createKillSwitchController.handleClick` (`shared.js:269-277`), emit `KILL_ERROR_CODES.INTERNAL_ERROR` when `sendKill()` throws instead of `NETWORK_ERROR`.
2. **Service worker error honesty & orphan permission reconciliation (`browser-badge/service_worker.js`)**
   - Wrap `storage.get` (and `permissions.contains` failures) in `resolveAuthorizedConfig` (`:28-64`) and `handleGetStatus` (`:66-90`) to return `INTERNAL_ERROR` instead of throwing.
   - Emit `TIMEOUT_ERROR` on `AbortError` in `handleLiveStatusRequest` (`:176-182`) and `handleKillRequest` (`:262-268`), keeping fast fetch failures as `NETWORK_ERROR`.
   - Switch the three `chrome.runtime.onMessage` `.catch` handlers (`:317-363`) from `NETWORK_ERROR` to `INTERNAL_ERROR`.
   - Add and export `reconcileOrphanHostPermissions({ storage, permissions })` to remove granted origins other than the active `validateOrigin(stored[ORIGIN]).permissionPattern`, and register it on `chrome.permissions.onAdded` (reactive only; zero polling).
3. **Popup error rendering, permission cleanup honesty, and A11y (`browser-badge/popup.html`, `browser-badge/popup.js`)**
   - `popup.js`: Emit `INTERNAL_ERROR` for `chrome.runtime.lastError`, empty responses (`sendMessage`, `:172-186`), and `sendMessage` exceptions (`refreshLiveStatus`, `:234-243`); render `TIMEOUT_ERROR` as `Timed out` (`data-state="error"`) and `INTERNAL_ERROR` as `Error` (`data-state="error"`), preserving `NETWORK_ERROR` and HTTP `502`/`504` -> `OFF`.
   - `popup.js`: Update `revokeHostPermissions` (`:76-130`) to inspect `chrome.permissions.remove` boolean return values and return `{ ok, removed, failed }` (falling back per-origin when batch removal returns `false` or throws on multiple origins). Reconcile orphans against `status.permissionPattern || null` in `refreshStatus` (gated by `reconcilePermissions = true`, disabled only when called right after `Clear`). Have `clearBtn` (`:579-620`) inspect `revokeResult.ok` to report partial cleanup (`data-tone="error"`) when revocation fails, and call `originInput.focus()` after `Clear`.
   - `popup.html` & `popup.js`: Remove `hidden` from `#status-message` (`popup.html:489`) and `statusMessage.hidden = ...` in `setMessage` (`popup.js:39`); replace `.kill-footer` `gap: 8px` + `.message[hidden], .message:empty { display: none; }` with `.message { margin: 8px 0 0; }` and `.message:empty { margin: 0; height: 0; overflow: hidden; }` so the `role="status" aria-live="polite"` node stays mounted with zero empty height.
   - `popup.js`: Restore focus to `#settings-toggle` when `#grant-host-btn` hides (`setGrantHostVisible` when `document.activeElement === grantHostBtn`, and in `refreshStatus` when `grantWasVisible && focusToggleOnCollapse`, avoiding double-focus).
4. **Public-repo verification docs & leak-scan hardening (`README.md`, `scripts/check.sh`)**
   - `README.md:78-94`: Change Quick Local Verification from `uv sync --offline --python /usr/bin/python3` to `uv sync --frozen`, noting `--offline --python /usr/bin/python3` for offline Debian 13 hosts.
   - `scripts/check.sh`: Wrap the leak scan in a sourceable `run_leak_scan()` (guarded by `BASH_SOURCE[0] == $0`) using `uv run --offline --frozen python` by default (with optional python-bin override for tests); broaden `TOKEN_RE` `sk-` to `[A-Za-z0-9_-]{20,}`, `PEM_KEY_RE` to `PRIVATE KEY(?: BLOCK)?`, and add `TS_IPV6_RE` for `"fd7a:" + "115c:" + "a1e0:" + r"[0-9a-fA-F:]+"` (case-insensitive; avoids false positive on the bare prefix note in `aa/SESSION.md`).

### Spec-Derived Tests
- `tests/test_browser_badge.py`: Update static HTML/CSS and harness checks (`document.activeElement` tracking; `#status-message` mounted without `hidden`/`display: none`). Add/update Node tests for `TIMEOUT_ERROR` / `INTERNAL_ERROR` across `shared.js`, `service_worker.js`, and `popup.js` (including `chrome.runtime.lastError`, storage errors, and 5s `AbortError` vs. `NETWORK_ERROR`/`502`/`504` -> `OFF`); `reconcileOrphanHostPermissions` + `chrome.permissions.onAdded` + `refreshStatus` orphan cleanup; `Clear` partial-cleanup error reporting when `permissions.remove` returns `false`/throws; and focus restoration on `#grant-host-btn` hide and `#origin-input` after `Clear`.
- `tests/test_cli_and_deploy.py`: Add offline test invoking `run_leak_scan` from `scripts/check.sh` on a temp git repo verifying detection of synthetic hyphenated `sk-*`, PGP `PRIVATE KEY BLOCK`, and Tailscale IPv6 ULA literals (assembled programmatically) while passing clean files.

### Risks / Follow-Ups
- Keep leak-scan patterns and test fixtures string-split so neither `scripts/check.sh` nor tests self-trigger the scan, and keep `TS_IPV6_RE` requiring `[0-9a-fA-F:]+` after `a1e0:` so `aa/SESSION.md`'s bare prefix text passes.
- Optional non-blocking follow-up: `popup.js` and `service_worker.js` share similar orphan-revocation loops; keep both small and direct now, or unify into `shared.js` only if a third caller appears.

## Changes
- README.md
- browser-badge/popup.html
- browser-badge/popup.js
- browser-badge/service_worker.js
- browser-badge/shared.js
- scripts/check.sh
- tests/test_browser_badge.py
- tests/test_cli_and_deploy.py

## Decisions
- DEC-055: Returned INTERNAL_ERROR (instead of silently falling back to false) when chrome.storage.local.get or chrome.permissions.contains rejects inside service_worker.js, and kept reconcileOrphanHostPermissions fail-safe (zero revocations) if storage.get fails.
- DEC-056: Replaced #status-message hidden/display:none with CSS empty-height collapsing (.message:empty { margin: 0; height: 0; overflow: hidden; }) and removed .kill-footer gap so the aria-live polite status region remains mounted in the accessibility tree with zero empty vertical dead space.
- DEC-057: Wrapped scripts/check.sh leak scanning in a sourceable run_leak_scan() using uv run --offline --frozen python by default (with optional python-command override for offline tests) and matched Tailscale IPv6 ULAs with a required suffix after a1e0: so documentation notes mentioning the bare prefix do not false-positive.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT: UNIT-22 meets all queued requirements and repo invariants cleanly across the 8 planned files (with scripts/check.sh explicitly allowlisted). Error honesty is properly wired end-to-end (TIMEOUT_ERROR and INTERNAL_ERROR in shared.js, service_worker.js, and popup.js for 5s AbortError timeouts, chrome.runtime.lastError, empty responses, and storage/permission/handler failures while preserving NETWORK_ERROR and HTTP 502/504 -> OFF). Orphaned host permissions are reconciled reactively on chrome.permissions.onAdded (fail-safe on storage errors, zero polling/network calls) and popup refreshStatus(), and revokeHostPermissions() inspects boolean return values with multi-origin per-item fallback so Clear reports partial cleanup honestly. Popup A11y keeps #status-message mounted in the accessibility tree with CSS empty-height collapsing, restores focus to #settings-toggle without double-focusing when #grant-host-btn hides, and focuses #origin-input after Clear. README.md uses uv sync --frozen with the offline Debian 13 note, and scripts/check.sh uses uv run --offline --frozen python in a sourceable run_leak_scan() with broadened hyphenated sk-*, PGP PRIVATE KEY BLOCK, and Tailscale IPv6 ULA detection verified by new offline tests. Canonical check gate passed (116/116 pytest).

## Follow-ups
- Optional future cleanup: unify the similar orphan host-permission revocation loops in browser-badge/popup.js and browser-badge/service_worker.js into browser-badge/shared.js only if a third caller is added.
