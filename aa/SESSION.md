# SESSION — apex-eyes

## Status
Last completed UNIT-11 (`Brave MV3 widget races, host permissions, & accessibility`: replaced `liveCheckInFlight` with monotonic `statusRequestSeq` in `browser-badge/popup.js` and added `runId` guard around `sendKill()` in `browser-badge/shared.js`; added `chrome.permissions.getAll()` orphaned host-permission revocation on Save/Clear with failure-only fallback; stopped mapping `HTTP 503` saturation to `OFF`; cleared stale `AUTH_ERROR` banners on recovery; reset kill controller on Save; released Save/Clear busy state and restored focus to `#settings-toggle` synchronously on Save collapse before the live status probe; added `Escape` `preventDefault()` during `Confirm Kill?`, `role="status" aria-live="polite" aria-atomic="true"` on `#status-chip`, initial `hidden` on `#settings-panel`, overlapping Save/Clear click guards, and `chrome.storage.local` `try/catch`; added comprehensive offline regression tests in `tests/test_browser_badge.py`. Verified with `bash scripts/check.sh` — 89/89 tests passing, review ACCEPT (round 2).)

## Next
1. `Milestone Gate: Live re-verification on apex-mini & apex-air (post-hardening)` (Go / Pivot / Stop)

## Carry-Forward
- Post-hardening Milestone Gate: update `AGENTS.md:42` from `--uv-bin /home/apexdev/.local/bin/uv` to root-owned `/usr/local/bin/uv`, re-deploy apex-eyes on apex-mini via absolute-path sudo deploy/install.sh (after one-time root-owned `/usr/local/bin/uv` install), reload unpacked browser-badge/ in Brave on apex-air, and verify live 1-click Save + GET /status + Kill Switch under an active Gemini MCP session before production use.
- Optional operator follow-up: copy self-hosted syne-latin-700-normal.woff2 and OFL.txt from aa-design/themes/apex-slate/assets/fonts/ into browser-badge/ if Syne-Bold rendering is desired for the APEX-EYES popup wordmark.
- Optional pre-existing popup polish: `browser-badge/popup.js` `onStateChange` clears `#status-message` on `confirming`/`error` -> `idle`, but not `stopped` -> `idle` (clicking Refresh after daemon restart leaves the prior stopped message visible).
