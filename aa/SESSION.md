# SESSION — apex-eyes

## Status
Completed post-hardening Milestone Gate (`Live re-verification on apex-mini & apex-air (post-hardening)` -> **Go**): installed root-owned `/usr/local/bin/uv` on `apex-mini`, re-deployed via hardened `deploy/install.sh`, and verified live service, Brave MV3 widget, and Gemini MCP session following `UNIT-8`..`UNIT-11` (`bash scripts/check.sh` 89/89 passing at `UNIT-11`).

## Next
Queue complete

## Carry-Forward
- Update `AGENTS.md` (`## Operator Build / Run / Release`) install command from `--uv-bin /home/apexdev/.local/bin/uv` to `--uv-bin /usr/local/bin/uv` to match `UNIT-10`'s hardened installer (can be handled via `gorelease` or a small reviewed unit).
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional pre-existing popup polish: `browser-badge/popup.js` `onStateChange` clears `#status-message` on `confirming`/`error` -> `idle`, but not `stopped` -> `idle` (clicking Refresh after daemon restart leaves the prior stopped message visible).
