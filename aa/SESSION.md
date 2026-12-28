# SESSION — apex-eyes

## Status
- Current phase: `UNIT-1` through `UNIT-4` completed; live Milestone Gate on `apex-mini` & `apex-air` verified core daemon, Funnel, Gemini static OAuth 2.1 + PKCE, live read-only tools + secret blocking, and Brave two-click kill switch, and recorded **Pivot** to tighten reliability, UX, setup docs, and security audit coverage.
- Next action: Propose and run `UNIT-5` (daemon `/status`, 1-command setup CLI, `install.sh` fix, & `SPEC.md` update).

## Next
1. `UNIT-5: Daemon /status endpoint, 1-command setup CLI, & install.sh fix`
2. `UNIT-6: Toolbar-first Brave widget redesign, Apex Slate eye icon, & airtight setup docs`
3. `Milestone Gate: Live re-verification & full security audit (goaudit)` (Go / Pivot / Stop)

## Carry-Forward
- `UNIT-5`: fix `deploy/install.sh` runtime bash syntax error (`<<'PY' || true` inside `$(...)`) and add execution test of the Tailscale auto-detect branch; keep `GET /status` strictly authenticated with `kill-only` tokens (rejecting MCP access tokens, returning only active/mounted-repo metadata, zero file contents); update `SPEC.md` for `DEC-011` and `DEC-012`.
- `UNIT-6`: persist `origin` + `kill_token` to `chrome.storage.local` before `chrome.permissions.request` in `browser-badge/popup.js` so Brave's permission dialog closing the popup never discards inputs; remove third-party chat `content_scripts` injection (`DEC-011`), show on-demand live ON/OFF + mounted repos + `Kill Switch` -> `Confirm Kill?` with collapsed settings once configured, and add glowing teal/emerald eye toolbar icons (`browser-badge/icons/` wired into `manifest.json`) + popup styling derived from `aa-design`'s `apex-slate` theme card.
- `UNIT-6` docs: rewrite `README.md` and populate `AGENTS.md` `Release / install steps` with one-time `ufw` + Tailscale ACL `:443` prerequisites, absolute-path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin ...`, `APEX_EYES_DB_PATH` on the local dev-run command, `apex-air` `zsh` shortcuts, and Google-account migration steps (`client revoke` + re-pair).
- Post-`UNIT-6` security gate: run a full whole-repo security and hardening audit (`goaudit` in a fresh thread) alongside live re-verification before treating V1 as production-ready.
