# SESSION — apex-eyes

## Status
- Current phase: `UNIT-5` completed (`review ACCEPT`): `SPEC.md` and `AGENTS.md` are aligned with `DEC-011` and `DEC-012` (toolbar-first Brave widget, `kill-only` `GET /status`, 1-command onboarding helpers, one-time `:443` prerequisites, and verified install/dev runbook).
- Next action: Run `UNIT-6` and `UNIT-7` (pure code, tests, assets, and `README.md` — zero edits to `SPEC.md` or `AGENTS.md`).

## Next
1. `UNIT-6: Daemon /status endpoint, 1-command setup CLI, & install.sh fix`
2. `UNIT-7: Toolbar-first Brave widget redesign, Apex Slate eye icon, & airtight setup docs`
3. `Milestone Gate: Live re-verification & full security audit (goaudit)` (Go / Pivot / Stop)

## Carry-Forward
- `UNIT-6` (code/deploy/tests only — do NOT edit `SPEC.md` or `AGENTS.md`): fix `deploy/install.sh` runtime bash syntax error (`<<'PY' || true` inside `$(...)`) using `python3 -c` and add an execution test of the Tailscale `DNSName` auto-detect branch; implement strictly read-only `GET /status` (`kill-only` auth only, rejecting MCP access tokens, returning only active state + mounted repo slugs, `Cache-Control: no-store`, strict `Host` validation); add 1-command onboarding helper subcommand(s) in `src/apex_eyes/cli.py` printing ready-to-paste setup blocks.
- `UNIT-7` (`browser-badge/`, tests, & `README.md` only — do NOT edit `SPEC.md` or `AGENTS.md`): remove third-party chat `content_scripts` and legacy in-page DOM injection (`DEC-011`); persist `origin` + `kill_token` to `chrome.storage.local` BEFORE `chrome.permissions.request(...)` in `browser-badge/popup.js` for 1-click Save; collapse Origin/Token behind a Settings toggle once configured; query `GET /status` on popup open (zero background polling) to render live ON/OFF + mounted slugs; rename button to `Kill Switch` -> `Confirm Kill?` (3s/`Esc`); generate Apex Slate glowing greenish-blue eye PNG icons (`browser-badge/icons/` wired into `manifest.json`) and align popup styling with `aa-design`'s `apex-slate` theme card.
- `UNIT-7` (`README.md`): rewrite First-Time Setup, Daily Workflow, and Google-account migration (`client revoke` + re-pair) guide covering one-time `ufw` + Tailscale ACL `:443` rules, absolute-path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin ...`, `APEX_EYES_DB_PATH` local dev command, 1-command setup helpers, and `apex-air` `zsh` shortcuts.
- Post-`UNIT-7` Milestone Gate: re-deploy on `apex-mini` + reload unpacked widget on `apex-air` to verify live, then run a full whole-repo security and hardening audit (`goaudit` in a fresh thread) before treating V1 as production-ready.
