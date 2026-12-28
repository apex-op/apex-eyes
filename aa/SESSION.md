# SESSION — apex-eyes

Status: Last completed UNIT-7 (Implemented UNIT-7: redesigned browser-badge/ into a zero-injection toolbar-first Brave Manifest V3 widget styled with Apex Slate dark-first tokens and 4 generated glowing greenish-blue eye PNG icons (16/32/48/128px); removed content.js, adapters.js, and manifest content_scripts; streamlined shared.js (Kill Switch -> Confirm Kill? 3s/Esc) and service_worker.js (extension-page-only sender gate + on-demand GET /status handler); implemented 1-click Save persisting credentials before chrome.permissions.request(...), auto-collapsed Settings once configured+permitted, and live ON/OFF + mounted repo chip rendering in popup.html/popup.js; rewrote README.md with placeholder-only First-Time Setup, Daily Workflow, Google-account migration, local dev, upgrade, and clean uninstall guides; and updated tests/test_browser_badge.py. Verified with bash scripts/check.sh (ruff check, ruff format --check, mypy, 52/52 pytest passed, sensitive-data leak scan passed).)

## Status
- Current phase: `UNIT-5` completed (`review ACCEPT`): `SPEC.md` and `AGENTS.md` are aligned with `DEC-011` and `DEC-012` (toolbar-first Brave widget, `kill-only` `GET /status`, 1-command onboarding helpers, one-time `:443` prerequisites, and verified install/dev runbook).
- Next action: Run `UNIT-6` and `UNIT-7` (pure code, tests, assets, and `README.md` — zero edits to `SPEC.md` or `AGENTS.md`).

## Next
1. `Milestone Gate: Live re-verification & full security audit (goaudit)` (Go / Pivot / Stop)

## Carry-Forward
- `UNIT-7` (`browser-badge/`, tests, & `README.md` only — do NOT edit `SPEC.md` or `AGENTS.md`): remove third-party chat `content_scripts` and legacy in-page DOM injection (`DEC-011`); persist `origin` + `kill_token` to `chrome.storage.local` BEFORE `chrome.permissions.request(...)` in `browser-badge/popup.js` for 1-click Save; collapse Origin/Token behind a Settings toggle once configured; query `GET /status` on popup open (zero background polling) to render live ON/OFF + mounted slugs; rename button to `Kill Switch` -> `Confirm Kill?` (3s/`Esc`); generate Apex Slate glowing greenish-blue eye PNG icons (`browser-badge/icons/` wired into `manifest.json`) and align popup styling with `aa-design`'s `apex-slate` theme card.
- `UNIT-7` (`README.md`): rewrite First-Time Setup, Daily Workflow, and Google-account migration (`client revoke` + re-pair) guide covering one-time `ufw` + Tailscale ACL `:443` rules, absolute-path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin ...`, `APEX_EYES_DB_PATH` local dev command, 1-command setup helpers, and `apex-air` `zsh` shortcuts.
- Post-`UNIT-7` Milestone Gate: re-deploy on `apex-mini` + reload unpacked widget on `apex-air` to verify live, then run a full whole-repo security and hardening audit (`goaudit` in a fresh thread) before treating V1 as production-ready.
- Optional operator follow-up: copy self-hosted syne-latin-700-normal.woff2 and OFL.txt from aa-design/themes/apex-slate/assets/fonts/ into browser-badge/ if Syne-Bold rendering is desired for the APEX-EYES popup wordmark.
- Post-UNIT-7 Milestone Gate: re-deploy apex-eyes on apex-mini via absolute-path sudo deploy/install.sh, reload unpacked browser-badge/ in Brave on apex-air to verify live 1-click Save + GET /status + Kill Switch, and run whole-repo goaudit before production use.
