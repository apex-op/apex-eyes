# UNIT-5: Align V1 spec and repo contract for toolbar-first widget

## Goal
Update `SPEC.md` and `AGENTS.md` to reflect the live Milestone Gate Pivot decisions (`DEC-011` and `DEC-012`) so upcoming autonomous `aa-factory` units (`UNIT-6` and `UNIT-7`) can implement daemon/CLI/widget/README changes cleanly without needing protected-file overrides on `SPEC.md` or `AGENTS.md`.

## Plan
1. Update `SPEC.md` (§§1–7) to replace legacy in-page Gemini `[● <project> · Off]` DOM-injection pill / tab-title prefixing / `localStorage` thread mapping / third-party `content_scripts` with the zero-injection toolbar-first Brave MV3 popup widget (`browser-badge/icons/` Apex Slate eye icons, `aa-design` `apex-slate` popup palette, 1-click Save persisting `chrome.storage.local` before `chrome.permissions.request(...)`, collapsed Settings once configured, on-demand `GET /status` with zero background polling, and two-click `Kill Switch` -> `Confirm Kill?` 3s/`Esc` flow).
2. Document strictly read-only, `kill-only`-authenticated `GET /status` and strict token-type isolation across `/mcp`, `GET /status`, and `POST /shutdown`; retain Line-1 deterministic MCP tool stamps; document 1-command onboarding helpers and verified one-time `ufw` + Tailscale ACL `:443` prerequisites and absolute-path `sudo install.sh`.
3. Update `AGENTS.md` Invariant #3, fix the local loopback dev-run command (`APEX_EYES_DB_PATH=/tmp/apex-eyes-dev.sqlite3 ...`), and populate verified placeholder-safe `Release / install steps` while preserving `## Workflow & Check Gate` and `## Operator Build / Run / Release`.

## Changes
- `AGENTS.md`: aligned Invariant #3 with zero background polling + explicit user-triggered `GET /status` / `POST /shutdown` (`kill-only` auth), updated local loopback dev-run command with `APEX_EYES_DB_PATH`, and filled in verified `apex-mini` and `apex-air` install/deploy/uninstall steps.
- `SPEC.md`: aligned §§1–7 with `DEC-011` and `DEC-012`, moved third-party `content_scripts` DOM scraping to Out of Scope, contracted `GET /status` and strict `kill-only` vs. MCP token isolation, and updated verification expectations for `UNIT-6` and `UNIT-7`.

```text
 AGENTS.md |  8 ++++---
 SPEC.md   | 79 ++++++++++++++++++++++++++++++++++-----------------------------
 2 files changed, 48 insertions(+), 39 deletions(-)
```

## Decisions
- Kept contract edits (`SPEC.md`, `AGENTS.md`) inside an Operator-approved interactive unit so `aa-factory`'s protected-file locks remain intact for upcoming pure code/test/`README.md` units (`UNIT-6` and `UNIT-7`).

## Checks & Results
- `bash scripts/check.sh` (exit `0`):
  - `ruff check`: All checks passed
  - `ruff format --check`: 20 files already formatted
  - `mypy`: Success: no issues found in 20 source files
  - `pytest`: 55 passed in 2.94s
  - sensitive-data leak scan: Sensitive-data leak scan passed

## Review
- Verdict: `ACCEPT` (fresh `aa.reviewer`, round 1, zero findings).

## Follow-Ups
- `UNIT-6`: implement `GET /status` (`kill-only` auth, minimal metadata), 1-command onboarding helpers in `src/apex_eyes/cli.py`, and fix + test `deploy/install.sh` Tailscale `DNSName` auto-detection.
- `UNIT-7`: redesign `browser-badge/` as toolbar-first widget (zero `content_scripts`, Apex Slate glowing eye icons + popup styling, 1-click Save, collapsed Settings, live on-demand `/status`, `Kill Switch` -> `Confirm Kill?`) and rewrite `README.md` setup/daily/migration guide.
- Post-`UNIT-7` Milestone Gate: re-deploy and verify live, then run whole-repo security audit (`goaudit` in a fresh thread).
