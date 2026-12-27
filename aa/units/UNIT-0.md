# UNIT-0: Bootstrap `AGENTS.md`, `SPEC.md`, & `aa/` state

## Goal
Initialize the standalone Tier-3 `apex-eyes` repository on `main`, lock the Operator-approved V1 `SPEC.md` (keeping unproven host/client contracts explicitly `TBD`), scaffold `AGENTS.md`, starter `README.md`, `.gitignore`, and `aa/` loop state, and queue the pre-`UNIT-1` `Fast Lab` verification spike. Zero product code or package installs.

## Plan
1. Initialize git on `main`.
2. Scaffold `.gitignore`, `AGENTS.md` (with `## Operator Build / Run / Release` placeholders), `SPEC.md`, minimal `README.md`, `aa/SESSION.md`, `aa/DECISIONS.md`, and `aa/LEDGER.md` via `aa.worker`.
3. Run Parent structural, fence, and sensitive-data leak checks and complete fresh-context `aa.reviewer` audit.
4. Record `aa/units/UNIT-0.md`, append `aa/LEDGER.md`, and commit locally.

## Changes
- `.gitignore` (36 lines) — Python/`uv`/pytest/ruff/mypy/OS ignores plus `.venv/`, `.env*`, `*.sqlite3*`, `*.db`.
- `AGENTS.md` (39 lines) — `<state-dir>` (`aa/`), Hard Invariants, `bash scripts/check.sh` (`TBD`), `NEED_DECISION` triggers, and `## Operator Build / Run / Release`.
- `README.md` (5 lines) — Minimal starter pitch and `SPEC.md` pointer.
- `SPEC.md` (162 lines) — Complete 7-section behavior-first V1 spec with Hard Invariants, Provisional Technical Defaults, Hardware & Runtime Fit, Verification Expectations, verified `apex-mini` baseline, and 4 `TBD` contracts.
- `aa/SESSION.md` (20 lines) — Active queue (`Fast Lab` -> `UNIT-1`..`UNIT-4` -> `Milestone Gate`) and 5 Carry-Forward bullets.
- `aa/DECISIONS.md` (25 lines) — Five settled `2026-12-27` onboarding decisions.
- `aa/LEDGER.md` (5 lines) — Initialized ledger with `UNIT-0` entry.
- `aa/units/UNIT-0.md` — This unit record.

## Decisions
- Primary client `gemini.google.com` with procedural, vendor-neutral static multi-client OAuth 2.1 profiles (DCR `/oauth/register` returns `404`; external CIMD disabled) so `claude.ai`, `chatgpt.com`, and future MCP clients drop in via CLI config.
- Include unpacked vanilla-JS Brave MV3 `browser-badge/` + two-click global kill switch (`POST /shutdown` with dedicated `kill-only` token in `chrome.storage.local`) in V1.
- Provisional established-stable stack defaults: Python `>= 3.13` (Debian 13 system `3.13.5` for `/opt/apex-eyes/.venv` under `ProtectHome=tmpfs`) and `mcp >= 2.4,<3`.
- Keep `/home/apexdev` mode `700`; use root-managed `systemd` `BindReadOnlyPaths` + supplementary group `apexdev`.
- Companion `DESIGN.md` not needed.

## Checks & Results
- Pre-review & final Parent gate (`git status --short -uall`, `wc -l`, UTF-8/LF, and `rg` leak/fence scan for IPv4, MACs, `.ts.net`, `/Users/...`, triple-backtick fences): **PASS** (`exit 0`; only `127.0.0.1:8788` loopback matched; zero real IPs, MACs, tailnet domains, usernames, secrets, or nested fences).
- Repo check gate (`scripts/check.sh`): `TBD` (to be created in `UNIT-1`).

## Review
- Verdict: **`ACCEPT`** (round 1, fresh-context `aa.reviewer`).
- Findings: 1 `minor` (parenthetical `RULES.md §5` cross-repo reference in `SPEC.md` and `aa/DECISIONS.md`) — resolved during closeout wording polish and re-checked.

## Follow-Ups
- Run the queued `Fast Lab` spike before `UNIT-1` to settle the 4 `TBD` host/client contracts (including linked git worktree `.git` visibility in the `systemd-run` `@dev` bind-mount check).
