# SESSION — apex-eyes

## Status
Completed public GitHub readiness Fast Lab (verified zero secrets/PII across all 31 commits and `v1.0.0`, chose direct public flip under MIT License, and queued `UNIT-19` ahead of a `v1.1.0` `gorelease`).

## Next
- UNIT-19: Public GitHub readiness polish (MIT license, employer-ready README, metadata, & spotless AGENTS.md) [ALLOW: AGENTS.md]
  - Add root `LICENSE` (MIT) and public package metadata (`license = "MIT"`, `keywords`, `classifiers`, `[project.urls]`) in `pyproject.toml`.
  - Rewrite `README.md` for senior-engineer and hiring-manager landing quality: lead with provider-agnostic, ephemeral, OS-jailed, strictly read-only MCP + global one-way kill-switch positioning; add a vertical portrait (`flowchart TD`) Mermaid architecture and trust-boundary diagram; add a 5-tool capability table covering cross-branch `ref` inspection and bounded BFS hardening; highlight threat model and quick local verification (`bash scripts/check.sh`); frame `apex-mini`/`apex-air` as the reference Linux + macOS deployment layout (noting `--dev-root`/`APEX_EYES_DEV_ROOT` and `APEX_EYES_ADMIN_HOST`); replace `apex-fwd 8788` with standard `ssh -L 8788:127.0.0.1:8788 <host>` and remove unexplained `Core Bus` / `Touch ID` shorthand while keeping authoritative install, upgrade, and troubleshooting commands intact.
  - Add an `` `[Unreleased]` `` section to `CHANGELOG.md` summarizing post-`v1.0.0` `ref` inspection, `list_workspace` hardening, and Brave popup UX polish; keep `docs/PROJECT_CARD.md` aligned if any wording drifts.
  - Remove private local sibling-repo paths (`~/dev/agy-config/skills/apex-pipeline/SKILL.md`, `/home/apexdev/dev/apex-agentic-pipeline/LIVE-SETUP.md`, and `apex-pipeline` pointer text) from `AGENTS.md` while preserving all invariants, check-gate, and runbook sections.

## Carry-Forward
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional future unit: add read-only `ref` support to `search_code` (e.g., via `git grep`) if needed.
- Operator follow-up on apex-air: `rsync` `browser-badge/` to `~/.config/apex-eyes/browser-badge` and load that local copy in `brave://extensions` so it persists across Mac restarts.
- Release follow-up: after `UNIT-19` closes, cut `v1.1.0` via `gorelease` in a fresh thread (lockstep version bump + `CHANGELOG.md` + `PROJECT_CARD.md` + tag) before flipping `apex-op/apex-eyes` public.
