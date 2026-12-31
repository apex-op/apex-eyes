# UNIT-16: Tighten project card for clarity and portfolio impact

## Goal
Refine `docs/PROJECT_CARD.md` so it stays lean and scannable for both engineers and non-technical readers, while clearly highlighting the one-way browser kill-switch widget, layered OS/Tailscale/OAuth security model, and two-sided agent skill workflow.

## Plan
1. Tighten copy across all 7 `aa-project-card` sections in `docs/PROJECT_CARD.md` without expanding line count or introducing marketing hype.
2. Call out the strictly one-way browser toolbar status/kill-switch widget, OS-enforced containment + ephemeral Tailscale Funnel + token isolation, and embedded MCP guidance paired with browser-LLM and local-agent companion skills.
3. Verify prose-only diff, paste-safety, `aa-factory check --local`, and `bash scripts/check.sh`, then commit cleanly with synced `aa/` state.

## Changes
- Refined `docs/PROJECT_CARD.md` (`1 file changed, 23 insertions(+), 23 deletions(-)`; 59 lines): tightened opening pitch, problem framing, and engineering bullets; explicitly highlighted the one-way browser kill-switch widget (can check status and cut access, never turn sessions on or mount repos), OS-enforced `systemd`/Tailscale/OAuth token isolation, and the two-sided browser-LLM + local-agent companion skill workflow (`src/apex_eyes/mcp_server.py`).
- Updated `aa/SESSION.md` and appended `aa/LEDGER.md`.

## Decisions
- None.

## Checks & Results
- `bash scripts/check.sh`: exit 0 (`ruff check`, `ruff format --check` across 20 files, strict `mypy` across 20 files, `pytest` 102/102 passed, sensitive-data leak scan passed).
- Paste-safety & path check: all 14 cited relative repo paths verified on disk; zero PII, local paths, remotes, `file://` links, or `aa/` references.

## Review
- Fast path (`docs/` only, no reviewer): diff verified to touch only `docs/PROJECT_CARD.md` prior to `aa/` closeout files.

## Follow-ups
- None.
