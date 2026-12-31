# UNIT-18: Highlight provider-agnostic design in project card

## Goal
Update `docs/PROJECT_CARD.md` to explicitly highlight that both the MCP server and global browser kill-switch widget are provider-agnostic (zero vendor lock-in or hardcoded provider logic, multi-client OAuth 2.1 credentials with independent revocation for Gemini, Claude, ChatGPT, or any standard MCP client) while keeping the card lean (~59 lines) and paste-safe.

## Plan
1. Verify multi-client OAuth 2.1, vendor-neutral registry, and zero-injection MV3 widget claims against `SPEC.md`, `pyproject.toml`, and `browser-badge/manifest.json`.
2. Update `docs/PROJECT_CARD.md` across the opening pitch, `## Snapshot`, `## What It Does`, `## Architecture & Proof Artifacts`, and `## Best Ways to Demo It` while holding line count at 59 lines and preserving paste-safety.
3. Verify prose-only diff, cited repo paths, `bash scripts/check.sh`, and `aa-factory check --local`, then commit with synced `aa/` state.

## Changes
- Updated `docs/PROJECT_CARD.md` (`1 file changed, 8 insertions(+), 8 deletions(-)`; 59 lines): framed the server and global one-way kill-switch widget as provider-agnostic in the opening pitch, `## What It Does`, `## Architecture & Proof Artifacts`, and `## Best Ways to Demo It`; explicitly called out zero vendor lock-in/hardcoded provider logic and isolated multi-client OAuth 2.1 credentials with independent per-client revocation for Gemini, Claude, ChatGPT, or any standard MCP client; and noted post-release widget UX polish in `## Snapshot`.
- Updated `aa/SESSION.md` and appended `aa/LEDGER.md`.

## Decisions
- None.

## Checks & Results
- `bash scripts/check.sh`: exit 0 (`ruff check`, `ruff format --check` across 20 files, strict `mypy` across 20 files, `pytest` 103/103 passed, sensitive-data leak scan passed).
- Paste-safety & path check: all 14 cited relative repo paths verified on disk; zero PII, local paths, remotes, `file://` links, or `aa/` references.

## Review
- Fast path (`docs/` only, no reviewer): diff verified to touch only `docs/PROJECT_CARD.md` prior to `aa/` closeout files.

## Follow-ups
- None.
