# LEDGER — apex-eyes

- UNIT-0 · 2026-12-27 · bootstrap AGENTS.md, SPEC.md, starter README, & aa/ state · review ACCEPT
- STATE · 2026-12-28 · complete Fast Lab live host & browser gate verification (all 4 checks passed)
- UNIT-1 · 2026-12-28 · core package scaffold, scripts/check.sh, static OAuth 2.1 + PKCE, & hardened Streamable HTTP MCP stub · review ACCEPT (round 2)
- STATE · 2026-12-28 · remove plain-text LEDGER.md preamble line for aa-factory compatibility
- UNIT-2 · 2026-12-28 · Remediated all Attempt 1 review findings for UNIT-2 and verified full check gate pass (31/31 pytest tests, ruff, ruff format, mypy, sensitive-data leak scan): fixed read_file unbounded newline-free buffering via bounded streaming, broadened uniform blocklist to .env* (.envrc/.env_local/.env-prod), handled truncated git_status/git log stdout safely by dropping incomplete trailing lines before filtering, pinned canonical --src-prefix=a/ --dst-prefix=b/ on git_diff, and added regression tests for all findings plus deleting host_area in the linked worktree test. · review ACCEPT (round 2)
