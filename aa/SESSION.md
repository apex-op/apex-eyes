# SESSION — apex-eyes

Status: Last completed UNIT-3 (Implemented UNIT-3: OAuthStore CLI helpers (add_redirect_uri, list_tokens, revoke_token_by_prefix, revoke_all_tokens), the /usr/local/sbin/apex-eyes admin lifecycle and OAuth registry CLI (src/apex_eyes/cli.py + pyproject.toml script entry) with strict host/worktree mount validation, atomic transient /run mounts.conf management, and root-to-apexeyes privilege dropping for DB subcommands; hardened systemd jail templates (deploy/systemd/apex-eyes.service, apex-eyes-funnel.service), deploy/apex-eyes.env.example, root-only deploy/install.sh and deploy/uninstall.sh, and apex-air zsh wrappers (deploy/apex-air/apex-eyes.zsh); UNIT-1 carry-forward multipart 400 handling and HTTP header/env tests; README.md deployment docs; and comprehensive offline tests in tests/test_cli_and_deploy.py. Verified via bash scripts/check.sh (ruff check, ruff format --check, strict mypy across 19 files, 41/41 pytest passing, sensitive-data leak scan passing) and uv run --offline --frozen apex-eyes --help.)

## Status
- Current phase: `UNIT-1` completed (`review ACCEPT (round 2)`): Python `>= 3.13` package scaffold, `scripts/check.sh`, SQLite static OAuth 2.1 + PKCE `S256`, hardened loopback ASGI middleware, `POST /shutdown`, and `mcp 2.4.1` Streamable HTTP `/mcp` stub are live and verified.
- Next action: Propose and run `UNIT-2` (5 read-only MCP tools, secret blocking/redaction, concurrency-safe git/file reads, & adversarial tests).

## Next
1. `UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch`
2. `Milestone Gate: End-to-end live verification on apex-mini & apex-air` (Go / Pivot / Stop)

## Carry-Forward
- Optional non-blocking `app.py`/`oauth.py` hardening from `UNIT-1` review: consider exempting `POST /shutdown` from the shared concurrency cap and catching `MultiPartException` -> `400` in a future unit.
- `UNIT-3`: keep all `/usr/local/sbin/apex-eyes` CLI subcommands (`client`, `pair`, `kill-token`, `on`/`drop`/`off`/`status`) over `OAuthStore`; tolerate already-removed `:443` handler in `apex-eyes-funnel.service` `ExecStopPost` (`aa/DECISIONS.md` #7).
- `UNIT-4` & Milestone Gate: anchor Gemini badge to shared parent row of `button[data-testid="response-copy-button"]` / `response-regenerate-button` (`aa/DECISIONS.md` #9); verify live Brave OAuth redirect, `>1h` non-rotating refresh tokens, and 5s idempotent auth-code retries at Milestone Gate.
- oauth.py MultiPartException -> 400 handling and extra env/header assertions from UNIT-1 review remain deferred to UNIT-3.
- Update protected AGENTS.md ('Release / install steps') once UNIT-4 (browser-badge/) completes so both apex-mini deploy/CLI steps and apex-air unpacked extension install steps are documented together.
