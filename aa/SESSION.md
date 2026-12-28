# SESSION — apex-eyes

## Status
- Current phase: `UNIT-1` completed (`review ACCEPT (round 2)`): Python `>= 3.13` package scaffold, `scripts/check.sh`, SQLite static OAuth 2.1 + PKCE `S256`, hardened loopback ASGI middleware, `POST /shutdown`, and `mcp 2.4.1` Streamable HTTP `/mcp` stub are live and verified.
- Next action: Propose and run `UNIT-2` (5 read-only MCP tools, secret blocking/redaction, concurrency-safe git/file reads, & adversarial tests).

## Next
1. `UNIT-2: 5 read-only MCP tools, secret blocking/redaction, & adversarial tests`
2. `UNIT-3: Admin lifecycle CLI, systemd jail templates, & apex-air shell wrappers`
3. `UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch`
4. `Milestone Gate: End-to-end live verification on apex-mini & apex-air` (Go / Pivot / Stop)

## Carry-Forward
- Verified `apex-mini` runtime (`Python 3.13.5`, `uv 0.14.0`, `mcp 2.4.1`, `ripgrep 14.1.1`, `git 2.47.3`, `systemd 257`, `tailscale 1.106.6`; `/home/apexdev` `700`, `/home/apexdev/dev` `1775`); `uv.lock` + `.venv` run offline via `bash scripts/check.sh`.
- `UNIT-2`: hook the 5 read-only MCP tools into `src/apex_eyes/mcp_stub.py:register_tools` (rename/evolve module cleanly if appropriate) with Line-1 deterministic stamp, `O_RDONLY | O_NOFOLLOW`, uniform path blocklist + output redactor, `<2s` `mtime` drift notice, and `-c safe.directory=<mounted-repo>` + `GIT_OPTIONAL_LOCKS=0` + `/workspace-git/<slug>` linked worktree `.git` support (`aa/DECISIONS.md` #8).
- Optional non-blocking `app.py`/`oauth.py` hardening from `UNIT-1` review: consider exempting `POST /shutdown` from the shared concurrency cap and catching `MultiPartException` -> `400` in a future unit.
- `UNIT-3`: keep all `/usr/local/sbin/apex-eyes` CLI subcommands (`client`, `pair`, `kill-token`, `on`/`drop`/`off`/`status`) over `OAuthStore`; tolerate already-removed `:443` handler in `apex-eyes-funnel.service` `ExecStopPost` (`aa/DECISIONS.md` #7).
- `UNIT-4` & Milestone Gate: anchor Gemini badge to shared parent row of `button[data-testid="response-copy-button"]` / `response-regenerate-button` (`aa/DECISIONS.md` #9); verify live Brave OAuth redirect, `>1h` non-rotating refresh tokens, and 5s idempotent auth-code retries at Milestone Gate.
