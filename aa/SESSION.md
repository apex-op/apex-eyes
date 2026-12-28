# SESSION — apex-eyes

Status: Last completed UNIT-4 (Remediated all Attempt 1 review findings for UNIT-4 (browser-badge MV3 extension) and expanded offline regression tests: (1) fixed MV3 MessageSender validation in browser-badge/service_worker.js so content scripts without sender.tab.url and options_ui pages with sender.tab populated are properly authorized/scoped; (2) fixed browser-badge/adapters.js pairActionButtons to skip companions already contained in an existing row and prune nested descendant rows so multi-companion tooltip-wrapped adapters like chatgpt produce one row per turn; (3) factored browser-badge/content.js scanning into createPageBadgeController with clean pill reconciliation across live-stamp arrivals, multi-turn threadStore fallback (preserving active 3s confirmations on latestRow), stale non-fallback pill cleanup, and deduplicated threadStore writes; (4) cleared stale confirmation text in browser-badge/popup.js when the 3-second confirmation timer expires; and (5) added regression tests for all four areas in tests/test_browser_badge.py. Verified with bash scripts/check.sh (ruff check, ruff format --check, mypy, 55/55 pytest, and sensitive-data leak scan all passed).)

## Status
- Current phase: `UNIT-1` completed (`review ACCEPT (round 2)`): Python `>= 3.13` package scaffold, `scripts/check.sh`, SQLite static OAuth 2.1 + PKCE `S256`, hardened loopback ASGI middleware, `POST /shutdown`, and `mcp 2.4.1` Streamable HTTP `/mcp` stub are live and verified.
- Next action: Propose and run `UNIT-2` (5 read-only MCP tools, secret blocking/redaction, concurrency-safe git/file reads, & adversarial tests).

## Next
1. `Milestone Gate: End-to-end live verification on apex-mini & apex-air` (Go / Pivot / Stop)

## Carry-Forward
- `UNIT-3`: keep all `/usr/local/sbin/apex-eyes` CLI subcommands (`client`, `pair`, `kill-token`, `on`/`drop`/`off`/`status`) over `OAuthStore`; tolerate already-removed `:443` handler in `apex-eyes-funnel.service` `ExecStopPost` (`aa/DECISIONS.md` #7).
- `UNIT-4` & Milestone Gate: anchor Gemini badge to shared parent row of `button[data-testid="response-copy-button"]` / `response-regenerate-button` (`aa/DECISIONS.md` #9); verify live Brave OAuth redirect, `>1h` non-rotating refresh tokens, and 5s idempotent auth-code retries at Milestone Gate.
- oauth.py MultiPartException -> 400 handling and extra env/header assertions from UNIT-1 review remain deferred to UNIT-3.
- Update protected AGENTS.md ('Release / install steps') once UNIT-4 (browser-badge/) completes so both apex-mini deploy/CLI steps and apex-air unpacked extension install steps are documented together.
- Update protected AGENTS.md ('Release / install steps') once UNIT-4 is accepted so both apex-mini deploy/CLI steps and apex-air unpacked extension install steps are documented together.
