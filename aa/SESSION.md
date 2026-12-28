# SESSION — apex-eyes

## Status
- Current phase: `Fast Lab` live host & browser gate verification completed (all 4 checks passed; decisions recorded in `aa/DECISIONS.md` #6–#9).
- Next action: Propose and run `UNIT-1` (core Python package scaffold, `scripts/check.sh`, and OAuth 2.1 + Streamable HTTP stub).

## Next
1. `UNIT-1: Core package scaffold, check gate, & OAuth 2.1 + Streamable HTTP stub`
2. `UNIT-2: 5 read-only MCP tools, secret blocking/redaction, & adversarial tests`
3. `UNIT-3: Admin lifecycle CLI, systemd jail templates, & apex-air shell wrappers`
4. `UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch`
5. `Milestone Gate: End-to-end live verification on apex-mini & apex-air` (Go / Pivot / Stop)

## Carry-Forward
- Verified `apex-mini` baseline (`Python 3.13.5`, `uv 0.14.0`, `ripgrep 14.1.1`, `git 2.47.3`, `systemd 257`, `tailscale 1.106.6` with Funnel enabled & `No serve config`; `/home/apexdev` `700`, `/home/apexdev/dev` `1775`).
- Fast Lab cleared all 4 host/browser gates (`aa/DECISIONS.md` #6–#9); co-update `SPEC.md` `Unverified Contracts` during `UNIT-1` so spec reflects verified contracts.
- `UNIT-1` planning: verify `mcp >= 2.4,<3` Streamable HTTP ASGI mounting behind Starlette vs. native SDK hooks using system `Python 3.13.5` for `/opt/apex-eyes/.venv`; log rejected `redirect_uri` cleanly to ease Gemini first-handshake registration.
- `UNIT-2`/`UNIT-3`: pass `-c safe.directory=<repo>` on read-only git calls; mount linked worktree `.git` dirs under `/workspace-git/<slug>` with `GIT_DIR`/`GIT_WORK_TREE`; tolerate already-removed `:443` handler in Funnel post-stop cleanup.
- `UNIT-4` & Milestone Gate: anchor Gemini badge to shared parent row of `button[data-testid="response-copy-button"]` / `response-regenerate-button` (StyleX markup); confirm non-rotating refresh tokens (>1h) and 5s idempotent auth-code cache live at Milestone Gate.
