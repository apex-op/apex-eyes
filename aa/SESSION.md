# SESSION — apex-eyes

## Status
- Current phase: `UNIT-0` bootstrapped (governance, `SPEC.md`, starter `README.md`, `.gitignore`, and `aa/` state initialized).
- Next action: Run the queued `Fast Lab` live host & browser gate verification spike before starting `UNIT-1`.

## Next
1. `Fast Lab: Live host & browser gate verification` (4 checks: Gemini `+ Custom` & redirect URI shape; `tailscale 1.106.6` Funnel ACL/cert & `--https=443 off` vs. `reset`; `systemd-run` `ProtectHome=tmpfs` + `BindReadOnlyPaths` over `@dev` as group `apexdev` + linked worktree `.git` mount; live Gemini response action-row DOM anchors).
2. `UNIT-1: Core package scaffold, check gate, & OAuth 2.1 + Streamable HTTP stub`
3. `UNIT-2: 5 read-only MCP tools, secret blocking/redaction, & adversarial tests`
4. `UNIT-3: Admin lifecycle CLI, systemd jail templates, & apex-air shell wrappers`
5. `UNIT-4: Unpacked Brave MV3 browser-badge & two-click kill switch`
6. `Milestone Gate: End-to-end live verification on apex-mini & apex-air` (Go / Pivot / Stop)

## Carry-Forward
- Verified `apex-mini` baseline (`Python 3.13.5`, `uv 0.14.0`, `ripgrep 14.1.1`, `git 2.47.3`, `systemd 257`, `tailscale 1.106.6` with `No serve config`; `/home/apexdev` `700 apexdev:apexdev`, `/home/apexdev/dev` `1775 root:apexdev`, `/home/apexdev/dev/apex-eyes` `775 apexdev:apexdev`).
- Four unproven contracts queued in `Fast Lab` before `UNIT-1` (Gemini `+ Custom`/redirect URI, Funnel ACL + teardown flag, `systemd-run` `@dev` bind mount over `ProtectHome=tmpfs`, Gemini DOM action-row selector).
- Provisional SDK/runtime default to verify in `UNIT-1` planning: `mcp >= 2.4,<3` Streamable HTTP ASGI mounting behind Starlette vs. native SDK hooks, using Debian 13 system `Python 3.13.5` for `/opt/apex-eyes/.venv`.
- Provisional OAuth ergonomics to confirm live at Milestone Gate: non-rotating refresh tokens across >1h expiry on Gemini Web and 5s idempotent `authorization_code` exchange cache.
- Companion `DESIGN.md` not needed (headless daemon + CLI + single injected status pill).
