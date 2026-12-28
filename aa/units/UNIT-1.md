# UNIT-1: Core package scaffold, check gate, & OAuth 2.1 + Streamable HTTP stub

## Goal
Establish the Python `>= 3.13` `apex_eyes` package (`pyproject.toml`, `uv.lock`), canonical `scripts/check.sh` gate, co-updated documentation (`SPEC.md`, `AGENTS.md`, `README.md`), SQLite-backed static OAuth 2.1 + PKCE `S256` server (DCR/CIMD disabled), and hardened loopback-only Starlette/ASGI host mounting a Streamable HTTP MCP stub (`mcp 2.4.1`) alongside `/healthz` and `POST /shutdown`.

## Plan
1. Verify `mcp >= 2.4,<3` SDK availability and Streamable HTTP ASGI mounting API on system `Python 3.13.5` (`mcp 2.4.1` confirmed).
2. Scaffold PEP 621 / Hatchling package, `uv.lock`, and validated loopback-only `Settings` (`config.py`).
3. Implement stdlib `scrypt`/SHA-256/PKCE/CSRF crypto helpers (`crypto.py`) and WAL SQLite hashed-only `OAuthStore` (`storage.py`).
4. Implement static OAuth 2.1 routes (`oauth.py`): dual RFC 9728 / RFC 8414 discovery, `404` on `/oauth/register`, local-only client lookup, sanitized rejected `redirect_uri` warning logs, CSP-hardened pairing form with CSRF check, RFC 9207 `iss`, single-use pairing-code lockout, 5-second single-flight idempotent `authorization_code` exchange cache, and non-rotating/optional-rotating refresh tokens.
5. Implement `MCPServer` Streamable HTTP stub (`mcp_stub.py`), pure-ASGI `SecurityHardeningMiddleware` + routes (`app.py`), and loopback `uvicorn` entrypoint (`__main__.py`).
6. Add `scripts/check.sh`, spec-derived tests (`tests/`), and co-update `SPEC.md`, `AGENTS.md`, and `README.md`.
7. Run full check gate and complete fresh-context adversarial review (`ACCEPT` on round 2).

## Changes
Modified tracked files (`git diff --stat HEAD` pre-closeout: 3 files, 28 insertions, 16 deletions):
- `AGENTS.md` (+6/-3) — Filled canonical check gate (`bash scripts/check.sh`), dev/run commands, and version sources.
- `README.md` (+9/-0) — Added concise current status and verified dev/check commands.
- `SPEC.md` (+13/-13) — Updated Sections 3, 5, and 6 to record cleared Fast Lab contracts (`aa/DECISIONS.md` #6–#9) and verified `mcp 2.4.1` / `Python 3.13.5` stack defaults.

New files (3,448 lines across 13 code/config/test files + `uv.lock`):
- `pyproject.toml` (45 lines) & `uv.lock` — Python `>= 3.13` Hatchling package, runtime deps (`mcp>=2.4,<3`, `starlette`, `uvicorn`, `python-multipart`), dev group (`pytest`, `httpx`, `ruff`, `mypy`), strict `mypy` & `ruff` configs.
- `scripts/check.sh` (86 lines) — Executable canonical gate: `ruff check`, `ruff format --check`, `mypy src tests`, `pytest`, and sensitive-data leak scan over tracked + untracked non-ignored files.
- `src/apex_eyes/__init__.py` (5 lines) — Package version (`0.1.0`).
- `src/apex_eyes/config.py` (159 lines) — Frozen `Settings` + `from_env()` with loopback-only `host` constraint, validated `port`/`public_origin`, procedurally derived `allowed_hosts`, `64 KiB` body cap, concurrency cap (`32`), OAuth TTL/lockout constants, and ephemeral `csrf_secret`.
- `src/apex_eyes/crypto.py` (173 lines) — `scrypt` client-secret hashing, `sha256_hex`, `generate_secret`, RFC 7636 PKCE `S256` verification, and HMAC-SHA256 CSRF token helpers.
- `src/apex_eyes/storage.py` (709 lines) — Thread-safe WAL SQLite `OAuthStore` (`PRAGMA user_version = 1`), 6 tables, `TokenKind` `StrEnum` (`access`/`refresh`/`kill`), atomic pairing-code consumption + global 5-failure / 15m lockout, cascading client revocation, atomic refresh rotation, injectable `clock`, zero plaintext secrets/codes/tokens persisted.
- `src/apex_eyes/oauth.py` (660 lines) — RFC 9728 (`/.well-known/oauth-protected-resource{,/mcp}`) & RFC 8414 metadata, `404` on `/oauth/register`, local-only static client lookup, sanitized rejected `redirect_uri` warning logs, pairing form & error HTML pages with split CSP headers, RFC 9207 `iss`, `client_secret_basic` / `client_secret_post` (rejecting duplicate `Authorization` headers), in-memory 5s single-flight idempotent `authorization_code` cache behind per-`code_hash` `asyncio.Lock`, and refresh token grant.
- `src/apex_eyes/mcp_stub.py` (43 lines) — Read-only `MCPServer` Streamable HTTP stub (`streamable_http_path="/mcp"`) with `register_tools(server)` seam for `UNIT-2`.
- `src/apex_eyes/app.py` (338 lines) — Pure-ASGI `SecurityHardeningMiddleware` (strict single-`Host` allow-list -> `400`/`421`, bounded concurrency -> `503`, `64 KiB` cap on both `Content-Length` and chunked/streamed bodies -> `413`, zero wildcard CORS), `GET /healthz`, `POST /shutdown` (`kill-only` token), `/mcp` (`access`-only token with RFC 9728 `WWW-Authenticate`), and lifespan running `mcp_server.session_manager.run()`.
- `src/apex_eyes/__main__.py` (41 lines) — Loopback `uvicorn.Server` entrypoint wiring `on_shutdown` to `server.should_exit = True`.
- `tests/test_storage_crypto.py` (233 lines), `tests/test_oauth.py` (585 lines), `tests/test_http_mcp_stub.py` (371 lines) — 15 spec-derived tests.

## Decisions
- Verified `mcp 2.4.1` (`MCPServer.streamable_http_app`) on system `Python 3.13.5` and disabled SDK-internal DNS rebinding protection in favor of our outer pure-ASGI single-`Host` allow-list middleware so Tailscale Funnel `Host` headers work uniformly across all routes (`aa/DECISIONS.md` #10).
- Served RFC 9728 protected-resource metadata at both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`, enforced pairing lockout globally in SQLite, kept pairing-form CSP at `form-action 'self' https: http:` so Chromium/Brave cross-origin `302` OAuth callbacks succeed (while error pages stay `form-action 'none'`), and kept all admin CLI subcommands in `UNIT-3` (`aa/DECISIONS.md` #11).

## Checks & Results
- Pre-review & final Parent gate (`bash scripts/check.sh`): **PASS** (`exit 0`):
  - `ruff check src tests`: `All checks passed!`
  - `ruff format --check src tests`: `11 files already formatted`
  - `mypy src tests` (`strict = true`): `Success: no issues found in 11 source files`
  - `pytest`: `15 passed` (`test_http_mcp_stub.py`: 4, `test_oauth.py`: 5, `test_storage_crypto.py`: 6)
  - Sensitive-data leak scan: `Sensitive-data leak scan passed.`

## Review
- **Round 1:** `REJECT` (1 `blocker`: `_render_pairing_form` CSP `form-action 'self'` would block cross-origin `302` OAuth callbacks in Brave/Chromium; 1 `minor`: duplicate `Authorization` header check in `_authenticate_token_client`; plus duplicate `Host`/`Content-Length` test gap).
- **Round 2:** **`ACCEPT`** (0 blockers, 0 majors, 0 minors) after fresh-worker remediation and regression tests.

## Follow-Ups
- Optional hardening follow-ups (non-blocking, candidate for `UNIT-2`/`UNIT-3`): reserve/exempt `POST /shutdown` from the shared concurrency cap so the emergency kill switch cannot return `503` under request saturation; catch `MultiPartException` on corrupt `multipart/form-data` form bodies (`400`); add unit assertions for negative/malformed `Content-Length`, `APEX_EYES_ALLOWED_HOSTS` env override, and duplicate `Authorization` headers on `/mcp` and `/shutdown`.
- `UNIT-2`: wire the 5 read-only MCP tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`), Line-1 deterministic stamp, path blocklist, output redactor, `<2s` `mtime` drift notice, and `-c safe.directory=<repo>` / `/workspace-git/<slug>` read-only git support into `mcp_stub.py:register_tools`.
