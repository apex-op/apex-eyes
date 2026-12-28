# UNIT-6: Daemon /status endpoint, 1-command setup CLI, & install.sh fix

## Goal
1. `UNIT-6: Daemon /status endpoint, 1-command setup CLI, & install.sh fix`

## Plan
Implement `UNIT-6` across `deploy/install.sh`, the daemon ASGI app (`GET /status`), the admin CLI (`setup client` / `setup widget`), and offline pytest coverage, with zero edits to protected paths (`SPEC.md`, `AGENTS.md`, `aa/**`, `scripts/check.sh`).

### 1. Fix `deploy/install.sh` Tailscale `DNSName` Auto-Detection
- Replace the broken `tailscale status --json 2>/dev/null | "$PYTHON_BIN" - <<'PY' || true` heredoc inside `$(...)` (which both conflicts on `stdin` with the pipe and fails at runtime in bash) with a dedicated `detect_tailscale_dns()` helper function using `"$PYTHON_BIN" -c '...'` on piped stdin and `|| true` so `set -euo pipefail` is preserved safely.
- Guard JSON parsing defensively (`isinstance(data, dict)` and `isinstance(self_info, dict)`) before extracting, stripping, and trailing-dot-trimming `Self.DNSName`, rejecting whitespace-containing values.
- Wrap top-level installer execution in `main "$@"` guarded by `if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi` so direct root invocation (`sudo /home/apexdev/dev/apex-eyes/deploy/install.sh ...`) behaves identically while allowing tests to source `deploy/install.sh` and execute `detect_tailscale_dns` directly without root or host mutation.
- Keep all existing static invariants intact (`"$EUID" -ne 0`, `UV_PYTHON_DOWNLOADS=never`, `/usr/bin/python3`, `/usr/local/sbin/apex-eyes`, zero `systemctl enable`, zero `/home/apexdev` in non-comment lines).

### 2. Implement Strictly Read-Only `GET /status` (`src/apex_eyes/app.py`)
- Extract a shared `_require_kill_token(request: Request, store: OAuthStore) -> JSONResponse | None` helper in `src/apex_eyes/app.py` and use it in both `GET /status` and `POST /shutdown` (eliminating duplicate bearer extraction and token-kind checks):
  - Missing, malformed, or duplicate `Authorization` header -> `401` (`Cache-Control: no-store`).
  - Unknown, expired, or revoked token -> `401` (`Cache-Control: no-store`).
  - Valid non-kill token (`TokenKind.ACCESS`, `TokenKind.REFRESH`) -> `403` (`error: "forbidden"`, `Cache-Control: no-store`).
  - Valid `TokenKind.KILL` -> authorized.
- Add `Route("/status", endpoint=status, methods=["GET"])` inside `create_app(...)` (automatically wrapped by `SecurityHardeningMiddleware` for strict `Host` validation, concurrency/body caps, and zero wildcard CORS; non-GET methods return `405`).
- Derive mounted slugs from `list_mounted_repos(settings)` (already sorted, non-symlink, slug-validated) and return only minimal status metadata:
  - `{"active": True, "repos": [repo.slug for repo in list_mounted_repos(settings)]}`
  - Headers: `{"Cache-Control": "no-store"}`
  - Zero file contents, zero host filesystem paths, zero git subprocesses.

### 3. Add 1-Command Onboarding Helpers (`src/apex_eyes/config.py`, `src/apex_eyes/cli.py`)
- Expose `validate_public_origin(origin: str) -> str` in `src/apex_eyes/config.py` (renamed/exported from `_validate_public_origin` so `Settings` and `cli.py` share one authoritative origin validator).
- Add `--env-file` global CLI option (defaulting to `APEX_EYES_ENV_FILE` or `/etc/apex-eyes/apex-eyes.env`) and helpers `_read_env_file_value(...)` / `_resolve_public_origin(...)` in `src/apex_eyes/cli.py`:
  - Origin precedence: explicit `--public-origin` -> `APEX_EYES_PUBLIC_ORIGIN` env var -> `APEX_EYES_PUBLIC_ORIGIN` from `--env-file` (stripping optional matching quotes, last assignment wins).
  - Fail loudly with `CliError` if no origin is configured, if it still contains `<...>` placeholders (e.g. `<APEX_MINI_TS_FQDN>`), or if `validate_public_origin(...)` fails — validated **before** opening SQLite so no partial client/token rows are written on invalid configuration.
- Add `apex-eyes setup` subcommand group with two procedural, vendor-neutral 1-command onboarding helpers (both dropping root privileges via `_open_store_with_privilege_drop` before opening SQLite):
  1. `apex-eyes setup client <name> --redirect-uri <uri> [--redirect-uri <uri>...] [--client-id <id>] [--rotate-refresh-tokens] [--ttl 120] [--public-origin <origin>] [--json]`:
     - Validates `origin` and `ttl > 0` up front, creates the static OAuth client and mints a single-use pairing code in one step, and prints a ready-to-paste setup block (`MCP Server URL: <origin>/mcp`, `Client ID`, `Client Secret`, `Pairing Code` + TTL, `Redirect URIs`) or structured `--json` (never exposing `secret_hash`).
  2. `apex-eyes setup widget [--label browser-badge] [--ttl <seconds>] [--public-origin <origin>] [--json]`:
     - Validates `origin` and optional `ttl > 0` up front, mints a dedicated `TokenKind.KILL` token, and prints a ready-to-paste Brave widget setup block (`Origin: <origin>`, `Kill Token`, `Hash Prefix`, `Label`, `Expires At`) or structured `--json`.

### 4. Verification & Tests (`tests/test_http_mcp_stub.py`, `tests/test_cli_and_deploy.py`)
- `tests/test_http_mcp_stub.py`:
  - Add `GET /status` contract and auth-isolation tests: missing/unknown/duplicate/expired/revoked bearer tokens -> `401`; MCP `access` and `refresh` tokens -> `403`; valid `kill-only` token -> `200` with `Cache-Control: no-store`, exact `{"active": True, "repos": [...]}` payload for both empty and multi-repo workspaces (ignoring symlinked dirs under `workspace_root` and asserting zero host paths/file contents); non-GET (`POST /status`) -> `405`; disallowed `Host` -> `421` and missing/duplicate `Host` -> `400`.
- `tests/test_cli_and_deploy.py`:
  - Add `test_install_sh_tailscale_dns_auto_detect(tmp_path)` sourcing `deploy/install.sh` and executing `detect_tailscale_dns` with fake `tailscale` scripts on `PATH` (valid JSON with trailing dot using placeholder-safe hostname e.g. `apex-mini.example.internal.` — no `.ts.net`, failing exit code, invalid JSON / `Self: null` / whitespace `DNSName`, and missing `tailscale` binary).
  - Add `test_cli_setup_client_and_widget_helpers(tmp_path)` covering `setup client` and `setup widget` in text and `--json` modes, `--env-file` vs env var vs `--public-origin` precedence, placeholder/invalid-origin and invalid-`--ttl` fast failures leaving SQLite unmutated, end-to-end verification of the emitted pairing code / client credentials / kill token against `OAuthStore`, and asserting `secret_hash` is never emitted.
- Run canonical check gate: `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, and sensitive-data leak scan).

## Changes
- deploy/install.sh
- src/apex_eyes/app.py
- src/apex_eyes/cli.py
- src/apex_eyes/config.py
- tests/test_cli_and_deploy.py
- tests/test_http_mcp_stub.py

## Decisions
- DEC-013: Extracted shared _require_kill_token() helper in src/apex_eyes/app.py so GET /status and POST /shutdown share identical bearer parsing, kill-only token enforcement (401/403), and Cache-Control: no-store headers.
- DEC-014: Promoted validate_public_origin() in src/apex_eyes/config.py (with whitespace, control-character, and port bounds validation) as the single authoritative origin validator shared by Settings and the CLI setup helpers.
- DEC-015: In deploy/install.sh, detect_tailscale_dns() checks tailscale exit status before piping JSON into "$PYTHON_BIN" -c '...' so a failing tailscale invocation never emits stale stdout while preserving set -euo pipefail.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT for UNIT-6. All three unit deliverables are cleanly implemented within scope and satisfy SPEC.md and AGENTS.md invariants: (1) `deploy/install.sh` replaces the broken `<<'PY' || true` command-substitution heredoc with a sourceable `detect_tailscale_dns()` helper using `python3 -c` and a `BASH_SOURCE[0]` main guard, backed by offline execution tests; (2) `src/apex_eyes/app.py` adds strictly read-only `GET /status` sharing `_require_kill_token` with `POST /shutdown` (enforcing dedicated `kill-only` bearer auth, rejecting MCP access/refresh tokens with 403 and invalid/revoked/expired/duplicate tokens with 401, returning minimal `{"active": true, "repos": [...]}` sorted non-symlink slugs only with `Cache-Control: no-store` behind `SecurityHardeningMiddleware`'s strict `Host` validation); and (3) `src/apex_eyes/cli.py` adds `--env-file` and 1-command `setup client` / `setup widget` helpers that procedurally reuse `validate_public_origin` from `src/apex_eyes/config.py`, reject unconfigured placeholders and invalid origin/TTL values before opening SQLite, drop privileges to `apexeyes` before DB access, and emit ready-to-paste text or JSON output without exposing `secret_hash`. Full check gate (`bash scripts/check.sh`: ruff, mypy, 58/58 pytest, sensitive-data leak scan) passed with zero protected-path or out-of-scope edits. One minor non-blocking test cleanup item is noted for the `PATH` setup when sourcing `deploy/install.sh` in the missing-`tailscale` subcase.

## Follow-ups
- None.
