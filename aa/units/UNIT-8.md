# UNIT-8: Daemon shutdown, concurrency, & SQLite hardening

## Goal
1. `UNIT-8: Daemon shutdown, concurrency, & SQLite hardening` — Set `timeout_graceful_shutdown` in `__main__.py` so `POST /shutdown` never hangs on open MCP SSE streams (P0); add slow-POST body read timeout, isolated `/shutdown` concurrency cap, and empty-body enforcement on `POST /shutdown` (P1); offload `scrypt` behind a semaphore plus blocking file/SQLite ops to worker threads (P1); drain subprocess `stderr` to EOF in `run_git_readonly` and `search_code` to prevent pipe deadlock (P1); cap concurrent subprocesses and `rg --threads` (P1); harden `OAuthStore` `0700`/`0600` permissions, `busy_timeout` PRAGMA order, init FD cleanup, `_transaction` commit/rollback safety, expiry pruning, and prompt `_exchange_cache` eviction (P2).

## Plan
Remediate all UNIT-8 daemon shutdown, concurrency, subprocess, and SQLite hardening findings across 7 source modules and 4 test suites while keeping all SPEC.md hard invariants and zero new dependencies:

1. Bounded graceful shutdown on open SSE streams (`src/apex_eyes/__main__.py`):
   - Extract `build_uvicorn_config(app, settings) -> uvicorn.Config` (reused by `main()` and tests) setting `timeout_graceful_shutdown=2` (alongside `proxy_headers=False`, `server_header=False`) so `POST /shutdown` never hangs waiting on open MCP Streamable HTTP SSE streams.

2. Configuration bounds (`src/apex_eyes/config.py`):
   - Add validated `Settings` defaults/fields: `body_read_timeout_seconds: float = 5.0`, `max_concurrent_shutdown_requests: int = 4`, and `max_concurrent_subprocesses: int = 4` (with `> 0` validation in `__post_init__` and matching optional env overrides in `from_env`).
   - Widen `auth_code_idempotency_seconds` type annotation from `int` to `float` (default `5.0`, backward-compatible with integer callers) so real-timer eviction tests can run fast without long sleeps.

3. ASGI middleware & endpoint hardening (`src/apex_eyes/app.py`):
   - In `SecurityHardeningMiddleware`:
     - Replace unbounded `POST /shutdown` concurrency exemption with an isolated `_shutdown_in_flight` counter capped at `settings.max_concurrent_shutdown_requests` (`4`), returning `503` when saturated while remaining isolated from the shared `_in_flight` cap (`32`).
     - Enforce empty-body-only on `POST /shutdown`: reject any `Transfer-Encoding` header or non-zero `Content-Length` immediately with `400`, and enforce a `0`-byte cap while draining `receive()` so chunked/streamed bodies cannot hold `/shutdown` slots.
     - Wrap request body reads in `async with asyncio.timeout(self._settings.body_read_timeout_seconds):` and return `408` JSON (`{"error": "request_timeout", ...}`) on `TimeoutError`.
   - Offload blocking SQLite and filesystem calls in `_AuthenticatedMcpEndpoint` (`store.verify_token`), `_require_kill_token` (made async, offloading `store.verify_token`), and `status` (`list_mounted_repos`) via `asyncio.to_thread`.
   - Call `oauth_service.close()` in `lifespan` `finally:` before closing `oauth_store` so any pending exchange-cache timers and cached plaintext tokens are cleared immediately on shutdown.

4. OAuth worker-thread offload, `scrypt` semaphore, & prompt cache eviction (`src/apex_eyes/oauth.py`):
   - Add `self._scrypt_semaphore = asyncio.Semaphore(max_concurrent_scrypt)` (default `2`) on `OAuthService` and make `_authenticate_token_client` async, offloading `self._store.verify_client_credentials` via `asyncio.to_thread` inside `async with self._scrypt_semaphore:`.
   - Make `_validate_authorize_params` async and offload all blocking `OAuthStore` calls (`get_client`, `consume_pairing_code`, `create_auth_code`, `exchange_auth_code`, `verify_token`, `rotate_refresh_token`, `issue_token`) via `asyncio.to_thread`.
   - Track per-entry `asyncio.TimerHandle`s in `self._exchange_timers` scheduled with `loop.call_later(ttl, self._evict_exchange_entry, cache_key)` so cached plaintext tokens and idle `_code_locks` entries are evicted promptly after TTL even with zero subsequent requests. Cancel/remove handles in `_prune_exchange_cache` (preserving deterministic `FakeClock` behavior) and add `OAuthService.close()` to cancel all timers and scrub cached entries.

5. SQLite permissions, PRAGMA order, init/tx safety, & expiry pruning (`src/apex_eyes/storage.py`):
   - Harden permissions: create parent dir with `mode=0o700` and `os.chmod(parent, 0o700)` when owned by `os.geteuid()` and non-sticky (so `/var/lib/apex-eyes` and test dirs are `0700` without breaking `/tmp` local dev runs); pre-create missing DB file with `O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW` mode `0o600` and apply `0o600` to regular non-symlink DB, `-wal`, and `-shm` files on init and after initial WAL creation.
   - Reorder `_configure_and_migrate()` PRAGMAs so `PRAGMA busy_timeout=5000` executes before `PRAGMA journal_mode=WAL`.
   - Wrap `self._configure_and_migrate()` in `try/except BaseException:` inside `__init__` to close `self._conn` before re-raising on failure (preventing FD leaks).
   - In `_transaction()`, move `self._conn.execute("COMMIT")` inside `try:` and guard rollback with `if self._conn.in_transaction:` (suppressing secondary `sqlite3.Error` during rollback so the original error is never masked).
   - Add `prune_expired(revoked_retention_seconds=...) -> int` deleting expired `pairing_codes` (`expires_at <= now`), expired `auth_codes` (`expires_at <= now`), and expired or retention-aged revoked `tokens` (`(expires_at IS NOT NULL AND expires_at <= now) OR (revoked_at IS NOT NULL AND revoked_at <= now - retention)`), plus throttled periodic pruning (every 300s) on write paths while keeping non-expired rows and freshly revoked kill tokens intact.

6. Subprocess `stderr` EOF draining, shared subprocess cap, `rg --threads=2`, & blocking FS offload (`src/apex_eyes/workspace.py`, `src/apex_eyes/tools.py`):
   - Export `read_stream_bounded(..., drain_to_eof: bool = False)` from `workspace.py` so `stderr` readers capture up to the byte cap and continue draining remaining bytes to EOF (preventing 64 KiB OS pipe buffer deadlocks) in both `run_git_readonly` and `search_code`.
   - Accept optional `semaphore: asyncio.Semaphore | None = None` in `run_git_readonly` and `resolve_branch`, acquiring it around subprocess lifetime (spawn through `wait()`/cleanup).
   - In `ReadOnlyToolset`, hold a shared `self._subprocess_semaphore = asyncio.Semaphore(settings.max_concurrent_subprocesses)` passed into `run_git_readonly`/`resolve_branch` and acquired around `rg` execution in `search_code` (computing the `3s` deadline after semaphore acquisition and bounding `proc.wait()` + `stderr_task` cleanup).
   - Pass `--threads=2` to `rg` in `search_code`.
   - Offload blocking filesystem operations in `list_workspace` (`list_mounted_repos`, `resolve_repo`, `open_dir_nofollow`, and recursive `_walk`) and `read_file` (`resolve_repo`, `open_file_nofollow`, binary probe, and bounded streaming read) to worker threads via `asyncio.to_thread`.

7. Verification & regression tests:
   - `tests/test_http_mcp_stub.py`: real loopback `uvicorn.Server` + open MCP Streamable HTTP SSE stream + `POST /shutdown` exits cleanly within bounded shutdown timeout; slow-POST body timeout returns `408`; isolated `/shutdown` max-4 concurrency returns `503` while remaining usable under normal request saturation; `POST /shutdown` rejects non-empty body and `Transfer-Encoding` with `400`.
   - `tests/test_oauth.py`: `scrypt` runs off the event loop and is bounded to at most 2 concurrent evaluations; `_exchange_cache` and `_code_locks` evict promptly via `call_later` without follow-up requests.
   - `tests/test_storage_crypto.py`: `0700`/`0600` DB/WAL/SHM permissions; `busy_timeout=5000` precedes `journal_mode=WAL`; failed init closes SQLite connection; `_transaction` handles `COMMIT` failure and already-rolled-back state safely; `prune_expired` and periodic expiry pruning remove expired codes/tokens while preserving active/recent revoked records.
   - `tests/test_concurrency.py`: `>128 KiB` `stderr` output in `run_git_readonly` and `search_code` drains without pipe deadlock; shared subprocess semaphore caps concurrent `git`/`rg` processes; `rg` receives `--threads=2`; event loop remains responsive during `read_file`/`list_workspace`.
   - Run canonical check gate `bash scripts/check.sh`.

## Changes
- src/apex_eyes/__main__.py
- src/apex_eyes/app.py
- src/apex_eyes/config.py
- src/apex_eyes/oauth.py
- src/apex_eyes/storage.py
- src/apex_eyes/tools.py
- src/apex_eyes/workspace.py
- tests/test_concurrency.py
- tests/test_http_mcp_stub.py
- tests/test_oauth.py
- tests/test_storage_crypto.py
- tests/test_tools.py

## Decisions
- DEC-020: Updated the two local run_git_readonly monkeypatch helpers in tests/test_tools.py to accept the new optional semaphore keyword parameter so existing truncation regression tests stay aligned with workspace.run_git_readonly.
- DEC-021: Set DEFAULT_REVOKED_TOKEN_RETENTION_SECONDS to 7 days (604800s) and periodic opportunistic pruning interval to 300s so expired rows are cleaned up on write paths while freshly revoked kill tokens remain visible for operator audit/listing.
- DEC-022: Added math.isfinite validation to float Settings fields (body_read_timeout_seconds and auth_code_idempotency_seconds) and env parsing so NaN/Inf cannot bypass positive-bound checks.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT: All UNIT-8 hardening requirements are implemented cleanly, strictly within scope, and backed by thorough regression tests with all checks passing (ruff, mypy strict, 64/64 pytest, leak scan). Verified bounded uvicorn graceful shutdown (timeout_graceful_shutdown=2 via build_uvicorn_config) tested against a live open MCP SSE stream; slow-POST body read timeout (408) with guaranteed concurrency slot release, isolated max-4 POST /shutdown concurrency cap (503), and strict empty-body/no-Transfer-Encoding enforcement (400); off-loop scrypt bounded by Semaphore(2), offloaded SQLite/filesystem operations across app/oauth/tools/workspace, and prompt loop.call_later eviction plus lifespan OAuthService.close(); EOF stderr draining via read_stream_bounded in both git and ripgrep with a shared subprocess semaphore and rg --threads=2; and OAuthStore 0700/0600 permissions, symlink rejection, busy_timeout-before-WAL PRAGMA order, init error FD cleanup, guarded _transaction commit/rollback handling, and explicit plus 300s throttled expiry pruning. One minor non-blocking cleanup noted in app.py.

## Follow-ups
- None.
