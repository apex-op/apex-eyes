# UNIT-20: Harden git worktree/submodule confinement, PEM redactor, and atomic refresh grant

## Goal
- UNIT-20: Harden git worktree/submodule confinement, PEM redactor, and atomic refresh grant
  - Pin `GIT_DIR` (fallback `git_ctx.repo.root / ".git"`), `GIT_WORK_TREE` (fallback `git_ctx.repo.root`), and `-c core.bare=false` in `src/apex_eyes/workspace.py` (`_build_git_readonly_cmd_and_env`) so repo `.git/config` `core.worktree` cannot escape `/workspace/<slug>` on normal repos (P1).
  - Add `-c status.submoduleSummary=false` and `-c diff.submodule=short` in `src/apex_eyes/workspace.py` and pass `--ignore-submodules=all` in `git_status` and `git_diff` (`src/apex_eyes/tools.py`) to block submodule recursion, filter bypass, and orphaned child git processes (P1).
  - Replace `_PEM_COMPLETE_RE`, `_PEM_ORPHAN_END_RE`, and `_PEM_TRUNCATED_RE` in `src/apex_eyes/security.py` (`redact_secrets`) with a single `O(N)` pass over a combined `BEGIN|END` marker `finditer()` preserving complete, orphaned-END, and truncated-BEGIN redaction semantics (P2).
  - Consolidate refresh-token verification, optional rotation, and access-token insertion in `src/apex_eyes/storage.py` and `src/apex_eyes/oauth.py` into a single `BEGIN IMMEDIATE` `OAuthStore.refresh_grant(...)` transaction (P2).
  - Enforce `len(candidate) <= _MAX_GIT_REF_LENGTH` on `git_diff(base=...)` in `src/apex_eyes/tools.py` (P3) and reject bare `#` (`"#" in uri`) and `0x7F` (DEL) in `_validate_redirect_uri` in `src/apex_eyes/storage.py` (P3).
  - Add regression tests across `tests/test_adversarial_security.py`, `tests/test_tools.py`, `tests/test_oauth.py`, and `tests/test_storage_crypto.py` and pass `bash scripts/check.sh`.

## Plan
## Goal & Non-Goals
- **Goal:** Land the 6 audit-hardening fixes in `UNIT-20`: (1) confine git worktree/bare config on normal repos, (2) disable submodule recursion in git status/diff, (3) eliminate quadratic backtracking in the PEM redactor via a single `O(N)` pass, (4) make refresh-token verification/rotation/access-token issuance atomic in one `BEGIN IMMEDIATE` transaction, and (5) close length/character edge cases in `git_diff(base=...)` and `_validate_redirect_uri`.
- **Non-Goals:** No schema migrations (`SCHEMA_VERSION` stays `1`), no MCP tool schema/description changes, no CLI/systemd/extension changes, and no new dependencies.

## Ordered Steps
1. **Git confinement & submodule guards (`src/apex_eyes/workspace.py:769-858`, `src/apex_eyes/tools.py:1618,1766-1773`):**
   - In `_build_git_readonly_cmd_and_env`, add `-c core.bare=false`, `-c status.submoduleSummary=false`, and `-c diff.submodule=short` to `cmd`.
   - Unconditionally pin `env["GIT_DIR"]` (`git_ctx.git_dir` or `git_ctx.repo.root / ".git"`) and `env["GIT_WORK_TREE"]` (`git_ctx.work_tree` or `git_ctx.repo.root`); also emit `-c safe.directory=<effective_git_dir>` when not already in `git_ctx.safe_dirs` to preserve cross-user `apexeyes` ownership compatibility.
   - Pass `"--ignore-submodules=all"` in `ReadOnlyToolset.git_status` (`tools.py:1618`) and `ReadOnlyToolset.git_diff` `common_args` (`tools.py:1766-1773`, covering both `--stat` and full diff).
2. **`O(N)` PEM redactor (`src/apex_eyes/security.py:433-444,540-558`):**
   - Replace `_PEM_END_RE`, `_PEM_COMPLETE_RE`, `_PEM_ORPHAN_END_RE`, and `_PEM_TRUNCATED_RE` with a single compiled `_PEM_MARKER_RE` matching `BEGIN|END` markers and helper `_redact_pem_blocks(text, *, in_pem_block=False)` iterating `_PEM_MARKER_RE.finditer(text)`.
   - Preserve all semantics in one linear pass (fast-path return `text` when no markers and `not in_pem_block`): `BEGIN` enters block (ignoring nested `BEGIN`), `END` while `in_block` emits `[REDACTED:PEM_PRIVATE_KEY]` and exits, `END` while `not in_block` resets accumulated prefix to `["[REDACTED:PEM_PRIVATE_KEY]"]` (orphaned-END), and trailing `in_block` at EOF emits `[REDACTED:PEM_PRIVATE_KEY]` (truncated-BEGIN). Remove recursion from `redact_secrets`.
3. **Atomic refresh grant (`src/apex_eyes/storage.py:982-1024`, `src/apex_eyes/oauth.py:649-702`):**
   - Replace `OAuthStore.rotate_refresh_token` (no other callers) with `OAuthStore.refresh_grant(*, refresh_token, client_id, access_ttl_seconds, refresh_ttl_seconds, rotate=None) -> IssuedTokenPair | None` inside a single `self._transaction()` (`BEGIN IMMEDIATE`) with opportunistic periodic pruning.
   - Inside the transaction, validate active `token_type='refresh'`, `client_id`, `expires_at`, `t.revoked_at IS NULL`, and `c.revoked_at IS NULL`; determine rotation from `bool(row["rotate_refresh_tokens"])` (or explicit `rotate` override); when rotating, atomically revoke the old refresh token (`rowcount == 1`) and insert replacement refresh + new access tokens; when non-rotating, insert the new access token and return the active refresh record.
   - Update `OAuthService._handle_refresh_token_grant` to call `self._store.refresh_grant(...)` once via `asyncio.to_thread` and return `400 invalid_grant` on `None`.
4. **Input validation edge cases (`src/apex_eyes/tools.py:1747-1755`, `src/apex_eyes/storage.py:105-115`):**
   - In `ReadOnlyToolset.git_diff`, enforce `len(candidate) > _MAX_GIT_REF_LENGTH` before `_SAFE_GIT_REF_RE` matching.
   - In `_validate_redirect_uri`, reject `ord(ch) == 0x7F` (DEL) and bare `#` (`"#" in uri or parsed.fragment`).

## Spec-Derived Tests
- `tests/test_adversarial_security.py`: `.git/config` `core.worktree` escape & `core.bare=true` on normal repos; nested submodule with malicious filter/config + `status.submoduleSummary=true` / `diff.submodule=log` asserting zero execution and ignored output; adversarial multi-thousand unmatched `BEGIN` PEM ReDoS latency/output test + complete/orphaned-END/truncated-BEGIN/`in_pem_block=True` matrix; `git_diff(base="a"*257)` rejection.
- `tests/test_tools.py`: `_build_git_readonly_cmd_and_env` pins `GIT_DIR`, `GIT_WORK_TREE`, `core.bare=false`, `status.submoduleSummary=false`, `diff.submodule=short` for normal and linked-worktree contexts; `git_status`/`git_diff` pass `--ignore-submodules=all`; `git_diff` rejects `>256`-char `base`.
- `tests/test_oauth.py`: concurrent rotating `POST /oauth/token` (`grant_type=refresh_token`) allows strictly one 200 and one 400 `invalid_grant` with zero orphaned access tokens; non-rotating invalid/cross-client/revoked-token rejections.
- `tests/test_storage_crypto.py`: `OAuthStore.refresh_grant` non-rotating/rotating/rollback atomicity (simulated insert failure rolls back refresh revocation) and `_validate_redirect_uri` rejection of bare `#`, `#frag`, and `\x7f`.

## Risks/Follow-Ups
- **Risk:** Pinning `GIT_DIR` on normal repos under cross-user `systemd` (`User=apexeyes`) could trigger Git ownership checks if `safe.directory` omits `.git`; mitigated by adding `effective_git_dir` to `-c safe.directory=...`.
- **Risk:** Removing `rotate_refresh_token` is safe (verified zero external callers across `src/` and `tests/`).
- **Follow-Up:** None required for `UNIT-20`; remaining audit findings remain queued in `UNIT-21` and `UNIT-22`.

## Changes
- src/apex_eyes/oauth.py
- src/apex_eyes/security.py
- src/apex_eyes/storage.py
- src/apex_eyes/tools.py
- src/apex_eyes/workspace.py
- tests/test_adversarial_security.py
- tests/test_oauth.py
- tests/test_storage_crypto.py
- tests/test_tools.py

## Decisions
- DEC-051: Added effective_git_dir and effective_work_tree to -c safe.directory=... in _build_git_readonly_cmd_and_env (when not already in git_ctx.safe_dirs) so pinning GIT_DIR on normal repos preserves cross-user systemd ownership compatibility.
- DEC-052: Replaced OAuthStore.rotate_refresh_token (zero external callers) with atomic OAuthStore.refresh_grant(..., rotate=None) returning IssuedTokenPair | None inside a single BEGIN IMMEDIATE transaction with opportunistic periodic pruning.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT: All six UNIT-20 audit-hardening items are cleanly implemented within the 9 planned files with zero protected-path edits and all invariants preserved. `_build_git_readonly_cmd_and_env` unconditionally pins `GIT_DIR`, `GIT_WORK_TREE`, `-c core.bare=false`, `-c diff.submodule=short`, `-c status.submoduleSummary=false`, and effective `safe.directory` entries; `git_status` and both `git_diff` invocations pass `--ignore-submodules=all`; `_redact_pem_blocks` replaces the quadratic PEM regexes with a single O(N) pass over `_PEM_MARKER_RE.finditer` preserving complete, orphaned-END, truncated-BEGIN, and `in_pem_block=True` semantics; `OAuthStore.refresh_grant` consolidates refresh validation, optional rotation, periodic pruning, and access-token issuance into one atomic `BEGIN IMMEDIATE` transaction called once from `OAuthService._handle_refresh_token_grant`; and `git_diff(base=...)` length capping (`<= 256`) plus `_validate_redirect_uri` bare `#` and `0x7F` rejections are enforced and covered by regression tests with `bash scripts/check.sh` passing (111/111 pytest, ruff, mypy, leak scan).

## Follow-ups
- None.
