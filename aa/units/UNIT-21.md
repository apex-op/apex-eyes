# UNIT-21: Harden root CLI worktree TOCTOU, fail-closed teardown, installer rollback, and Funnel unit

## Goal
- UNIT-21: Harden root CLI worktree TOCTOU, fail-closed teardown, installer rollback, and Funnel unit
  - Walk `host_git_dir.relative_to(canonical_dev_root).parts` anchored at `canonical_dev_root` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `dir_fd` in `src/apex_eyes/cli.py` (`resolve_host_repo_mount`), verify `HEAD` (and `worktrees/<wt_name>/HEAD`) via `dir_fd`, and take `host_git_dir_id` from `os.fstat(final_fd)` to eliminate intermediate-symlink TOCTOU (P1).
  - Make `cmd_off` in `src/apex_eyes/cli.py` fail-closed by attempting all four teardown steps (`stop` Funnel, `stop` service, `remove_dropin`, `daemon-reload`), collecting errors, and raising a combined `CliError` if any step failed (P2).
  - In `deploy/install.sh`, run the post-swap `"$INSTALL_DIR/.venv/bin/python" -I -c "import apex_eyes"` smoke check before deleting `BACKUP_DIR` (rolling back `BACKUP_DIR -> INSTALL_DIR` on failure) and handle `BACKUP_DIR` in `cleanup()` (P2).
  - Switch `deploy/systemd/apex-eyes-funnel.service` from `Type=simple` to `Type=exec` so `execve` failures fail `systemctl start` and trigger rollback (P3).
  - Add/update offline regression tests in `tests/test_cli_and_deploy.py` and pass `bash scripts/check.sh`.

## Plan
## Goal & Non-Goals
- **Goal:** Close four operational/security hardening findings from the repo audit across the root admin CLI, installer swap path, and Funnel systemd unit:
  1. Eliminate intermediate-symlink TOCTOU when validating linked/direct git directories in `src/apex_eyes/cli.py:resolve_host_repo_mount` (P1).
  2. Make `src/apex_eyes/cli.py:cmd_off` fail-closed by attempting all four teardown steps and reporting all failures together (P2).
  3. Run the post-swap Python import smoke check before deleting `BACKUP_DIR` in `deploy/install.sh`, rolling back on failure and handling `BACKUP_DIR` in cleanup (P2).
  4. Switch `deploy/systemd/apex-eyes-funnel.service` from `Type=simple` to `Type=exec` so `execve` failures fail `systemctl start` and trigger CLI rollback (P3).
- **Non-Goals:** No changes to MCP tools, OAuth storage, `browser-badge/`, protected docs (`SPEC.md`, `AGENTS.md`), or `scripts/check.sh`.

## Ordered Steps
1. **Harden gitdir resolution (`src/apex_eyes/cli.py`):**
   - Import `errno` and add private `dir_fd` helpers `_open_rel_dir_nofollow(root, rel_parts, label)` (anchored at `canonical_dev_root` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, closing every intermediate FD on step/error) and `_require_regular_file_at(dir_fd, name, message)` (via `os.lstat(name, dir_fd=dir_fd)` + `stat.S_ISREG`).
   - In `resolve_host_repo_mount` (`cli.py:177-273`), determine `host_git_dir` (and optional `wt_name`) after `_ensure_strictly_within` and `_validate_systemd_bind_path`, then walk `host_git_dir.relative_to(canonical_dev_root).parts` via `_open_rel_dir_nofollow`.
   - Hold `host_git_fd` in a `try/finally`: verify `HEAD` via `dir_fd=host_git_fd`; for linked worktrees, open `worktrees` and `wt_name` with `O_NOFOLLOW | O_DIRECTORY` via `dir_fd` and verify `worktrees/<wt_name>/HEAD`; compute `host_git_dir_id` from `os.fstat(host_git_fd)`.
   - Remove now-unused `_is_real_dir` / `_is_real_file` (`cli.py:118-131`).
2. **Fail-closed teardown (`src/apex_eyes/cli.py`):**
   - Update `cmd_off` (`cli.py:679-700`) to attempt all four steps (`stop FUNNEL_UNIT`, `stop SERVICE_UNIT`, `remove_dropin(dropin_path)`, `daemon-reload`) regardless of earlier `CliError`s, collecting error strings; raise a combined `CliError` without printing the success line if any step failed.
3. **Installer rollback & backup cleanup (`deploy/install.sh`):**
   - Extract `swap_and_verify_install_dir` and `cleanup_install_artifacts` (registered via `trap cleanup_install_artifacts EXIT` in `main`, `install.sh:506-573`).
   - Keep `BACKUP_DIR` intact across the post-swap `"$INSTALL_DIR/.venv/bin/python" -I -c "import apex_eyes"` check; on failure, move broken `$INSTALL_DIR` to `FAILED_DIR` (or `rm -rf`), restore `BACKUP_DIR -> INSTALL_DIR`, clear `BACKUP_DIR`, clean up `FAILED_DIR`, and fail non-zero (for fresh installs, remove broken `$INSTALL_DIR`); delete `BACKUP_DIR` only after the smoke check passes.
   - In `cleanup_install_artifacts`, clean `STAGE_DIR`/`FAILED_DIR`, and if `BACKUP_DIR` still exists, restore `BACKUP_DIR -> INSTALL_DIR` when `$INSTALL_DIR` is absent or remove orphaned `BACKUP_DIR` when `$INSTALL_DIR` exists.
4. **Funnel unit startup semantics (`deploy/systemd/apex-eyes-funnel.service`):**
   - Change `Type=simple` (`apex-eyes-funnel.service:8`) to `Type=exec`.
5. **Regression tests (`tests/test_cli_and_deploy.py`):**
   - Extend `FakeSystemctl` with per-unit `stop_funnel_rc` / `stop_service_rc` overrides and add tests for all four changes.

## Spec-Derived Tests
- `resolve_host_repo_mount`: intermediate symlink swap after `resolve()` fails closed (`ELOOP`), symlinked `worktrees` / `worktrees/<wt_name>` / `HEAD` rejected, and `host_git_dir_id` matches `os.fstat` of the real directory.
- `cmd_off` (and last-repo `cmd_drop`): failure on `stop FUNNEL_UNIT` still runs `stop SERVICE_UNIT`, removes drop-in, and runs `daemon-reload`, exiting `1` with combined errors; multi-step failures surface all step errors; exit code `5` still succeeds.
- `deploy/install.sh`: sourceable offline tests exercising `swap_and_verify_install_dir` and `cleanup_install_artifacts` (upgrade pass removes `BACKUP_DIR`; post-swap smoke-check failure rolls back `BACKUP_DIR -> INSTALL_DIR` with zero leftovers; fresh-install smoke-check failure removes broken `INSTALL_DIR`; cleanup restores `BACKUP_DIR` if `INSTALL_DIR` is missing and deletes orphaned `BACKUP_DIR` otherwise).
- `test_systemd_unit_templates_hardening_invariants`: assert `Type=exec` in and `Type=simple` absent from `apex-eyes-funnel.service`.

## Risks / Follow-Ups
- Keep error message substrings (`"escapes allowed dev root"`, `"strictly inside dev root"`, `"regular HEAD file"`, `"BindReadOnlyPaths"`) compatible with existing CLI tests.
- In `deploy/install.sh`, guard against deleting `BACKUP_DIR` in `cleanup_install_artifacts` if moving a broken `$INSTALL_DIR` aside ever fails (fallback to `rm -rf "$INSTALL_DIR"`, and if that fails, preserve `BACKUP_DIR` by clearing the var before exit).
- Operator upgrade note (handled at release time): `deploy/install.sh` re-installs `apex-eyes-funnel.service` and runs `systemctl daemon-reload` automatically on next upgrade.

## Changes
- deploy/install.sh
- deploy/systemd/apex-eyes-funnel.service
- src/apex_eyes/cli.py
- tests/test_cli_and_deploy.py

## Decisions
- DEC-053: In _open_child_dir_nofollow and _open_rel_dir_nofollow (src/apex_eyes/cli.py), inspected os.lstat(..., dir_fd=...) only inside the ENOTDIR error handler after O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC already failed closed, because Linux openat returns ENOTDIR rather than ELOOP when O_DIRECTORY|O_NOFOLLOW encounters a symlink.
- DEC-054: Extracted swap_and_verify_install_dir and cleanup_install_artifacts in deploy/install.sh using top-level artifact state globals (STAGE_DIR, BACKUP_DIR, FAILED_DIR, TMP_WRAPPER, TMP_ENV) and clearing BACKUP_DIR before returning if removing a broken INSTALL_DIR ever fails so cleanup_install_artifacts cannot delete the preserved backup.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: UNIT-21 satisfies all four audit-hardening items cleanly within the planned 4 files and passes all checks in bash scripts/check.sh (ruff, mypy strict, 114/114 pytest, sensitive-data leak scan). Specifically: (1) resolve_host_repo_mount now walks host_git_dir.relative_to(canonical_dev_root).parts anchored at canonical_dev_root via dir_fd with O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC (properly handling Linux's ENOTDIR on O_DIRECTORY|O_NOFOLLOW symlinks), validates HEAD (and worktrees/<wt_name>/HEAD) via dir_fd, computes host_git_dir_id from os.fstat(host_git_fd), and removes the dead _is_real_dir/_is_real_file helpers; (2) cmd_off attempts all four teardown steps (stop Funnel, stop service, remove_dropin, daemon-reload), aggregates all CliErrors, and fails closed without printing success; (3) deploy/install.sh runs the post-swap Python import smoke check before deleting BACKUP_DIR, rolls back BACKUP_DIR -> INSTALL_DIR (or removes broken fresh installs) on failure while preserving BACKUP_DIR if broken-dir removal fails, and handles BACKUP_DIR/FAILED_DIR in cleanup_install_artifacts; (4) deploy/systemd/apex-eyes-funnel.service uses Type=exec. Offline regression tests cover all four changes thoroughly, including simulated post-resolve symlink swaps and post-open directory replacement confirming os.fstat(host_git_fd).

## Follow-ups
- None.
