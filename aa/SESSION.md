# SESSION — apex-eyes

## Status
Full-repo pre-`v1.1.0` audit completed (`2026-12-31`); queued `UNIT-20`..`UNIT-22` (15 findings: 4 P1, 8 P2, 3 P3) ahead of `v1.1.0` `gorelease`.

## Next
- UNIT-20: Harden git worktree/submodule confinement, PEM redactor, and atomic refresh grant
  - Pin `GIT_DIR` (fallback `git_ctx.repo.root / ".git"`), `GIT_WORK_TREE` (fallback `git_ctx.repo.root`), and `-c core.bare=false` in `src/apex_eyes/workspace.py` (`_build_git_readonly_cmd_and_env`) so repo `.git/config` `core.worktree` cannot escape `/workspace/<slug>` on normal repos (P1).
  - Add `-c status.submoduleSummary=false` and `-c diff.submodule=short` in `src/apex_eyes/workspace.py` and pass `--ignore-submodules=all` in `git_status` and `git_diff` (`src/apex_eyes/tools.py`) to block submodule recursion, filter bypass, and orphaned child git processes (P1).
  - Replace `_PEM_COMPLETE_RE`, `_PEM_ORPHAN_END_RE`, and `_PEM_TRUNCATED_RE` in `src/apex_eyes/security.py` (`redact_secrets`) with a single `O(N)` pass over a combined `BEGIN|END` marker `finditer()` preserving complete, orphaned-END, and truncated-BEGIN redaction semantics (P2).
  - Consolidate refresh-token verification, optional rotation, and access-token insertion in `src/apex_eyes/storage.py` and `src/apex_eyes/oauth.py` into a single `BEGIN IMMEDIATE` `OAuthStore.refresh_grant(...)` transaction (P2).
  - Enforce `len(candidate) <= _MAX_GIT_REF_LENGTH` on `git_diff(base=...)` in `src/apex_eyes/tools.py` (P3) and reject bare `#` (`"#" in uri`) and `0x7F` (DEL) in `_validate_redirect_uri` in `src/apex_eyes/storage.py` (P3).
  - Add regression tests across `tests/test_adversarial_security.py`, `tests/test_tools.py`, `tests/test_oauth.py`, and `tests/test_storage_crypto.py` and pass `bash scripts/check.sh`.
- UNIT-21: Harden root CLI worktree TOCTOU, fail-closed teardown, installer rollback, and Funnel unit
  - Walk `host_git_dir.relative_to(canonical_dev_root).parts` anchored at `canonical_dev_root` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `dir_fd` in `src/apex_eyes/cli.py` (`resolve_host_repo_mount`), verify `HEAD` (and `worktrees/<wt_name>/HEAD`) via `dir_fd`, and take `host_git_dir_id` from `os.fstat(final_fd)` to eliminate intermediate-symlink TOCTOU (P1).
  - Make `cmd_off` in `src/apex_eyes/cli.py` fail-closed by attempting all four teardown steps (`stop` Funnel, `stop` service, `remove_dropin`, `daemon-reload`), collecting errors, and raising a combined `CliError` if any step failed (P2).
  - In `deploy/install.sh`, run the post-swap `"$INSTALL_DIR/.venv/bin/python" -I -c "import apex_eyes"` smoke check before deleting `BACKUP_DIR` (rolling back `BACKUP_DIR -> INSTALL_DIR` on failure) and handle `BACKUP_DIR` in `cleanup()` (P2).
  - Switch `deploy/systemd/apex-eyes-funnel.service` from `Type=simple` to `Type=exec` so `execve` failures fail `systemctl start` and trigger rollback (P3).
  - Add/update offline regression tests in `tests/test_cli_and_deploy.py` and pass `bash scripts/check.sh`.
- UNIT-22: Harden Brave widget error honesty, permissions, A11y, and public-repo checks [ALLOW: scripts/check.sh]
  - Add `INTERNAL_ERROR` and `TIMEOUT_ERROR` to `KILL_ERROR_CODES` in `browser-badge/shared.js`, emit them for `chrome.runtime.lastError`, unexpected `service_worker.js` handler/storage errors, and 5s `AbortError` timeouts (`browser-badge/service_worker.js`, `browser-badge/popup.js`), and render honest `Error` / `Timed out` states instead of false-safe `OFF` while keeping fast connection failures (`NETWORK_ERROR`) and `502`/`504` mapped to `OFF` (P1).
  - Reconcile orphaned host permissions against `status.permissionPattern` on `refreshStatus()` and/or `chrome.permissions.onAdded` in `browser-badge/service_worker.js`, and check `revokeHostPermissions()` return value so `Clear` reports partial cleanup honestly when revocation fails (P2).
  - Keep `#status-message` (`role="status" aria-live="polite"`) mounted in the accessibility tree in `browser-badge/popup.html` and `browser-badge/popup.js` (collapsing empty height via CSS instead of `hidden`/`display: none`), restore focus to `#settings-toggle` when `#grant-host-btn` hides, and focus `#origin-input` after `Clear` (P2).
  - Fix `README.md` Quick Local Verification to use `uv sync --frozen` (noting `--offline --python /usr/bin/python3` for offline Debian 13 hosts), use `uv run --offline --frozen python` (or `python3`) in `scripts/check.sh`, and broaden `scripts/check.sh` leak-scan patterns for hyphenated `sk-*` keys (`[A-Za-z0-9_-]{20,}`), PGP `PRIVATE KEY BLOCK` headers, and Tailscale IPv6 ULAs (`fd7a:115c:a1e0:`) (P2).
  - Add/update offline regression tests in `tests/test_browser_badge.py` (and leak-scan coverage if applicable) and pass `bash scripts/check.sh`.

## Carry-Forward
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional future unit: add read-only `ref` support to `search_code` (e.g., via `git grep`) if needed.
- Operator follow-up on apex-air: `rsync` `browser-badge/` to `~/.config/apex-eyes/browser-badge` and load that local copy in `brave://extensions` so it persists across Mac restarts.
- Release follow-up: cut `v1.1.0` via `gorelease` in a fresh thread (lockstep version bump + `CHANGELOG.md` + `PROJECT_CARD.md` + tag) before flipping `apex-op/apex-eyes` public.
