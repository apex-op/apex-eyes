# UNIT-10: Admin CLI, systemd sandbox, & install hardening

## Goal
Remediate all 8 `UNIT-10` audit findings across the admin CLI, `systemd` service unit, install/uninstall scripts, config origin validation, `README.md`, and offline tests while leaving `AGENTS.md` and `SPEC.md` untouched (`AGENTS.md:42` deferred to the post-hardening Milestone Gate).

## Plan
1. **Tighten `validate_public_origin` (`src/apex_eyes/config.py`):** Enforce ASCII-only lowercase `http://`/`https://`, reject forbidden characters (`?`, `#`, `@`, `\`, quotes, `<`, `>`, whitespace/control chars), validate ports cleanly (`ValueError`-safe, rejecting empty and leading-zero ports via canonical netloc match), reject IPv6 zone IDs, and enforce valid IP or RFC ASCII DNS hostname labels (rejecting all-numeric final labels).
2. **Stdlib `sd_notify` + `Type=notify` (`src/apex_eyes/__main__.py`, `deploy/systemd/apex-eyes.service`):** Implement stdlib `AF_UNIX`/`SOCK_DGRAM` `sd_notify` and `NotifyUvicornServer(uvicorn.Server)` emitting `READY=1` only after `super().startup()` succeeds (`self.started`) and `STOPPING=1` on `shutdown()`, popping `NOTIFY_SOCKET` before startup. Update `apex-eyes.service` to `Type=notify`, `NotifyAccess=main`, `TimeoutStartSec=30`, strict `EnvironmentFile=/etc/apex-eyes/apex-eyes.env` (no `-`), and `ExecStart=/opt/apex-eyes/.venv/bin/python -I -m apex_eyes`.
3. **Admin CLI hardening (`src/apex_eyes/cli.py`):** Add `"%"` to `_SYSTEMD_FORBIDDEN_CHARS`; capture pre-validated `(st_dev, st_ino)` for host repo and optional linked-worktree git dir; add `_query_service_main_pid`, injectable `ProcRootResolver`, `_verify_mounted_identities` checking `/proc/<MainPID>/root/workspace/<slug>` and `/workspace-git/<slug>`, and fail-closed `_rollback_session` wrapping post-write steps in `cmd_on`/`cmd_drop`; fail loudly in `cmd_drop` when `apex-eyes.service` is inactive; separate active `mounts` from `stale_mounts` in `cmd_status`.
4. **Hardened `deploy/install.sh` & `README.md`:** Use `"$PYTHON_BIN" -I` everywhere and `-I` in atomic `/usr/local/sbin/apex-eyes` wrapper; add sourceable `validate_uv_bin` (strict root-owned non-writable regular executable + ancestor walk), `validate_public_origin_arg` (fail-fast + existing-env warning + auto-detected DNS validation), `stage_source_tree` (`O_NOFOLLOW`/`dir_fd` rejecting symlinks), and `rewrite_venv_paths`; build staged `.venv` with `uv sync --frozen --no-dev --no-editable` and swap into `/opt/apex-eyes` via `mv -T` with backup restore; update `README.md` for root-owned `/usr/local/bin/uv`.
5. **Hardened `deploy/uninstall.sh` `--purge`:** Guard `main` with `BASH_SOURCE[0]`, extract `remove_service_user_and_group`, remove `2>/dev/null || true`, and allow only exit codes `0` and `6` from `userdel`/`groupdel`.
6. **Tests:** Add offline regression coverage in `tests/test_http_mcp_stub.py` and `tests/test_cli_and_deploy.py`.

## Changes
```
 README.md                        |  12 +-
 deploy/install.sh                | 464 +++++++++++++++++++++---
 deploy/systemd/apex-eyes.service |   8 +-
 deploy/uninstall.sh              | 119 ++++---
 src/apex_eyes/__main__.py        |  44 ++-
 src/apex_eyes/cli.py             | 206 +++++++++--
 src/apex_eyes/config.py          |  48 ++-
 tests/test_cli_and_deploy.py     | 748 ++++++++++++++++++++++++++++++++++++++-
 tests/test_http_mcp_stub.py      | 166 ++++++++-
 9 files changed, 1679 insertions(+), 136 deletions(-)
```

## Decisions
- **DEC-025 (2026-12-28):** Implemented systemd readiness signaling (`READY=1` after bind+listen, `STOPPING=1` on shutdown) using stdlib `socket` (`AF_UNIX`/`SOCK_DGRAM`) in `NotifyUvicornServer(uvicorn.Server)` with zero added dependencies, popping `NOTIFY_SOCKET` before startup so child `git`/`rg` subprocesses never inherit it.
- **DEC-026 (2026-12-28):** Adopted fail-closed `_rollback_session` (stop Funnel, stop service, remove `mounts.conf`, `daemon-reload`) across `cmd_on` and `cmd_drop` whenever service restart, post-start `/proc/<MainPID>/root` `(st_dev, st_ino)` identity verification, or Funnel start/stop fails.
- **DEC-027 (2026-12-28):** Hardened `deploy/install.sh` to require a root-owned, non-group/world-writable regular `uv` binary (preferring `/usr/local/bin/uv`), reject symlinks in `$SOURCE_DIR` via `O_NOFOLLOW`/`dir_fd`, and stage `/opt/apex-eyes` atomically using `uv sync --frozen --no-dev --no-editable` with safe `mv -T` swap.

## Checks & Results
- `bash scripts/check.sh` — PASS (exit 0):
  - `ruff check`: `All checks passed!`
  - `ruff format --check`: `20 files already formatted`
  - `mypy`: `Success: no issues found in 20 source files`
  - `pytest`: `83 passed in 7.93s`
  - `sensitive-data leak scan`: `Sensitive-data leak scan passed.`
- `bash -n deploy/install.sh && bash -n deploy/uninstall.sh` — PASS (exit 0)

## Review
- Verdict: `ACCEPT` (round 1; zero `blocker` or `major` findings).
- Minor non-blocking notes recorded by reviewer:
  - `deploy/install.sh:547-555`: post-swap `import apex_eyes` check runs after `rm -rf "$BACKUP_DIR"`; running it before deleting `$BACKUP_DIR` would allow backup restore on post-swap failure.
  - `deploy/install.sh:404-410,457-459`: explicit empty `--public-origin ""` falls through to Tailscale auto-detection; tracking `PUBLIC_ORIGIN_SET` would reject empty values explicitly.
  - Non-blocking test gaps: direct unit test for `rewrite_venv_paths` and direct assertions for `sd_notify` abstract (`@name`) socket delivery and `NOTIFY_SOCKET` env removal.

## Follow-ups
- Post-hardening Milestone Gate: update `AGENTS.md:42` from `--uv-bin /home/apexdev/.local/bin/uv` to root-owned `/usr/local/bin/uv`, install root-owned `/usr/local/bin/uv` on `apex-mini`, re-deploy via `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /usr/local/bin/uv`, and verify live `Type=notify` startup + post-start mount verification.
- Optional minor polish (non-blocking): move post-swap `import apex_eyes` before `rm -rf "$BACKUP_DIR"` and reject explicit empty `--public-origin ""` in `deploy/install.sh`.
