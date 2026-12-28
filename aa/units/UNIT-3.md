# UNIT-3: Admin lifecycle CLI, systemd jail templates, & apex-air shell wrappers

## Goal
1. `UNIT-3: Admin lifecycle CLI, systemd jail templates, & apex-air shell wrappers`

## Plan
Implement the `apex-eyes` admin lifecycle CLI (`src/apex_eyes/cli.py`), hardened `systemd` jail unit templates (`apex-eyes.service` and `apex-eyes-funnel.service`), `apexadmin` install/uninstall scripts, `apex-air` `zsh` shell wrappers, and the small `UNIT-1` review carry-forward hardening (`MultiPartException` -> `400` and extra HTTP header/env tests).

### 1. OAuth Store CLI Helpers (`src/apex_eyes/storage.py`)
Add minimal, typed methods on `OAuthStore` (zero schema changes; `PRAGMA user_version` stays `1`):
- `add_redirect_uri(client_id: str, redirect_uri: str) -> ClientRecord`: validate `redirect_uri` via existing `_validate_redirect_uri`, verify `client_id` exists and is active (`revoked_at IS NULL`), insert into `client_redirect_uris` (idempotent or explicit duplicate handling), and return updated `ClientRecord`. Supports registering a discovered callback URI from sanitized authorize warning logs (`aa/DECISIONS.md` #6) without recreating client credentials.
- `list_tokens(*, token_type: TokenType | None = None, include_revoked: bool = False) -> list[TokenRecord]`: return token metadata ordered by `created_at, token_hash` (never plaintext).
- `revoke_token_by_prefix(prefix: str, *, token_type: TokenType | None = None) -> str`: validate `prefix` is at least 8 lowercase hex chars, match active tokens by `token_hash LIKE prefix || '%'`, raise `ValueError` if not found or ambiguous (`>1` match), revoke the matched row, and return its full `token_hash`.
- `revoke_all_tokens(*, token_type: TokenType) -> int`: revoke all active tokens of the given `TokenKind` and return count revoked.

### 2. Admin Lifecycle CLI & Mount Drop-in Manager (`src/apex_eyes/cli.py`, `pyproject.toml`)
- Register `apex-eyes = "apex_eyes.cli:main"` under `[project.scripts]` in `pyproject.toml` (does not alter dependencies or `uv.lock`).
- Structure `src/apex_eyes/cli.py` cleanly around pure, testable components + an injectable `SystemctlRunner` protocol (defaulting to `/usr/bin/systemctl`, zero `shell=True`):
  - **Host repo & linked worktree resolution (`resolve_host_repo_mount`):**
    - Reuse `apex_eyes.workspace.validate_slug` as the single source of truth for slug validation.
    - Verify `<dev_root>/<slug>` via `os.lstat` is a real directory (reject symlinks, missing paths, and non-directories so an unprivileged `apexdev` symlink cannot trick root into bind-mounting arbitrary host paths) and verify its canonical parent equals `dev_root.resolve()`.
    - Inspect `<repo>/.git` via `os.lstat`:
      - Regular directory or absent -> repo mount only (`/home/apexdev/dev/<slug>:/workspace/<slug>:norbind`).
      - Symlink -> reject with explicit error (never follow symlinked `.git`).
      - Regular file (`gitdir: <target>`) -> resolve `<target>` (relative to `<repo>` if relative), canonicalize (`strict=True`), verify real directory:
        - If path ends with `/worktrees/<wt_name>` (validating `wt_name` via `validate_slug`), choose its parent common git dir (`gitdir.parent.parent`) as the host git mount source so `workspace.py`'s Case 1 (`/workspace-git/<slug>/worktrees/<wt_name>`) and git `commondir` (`../..`) work seamlessly.
        - Otherwise choose the resolved `gitdir` directly (matching `workspace.py`'s Case 2).
        - **Security containment guard:** verify BOTH the resolved `gitdir` and chosen host git mount source stay strictly within `dev_root.resolve()`, contain a regular `HEAD` file, and contain no control characters, whitespace, quotes, or `:` (the `systemd` `BindReadOnlyPaths=` separator).
  - **Transient drop-in rendering & parsing (`render_mounts_dropin`, `parse_mounts_dropin`, `write_dropin_atomic`):**
    - Render `/run/systemd/system/apex-eyes.service.d/mounts.conf` with `[Service]` and sorted `BindReadOnlyPaths=<host_repo>:/workspace/<slug>:norbind` plus optional `BindReadOnlyPaths=<host_git>:/workspace-git/<slug>:norbind`.
    - Parse active slugs and git mounts directly from `BindReadOnlyPaths=` lines (single source of truth; no sidecar state file).
    - Write via temp file in the target directory + `os.chmod(..., 0o644)` + `os.replace()` for atomic updates; remove file + empty parent dir on `off`.
  - **Privilege drop for DB subcommands (`_drop_privileges_for_db`):**
    - When `os.geteuid() == 0` and `--service-user` (default `apexeyes`) is non-empty, drop to `apexeyes` (`os.setgroups([])`, `os.setgid`, `os.setuid`, `os.umask(0o077)`) before opening `OAuthStore` in `client`, `pair`, and `kill-token` subcommands so SQLite DB/WAL/SHM files in `/var/lib/apex-eyes` (`0700 apexeyes:apexeyes`) are never created as `root:root`. Skip when already unprivileged (e.g., unit tests).
  - **Subcommands (global `--db-path`, `--dev-root`, `--dropin-path`, `--service-user` with env defaults):**
    - `on <slug>... [--no-funnel]`: validate/deduplicate/sort slugs, resolve mounts, write `mounts.conf` atomically, run `systemctl daemon-reload`, `systemctl restart apex-eyes.service`, and either `systemctl start apex-eyes-funnel.service` or (with `--no-funnel`) stop `apex-eyes-funnel.service`.
    - `drop <slug>`: parse active slugs from `mounts.conf`, validate `<slug>` is mounted, remove it; if empty, perform full `off`; otherwise check whether `apex-eyes-funnel.service` is currently active (`is-active`), re-resolve remaining slugs, rewrite `mounts.conf`, `daemon-reload`, `restart apex-eyes.service`, and re-start `apex-eyes-funnel.service` if it was previously active (compensating for `BindsTo=` stopping Funnel during daemon restart).
    - `off`: stop `apex-eyes-funnel.service` and `apex-eyes.service` (tolerating inactive units), remove `mounts.conf` + empty drop-in dir, `systemctl daemon-reload`.
    - `status [--json]`: query `systemctl show` (`ActiveState`, `SubState`, `ActiveEnterTimestamp`, `RuntimeMaxUSec`) for both units + parse mounted slugs/git-mounts from `mounts.conf`.
    - `client add <name> --redirect-uri <uri>... [--client-id <id>] [--rotate-refresh-tokens] [--json]`
    - `client add-redirect <client_id> <redirect_uri>`
    - `client list [--include-revoked] [--json]` (never displays `secret_hash`)
    - `client revoke <client_id>`
    - `pair [--ttl <seconds>] [--json]` (default `120`)
    - `kill-token issue [--label <label>] [--ttl <seconds>] [--json]`
    - `kill-token list [--include-revoked] [--json]`
    - `kill-token revoke (<hash_prefix> | --all)`

### 3. Systemd Jail Templates, Install/Uninstall Scripts, & `apex-air` Wrappers (`deploy/`)
- **`deploy/systemd/apex-eyes.service`:**
  - `User=apexeyes`, `Group=apexeyes`, `SupplementaryGroups=apexdev`.
  - `EnvironmentFile=-/etc/apex-eyes/apex-eyes.env`.
  - `WorkingDirectory=/opt/apex-eyes`, `ExecStart=/opt/apex-eyes/.venv/bin/python -m apex_eyes`.
  - `Restart=no` (so `POST /shutdown` clean `exit 0` tears down Funnel via `BindsTo=`).
  - `RuntimeMaxSec=7200`, `MemoryMax=512M`, `CPUQuota=50%`.
  - `StateDirectory=apex-eyes`, `StateDirectoryMode=0700`.
  - `TemporaryFileSystem=/workspace:mode=0755,size=1m /workspace-git:mode=0755,size=1m` (ephemeral root-owned mountpoint namespace so `BindReadOnlyPaths` never litters host `/` and `apexeyes` cannot write `/workspace`).
  - `ProtectHome=tmpfs`, `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`, `IPAddressDeny=any`, `IPAddressAllow=localhost`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `LockPersonality=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `UMask=0077`.
  - Intentionally omit `[Install]` so the unit cannot be enabled at boot.
- **`deploy/systemd/apex-eyes-funnel.service`:**
  - `BindsTo=apex-eyes.service`, `After=apex-eyes.service tailscaled.service`, `Requires=tailscaled.service`.
  - `Type=simple`, `ExecStart=/usr/bin/tailscale funnel --https=443 8788`, `ExecStopPost=-/usr/bin/tailscale funnel --https=443 off` (`aa/DECISIONS.md` #7).
  - `Restart=no`, `RuntimeMaxSec=7200`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectHome=yes`, `ProtectSystem=full` (leaves `/run/tailscale/tailscaled.sock` connectable).
  - Intentionally omit `[Install]`.
- **`deploy/apex-eyes.env.example`:**
  - Placeholder-only template (`APEX_EYES_PUBLIC_ORIGIN=https://<APEX_MINI_TS_FQDN>`, `APEX_EYES_HOST=127.0.0.1`, `APEX_EYES_PORT=8788`, etc.).
- **`deploy/install.sh` (executable, root/`apexadmin` only):**
  - Verifies `EUID == 0`; never modifies `/home/apexdev` permissions or Core Bus files.
  - Creates system user/group `apexeyes` if missing; ensures `/var/lib/apex-eyes` (`0700 apexeyes:apexeyes`), `/workspace` and `/workspace-git` (`0755 root:root`), `/etc/apex-eyes` (`0755 root:root`).
  - Installs source (`pyproject.toml`, `uv.lock`, `README.md`, `src/`) cleanly into `/opt/apex-eyes` (`root:root`, unwritable by `apexdev`) and builds `/opt/apex-eyes/.venv` via `uv sync --frozen --no-dev --python /usr/bin/python3` (`UV_PYTHON_DOWNLOADS=never`, optional `--offline` flag) so the interpreter is system `Python 3.13.5` (accessible under `ProtectHome=tmpfs`).
  - Installs `/usr/local/sbin/apex-eyes` (`0755 root:root`) executing `exec /opt/apex-eyes/.venv/bin/python -m apex_eyes.cli "$@"`.
  - Installs unit files into `/etc/systemd/system/`, runs `systemctl daemon-reload`, leaves both units disabled.
  - Initializes `/etc/apex-eyes/apex-eyes.env` (`0644 root:root`) only if absent (accepting `--public-origin` or auto-detecting `tailscale status --json` `Self.DNSName`, falling back to `<APEX_MINI_TS_FQDN>` reminder).
- **`deploy/uninstall.sh` (executable, root/`apexadmin` only):**
  - Stops both services, tolerantly runs `tailscale funnel --https=443 off || true`, removes transient `/run/systemd/system/apex-eyes.service.d/mounts.conf` (and empty parent dir), removes installed `/etc/systemd/system/apex-eyes*.service`, runs `systemctl daemon-reload` and `reset-failed`, removes `/usr/local/sbin/apex-eyes` and `/opt/apex-eyes`, removes empty `/workspace` and `/workspace-git` via `rmdir` only.
  - Preserves `/var/lib/apex-eyes` and `/etc/apex-eyes` unless `--purge` is passed (which removes state, config, and `apexeyes` user). Zero Core Bus edits.
- **`deploy/apex-air/apex-eyes.zsh`:**
  - Sourceable `zsh` functions: `apex-eyes-on`, `apex-eyes-drop`, `apex-eyes-off`, `apex-eyes-status` calling `ssh` to `${APEX_EYES_ADMIN_HOST:-apex-mini-admin}` with safe `zsh` `${(q)arg}` remote argument quoting and conditional `-t` when stdin is a TTY. Zero inbound macOS listeners and zero real hostnames/IPs/usernames.

### 4. Deferred `UNIT-1` Hardening (`src/apex_eyes/oauth.py`, `tests/test_oauth.py`, `tests/test_http_mcp_stub.py`)
- Catch `starlette.formparsers.MultiPartException` in `OAuthService.authorize_post` (returning `400` HTML error page) and `OAuthService.token_endpoint` (returning `400` JSON `invalid_request`).
- Add regression tests for malformed `multipart/form-data` -> `400`, negative/malformed `Content-Length` -> `400`, `APEX_EYES_ALLOWED_HOSTS` env override, and duplicate `Authorization` headers on `/mcp` and `/shutdown` -> `401`.

### 5. Documentation & Verification (`README.md`, `tests/test_cli_and_deploy.py`)
- Update `README.md` (not protected) with current status and concise deploy/CLI/`apex-air` wrapper usage (placeholders only; leave protected `AGENTS.md` untouched for now—note as non-blocking follow-up to populate `AGENTS.md` Release/Install section once `UNIT-4` completes).
- Add `tests/test_cli_and_deploy.py` covering slug validation, symlink rejection, linked worktree `.git` mount resolution + escape/traversal rejection, `mounts.conf` formatting/parsing, `on`/`on --no-funnel`/`drop`/`off`/`status` against fake `systemctl`, all `OAuthStore` CLI subcommands (`client`, `pair`, `kill-token`), privilege-drop behavior, `bash -n` syntax validation of `deploy/*.sh`, and static hardening/invariant checks on the `systemd` unit templates and `apex-air` wrapper script.
- Run `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, sensitive-data leak scan) and confirm 100% pass.

### Non-Blocking Follow-Up
- Update protected `AGENTS.md` ("Release / install steps") once `UNIT-4` (`browser-badge/`) finishes so both `apex-mini` and `apex-air` install steps are recorded together.

## Changes
- README.md
- deploy/apex-air/apex-eyes.zsh
- deploy/apex-eyes.env.example
- deploy/install.sh
- deploy/systemd/apex-eyes-funnel.service
- deploy/systemd/apex-eyes.service
- deploy/uninstall.sh
- pyproject.toml
- src/apex_eyes/cli.py
- src/apex_eyes/oauth.py
- src/apex_eyes/storage.py
- tests/test_cli_and_deploy.py
- tests/test_http_mcp_stub.py
- tests/test_oauth.py

## Decisions
- DEC-005: Caught both starlette.formparsers.MultiPartException and starlette.exceptions.HTTPException around request.form() in OAuthService.authorize_post and token_endpoint because Starlette wraps MultiPartException in HTTPException(400) when 'app' is present in the ASGI scope, ensuring hardened HTML/JSON 400 responses in all paths.
- DEC-006: Validated linked worktree common_git_dir containment strictly inside dev_root (rejecting common_git_dir == dev_root such as <dev_root>/worktrees/<name>) and required regular HEAD files on both resolved_gitdir and common_git_dir so BindReadOnlyPaths cannot be tricked into mounting dev_root or non-git directories.
- DEC-007: Implemented OAuthStore.add_redirect_uri idempotently via INSERT OR IGNORE after validating the URI and verifying the client exists and is active, keeping PRAGMA user_version at 1 with zero schema changes.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT: UNIT-3 cleanly delivers the `/usr/local/sbin/apex-eyes` admin lifecycle and OAuth registry CLI (`src/apex_eyes/cli.py`, `pyproject.toml`), `OAuthStore` CLI helper methods (`src/apex_eyes/storage.py`), hardened `systemd` unit templates (`deploy/systemd/apex-eyes.service`, `deploy/systemd/apex-eyes-funnel.service`), env template (`deploy/apex-eyes.env.example`), root-only install/uninstall scripts (`deploy/install.sh`, `deploy/uninstall.sh`), `apex-air` `zsh` wrappers (`deploy/apex-air/apex-eyes.zsh`), `README.md` deployment docs, and the `UNIT-1` carry-forward `MultiPartException` -> 400 handling and HTTP env/header tests. All `SPEC.md` Hard Invariants and `aa/DECISIONS.md` contracts (#3, #4, #7, #8) are upheld: read-only `norbind` bind mounts, linked worktree `.git` resolution compatible with `workspace.resolve_git_context`, strict root-to-`apexeyes` privilege drop before opening SQLite, no `[Install]` sections, tolerant Funnel `ExecStopPost=-/usr/bin/tailscale funnel --https=443 off`, zero `/home/apexdev` or Core Bus modifications, and zero sensitive inventory. One minor non-blocking cleanup noted (`write_dropin_atomic` `parent.mkdir` error wrapping); remember to update `AGENTS.md` release/install steps once `UNIT-4` adds `browser-badge/` load instructions.

## Follow-ups
- Update protected AGENTS.md ('Release / install steps') once UNIT-4 (browser-badge/) completes so both apex-mini deploy/CLI steps and apex-air unpacked extension install steps are documented together.
