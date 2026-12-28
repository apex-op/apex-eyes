# apex-eyes

Near-real-time, strictly read-only MCP visibility into selected active repositories on `apex-mini` for browser-based LLM threads—paired with an unmistakable browser repository badge and two-click global kill switch.

See [SPEC.md](SPEC.md) for the V1 architecture, security invariants, scope, and verification plan.

## Current Status
- `UNIT-1`: Core Python package (`apex_eyes`), static OAuth 2.1 server (DCR/CIMD disabled, PKCE `S256`, single-use pairing code with lockout, 5-second single-flight idempotent code exchange, non-rotating/optional-rotating refresh tokens), SQLite hashed-only store, hardened ASGI middleware, `POST /shutdown` (`kill-only` token), and Streamable HTTP `/mcp` mount.
- `UNIT-2`: Five strictly read-only MCP tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`) with Line-1 deterministic stamp, `O_RDONLY | O_NOFOLLOW` traversal, uniform path blocklist and output secret redaction, `<2s` `mtime` drift notice, and lock-free git with linked worktree `/workspace-git/<slug>` support.
- `UNIT-3`: Admin lifecycle CLI (`/usr/local/sbin/apex-eyes`), hardened `systemd` jail templates (`deploy/systemd/`), root-only install/uninstall scripts (`deploy/install.sh`, `deploy/uninstall.sh`), and `apex-air` `zsh` wrappers (`deploy/apex-air/apex-eyes.zsh`).
- `UNIT-4`: Unpacked Brave MV3 `browser-badge/` extension (scheduled next).

## Development & Verification
- Sync local environment (Python 3.13+): `uv sync --offline --python /usr/bin/python3`
- Run full check gate (`ruff`, `mypy`, `pytest`, sensitive-data leak scan): `bash scripts/check.sh`
- Run daemon locally on loopback (`127.0.0.1:8788`): `uv run --offline --frozen python -m apex_eyes`

## Deployment (`apex-mini` via `apexadmin`)
1. Install runtime, `/usr/local/sbin/apex-eyes`, and disabled `systemd` units:
   - `sudo deploy/install.sh --public-origin https://<APEX_MINI_TS_FQDN>`
   - Pass `--offline` if wheels are pre-cached or `--uv-bin /path/to/uv` if `uv` is not on root's `PATH`.
   - Review `/etc/apex-eyes/apex-eyes.env` (template in `deploy/apex-eyes.env.example`).
2. Register an OAuth client, mint a pairing code, or issue a `kill-only` token:
   - `sudo /usr/local/sbin/apex-eyes client add "Gemini" --redirect-uri <OAUTH_REDIRECT_URI>`
   - `sudo /usr/local/sbin/apex-eyes client add-redirect <client_id> <OAUTH_REDIRECT_URI>`
   - `sudo /usr/local/sbin/apex-eyes pair --ttl 120`
   - `sudo /usr/local/sbin/apex-eyes kill-token issue --label browser-badge`
   - `sudo /usr/local/sbin/apex-eyes kill-token list`
   - `sudo /usr/local/sbin/apex-eyes kill-token revoke <hash_prefix>` (or `--all`)
3. Toggle repository mounts and Funnel:
   - `sudo /usr/local/sbin/apex-eyes on <slug...>` (add `--no-funnel` for loopback-only via `apex-fwd 8788`)
   - `sudo /usr/local/sbin/apex-eyes drop <slug>`
   - `sudo /usr/local/sbin/apex-eyes status` (or `--json`)
   - `sudo /usr/local/sbin/apex-eyes off`
4. Clean removal (Core Bus untouched):
   - `sudo deploy/uninstall.sh` (preserves `/var/lib/apex-eyes` and `/etc/apex-eyes`; add `--purge` to delete state, config, and the `apexeyes` user).

## `apex-air` Shell Wrappers (`macOS` `zsh`)
Source `deploy/apex-air/apex-eyes.zsh` from `~/.zshrc` (defaults to SSH host `apex-mini-admin`, override via `APEX_EYES_ADMIN_HOST`):
- `apex-eyes-on <slug...> [--no-funnel]`
- `apex-eyes-drop <slug>`
- `apex-eyes-status [--json]`
- `apex-eyes-off`
