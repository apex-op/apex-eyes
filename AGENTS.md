# AGENTS.md — apex-eyes

Repository instructions for coding agents working in `/home/apexdev/dev/apex-eyes`.
State directory (`<state-dir>`): `aa/`.

## Authoritative References
- Global Engineering Principles apply across all units unless `SPEC.md` or this file explicitly specifies stricter rules.
- `SPEC.md` is the product, security, and verification contract. Read the relevant sections of `SPEC.md`, `aa/SESSION.md`, and `aa/DECISIONS.md` before changing code.

## Non-Negotiable Repo Invariants (from `SPEC.md`)
1. **Strict read-only MCP surface:** Zero write, edit, patch, delete, shell-execution, or git-mutating code paths in the MCP server or tool layer. Mounted workspaces are read-only (`MS_RDONLY`).
2. **Zero `apexdev` privilege escalation:** Never assume or require `sudo` for `apexdev`, never use `tailscale --operator=apexdev`, and never loosen `/home/apexdev` permissions (stays `700 apexdev:apexdev`). Privileged install/lifecycle actions belong to `apexadmin` via `/usr/local/sbin/apex-eyes` and `systemd`.
3. **Zero inbound macOS listeners:** `apex-air` never runs an inbound server or listener; `browser-badge/` makes zero background network calls and only initiates outbound requests to the configured `apex-eyes` origin upon explicit user action (on-demand `GET /status` when the user opens the toolbar popup, and `POST /shutdown` upon explicit two-click confirmation, both authenticated with a `kill-only` token).
4. **Zero telemetry:** No analytics, crash reporters, external CDN fetches, or cloud relays. Daemon sockets bind `127.0.0.1:8788` only (`IPAddressDeny=any`, `IPAddressAllow=localhost`).
5. **No sensitive inventory in tracked files:** Never commit real IP addresses, MAC addresses, tailnet FQDNs, personal usernames, tokens, or secrets. Use placeholders only: `<APEX_MINI_TS_FQDN>`, `<APEX_MINI_TS_IP>`, `<MAC_USER>`, `<OAUTH_REDIRECT_URI>`.

## Workflow & Check Gate
- Unit workflow state lives in `aa/` (`aa/SESSION.md`, `aa/DECISIONS.md`, `aa/LEDGER.md`, `aa/units/`).
- Canonical check gate: `bash scripts/check.sh` (runs `ruff check`, `ruff format --check`, `mypy`, `pytest`, and the tracked-repo sensitive-data leak scan).

## Escalation Triggers (`NEED_DECISION`)
Stop and escalate to the Operator before proceeding if a change would:
- Hit any standard `aa-loop` trigger (unsettled product/UX rule, missing external contract/wire format/test oracle, scope expansion, or destructive action).
- Bend or weaken any `SPEC.md` Hard Invariant.
- Add any write, file-mutation, shell-exec, or git-mutation tool or endpoint.
- Enable Dynamic Client Registration (DCR) or external Client ID Metadata Document (CIMD) fetching.
- Modify Core Bus dotfiles or shared host tooling (`~/.tmux.conf`, `apex-tty`, `apex-mux`, `apex-probe`, Samba).
- Introduce unapproved runtime dependencies or build toolchains.

## Operator Build / Run / Release
- **Distribution target:** Personal/local deployment on `apex-mini` and `apex-air`.
  - `apex-mini`: `apexadmin` installs runtime and units to `/opt/apex-eyes`, `/usr/local/sbin/apex-eyes`, and `/etc/systemd/system/`.
  - `apex-air`: Unpacked Brave Manifest V3 extension loaded directly from `browser-badge/`.
- **Local env / SDK prerequisites (zero secrets):**
  - `apex-mini`: `Python >= 3.13` (Debian 13 system `Python 3.13.5` for the deployed `/opt/apex-eyes/.venv`), `uv`, `ripgrep`, `git`, `systemd`, `tailscale`.
  - `apex-air`: Brave Browser (for unpacked MV3 `browser-badge/`) and existing `apex-mini-admin` SSH access for operator toggles.
- **Dev / run commands:**
  - Sync dev environment: `uv sync --offline --python /usr/bin/python3`
  - Run canonical check gate: `bash scripts/check.sh`
  - Run daemon locally (loopback only): `APEX_EYES_DB_PATH=/tmp/apex-eyes-dev.sqlite3 uv run --offline --frozen python -m apex_eyes` (`/var/lib/apex-eyes/oauth.sqlite3` remains the strict production default).
- **Version / changelog sources:** `pyproject.toml` (`project.version`), `src/apex_eyes/__init__.py` (`__version__`), `browser-badge/manifest.json` (`version`), and the root `apex-eyes` entry in `uv.lock` (keep in lockstep); `CHANGELOG.md` (`vX.Y.Z` tag convention).
- **Release / install steps:**
  - `apex-mini` (`apexadmin`): one-time `ufw allow in on tailscale0 to any port 443 proto tcp`, Tailscale ACL allowing `apex-air` -> `apex-mini:443` with Funnel enabled, and root-owned `uv` binary at `/usr/local/bin/uv` (`sudo install -m 0755 -o root -g root /home/apexdev/.local/bin/uv /usr/local/bin/uv`); install or upgrade via absolute path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /usr/local/bin/uv` (preserves `/home/apexdev` `700`); manage lifecycle/clients via `/usr/local/sbin/apex-eyes`; uninstall via `sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh`.
  - `apex-air` (`macOS`): source `deploy/apex-air/apex-eyes.zsh` in `~/.zshrc` and load (or click **Reload** after upgrades) unpacked `browser-badge/` in `brave://extensions`.
- **Post-change sync & operator reminders:**
  - Keep `README.md` (Upgrade & Troubleshooting) authoritative whenever CLI, auth, or deploy behavior changes so `apex-pipeline` stays a thin pointer with zero command duplication.
  - When MCP tool schemas/descriptions change (`src/apex_eyes/mcp_server.py` or `src/apex_eyes/tools.py`), remind the Operator that Gemini Web may require a one-time `apex-eyes pair` re-link after upgrading (and an optional check of any Gemini-side skill instructions).
  - Only when Mac `apex-eyes-*` shortcuts or host boundaries change, flag the corresponding update in `~/dev/agy-config/skills/apex-pipeline/SKILL.md` and `/home/apexdev/dev/apex-agentic-pipeline/LIVE-SETUP.md`.
