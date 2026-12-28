# Changelog

All notable changes to `apex-eyes` are documented in this file.

## [v1.0.0] — 2026-12-28

Initial V1 release verified end-to-end on `apex-mini` (Debian 13) and `apex-air` (macOS + Brave).

### Added
- **Read-only MCP server (`POST /mcp`):** Streamable HTTP server exposing 5 strictly read-only tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`) with deterministic Line-1 provenance stamps (`[apex-eyes · repo: <project> · branch: <branch>]`), `O_RDONLY | O_NOFOLLOW` traversal, secret path blocking (`.env*`, keys, certs, DBs, `.git/config`), output secret redaction, `<2s` file `mtime` drift notices, and lock-free `git` across main repos and linked worktrees.
- **Static OAuth 2.1 + PKCE `S256` & control endpoints:** SQLite hashed-only registry (`scrypt` client secrets, `sha256` tokens/codes), exact `redirect_uri` allow-lists, dual `.well-known` discovery routes, single-use CLI pairing codes with lockout, 5-second single-flight idempotent authorization-code exchange, `/oauth/register` returning `404` (no DCR/CIMD), plus `kill-only`-authenticated `GET /status` and `POST /shutdown`.
- **Admin CLI, `systemd` jail, & deployment scripts:** `/usr/local/sbin/apex-eyes` for session start/drop/stop/status, client CRUD/revocation, pairing, kill-token management, and 1-command onboarding helpers (`setup client`, `setup widget`); jailed `apex-eyes.service` + bound `apex-eyes-funnel.service` (`BindsTo=`, `RuntimeMaxSec=7200`, `MS_RDONLY` bind mounts, loopback-only `127.0.0.1:8788`); `deploy/install.sh` and `deploy/uninstall.sh`; and `deploy/apex-air/apex-eyes.zsh` operator shortcuts.
- **Toolbar-first Brave MV3 widget (`browser-badge/`):** Zero-injection popup extension (no `content_scripts`, zero background polling, zero telemetry) styled with Apex Slate tokens and glowing greenish-blue eye toolbar icons, featuring 1-click Save before `chrome.permissions.request(...)`, auto-collapsed Settings, on-demand `GET /status` ON/OFF + mounted repo chips, and a two-click `Kill Switch` → `Confirm Kill?` (3s/`Esc`) global Funnel kill switch.

### Security & Hardening
- **Daemon & SQLite lifecycle (`UNIT-8`):** Bounded Uvicorn graceful shutdown (`timeout_graceful_shutdown=2`) against open SSE streams, slow-POST timeout (`408`), isolated `/shutdown` concurrency cap (`503`), `asyncio.to_thread` offloading + bounded `scrypt` concurrency, bounded subprocess stderr draining with shared `git`/`rg` semaphore, and `0700`/`0600` SQLite DB/WAL/SHM permissions with periodic expiry pruning.
- **Git config & secret isolation (`UNIT-9`):** Fail-closed UTF-8 and NUL-byte validation for git `[filter]` and `[include]`/`[includeIf]` inspection alongside strict path blocking and redaction.
- **Installer & `systemd` sandbox hardening (`UNIT-10`):** Isolated Python (`-I`), `%` specifier blocking, root-owned `uv` enforcement (`/usr/local/bin/uv`) with `O_NOFOLLOW` atomic staging, `Type=notify` `sd_notify` readiness + `/proc/<MainPID>/root` mount verification with fail-closed rollback, strict `EnvironmentFile=`, and verified `uninstall.sh --purge` exit codes.
- **Brave widget race & permission hygiene (`UNIT-11`):** Request sequencing (`statusRequestSeq`/`runId`), orphaned host permission cleanup via `chrome.permissions.getAll()`, honest `503` reporting, stale auth-error recovery, accessibility (`Escape` handling, `aria-live="polite"`, focus restoration), and storage error guards.
