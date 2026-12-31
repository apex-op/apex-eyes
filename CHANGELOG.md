# Changelog

All notable changes to `apex-eyes` are documented in this file.

## [Unreleased]

### Added
- **Cross-branch read-only `ref` inspection:** Optional `ref` parameter (branch, tag, or commit SHA) on `list_workspace` and `read_file` to inspect parked branches without switching local `HEAD`—enforcing canonical 40-hex commit OID resolution via `git rev-parse`, `git ls-tree -z` mode checks (allowing regular files `100644`/`100755` and trees `040000` while rejecting/skipping symlinks `120000` and submodules `160000`), uniform secret-path blocking before git execution, and bounded `git cat-file blob` streaming.
- **Public repository readiness:** Root MIT `LICENSE`, PEP 639 package metadata and repository URLs in `pyproject.toml`, redesigned `README.md` with Mermaid architecture diagram, 5-tool capability table, threat model, and offline quick-verification instructions, plus cleaned `AGENTS.md`.

### Changed
- **Workspace listing & tool ergonomics:** Hardened `list_workspace` with bounded level-order BFS over `os.scandir(dir_fd)` (root depth `1` / subpath depth `2` / clamped `1..5`, 22 collapsed vendor/build/cache directories, `4,000 ms` / `2,500` visited / `500` emitted hard caps), upgraded `[Apex Eyes]` MCP tool descriptions and JSON Schemas, added up to 8 most-recently-committed local branches to `git_status`, and parallelized independent git subprocess calls via `asyncio.gather`.
- **Brave MV3 popup UX polish (`browser-badge/`):** Unified 348px card layout, aligned header inset, collapsed empty status area with calm `"No active session."` copy, and an inline **Grant Host Permission** CTA with gesture-safe permission requests and orphaned host-permission cleanup.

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
