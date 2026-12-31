# apex-eyes — Project Card

> A strictly read-only Streamable HTTP MCP server with static OAuth 2.1, systemd mount isolation, and a zero-injection Brave toolbar kill switch that gives browser-based LLM threads live visibility into selected local repositories.

- **Last updated:** 2026-12-31
- **Status / Version:** Active personal release (v1.0.0)
- **Platforms / Runtime:** Headless Linux (Debian 13, Python 3.13+, `systemd`, `ripgrep`, `git`, Tailscale Funnel) + Brave Browser (unpacked Manifest V3 extension)

---

## The Problem

Browser-based LLM interfaces (`gemini.google.com`, `claude.ai`, `chatgpt.com`) lack safe, real-time visibility into active local repositories without cloud folder sync, manual file uploads, or broad shell-enabled MCP servers. General-purpose MCP servers typically expose write/exec primitives, rely on Dynamic Client Registration, or require loosening OS user isolation—unacceptable on a headless dev host running concurrent local coding agents.

---

## Snapshot

- **Stack & footprint:** Python 3.13+ (`hatchling`) with 4 runtime dependencies (`mcp`, `starlette`, `uvicorn`, `python-multipart`), pure-JS/HTML Manifest V3 browser extension (`browser-badge/`, zero build step or third-party JS dependencies), and hardened `systemd` unit templates (`deploy/systemd/`).
- **Architecture:** Unprivileged jailed daemon bound strictly to `127.0.0.1:8788`, paired with a privileged admin CLI (`src/apex_eyes/cli.py`) that mounts selected repositories read-only (`MS_RDONLY`) via transient `/run` drop-ins and couples a foreground Tailscale Funnel unit via `BindsTo=` with a 2-hour `RuntimeMaxSec` cap.
- **Verification gates:** Single canonical offline check script (`scripts/check.sh`) running `ruff check`, `ruff format --check`, strict `mypy`, a `pytest` suite across 8 test modules (adversarial security, concurrency, OAuth 2.1, SQLite/crypto, MCP tools, HTTP/SSE lifecycle, CLI/deploy, and Manifest V3 extension behavior), and a tracked-repo sensitive-data leak scan.
- **Delivery:** Tagged release `v1.0.0` (with lockstep manifests and `CHANGELOG.md`) verified end-to-end across daemon, Tailscale Funnel, browser LLM OAuth pairing, and Brave toolbar control, with post-release tool ergonomics and read-only `ref` inspection updates active on `main`.

---

## What It Does

- **Five strictly read-only MCP tools:** Exposes `list_workspace`, `read_file`, `search_code`, `git_status`, and `git_diff` over Streamable HTTP (`POST /mcp`) with deterministic Line-1 provenance stamps (`[apex-eyes · repo: <project> · branch: <branch>]`), typed JSON Schema field descriptions, `<2s` working-tree `mtime` drift notices, recent local branch listing in `git_status`, and zero write, patch, exec, or git-mutating paths.
- **Cross-branch `ref` inspection & bounded browsing:** Supports optional read-only `ref` (branch, tag, or commit SHA) in `list_workspace` and `read_file` without switching local `HEAD`, alongside bounded level-order BFS directory traversal (root/subpath depth defaults, collapsed vendor/build/cache directories, 4,000ms / 2,500-entry / 500-path budgets) and parallelized read-only `git` calls.
- **Static OAuth 2.1 + PKCE `S256`:** Manages a SQLite hashed-only registry (`scrypt` client secrets, SHA-256 tokens/codes), exact `redirect_uri` allow-lists, dual `.well-known` discovery endpoints, single-use CLI pairing codes with failure lockout, 5-second single-flight idempotent code exchange, and explicit `404` on `/oauth/register` (no DCR/CIMD).
- **Scoped ephemeral sessions:** Admin CLI mounts one or more repositories read-only, resolves linked git worktrees so read-only git inspection works seamlessly, supports incremental repo dropping or loopback-only mode (`--no-funnel`), and provides 1-command onboarding helpers (`setup client`, `setup widget`) for MCP clients and the browser widget.
- **Zero-injection Brave toolbar widget:** Unpacked MV3 popup (`browser-badge/`) with zero `content_scripts`, zero background polling, and zero telemetry; queries `GET /status` on demand with a dedicated `kill-only` token to show live ON/OFF state and mounted repo chips, and provides a two-click `Kill Switch` → `Confirm Kill?` (3s/`Esc`) control that sends `POST /shutdown` (`exit 0`, tearing down Funnel immediately).

---

## Hardest Technical Problems Solved

- **Defense-in-depth filesystem, git, & `ref` isolation under live writers:** Enforces `O_RDONLY | O_NOFOLLOW` descriptor opens, canonical root containment, uniform secret-path blocking (`.env*`, keys, certs, DBs, `.git/config`), stateful PEM/PGP private-key and secret redaction, lock-free `git` (`--no-optional-locks`, hooks/fsmonitor/unsafe protocols disabled), and fail-closed UTF-8/NUL git config scanning; for `ref` reads, validates ref syntax, resolves canonical 40-hex commit OIDs, enforces `git ls-tree -z` mode checks (rejecting `120000` symlinks and `160000` submodules), and streams `git cat-file blob` through the same 8 KiB binary probe and 10 MiB scan caps.
- **Bounded async lifecycle, traversal, & open-SSE shutdown:** Offloads blocking SQLite, filesystem, and semaphore-bounded `scrypt` work via `asyncio.to_thread`, bounds directory walks against large-repo timeouts via level-order `os.scandir(dir_fd)` BFS caps, caps `/shutdown` concurrency and slow-POST reads (`408`/`503`), drains subprocess stderr safely under a shared `git`/`rg` semaphore, and configures bounded Uvicorn graceful shutdown (`timeout_graceful_shutdown=2`) so open MCP SSE streams cannot hang Funnel teardown.
- **Fail-closed privilege separation & mount verification:** Keeps the developer home directory `700` and requires zero developer `sudo` by staging root-owned installs with `O_NOFOLLOW`, enforcing root-owned `uv`, running the daemon under `systemd` `Type=notify` (`sd_notify`) with `ProtectHome=tmpfs`, and verifying `/proc/<MainPID>/root` mount inodes post-start with automatic fail-closed rollback.
- **MV3 permission prompt & popup race safety:** Persists widget credentials to `chrome.storage.local` *before* calling `chrome.permissions.request(...)` so Brave closing the popup on the permission dialog never loses input, sequences async status/kill requests to prevent stale state overwrites, and revokes orphaned host permissions when origins change.

---

## Architecture & Proof Artifacts

- `SPEC.md` — Complete V1 product, threat-model, security-invariant, tool-cap, and verification contract.
- `src/apex_eyes/tools.py`, `src/apex_eyes/workspace.py`, & `src/apex_eyes/security.py` — Bounded BFS workspace listing, lock-free `ref` streaming, `O_NOFOLLOW` confinement, linked-worktree resolution, fail-closed git config scanning, secret path blocking, and uniform output redaction.
- `src/apex_eyes/oauth.py`, `src/apex_eyes/storage.py`, & `src/apex_eyes/app.py` — Static OAuth 2.1 + PKCE `S256` flows, `0600` SQLite WAL persistence, `GET /status`, `POST /shutdown`, and bounded Streamable HTTP/SSE lifecycle.
- `deploy/systemd/` & `src/apex_eyes/cli.py` — Hardened `systemd` jail templates, `BindsTo=` Funnel coupling, transient read-only bind mounts, and 1-command onboarding CLI.
- `browser-badge/` & `tests/test_adversarial_security.py` — Zero-injection MV3 toolbar widget and offline adversarial security regression suite.

---

## Best Ways to Demo It

- **Live scoped MCP & cross-branch `ref` session (45s):** Start a session on a repository, connect a browser LLM via the 1-command static OAuth pairing helper, and invoke `git_status`, `list_workspace`, and `read_file` (including with a parked branch/tag `ref`) to show deterministic Line-1 provenance stamps without switching local `HEAD` and automatic `.env*` secret blocking.
- **Two-click toolbar kill switch (30s):** Open the pinned Brave toolbar icon to display live ON state and mounted repo chips (confirming zero background traffic until opened), then click `Kill Switch` → `Confirm Kill?` to stop the daemon and immediately tear down Tailscale Funnel.
- **Offline verification walkthrough (30s):** Run `bash scripts/check.sh` to demonstrate linting, formatting, strict type checking, the 8 offline security/OAuth/concurrency/widget test modules, and the sensitive-data leak scan passing cleanly without network access.
