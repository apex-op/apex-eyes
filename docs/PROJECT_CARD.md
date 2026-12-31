# apex-eyes — Project Card

> A provider-agnostic, ephemeral, OS-jailed, strictly read-only MCP server over Tailscale Funnel with multi-client OAuth 2.1 and a global one-way browser kill switch that lets any standard browser LLM safely inspect live local repositories alongside active coding agents.

- **Last updated:** 2026-12-31
- **Status / Version:** Active personal release (v1.0.0)
- **License:** MIT
- **Platforms / Runtime:** Headless Linux (Debian 13, Python 3.13+, `systemd`, `ripgrep`, `git`, Tailscale Funnel) + Brave/Chrome (unpacked Manifest V3 toolbar widget)

---

## The Problem

Browser-based AI chats (`gemini.google.com`, `claude.ai`, `chatgpt.com`) cannot see live local codebases without manual file uploads, cloud folder sync, or permissive always-on MCP servers. Off-the-shelf MCP servers typically expose write/shell tools, rely on open client registration, or require loosening host user isolation—unacceptable on a dev machine running active local coding agents.

---

## Snapshot

- **Stack & footprint:** Python 3.13+ (`hatchling`) with just 4 runtime dependencies (`mcp`, `starlette`, `uvicorn`, `python-multipart`), a zero-dependency vanilla-JS Manifest V3 extension (`browser-badge/`), and hardened `systemd` units (`deploy/systemd/`).
- **Defense-in-depth architecture:** Unprivileged jailed daemon bound strictly to `127.0.0.1:8788`, paired with a privileged admin CLI (`src/apex_eyes/cli.py`) that bind-mounts chosen repos read-only (`MS_RDONLY`) per session and couples Tailscale Funnel via `BindsTo=` with a 2-hour auto-stop (`RuntimeMaxSec`).
- **Verification gates:** Single offline check gate (`scripts/check.sh`) running `ruff check`, `ruff format --check`, strict `mypy`, an 8-module `pytest` suite (adversarial security, concurrency, OAuth 2.1, SQLite/crypto, MCP tools, HTTP/SSE lifecycle, CLI/deploy, and MV3 widget), and a tracked-repo sensitive-data leak scan.
- **Delivery:** Shipped `v1.0.0` (lockstep manifests + `CHANGELOG.md`) verified end-to-end across daemon, Tailscale Funnel, browser OAuth pairing, and the Brave toolbar widget, with post-release tool ergonomics, cross-branch `ref` inspection, and widget UX polish on `main`.

---

## What It Does

- **Live read-only codebase inspection:** Standard Streamable HTTP (`POST /mcp`) server exposing 5 read-only MCP tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`) with deterministic Line-1 repo/branch stamps, `<2s` file-change notices, automatic secret blocking/redaction, and zero write, edit, or shell-exec paths.
- **Cross-branch `ref` reads without touching `HEAD`:** Optional `ref` parameters on `list_workspace` and `read_file` inspect parked branches, tags, or commits while local agents keep editing the working tree—backed by lock-free `git`, parallelized git calls, and bounded directory walks so large repos never time out.
- **Global, provider-agnostic one-way kill-switch widget:** Lightweight Manifest V3 toolbar extension (`browser-badge/`, zero chat-page injection, zero vendor coupling, zero background polling or telemetry) works globally regardless of which AI chat is open—showing live ON/OFF status and mounted repo chips on demand, plus a two-click `Kill Switch` → `Confirm Kill?` button that cuts server access immediately and can never turn sessions on or mount repos.
- **Zero-lock-in multi-client OAuth 2.1 & ephemeral access:** Zero vendor lock-in or hardcoded provider logic—issues isolated static OAuth 2.1 + PKCE `S256` credentials with independent per-client revocation for Gemini, Claude, ChatGPT, or any standard MCP client (explicit `404` on `/oauth/register`, hashed-only SQLite secrets, strict `kill-only` token isolation), fronted by an OFF-by-default Tailscale Funnel with a 2-hour auto-stop (or `--no-funnel` loopback mode).
- **Two-sided agent skills & guidance:** Pairs embedded MCP server instructions (`src/apex_eyes/mcp_server.py`) with companion skills on both sides—a browser-LLM skill for navigating opaque custom tool namespaces, fast parallel turn-1 handshakes, and parked-branch inspection, alongside a local workstation agent skill for session toggling and privilege-safe troubleshooting when either side gets stuck.

---

## Hardest Technical Problems Solved

- **OS-enforced containment & safe `ref` reads under live writers:** Layers `systemd` isolation (`MS_RDONLY` mounts, `ProtectHome=tmpfs`, `IPAddressDeny=any`/`IPAddressAllow=localhost`, `700` dev home dir with zero dev `sudo`) with `O_NOFOLLOW` opens, uniform secret-path blocking (`.env*`, keys, certs, DBs, `.git/config`), stateful PEM redaction, lock-free `git`, fail-closed config scanning, and `git ls-tree -z`/`cat-file` blob streaming that rejects symlinks (`120000`) and submodules (`160000`).
- **Bounded async lifecycle & instant Funnel teardown:** Offloads blocking SQLite, filesystem, and `scrypt` work to worker threads, bounds wide/deep walks via level-order `os.scandir(dir_fd)` BFS caps (4s / 2,500 entries / 500 paths), caps slow-POST and `/shutdown` concurrency, and sets bounded Uvicorn shutdown (`2s`) so open MCP SSE streams cannot hang Tailscale Funnel teardown.
- **Fail-closed privilege separation & mount verification:** Stages root-owned installs via `O_NOFOLLOW` with root-owned `uv`, resolves linked git worktrees read-only, uses `systemd` `Type=notify` readiness, and verifies `/proc/<MainPID>/root` mount inodes post-start with automatic rollback on any mismatch.
- **MV3 permission-prompt & popup race safety:** Persists widget credentials to `chrome.storage.local` *before* calling `chrome.permissions.request(...)` so Brave closing the popup on the permission dialog never loses input, sequences async requests against stale state overwrites, and revokes orphaned host permissions when origins change.

---

## Architecture & Proof Artifacts

- `SPEC.md` — Complete V1 product contract, threat model, hard security invariants, and tool bounds.
- `src/apex_eyes/tools.py`, `src/apex_eyes/workspace.py`, & `src/apex_eyes/security.py` — Five read-only MCP tools, bounded BFS listing, lock-free `ref` streaming, `O_NOFOLLOW` confinement, secret blocking, and output redaction.
- `src/apex_eyes/oauth.py`, `src/apex_eyes/storage.py`, & `src/apex_eyes/app.py` — Vendor-neutral multi-client static OAuth 2.1 + PKCE `S256`, per-client revocation, `0600` SQLite WAL store, token-isolated `GET /status` & `POST /shutdown`, and bounded HTTP/SSE lifecycle.
- `deploy/systemd/` & `src/apex_eyes/cli.py` — Hardened `systemd` jail templates, `BindsTo=` Funnel coupling, transient read-only bind mounts, and 1-command onboarding CLI.
- `browser-badge/` & `tests/test_adversarial_security.py` — Zero-injection, provider-agnostic one-way MV3 kill-switch widget and offline adversarial security regression suite.

---

## Best Ways to Demo It

- **Live read-only & cross-branch session (45s):** Start a scoped repo session from the host CLI, pair any standard MCP client (Gemini, Claude, ChatGPT, etc.) via 1-command static OAuth setup, and inspect both working-tree status and a parked branch via `ref` without switching local `HEAD`—plus watch `.env*` secret reads get blocked automatically.
- **One-way browser kill switch (30s):** Click the pinned Brave toolbar icon to see live ON status and mounted repo chips (confirming zero background traffic until clicked), then hit `Kill Switch` → `Confirm Kill?` to stop the daemon and tear down Tailscale Funnel immediately.
- **Offline security & test gate (30s):** Run `bash scripts/check.sh` to watch linting, formatting, strict type checking, all 8 offline test modules (security, OAuth, concurrency, CLI/deploy, and MV3 widget), and the sensitive-data leak scan pass cleanly with zero network access.
