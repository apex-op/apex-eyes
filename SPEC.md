# apex-eyes — V1 Specification

## 1. Product Goal & Core Flows

### Product Goal
Give browser-based LLM threads (`gemini.google.com` primary, with procedural drop-in support for `claude.ai`, `chatgpt.com`, and future MCP clients) near-real-time, strictly read-only visibility into selected active repositories on `apex-mini` without cloud folder sync, manual file uploads, or weakening `apexdev` isolation—paired with an unmistakable in-browser repository badge and a two-click global kill switch.

### Target Environment
- Standalone Tier-3 repository at `/home/apexdev/dev/apex-eyes`.
- Deployed by `apexadmin` to `/opt/apex-eyes` on headless Debian 13 (`apex-mini`, amd64, `systemd 257`, `tailscale 1.106.6`), toggled from macOS (`apex-air`) via `apex-mini-admin` SSH wrappers.
- Paired with an unpacked Brave Manifest V3 browser extension (`browser-badge/`) on `apex-air`.
- **Companion `DESIGN.md`:** Not needed — `apex-eyes` consists of a headless daemon, an admin CLI, and a single injected status pill inside existing third-party web UIs.

### Core V1 Flows
1. **Start & scope a session:** Operator runs `apex-eyes-on <slug...>` from `apex-air` (invoking `/usr/local/sbin/apex-eyes` on `apex-mini` over `apex-mini-admin` SSH). The admin CLI validates each repository slug under `/home/apexdev/dev/`, resolves any linked git worktree parent `.git` directories so read-only git inspection works across worktrees, writes a transient `/run` `systemd` read-only bind-mount drop-in, and starts the jailed `apex-eyes.service` daemon alongside its bound foreground `apex-eyes-funnel.service` (`RuntimeMaxSec=7200`).
2. **Register & pair an MCP client:** Operator registers any browser/MCP client procedurally via `apex-eyes client add <name> --redirect-uri <uri>...` and mints a short-lived, single-use CLI pairing code via `apex-eyes pair`. The client completes static OAuth 2.1 + PKCE `S256` against the daemon and connects over Streamable HTTP (`POST /mcp`).
3. **Live read-only inspection:** The LLM invokes 5 read-only tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`) concurrently across all mounted repositories without colliding with active local `git` or coding-agent writes. Secret paths are blocked before read, and residual secret patterns are redacted from all tool outputs.
4. **In-browser repo badge & two-click global kill switch:** On `apex-air`, the unpacked Brave MV3 extension (`browser-badge/`) detects the deterministic Line-1 stamp emitted by `apex-eyes` tools, renders a muted emerald `[● <project> · Off]` pill in the assistant response action row, and prefixes the browser tab title with `[<project>]`. Clicking `Off` transitions the control to `Kill Funnel?` for 3 seconds; confirming within 3 seconds sends `POST /shutdown` from `service_worker.js` using a dedicated `kill-only` bearer token stored in `chrome.storage.local`, causing the daemon to exit cleanly (`exit 0`) and `systemd` (`BindsTo=`) to tear down Funnel immediately.
5. **Incremental drop, clean stop, loopback mode, & clean removal:** Operator can narrow mounted repos via `apex-eyes-drop <slug>`, stop everything from the terminal via `apex-eyes-off`, use private loopback access via `apex-fwd 8788` with Funnel left off, or run the uninstall script for full clean removal leaving Core Bus completely untouched.

---

## 2. V1 Scope & Out of Scope

### In Scope
- **5 read-only MCP tools:**
  - `list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`.
  - Annotated as read-only, non-destructive, idempotent, and closed-world via MCP tool annotations.
  - Every tool response begins with a deterministic Line-1 stamp: `[apex-eyes · repo: <project> · branch: <branch>]`.
- **Procedural multi-client static OAuth 2.1 registry:**
  - SQLite-backed, CLI-managed client registry with zero hardcoded vendor branches.
  - Multiple exact allow-listed `redirect_uri` entries per client; mandatory PKCE `S256`; RFC 9207 `iss` parameter on authorization responses.
  - Dual `.well-known` discovery routes (`/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`).
  - Single-use CLI pairing code (`apex-eyes pair`) with failure throttling / lockout.
  - SHA-256 hashed access/refresh/kill tokens; non-rotating refresh tokens by default with optional per-client rotation override; 5-second single-flight idempotent `authorization_code` exchange cache; per-client revocation.
- **Defense-in-depth secret blocking & redaction:**
  - `O_RDONLY | O_NOFOLLOW` descriptor opens, canonical path resolution inside mounted workspace roots, NUL-byte binary rejection.
  - Uniform path/glob blocklist across all 5 tools (including `.env*`, private keys/certs, credential files, SQLite/local DBs, `.git/config`, and similar secret stores).
  - Output secret redactor applied uniformly across all 5 tool responses.
- **Concurrency safety with live local agents:**
  - Lock-free git invocations (`git --no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`), with git hooks, fsmonitor, and unsafe/network protocols explicitly disabled.
  - `<2s` file `mtime` drift notice on `read_file` when reading a file modified moments ago.
- **Admin lifecycle CLI, `systemd` jail, & `apex-air` wrappers:**
  - `/usr/local/sbin/apex-eyes` admin CLI for start/mount, drop, stop, status, client CRUD/revocation, pairing code minting, and kill-token issuance.
  - `systemd` unit templates (`apex-eyes.service` and `apex-eyes-funnel.service`), transient `/run` bind-mount drop-ins, and linked git worktree `.git` resolution.
  - Install/uninstall scripts and `apex-air` `~/.zshrc` wrappers (`apex-eyes-on`, `apex-eyes-drop`, `apex-eyes-off`, `apex-eyes-status`).
- **Unpacked Brave MV3 `browser-badge/`:**
  - Procedural site-adapter configuration (`gemini.google.com` primary; structured for clean drop-in of `claude.ai`, `chatgpt.com`, and future web MCP clients).
  - Assistant action-row muted emerald `[● <project> · Off]` pill, `[<project>]` tab title prefixing, LRU-capped `localStorage` thread-to-project mapping.
  - Two-click global kill switch (`Off` -> `Kill Funnel?` within 3s -> `POST /shutdown` via `service_worker.js` using `kill-only` token stored in `chrome.storage.local`).
- **Verification suite:**
  - Automated unit, OAuth 2.1, adversarial security, concurrency, and admin CLI tests plus `scripts/check.sh`.

### Out of Scope
- Any write, patch, edit, delete, shell-execution, or git-mutation tool or endpoint.
- Dynamic Client Registration (`POST /oauth/register` explicitly returns `404`) or external Client ID Metadata Document (CIMD) fetching.
- Persistent `tailscale funnel --bg` configurations surviving reboot or running continuously.
- Inbound network listeners on `apex-air` or Chrome/Brave Web Store publishing.
- Standalone admin web GUI or any edits to Core Bus dotfiles (`~/.tmux.conf`, `apex-tty`, `apex-mux`, `apex-probe`, Samba).

---

## 3. Privacy, Security & Data Contracts

### Network & Telemetry
- Zero telemetry, analytics, external font/CDN loads, or third-party cloud relays.
- Daemon binds `127.0.0.1:8788` only, enforced at the OS level by `systemd` `IPAddressDeny=any` + `IPAddressAllow=localhost`.
- Tailscale Funnel is OFF by default and strictly bounded (`RuntimeMaxSec=7200`, `BindsTo=apex-eyes.service`).
- `browser-badge/` makes zero background network requests; it contacts only the operator-configured `apex-eyes` origin (`https://<APEX_MINI_TS_FQDN>`) upon explicit two-click kill confirmation.

### Data & Permissions
- **Source repo:** `/home/apexdev/dev/apex-eyes` (`775 apexdev:apexdev`).
- **Deployed runtime:** `/opt/apex-eyes` (owned by `root`/`apexadmin`, unwritable by `apexdev`).
- **Persistent state:** `/var/lib/apex-eyes/oauth.sqlite3` inside `/var/lib/apex-eyes` (`0700 apexeyes:apexeyes`). Stores only:
  - Client metadata and `scrypt`-hashed `client_secret`s.
  - SHA-256 hashed access tokens, refresh tokens, and `kill-only` shutdown tokens.
  - Short-lived hashed pairing codes and throttling counters.
- **Transient runtime mounts:** `/run/systemd/system/apex-eyes.service.d/mounts.conf` (cleared/rewritten per session; vanishes on reboot).
- **Verified host directory baseline (never weaken):**
  - `/home/apexdev`: `700 apexdev:apexdev` (must remain `700`; never loosen).
  - `/home/apexdev/dev`: `1775 root:apexdev`.
  - `/home/apexdev/dev/apex-eyes`: `775 apexdev:apexdev`.
- **Placeholders only in tracked files:** `<APEX_MINI_TS_FQDN>`, `<APEX_MINI_TS_IP>`, `<MAC_USER>`, `<OAUTH_REDIRECT_URI>`. Zero real IPs, MACs, tailnet FQDNs, personal usernames, or secrets.

### Verified External Contracts (Fast Lab Completed; Remaining Milestone Gate Checks)
1. **Gemini Web `+ Custom` connector (`aa/DECISIONS.md` #6):** Verified live on `gemini.google.com/customize/connectors` — `+ Custom` accepts MCP server URL, static `client_id`, and `client_secret` directly without DCR; `/oauth/authorize` logs sanitized rejected `redirect_uri` values on first handshake if needed. Remaining Milestone Gate runtime confirmation: live `>1h` refresh-token renewal and 5-second idempotent authorization-code retry behavior against the deployed daemon.
2. **Tailscale `1.106.6` Funnel (`aa/DECISIONS.md` #7):** Verified Funnel ACL readiness, HTTPS cert provisioning, and foreground `tailscale funnel --https=443 8788` teardown behavior (`ExecStopPost=-/usr/bin/tailscale funnel --https=443 off` tolerates an already-removed `:443` handler).
3. **`systemd 257` sandbox over `@dev` `btrfs` (`aa/DECISIONS.md` #8):** Verified `ProtectHome=tmpfs` + `BindReadOnlyPaths=/home/apexdev/dev/<slug>:/workspace/<slug>:norbind` under `DynamicUser=yes` / `User=apexeyes` (`SupplementaryGroups=apexdev`), with `/home/apexdev` hidden, mounted repos strictly `Read-only file system`, cross-user `git` working via explicit `-c safe.directory=<mounted-repo>`, and linked worktree `.git` mounts kept under `/workspace-git/<slug>`.
4. **Gemini Web DOM anchors (`aa/DECISIONS.md` #9):** Verified stable semantic `data-testid` anchors (`response-copy-button` / `response-regenerate-button`, with `aria-label` fallback) instead of obfuscated StyleX classes.

---

## 4. Hard Invariants (Non-Negotiable)

1. **Strict read-only surface:** Mounted repositories are read-only (`MS_RDONLY`), and the MCP server exposes zero write, edit, exec, or git-mutating code paths.
2. **Zero `apexdev` privilege escalation:** `apexdev` never gains `sudo`, `tailscale --operator`, or write access to `/opt/apex-eyes` or `/var/lib/apex-eyes` (host Core Bus policy), and `/home/apexdev` stays `700`.
3. **Zero inbound macOS listeners & zero telemetry:** `apex-air` runs no inbound listener; daemon network access is restricted via `IPAddressDeny=any` + `IPAddressAllow=localhost`; zero telemetry or unsolicited network calls.
4. **Ephemeral reachability & clean bypass:** `apex-eyes-funnel.service` uses `BindsTo=apex-eyes.service`, both units stay disabled at boot, sessions enforce `RuntimeMaxSec=7200`, and uninstall removes the entire module without touching Core Bus.
5. **Auth & secret boundaries:** `/oauth/register` returns `404`; static `redirect_uri` validation is exact-match only; all persisted secrets/tokens are hashed; `kill-only` tokens accepted by `POST /shutdown` are strictly rejected on `/mcp` and vice versa; path blocklist and output redactor apply uniformly across all 5 tools.
6. **No sensitive inventory in repo:** Zero real IPs, MAC addresses, tailnet FQDNs, personal usernames, or tokens anywhere in tracked files or tests.

---

## 5. Provisional Technical Defaults (Verify / Challenge Before Coding)

- **Python & MCP HTTP stack (verified in `UNIT-1`):**
  - Python `>= 3.13` (verified on Debian 13 system `Python 3.13.5` for `/opt/apex-eyes/.venv` so the interpreter remains accessible under `ProtectHome=tmpfs`, compatible with `3.14`); `uv` for local development.
  - `mcp >= 2.4,<3` (verified against `mcp 2.4.1` `MCPServer` Streamable HTTP) wrapped in a pure-ASGI/Starlette application enforcing a `64 KiB` request body cap, strict `Host` header validation, bounded concurrency, no wildcard CORS, custom static OAuth 2.1 routes, and `POST /shutdown`.
- **Storage & cryptography:**
  - Stdlib `sqlite3` (WAL mode, explicit schema versioning).
  - Stdlib `hashlib` (`scrypt` for `client_secret`s, `sha256` for high-entropy tokens/codes), `hmac.compare_digest`, and `secrets`.
- **Tool caps & execution guards:**
  - `list_workspace`: default `max_depth=3`, hard cap `500` paths.
  - `read_file`: hard cap `400` lines / `48 KiB`, first `8 KiB` NUL-byte binary check, `<2s` `mtime` drift notice.
  - `search_code`: invokes `/usr/bin/rg --no-config` with `shell=False`, `3s` timeout, `--max-filesize=1M`, `--max-columns=240`, hard cap `60` matches / `32 KiB`, literal fixed-string (`-F`) search by default.
  - `git_status`: porcelain v2 status plus last 5 commits (lock-free, hooks/fsmonitor/protocols disabled).
  - `git_diff`: `--stat` summary prepended, common lockfiles excluded by default, hard cap `64 KiB`.
- **OAuth ergonomics:**
  - Access token TTL: `1h`.
  - Refresh token TTL: `60d`, non-rotating by default with optional per-client rotation override.
  - Single-use CLI pairing code: `2m` TTL, throttled at 5 failed attempts -> `15m` lockout.
  - Single-flight idempotent `authorization_code` exchange cache: `5s` window to tolerate duplicate browser/connector retries.
- **Browser extension (`browser-badge/`):**
  - Vanilla JavaScript Manifest V3 extension: zero build step, zero npm dependencies, procedural site-adapter registry.

---

## 6. Hardware & Runtime Fit

- **Model / Workload:** Lightweight local HTTP/MCP metadata, file reading, ripgrep search, and read-only git inspection; zero LLM inference on `apex-mini`.
- **Inference Engine / Runtime:** CPython `3.13.5` ASGI server (Streamable HTTP) + `/usr/bin/rg` + `/usr/bin/git` subprocesses.
- **Target Hardware / OS Backend:** `apex-mini` (AMD Ryzen 5 7640HS 6c/12t, 32 GB RAM, headless Debian 13 amd64, `systemd 257`, `btrfs` `@dev` subvolume, `tailscale 1.106.6`).
- **Systemd resource & sandbox bounds:**
  - `MemoryMax=512M`, `CPUQuota=50%`, `RuntimeMaxSec=7200`.
  - `ProtectHome=tmpfs`, `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`.
  - `IPAddressDeny=any`, `IPAddressAllow=localhost`.
- **Fast Lab Verification Status (`aa/DECISIONS.md` #6–#9):**
  1. Consumer Gemini Web `+ Custom` connector static OAuth support: **verified** (live `>1h` refresh and 5s idempotent code retry remain Milestone Gate runtime checks).
  2. `tailscale 1.106.6` Funnel ACL readiness, cert provisioning, and foreground teardown: **verified**.
  3. `systemd 257` `ProtectHome=tmpfs` + `BindReadOnlyPaths` over `@dev` `btrfs` + cross-user `git` (`safe.directory`) + `/workspace-git/<slug>` linked worktree `.git` strategy: **verified**.
  4. Live `gemini.google.com` response action-row semantic `data-testid` anchors for `browser-badge/`: **verified**.

---

## 7. Verification Expectations

### Mechanical Checks (`scripts/check.sh`)
- Python linting, formatting, and static type checks (`ruff`, `mypy` or configured checker).
- Full `pytest` suite covering:
  - Static OAuth 2.1 + PKCE `S256`, RFC 9207 `iss`, `.well-known` discovery, `404` on `/oauth/register`, pairing-code lockout, 5s idempotent code exchange, refresh tokens, per-client revocation, and `kill-only` vs. MCP token isolation.
  - All 5 read-only MCP tools (output caps, Line-1 deterministic stamp, `mtime` drift notice, lock-free git flags, literal ripgrep defaults).
  - Adversarial security suite (symlink escape, path traversal, `..` normalization, binary files, `.env*`/key/DB/`.git/config` blocking, output redaction, >64 KiB bodies, invalid `Host` headers).
  - Concurrency tests verifying lock-free reads alongside concurrent git/file writes.
  - Admin CLI unit tests (slug validation, linked worktree `.git` mount generation, transient drop-in formatting).
- Manifest V3 schema and JS syntax validation for `browser-badge/`.
- Tracked-repo sensitive-data leak scan (rejecting real IPs, MACs, tailnet FQDNs, or secret patterns).

### Acceptance Criteria (End-to-End)
1. **Scoped read-only session:** Starting `apex-eyes-on <slug>` from `apex-air` exposes only the selected repo(s) read-only over Funnel, completes OAuth 2.1 pairing from the browser LLM client, and serves all 5 tools with the deterministic Line-1 stamp while blocking secret paths and redacting leaked patterns.
2. **In-browser badge & kill switch:** In Brave on `apex-air`, `browser-badge/` renders `[● <project> · Off]` on responses with the Line-1 stamp, prefixes the tab title with `[<project>]`, and a two-click `Off` -> `Kill Funnel?` confirmation cleanly exits the daemon (`exit 0`) and immediately terminates Tailscale Funnel.
3. **Host isolation & concurrency:** `/home/apexdev` remains `700`, `apexdev` gains zero privileges, active local `git` / coding-agent writes in the mounted repo proceed without lock contention, and `apex-eyes-off` or `RuntimeMaxSec=7200` leaves Funnel completely off.
4. **Clean uninstall:** Running the uninstall script removes `/opt/apex-eyes`, `/usr/local/sbin/apex-eyes`, units, and transient `/run` drop-ins with zero impact on Core Bus (`tmux`, SSH, `apex-fwd`, or existing services).
