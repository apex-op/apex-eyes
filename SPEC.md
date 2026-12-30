# apex-eyes — V1 Specification

## 1. Product Goal & Core Flows

### Product Goal
Give browser-based LLM threads (`gemini.google.com` primary, with procedural drop-in support for `claude.ai`, `chatgpt.com`, and future MCP clients) near-real-time, strictly read-only visibility into selected active repositories on `apex-mini` without cloud folder sync, manual file uploads, or weakening `apexdev` isolation—paired with a zero-injection toolbar-first Brave popup widget displaying live daemon status/mounted repositories and a two-click global kill switch.

### Target Environment
- Standalone Tier-3 repository at `/home/apexdev/dev/apex-eyes`.
- Deployed by `apexadmin` to `/opt/apex-eyes` on headless Debian 13 (`apex-mini`, amd64, `systemd 257`, `tailscale 1.106.6`), toggled from macOS (`apex-air`) via `apex-mini-admin` SSH wrappers.
- Paired with an unpacked, zero-injection Brave Manifest V3 toolbar popup widget (`browser-badge/`) on `apex-air`.
- **Companion `DESIGN.md`:** Not needed — `apex-eyes` consists of a headless daemon, an admin CLI, and a minimal toolbar-first Brave popup widget styled with the `aa-design` `apex-slate` theme.

### Core V1 Flows
1. **Start & scope a session:** Operator runs `apex-eyes-on <slug...>` from `apex-air` (invoking `/usr/local/sbin/apex-eyes` on `apex-mini` over `apex-mini-admin` SSH). The admin CLI validates each repository slug under `/home/apexdev/dev/`, resolves any linked git worktree parent `.git` directories so read-only git inspection works across worktrees, writes a transient `/run` `systemd` read-only bind-mount drop-in, and starts the jailed `apex-eyes.service` daemon alongside its bound foreground `apex-eyes-funnel.service` (`RuntimeMaxSec=7200`).
2. **Register & pair an MCP client:** Operator registers any browser/MCP client procedurally via `/usr/local/sbin/apex-eyes` (`client add`, `pair`, or 1-command onboarding helper subcommands printing ready-to-paste MCP Server URL, Client ID, Client Secret, pairing code, or Brave widget Origin + `kill-only` token). The client completes static OAuth 2.1 + PKCE `S256` against the daemon and connects over Streamable HTTP (`POST /mcp`).
3. **Live read-only inspection:** The LLM invokes 5 read-only tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`) concurrently across all mounted repositories without colliding with active local `git` or coding-agent writes. Every tool response begins with a deterministic Line-1 stamp (`[apex-eyes · repo: <project> · branch: <branch>]`) for unambiguous repo/branch provenance in LLM tool outputs. Secret paths are blocked before read, and residual secret patterns are redacted from all tool outputs.
4. **Toolbar-first Brave widget & two-click global kill switch:** On `apex-air`, the unpacked Brave MV3 extension (`browser-badge/`, zero `content_scripts` / zero JavaScript injection into third-party chat pages, Apex Slate glowing greenish-blue eye toolbar icons wired from `browser-badge/icons/` into `manifest.json`, and `aa-design` `apex-slate` popup styling) provides 1-click Save (persisting `origin` and `kill-only` token to `chrome.storage.local` **before** calling `chrome.permissions.request(...)` so Brave's permission prompt closing the popup never discards inputs) and collapses Origin/Token setup fields behind a Settings toggle once configured. Clicking open the toolbar popup triggers an on-demand (zero background polling) `GET /status` request using the `kill-only` bearer token to display live ON/OFF status and currently mounted repository slugs. Clicking **`Kill Switch`** transitions the control to **`Confirm Kill?`** for 3 seconds (`Esc` or timeout cancels); confirming within 3 seconds sends `POST /shutdown` from `service_worker.js` using the `kill-only` token, causing the daemon to exit cleanly (`exit 0`) and `systemd` (`BindsTo=`) to tear down Funnel immediately.
5. **Incremental drop, clean stop, loopback mode, & clean removal:** Operator can narrow mounted repos via `apex-eyes-drop <slug>`, stop everything from the terminal via `apex-eyes-off`, use private loopback access via `apex-fwd 8788` with Funnel left off, or run the uninstall script for full clean removal leaving Core Bus completely untouched.

---

## 2. V1 Scope & Out of Scope

### In Scope
- **5 read-only MCP tools:**
  - `list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`.
  - Annotated as read-only, non-destructive, idempotent, and closed-world via MCP tool annotations.
  - Every tool response begins with a deterministic Line-1 stamp: `[apex-eyes · repo: <project> · branch: <branch>]` for unambiguous repo/branch provenance in LLM tool outputs.
- **Procedural multi-client static OAuth 2.1 registry & control endpoints:**
  - SQLite-backed, CLI-managed client registry with zero hardcoded vendor branches.
  - Multiple exact allow-listed `redirect_uri` entries per client; mandatory PKCE `S256`; RFC 9207 `iss` parameter on authorization responses.
  - Dual `.well-known` discovery routes (`/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`).
  - Single-use CLI pairing code (`apex-eyes pair`) with failure throttling / lockout.
  - SHA-256 hashed access/refresh/kill tokens; non-rotating refresh tokens by default with optional per-client rotation override; 5-second single-flight idempotent `authorization_code` exchange cache; per-client revocation.
  - Strictly read-only, `kill-only`-authenticated `GET /status` returning only minimal status metadata (active state and currently mounted repository slugs — zero file contents, zero host filesystem paths, `Cache-Control: no-store`, strict `Host` validation) alongside `kill-only`-authenticated `POST /shutdown`.
- **Defense-in-depth secret blocking & redaction:**
  - `O_RDONLY | O_NOFOLLOW` descriptor opens, canonical path resolution inside mounted workspace roots, NUL-byte binary rejection.
  - Uniform path/glob blocklist across all 5 tools (including `.env*`, private keys/certs, credential files, SQLite/local DBs, `.git/config`, and similar secret stores).
  - Output secret redactor applied uniformly across all 5 tool responses.
- **Concurrency safety with live local agents:**
  - Lock-free git invocations (`git --no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`), with git hooks, fsmonitor, and unsafe/network protocols explicitly disabled.
  - `<2s` file `mtime` drift notice on `read_file` when reading a file modified moments ago.
- **Admin lifecycle CLI, `systemd` jail, & `apex-air` wrappers:**
  - `/usr/local/sbin/apex-eyes` admin CLI for start/mount, drop, stop, status, client CRUD/revocation, pairing code minting, kill-token issuance, and 1-command onboarding helper subcommands printing ready-to-paste setup values (MCP Server URL, Client ID, Client Secret, pairing code, or Brave widget Origin + `kill-only` token).
  - `systemd` unit templates (`apex-eyes.service` and `apex-eyes-funnel.service`), transient `/run` bind-mount drop-ins, and linked git worktree `.git` resolution.
  - Root-only install/uninstall scripts (invoked via absolute path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh` so `apexadmin` never needs to `cd` into `700` `/home/apexdev`), documented one-time host networking prerequisites (`ufw` `443/tcp` on `tailscale0` only and Tailscale ACL `apex-air` -> `apex-mini:443`), and `apex-air` `~/.zshrc` wrappers (`apex-eyes-on`, `apex-eyes-drop`, `apex-eyes-off`, `apex-eyes-status`).
- **Unpacked Brave MV3 `browser-badge/` (toolbar-first popup widget):**
  - Zero `content_scripts` / zero JavaScript injection into third-party chat pages (`gemini.google.com`, `claude.ai`, `chatgpt.com`).
  - Apex Slate glowing greenish-blue eye toolbar icons (`browser-badge/icons/` wired into `manifest.json`) and `aa-design` `apex-slate` popup styling.
  - 1-click Save persisting `origin` and `kill-only` token to `chrome.storage.local` before `chrome.permissions.request(...)`, collapsing Origin/Token setup fields behind a Settings toggle once configured.
  - On-demand (zero background polling — runs only when the user explicitly opens the toolbar popup) `GET /status` request using the `kill-only` bearer token displaying live ON/OFF status and currently mounted repository slugs.
  - Two-click global kill switch (**`Kill Switch`** -> **`Confirm Kill?`** within 3s, `Esc` or timeout cancels -> `POST /shutdown` via `service_worker.js` using the `kill-only` token).
- **Verification suite:**
  - Automated unit, OAuth 2.1, `GET /status` auth isolation, adversarial security, concurrency, admin CLI / installer, and offline Node MV3 popup tests plus `scripts/check.sh`.

### Out of Scope
- Any write, patch, edit, delete, shell-execution, or git-mutation tool or endpoint.
- Dynamic Client Registration (`POST /oauth/register` explicitly returns `404`) or external Client ID Metadata Document (CIMD) fetching.
- Third-party chat page DOM scraping or JavaScript injection (`content_scripts` on `gemini.google.com`, `claude.ai`, `chatgpt.com`) — superseded in V1 by the toolbar-first popup widget (`DEC-011`).
- Persistent `tailscale funnel --bg` configurations surviving reboot or running continuously.
- Inbound network listeners on `apex-air` or Chrome/Brave Web Store publishing.
- Standalone admin web GUI or any edits to Core Bus dotfiles (`~/.tmux.conf`, `apex-tty`, `apex-mux`, `apex-probe`, Samba).

---

## 3. Privacy, Security & Data Contracts

### Network & Telemetry
- Zero telemetry, analytics, external font/CDN loads, or third-party cloud relays.
- Daemon binds `127.0.0.1:8788` only, enforced at the OS level by `systemd` `IPAddressDeny=any` + `IPAddressAllow=localhost`.
- Tailscale Funnel is OFF by default and strictly bounded (`RuntimeMaxSec=7200`, `BindsTo=apex-eyes.service`).
- **One-time host networking prerequisites (`apex-air` <-> `apex-mini` HTTPS reachability):** `ufw` allowing `443/tcp` on `tailscale0` only (`ufw allow in on tailscale0 to any port 443 proto tcp`) and Tailscale ACL allowing `apex-air` -> `apex-mini:443`.
- `browser-badge/` injects zero scripts into third-party pages and makes zero background network requests; it contacts only the operator-configured `apex-eyes` origin (`https://<APEX_MINI_TS_FQDN>` or loopback `http://127.0.0.1:8788`) upon explicit user action: on-demand `GET /status` when the user opens the toolbar popup, and `POST /shutdown` upon explicit two-click kill confirmation (both authenticated with a `kill-only` bearer token).

### Data & Permissions
- **Source repo:** `/home/apexdev/dev/apex-eyes` (`775 apexdev:apexdev`).
- **Deployed runtime:** `/opt/apex-eyes` (owned by `root`/`apexadmin`, unwritable by `apexdev`), installed via absolute path (`sudo /home/apexdev/dev/apex-eyes/deploy/install.sh ...`) so `apexadmin` never needs to `cd` into `700` `/home/apexdev`.
- **Persistent state:** `/var/lib/apex-eyes/oauth.sqlite3` inside `/var/lib/apex-eyes` (`0700 apexeyes:apexeyes`). Stores only:
  - Client metadata and `scrypt`-hashed `client_secret`s.
  - SHA-256 hashed access tokens, refresh tokens, and `kill-only` shutdown/status tokens.
  - Short-lived hashed pairing codes and throttling counters.
- **Transient runtime mounts:** `/run/systemd/system/apex-eyes.service.d/mounts.conf` (cleared/rewritten per session; vanishes on reboot).
- **Minimal status payload (`GET /status`):** Returns only active state and currently mounted repository slugs — zero file contents, zero host filesystem paths, `Cache-Control: no-store`, and strict `Host` validation.
- **Verified host directory baseline (never weaken):**
  - `/home/apexdev`: `700 apexdev:apexdev` (must remain `700`; never loosen).
  - `/home/apexdev/dev`: `1775 root:apexdev`.
  - `/home/apexdev/dev/apex-eyes`: `775 apexdev:apexdev`.
- **Placeholders only in tracked files:** `<APEX_MINI_TS_FQDN>`, `<APEX_MINI_TS_IP>`, `<MAC_USER>`, `<OAUTH_REDIRECT_URI>`. Zero real IPs, MACs, tailnet FQDNs, personal usernames, or secrets.

### Verified External Contracts (Fast Lab & Live Milestone Gate Verified)
1. **Gemini Web `+ Custom` connector (`aa/DECISIONS.md` #6, `DEC-011`):** Verified live on `gemini.google.com/customize/connectors` — `+ Custom` accepts MCP server URL, static `client_id`, and `client_secret` directly without DCR, completes live static OAuth 2.1 + PKCE `S256` pairing against the deployed daemon, and runs read-only tools end-to-end (`/oauth/authorize` logs sanitized rejected `redirect_uri` values if needed). Live testing also confirmed Gemini summarizes tool outputs rather than always rendering raw Line-1 stamps verbatim in DOM text, motivating the toolbar-first popup widget pivot (`DEC-011`) while retaining the Line-1 stamp in all MCP tool responses for LLM provenance. Remaining long-horizon runtime check: `>1h` refresh-token renewal during an extended live session.
2. **Tailscale `1.106.6` Funnel & host firewall (`aa/DECISIONS.md` #7, `DEC-012`):** Verified Funnel ACL readiness, HTTPS cert provisioning, foreground `tailscale funnel --https=443 8788` teardown behavior (`ExecStopPost=-/usr/bin/tailscale funnel --https=443 off` tolerates an already-removed `:443` handler), and one-time host networking prerequisites (`ufw` `443/tcp` on `tailscale0` only and Tailscale ACL `apex-air` -> `apex-mini:443`).
3. **`systemd 257` sandbox over `@dev` `btrfs` (`aa/DECISIONS.md` #8, `DEC-012`):** Verified `ProtectHome=tmpfs` + `BindReadOnlyPaths=/home/apexdev/dev/<slug>:/workspace/<slug>:norbind` under `DynamicUser=yes` / `User=apexeyes` (`SupplementaryGroups=apexdev`), with `/home/apexdev` staying `700` and hidden, mounted repos strictly `Read-only file system`, cross-user `git` working via explicit `-c safe.directory=<mounted-repo>`, linked worktree `.git` mounts kept under `/workspace-git/<slug>`, and absolute-path `sudo /home/apexdev/dev/apex-eyes/deploy/install.sh` installation without `cd`ing into `/home/apexdev`.
4. **Toolbar-first Brave MV3 popup widget (`DEC-011`, superseding #2 and #9):** Live Milestone Gate evaluation superseded third-party Gemini DOM injection (`content_scripts` / `data-testid` scraping) with a zero-injection toolbar-first popup widget using 1-click Save (persisting to `chrome.storage.local` before `chrome.permissions.request(...)`), on-demand `GET /status`, and two-click **`Kill Switch`** -> **`Confirm Kill?`**.

---

## 4. Hard Invariants (Non-Negotiable)

1. **Strict read-only surface:** Mounted repositories are read-only (`MS_RDONLY`), and the MCP server exposes zero write, edit, exec, or git-mutating code paths.
2. **Zero `apexdev` privilege escalation:** `apexdev` never gains `sudo`, `tailscale --operator`, or write access to `/opt/apex-eyes` or `/var/lib/apex-eyes` (host Core Bus policy), and `/home/apexdev` stays `700`.
3. **Zero inbound macOS listeners & zero telemetry:** `apex-air` runs no inbound listener; daemon network access is restricted via `IPAddressDeny=any` + `IPAddressAllow=localhost`; zero telemetry or unsolicited network calls.
4. **Ephemeral reachability & clean bypass:** `apex-eyes-funnel.service` uses `BindsTo=apex-eyes.service`, both units stay disabled at boot, sessions enforce `RuntimeMaxSec=7200`, and uninstall removes the entire module without touching Core Bus.
5. **Auth & secret boundaries:** `/oauth/register` returns `404`; static `redirect_uri` validation is exact-match only; all persisted secrets/tokens are hashed; `kill-only` tokens are accepted **only** on `GET /status` and `POST /shutdown` and strictly rejected on `/mcp`, while MCP access tokens are strictly rejected on both `GET /status` and `POST /shutdown`; `GET /status` returns only minimal status metadata (active state and mounted repository slugs — zero file contents, zero host filesystem paths, `Cache-Control: no-store`, strict `Host` validation); path blocklist and output redactor apply uniformly across all 5 tools.
6. **No sensitive inventory in repo:** Zero real IPs, MAC addresses, tailnet FQDNs, personal usernames, or tokens anywhere in tracked files or tests.

---

## 5. Provisional Technical Defaults (Verify / Challenge Before Coding)

- **Python & MCP HTTP stack (verified in `UNIT-1`):**
  - Python `>= 3.13` (verified on Debian 13 system `Python 3.13.5` for `/opt/apex-eyes/.venv` so the interpreter remains accessible under `ProtectHome=tmpfs`, compatible with `3.14`); `uv` for local development.
  - `mcp >= 2.4,<3` (verified against `mcp 2.4.1` `MCPServer` Streamable HTTP) wrapped in a pure-ASGI/Starlette application enforcing a `64 KiB` request body cap, strict `Host` header validation, bounded concurrency, no wildcard CORS, custom static OAuth 2.1 routes, `GET /status`, and `POST /shutdown`.
- **Storage & cryptography:**
  - Stdlib `sqlite3` (WAL mode, explicit schema versioning).
  - Stdlib `hashlib` (`scrypt` for `client_secret`s, `sha256` for high-entropy tokens/codes), `hmac.compare_digest`, and `secrets`.
- **Tool caps & execution guards:**
  - `list_workspace`: level-order BFS using `os.scandir(dir_fd)` on the working tree (never following symlinks or exposing special files) or lock-free `git ls-tree -z` when optional `ref` (branch, tag, or commit SHA) is provided without switching local `HEAD`; strictly validates `ref` (rejecting leading `-`, control characters, whitespace, `:`, `..`, `@{`, >256 chars, and unsafe characters) and resolves it via `git rev-parse --verify --end-of-options <ref>^{commit}` to a canonical 40-hex commit OID; enforces `is_blocked_path` before git execution and on every entry, allowing only regular files (`100644`/`100755`) and trees (`040000`) while rejecting/skipping symlinks (`120000`) and submodules (`160000`); defaults to `max_depth=1` at root (`""`/`"."`) and `max_depth=2` on non-empty subpaths, with explicit `max_depth` clamped to `1..5`; collapses heavy vendor/build/cache directories (`node_modules`, `.venv`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.remotion`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.vite`, `.parcel-cache`, `.cache`, `dist`, `build`, `coverage`, `venv`, `target`, `.pnpm-store`, `Pods`, `DerivedData`) during traversal unless explicitly targeted via `path` while keeping `.git` strictly blocked; bounded by a `4,000ms` monotonic wall-clock budget, `2,500` visited entries, and `500` emitted paths returning sorted partial output with explicit truncation footers.
  - `read_file`: hard cap `400` lines / `48 KiB`, first `8 KiB` NUL-byte binary check, `10 MiB` pre-`start_line` scan limit, stateful PEM/PGP private-key block tracking, uniform secret redaction, and `<2s` `mtime` drift notice on working-tree reads; optional `ref` (branch, tag, or commit SHA) validates `is_blocked_path` before git execution, resolves `ref` via lock-free `git rev-parse --verify --end-of-options <ref>^{commit}` to a canonical 40-hex commit OID, verifies regular blob mode (`100644`/`100755`) via `git ls-tree -z` while rejecting directories, symlinks (`120000`), and submodules (`160000`), and streams the blob via bounded `git cat-file blob` with the same `8 KiB` binary probe, `10 MiB` scan limit, PEM tracking, redaction, and `400 lines / 48 KiB` output cap (omitting the `<2s` `mtime` drift note on immutable git objects).
  - `search_code`: invokes `/usr/bin/rg --no-config` with `shell=False`, `3s` timeout, `--max-filesize=1M`, `--max-columns=240`, hard cap `60` matches / `32 KiB`, literal fixed-string (`-F`) search by default.
  - `git_status`: porcelain v2 status, last 5 commits, and up to 8 most-recently-committed local branches via lock-free `git for-each-ref` (hooks/fsmonitor/protocols disabled; independent git subprocess calls parallelized via `asyncio.gather`).
  - `git_diff`: `--stat` summary prepended, common lockfiles excluded by default, hard cap `64 KiB` (independent git subprocess calls parallelized via `asyncio.gather`).
- **OAuth ergonomics:**
  - Access token TTL: `1h`.
  - Refresh token TTL: `60d`, non-rotating by default with optional per-client rotation override.
  - Single-use CLI pairing code: `2m` TTL, throttled at 5 failed attempts -> `15m` lockout.
  - Single-flight idempotent `authorization_code` exchange cache: `5s` window to tolerate duplicate browser/connector retries.
- **Browser extension (`browser-badge/`):**
  - Vanilla JavaScript Manifest V3 toolbar-first popup extension: zero `content_scripts`, zero build step, zero npm dependencies, `aa-design` `apex-slate` popup theme, glowing greenish-blue eye toolbar icons (`browser-badge/icons/` wired into `manifest.json`), 1-click Save before `chrome.permissions.request(...)`, on-demand `GET /status` on popup open, and two-click **`Kill Switch`** -> **`Confirm Kill?`** (3s) via `service_worker.js`.

---

## 6. Hardware & Runtime Fit

- **Model / Workload:** Lightweight local HTTP/MCP metadata, file reading, ripgrep search, and read-only git inspection; zero LLM inference on `apex-mini`.
- **Inference Engine / Runtime:** CPython `3.13.5` ASGI server (Streamable HTTP) + `/usr/bin/rg` + `/usr/bin/git` subprocesses.
- **Target Hardware / OS Backend:** `apex-mini` (AMD Ryzen 5 7640HS 6c/12t, 32 GB RAM, headless Debian 13 amd64, `systemd 257`, `btrfs` `@dev` subvolume, `tailscale 1.106.6`).
- **Systemd resource & sandbox bounds:**
  - `MemoryMax=512M`, `CPUQuota=50%`, `RuntimeMaxSec=7200`.
  - `ProtectHome=tmpfs`, `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`.
  - `IPAddressDeny=any`, `IPAddressAllow=localhost`.
- **Fast Lab / Live Verification Status (`aa/DECISIONS.md` #6–#9, `DEC-011`, `DEC-012`):**
  1. Consumer Gemini Web `+ Custom` connector static OAuth 2.1 pairing & live read-only MCP tool execution: **verified live** (long-horizon `>1h` refresh renewal remains an extended-session runtime check).
  2. `tailscale 1.106.6` Funnel ACL readiness, cert provisioning, foreground teardown, and one-time `ufw` `443/tcp on tailscale0` + Tailscale ACL `apex-air` -> `apex-mini:443` HTTPS reachability: **verified live**.
  3. `systemd 257` `ProtectHome=tmpfs` + `BindReadOnlyPaths` over `@dev` `btrfs` + cross-user `git` (`safe.directory`) + `/workspace-git/<slug>` linked worktree `.git` strategy + absolute-path `sudo deploy/install.sh` preserving `/home/apexdev` `700`: **verified live**.
  4. Toolbar-first Brave MV3 popup widget (`DEC-011`, superseding #9's in-page Gemini DOM anchors): **decided & contracted** after live Milestone Gate evaluation; replaces third-party `content_scripts` injection with on-demand `GET /status` + two-click **`Kill Switch`** -> **`Confirm Kill?`**.

---

## 7. Verification Expectations

### Mechanical Checks (`scripts/check.sh`)
- Python linting, formatting, and static type checks (`ruff`, `mypy` or configured checker).
- Full `pytest` suite covering:
  - Static OAuth 2.1 + PKCE `S256`, RFC 9207 `iss`, `.well-known` discovery, `404` on `/oauth/register`, pairing-code lockout, 5s idempotent code exchange, refresh tokens, per-client revocation, and strict `kill-only` vs. MCP token isolation across `/mcp`, `GET /status`, and `POST /shutdown`.
  - `GET /status` contract tests verifying `kill-only` auth enforcement, MCP token rejection, minimal payload (active state + currently mounted repository slugs only, zero file contents or host filesystem paths), `Cache-Control: no-store`, and strict `Host` validation.
  - All 5 read-only MCP tools (output caps, Line-1 deterministic stamp, `mtime` drift notice, lock-free git flags, literal ripgrep defaults).
  - Adversarial security suite (symlink escape, path traversal, `..` normalization, binary files, `.env*`/key/DB/`.git/config` blocking, output redaction, >64 KiB bodies, invalid `Host` headers).
  - Concurrency tests verifying lock-free reads alongside concurrent git/file writes.
  - Admin CLI & installer tests (slug validation, linked worktree `.git` mount generation, transient drop-in formatting, 1-command onboarding/setup helper CLI output, and `deploy/install.sh` Tailscale `DNSName` auto-detect execution test).
- Manifest V3 schema, icon wiring (`browser-badge/icons/`), zero `content_scripts` assertion, JS syntax validation, and offline Node tests for `browser-badge/` (1-click Save persisting `chrome.storage.local` before `chrome.permissions.request(...)`, collapsed Settings toggle once configured, on-demand `GET /status` rendering ON/OFF and mounted slugs, and two-click **`Kill Switch`** -> **`Confirm Kill?`** 3s/`Esc`/confirm flow).
- Tracked-repo sensitive-data leak scan (rejecting real IPs, MACs, tailnet FQDNs, or secret patterns).

### Acceptance Criteria (End-to-End)
1. **Scoped read-only session:** Starting `apex-eyes-on <slug>` from `apex-air` exposes only the selected repo(s) read-only over Funnel, completes OAuth 2.1 pairing from the browser LLM client (assisted by 1-command onboarding helpers), and serves all 5 tools with the deterministic Line-1 stamp while blocking secret paths and redacting leaked patterns.
2. **Toolbar-first Brave widget & kill switch:** In Brave on `apex-air`, `browser-badge/` loads unpacked with Apex Slate glowing greenish-blue eye toolbar icons and zero `content_scripts` injected into third-party chat pages; 1-click Save persists `origin` and `kill-only` token before Brave's host permission prompt and collapses Origin/Token fields behind Settings; opening the toolbar popup queries `GET /status` on demand to display live ON/OFF status and currently mounted repository slugs; and a two-click **`Kill Switch`** -> **`Confirm Kill?`** (3s window, `Esc` or timeout cancels) cleanly exits the daemon (`exit 0`) and immediately terminates Tailscale Funnel.
3. **Host isolation & concurrency:** `/home/apexdev` remains `700`, `apexdev` gains zero privileges, active local `git` / coding-agent writes in the mounted repo proceed without lock contention, and `apex-eyes-off` or `RuntimeMaxSec=7200` leaves Funnel completely off.
4. **Clean uninstall:** Running the uninstall script removes `/opt/apex-eyes`, `/usr/local/sbin/apex-eyes`, units, and transient `/run` drop-ins with zero impact on Core Bus (`tmux`, SSH, `apex-fwd`, or existing services).
