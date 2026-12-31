# apex-eyes

**A provider-agnostic, ephemeral, OS-jailed, strictly read-only MCP server over Tailscale Funnel with multi-client static OAuth 2.1 + PKCE `S256` and a global, zero-injection, one-way browser kill switch.**

`apex-eyes` gives any standard browser-based LLM client (`gemini.google.com`, `claude.ai`, `chatgpt.com`, or any OAuth 2.1 Streamable HTTP MCP client) near-real-time, strictly read-only visibility into selected local repositories alongside active local coding agents—without cloud folder sync, manual file uploads, write/shell tools, or weakening host user isolation.

- **Specification & Threat Contract:** [SPEC.md](SPEC.md)
- **License:** [MIT](LICENSE)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)

---

## Architecture & Trust Boundaries

```mermaid
flowchart TD
    subgraph ClientSide["Workstation & Browser (Zero Inbound Listeners)"]
        LLM["Browser LLM MCP Clients (gemini.google.com, claude.ai, chatgpt.com)"]
        Badge["Brave MV3 Widget (browser-badge/ · zero page injection · zero polling)"]
    end

    subgraph Ingress["Ephemeral Ingress (OFF by Default)"]
        Funnel["Tailscale Funnel (:443 · BindsTo=apex-eyes.service · RuntimeMaxSec=7200)"]
        SSHLoop["Optional --no-funnel SSH Forward (ssh -L 8788:127.0.0.1:8788)"]
    end

    subgraph Daemon["Jailed Daemon (apex-eyes.service · 127.0.0.1:8788 · User=apexeyes)"]
        Sandbox["systemd Sandbox (ProtectHome=tmpfs · IPAddressDeny=any · IPAddressAllow=localhost)"]
        OAuth["Static OAuth 2.1 + PKCE S256 (SQLite 0600 hashed-only · 404 on /oauth/register)"]
        MCP["Read-Only MCP Endpoint (POST /mcp · read-only access tokens only)"]
        Control["Control Endpoints (GET /status · POST /shutdown · kill-only tokens only)"]
    end

    subgraph Host["Linux Host Filesystem & Privileged Control Plane"]
        AdminCLI["Privileged Admin CLI (/usr/local/sbin/apex-eyes · manages transient /run mounts)"]
        ROWorkspace["Read-Only Bind Mounts (/workspace/slug MS_RDONLY · /workspace-git/slug)"]
        DevHome["Unprivileged Dev Home (/home/apexdev 700 · zero dev sudo)"]
    end

    LLM -->|"HTTPS OAuth 2.1 + Streamable HTTP"| Funnel
    LLM -.->|"Loopback mode"| SSHLoop
    Badge -->|"On-demand GET /status · Two-click POST /shutdown"| Funnel
    Badge -.->|"Loopback mode"| SSHLoop
    Funnel --> Sandbox
    SSHLoop --> Sandbox
    Sandbox --> OAuth
    Sandbox --> MCP
    Sandbox --> Control
    OAuth -->|"Issues read-only MCP tokens"| MCP
    Control -->|"exit 0 tears down Funnel via BindsTo="| Funnel
    MCP -->|"O_RDONLY + O_NOFOLLOW · lock-free git"| ROWorkspace
    AdminCLI -->|"Validates slugs & mounts MS_RDONLY"| ROWorkspace
    AdminCLI -.->|"Starts / stops units"| Sandbox
    DevHome -->|"Selected repo bind-mounted read-only"| ROWorkspace
```

---

## Read-Only MCP Tool Surface

All 5 tools are exposed over Streamable HTTP (`POST /mcp`) with read-only, non-destructive, idempotent, closed-world MCP annotations. Zero write, edit, patch, delete, shell-execution, or git-mutating code paths exist in the server.

| Tool | Key Parameters | Verified Behavior & Hard Bounds |
| :--- | :--- | :--- |
| `list_workspace` | `repo`, `path`, `max_depth`, `ref` | Bounded level-order BFS using `os.scandir(dir_fd)` on the working tree, or lock-free `git ls-tree -z` when optional `ref` (branch, tag, or commit SHA) is passed without switching `HEAD` (regular files `100644`/`100755` and trees `040000` only; symlinks `120000` and submodules `160000` skipped/rejected). Depth defaults to `1` at root (`""`/`"."`) and `2` on subpaths (`1..5` clamped). Collapses 22 heavy vendor/build/cache directories (`node_modules`, `.venv`, `__pycache__`, `dist`, `build`, `target`, etc.) unless explicitly targeted via `path`. Capped at `4,000 ms`, `2,500` visited entries, and `500` emitted paths with sorted partial output and explicit truncation footers. Lists all mounted repos when `repo`/`ref` are omitted and multiple repos are mounted. |
| `read_file` | `path`, `repo`, `start_line`, `end_line`, `ref` | Reads bounded UTF-8 line ranges via `O_RDONLY \| O_NOFOLLOW` on the working tree, or inspects parked branches/tags/commits via lock-free `git rev-parse` + `git ls-tree -z` (rejecting directories, symlinks, and submodules) + bounded `git cat-file blob` streaming when `ref` is supplied. Enforces `400` lines / `48 KiB` output cap, first `8 KiB` NUL-byte binary rejection, `10 MiB` pre-`start_line` scan guard, stateful PEM/PGP private-key block tracking, and a `<2s` `mtime` drift notice on working-tree reads (omitted on immutable `ref` objects). |
| `search_code` | `query`, `repo`, `path`, `regex`, `case_sensitive`, `glob` | Runs `/usr/bin/rg --no-config --no-follow` with `shell=False`, literal fixed-string (`-F`) and case-insensitive (`-i`) defaults, `3s` timeout, `2` threads, `--max-filesize=1M`, `--max-columns=240`, and a `60` matches / `32 KiB` hard cap. Negative secret-path `--iglob` exclusions are always appended after any caller-supplied `glob`. |
| `git_status` | `repo` | Runs lock-free `git` (`--no-optional-locks`, hooks/fsmonitor/unsafe protocols disabled) in parallel (`asyncio.gather`) to return porcelain v2 status, the last `5` commits, and up to `8` most-recently-committed local branches via `git for-each-ref`, filtering out blocked sensitive paths. |
| `git_diff` | `repo`, `staged`, `base`, `path`, `include_lockfiles` | Runs lock-free `git diff` with `--stat` prepended (parallelized via `asyncio.gather`), excludes common lockfiles by default, strips blocked sensitive paths, applies hunk-scoped secret redaction, and enforces a `64 KiB` hard cap. |

**Uniform guarantees across every tool response:**
- **Deterministic Line-1 provenance stamp:** `[apex-eyes · repo: <project> · branch: <branch>]` (or `<ref>@<short_oid>` / `detached@<short_oid>` for `ref` reads).
- **Uniform secret blocking & redaction:** `.env*`, private keys/certs, credential stores, SQLite/local DBs, and `.git/config` are blocked before read across all 5 tools, and residual secret patterns (including multi-line PEM/PGP blocks) are redacted uniformly from all outputs.
- **Safe under concurrent local writers:** `O_RDONLY | O_NOFOLLOW` confinement, lock-free `git` (`--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`), and `/workspace-git/<slug>` read-only mounts for linked git worktrees prevent lock contention with active local editors or coding agents.

---

## Threat Model & Defense-in-Depth

`apex-eyes` assumes browser LLM sessions are untrusted inputs and that the local machine hosts active coding agents and sensitive developer credentials:

1. **OS & filesystem containment:** The daemon runs as an unprivileged service user (`apexeyes`) under `systemd` (`ProtectHome=tmpfs`, `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes`, `NoNewPrivileges=yes`, `MemoryMax=512M`, `CPUQuota=50%`). Selected repos are bind-mounted strictly read-only (`MS_RDONLY`, `norbind`) via transient `/run` drop-ins verified against `/proc/<MainPID>/root` inodes with fail-closed rollback. The developer home directory (`/home/apexdev`) remains `700` with zero developer `sudo`.
2. **Static OAuth 2.1 & strict token isolation:** Dynamic Client Registration (`POST /oauth/register` returns `404`) and external Client ID Metadata Document (CIMD) fetching are disabled. Clients require exact allow-listed `redirect_uri` values, PKCE `S256`, RFC 9207 `iss`, and single-use CLI pairing codes (5-attempt / 15-minute lockout). SQLite (`0700`/`0600`) stores only `scrypt`-hashed client secrets and `sha256`-hashed tokens/codes. MCP read-only tokens are rejected on `GET /status` and `POST /shutdown`; `kill-only` tokens are rejected on `POST /mcp`.
3. **Path & content guards:** Symlinks, non-regular files, path traversal, NUL-byte binaries, `.git` filter/include abuse (fail-closed UTF-8/NUL validation), and secret-matching paths are rejected before data leaves the host; output redaction runs on every response; HTTP requests enforce a `64 KiB` body cap, strict `Host` validation, slow-POST timeouts (`408`), and bounded concurrency.
4. **Ephemeral network reachability:** The daemon listens on `127.0.0.1:8788` only (`IPAddressDeny=any`, `IPAddressAllow=localhost`). Tailscale Funnel is disabled at boot, bound to the daemon via `BindsTo=apex-eyes.service`, and hard-capped at `RuntimeMaxSec=7200` (2 hours), with `--no-funnel` available for strictly private SSH loopback forwarding.
5. **Global, zero-injection, one-way kill switch (`browser-badge/`):** Unpacked vanilla-JS Manifest V3 extension with zero `content_scripts`, zero chat-page DOM injection, zero background polling, and zero telemetry. It works regardless of which AI chat tab is open, sends `GET /status` only when opened (minimal ON/OFF + mounted repo slugs only), and sends `POST /shutdown` only after an explicit two-click confirmation (**Kill Switch** → **Confirm Kill?** within 3s)—cutting access cleanly (`exit 0`, immediately tearing down Funnel) while never being able to start sessions, mount repos, or read repository data.

---

## Quick Local Verification (No Root or Tailscale)

Any engineer can inspect and verify the full codebase locally without `sudo`, `systemd`, or Tailscale:

```bash
# Sync the local Python 3.13+ development environment
# (on offline Debian 13 hosts with pre-cached wheels, use: uv sync --offline --python /usr/bin/python3)
uv sync --frozen

# Run the canonical check gate (ruff check, ruff format --check, mypy, pytest, sensitive-data leak scan)
bash scripts/check.sh

# Run the daemon locally on loopback (127.0.0.1:8788) with a dev SQLite path
# (production default /var/lib/apex-eyes/oauth.sqlite3 is root/apexeyes-only)
APEX_EYES_DB_PATH=/tmp/apex-eyes-dev.sqlite3 uv run --offline --frozen python -m apex_eyes
```

---

## Reference Linux + macOS Deployment Layout & Customization

The setup commands below use a reference two-host layout:
- **`apex-mini`** — headless Debian 13 Linux host running `/opt/apex-eyes`, `systemd`, `ripgrep`, `git`, and Tailscale Funnel, with an unprivileged dev user (`apexdev`, repos under `/home/apexdev/dev/`) and a separate admin user (`apexadmin`) running `sudo`.
- **`apex-air`** — macOS workstation running Brave (with unpacked `browser-badge/`) and SSH wrappers invoking `/usr/local/sbin/apex-eyes` on the Linux host.

**Customization hooks for other hosts or directory layouts:**
- **Linux repository root:** pass `--dev-root /path/to/repos` or set `APEX_EYES_DEV_ROOT=/path/to/repos` when invoking `/usr/local/sbin/apex-eyes` (defaults to `/home/apexdev/dev`).
- **macOS SSH target host:** set `export APEX_EYES_ADMIN_HOST="<host>"` before sourcing `deploy/apex-air/apex-eyes.zsh` (defaults to `apex-mini-admin`).
- **Installer options:** pass `--public-origin https://<APEX_MINI_TS_FQDN>`, `--offline`, `--uv-bin <path>`, or `--source-dir <path>` to `deploy/install.sh`.

---

## First-Time Setup

> **Placeholders used below:** replace `<APEX_MINI_TS_FQDN>` with your Linux host's Tailscale MagicDNS hostname and `<OAUTH_REDIRECT_URI>` with the exact OAuth callback URI required by your MCP client.

### 1. One-Time Host Networking Prerequisites
1. **Firewall on `apex-mini` (`apexadmin`):** allow HTTPS strictly on the Tailscale interface:
   ```bash
   sudo ufw allow in on tailscale0 to any port 443 proto tcp
   ```
2. **Tailscale ACL / Funnel policy:** ensure your Tailscale ACL allows `apex-air` → `apex-mini:443` and grants Funnel (`nodeAttrs` `funnel`) on `apex-mini`.

### 2. Install on `apex-mini` (`apexadmin`)
First, install a root-owned `uv` binary at `/usr/local/bin/uv` (one-time prerequisite; the installer refuses non-root, writable, or symlinked `uv` paths):

```bash
sudo install -m 0755 -o root -g root /home/apexdev/.local/bin/uv /usr/local/bin/uv
```

Then run the root installer via its **absolute path** so `apexadmin` never needs to `cd` into `/home/apexdev` (which stays `700 apexdev:apexdev`):

```bash
sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /usr/local/bin/uv
```

Optional installer flags:
- `--public-origin https://<APEX_MINI_TS_FQDN>` — set `APEX_EYES_PUBLIC_ORIGIN` explicitly (otherwise auto-detected from `tailscale status --json`).
- `--offline` — pass `--offline` to `uv sync` when wheels are already cached.

Verify `/etc/apex-eyes/apex-eyes.env` has the real `APEX_EYES_PUBLIC_ORIGIN=https://<APEX_MINI_TS_FQDN>` (not a placeholder). Both `apex-eyes.service` and `apex-eyes-funnel.service` are installed and left disabled at boot.

### 3. Onboard an MCP Client (1-Command Helper)
Register a static OAuth 2.1 client and mint a single-use pairing code in one command on `apex-mini` (`apexadmin`):

```bash
sudo /usr/local/sbin/apex-eyes setup client "Gemini" --redirect-uri <OAUTH_REDIRECT_URI>
```

This prints a ready-to-paste block containing:
- **MCP Server URL:** `https://<APEX_MINI_TS_FQDN>/mcp`
- **Client ID** and one-time **Client Secret**
- **Pairing Code** (default 120s TTL; adjust with `--ttl <seconds>`)

Start a scoped session (`apex-eyes-on <slug>`), then paste those values into your browser LLM's custom MCP connector (e.g., Gemini Web `+ Custom` connector, Claude, or ChatGPT).

If a client later presents an additional callback URI (check daemon logs for rejected `redirect_uri` values) or your pairing code expires before completing sign-in:
```bash
sudo /usr/local/sbin/apex-eyes client add-redirect <client_id> <OAUTH_REDIRECT_URI>
sudo /usr/local/sbin/apex-eyes pair --ttl 120
```

### 4. Onboard the Brave Toolbar Widget (`apex-air`)
1. **Mint widget credentials** on `apex-mini` (`apexadmin`):
   ```bash
   sudo /usr/local/sbin/apex-eyes setup widget
   ```
   Copy the printed **Origin** (`https://<APEX_MINI_TS_FQDN>`) and **Kill Token** (dedicated `kill-only` token; rejected on `/mcp`).
2. **Load unpacked in Brave** on `apex-air`:
   - Open `brave://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `browser-badge/` directory from this repo.
   - Pin the glowing greenish-blue eye **apex-eyes** icon to the Brave toolbar.
3. **1-click Save & daily controls:**
   - Click the toolbar icon, paste **Origin** and **Kill-Only Bearer Token**, and click **Save**.
   - Credentials are saved to `chrome.storage.local` *before* Brave displays the single-origin host-permission prompt, so approving the prompt completes setup in one pass.
   - Once configured and permitted, the **Settings** panel collapses automatically (click **Settings** any time to edit or rotate the token).
   - Opening the popup sends one on-demand `GET /status` request to display live **ON / OFF** state and mounted repository chips (click **Refresh** to re-check on demand).
   - Click **Kill Switch** → **Confirm Kill?** within 3 seconds (`Esc` or timeout cancels) to stop the daemon and tear down Tailscale Funnel immediately.

### 5. Install `apex-air` `zsh` Shortcuts (`macOS`)
Source `deploy/apex-air/apex-eyes.zsh` in `~/.zshrc` on `apex-air` (defaults to SSH host `apex-mini-admin`; override with `export APEX_EYES_ADMIN_HOST="<host>"`; runs zero inbound listeners on macOS):

```zsh
source ~/path/to/apex-eyes/deploy/apex-air/apex-eyes.zsh
```

Available shortcuts:
- `apex-eyes-on <slug...> [--no-funnel]`
- `apex-eyes-drop <slug>`
- `apex-eyes-status [--json]`
- `apex-eyes-off`

---

## Daily Workflow

### Funnel Mode (Browser LLM Threads)
```zsh
# Mount one or more repos under /home/apexdev/dev/ read-only and start Funnel (auto-stops after 2h)
apex-eyes-on apex-eyes

# Mount multiple repos simultaneously
apex-eyes-on apex-eyes other-repo

# Check service, Funnel, and active read-only mounts
apex-eyes-status

# Narrow an active session by dropping one repo (stops everything if it was the last repo)
apex-eyes-drop other-repo

# Stop daemon, tear down Funnel, and clear transient /run mounts
apex-eyes-off
```
You can also open the **apex-eyes** Brave toolbar icon at any time to confirm live **ON / OFF** state and mounted repos, or click **Kill Switch** → **Confirm Kill?** to stop the session directly from Brave. Sessions also auto-expire via `RuntimeMaxSec=7200` (2 hours).

### Loopback-Only Mode (No Public Funnel)
```zsh
# Start daemon on 127.0.0.1:8788 with Tailscale Funnel left OFF
apex-eyes-on apex-eyes --no-funnel

# Forward loopback port from your workstation over SSH (replace <host> with e.g. apex-mini-admin)
ssh -L 8788:127.0.0.1:8788 <host>
```
In loopback-only mode, point the Brave widget origin (or local MCP client) at `http://127.0.0.1:8788`.

---

## Google-Account / MCP Client Migration Guide

When moving from one Google account (or LLM client profile) to another, revoke the old client before registering the new one so old refresh/access tokens stop working immediately:

1. **List active clients** on `apex-mini` (`apexadmin`):
   ```bash
   sudo /usr/local/sbin/apex-eyes client list
   ```
2. **Revoke the old client** (immediately invalidates its access tokens, refresh tokens, and auth codes):
   ```bash
   sudo /usr/local/sbin/apex-eyes client revoke <client_id>
   ```
3. **Register and pair the new account** with the 1-command helper:
   ```bash
   sudo /usr/local/sbin/apex-eyes setup client "Gemini (New Account)" --redirect-uri <OAUTH_REDIRECT_URI>
   ```
4. **Re-pair in the new account:** start a session (`apex-eyes-on <slug>`), add the custom MCP connector in the new account using the printed URL, Client ID, Client Secret, and Pairing Code.
5. **Optional — rotate the Brave widget kill token:**
   ```bash
   sudo /usr/local/sbin/apex-eyes kill-token list
   sudo /usr/local/sbin/apex-eyes kill-token revoke <hash_prefix>
   sudo /usr/local/sbin/apex-eyes setup widget
   ```
   Open **Settings** in the Brave widget, paste the new token, and click **Save**.

---

## Upgrade, Troubleshooting & Clean Uninstall

### Upgrade
1. Re-run the installer on `apex-mini` (`apexadmin`) via absolute path (preserves `/etc/apex-eyes/apex-eyes.env` and `/var/lib/apex-eyes/oauth.sqlite3`):
   ```bash
   sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /usr/local/bin/uv
   ```
2. On `apex-air`, open `brave://extensions` and click the **Reload** button on the unpacked **apex-eyes** extension.
3. If the upgrade changed MCP tool schemas or descriptions, Gemini Web may prompt a **one-time** account re-link (`/oauth/authorize`) on next use—mint one code with `sudo /usr/local/sbin/apex-eyes pair`, approve once, and daily SSH-only `apex-eyes-on <slug>` toggling resumes automatically.

### Troubleshooting (`apexadmin`)
`apexdev` has no access to `apex-eyes.service` logs or `/var/lib/apex-eyes/oauth.sqlite3`. Inspect live daemon/OAuth state via `apex-mini-admin`:
```bash
# Inspect recent HTTP/MCP/OAuth requests (check for 400/401 vs. expected 200 refresh)
sudo journalctl -u apex-eyes.service -n 40 --no-pager

# Verify active registered OAuth clients
sudo /usr/local/sbin/apex-eyes client list

# Mint a single-use pairing code if a client needs one-time re-linking
sudo /usr/local/sbin/apex-eyes pair
```

### Clean Uninstall
```bash
# Stop services, disable Funnel, remove /opt/apex-eyes, CLI wrapper, and systemd units (preserves DB & config)
sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh

# Full purge (also deletes /var/lib/apex-eyes, /etc/apex-eyes, and the apexeyes system user/group)
sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh --purge
```
Remove the `source .../deploy/apex-air/apex-eyes.zsh` line from `~/.zshrc` and remove the unpacked extension in `brave://extensions` on `apex-air`. Existing host tooling (`tmux`, SSH, `/home/apexdev` `700`) is left completely untouched.
