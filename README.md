# apex-eyes

Near-real-time, strictly read-only MCP visibility into selected active repositories on `apex-mini` for browser-based LLM threads (`gemini.google.com` primary, with drop-in support for `claude.ai`, `chatgpt.com`, and other OAuth 2.1 MCP clients)—paired with a zero-injection, toolbar-first Brave popup widget displaying live daemon status, mounted repositories, and a two-click global Funnel kill switch.

See [SPEC.md](SPEC.md) for the V1 architecture, security invariants, scope, and verification contract.

## Architecture & Guarantees
- **5 strictly read-only MCP tools** over Streamable HTTP (`POST /mcp`): `list_workspace`, `read_file`, `search_code`, `git_status`, and `git_diff`. Every response begins with a deterministic Line-1 provenance stamp (`[apex-eyes · repo: <project> · branch: <branch>]`), enforces `O_RDONLY | O_NOFOLLOW` traversal, blocks secret paths (`.env*`, keys, certs, DBs, `.git/config`), redacts secret patterns, and runs lock-free `git` (`--no-optional-locks`, `/workspace-git/<slug>` for linked worktrees).
- **Static OAuth 2.1 + PKCE `S256`:** SQLite hashed-only registry (`scrypt` client secrets, `sha256` tokens/codes), exact `redirect_uri` allow-lists, single-use CLI pairing codes with lockout, 5-second single-flight idempotent code exchange, and `/oauth/register` explicitly returning `404` (no DCR, no CIMD).
- **Host isolation & ephemeral exposure:** Daemon binds `127.0.0.1:8788` only (`IPAddressDeny=any`, `IPAddressAllow=localhost`), mounts selected repos read-only (`MS_RDONLY`, `ProtectHome=tmpfs`) while `/home/apexdev` stays `700`, and couples `apex-eyes-funnel.service` via `BindsTo=apex-eyes.service` (`RuntimeMaxSec=7200`, disabled at boot).
- **Toolbar-first Brave widget (`browser-badge/`):** Unpacked Manifest V3 extension with zero `content_scripts`, zero JavaScript injected into third-party chat pages, zero background polling, and zero telemetry. Opening the popup queries `GET /status` on demand using a dedicated `kill-only` token; clicking **Kill Switch** → **Confirm Kill?** within 3 seconds sends `POST /shutdown` (`exit 0`, immediately tearing down Funnel).

---

## First-Time Setup

> **Placeholders used below:** replace `<APEX_MINI_TS_FQDN>` with your `apex-mini` Tailscale MagicDNS hostname and `<OAUTH_REDIRECT_URI>` with the exact OAuth callback URI required by your MCP client.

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

Start a scoped session (`apex-eyes-on <slug>`), then paste those values into your browser LLM's custom MCP connector (e.g., Gemini Web `+ Custom` connector).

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
Source `deploy/apex-air/apex-eyes.zsh` in `~/.zshrc` on `apex-air` (defaults to SSH host `apex-mini-admin`; override with `export APEX_EYES_ADMIN_HOST=...`; runs zero inbound listeners on macOS):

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

# Forward loopback port from apex-air over SSH
apex-fwd 8788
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

## Local Development & Verification

Run commands on `apex-mini` (`apexdev`, no `sudo` required):

```bash
# Sync local dev environment (Python 3.13+)
uv sync --offline --python /usr/bin/python3

# Run canonical check gate (ruff check, ruff format --check, mypy, pytest, sensitive-data leak scan)
bash scripts/check.sh

# Run daemon locally on loopback (production default /var/lib/apex-eyes/oauth.sqlite3 is root/apexeyes-only)
APEX_EYES_DB_PATH=/tmp/apex-eyes-dev.sqlite3 uv run --offline --frozen python -m apex_eyes
```

---

## Upgrade & Clean Uninstall

### Upgrade
1. Re-run the installer on `apex-mini` (`apexadmin`) via absolute path (preserves `/etc/apex-eyes/apex-eyes.env` and `/var/lib/apex-eyes/oauth.sqlite3`):
   ```bash
   sudo /home/apexdev/dev/apex-eyes/deploy/install.sh --uv-bin /usr/local/bin/uv
   ```
2. On `apex-air`, open `brave://extensions` and click the **Reload** button on the unpacked **apex-eyes** extension.
3. If the upgrade changed MCP tool schemas or descriptions, Gemini Web may prompt a **one-time** account re-link (`/oauth/authorize`) on next use—mint one code with `sudo /usr/local/sbin/apex-eyes pair`, approve once, and daily Touch ID–only `apex-eyes-on <slug>` toggling resumes automatically.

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

### Clean Uninstall (Core Bus Untouched)
```bash
# Stop services, disable Funnel, remove /opt/apex-eyes, CLI wrapper, and systemd units (preserves DB & config)
sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh

# Full purge (also deletes /var/lib/apex-eyes, /etc/apex-eyes, and the apexeyes system user/group)
sudo /home/apexdev/dev/apex-eyes/deploy/uninstall.sh --purge
```
Remove the `source .../deploy/apex-air/apex-eyes.zsh` line from `~/.zshrc` and remove the unpacked extension in `brave://extensions` on `apex-air`. Core Bus (`tmux`, SSH, `apex-fwd`, `/home/apexdev` `700`) is left completely untouched.
