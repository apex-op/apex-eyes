# DECISIONS — apex-eyes

Durable product, architecture, and security decisions. Append-only; record superseding decisions with a pointer to the prior entry.

## 2026-12-27 — Onboarding (`UNIT-0`)

1. **Gemini-primary with procedural vendor-neutral static multi-client OAuth 2.1 (DCR/CIMD disabled).**
   - *Decision:* Target `gemini.google.com` as the primary browser MCP client while storing client registrations in a procedural, vendor-neutral SQLite registry managed via CLI (`apex-eyes client add`). Explicitly disable Dynamic Client Registration (`404` on `/oauth/register`) and external CIMD fetching.
   - *Rationale:* Prevents unauthenticated client registration and outbound metadata fetches while cleanly supporting `claude.ai`, `chatgpt.com`, and future MCP clients without vendor-specific code branches.

2. **V1 `browser-badge/` with two-click global kill switch using dedicated `kill-only` token.**
   - *Decision:* Ship an unpacked vanilla-JS Brave MV3 extension (`browser-badge/`) in V1 that renders a muted emerald `[● <project> · Off]` pill on assistant responses containing the Line-1 deterministic stamp, prefixes the tab title with `[<project>]`, and implements a two-click `Off` -> `Kill Funnel?` (3s) global kill switch calling `POST /shutdown` with a dedicated `kill-only` token stored in `chrome.storage.local`.
   - *Rationale:* Gives unmistakable repo context in-tab and a low-friction emergency stop without granting the browser extension MCP read privileges (strict token-type isolation between `/shutdown` and `/mcp`).

3. **Provisional runtime & SDK defaults (`mcp >= 2.4,<3`, Python `>= 3.13`, system `3.13.5` service venv).**
   - *Decision:* Adopt established-stable defaults of Python `>= 3.13` (using Debian 13 system `Python 3.13.5` for the deployed `/opt/apex-eyes/.venv` under `ProtectHome=tmpfs`) and `mcp >= 2.4,<3` Streamable HTTP mounted behind Starlette/ASGI, treating them as soft defaults to verify against installed sources in `UNIT-1`.
   - *Rationale:* Avoids home-directory interpreter path issues under `ProtectHome=tmpfs` while keeping full control over request caps, `Host` validation, OAuth 2.1 routes, and `/shutdown`.

4. **Preserve `/home/apexdev` `700` via root `systemd` `BindReadOnlyPaths` + group `apexdev`.**
   - *Decision:* Keep `/home/apexdev` at `700 apexdev:apexdev` (never loosen); rely on root-managed `systemd` `BindReadOnlyPaths=/home/apexdev/dev/<slug>:/workspace/<slug>:norbind` combined with `User=apexeyes` (supplementary group `apexdev`) to expose selected repos read-only inside the sandbox.
   - *Rationale:* Preserves strict host home-directory isolation (`apexdev` never gains `sudo` or `tailscale --operator`) while giving the jailed daemon read-only access only to explicitly mounted repositories.

5. **Companion `DESIGN.md` not needed.**
   - *Decision:* Omit `DESIGN.md` for V1.
   - *Rationale:* `apex-eyes` is a headless daemon and admin CLI plus a single minimal injected status pill inside third-party web UIs rather than a standalone graphical application.

## 2026-12-28 — Fast Lab (Live Host & Browser Gate Verification)

6. **Static pre-registered OAuth 2.1 confirmed against live Gemini `+ Custom` connector.**
   - *Decision:* Keep static pre-registered OAuth 2.1 (`404` on `/oauth/register`) with procedural exact-match `redirect_uri` registration; log/surface rejected `redirect_uri` values cleanly during pairing so the exact Gemini callback URI can be registered on first live handshake if not displayed in the UI modal.
   - *Rationale:* Live verification on `gemini.google.com/customize/connectors` confirmed `+ Custom` ("Connect to an MCP server") accepts MCP server URL, Client ID, and Client Secret directly without Dynamic Client Registration.

7. **Tailscale `1.106.6` Funnel post-stop cleanup must tolerate an already-removed `:443` handler.**
   - *Decision:* Run `tailscale funnel --https=443 8788` in the foreground under `apex-eyes-funnel.service`, and make post-stop cleanup tolerant of a missing handler (e.g., `ExecStopPost=-/usr/bin/tailscale funnel --https=443 off`) rather than failing unit stop when foreground exit already tore down `:443`.
   - *Rationale:* Live testing on `apex-mini` (`tailscale 1.106.6`) verified Funnel ACLs and HTTPS cert provisioning, showed foreground exit automatically removes the `:443` handler, showed `--https=443 off` exits non-zero when no handler exists, and confirmed `tailscale funnel reset` exits `0` idempotently.

8. **Jailed read-only `git` requires explicit `safe.directory`, and linked worktree `.git` mounts stay outside `/home/apexdev`.**
   - *Decision:* Pass explicit `-c safe.directory=<mounted-repo>` on all read-only `git` subprocess invocations (`UNIT-2`), and for linked git worktrees bind-mount the parent `.git` directory read-only under `/workspace-git/<slug>` with `GIT_DIR`/`GIT_WORK_TREE` (`UNIT-2`/`UNIT-3`) instead of exposing paths under `/home/apexdev`.
   - *Rationale:* Live `systemd-run` (`systemd 257`, `DynamicUser=yes`, `SupplementaryGroups=apexdev`, `ProtectHome=tmpfs`, `BindReadOnlyPaths=...:norbind`) confirmed `/home/apexdev` is completely hidden, mounted `@dev` repos are readable and strictly `Read-only file system`, and cross-user `git status` succeeds with `safe.directory` set.

9. **Gemini Web `browser-badge/` anchors on semantic `data-testid` attributes instead of CSS classes.**
   - *Decision:* Locate the Gemini assistant response action row via the shared parent container of `button[data-testid="response-copy-button"]` and `button[data-testid="response-regenerate-button"]` (with `aria-label` fallback), avoiding any reliance on obfuscated StyleX classes.
   - *Rationale:* Live DevTools inspection of `gemini.google.com` confirmed StyleX obfuscated class names (`x...`) alongside stable semantic `data-testid` anchors on the reply action buttons.

## 2026-12-28 — `UNIT-1` (Scaffold, Static OAuth 2.1, & Streamable HTTP Stub)

10. **Verified `mcp 2.4.1` `MCPServer.streamable_http_app` behind outer pure-ASGI hardening middleware.**
    - *Decision:* Lock `mcp >= 2.4,<3` (verified on `2.4.1` with Debian 13 system `Python 3.13.5`, confirming #3), delegate `/mcp` directly to `MCPServer.streamable_http_app(streamable_http_path="/mcp", transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))` without Starlette `Mount` trailing-slash redirects, run `mcp_server.session_manager.run()` inside the outer Starlette `lifespan`, and enforce strict single-`Host` allow-list validation, `64 KiB` body caps (both `Content-Length` and streamed chunks), bounded concurrency (`32`), and zero wildcard CORS uniformly in an outer pure-ASGI middleware.
    - *Rationale:* Avoids `BaseHTTPMiddleware` SSE/streaming buffering bugs, prevents `307` redirects on `POST /mcp`, and ensures Tailscale Funnel `Host` headers are validated consistently across `/mcp`, `/oauth/*`, `/.well-known/*`, `/shutdown`, and `/healthz` without conflicting SDK `Origin` checks.

11. **OAuth discovery aliases, global pairing lockout, Chromium-safe pairing-form CSP, and `UNIT-3` CLI boundary.**
    - *Decision:* Serve RFC 9728 protected-resource metadata at both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`; enforce the 5-failure / 15-minute pairing-code lockout globally in SQLite; set `form-action 'self' https: http:` on the `/oauth/authorize` pairing form (keeping `form-action 'none'` on error pages); and keep `UNIT-1` focused on typed `OAuthStore` methods while deferring all `/usr/local/sbin/apex-eyes` admin CLI subcommands to `UNIT-3`.
    - *Rationale:* Matches MCP Streamable HTTP path-scoped discovery, prevents `client_id`/loopback-IP throttling bypass behind Funnel, allows Chromium/Brave cross-origin `302` OAuth callbacks after `<form method="post">` submission without relaxing `javascript:`/`data:` restrictions, and avoids splitting CLI ergonomics across two units.
- **DEC-001 (2026-12-28):** Bounded read_file line streaming using bytearray + raw_cap so newline-free files never retain skipped bytes before start_line (enforcing READ_MAX_SCAN_BYTES per chunk) and stop immediately once an unterminated line exceeds line_byte_budget.
- **DEC-002 (2026-12-28):** Expanded uniform .env blocking to .env* (including .env*/** directory segments) across is_blocked_path, ripgrep iglobs, and git pathspec excludes so .envrc, .env_local, and .env-prod are blocked uniformly across all 5 tools.
- **DEC-003 (2026-12-28):** Handled truncated git_status / git log stdout gracefully (tolerate SIGKILL returncode when truncated=True, drop incomplete trailing line before is_blocked_path filtering, and append explicit truncation notice).
- **DEC-004 (2026-12-28):** Pinned --src-prefix=a/ and --dst-prefix=b/ in git_diff so repo-local diff.noprefix and diff.mnemonicPrefix configs cannot break diff section path extraction.
- **DEC-005 (2026-12-28):** Caught both starlette.formparsers.MultiPartException and starlette.exceptions.HTTPException around request.form() in OAuthService.authorize_post and token_endpoint because Starlette wraps MultiPartException in HTTPException(400) when 'app' is present in the ASGI scope, ensuring hardened HTML/JSON 400 responses in all paths.
- **DEC-006 (2026-12-28):** Validated linked worktree common_git_dir containment strictly inside dev_root (rejecting common_git_dir == dev_root such as <dev_root>/worktrees/<name>) and required regular HEAD files on both resolved_gitdir and common_git_dir so BindReadOnlyPaths cannot be tricked into mounting dev_root or non-git directories.
- **DEC-007 (2026-12-28):** Implemented OAuthStore.add_redirect_uri idempotently via INSERT OR IGNORE after validating the URI and verifying the client exists and is active, keeping PRAGMA user_version at 1 with zero schema changes.
- **DEC-008 (2026-12-28):** Authorized MV3 extension-page senders by matching chrome-extension://<runtimeId>/ on sender.url even when sender.tab is populated (supporting options_ui), and validated tab content-script senders against sender.url first with sender.tab.url fallback so in-tab kill clicks work without tabs/host_permissions.
- **DEC-009 (2026-12-28):** Exported createPageBadgeController from browser-badge/content.js so browser runtime and deterministic offline Node tests share the exact same DOM pill reconciliation logic without duplication.
- **DEC-010 (2026-12-28):** Deduplicated identical (threadId, project, branch) threadStore.set writes in scanPage() to avoid redundant localStorage serialization during streaming mutations.
- **DEC-011 (2026-12-28):** Supersedes #2's in-page Gemini DOM badge injection: pivot `browser-badge/` to a toolbar-first Brave popup widget with zero third-party chat page `content_scripts` injection (shrinking the browser attack surface and avoiding brittle DOM scraping where Gemini summarizes tool outputs rather than rendering raw Line-1 stamps). The toolbar popup persists config to `chrome.storage.local` before `chrome.permissions.request` for reliable 1-click Save, collapses settings behind a toggle once configured, uses an unmistakable `Kill Switch` -> `Confirm Kill?` (3s) flow, and performs an on-demand (zero background polling) `kill-only`-authenticated `GET /status` check on popup open to display live ON/OFF state and currently mounted repository slugs.
- **DEC-012 (2026-12-28):** Add 1-command onboarding helpers to `/usr/local/sbin/apex-eyes` printing ready-to-paste setup values (MCP Server URL, Client ID, Client Secret, pairing code, or Brave widget Origin + kill token) and document one-time host networking prerequisites (`ufw` `443/tcp on tailscale0` and Tailscale ACL `apex-air -> apex-mini:443`) plus absolute-path `sudo install.sh` invocation preserving `/home/apexdev` `700`.
- **DEC-013 (2026-12-28):** Extracted shared _require_kill_token() helper in src/apex_eyes/app.py so GET /status and POST /shutdown share identical bearer parsing, kill-only token enforcement (401/403), and Cache-Control: no-store headers.
- **DEC-014 (2026-12-28):** Promoted validate_public_origin() in src/apex_eyes/config.py (with whitespace, control-character, and port bounds validation) as the single authoritative origin validator shared by Settings and the CLI setup helpers.
- **DEC-015 (2026-12-28):** In deploy/install.sh, detect_tailscale_dns() checks tailscale exit status before piping JSON into "$PYTHON_BIN" -c '...' so a failing tailscale invocation never emits stale stdout while preserving set -euo pipefail.
- **DEC-016 (2026-12-28):** Removed legacy third-party chat content_scripts (browser-badge/content.js and browser-badge/adapters.js) and restricted service_worker.js message handlers strictly to extension-page senders (chrome-extension://<runtimeId>/).
- **DEC-017 (2026-12-28):** Generated 4x-supersampled SDF Apex Slate glowing greenish-blue eye PNG icons (browser-badge/icons/icon-{16,32,48,128}.png) using pure Python stdlib with zero external dependencies and wired them into manifest.json icons and action.default_icon.
- **DEC-018 (2026-12-28):** Persisted origin and kill_token to chrome.storage.local strictly before calling chrome.permissions.request(...) in browser-badge/popup.js (caching storedPermissionPattern during refreshStatus) so Brave closing the popup for the native host-permission prompt never discards entered credentials.
- **DEC-019 (2026-12-28):** Used system-sans tracked uppercase wordmark with font-variant-numeric: lining-nums in popup.html instead of copying binary Syne-Bold .woff2 from outside the workspace under sandbox boundaries.
- **DEC-020 (2026-12-28):** Updated the two local run_git_readonly monkeypatch helpers in tests/test_tools.py to accept the new optional semaphore keyword parameter so existing truncation regression tests stay aligned with workspace.run_git_readonly.
- **DEC-021 (2026-12-28):** Set DEFAULT_REVOKED_TOKEN_RETENTION_SECONDS to 7 days (604800s) and periodic opportunistic pruning interval to 300s so expired rows are cleaned up on write paths while freshly revoked kill tokens remain visible for operator audit/listing.
- **DEC-022 (2026-12-28):** Added math.isfinite validation to float Settings fields (body_read_timeout_seconds and auth_code_idempotency_seconds) and env parsing so NaN/Inf cannot bypass positive-bound checks.
- **DEC-023 (2026-12-28):** Decoded mounted git config bytes with errors='surrogateescape' in _discover_git_filter_names so harmless non-UTF-8 bytes in comments or unrelated fields remain tolerated while non-UTF-8 bytes in [filter] subsection names or [include]/[includeIf] paths fail closed with WorkspaceError.
- **DEC-024 (2026-12-28):** Moved embedded NUL-byte checks in _resolve_git_include_target into the fail-closed control-character WorkspaceError branch so Git's C-string fopen() truncation on [include] paths cannot bypass filter discovery.
- **DEC-025 (2026-12-28):** Implemented systemd readiness signaling (`READY=1` after bind+listen, `STOPPING=1` on shutdown) using stdlib `socket` (`AF_UNIX`/`SOCK_DGRAM`) in `NotifyUvicornServer(uvicorn.Server)` with zero added dependencies, popping `NOTIFY_SOCKET` before startup so child `git`/`rg` subprocesses never inherit it.
- **DEC-026 (2026-12-28):** Adopted fail-closed `_rollback_session` (stop Funnel, stop service, remove `mounts.conf`, `daemon-reload`) across `cmd_on` and `cmd_drop` whenever service restart, post-start `/proc/<MainPID>/root` `(st_dev, st_ino)` identity verification, or Funnel start/stop fails.
- **DEC-027 (2026-12-28):** Hardened `deploy/install.sh` to require a root-owned, non-group/world-writable regular `uv` binary (preferring `/usr/local/bin/uv`), reject symlinks in `$SOURCE_DIR` via `O_NOFOLLOW`/`dir_fd`, and stage `/opt/apex-eyes` atomically using `uv sync --frozen --no-dev --no-editable` with safe `mv -T` swap.
