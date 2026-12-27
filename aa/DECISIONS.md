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
