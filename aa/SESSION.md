# SESSION — apex-eyes

## Status
Released `v1.0.0` (`UNIT-12` complete); queued `UNIT-13` and `UNIT-14` to harden Gemini Web MCP ergonomics, timeout safety, and branch/ref visibility.

## Next
- UNIT-13: Harden `list_workspace` against timeouts, upgrade `[Apex Eyes]` tool schemas, and surface local branches in `git_status` [ALLOW: SPEC.md]
  - Default `list_workspace` `max_depth` to `1` at root (`""`/`"."`) and `2` on non-empty subpaths, clamp explicit `max_depth` to `1..5`, expand `LIST_COLLAPSED_DIRS` with heavy vendor/build/cache dirs (`.remotion`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.vite`, `.parcel-cache`, `.cache`, `dist`, `build`, `coverage`, `venv`, `target`, `.pnpm-store`, `Pods`, `DerivedData`) while keeping `.git` strictly blocked in `BLOCKED_DIR_NAMES` and normal project dirs uncollapsed.
  - Switch `list_workspace` traversal to level-order BFS using `os.scandir(dir_fd)` (never following symlinks/special files) with a `4,000ms` monotonic wall-clock budget, `2,500` visited-entry cap, and `500` emitted-path cap returning sorted partial output with explicit truncation footers.
  - Prefix all 5 MCP tool descriptions with `[Apex Eyes]` framing them as the user's mounted local Git codebase (sharpening `git_status` and `list_workspace`), enrich `MCPServer.instructions`, and add concise JSON Schema parameter descriptions (`Field(description=...)`) across all 5 tools.
  - Append a `Local branches (most recent, max 8):` section to `git_status` via lock-free `git for-each-ref` and parallelize independent git subprocess calls in `git_status` and `git_diff` via `asyncio.gather` so worst-case latency stays near `5s` instead of `15-20s`.
  - Co-update `SPEC.md` §5 and add unit/integration/security tests covering root vs subpath default depth, collapsing vs explicit targeting (and `.git` staying blocked), wall-clock/visit/path truncation footers, tool descriptions/schemas, and `git_status` local branches.
- UNIT-14: Add read-only `ref` inspection parameter to `read_file` and `list_workspace` [PLANNER] [ALLOW: SPEC.md]
  - Support optional `ref: str | None = None` (branch, tag, or commit SHA; `None`/omitted reads working tree) on `read_file` and `list_workspace` so Gemini Web can inspect parked branches without switching local `HEAD`.
  - Validate `ref` strictly (reject leading `-`, control chars, whitespace, `:`, `..`, `@{`) and resolve via lock-free `git rev-parse --verify --end-of-options <ref>^{commit}` to a canonical 40-hex commit OID before reading tree/blob objects.
  - Enforce all existing security invariants on `ref` reads: `is_blocked_path` before git execution and on every tree entry, `git ls-tree -z` mode checks allowing only regular files (`100644`/`100755`) and trees (`040000`) while rejecting/skipping symlinks (`120000`) and submodules (`160000`), bounded `git cat-file blob` streaming with 8 KiB binary check, `10 MiB` pre-start scan limit, `400 lines / 48 KiB` output cap, PEM block tracking, uniform `redact_secrets`, and `list_workspace` collapsed dirs + `max_depth` + `4s`/500-path budgets.
  - Co-update `SPEC.md` §5 and add functional and adversarial security tests covering valid branch/tag/SHA reads, symlink/submodule rejection, blocked secret paths in historical commits, ref option-injection rejection, binary blobs, and truncation bounds.

## Carry-Forward
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional pre-existing popup polish: `browser-badge/popup.js` `onStateChange` clears `#status-message` on `confirming`/`error` -> `idle`, but not `stopped` -> `idle` (clicking Refresh after daemon restart leaves the prior stopped message visible).
