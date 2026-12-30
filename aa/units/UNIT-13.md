# UNIT-13: Harden `list_workspace` against timeouts, upgrade `[Apex Eyes]` tool schemas, and surface local branches in `git_status`

## Goal
- UNIT-13: Harden `list_workspace` against timeouts, upgrade `[Apex Eyes]` tool schemas, and surface local branches in `git_status` [ALLOW: SPEC.md]
  - Default `list_workspace` `max_depth` to `1` at root (`""`/`"."`) and `2` on non-empty subpaths, clamp explicit `max_depth` to `1..5`, expand `LIST_COLLAPSED_DIRS` with heavy vendor/build/cache dirs (`.remotion`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.vite`, `.parcel-cache`, `.cache`, `dist`, `build`, `coverage`, `venv`, `target`, `.pnpm-store`, `Pods`, `DerivedData`) while keeping `.git` strictly blocked in `BLOCKED_DIR_NAMES` and normal project dirs uncollapsed.
  - Switch `list_workspace` traversal to level-order BFS using `os.scandir(dir_fd)` (never following symlinks/special files) with a `4,000ms` monotonic wall-clock budget, `2,500` visited-entry cap, and `500` emitted-path cap returning sorted partial output with explicit truncation footers.
  - Prefix all 5 MCP tool descriptions with `[Apex Eyes]` framing them as the user's mounted local Git codebase (sharpening `git_status` and `list_workspace`), enrich `MCPServer.instructions`, and add concise JSON Schema parameter descriptions (`Field(description=...)`) across all 5 tools.
  - Append a `Local branches (most recent, max 8):` section to `git_status` via lock-free `git for-each-ref` and parallelize independent git subprocess calls in `git_status` and `git_diff` via `asyncio.gather` so worst-case latency stays near `5s` instead of `15-20s`.
  - Co-update `SPEC.md` §5 and add unit/integration/security tests covering root vs subpath default depth, collapsing vs explicit targeting (and `.git` staying blocked), wall-clock/visit/path truncation footers, tool descriptions/schemas, and `git_status` local branches.

## Plan
## Goal & Non-Goals
- **Goal:** Harden `list_workspace` against traversal timeouts on large repos, sharpen `[Apex Eyes]` MCP instructions/tool descriptions and JSON Schema parameter descriptions for browser LLMs, surface up to 8 most-recent local branches in `git_status`, and parallelize independent git calls in `git_status`/`git_diff` via `asyncio.gather` while co-updating `SPEC.md` §5.
- **Non-Goals:** No write/mutating paths, no `ref` parameter yet (deferred to `UNIT-14`), no new dependencies in `pyproject.toml` (`pydantic` is already locked via `mcp`), and no changes to `security.py` or `workspace.py`.

## Ordered Steps
1. **`src/apex_eyes/tools.py` — `list_workspace` depth defaults, expanded collapse set, and bounded BFS:**
   - Replace `LIST_DEFAULT_MAX_DEPTH = 3` / `LIST_HARD_MAX_DEPTH = 32` (`tools.py:45-50`) with `LIST_ROOT_DEFAULT_MAX_DEPTH = 1`, `LIST_SUBPATH_DEFAULT_MAX_DEPTH = 2`, `LIST_HARD_MAX_DEPTH = 5`, `LIST_MAX_VISITED_ENTRIES = 2_500`, and `LIST_WALL_CLOCK_BUDGET_SECONDS = 4.0`.
   - Expand `LIST_COLLAPSED_DIRS` with `.remotion`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.vite`, `.parcel-cache`, `.cache`, `dist`, `build`, `coverage`, `venv`, `target`, `.pnpm-store`, `Pods`, `DerivedData`; keep `.git` solely in `security.BLOCKED_DIR_NAMES` and normal dirs (`src`, `out`, `tests`, `docs`) uncollapsed.
   - Change `list_workspace` (`tools.py:428`) signature to `max_depth: Annotated[int | None, Field(...)] = None`: default to `1` when normalized `rel == PurePosixPath(".")`, `2` otherwise; reject explicit `< 1` with `ToolError` and clamp `> 5` to `5`.
   - Add optional `monotonic_clock: Callable[[], float] | None = None` to `ReadOnlyToolset.__init__` (`tools.py:345`) for deterministic deadline testing.
   - Rewrite `_list_workspace_sync` (`tools.py:364-426`) from recursive DFS (`os.listdir`) to level-order BFS (`collections.deque`) streaming `os.scandir(cur_fd)` (holding at most one FD open at a time, reopening queued subdirs via `open_dir_nofollow` and closing in `finally`). Skip symlinks (`entry.is_symlink()`) and non-regular special files (`is_dir(follow_symlinks=False)` / `is_file(follow_symlinks=False)` only). Enforce monotonic `4.0s` deadline, `2,500` visited-entry cap (counting every yielded entry), and `500` emitted-path cap inside the `scandir` loop; sort emitted `entries` before returning and emit explicit truncation footers per trigger without mislabeling truncated-empty output as `(empty directory)`.
2. **`src/apex_eyes/tools.py` & `src/apex_eyes/mcp_server.py` — `[Apex Eyes]` metadata & JSON Schema descriptions:**
   - Import `Annotated` (`typing`) and `Field` (`pydantic`) at runtime in `src/apex_eyes/tools.py` (required because `mcp` runs `inspect.signature(func, eval_str=True)` under `from __future__ import annotations`) and annotate every parameter of all 5 tool methods with concise `Field(description=...)`.
   - Update `register_tools` (`mcp_server.py:31-85`) to prefix all 5 descriptions with `[Apex Eyes]` framing them as the user's mounted local Git codebase (sharpening `list_workspace` depth/collapse/budget guidance and `git_status` local-branch coverage), and enrich `MCPServer.instructions` (`mcp_server.py:94-99`).
3. **`src/apex_eyes/tools.py` — `git_status` local branches & `asyncio.gather` parallelization:**
   - Extract `_complete_lines_if_truncated(stdout, truncated)` to remove repeated partial-line stripping in `git_status` and `git_diff`.
   - In `git_status` (`tools.py:964-1055`), run `status`, `log`, `for-each-ref --sort=-committerdate --count=8 --format=%(HEAD) %(refname:short) %(objectname:short) %(committerdate:short) %(subject) refs/heads`, and `resolve_branch` concurrently via `asyncio.gather(..., return_exceptions=True)`, converting any `WorkspaceError` to `ToolError` and re-raising other `BaseException`s cleanly. Append `Local branches (most recent, max 8):` (preserving leading alignment via `rstrip("\r\n")`, falling back to `(none)` on unborn repos, with truncation footer if truncated).
   - In `git_diff` (`tools.py:1057-1158`), run `diff --stat`, `diff`, and `resolve_branch` concurrently via `asyncio.gather(..., return_exceptions=True)` with the same clean exception handling.
4. **`SPEC.md` §5 — Co-update tool caps & execution guards:**
   - Update `SPEC.md` §5 bullets for `list_workspace`, `git_status`, and `git_diff` to document root/subpath depth defaults, `1..5` clamping, BFS + `4,000ms` / `2,500` visited / `500` path caps, expanded collapsed dirs, `git_status` local branches, and `asyncio.gather` parallelization.
5. **Tests (`tests/test_tools.py`, `tests/test_http_mcp_stub.py`, `tests/test_adversarial_security.py`):**
   - Update and add targeted tests listed below.

## Spec-Derived Tests
- `tests/test_tools.py`:
  - Root (`""`/`"."`) defaults to `max_depth=1`, non-empty subpath defaults to `max_depth=2`, explicit `max_depth=10` clamps to `5`, `max_depth=0` raises `ToolError`.
  - Expanded `LIST_COLLAPSED_DIRS` entries collapse during walk while explicit `path="<collapsed>"` lists their children; normal dirs (`src`, `out`) stay uncollapsed.
  - Level-order BFS partial output is sorted and emits explicit footers for `500`-path cap, `2,500` visited-entry cap, and `4,000ms` wall-clock budget (via injected `monotonic_clock`).
  - `git_status` appends `Local branches (most recent, max 8):` sorted by committer date, caps at 8 when >8 branches exist, preserves `*` vs non-active alignment on detached HEAD, and renders `(none)` on unborn repos.
  - Fake slow git script verifies `git_status` and `git_diff` parallelize independent git calls via `asyncio.gather` (elapsed time ~1x single call sleep, not 3-4x).
- `tests/test_http_mcp_stub.py`:
  - `initialize` returns enriched `instructions`; `tools/list` verifies all 5 tool descriptions start with `"[Apex Eyes] "` and every parameter in `inputSchema["properties"]` has a non-empty `description`.
- `tests/test_adversarial_security.py`:
  - `.git` remains strictly blocked (never collapsed/listed, `path=".git"` denied) under new BFS; symlinks and FIFOs skipped under `os.scandir(dir_fd)` without traversal/blocking; secret tokens in local branch names/subjects redacted in `git_status`.

## Risks & Follow-Ups
- **Risk:** `from __future__ import annotations` in `tools.py` causes `NameError` at MCP registration if `Annotated` or `Field` is moved under `TYPE_CHECKING`; keep both as runtime imports and verify via HTTP `tools/list` test.
- **Risk:** `os.scandir(dir_fd)` duplicates `dir_fd` on CPython/Linux and does not close the caller's FD; always close `cur_fd` in `finally` to prevent FD leaks across BFS iterations.
- **Follow-up:** `UNIT-14` will extend `read_file` and `list_workspace` with read-only `ref` inspection and can reuse `LIST_COLLAPSED_DIRS`, depth defaults/clamping, and truncation budget constants directly.

## Changes
- SPEC.md
- src/apex_eyes/mcp_server.py
- src/apex_eyes/tools.py
- tests/test_adversarial_security.py
- tests/test_http_mcp_stub.py
- tests/test_tools.py

## Decisions
- DEC-040: Used level-order BFS with os.scandir(cur_fd) reopening queued subdirectories via open_dir_nofollow (closing each FD in finally, including root_fd if deadline fires before the first iteration) so at most one directory FD stays open and symlinks/special files are never followed or exposed.
- DEC-041: Kept typing.Annotated and pydantic.Field as runtime imports in src/apex_eyes/tools.py so mcp's inspect.signature(..., eval_str=True) under future annotations emits complete JSON Schema parameter descriptions for all 5 tools.
- DEC-042: Re-raised non-Exception BaseExceptions (e.g. CancelledError) ahead of converting WorkspaceError to ToolError when unpacking asyncio.gather(..., return_exceptions=True) results in git_status and git_diff, and preserved leading alignment on local branch lines via rstrip('\r\n') while falling back to '(none)' on unborn repositories.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: UNIT-13 cleanly satisfies all queued requirements, SPEC.md §5 updates, and non-negotiable read-only/security invariants with zero defects. `list_workspace` now uses bounded level-order BFS over `os.scandir(cur_fd)` (closing every FD in `finally` including `first_fd` on immediate timeout, skipping symlinks and non-regular files, enforcing 4,000ms monotonic wall-clock / 2,500 visited-entry / 500 emitted-path caps with sorted partial output and explicit truncation footers), defaults `max_depth` to 1 at root (`""`/`"."`) and 2 on subpaths while clamping explicit values to 1..5, and expands `LIST_COLLAPSED_DIRS` with all 16 heavy vendor/build/cache directories while keeping `.git` strictly blocked in `BLOCKED_DIR_NAMES`. All 5 MCP tools carry `[Apex Eyes]` descriptions, enriched `MCPServer.instructions`, and runtime `Annotated[..., Field(description=...)]` JSON Schema parameter descriptions verified over Streamable HTTP `initialize` and `tools/list`. `git_status` appends `Local branches (most recent, max 8):` via lock-free `git for-each-ref` with alignment preserved and secret redaction verified, and both `git_status` and `git_diff` parallelize independent git calls via `asyncio.gather(..., return_exceptions=True)` with clean `BaseException`/`WorkspaceError` handling. All 95 tests and static/leak checks pass.

## Follow-ups
- None.
