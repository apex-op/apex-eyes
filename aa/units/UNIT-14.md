# UNIT-14: Add read-only `ref` inspection parameter to `read_file` and `list_workspace`

## Goal
- UNIT-14: Add read-only `ref` inspection parameter to `read_file` and `list_workspace` [PLANNER] [ALLOW: SPEC.md]
  - Support optional `ref: str | None = None` (branch, tag, or commit SHA; `None`/omitted reads working tree) on `read_file` and `list_workspace` so Gemini Web can inspect parked branches without switching local `HEAD`.
  - Validate `ref` strictly (reject leading `-`, control chars, whitespace, `:`, `..`, `@{`) and resolve via lock-free `git rev-parse --verify --end-of-options <ref>^{commit}` to a canonical 40-hex commit OID before reading tree/blob objects.
  - Enforce all existing security invariants on `ref` reads: `is_blocked_path` before git execution and on every tree entry, `git ls-tree -z` mode checks allowing only regular files (`100644`/`100755`) and trees (`040000`) while rejecting/skipping symlinks (`120000`) and submodules (`160000`), bounded `git cat-file blob` streaming with 8 KiB binary check, `10 MiB` pre-start scan limit, `400 lines / 48 KiB` output cap, PEM block tracking, uniform `redact_secrets`, and `list_workspace` collapsed dirs + `max_depth` + `4s`/500-path budgets.
  - Co-update `SPEC.md` §5 and add functional and adversarial security tests covering valid branch/tag/SHA reads, symlink/submodule rejection, blocked secret paths in historical commits, ref option-injection rejection, binary blobs, and truncation bounds.

## Plan
### Goal & Non-Goals
- **Goal:** Add optional `ref: str | None = None` to `list_workspace` and `read_file` so MCP clients can inspect parked branches, tags, and commit SHAs read-only without switching local `HEAD`, preserving every path-blocking, symlink/submodule, binary, redaction, and cap invariant.
- **Non-Goals:** No `ref` support for `search_code`/`git_status`/`git_diff`; no working-tree mutation or checkout; no new dependencies or HTTP/OAuth changes.

### Ordered Steps
1. **Shared git command builder & bounded streamer (`src/apex_eyes/workspace.py`):**
   - Extract `_build_git_readonly_cmd_and_env` from `_run_git_readonly_unlocked` (`workspace.py:766-876`) so `run_git_readonly` and the new streamer share identical filter discovery, `safe.directory`, `--no-optional-locks`, `GIT_DIR`/`GIT_WORK_TREE`, and hook/fsmonitor/gpg/protocol hardening.
   - Add `stream_git_readonly(settings, git_ctx, args, *, on_chunk, timeout_seconds, min_first_chunk_bytes=0, semaphore=None)` to stream stdout chunks to `on_chunk(chunk) -> bool` with semaphore gating, `min_first_chunk_bytes` initial probe buffering (ensuring full 8 KiB binary detection even on short pipe reads), `read_stream_bounded` stderr draining, monotonic timeout, and deterministic `proc.kill()` + `proc.wait()` cleanup on early stop, error, or cancellation.
2. **In-scope line-reader simplification & ref helpers (`src/apex_eyes/tools.py`):**
   - Extract `_BoundedLineReader` from `_read_file_sync` (`tools.py:695-845`) encapsulating the 8 KiB NUL-byte binary check, 10 MiB `READ_MAX_SCAN_BYTES` pre-`start_line` scan guard, `advance_pem_block_state` tracking, and `400 lines / 48 KiB` bounded `bytearray` capture; reuse it in both `_read_file_sync` and `_read_file_ref`.
   - Add `_validate_git_ref(ref)` rejecting empty strings, length >256, leading `-`, ASCII control chars, any whitespace, `:`, `..`, `@{`, and characters outside `_SAFE_GIT_REF_RE`.
   - Add `_resolve_git_commit_oid(git_ctx, validated_ref)` invoking `git rev-parse --verify --end-of-options <ref>^{commit}` and asserting a canonical 40-hex OID; format Line-1 provenance as `detached@<oid[:7]>` when `validated_ref` is a hex prefix of `oid`, else `<validated_ref>@<oid[:7]>` (redacted/sanitized by `format_stamped_output`).
   - Add `_resolve_git_tree_entry(git_ctx, commit_oid, rel)` using `git ls-tree -z -d <commit_oid> -- :(literal)<rel>`, asserting exact path match and 40-hex OID, allowing only `100644`/`100755` blobs and `040000` trees while explicitly rejecting `120000` symlinks and `160000` submodules.
3. **Wire `ref` into `list_workspace` and `read_file` (`src/apex_eyes/tools.py`, `src/apex_eyes/mcp_server.py`):**
   - `list_workspace(..., ref=None)`: when `ref is not None`, skip the multi-repo index shortcut (`tools.py:602`), validate `ref`, check `is_blocked_path(rel)` before git execution, resolve target tree OID, and run level-order BFS via `git ls-tree -z <tree_oid>` (1 MiB stdout cap, dropping partial trailing NUL record on truncation) enforcing `is_blocked_path` on every entry, allowing only `040000` trees and `100644`/`100755` blobs (skipping `120000`/`160000`), `LIST_COLLAPSED_DIRS`, root/subpath `max_depth` (`1`/`2`, clamped `1..5`), `LIST_MAX_PATHS` (500), `LIST_MAX_VISITED_ENTRIES` (2,500), and `LIST_WALL_CLOCK_BUDGET_SECONDS` (`4s`, passed as remaining per-call timeout).
   - `read_file(..., ref=None)`: check `is_blocked_path(rel)` before git execution, validate/resolve `ref`, verify `rel` is a `100644`/`100755` blob via `_resolve_git_tree_entry`, stream via `stream_git_readonly(..., ["cat-file", "blob", blob_oid], min_first_chunk_bytes=BINARY_PROBE_BYTES)` into `_BoundedLineReader`, omit `<2s` mtime drift note, apply `redact_secrets(..., in_pem_block=started_in_pem)`, and cap via `_finalize_capped_output`.
   - Update `mcp_server.py:34-61,99-111` descriptions and `instructions` to document optional `ref`.
4. **Update `SPEC.md` §5 and tests:**
   - Co-update `SPEC.md` §5 (`list_workspace` and `read_file` bullets) for `ref` validation, `ls-tree -z` mode checks, and bounded `cat-file blob` streaming.
   - Update `tests/test_http_mcp_stub.py:421-427` `expected_params` to include `"ref"` on `list_workspace` and `read_file`.

### Spec-Derived Tests
- `tests/test_tools.py`: branch/tag/short-and-full-SHA reads & listings without changing working-tree `HEAD`; linked worktree `ref` reads; `100755` executable blob; `start_line`/`end_line`, 400-line, 48 KiB, and 10 MiB pre-start scan bounds; `list_workspace` depth defaults/clamping, collapsed dirs (and explicit collapsed target), 500-path/2,500-visited/4s monotonic wall-clock truncation, multi-repo error with omitted `repo`, and non-git error.
- `tests/test_adversarial_security.py`: ref option-injection and syntax rejection (`-`/`--all`, NUL/newline, whitespace, `HEAD:.env`, `..`, `HEAD@{0}`, non-commit blob/tree OID); historical `120000` symlink and `160000` submodule (via `git update-index --cacheinfo`) rejected in `read_file` and skipped/rejected in `list_workspace`; blocked paths (`.env*`, `.pem`, `.git/config`, `prod.env/`) denied before git execution and omitted in `list_workspace`; binary blob (including NUL at offset >4 KiB with `end_line=1`); stateful PEM/PGP mid-block redaction and branch-name secret redaction; malicious `.git/config` filter neutralization on `ref` calls.

### Risks/Follow-Ups
- **Risk:** `git ls-tree -z` per-directory BFS on very wide trees at `max_depth=5` spawns one subprocess per visited non-collapsed directory; mitigated by capping each call's timeout to remaining `4s` wall-clock budget and enforcing `LIST_MAX_PATHS`/`LIST_MAX_VISITED_ENTRIES`.
- **Follow-up (non-blocking):** Consider adding optional `ref` support to `search_code` (`git grep`) in a future unit if needed.

## Changes
- SPEC.md
- src/apex_eyes/mcp_server.py
- src/apex_eyes/tools.py
- src/apex_eyes/workspace.py
- tests/test_adversarial_security.py
- tests/test_http_mcp_stub.py
- tests/test_tools.py

## Decisions
- DEC-043: Used `git ls-tree -z --full-tree <commit_oid> -- :(literal)<rel>` without `-d` in `_resolve_git_tree_entry` after verifying on Git 2.47.3 that `-d` suppresses blob entries, whereas omitting `-d` with normalized trailing-slash-free paths returns the exact single entry for trees, blobs (`100644`/`100755`), symlinks (`120000`), and submodules (`160000`) without descending into children.
- DEC-044: Added a `GitTimeoutError(WorkspaceError)` subclass in `src/apex_eyes/workspace.py` so `_list_workspace_ref` can distinguish monotonic wall-clock timeouts (returning partial output with truncation footer) from fail-closed git config/security errors (raising `ToolError`) without string matching.
- DEC-045: Bounded `stream_git_readonly`'s initial `min_first_chunk_bytes` probe loop to read `min_first_chunk_bytes - len(initial_buf)` bytes per read so short pipe chunks are buffered to the full 8 KiB binary check before `on_chunk` runs while avoiding unnecessary over-reads on early `end_line` stops.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT: ACCEPT. UNIT-14 cleanly implements read-only `ref` inspection on `list_workspace` and `read_file` while preserving every SPEC.md §4/§5 security, concurrency, and resource-bound invariant. Shared hardened command construction (`_build_git_readonly_cmd_and_env`), bounded stdout streaming with 8 KiB initial probe buffering and deterministic kill/reap cleanup (`stream_git_readonly`), and shared `_BoundedLineReader` / output formatters eliminate duplication between working-tree and `ref` paths. Strict ref validation, `--end-of-options` + `^{commit}` 40-hex OID verification, pre-git `is_blocked_path` enforcement, `git ls-tree -z` mode checks (`040000`/`100644`/`100755` only; rejecting/skipping `120000` symlinks and `160000` submodules), stateful PEM tracking, uniform secret redaction, and `list_workspace` BFS budgets are verified by functional and adversarial tests alongside a passing `scripts/check.sh` gate (102/102 tests).

## Follow-ups
- Optional future unit: add read-only `ref` support to `search_code` (e.g., via `git grep`) if needed.
