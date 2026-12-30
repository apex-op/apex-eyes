# SESSION — apex-eyes

## Status
Last completed UNIT-14 (Implemented UNIT-14 across src/apex_eyes/workspace.py, src/apex_eyes/tools.py, src/apex_eyes/mcp_server.py, SPEC.md, and tests: extracted shared hardened `_build_git_readonly_cmd_and_env` and added bounded `stream_git_readonly` (with `min_first_chunk_bytes` probe buffering, stderr draining, and deterministic kill/reap cleanup) plus `GitTimeoutError`; extracted `_BoundedLineReader` shared by working-tree and `ref` reads; added optional `ref: str | None = None` to `list_workspace` and `read_file` with strict ref validation, lock-free `git rev-parse --verify --end-of-options <ref>^{commit}` canonical 40-hex OID resolution, pre-git `is_blocked_path` checks, `git ls-tree -z` mode enforcement (`040000`/`100644`/`100755` only; rejecting/skipping `120000` symlinks and `160000` submodules), bounded `git cat-file blob` streaming with 8 KiB binary probe / 10 MiB scan cap / stateful PEM tracking / uniform redaction / 400-line & 48 KiB caps, and `list_workspace` BFS depth/collapsed-dir/500-path/2,500-visited/4,000ms budgets; co-updated MCP tool descriptions/instructions and `SPEC.md` §5; and added functional and adversarial security tests. Verified with `bash scripts/check.sh` (ruff check, ruff format --check, mypy strict, 102/102 pytest passing, and sensitive-data leak scan passed).)

## Next
Queue complete

## Carry-Forward
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional pre-existing popup polish: `browser-badge/popup.js` `onStateChange` clears `#status-message` on `confirming`/`error` -> `idle`, but not `stopped` -> `idle` (clicking Refresh after daemon restart leaves the prior stopped message visible).
- Optional future unit: add read-only `ref` support to `search_code` (e.g., via `git grep`) if needed.
