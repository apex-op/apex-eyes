# UNIT-9: MCP tools, git config isolation, & secret redaction hardening

## Goal
1. `UNIT-9: MCP tools, git config isolation, & secret redaction hardening` — Track PEM block state across `read_file` Phase 1 skipped lines, cover `PGP PRIVATE KEY BLOCK`, and redact orphaned-`END` mid-PEM hunks in `redact_secrets` (P1); block `.git/config` `log.showSignature`/`gpg*.program` and `[filter "<name>"]` drivers in `run_git_readonly` (P1); prefix `git_diff` target path with `:(literal)` to prevent pathspec magic bypass (P2); align `*.env/` excludes in `rg`/`git` and handle `rg --null` multiline filenames safely (P2); fix `_SECRET_KV_RE` for quoted secrets with spaces/delimiters (P2); redact branch names in Line-1 stamps (P3).

## Plan
### Scope & Goals (`UNIT-9`)
Harden the read-only MCP tool layer, git subprocess isolation, and secret redactor across `src/apex_eyes/security.py`, `src/apex_eyes/workspace.py`, and `src/apex_eyes/tools.py` with full regression coverage in `tests/test_adversarial_security.py` and `tests/test_tools.py`.

### Detailed Design

1. **PEM/PGP private key tracking & orphaned-`END` redaction (`src/apex_eyes/security.py`, `src/apex_eyes/tools.py`)**
   - Expand `_PEM_BEGIN` / `_PEM_END` in `src/apex_eyes/security.py` (still assembled programmatically without literal secret headers to pass `scripts/check.sh`'s leak scan) using bounded label pattern `[A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?` so `PGP PRIVATE KEY BLOCK` and all standard PEM private key headers are covered without backtracking risk.
   - Export an O(1)-memory byte-chunk state helper `advance_pem_block_state(overlap: bytes, chunk: bytes, in_pem_block: bool) -> tuple[bool, bytes]` (using a fixed `128`-byte overlap derived from the same `_PEM_BEGIN`/`_PEM_END` patterns, ignoring matches ending within `overlap` so boundary-spanning markers are counted exactly once).
   - Update `redact_secrets(text: str, *, in_pem_block: bool = False) -> str`:
     - When `in_pem_block=True`, redact from `\A` through the first `_PEM_END` (or return `"[REDACTED:PEM_PRIVATE_KEY]"` if no `_PEM_END` appears in the slice), then run normal redaction on the remainder.
     - In standard redaction, run `_PEM_COMPLETE_RE` (`BEGIN ... END`), then `_PEM_ORPHAN_END_RE` (`\A[\s\S]*` + `_PEM_END`) to redact any remaining orphaned-`END` mid-PEM hunks, then `_PEM_TRUNCATED_RE` (`BEGIN ... \Z`), followed by token/header/URL/KV redactors.
   - In `ReadOnlyToolset._read_file_sync` (`src/apex_eyes/tools.py`), feed every Phase 1 (`next_lineno < start_line`) byte slice through `advance_pem_block_state` so `started_in_pem` is preserved across skipped lines and 8 KiB chunk boundaries without buffering skipped bytes. In `read_file`, redact `"\n".join(collected)` via `redact_secrets(..., in_pem_block=started_in_pem)` before prepending `header_lines` (`File: ...` and `<2s` drift note) so headers remain intact while mid-PEM slices are fully redacted.
   - In `ReadOnlyToolset.git_diff` (`_filter_diff_sections`), also redact per diff hunk (`@@ ... @@` bodies) so an orphaned-`END` hunk in one file redacts only that hunk's leaked body without erasing `Diff summary:` or sibling files' diffs (`_finalize_capped_output` still redacts the full output as defense in depth).

2. **Git config execution isolation (`src/apex_eyes/workspace.py`, `src/apex_eyes/tools.py`)**
   - In `src/apex_eyes/workspace.py`, add a bounded `O_NOFOLLOW` config scanner `_discover_git_filter_names(git_ctx: GitContext) -> tuple[str, ...]` (hard caps: `256 KiB` total scan bytes, `256` filter names, include depth `<= 2`) inspecting `config` and `config.worktree` under the repo's `.git` dir (or mounted common + worktree git dirs in `git_ctx.safe_dirs`), plus relative `[include]`/`[includeIf]` files strictly inside mounted repo/git dirs (ignoring missing external paths). Fail closed with `WorkspaceError` on symlinked (`ELOOP`), non-regular, or oversized config files. Extract both quoted `[filter "<name>"]` (with git-config backslash unescaping) and legacy `[filter.<name>]` subsection names.
   - In `_run_git_readonly_unlocked`, run `_discover_git_filter_names` via `asyncio.to_thread` and harden `cmd` / `env`:
     - Add `"--no-pager"` (neutralizes `pager.<cmd>`) and `"GIT_PAGER": "cat"`.
     - Add `-c log.showSignature=false`, `-c gpg.format=openpgp`, `-c gpg.program=/bin/false`, `-c gpg.openpgp.program=/bin/false`, `-c gpg.x509.program=/bin/false`, `-c gpg.ssh.program=/bin/false`.
     - For every discovered filter `<name>`, append `-c filter.<name>.clean=`, `-c filter.<name>.smudge=`, `-c filter.<name>.process=`, and `-c filter.<name>.required=false`.
   - In `ReadOnlyToolset.git_status` (`src/apex_eyes/tools.py`), pass `"--no-show-signature"` to `git log`.

3. **`git_diff` literal pathspec guard (`src/apex_eyes/tools.py`)**
   - In `ReadOnlyToolset.git_diff`, pass `f":(literal){rel_target}"` (instead of raw `str(rel_target)`) after `"--"` when `rel_target is not None` so git never interprets pathspec magic (`:(glob)`, `:(icase)`, `:!`, wildcards).

4. **`*.env/` excludes & `rg --null` multiline filename safety (`src/apex_eyes/security.py`, `src/apex_eyes/tools.py`)**
   - Add `"!*.env/**"` and `"!**/*.env/**"` to `_build_rg_iglobs()` and `":(exclude,glob,icase)**/*.env/**"` to `_build_git_pathspec_excludes()` in `src/apex_eyes/security.py` to match `is_blocked_path`.
   - In `ReadOnlyToolset.search_code` (`src/apex_eyes/tools.py`), track `in_multiline_filename: bool` while reading `rg --null` stdout lines: any line lacking `b"\x00"` sets `in_multiline_filename = True` and is skipped; the subsequent line containing `b"\x00"` resets `in_multiline_filename = False` and is discarded so embedded-newline filenames (e.g., `.env\nREADME.md`) can never spoof a safe path. Partition on `b"\x00"` in bytes prior to UTF-8 decoding.

5. **Quoted `_SECRET_KV_RE` fix (`src/apex_eyes/security.py`)**
   - Update `_SECRET_KV_RE` to use disjoint alternation for double-quoted (`"((?:[^"\\\r\n]|\\[^\r\n])+)"`), single-quoted (`'((?:[^'\\\r\n]|\\[^\r\n])+)'`), and unquoted (`([^\s"'#,;)}]+)`) values, updating `_replace_secret_kv` accordingly so quoted secrets containing spaces, `#`, `,`, `;`, `)`, `}`, opposite quotes, or escaped quotes are redacted while preserving adjacent fields, placeholders, and unquoted code references.

6. **Line-1 stamp branch redaction (`src/apex_eyes/workspace.py`)**
   - In `format_stamped_output`, sanitize control/bracket characters in `branch`, apply `redact_secrets(...)`, and re-sanitize brackets/controls (`_sanitize_stamp_token(redact_secrets(_sanitize_stamp_token(branch, "none")), "none")`) so secrets embedded in branch names are redacted without breaking `[apex-eyes · repo: ... · branch: ...]` framing.

### Verification Plan
- Add adversarial & functional regression tests in `tests/test_adversarial_security.py` and `tests/test_tools.py` covering:
  - `read_file` mid-PEM slices (both strictly inside a PEM/PGP block and ending past `END`), 8 KiB chunk-boundary `BEGIN` markers, post-PEM safe lines, `PGP PRIVATE KEY BLOCK`, direct `redact_secrets` orphaned-`END` inputs, and `git_diff` mid-PEM orphaned-`END` hunks.
  - Malicious `.git/config` (`log.showSignature`, `gpg*.program`, `pager.*`, `[filter "<name>"]` clean/smudge/process/required with `.gitattributes`, linked-worktree common config filters, and symlinked `.git/config` fail-closed rejection).
  - `git_diff` pathspec magic/wildcard inputs (`:(glob)*`, `:!README.md`, `src/*`) blocked from matching while literal file/dir targets still work.
  - `*.env/` directory blocking across all 5 tools + constant assertions, and POSIX embedded-newline filename (`evil\nREADME.md` / `.env\nREADME.md`) anti-spoofing in `search_code`.
  - Quoted `_SECRET_KV_RE` secrets with spaces, `#`, `,`, `;`, `)`, `}`, mixed quotes, and escaped quotes without false-redacting placeholders or sibling fields.
  - Branch names containing tokens/KVs redacted in Line-1 stamps across tools.
- Run canonical gate `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, and sensitive-data leak scan).

## Changes
- src/apex_eyes/security.py
- src/apex_eyes/tools.py
- src/apex_eyes/workspace.py
- tests/test_adversarial_security.py
- tests/test_tools.py

## Decisions
- DEC-023: Decoded mounted git config bytes with errors='surrogateescape' in _discover_git_filter_names so harmless non-UTF-8 bytes in comments or unrelated fields remain tolerated while non-UTF-8 bytes in [filter] subsection names or [include]/[includeIf] paths fail closed with WorkspaceError.
- DEC-024: Moved embedded NUL-byte checks in _resolve_git_include_target into the fail-closed control-character WorkspaceError branch so Git's C-string fopen() truncation on [include] paths cannot bypass filter discovery.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT (round 3): UNIT-9 satisfies all queued hardening items and repository invariants with clean, well-scoped implementation and thorough adversarial test coverage. Audited the full composite diff (1599 lines across security.py, tools.py, workspace.py, test_adversarial_security.py, and test_tools.py), files on disk, and check.log: (1) O(1)-memory stateful PEM/PGP private-key block tracking across read_file Phase 1 skipped lines (including 8 KiB chunk-boundary overlap), PGP PRIVATE KEY BLOCK coverage, and per-hunk orphaned-END redaction in redact_secrets and git_diff; (2) fail-closed O_NOFOLLOW git config scanner with surrogateescape decoding, UTF-8/control-char validation on filter names and include paths, bounded scan size/filter count/include depth, symlink and cross-repo include rejection, and neutralization of [filter] drivers (including legacy dot and '='-bearing names via -c/GIT_CONFIG_*), log.showSignature, gpg*.program, and pagers; (3) :(literal) pathspec prefix on git_diff target paths; (4) aligned *.env/** excludes in ripgrep/git and multiline rg --null filename spoof discarding; (5) linear-time _SECRET_KV_RE handling quoted secrets with spaces, delimiters, and escaped quotes; and (6) Line-1 stamp branch secret redaction across all 5 tools. All 72 tests and static/leak checks pass with zero regressions.

## Follow-ups
- None.
