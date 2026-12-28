# UNIT-2: 5 read-only MCP tools, secret blocking/redaction, & adversarial tests

## Goal
1. `UNIT-2: 5 read-only MCP tools, secret blocking/redaction, & adversarial tests`

## Plan
Implement the 5 strictly read-only MCP tools (`list_workspace`, `read_file`, `search_code`, `git_status`, `git_diff`), defense-in-depth secret blocking/redaction, lock-free read-only git/file access with linked worktree support, and the full functional, adversarial security, and concurrency test suites.

### Architecture & Module Breakdown

1. **`src/apex_eyes/config.py` (modify):**
   - Extend frozen `Settings` with:
     - `workspace_root: Path = Path("/workspace")` (env: `APEX_EYES_WORKSPACE_ROOT`)
     - `workspace_git_root: Path = Path("/workspace-git")` (env: `APEX_EYES_WORKSPACE_GIT_ROOT`)
     - `rg_bin: str = "/usr/bin/rg"` (env: `APEX_EYES_RG_BIN`)
     - `git_bin: str = "/usr/bin/git"` (env: `APEX_EYES_GIT_BIN`)
   - Validate non-empty binary paths and keep all existing defaults/validators intact.

2. **`src/apex_eyes/security.py` (new):**
   - **Uniform path/glob blocklist (`is_blocked_path(rel_path) -> str | None`):**
     - Normalize to POSIX relative segments and evaluate case-insensitively across all 5 tools:
       - Any `.git` path component (`.git`, `.git/config`, `.git/HEAD`, `sub/.git/config`, etc.; keeps `.gitignore`, `.gitattributes`, `.gitmodules` readable).
       - Blocked sensitive directories: `.ssh`, `.aws`, `.gnupg`, `.kube`.
       - Environment files: `.env`, `.env.*`, `*.env`.
       - Private keys, keystores, & certs: `.pem`, `.key`, `.p8`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, `.ovpn`, `.gpg`, `.pgp`, `.crt`, `.cer`, `.der`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `authorized_keys`, `known_hosts`, `master.key`, `*.priv`, `*.private`.
       - Credential/secret/config stores: `.netrc`, `_netrc`, `.npmrc`, `.pypirc`, `.pgpass`, `.my.cnf`, `.htpasswd`, `.dockercfg`, `kubeconfig`, `cookies.txt`, `google-services.json`, `auth.json`, `token.json`, `tokens.json`, `service-account*.json`, `service_account*.json`, `terraform.tfvars*`, `*.tfvars`, `terraform.tfstate*`, `vault.yml`, `vault.yaml`, `.vault-pass*`, and config/data files (`json`, `yaml`, `yml`, `toml`, `ini`, `cfg`, `txt`, `conf`, `xml`, `properties`) whose basename matches `*secret*` or `*credential*` (avoiding false positives on normal `.py`/`.ts`/`.md` source files).
       - SQLite & local DBs: `.sqlite`, `.sqlite3`, `.sqlite-wal`, `.sqlite3-wal`, `.sqlite-shm`, `.sqlite3-shm`, `.db`, `.db-wal`, `.db-shm`, `.sdb`, `.ldb`, `.mdb`, `.rdb`, `.dump`.
   - **Safe path normalization & `O_RDONLY | O_NOFOLLOW` descriptor opener:**
     - `normalize_relative_path(raw: str, *, allow_empty: bool = False) -> PurePosixPath`: reject NUL bytes, leading `/` or `\`, backslashes, drive prefixes, and any `..` segment.
     - `open_dir_nofollow(root: Path, rel: PurePosixPath) -> int` and `open_file_nofollow(root: Path, rel: PurePosixPath) -> tuple[int, os.stat_result]`: walk every intermediate segment via `os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=cur_fd)` (closing every intermediate FD in `finally`), open the leaf with `os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC`, verify `stat.S_ISREG(st.st_mode)` (rejecting symlinks, directories, FIFOs, sockets, devices), and check `is_blocked_path(rel)` before opening.
     - `is_binary_sample(sample: bytes) -> bool`: returns `True` if `b"\x00"` appears in the first `8192` bytes (`8 KiB`).
   - **Uniform output secret redactor (`redact_secrets(text: str) -> str`):**
     - Redact multiline PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` through `-----END ... PRIVATE KEY-----`) AND truncated PEM private key blocks missing an `END` line through end-of-chunk.
     - Redact high-confidence token prefixes (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `sk-`, `sk-ant-`, `sk_live_`, `rk_live_`, `AIza`, `AKIA`/`ASIA`, `tskey-`, `xox[baprs]-`, `ae_(?:at|rt|kill|sec|code|pair)_`, JWTs).
     - Redact `Authorization: Bearer/Basic ...` values, credentialed URLs (`scheme://user:pass@host`), and high-confidence secret key-value assignments (`API_KEY`, `SECRET_KEY`, `PRIVATE_KEY`, `ACCESS_TOKEN`, `REFRESH_TOKEN`, `CLIENT_SECRET`, `AWS_SECRET_ACCESS_KEY`, `PASSWORD`, `DATABASE_URL`) while ignoring obvious placeholders (`<...>`, `$VAR`, `${VAR}`, `REDACTED`).
     - Assemble regex string literals cleanly (matching `scripts/check.sh` style where needed) so tracked files never trip the sensitive-data leak scanner.

3. **`src/apex_eyes/workspace.py` (new):**
   - **Mounted repository discovery & slug validation:**
     - Validate slug format (`^[A-Za-z0-9._-]+$`, not `.` or `..`).
     - List real (non-symlink) directories directly under `settings.workspace_root` in deterministic sorted order.
     - Resolve `repo: str | None`: if provided, validate slug and verify mounted directory; if omitted and exactly 1 repo is mounted, select it automatically; if omitted and >1 mounted, raise `ToolError` listing available slugs (except `list_workspace`, which returns a multi-repo index); if 0 mounted, raise `ToolError`.
   - **Linked worktree `.git` resolution (`aa/DECISIONS.md` #8):**
     - Inspect `<repo_root>/.git` via `lstat` (never follow symlinks outside repo):
       - Real directory -> normal git repo (`git_dir=None`, `safe_dirs=[repo_root]`).
       - Regular file starting with `gitdir:` -> check `<workspace_git_root>/<slug>`:
         - If `gitdir:` ends with `/worktrees/<wt_name>` (validated single safe segment) and `<workspace_git_root>/<slug>/worktrees/<wt_name>` is a real directory under `<workspace_git_root>/<slug>`, set `GIT_DIR=<workspace_git_root>/<slug>/worktrees/<wt_name>`, `GIT_WORK_TREE=<repo_root>`, and pass `-c safe.directory=` for `repo_root`, `<workspace_git_root>/<slug>`, and `<git_dir>`.
         - Else if `<workspace_git_root>/<slug>/HEAD` exists as a regular file, set `GIT_DIR=<workspace_git_root>/<slug>`, `GIT_WORK_TREE=<repo_root>`, and `safe.directory` for both.
         - Never trust arbitrary `gitdir:` paths pointing outside `workspace_root` / `workspace_git_root`.
   - **Lock-free safe `git` subprocess runner (`run_git_readonly`):**
     - Always use `asyncio.create_subprocess_exec` (`shell=False`) with timeout (`5.0s`), bounded stdout/stderr capture, and deterministic `proc.kill()` + `await proc.wait()` on timeout.
     - Always pass `--no-optional-locks`, explicit `-c safe.directory=<path>` entries, `-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`, `-c core.pager=cat`, `-c gc.auto=0`, `-c diff.external=` / `--no-ext-diff`, and protocol-disable configs (`protocol.{file,ext,http,https,ssh}.allow=never`), plus sanitized env (`GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=`, `LC_ALL=C`, `PATH=/usr/bin:/bin`, and `GIT_DIR`/`GIT_WORK_TREE` when linked worktree).
   - **Branch detection & deterministic Line-1 stamp:**
     - `resolve_branch(repo) -> str`: short symbolic branch name, `detached@<short-sha>` on detached HEAD, or `none` for non-git dirs.
     - `format_stamped_output(project: str, branch: str, body: str) -> str`: sanitize single-line `project`/`branch` tokens, redact `body` via `redact_secrets`, and return `[apex-eyes · repo: <project> · branch: <branch>]\n<redacted_body>`.

4. **`src/apex_eyes/tools.py` (new):**
   - Implement `ReadOnlyToolset` holding `Settings` + injectable `clock` (`time.time`) with 5 async methods raising `mcp.server.mcpserver.exceptions.ToolError` for anticipated errors:
     1. `list_workspace(repo: str | None = None, path: str = "", max_depth: int = 3) -> str`:
        - Multi-repo index when `repo is None` and >1 repos mounted (`[apex-eyes · repo: workspace · branch: multi]` + sorted `slug (branch: ...)` list).
        - Single-repo walk via `O_RDONLY | O_NOFOLLOW | O_DIRECTORY` (never follows symlinks), deterministic sorted order, default `max_depth=3` (`>= 1`, hard recursion bound `32`), hard cap `500` paths with truncation notice; omits blocked paths completely (reporting only hidden count, never filenames); collapses noisy cache/dep dirs (`node_modules`, `.venv`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`) unless explicitly targeted by `path`.
     2. `read_file(path: str, repo: str | None = None, start_line: int = 1, end_line: int | None = None) -> str`:
        - Validates `path` + `is_blocked_path`, opens via `open_file_nofollow`, rejects non-regular files and NUL-byte binaries (`8 KiB` probe).
        - Validates `start_line >= 1` and `end_line >= start_line`; streams bounded bytes (max `10 MiB` scan guard before `start_line`), enforces `400` lines and `48 KiB` (`49_152` bytes) hard caps with truncation notice.
        - Emits `<2s` `mtime` drift notice when `abs(clock() - st.st_mtime) < 2.0`.
        - Formats numbered lines, redacts output, and prepends deterministic Line-1 stamp.
     3. `search_code(query: str, repo: str | None = None, path: str = "", regex: bool = False, case_sensitive: bool = False, glob: str | None = None) -> str`:
        - Validates non-empty `query`, optional `path` (via `open_dir_nofollow` / `open_file_nofollow` + `is_blocked_path`), and optional `glob` (rejecting NUL/newlines/leading `-`).
        - Invokes `settings.rg_bin` with `shell=False`, `--no-config`, `--color=never`, `--no-heading`, `--with-filename`, `--line-number`, `--null` (`-0`), `--max-filesize=1M`, `--max-columns=240`, `--max-columns-preview`, `-F` when `not regex`, `-i` when `not case_sensitive`, explicit `!`-globs for blocked paths/dirs, and `--` separator before `query` and target path (eliminating flag injection).
        - Streams stdout under `3.0s` overall deadline, verifies each matched path is not a symlink and not matched by `is_blocked_path`, redacts each match line, stops and terminates/reaps `rg` immediately on reaching `60` matches or `32 KiB` (`32_768` bytes). Handles exit code `1` (no matches) cleanly.
     4. `git_status(repo: str | None = None) -> str`:
        - Runs lock-free `git status --porcelain=v2 --branch --untracked-files=normal` and `git log -n 5 --oneline --decorate=short` (gracefully handling unborn HEAD / empty commit history).
        - Filters any porcelain v2 lines referencing `is_blocked_path` paths (recording hidden count without leaking blocked filenames), redacts output, and prepends deterministic Line-1 stamp.
     5. `git_diff(repo: str | None = None, staged: bool = False, base: str | None = None, path: str | None = None, include_lockfiles: bool = False) -> str`:
        - Validates optional `base` ref (must not start with `-`; safe git ref charset only) and optional `path` (normalized, non-blocked, no traversal/symlink).
        - Runs lock-free `git diff --no-ext-diff --no-textconv --no-color --stat` and full diff (`--cached` if `staged`), passing `:(exclude)` pathspecs for blocked patterns and (unless `include_lockfiles=True`) common lockfiles (`uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `go.sum`, `flake.lock`, `bun.lock`, `bun.lockb`, `*.lock`).
        - Post-filters both `--stat` lines and `diff --git a/... b/...` sections through `is_blocked_path` so tracked secret files are never exposed even if renamed/matched ambiguously.
        - Redacts output and enforces the `64 KiB` (`65_536` bytes) hard cap (UTF-8-safe truncation with notice), prepending the deterministic Line-1 stamp.

5. **`src/apex_eyes/mcp_server.py` (new, replacing deleted `src/apex_eyes/mcp_stub.py`) & `src/apex_eyes/app.py` (modify):**
   - Replace `mcp_stub.py` with `mcp_server.py` exporting `register_tools(server, settings)`, `build_mcp_server(settings)`, and `build_mcp_http_app(server, max_body_bytes=...)`.
   - Register all 5 tools with `ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)` and `structured_output=False` (verified on `mcp 2.4.1` so text responses emit directly as `TextContent` without a synthetic `{"result": ...}` JSON wrapper).
   - Update `src/apex_eyes/app.py` to import from `apex_eyes.mcp_server`, pass `settings` into `build_mcp_server(settings)`, and exempt `POST /shutdown` from the shared concurrency cap in `SecurityHardeningMiddleware` (small non-blocking hardening from `UNIT-1` review so emergency kill switch cannot `503` under request saturation).

6. **Tests & Verification:**
   - Update `tests/test_http_mcp_stub.py`: assert `tools/list` returns the 5 read-only tools with expected `ToolAnnotations` over authenticated Streamable HTTP `/mcp`, and verify `POST /shutdown` succeeds while `max_concurrent_requests` is saturated.
   - Add `tests/test_tools.py`: functional and Streamable HTTP tests for all 5 tools, Line-1 stamps, caps (`500` paths, `400` lines/`48 KiB`, `60` matches/`32 KiB`, `64 KiB` diff), `<2s` `mtime` drift notice (fresh vs backdated file), literal `-F` default vs `regex=True`, lockfile exclusion toggle, multi-repo selection/index, and linked git worktree resolution via `/workspace-git/<slug>`.
   - Add `tests/test_adversarial_security.py`: symlink escape (file, intermediate dir, symlink-to-blocked-file), `..`/absolute/NUL path traversal, FIFO non-blocking rejection, binary NUL-byte rejection, uniform path blocklist across ALL 5 tools (`.env*`, `.pem`/`.key`, `secrets.json`, `.sqlite3`, `.git/config`), uniform output redaction across all tools (including truncated PEM private keys), `rg` flag-injection (`--pre=sh`), and malicious `.git/config` hook/fsmonitor/ext-diff resistance. Construct all fake test secret strings programmatically so `scripts/check.sh`'s leak scan passes cleanly.
   - Add `tests/test_concurrency.py`: concurrent live `git` commit + file-write loop running alongside parallel `list_workspace`, `read_file`, `search_code`, `git_status`, and `git_diff` calls verifying zero git lock contention (`index.lock` errors) and clean responses.
   - Run `bash scripts/check.sh` (`ruff check`, `ruff format --check`, `mypy`, `pytest`, sensitive-data leak scan) and confirm 100% pass.

### Non-Blocking Follow-Ups (Deferred)
- `oauth.py` `MultiPartException` -> `400` handling and extra env/header unit assertions from `UNIT-1` review remain deferred to `UNIT-3` to keep `UNIT-2` strictly focused on the read-only MCP tool surface.

## Changes
- src/apex_eyes/app.py
- src/apex_eyes/config.py
- src/apex_eyes/mcp_server.py
- src/apex_eyes/mcp_stub.py
- src/apex_eyes/security.py
- src/apex_eyes/tools.py
- src/apex_eyes/workspace.py
- tests/test_adversarial_security.py
- tests/test_concurrency.py
- tests/test_http_mcp_stub.py
- tests/test_tools.py

## Decisions
- DEC-001: Bounded read_file line streaming using bytearray + raw_cap so newline-free files never retain skipped bytes before start_line (enforcing READ_MAX_SCAN_BYTES per chunk) and stop immediately once an unterminated line exceeds line_byte_budget.
- DEC-002: Expanded uniform .env blocking to .env* (including .env*/** directory segments) across is_blocked_path, ripgrep iglobs, and git pathspec excludes so .envrc, .env_local, and .env-prod are blocked uniformly across all 5 tools.
- DEC-003: Handled truncated git_status / git log stdout gracefully (tolerate SIGKILL returncode when truncated=True, drop incomplete trailing line before is_blocked_path filtering, and append explicit truncation notice).
- DEC-004: Pinned --src-prefix=a/ and --dst-prefix=b/ in git_diff so repo-local diff.noprefix and diff.mnemonicPrefix configs cannot break diff section path extraction.

## Checks & Results
- `bash scripts/check.sh` — PASS (Gate passed (exit 0))

## Review
- ACCEPT (round 2): ACCEPT: UNIT-2 cleanly implements all 5 strictly read-only MCP tools (list_workspace, read_file, search_code, git_status, git_diff) wired into Streamable HTTP /mcp with read-only/non-destructive/idempotent/closed-world ToolAnnotations, deterministic Line-1 stamps, O_RDONLY|O_NOFOLLOW|O_NONBLOCK descriptor opens, uniform sensitive-path blocking and output secret redaction, lock-free read-only git execution with explicit safe.directory and /workspace-git/<slug> linked worktree support, <2s mtime drift notice, and POST /shutdown concurrency-cap exemption. All Attempt 1 remediation items are verified in code and covered by regression tests (bounded newline-free read_file streaming with 10 MiB pre-start_line scan cap, .env* uniform blocklist including .envrc/.env_local/.env-prod, truncated git status/log partial-line dropping, canonical --src-prefix=a/ --dst-prefix=b/ on git_diff, and host_area deletion in linked worktree testing). Full check gate passes (31/31 pytest, ruff, mypy, leak scan) with zero invariant violations.

## Follow-ups
- oauth.py MultiPartException -> 400 handling and extra env/header assertions from UNIT-1 review remain deferred to UNIT-3.
