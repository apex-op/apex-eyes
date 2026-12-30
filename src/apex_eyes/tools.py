"""Five strictly read-only MCP tools with uniform secret blocking, redaction, and caps."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import re
import time
from collections import deque
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Annotated

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from apex_eyes.config import Settings
from apex_eyes.security import (
    BINARY_PROBE_BYTES,
    BLOCKED_GIT_PATHSPEC_EXCLUDES,
    BLOCKED_RG_IGLOBS,
    BlockedPathError,
    NonRegularFileError,
    PathSecurityError,
    advance_pem_block_state,
    has_symlink_component,
    is_binary_sample,
    is_blocked_path,
    is_safe_regular_file_nofollow,
    normalize_relative_path,
    open_dir_nofollow,
    open_file_nofollow,
    redact_secrets,
)
from apex_eyes.workspace import (
    DEFAULT_GIT_TIMEOUT_SECONDS,
    MountedRepo,
    WorkspaceError,
    format_stamped_output,
    list_mounted_repos,
    read_stream_bounded,
    resolve_branch,
    resolve_git_context,
    resolve_repo,
    run_git_readonly,
)

# Hard caps grounded in SPEC.md §5 (bounded response size, memory, and subprocess runtime).
LIST_ROOT_DEFAULT_MAX_DEPTH = 1
LIST_SUBPATH_DEFAULT_MAX_DEPTH = 2
LIST_HARD_MAX_DEPTH = 5  # Bound traversal depth to avoid wide/deep repo timeouts
LIST_MAX_PATHS = 500
LIST_MAX_VISITED_ENTRIES = 2_500
LIST_WALL_CLOCK_BUDGET_SECONDS = 4.0
LIST_COLLAPSED_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".remotion",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".vite",
        ".parcel-cache",
        ".cache",
        "dist",
        "build",
        "coverage",
        "venv",
        "target",
        ".pnpm-store",
        "Pods",
        "DerivedData",
    }
)
GIT_STATUS_MAX_LOCAL_BRANCHES = 8

READ_MAX_LINES = 400
READ_MAX_BYTES = 49_152  # 48 KiB hard output cap
READ_MAX_SCAN_BYTES = 10 * 1024 * 1024  # 10 MiB pre-start_line streaming guard
READ_MTIME_DRIFT_SECONDS = 2.0

SEARCH_TIMEOUT_SECONDS = 3.0
SEARCH_MAX_MATCHES = 60
SEARCH_MAX_BYTES = 32_768  # 32 KiB hard output cap
SEARCH_MAX_FILESIZE = "1M"
SEARCH_MAX_COLUMNS = 240
SEARCH_RG_THREADS = 2  # Bound per-invocation ripgrep worker threads under CPUQuota
_SEARCH_STREAM_LIMIT = 65_536
_SEARCH_MAX_STDERR_BYTES = 8_192

DIFF_MAX_BYTES = 65_536  # 64 KiB hard output cap
_DIFF_SUBPROCESS_CAP = 524_288  # 512 KiB intermediate capture before filtering/redaction/64 KiB cap

DEFAULT_EXCLUDED_LOCKFILES: tuple[str, ...] = (
    "uv.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile.lock",
    "Gemfile.lock",
    "composer.lock",
    "go.sum",
    "flake.lock",
    "bun.lock",
    "bun.lockb",
    "*.lock",
)

_LOCKFILE_EXACT_LOWER: frozenset[str] = frozenset(
    name.lower() for name in DEFAULT_EXCLUDED_LOCKFILES if not name.startswith("*")
)

_LOCKFILE_GIT_EXCLUDES: tuple[str, ...] = tuple(
    f":(exclude,glob,icase)**/{pattern}" for pattern in DEFAULT_EXCLUDED_LOCKFILES
)

# Safe git revision/range pattern (blocks leading '-', ':', whitespace, and shell metacharacters).
_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^-]+$")
_GIT_FOR_EACH_REF_FORMAT = (
    "--format=%(HEAD) %(refname:short) %(objectname:short) %(committerdate:short) %(subject)"
)
_DIFF_STAT_SUMMARY_RE = re.compile(r"^\s*\d+\s+files?\s+changed\b")
_DIFF_BRACE_RENAME_RE = re.compile(r"^(.*)\{(.*)\s+=>\s+(.*)\}(.*)$")


def _truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    if max_bytes <= 0:
        return "", bool(text)
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def _finalize_capped_output(
    project: str,
    branch: str,
    body: str,
    *,
    max_bytes: int,
    truncation_notice: str,
    already_truncated: bool = False,
) -> str:
    """Emit Line-1 stamp + redacted body strictly bounded to `max_bytes` UTF-8 bytes."""
    stamp_line = format_stamped_output(project, branch, "")
    prefix_bytes = len((stamp_line + "\n").encode("utf-8"))
    budget = max(0, max_bytes - prefix_bytes)
    redacted_body = redact_secrets(body)

    notice_suffix = f"\n{truncation_notice}" if redacted_body else truncation_notice
    notice_bytes = len(notice_suffix.encode("utf-8"))

    body_bytes = len(redacted_body.encode("utf-8"))
    if not already_truncated and body_bytes <= budget:
        return f"{stamp_line}\n{redacted_body}" if redacted_body else stamp_line

    if already_truncated and body_bytes + notice_bytes <= budget:
        combined = f"{redacted_body}{notice_suffix}" if redacted_body else truncation_notice
        return f"{stamp_line}\n{combined}"

    text_budget = max(0, budget - notice_bytes)
    clipped, _ = _truncate_utf8_bytes(redacted_body, text_budget)
    clipped = clipped.rstrip("\n")
    combined = f"{clipped}\n{truncation_notice}" if clipped else truncation_notice
    # Guarantee final output never exceeds max_bytes even if stamp + notice were unusually tight.
    final_body, _ = _truncate_utf8_bytes(combined, budget)
    return f"{stamp_line}\n{final_body}"


def _unquote_git_path(raw: str) -> str:
    """Decode C-style git quoted paths when git quotes control/special characters."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out = bytearray()
        idx = 0
        while idx < len(inner):
            ch = inner[idx]
            if ch == "\\" and idx + 1 < len(inner):
                nxt = inner[idx + 1]
                escapes = {
                    "n": b"\n",
                    "r": b"\r",
                    "t": b"\t",
                    "\\": b"\\",
                    '"': b'"',
                    "a": b"\a",
                    "b": b"\b",
                    "f": b"\f",
                    "v": b"\v",
                }
                if nxt in escapes:
                    out.extend(escapes[nxt])
                    idx += 2
                    continue
                if nxt in "01234567" and idx + 3 < len(inner):
                    octal = inner[idx + 1 : idx + 4]
                    if all(c in "01234567" for c in octal):
                        out.append(int(octal, 8))
                        idx += 4
                        continue
            out.extend(ch.encode("utf-8"))
            idx += 1
        return out.decode("utf-8", errors="replace")
    return s


def _is_lockfile_path(path_str: str) -> bool:
    name = PurePosixPath(path_str.replace("\\", "/")).name.lower()
    return name in _LOCKFILE_EXACT_LOWER or name.endswith(".lock")


def _extract_porcelain_v2_paths(line: str) -> list[str] | None:
    """Extract path(s) referenced by a `git status --porcelain=v2` line.

    Returns None for header lines (`# ...`), empty list if unrecognized, or path list.
    """
    if line.startswith("# "):
        return None
    if line.startswith("1 "):
        parts = line.split(" ", 8)
        if len(parts) == 9:
            return [_unquote_git_path(parts[8])]
        return []
    if line.startswith("2 "):
        parts = line.split(" ", 9)
        if len(parts) == 10:
            raw_pair = parts[9]
            if "\t" in raw_pair:
                new_p, orig_p = raw_pair.split("\t", 1)
                return [_unquote_git_path(new_p), _unquote_git_path(orig_p)]
            return [_unquote_git_path(raw_pair)]
        return []
    if line.startswith("u "):
        parts = line.split(" ", 10)
        if len(parts) == 11:
            return [_unquote_git_path(parts[10])]
        return []
    if line.startswith(("? ", "! ")):
        return [_unquote_git_path(line[2:])]
    return []


def _expand_stat_paths(raw_path: str) -> list[str]:
    """Expand git `--stat` path formatting (including rename arrows) into concrete path(s)."""
    cleaned = _unquote_git_path(raw_path.strip())
    brace_match = _DIFF_BRACE_RENAME_RE.match(cleaned)
    if brace_match:
        pre, old_mid, new_mid, post = brace_match.groups()
        old_p = f"{pre}{old_mid}{post}".replace("//", "/")
        new_p = f"{pre}{new_mid}{post}".replace("//", "/")
        return [old_p.strip("/"), new_p.strip("/")]
    if " => " in cleaned:
        left, right = cleaned.split(" => ", 1)
        return [_unquote_git_path(left), _unquote_git_path(right)]
    return [cleaned]


def _filter_diff_stat(stat_text: str, *, include_lockfiles: bool) -> tuple[str, int]:
    kept_lines: list[str] = []
    hidden_blocked = 0
    for line in stat_text.splitlines():
        if _DIFF_STAT_SUMMARY_RE.match(line):
            kept_lines.append(line)
            continue
        if " | " in line:
            left = line.split(" | ", 1)[0].strip()
            paths = _expand_stat_paths(left)
            if any(is_blocked_path(p) is not None for p in paths):
                hidden_blocked += 1
                continue
            if not include_lockfiles and any(_is_lockfile_path(p) for p in paths):
                continue
            kept_lines.append(line)
        elif line.strip():
            # Keep non-empty lines only if they aren't leaking blocked paths.
            if is_blocked_path(line.strip()) is not None:
                hidden_blocked += 1
                continue
            kept_lines.append(line)

    if hidden_blocked > 0:
        kept_lines = [ln for ln in kept_lines if not _DIFF_STAT_SUMMARY_RE.match(ln)]
    return "\n".join(kept_lines).strip(), hidden_blocked


def _extract_diff_section_paths(section_lines: list[str]) -> list[str]:
    paths: list[str] = []
    header = section_lines[0] if section_lines else ""
    if header.startswith("diff --git "):
        rest = header[len("diff --git ") :].strip()
        # Handle standard `a/<p1> b/<p2>` and quoted `"a/<p1>" "b/<p2>"`.
        if " b/" in rest and rest.startswith("a/"):
            p1, p2 = rest.split(" b/", 1)
            paths.append(_unquote_git_path(p1[2:]))
            paths.append(_unquote_git_path(p2))
        else:
            # Fallback for quoted paths or unusual prefixes: scan header tokens + metadata lines.
            for token in rest.split():
                unq = _unquote_git_path(token)
                if unq.startswith(("a/", "b/")):
                    paths.append(unq[2:])

    for line in section_lines[1:20]:
        if line.startswith(("@@ ", "+++ /dev/null", "--- /dev/null")):
            if line.startswith("@@ "):
                break
            continue
        if line.startswith(("--- a/", "+++ b/")):
            paths.append(_unquote_git_path(line[6:]))
        elif line.startswith(("--- ", "+++ ")):
            candidate = _unquote_git_path(line[4:])
            if candidate.startswith(("a/", "b/")):
                paths.append(candidate[2:])
            elif candidate != "/dev/null":
                paths.append(candidate)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            paths.append(_unquote_git_path(line.split(" ", 2)[2]))
    return paths


def _redact_diff_section(section_lines: list[str]) -> str:
    """Redact each diff hunk body independently so an orphaned-END cannot erase sibling diffs."""
    out_parts: list[str] = []
    hunk_body: list[str] = []
    in_hunk = False

    def _flush_hunk() -> None:
        if hunk_body:
            out_parts.append(redact_secrets("\n".join(hunk_body)))
            hunk_body.clear()

    for line in section_lines:
        if line.startswith("@@ "):
            _flush_hunk()
            in_hunk = True
            out_parts.append(redact_secrets(line))
        elif in_hunk:
            hunk_body.append(line)
        else:
            out_parts.append(line)
    _flush_hunk()
    return "\n".join(out_parts)


def _filter_diff_sections(diff_text: str, *, include_lockfiles: bool) -> tuple[str, int]:
    if not diff_text.strip():
        return "", 0
    sections: list[list[str]] = []
    current: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current:
                sections.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        sections.append(current)

    kept_sections: list[str] = []
    hidden_blocked = 0
    for sec in sections:
        paths = _extract_diff_section_paths(sec)
        if not paths or any(is_blocked_path(p) is not None for p in paths):
            hidden_blocked += 1
            continue
        if not include_lockfiles and any(_is_lockfile_path(p) for p in paths):
            continue
        kept_sections.append(_redact_diff_section(sec))
    return "\n".join(kept_sections).strip(), hidden_blocked


def _complete_lines_if_truncated(stdout: str, truncated: bool) -> str:
    """Drop an incomplete trailing line when subprocess stdout was truncated mid-line."""
    if truncated and not stdout.endswith("\n"):
        return stdout.rsplit("\n", 1)[0] if "\n" in stdout else ""
    return stdout


def _raise_if_base_exception(results: tuple[object, ...]) -> None:
    """Re-raise non-Exception BaseExceptions (e.g. CancelledError) before handling errors."""
    for item in results:
        if isinstance(item, BaseException) and not isinstance(item, Exception):
            raise item


def _unwrap_git_result[T](result: T | BaseException) -> T:
    """Convert WorkspaceError to ToolError and re-raise any other exception cleanly."""
    if isinstance(result, WorkspaceError):
        raise ToolError(str(result)) from result
    if isinstance(result, BaseException):
        raise result
    return result


class ReadOnlyToolset:
    """Strictly read-only MCP tool implementations for apex-eyes."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], float] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._settings = settings
        self._clock: Callable[[], float] = time.time if clock is None else clock
        self._monotonic_clock: Callable[[], float] = (
            time.monotonic if monotonic_clock is None else monotonic_clock
        )
        self._subprocess_semaphore = asyncio.Semaphore(settings.max_concurrent_subprocesses)

    def _resolve_repo_or_error(self, repo: str | None) -> MountedRepo:
        try:
            return resolve_repo(self._settings, repo)
        except WorkspaceError as exc:
            raise ToolError(str(exc)) from exc

    def _normalize_path_or_error(self, raw: str, *, allow_empty: bool) -> PurePosixPath:
        try:
            return normalize_relative_path(raw, allow_empty=allow_empty)
        except PathSecurityError as exc:
            raise ToolError(str(exc)) from exc

    def _list_workspace_sync(
        self,
        repo: str | None,
        rel: PurePosixPath,
        effective_max_depth: int,
    ) -> tuple[MountedRepo, list[str], bool, bool, bool, int]:
        mounted_repo = self._resolve_repo_or_error(repo)
        try:
            root_fd = open_dir_nofollow(mounted_repo.root, rel)
        except (BlockedPathError, NonRegularFileError, PathSecurityError) as exc:
            raise ToolError(str(exc)) from exc
        except FileNotFoundError as exc:
            raise ToolError(f"Directory not found: {rel}") from exc
        except NotADirectoryError as exc:
            raise ToolError(f"Path is not a directory: {rel}") from exc
        except OSError as exc:
            raise ToolError(f"Unable to open directory {rel}: {exc.strerror}") from exc

        deadline = self._monotonic_clock() + LIST_WALL_CLOCK_BUDGET_SECONDS
        entries: list[str] = []
        truncated_paths = False
        truncated_visited = False
        truncated_timeout = False
        hidden_blocked = 0
        visited_entries = 0

        queue: deque[tuple[PurePosixPath, int]] = deque([(rel, 1)])
        first_fd: int | None = root_fd

        try:
            while queue:
                if self._monotonic_clock() >= deadline:
                    truncated_timeout = True
                    break

                cur_rel, depth = queue.popleft()
                if first_fd is not None:
                    cur_fd = first_fd
                    first_fd = None
                else:
                    try:
                        cur_fd = open_dir_nofollow(mounted_repo.root, cur_rel)
                    except (OSError, PathSecurityError):
                        continue

                child_dirs: list[PurePosixPath] = []
                stop_walk = False
                try:
                    with os.scandir(cur_fd) as it:
                        for entry in it:
                            if self._monotonic_clock() >= deadline:
                                truncated_timeout = True
                                stop_walk = True
                                break
                            if visited_entries >= LIST_MAX_VISITED_ENTRIES:
                                truncated_visited = True
                                stop_walk = True
                                break
                            visited_entries += 1

                            name = entry.name
                            child_rel = (
                                PurePosixPath(name)
                                if cur_rel == PurePosixPath(".")
                                else cur_rel / name
                            )
                            if is_blocked_path(child_rel) is not None:
                                hidden_blocked += 1
                                continue

                            try:
                                # Never follow or expose symlinks, FIFOs, sockets, or devices.
                                if entry.is_symlink():
                                    continue
                                is_dir = entry.is_dir(follow_symlinks=False)
                                is_file = False if is_dir else entry.is_file(follow_symlinks=False)
                            except OSError:
                                continue

                            if is_dir:
                                if len(entries) >= LIST_MAX_PATHS:
                                    truncated_paths = True
                                    stop_walk = True
                                    break
                                if name in LIST_COLLAPSED_DIRS:
                                    entries.append(f"{child_rel}/ (collapsed)")
                                    continue
                                entries.append(f"{child_rel}/")
                                if depth < effective_max_depth:
                                    child_dirs.append(child_rel)
                            elif is_file:
                                if len(entries) >= LIST_MAX_PATHS:
                                    truncated_paths = True
                                    stop_walk = True
                                    break
                                entries.append(str(child_rel))
                except OSError:
                    continue
                finally:
                    os.close(cur_fd)

                if stop_walk:
                    break
                if child_dirs:
                    child_dirs.sort()
                    for child_dir in child_dirs:
                        queue.append((child_dir, depth + 1))
        finally:
            if first_fd is not None:
                os.close(first_fd)

        entries.sort()
        return (
            mounted_repo,
            entries,
            truncated_paths,
            truncated_visited,
            truncated_timeout,
            hidden_blocked,
        )

    async def list_workspace(
        self,
        repo: Annotated[
            str | None,
            Field(
                description=(
                    "Mounted repository slug (omit when only one repo is mounted, "
                    "or omit with empty path to list all mounted repos)."
                )
            ),
        ] = None,
        path: Annotated[
            str,
            Field(
                description=(
                    "Relative POSIX subdirectory path inside the repository "
                    "(empty or '.' for repository root)."
                )
            ),
        ] = "",
        max_depth: Annotated[
            int | None,
            Field(
                description=(
                    "Maximum directory depth (1..5; defaults to 1 at root and 2 on "
                    "non-empty subpaths; values above 5 are clamped to 5)."
                )
            ),
        ] = None,
    ) -> str:
        """List mounted repositories or directory entries inside a mounted repository."""
        if max_depth is not None and max_depth < 1:
            raise ToolError("max_depth must be >= 1.")

        # Multi-repo index when repo is omitted, path is empty/root, and >1 repos are mounted.
        if repo is None and path.strip() in {"", "."}:
            mounted = await asyncio.to_thread(list_mounted_repos, self._settings)
            if not mounted:
                raise ToolError("No repositories are currently mounted.")
            if len(mounted) > 1:
                branches = await asyncio.gather(
                    *(
                        resolve_branch(
                            self._settings,
                            item,
                            semaphore=self._subprocess_semaphore,
                        )
                        for item in mounted
                    )
                )
                lines = ["Mounted repositories:"]
                for item, branch in zip(mounted, branches, strict=True):
                    lines.append(f"- {item.slug} (branch: {branch})")
                lines.append('Pass repo="<slug>" to inspect files inside a specific repository.')
                return format_stamped_output("workspace", "multi", "\n".join(lines))

        rel = self._normalize_path_or_error(path, allow_empty=True)
        if rel != PurePosixPath(".") and is_blocked_path(rel) is not None:
            raise ToolError("Access denied: path matches blocked secret/sensitive pattern.")

        if max_depth is None:
            effective_max_depth = (
                LIST_ROOT_DEFAULT_MAX_DEPTH
                if rel == PurePosixPath(".")
                else LIST_SUBPATH_DEFAULT_MAX_DEPTH
            )
        else:
            effective_max_depth = min(max_depth, LIST_HARD_MAX_DEPTH)

        (
            mounted_repo,
            entries,
            truncated_paths,
            truncated_visited,
            truncated_timeout,
            hidden_blocked,
        ) = await asyncio.to_thread(self._list_workspace_sync, repo, rel, effective_max_depth)

        branch = await resolve_branch(
            self._settings,
            mounted_repo,
            semaphore=self._subprocess_semaphore,
        )
        truncated = truncated_paths or truncated_visited or truncated_timeout
        body_lines: list[str] = list(entries)
        if not body_lines and not truncated:
            body_lines.append("(empty directory)")
        if truncated_paths:
            body_lines.append(f"[truncated: reached hard limit of {LIST_MAX_PATHS} paths]")
        if truncated_visited:
            body_lines.append(
                f"[truncated: reached scan limit of {LIST_MAX_VISITED_ENTRIES} visited entries; "
                "narrow 'path' or reduce 'max_depth']"
            )
        if truncated_timeout:
            budget_ms = int(LIST_WALL_CLOCK_BUDGET_SECONDS * 1000)
            body_lines.append(
                f"[truncated: exceeded {budget_ms}ms wall-clock budget; "
                "narrow 'path' or reduce 'max_depth']"
            )
        if hidden_blocked > 0:
            body_lines.append(f"[omitted {hidden_blocked} blocked sensitive path(s)]")
        return format_stamped_output(mounted_repo.slug, branch, "\n".join(body_lines))

    def _read_file_sync(
        self,
        repo: str | None,
        rel: PurePosixPath,
        start_line: int,
        end_line: int | None,
    ) -> tuple[
        MountedRepo,
        os.stat_result,
        list[str],
        int,
        int | None,
        int | None,
        bool,
        bool,
        bool,
    ]:
        mounted_repo = self._resolve_repo_or_error(repo)
        try:
            file_fd, st = open_file_nofollow(mounted_repo.root, rel)
        except (BlockedPathError, NonRegularFileError, PathSecurityError) as exc:
            raise ToolError(str(exc)) from exc
        except IsADirectoryError as exc:
            raise ToolError(f"Path is a directory, not a file: {rel}") from exc
        except FileNotFoundError as exc:
            raise ToolError(f"File not found: {rel}") from exc
        except OSError as exc:
            raise ToolError(f"Unable to open file {rel}: {exc.strerror}") from exc

        max_end_line = start_line + READ_MAX_LINES - 1
        effective_end_line = max_end_line if end_line is None else min(end_line, max_end_line)
        hit_line_cap_target = end_line is None or end_line > max_end_line

        collected: list[str] = []
        collected_bytes = 0
        # Reserve space for stamp, header, drift notice, and truncation notice within 48 KiB.
        line_byte_budget = READ_MAX_BYTES - 1_024
        lineno = 0
        scanned_before_start = 0
        truncated_lines = False
        truncated_bytes = False
        first_line_emitted: int | None = None
        last_line_emitted: int | None = None
        started_in_pem = False
        pem_overlap = b""

        def _process_raw_line(raw_line: bytes, *, force_truncated: bool = False) -> bool:
            """Process one line within [start_line, effective_end_line]; False stops streaming."""
            nonlocal lineno, collected_bytes, truncated_bytes
            nonlocal first_line_emitted, last_line_emitted

            lineno += 1
            text_line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
            formatted = f"{lineno}: {text_line}"
            encoded_len = len(formatted.encode("utf-8")) + (1 if collected else 0)

            if force_truncated or collected_bytes + encoded_len > line_byte_budget:
                if not collected:
                    clipped, _ = _truncate_utf8_bytes(formatted, max(64, line_byte_budget))
                    collected.append(clipped)
                    first_line_emitted = lineno
                    last_line_emitted = lineno
                truncated_bytes = True
                return False

            collected.append(formatted)
            collected_bytes += encoded_len
            if first_line_emitted is None:
                first_line_emitted = lineno
            last_line_emitted = lineno
            return True

        with os.fdopen(file_fd, "rb") as handle:
            chunk = handle.read(BINARY_PROBE_BYTES)
            if is_binary_sample(chunk):
                raise ToolError("Binary file rejected (NUL byte detected in first 8 KiB).")

            line_buf = bytearray()
            in_skipped_line = False
            keep_reading = True

            while keep_reading and chunk:
                pos = 0
                chunk_len = len(chunk)
                while pos < chunk_len:
                    next_lineno = lineno + 1

                    # Phase 1: Skip pre-start_line bytes without retaining them, tracking PEM state.
                    if next_lineno < start_line:
                        phase1_start = pos
                        while pos < chunk_len and lineno + 1 < start_line:
                            nl_idx = chunk.find(b"\n", pos)
                            if nl_idx == -1:
                                scanned_before_start += chunk_len - pos
                                if scanned_before_start > READ_MAX_SCAN_BYTES:
                                    raise ToolError(
                                        f"File exceeds {READ_MAX_SCAN_BYTES // (1024 * 1024)} MiB "
                                        "scan limit before requested start_line."
                                    )
                                in_skipped_line = True
                                pos = chunk_len
                            else:
                                scanned_before_start += nl_idx - pos + 1
                                if scanned_before_start > READ_MAX_SCAN_BYTES:
                                    raise ToolError(
                                        f"File exceeds {READ_MAX_SCAN_BYTES // (1024 * 1024)} MiB "
                                        "scan limit before requested start_line."
                                    )
                                lineno += 1
                                in_skipped_line = False
                                pos = nl_idx + 1
                        started_in_pem, pem_overlap = advance_pem_block_state(
                            pem_overlap, chunk[phase1_start:pos], started_in_pem
                        )
                        continue

                    # Phase 2: Past end_line / READ_MAX_LINES — stop on the first byte.
                    if next_lineno > effective_end_line:
                        if hit_line_cap_target:
                            truncated_lines = True
                        keep_reading = False
                        break

                    # Phase 3: Inside [start_line, effective_end_line] — bounded bytearray capture.
                    raw_cap = (
                        line_byte_budget + 8
                        if not collected
                        else max(0, line_byte_budget - collected_bytes) + 8
                    )
                    nl_idx = chunk.find(b"\n", pos)
                    if nl_idx != -1:
                        seg_len = nl_idx - pos
                        if len(line_buf) + seg_len <= raw_cap:
                            line_buf.extend(chunk[pos:nl_idx])
                            raw_line = bytes(line_buf)
                            line_buf.clear()
                            pos = nl_idx + 1
                            if not _process_raw_line(raw_line):
                                keep_reading = False
                                break
                            continue
                        need = max(0, raw_cap - len(line_buf))
                        if need > 0:
                            line_buf.extend(chunk[pos : pos + need])
                        _process_raw_line(bytes(line_buf), force_truncated=True)
                        line_buf.clear()
                        keep_reading = False
                        break

                    rem_len = chunk_len - pos
                    if len(line_buf) + rem_len > raw_cap:
                        need = max(0, raw_cap - len(line_buf))
                        if need > 0:
                            line_buf.extend(chunk[pos : pos + need])
                        _process_raw_line(bytes(line_buf), force_truncated=True)
                        line_buf.clear()
                        keep_reading = False
                        break

                    line_buf.extend(chunk[pos:])
                    pos = chunk_len

                if not keep_reading:
                    break
                chunk = handle.read(BINARY_PROBE_BYTES)

            if keep_reading:
                if in_skipped_line:
                    lineno += 1
                elif line_buf:
                    _process_raw_line(bytes(line_buf))
                    line_buf.clear()

        return (
            mounted_repo,
            st,
            collected,
            lineno,
            first_line_emitted,
            last_line_emitted,
            truncated_lines,
            truncated_bytes,
            started_in_pem,
        )

    async def read_file(
        self,
        path: Annotated[
            str,
            Field(description="Relative POSIX path to a UTF-8 text file inside the repository."),
        ],
        repo: Annotated[
            str | None,
            Field(description="Mounted repository slug (optional when only one repo is mounted)."),
        ] = None,
        start_line: Annotated[
            int,
            Field(description="1-based first line number to read (default 1)."),
        ] = 1,
        end_line: Annotated[
            int | None,
            Field(
                description=(
                    "1-based inclusive last line number to read (capped at 400 lines / 48 KiB)."
                )
            ),
        ] = None,
    ) -> str:
        """Read a bounded line range from a text file with binary, symlink, and secret guards."""
        if start_line < 1:
            raise ToolError("start_line must be >= 1.")
        if end_line is not None and end_line < start_line:
            raise ToolError("end_line must be >= start_line.")

        rel = self._normalize_path_or_error(path, allow_empty=False)
        (
            mounted_repo,
            st,
            collected,
            lineno,
            first_line_emitted,
            last_line_emitted,
            truncated_lines,
            truncated_bytes,
            started_in_pem,
        ) = await asyncio.to_thread(self._read_file_sync, repo, rel, start_line, end_line)

        branch = await resolve_branch(
            self._settings,
            mounted_repo,
            semaphore=self._subprocess_semaphore,
        )

        header_lines: list[str] = []
        if abs(self._clock() - st.st_mtime) < READ_MTIME_DRIFT_SECONDS:
            header_lines.append(
                "[note: file was modified <2s ago; content may be changing concurrently]"
            )

        if first_line_emitted is not None and last_line_emitted is not None:
            header_lines.append(f"File: {rel} (lines {first_line_emitted}-{last_line_emitted})")
            redacted_content = redact_secrets("\n".join(collected), in_pem_block=started_in_pem)
            body = "\n".join([*header_lines, redacted_content])
        elif lineno == 0:
            header_lines.append(f"File: {rel} (empty file)")
            body = "\n".join(header_lines)
        else:
            header_lines.append(
                f"File: {rel} (start_line {start_line} is beyond end of file: {lineno} lines)"
            )
            body = "\n".join(header_lines)

        notices: list[str] = []
        if truncated_lines:
            notices.append(f"limit of {READ_MAX_LINES} lines reached")
        if truncated_bytes:
            notices.append(f"limit of {READ_MAX_BYTES // 1024} KiB reached")
        notice_str = (
            f"[truncated: {', '.join(notices)}]"
            if notices
            else f"[truncated: limit of {READ_MAX_BYTES // 1024} KiB reached]"
        )

        return _finalize_capped_output(
            mounted_repo.slug,
            branch,
            body,
            max_bytes=READ_MAX_BYTES,
            truncation_notice=notice_str,
            already_truncated=truncated_lines or truncated_bytes,
        )

    async def search_code(
        self,
        query: Annotated[
            str,
            Field(description="Search pattern (literal fixed string unless regex=true)."),
        ],
        repo: Annotated[
            str | None,
            Field(description="Mounted repository slug (optional when only one repo is mounted)."),
        ] = None,
        path: Annotated[
            str,
            Field(
                description=(
                    "Optional relative POSIX file or subdirectory path to restrict the search."
                )
            ),
        ] = "",
        regex: Annotated[
            bool,
            Field(description="Treat query as a regular expression instead of a literal string."),
        ] = False,
        case_sensitive: Annotated[
            bool,
            Field(description="Match case sensitively (default false: case-insensitive)."),
        ] = False,
        glob: Annotated[
            str | None,
            Field(description="Optional ripgrep file glob filter (e.g. '*.py', '!*.md')."),
        ] = None,
    ) -> str:
        """Search code with ripgrep (`--no-config`, literal `-F` default) under strict bounds."""
        if not query:
            raise ToolError("query must not be empty.")
        if "\x00" in query:
            raise ToolError("query must not contain NUL bytes.")

        if glob is not None:
            if not glob.strip():
                raise ToolError("glob must not be empty when provided.")
            if "\x00" in glob or "\r" in glob or "\n" in glob:
                raise ToolError("glob contains disallowed control characters.")
            if glob.startswith("-"):
                raise ToolError("glob must not start with '-'.")

        def _validate_search_target() -> MountedRepo:
            target_repo = self._resolve_repo_or_error(repo)
            if rel != PurePosixPath("."):
                if is_blocked_path(rel) is not None:
                    raise ToolError("Access denied: path matches blocked secret/sensitive pattern.")
                # Verify target exists with zero symlink/FIFO/special-file components.
                try:
                    dir_fd = open_dir_nofollow(target_repo.root, rel)
                    os.close(dir_fd)
                except NotADirectoryError:
                    try:
                        file_fd, _ = open_file_nofollow(target_repo.root, rel)
                        os.close(file_fd)
                    except (BlockedPathError, NonRegularFileError, PathSecurityError) as exc:
                        raise ToolError(str(exc)) from exc
                    except FileNotFoundError as exc:
                        raise ToolError(f"Search path not found: {rel}") from exc
                    except OSError as exc:
                        raise ToolError(
                            f"Unable to access search path {rel}: {exc.strerror}"
                        ) from exc
                except (BlockedPathError, NonRegularFileError, PathSecurityError) as exc:
                    raise ToolError(str(exc)) from exc
                except FileNotFoundError as exc:
                    raise ToolError(f"Search path not found: {rel}") from exc
                except OSError as exc:
                    raise ToolError(f"Unable to access search path {rel}: {exc.strerror}") from exc
            return target_repo

        rel = self._normalize_path_or_error(path, allow_empty=True)
        mounted_repo = await asyncio.to_thread(_validate_search_target)

        cmd: list[str] = [
            self._settings.rg_bin,
            "--no-config",
            "--no-follow",
            "--color=never",
            "--no-heading",
            "--with-filename",
            "--line-number",
            "--null",
            f"--threads={SEARCH_RG_THREADS}",
            f"--max-filesize={SEARCH_MAX_FILESIZE}",
            f"--max-columns={SEARCH_MAX_COLUMNS}",
            "--max-columns-preview",
        ]
        if not regex:
            cmd.append("-F")
        if not case_sensitive:
            cmd.append("-i")
        if glob is not None:
            cmd.append(f"--glob={glob}")
        # Negative exclusions always come AFTER user glob so they take precedence in ripgrep.
        for iglob in BLOCKED_RG_IGLOBS:
            cmd.append(f"--iglob={iglob}")
        cmd.append("--")
        cmd.append(query)
        cmd.append("." if rel == PurePosixPath(".") else str(rel))

        env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "HOME": "/nonexistent",
            "RIPGREP_CONFIG_PATH": "/dev/null",
        }

        matches: list[str] = []
        matches_bytes = 0
        # Reserve room for Line-1 stamp + truncation notice inside 32 KiB.
        match_byte_budget = SEARCH_MAX_BYTES - 512
        truncated_matches = False
        truncated_bytes = False
        timed_out = False
        returncode = 0
        stderr_bytes = b""

        async with self._subprocess_semaphore:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=str(mounted_repo.root),
                    env=env,
                    limit=_SEARCH_STREAM_LIMIT,
                )
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    raise ToolError(
                        f"ripgrep binary not found at {self._settings.rg_bin!r}."
                    ) from exc
                raise ToolError(f"Failed to start ripgrep: {exc.strerror}") from exc

            def _kill_proc() -> None:
                if proc.returncode is None:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()

            loop = asyncio.get_running_loop()
            deadline = loop.time() + SEARCH_TIMEOUT_SECONDS
            stderr_task = asyncio.create_task(
                read_stream_bounded(proc.stderr, _SEARCH_MAX_STDERR_BYTES, drain_to_eof=True)
            )
            try:
                stdout_stream = proc.stdout
                in_multiline_filename = False
                while stdout_stream is not None:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        timed_out = True
                        _kill_proc()
                        break
                    try:
                        raw_line = await asyncio.wait_for(
                            stdout_stream.readline(), timeout=remaining
                        )
                    except TimeoutError:
                        timed_out = True
                        _kill_proc()
                        break
                    except ValueError:
                        # Line exceeded stream buffer limit; skip safely.
                        in_multiline_filename = False
                        continue

                    if not raw_line:
                        break

                    # Embedded newlines inside filenames emit NUL-less prefix line(s) before
                    # `<tail>\x00<lineno>:<text>\n`; discard the entire multiline record.
                    if b"\x00" not in raw_line:
                        in_multiline_filename = True
                        continue
                    if in_multiline_filename:
                        in_multiline_filename = False
                        continue

                    raw_file_bytes, _sep, raw_rest_bytes = raw_line.rstrip(b"\r\n").partition(
                        b"\x00"
                    )
                    raw_file = raw_file_bytes.decode("utf-8", errors="replace")
                    rest = raw_rest_bytes.decode("utf-8", errors="replace")
                    if raw_file.startswith("./"):
                        raw_file = raw_file[2:]
                    try:
                        match_rel = normalize_relative_path(raw_file, allow_empty=False)
                    except PathSecurityError:
                        continue
                    if is_blocked_path(match_rel) is not None:
                        continue
                    if not await asyncio.to_thread(
                        is_safe_regular_file_nofollow, mounted_repo.root, match_rel
                    ):
                        continue

                    formatted = redact_secrets(f"{match_rel}:{rest}")
                    encoded_len = len(formatted.encode("utf-8")) + (1 if matches else 0)

                    if len(matches) >= SEARCH_MAX_MATCHES:
                        truncated_matches = True
                        _kill_proc()
                        break
                    if matches_bytes + encoded_len > match_byte_budget:
                        if not matches:
                            clipped, _ = _truncate_utf8_bytes(formatted, max(64, match_byte_budget))
                            matches.append(clipped)
                        truncated_bytes = True
                        _kill_proc()
                        break

                    matches.append(formatted)
                    matches_bytes += encoded_len

                remaining_wait = max(0.05, deadline - loop.time())
                try:
                    returncode = await asyncio.wait_for(proc.wait(), timeout=remaining_wait)
                except TimeoutError:
                    timed_out = True
                    _kill_proc()
                    returncode = await proc.wait()

                stderr_timeout = max(0.05, min(1.0, deadline - loop.time()))
                try:
                    stderr_bytes, _ = await asyncio.wait_for(stderr_task, timeout=stderr_timeout)
                except TimeoutError:
                    _kill_proc()
                    stderr_task.cancel()
                    await asyncio.gather(stderr_task, return_exceptions=True)
                    stderr_bytes = b""
            except BaseException:
                _kill_proc()
                stderr_task.cancel()
                await asyncio.gather(stderr_task, return_exceptions=True)
                await proc.wait()
                raise

        if timed_out and not matches:
            raise ToolError(f"Search timed out after {SEARCH_TIMEOUT_SECONDS:.1f}s.")

        truncated = truncated_matches or truncated_bytes or timed_out
        if not truncated and returncode not in {0, 1}:
            err_msg = redact_secrets(stderr_bytes.decode("utf-8", errors="replace").strip())
            raise ToolError(f"Search failed: {err_msg or f'ripgrep exited with code {returncode}'}")

        branch = await resolve_branch(
            self._settings,
            mounted_repo,
            semaphore=self._subprocess_semaphore,
        )
        body = "\n".join(matches) if matches else "(no matches)"

        reasons: list[str] = []
        if truncated_matches:
            reasons.append(f"limit of {SEARCH_MAX_MATCHES} matches reached")
        if truncated_bytes:
            reasons.append(f"limit of {SEARCH_MAX_BYTES // 1024} KiB reached")
        if timed_out:
            reasons.append(f"search timed out after {SEARCH_TIMEOUT_SECONDS:.1f}s")
        notice_str = (
            f"[truncated: {', '.join(reasons)}]"
            if reasons
            else f"[truncated: limit of {SEARCH_MAX_BYTES // 1024} KiB reached]"
        )

        return _finalize_capped_output(
            mounted_repo.slug,
            branch,
            body,
            max_bytes=SEARCH_MAX_BYTES,
            truncation_notice=notice_str,
            already_truncated=truncated,
        )

    async def git_status(
        self,
        repo: Annotated[
            str | None,
            Field(description="Mounted repository slug (optional when only one repo is mounted)."),
        ] = None,
    ) -> str:
        """Return lock-free git status, recent commits, and local branches with secret filtering."""
        mounted_repo = await asyncio.to_thread(self._resolve_repo_or_error, repo)
        git_ctx = await asyncio.to_thread(resolve_git_context, self._settings, mounted_repo)
        if git_ctx is None:
            raise ToolError(f"Repository {mounted_repo.slug!r} is not a git repository.")

        status_raw, log_raw, branches_raw, branch_raw = await asyncio.gather(
            run_git_readonly(
                self._settings,
                git_ctx,
                ["status", "--porcelain=v2", "--branch", "--untracked-files=normal"],
                timeout_seconds=DEFAULT_GIT_TIMEOUT_SECONDS,
                semaphore=self._subprocess_semaphore,
            ),
            run_git_readonly(
                self._settings,
                git_ctx,
                ["log", "-n", "5", "--oneline", "--decorate=short", "--no-show-signature"],
                timeout_seconds=DEFAULT_GIT_TIMEOUT_SECONDS,
                semaphore=self._subprocess_semaphore,
            ),
            run_git_readonly(
                self._settings,
                git_ctx,
                [
                    "for-each-ref",
                    "--sort=-committerdate",
                    f"--count={GIT_STATUS_MAX_LOCAL_BRANCHES}",
                    _GIT_FOR_EACH_REF_FORMAT,
                    "refs/heads",
                ],
                timeout_seconds=DEFAULT_GIT_TIMEOUT_SECONDS,
                semaphore=self._subprocess_semaphore,
            ),
            resolve_branch(
                self._settings,
                mounted_repo,
                semaphore=self._subprocess_semaphore,
            ),
            return_exceptions=True,
        )
        _raise_if_base_exception((status_raw, log_raw, branches_raw, branch_raw))
        status_res = _unwrap_git_result(status_raw)
        log_res = _unwrap_git_result(log_raw)
        branches_res = _unwrap_git_result(branches_raw)
        branch = _unwrap_git_result(branch_raw)

        if not status_res.truncated and status_res.returncode != 0:
            err = redact_secrets(status_res.stderr.strip())
            raise ToolError(f"git status failed: {err or f'exit code {status_res.returncode}'}")

        status_stdout = _complete_lines_if_truncated(status_res.stdout, status_res.truncated)

        filtered_status: list[str] = []
        hidden_blocked = 0
        for line in status_stdout.splitlines():
            if not line:
                continue
            extracted = _extract_porcelain_v2_paths(line)
            if extracted is None:
                filtered_status.append(line)
                continue
            if not extracted:
                continue
            if any(is_blocked_path(p) is not None for p in extracted):
                hidden_blocked += 1
                continue
            filtered_status.append(line)

        if log_res.truncated or log_res.returncode == 0:
            log_stdout = _complete_lines_if_truncated(log_res.stdout, log_res.truncated)
            recent_commits = log_stdout.strip() or "(no commits yet)"
        else:
            lower_err = log_res.stderr.lower()
            if (
                "does not have any commits yet" in lower_err
                or "ambiguous argument 'head'" in lower_err
                or "unknown revision" in lower_err
            ):
                recent_commits = "(no commits yet)"
            else:
                err = redact_secrets(log_res.stderr.strip())
                raise ToolError(f"git log failed: {err or f'exit code {log_res.returncode}'}")

        if branches_res.truncated or branches_res.returncode == 0:
            branches_stdout = _complete_lines_if_truncated(
                branches_res.stdout, branches_res.truncated
            )
            local_branches = branches_stdout.rstrip("\r\n")
        else:
            err = redact_secrets(branches_res.stderr.strip())
            raise ToolError(
                f"git for-each-ref failed: {err or f'exit code {branches_res.returncode}'}"
            )

        sections: list[str] = ["Status:"]
        if filtered_status:
            sections.append("\n".join(filtered_status))
        elif not status_res.truncated:
            sections.append("(clean)")
        if status_res.truncated:
            sections.append("[truncated: git status output exceeded output limit]")
        if hidden_blocked > 0:
            sections.append(f"[omitted {hidden_blocked} blocked sensitive path(s)]")
        sections.append("")
        sections.append("Recent commits:")
        sections.append(recent_commits)
        if log_res.truncated:
            sections.append("[truncated: git log output exceeded output limit]")
        sections.append("")
        sections.append(f"Local branches (most recent, max {GIT_STATUS_MAX_LOCAL_BRANCHES}):")
        if local_branches:
            sections.append(local_branches)
        elif not branches_res.truncated:
            sections.append("(none)")
        if branches_res.truncated:
            sections.append("[truncated: git for-each-ref output exceeded output limit]")

        return format_stamped_output(mounted_repo.slug, branch, "\n".join(sections))

    async def git_diff(
        self,
        repo: Annotated[
            str | None,
            Field(description="Mounted repository slug (optional when only one repo is mounted)."),
        ] = None,
        staged: Annotated[
            bool,
            Field(description="Inspect staged (--cached) changes instead of unstaged changes."),
        ] = False,
        base: Annotated[
            str | None,
            Field(description="Optional git revision or range to diff against (e.g. 'HEAD~1')."),
        ] = None,
        path: Annotated[
            str | None,
            Field(
                description="Optional literal relative POSIX file or directory path to scope diff."
            ),
        ] = None,
        include_lockfiles: Annotated[
            bool,
            Field(description="Include common lockfiles normally excluded by default."),
        ] = False,
    ) -> str:
        """Return lock-free git diff with prepended --stat, secret filtering, and 64 KiB cap."""
        mounted_repo = await asyncio.to_thread(self._resolve_repo_or_error, repo)
        git_ctx = await asyncio.to_thread(resolve_git_context, self._settings, mounted_repo)
        if git_ctx is None:
            raise ToolError(f"Repository {mounted_repo.slug!r} is not a git repository.")

        validated_base: str | None = None
        if base is not None:
            candidate = base.strip()
            if not candidate:
                raise ToolError("base ref must not be empty when provided.")
            if candidate.startswith("-"):
                raise ToolError("base ref must not start with '-'.")
            if not _SAFE_GIT_REF_RE.fullmatch(candidate):
                raise ToolError("base ref contains disallowed characters.")
            validated_base = candidate

        rel_target: PurePosixPath | None = None
        if path is not None and path.strip() != "":
            rel_target = self._normalize_path_or_error(path, allow_empty=False)
            if is_blocked_path(rel_target) is not None:
                raise ToolError("Access denied: path matches blocked secret/sensitive pattern.")
            if await asyncio.to_thread(has_symlink_component, mounted_repo.root, rel_target):
                raise ToolError("Symlinks are not allowed in repository paths.")

        common_args: list[str] = [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ]
        if staged:
            common_args.append("--cached")
        if validated_base is not None:
            common_args.append(validated_base)

        pathspecs: list[str] = [
            "--",
            f":(literal){rel_target}" if rel_target is not None else ".",
        ]
        pathspecs.extend(BLOCKED_GIT_PATHSPEC_EXCLUDES)
        if not include_lockfiles:
            pathspecs.extend(_LOCKFILE_GIT_EXCLUDES)

        stat_raw, diff_raw, branch_raw = await asyncio.gather(
            run_git_readonly(
                self._settings,
                git_ctx,
                [*common_args, "--stat", *pathspecs],
                timeout_seconds=DEFAULT_GIT_TIMEOUT_SECONDS,
                max_stdout_bytes=DIFF_MAX_BYTES,
                semaphore=self._subprocess_semaphore,
            ),
            run_git_readonly(
                self._settings,
                git_ctx,
                [*common_args, *pathspecs],
                timeout_seconds=DEFAULT_GIT_TIMEOUT_SECONDS,
                max_stdout_bytes=_DIFF_SUBPROCESS_CAP,
                semaphore=self._subprocess_semaphore,
            ),
            resolve_branch(
                self._settings,
                mounted_repo,
                semaphore=self._subprocess_semaphore,
            ),
            return_exceptions=True,
        )
        _raise_if_base_exception((stat_raw, diff_raw, branch_raw))
        stat_res = _unwrap_git_result(stat_raw)
        diff_res = _unwrap_git_result(diff_raw)
        branch = _unwrap_git_result(branch_raw)

        for label, res in (("git diff --stat", stat_res), ("git diff", diff_res)):
            if not res.truncated and res.returncode != 0:
                err = redact_secrets(res.stderr.strip())
                raise ToolError(f"{label} failed: {err or f'exit code {res.returncode}'}")

        stat_stdout = _complete_lines_if_truncated(stat_res.stdout, stat_res.truncated)

        filtered_stat, hidden_stat = _filter_diff_stat(
            stat_stdout, include_lockfiles=include_lockfiles
        )
        filtered_diff, hidden_diff = _filter_diff_sections(
            diff_res.stdout, include_lockfiles=include_lockfiles
        )
        hidden_total = max(hidden_stat, hidden_diff)

        parts: list[str] = []
        if filtered_stat:
            parts.append("Diff summary:")
            parts.append(filtered_stat)
        if hidden_total > 0:
            parts.append(f"[omitted {hidden_total} blocked sensitive path(s)]")
        if filtered_diff:
            if parts:
                parts.append("")
            parts.append(filtered_diff)
        elif not parts:
            parts.append("(no diff)")

        body = "\n".join(parts)
        diff_trunc_notice = f"[truncated: diff output exceeded {DIFF_MAX_BYTES // 1024} KiB limit]"
        return _finalize_capped_output(
            mounted_repo.slug,
            branch,
            body,
            max_bytes=DIFF_MAX_BYTES,
            truncation_notice=diff_trunc_notice,
            already_truncated=stat_res.truncated or diff_res.truncated,
        )
