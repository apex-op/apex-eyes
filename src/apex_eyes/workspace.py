"""Mounted repository discovery, linked worktree resolution, lock-free git, and Line-1 stamp."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from apex_eyes.config import Settings
from apex_eyes.security import redact_secrets

# Valid repository slug and linked-worktree directory segment pattern.
_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_SLUG_LENGTH = 128

# Subprocess bounds to prevent hang or memory amplification.
DEFAULT_GIT_TIMEOUT_SECONDS = 5.0
DEFAULT_GIT_MAX_STDOUT_BYTES = 262_144  # 256 KiB ceiling before tool-level caps
DEFAULT_GIT_MAX_STDERR_BYTES = 16_384  # 16 KiB stderr cap
_GITDIR_FILE_MAX_BYTES = 4_096

# Hard caps for O_NOFOLLOW git config scanning (prevent memory/recursion abuse).
_GIT_CONFIG_MAX_SCAN_BYTES = 262_144  # 256 KiB total bytes across scanned config files
_GIT_CONFIG_MAX_FILTER_NAMES = 256
_GIT_CONFIG_MAX_INCLUDE_DEPTH = 2
_GIT_CONFIG_SECTION_NAME_RE = re.compile(r"[A-Za-z0-9-]+")
_GIT_CONFIG_KEY_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")


class WorkspaceError(RuntimeError):
    """Raised when repository discovery, selection, or git execution fails."""


class GitTimeoutError(WorkspaceError):
    """Raised when a read-only git subprocess exceeds its timeout budget."""


@dataclass(frozen=True, slots=True)
class MountedRepo:
    """A validated mounted repository directory under workspace_root."""

    slug: str
    root: Path


@dataclass(frozen=True, slots=True)
class GitContext:
    """Validated read-only git execution context (normal repo or linked worktree)."""

    repo: MountedRepo
    git_dir: Path | None
    work_tree: Path | None
    safe_dirs: tuple[Path, ...]


@dataclass(frozen=True, slots=True)
class GitCommandResult:
    """Bounded output from a lock-free read-only git command."""

    returncode: int
    stdout: str
    stderr: str
    truncated: bool


@dataclass(frozen=True, slots=True)
class GitStreamResult:
    """Outcome from a bounded streaming lock-free read-only git command."""

    returncode: int
    stderr: str
    stopped_early: bool


def validate_slug(slug: str) -> str:
    """Validate a single repository slug or worktree name segment."""
    if (
        not slug
        or len(slug) > _MAX_SLUG_LENGTH
        or slug in {".", ".."}
        or not _SLUG_RE.fullmatch(slug)
    ):
        raise WorkspaceError(
            "Invalid repository slug: must match [A-Za-z0-9._-]+ and not be '.' or '..'."
        )
    return slug


def list_mounted_repos(settings: Settings) -> list[MountedRepo]:
    """List real (non-symlink) repository directories under workspace_root in sorted order."""
    root = settings.workspace_root
    try:
        root_st = os.lstat(root)
    except OSError:
        return []
    if not stat.S_ISDIR(root_st.st_mode):
        return []

    repos: list[MountedRepo] = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                name = entry.name
                if name in {".", ".."} or not _SLUG_RE.fullmatch(name):
                    continue
                if len(name) > _MAX_SLUG_LENGTH:
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                repos.append(MountedRepo(slug=name, root=Path(entry.path)))
    except OSError:
        return []

    repos.sort(key=lambda item: item.slug)
    return repos


def resolve_repo(settings: Settings, repo: str | None) -> MountedRepo:
    """Resolve `repo` against mounted repositories under workspace_root."""
    mounted = list_mounted_repos(settings)
    by_slug = {item.slug: item for item in mounted}

    if repo is not None:
        slug = validate_slug(repo.strip())
        found = by_slug.get(slug)
        if found is None:
            if not mounted:
                raise WorkspaceError(f"Repository {slug!r} is not mounted (no repos mounted).")
            available = ", ".join(item.slug for item in mounted)
            raise WorkspaceError(
                f"Repository {slug!r} is not mounted. Available repositories: {available}."
            )
        return found

    if len(mounted) == 1:
        return mounted[0]
    if not mounted:
        raise WorkspaceError("No repositories are currently mounted.")
    available = ", ".join(item.slug for item in mounted)
    raise WorkspaceError(
        f"Multiple repositories are mounted ({available}); specify the 'repo' parameter."
    )


def _is_real_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _is_real_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _read_gitdir_pointer(repo_root: Path) -> str | None:
    """Safely read `<repo_root>/.git` when it is a regular file (never following symlinks)."""
    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        root_fd = os.open(repo_root, dir_flags)
    except OSError:
        return None
    try:
        file_fd = os.open(".git", file_flags, dir_fd=root_fd)
    except OSError:
        return None
    finally:
        os.close(root_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = os.read(file_fd, _GITDIR_FILE_MAX_BYTES)
    except OSError:
        return None
    finally:
        os.close(file_fd)

    first_line = raw.decode("utf-8", errors="replace").splitlines()
    if not first_line:
        return None
    line = first_line[0].strip()
    if not line.lower().startswith("gitdir:"):
        return None
    return line.split(":", 1)[1].strip()


def resolve_git_context(settings: Settings, repo: MountedRepo) -> GitContext | None:
    """Resolve normal or linked-worktree git metadata without trusting external gitdir paths."""
    git_entry = repo.root / ".git"
    try:
        st = os.lstat(git_entry)
    except OSError:
        return None

    # Never follow a symlinked .git entry.
    if stat.S_ISLNK(st.st_mode):
        return None

    if stat.S_ISDIR(st.st_mode):
        return GitContext(
            repo=repo,
            git_dir=None,
            work_tree=None,
            safe_dirs=(repo.root,),
        )

    if not stat.S_ISREG(st.st_mode):
        return None

    raw_gitdir = _read_gitdir_pointer(repo.root)
    if not raw_gitdir:
        return None

    git_mount = settings.workspace_git_root / repo.slug
    if not _is_real_dir(git_mount):
        return None

    # Case 1: Linked worktree pointer ending in /worktrees/<wt_name>
    posix_parts = [p for p in PurePosixPath(raw_gitdir.replace("\\", "/")).parts if p not in {"/"}]
    if len(posix_parts) >= 2 and posix_parts[-2] == "worktrees":
        wt_name = posix_parts[-1]
        try:
            validate_slug(wt_name)
        except WorkspaceError:
            return None
        worktrees_dir = git_mount / "worktrees"
        candidate = worktrees_dir / wt_name
        if _is_real_dir(worktrees_dir) and _is_real_dir(candidate):
            try:
                candidate.resolve().relative_to(git_mount.resolve())
            except ValueError:
                return None
            return GitContext(
                repo=repo,
                git_dir=candidate,
                work_tree=repo.root,
                safe_dirs=(repo.root, git_mount, candidate),
            )

    # Case 2: Direct gitdir mount containing HEAD as a regular file
    if _is_real_file(git_mount / "HEAD"):
        return GitContext(
            repo=repo,
            git_dir=git_mount,
            work_tree=repo.root,
            safe_dirs=(repo.root, git_mount),
        )

    return None


async def read_stream_bounded(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
    *,
    on_truncate: Callable[[], object] | None = None,
    drain_to_eof: bool = False,
) -> tuple[bytes, bool]:
    """Read up to `max_bytes` from `stream`, optionally draining remaining bytes to EOF."""
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(16_384)
        if not chunk:
            break
        if truncated:
            continue
        remaining = max_bytes - total
        if len(chunk) > remaining:
            if remaining > 0:
                chunks.append(chunk[:remaining])
                total += remaining
            truncated = True
            if on_truncate is not None:
                on_truncate()
            if not drain_to_eof:
                break
            continue
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def _unescape_git_subsection(raw: str) -> str:
    """Unescape git config quoted subsection syntax (backslash escapes the next char)."""
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch == "\\" and idx + 1 < length:
            out.append(raw[idx + 1])
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _consume_git_config_value(text: str, idx: int) -> tuple[str, int]:
    """Consume a git config value after `=`, honoring quotes, escapes, and line continuations.

    Unquoted `#` and `;` inline comments terminate strictly at newline (never continued by
    a trailing `\\`), matching Git's `config.c`.
    """
    out: list[str] = []
    in_quotes = False
    trailing_ws = 0
    length = len(text)
    escape_map = {"n": "\n", "t": "\t", "b": "\b", '"': '"', "\\": "\\"}

    while idx < length:
        ch = text[idx]
        if ch == "\n":
            idx += 1
            break
        if ch == "\r" and idx + 1 < length and text[idx + 1] == "\n":
            idx += 2
            break
        if in_quotes:
            if ch == '"':
                in_quotes = False
                idx += 1
            elif ch == "\\":
                if idx + 1 < length and text[idx + 1] == "\n":
                    idx += 2
                elif idx + 2 < length and text[idx + 1] == "\r" and text[idx + 2] == "\n":
                    idx += 3
                elif idx + 1 < length:
                    nxt = text[idx + 1]
                    out.append(escape_map.get(nxt, nxt))
                    trailing_ws = 0
                    idx += 2
                else:
                    idx += 1
            else:
                out.append(ch)
                trailing_ws = 0
                idx += 1
        else:
            if ch in {"#", ";"}:
                nl = text.find("\n", idx)
                idx = length if nl == -1 else nl + 1
                break
            if ch == '"':
                in_quotes = True
                trailing_ws = 0
                idx += 1
            elif ch == "\\":
                if idx + 1 < length and text[idx + 1] == "\n":
                    idx += 2
                elif idx + 2 < length and text[idx + 1] == "\r" and text[idx + 2] == "\n":
                    idx += 3
                elif idx + 1 < length:
                    nxt = text[idx + 1]
                    out.append(escape_map.get(nxt, nxt))
                    trailing_ws = 0
                    idx += 2
                else:
                    idx += 1
            elif ch in {" ", "\t"}:
                if out:
                    out.append(ch)
                    trailing_ws += 1
                idx += 1
            else:
                out.append(ch)
                trailing_ws = 0
                idx += 1

    if trailing_ws:
        del out[-trailing_ws:]
    return "".join(out), idx


def _parse_git_section_header(line: str) -> tuple[str, str | None, int] | None:
    """Parse a git config `[section]`, `[section "sub"]`, or legacy `[section.sub]` header.

    Returns `(section_lower, subsection_or_none, consumed_chars)` or `None` if malformed.
    """
    if not line.startswith("["):
        return None
    name_match = _GIT_CONFIG_SECTION_NAME_RE.match(line, 1)
    if name_match is None:
        return None
    section = name_match.group(0).lower()
    idx = name_match.end()
    length = len(line)
    if idx >= length:
        return None

    ch = line[idx]
    if ch == "]":
        return section, None, idx + 1

    if ch == ".":
        close_idx = line.find("]", idx + 1)
        if close_idx == -1:
            return None
        legacy_sub = line[idx + 1 : close_idx].lower()
        return section, legacy_sub, close_idx + 1

    if ch in {" ", "\t"}:
        while idx < length and line[idx] in {" ", "\t"}:
            idx += 1
        if idx >= length or line[idx] != '"':
            return None
        idx += 1
        sub_start = idx
        while idx < length:
            cur = line[idx]
            if cur == "\\" and idx + 1 < length:
                idx += 2
                continue
            if cur == '"':
                break
            idx += 1
        else:
            return None
        if idx + 1 >= length or line[idx + 1] != "]":
            return None
        subsection = _unescape_git_subsection(line[sub_start:idx])
        return section, subsection, idx + 2

    return None


def _parse_git_config_filters_and_includes(text: str) -> tuple[list[str], list[str]]:
    """Extract `[filter]` driver names and `[include]`/`[includeIf]` path entries."""
    # Git's config parser explicitly skips a leading UTF-8 BOM.
    text = text.removeprefix("\ufeff")

    filters: list[str] = []
    includes: list[str] = []
    in_include_section = False
    idx = 0
    length = len(text)

    while idx < length:
        while idx < length and text[idx] in {" ", "\t", "\r", "\n"}:
            idx += 1
        if idx >= length:
            break

        ch = text[idx]
        if ch in {"#", ";"}:
            # Comments end strictly at newline; trailing `\` never continues them.
            nl = text.find("\n", idx)
            idx = length if nl == -1 else nl + 1
            continue

        if ch == "[":
            # Consume consecutive section headers on the same line (e.g. `[core] [filter "x"]`).
            while idx < length and text[idx] == "[":
                nl = text.find("\n", idx)
                line_end = length if nl == -1 else nl
                if line_end > idx and text[line_end - 1] == "\r":
                    line_end -= 1
                parsed = _parse_git_section_header(text[idx:line_end])
                if parsed is None:
                    in_include_section = False
                    idx = length if nl == -1 else nl + 1
                    break
                section, subsection, consumed = parsed
                in_include_section = section in {"include", "includeif"}
                if section == "filter" and subsection:
                    if "\x00" in subsection or "\n" in subsection or "\r" in subsection:
                        raise WorkspaceError(
                            "Refusing to run git: git config filter name contains "
                            "control characters."
                        )
                    try:
                        subsection.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise WorkspaceError(
                            "Refusing to run git: git config filter name contains non-UTF-8 bytes."
                        ) from exc
                    filters.append(subsection)
                idx += consumed
                while idx < length and text[idx] in {" ", "\t"}:
                    idx += 1
            continue

        key_match = _GIT_CONFIG_KEY_NAME_RE.match(text, idx)
        if key_match is None:
            nl = text.find("\n", idx)
            idx = length if nl == -1 else nl + 1
            continue

        key_name = key_match.group(0)
        idx = key_match.end()
        while idx < length and text[idx] in {" ", "\t"}:
            idx += 1

        if idx < length and text[idx] == "=":
            idx += 1
            while idx < length and text[idx] in {" ", "\t"}:
                idx += 1
            value, idx = _consume_git_config_value(text, idx)
            if in_include_section and key_name.lower() == "path" and value:
                includes.append(value)
        else:
            nl = text.find("\n", idx)
            idx = length if nl == -1 else nl + 1

    return filters, includes


def _read_git_config_nofollow(
    root: Path,
    rel: PurePosixPath,
    max_bytes: int,
) -> tuple[bytes, tuple[int, int]] | None:
    """Read `root / rel` with O_NOFOLLOW; fail closed on symlinks, non-regular, or oversize."""
    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    try:
        cur_fd = os.open(root, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WorkspaceError("Refusing to run git: symlinked git directory detected.") from exc
        if exc.errno == errno.ENOENT:
            return None
        raise WorkspaceError(f"Failed to open git directory: {exc.strerror}") from exc

    for part in rel.parent.parts:
        if part == ".":
            continue
        try:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
        except OSError as exc:
            os.close(cur_fd)
            if exc.errno == errno.ELOOP:
                raise WorkspaceError(
                    "Refusing to run git: symlinked git config directory detected."
                ) from exc
            if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
                return None
            raise WorkspaceError(f"Failed to open git config directory: {exc.strerror}") from exc
        os.close(cur_fd)
        cur_fd = next_fd

    try:
        file_fd = os.open(rel.name, file_flags, dir_fd=cur_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WorkspaceError(
                "Refusing to run git: symlinked git config file detected."
            ) from exc
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.EISDIR:
            raise WorkspaceError(
                "Refusing to run git: git config path is a directory, not a regular file."
            ) from exc
        raise WorkspaceError(f"Failed to open git config file: {exc.strerror}") from exc
    finally:
        os.close(cur_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkspaceError("Refusing to run git: git config path is not a regular file.")
        if st.st_size > max_bytes:
            raise WorkspaceError("Refusing to run git: git config exceeds 256 KiB safety limit.")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(16_384, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise WorkspaceError(
                    "Refusing to run git: git config exceeds 256 KiB safety limit."
                )
        return b"".join(chunks), (st.st_dev, st.st_ino)
    finally:
        os.close(file_fd)


def _resolve_git_include_target(
    current_root: Path,
    current_rel: PurePosixPath,
    inc_path: str,
    allowed_roots: tuple[tuple[Path, str], ...],
) -> tuple[Path, PurePosixPath] | None:
    """Resolve an `[include]` path inside mounted roots; fail closed on existing outside paths."""
    if not inc_path:
        return None
    if "\x00" in inc_path or "\r" in inc_path or "\n" in inc_path:
        raise WorkspaceError(
            "Refusing to run git: git config include path contains control characters."
        )
    try:
        inc_path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WorkspaceError(
            "Refusing to run git: git config include path contains non-UTF-8 bytes."
        ) from exc
    # `~` and `~/...` expand `$HOME`, which is `/nonexistent` in run_git_readonly.
    if inc_path == "~" or inc_path.startswith("~/"):
        return None

    current_root_abs = os.path.normpath(os.fspath(current_root))
    parent_parts = [p for p in current_rel.parent.parts if p != "."]
    current_dir = os.path.normpath(os.path.join(current_root_abs, *parent_parts))

    if inc_path.startswith("~"):
        # `~<user>/...` is expanded via passwd by Git regardless of HOME=/nonexistent.
        expanded = os.path.expanduser(inc_path)
        if expanded.startswith("~"):
            return None
        raw_candidate = expanded
    elif inc_path.startswith("/"):
        raw_candidate = inc_path
    else:
        raw_candidate = os.path.join(current_dir, inc_path)

    candidate_abs = os.path.normpath(raw_candidate)

    for root, root_abs in allowed_roots:
        prefix = root_abs if root_abs.endswith("/") else root_abs + "/"
        if candidate_abs.startswith(prefix):
            rel_str = candidate_abs[len(prefix) :]
            if not rel_str:
                continue
            rel = PurePosixPath(rel_str)
            if ".." in rel.parts:
                continue
            if ".." in PurePosixPath(inc_path).parts and (
                os.path.realpath(raw_candidate) != os.path.realpath(candidate_abs)
            ):
                raise WorkspaceError("Refusing to run git: git config include traverses a symlink.")
            return root, rel

    # Outside allowed_roots: fail closed if the target exists (e.g. a sibling mounted repo),
    # while still tolerating missing host paths such as `/nonexistent/outside.conf`.
    if (
        os.path.lexists(raw_candidate)
        or os.path.exists(raw_candidate)
        or os.path.lexists(candidate_abs)
        or os.path.exists(candidate_abs)
    ):
        raise WorkspaceError(
            "Refusing to run git: git config include points to an existing path outside "
            "the mounted repository."
        )
    return None


def _discover_git_filter_names(git_ctx: GitContext) -> tuple[str, ...]:
    """Scan mounted git config files with O_NOFOLLOW to collect `[filter]` driver names."""
    # Build outermost allowed roots (repo root + mounted git roots, deduped shallowest-first).
    raw_roots: list[Path] = [git_ctx.repo.root]
    for candidate in (*git_ctx.safe_dirs, *(d for d in (git_ctx.git_dir,) if d is not None)):
        if candidate not in raw_roots:
            raw_roots.append(candidate)

    normalized_roots: list[tuple[Path, str]] = [
        (r, os.path.normpath(os.fspath(r))) for r in raw_roots
    ]
    # Keep outermost roots first so relative `..` from worktree git dir resolves under git_mount.
    normalized_roots.sort(key=lambda pair: len(pair[1]))
    allowed_roots = tuple(normalized_roots)

    initial_targets: list[tuple[Path, PurePosixPath]] = []
    if git_ctx.git_dir is None:
        initial_targets.append((git_ctx.repo.root, PurePosixPath(".git/config")))
        initial_targets.append((git_ctx.repo.root, PurePosixPath(".git/config.worktree")))
    else:
        git_dirs: list[Path] = []
        for candidate in (*git_ctx.safe_dirs, git_ctx.git_dir):
            if candidate != git_ctx.repo.root and candidate not in git_dirs:
                git_dirs.append(candidate)
        for gdir in git_dirs:
            gdir_abs = os.path.normpath(os.fspath(gdir))
            # Prefer walking from an outer allowed root (e.g. git_mount -> worktrees/<wt>/config).
            mapped_root: Path = gdir
            base_rel = PurePosixPath(".")
            for root, root_abs in allowed_roots:
                prefix = root_abs if root_abs.endswith("/") else root_abs + "/"
                if gdir_abs.startswith(prefix):
                    mapped_root = root
                    base_rel = PurePosixPath(gdir_abs[len(prefix) :])
                    break
            for filename in ("config", "config.worktree"):
                rel = (
                    PurePosixPath(filename)
                    if base_rel == PurePosixPath(".")
                    else base_rel / filename
                )
                target = (mapped_root, rel)
                if target not in initial_targets:
                    initial_targets.append(target)

    discovered: list[str] = []
    seen_filters: set[str] = set()
    visited_inodes: set[tuple[int, int]] = set()
    bytes_scanned = 0

    def _scan(root: Path, rel: PurePosixPath, depth: int) -> None:
        nonlocal bytes_scanned
        remaining = _GIT_CONFIG_MAX_SCAN_BYTES - bytes_scanned
        result = _read_git_config_nofollow(root, rel, remaining)
        if result is None:
            return
        raw_bytes, dev_ino = result
        if dev_ino in visited_inodes:
            return
        visited_inodes.add(dev_ino)
        bytes_scanned += len(raw_bytes)

        text = raw_bytes.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="surrogateescape")
        filters, includes = _parse_git_config_filters_and_includes(text)
        for name in filters:
            if name not in seen_filters:
                seen_filters.add(name)
                discovered.append(name)
                if len(discovered) > _GIT_CONFIG_MAX_FILTER_NAMES:
                    raise WorkspaceError(
                        "Refusing to run git: git config exceeds 256 filter driver safety limit."
                    )

        for inc_path in includes:
            resolved = _resolve_git_include_target(root, rel, inc_path, allowed_roots)
            if resolved is None:
                continue
            inc_root, inc_rel = resolved
            if depth >= _GIT_CONFIG_MAX_INCLUDE_DEPTH:
                # Fail closed if an unvisited in-repo include target exists or is a symlink.
                probe = _read_git_config_nofollow(
                    inc_root, inc_rel, _GIT_CONFIG_MAX_SCAN_BYTES - bytes_scanned
                )
                if probe is not None and probe[1] not in visited_inodes:
                    raise WorkspaceError(
                        "Refusing to run git: git config include depth exceeds safety limit."
                    )
                continue
            _scan(inc_root, inc_rel, depth + 1)

    for target_root, target_rel in initial_targets:
        _scan(target_root, target_rel, 0)

    return tuple(discovered)


async def _build_git_readonly_cmd_and_env(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
) -> tuple[list[str], dict[str, str]]:
    """Build hardened, lock-free read-only git argv and env with filter neutralization."""
    filter_names = await asyncio.to_thread(_discover_git_filter_names, git_ctx)

    cmd: list[str] = [
        settings.git_bin,
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.bare=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.pager=cat",
        "-c",
        "core.quotePath=false",
        "-c",
        "core.sshCommand=/bin/false",
        "-c",
        "credential.helper=",
        "-c",
        "gc.auto=0",
        "-c",
        "diff.external=",
        "-c",
        "diff.submodule=short",
        "-c",
        "status.submoduleSummary=false",
        "-c",
        "log.showSignature=false",
        "-c",
        "gpg.format=openpgp",
        "-c",
        "gpg.program=/bin/false",
        "-c",
        "gpg.openpgp.program=/bin/false",
        "-c",
        "gpg.x509.program=/bin/false",
        "-c",
        "gpg.ssh.program=/bin/false",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.https.allow=never",
        "-c",
        "protocol.ssh.allow=never",
    ]
    env_config_pairs: list[tuple[str, str]] = []
    for filter_name in filter_names:
        if "=" in filter_name:
            # `git -c` splits on the first `=`, so neutralize `=`-bearing names via GIT_CONFIG_*.
            env_config_pairs.extend(
                [
                    (f"filter.{filter_name}.clean", ""),
                    (f"filter.{filter_name}.smudge", ""),
                    (f"filter.{filter_name}.process", ""),
                    (f"filter.{filter_name}.required", "false"),
                ]
            )
        else:
            cmd.extend(
                [
                    "-c",
                    f"filter.{filter_name}.clean=",
                    "-c",
                    f"filter.{filter_name}.smudge=",
                    "-c",
                    f"filter.{filter_name}.process=",
                    "-c",
                    f"filter.{filter_name}.required=false",
                ]
            )

    effective_git_dir = (
        git_ctx.git_dir if git_ctx.git_dir is not None else git_ctx.repo.root / ".git"
    )
    effective_work_tree = git_ctx.work_tree if git_ctx.work_tree is not None else git_ctx.repo.root
    safe_dirs: list[Path] = list(git_ctx.safe_dirs)
    for extra_safe_dir in (effective_git_dir, effective_work_tree):
        if extra_safe_dir not in safe_dirs:
            safe_dirs.append(extra_safe_dir)
    for safe_dir in safe_dirs:
        cmd.extend(["-c", f"safe.directory={safe_dir}"])
    cmd.extend(args)

    env: dict[str, str] = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "HOME": "/nonexistent",
        "GIT_PAGER": "cat",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_DIR": str(effective_git_dir),
        "GIT_WORK_TREE": str(effective_work_tree),
    }
    if env_config_pairs:
        env["GIT_CONFIG_COUNT"] = str(len(env_config_pairs))
        for idx, (cfg_key, cfg_val) in enumerate(env_config_pairs):
            env[f"GIT_CONFIG_KEY_{idx}"] = cfg_key
            env[f"GIT_CONFIG_VALUE_{idx}"] = cfg_val

    return cmd, env


async def _run_git_readonly_unlocked(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
    *,
    timeout_seconds: float,
    max_stdout_bytes: int,
) -> GitCommandResult:
    """Spawn and collect a lock-free read-only git command without semaphore acquisition."""
    if timeout_seconds <= 0:
        raise GitTimeoutError("git command timed out.")

    cmd, env = await _build_git_readonly_cmd_and_env(settings, git_ctx, args)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(git_ctx.repo.root),
            env=env,
        )
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise WorkspaceError(f"git binary not found at {settings.git_bin!r}.") from exc
        raise WorkspaceError(f"Failed to start git subprocess: {exc.strerror}") from exc

    def _kill_proc() -> None:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()

    stdout_task = asyncio.create_task(
        read_stream_bounded(proc.stdout, max_stdout_bytes, on_truncate=_kill_proc)
    )
    stderr_task = asyncio.create_task(
        read_stream_bounded(proc.stderr, DEFAULT_GIT_MAX_STDERR_BYTES, drain_to_eof=True)
    )

    try:

        async def _collect() -> tuple[bytes, bool, bytes, int]:
            (out_bytes, out_trunc), (err_bytes, _err_trunc) = await asyncio.gather(
                stdout_task, stderr_task
            )
            returncode = await proc.wait()
            return out_bytes, out_trunc, err_bytes, returncode

        out_bytes, out_trunc, err_bytes, returncode = await asyncio.wait_for(
            _collect(), timeout=timeout_seconds
        )
    except TimeoutError as exc:
        _kill_proc()
        for task in (stdout_task, stderr_task):
            task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        await proc.wait()
        raise GitTimeoutError(f"git command timed out after {timeout_seconds:.1f}s.") from exc
    except BaseException:
        _kill_proc()
        for task in (stdout_task, stderr_task):
            task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        await proc.wait()
        raise

    return GitCommandResult(
        returncode=returncode,
        stdout=out_bytes.decode("utf-8", errors="replace"),
        stderr=err_bytes.decode("utf-8", errors="replace"),
        truncated=out_trunc,
    )


async def _stream_git_readonly_unlocked(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
    *,
    on_chunk: Callable[[bytes], bool],
    timeout_seconds: float,
    min_first_chunk_bytes: int,
    chunk_size: int = 16_384,
) -> GitStreamResult:
    """Spawn and stream stdout of a lock-free read-only git command to `on_chunk`."""
    if timeout_seconds <= 0:
        raise GitTimeoutError("git command timed out.")

    cmd, env = await _build_git_readonly_cmd_and_env(settings, git_ctx, args)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(git_ctx.repo.root),
            env=env,
        )
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise WorkspaceError(f"git binary not found at {settings.git_bin!r}.") from exc
        raise WorkspaceError(f"Failed to start git subprocess: {exc.strerror}") from exc

    def _kill_proc() -> None:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()

    stderr_task = asyncio.create_task(
        read_stream_bounded(proc.stderr, DEFAULT_GIT_MAX_STDERR_BYTES, drain_to_eof=True)
    )

    try:

        async def _stream_all() -> tuple[int, bytes, bool]:
            stopped_early = False
            stdout_stream = proc.stdout
            if stdout_stream is not None:
                eof = False
                if min_first_chunk_bytes > 0:
                    initial_buf = bytearray()
                    while len(initial_buf) < min_first_chunk_bytes:
                        part = await stdout_stream.read(min_first_chunk_bytes - len(initial_buf))
                        if not part:
                            eof = True
                            break
                        initial_buf.extend(part)
                    if initial_buf and not on_chunk(bytes(initial_buf)):
                        stopped_early = True
                        _kill_proc()

                if not eof and not stopped_early:
                    while True:
                        chunk = await stdout_stream.read(chunk_size)
                        if not chunk:
                            break
                        if not on_chunk(chunk):
                            stopped_early = True
                            _kill_proc()
                            break

            err_bytes, _err_trunc = await stderr_task
            returncode = await proc.wait()
            return returncode, err_bytes, stopped_early

        returncode, err_bytes, stopped_early = await asyncio.wait_for(
            _stream_all(), timeout=timeout_seconds
        )
    except TimeoutError as exc:
        _kill_proc()
        stderr_task.cancel()
        await asyncio.gather(stderr_task, return_exceptions=True)
        await proc.wait()
        raise GitTimeoutError(f"git command timed out after {timeout_seconds:.1f}s.") from exc
    except BaseException:
        _kill_proc()
        stderr_task.cancel()
        await asyncio.gather(stderr_task, return_exceptions=True)
        await proc.wait()
        raise

    return GitStreamResult(
        returncode=returncode,
        stderr=err_bytes.decode("utf-8", errors="replace"),
        stopped_early=stopped_early,
    )


async def stream_git_readonly(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
    *,
    on_chunk: Callable[[bytes], bool],
    timeout_seconds: float = DEFAULT_GIT_TIMEOUT_SECONDS,
    min_first_chunk_bytes: int = 0,
    semaphore: asyncio.Semaphore | None = None,
) -> GitStreamResult:
    """Stream stdout chunks from a lock-free hardened read-only git command."""
    if semaphore is not None:
        async with semaphore:
            return await _stream_git_readonly_unlocked(
                settings,
                git_ctx,
                args,
                on_chunk=on_chunk,
                timeout_seconds=timeout_seconds,
                min_first_chunk_bytes=min_first_chunk_bytes,
            )
    return await _stream_git_readonly_unlocked(
        settings,
        git_ctx,
        args,
        on_chunk=on_chunk,
        timeout_seconds=timeout_seconds,
        min_first_chunk_bytes=min_first_chunk_bytes,
    )


async def run_git_readonly(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
    *,
    timeout_seconds: float = DEFAULT_GIT_TIMEOUT_SECONDS,
    max_stdout_bytes: int = DEFAULT_GIT_MAX_STDOUT_BYTES,
    semaphore: asyncio.Semaphore | None = None,
) -> GitCommandResult:
    """Execute a lock-free, hook/fsmonitor/protocol-disabled read-only git command."""
    if semaphore is not None:
        async with semaphore:
            return await _run_git_readonly_unlocked(
                settings,
                git_ctx,
                args,
                timeout_seconds=timeout_seconds,
                max_stdout_bytes=max_stdout_bytes,
            )
    return await _run_git_readonly_unlocked(
        settings,
        git_ctx,
        args,
        timeout_seconds=timeout_seconds,
        max_stdout_bytes=max_stdout_bytes,
    )


async def resolve_branch(
    settings: Settings,
    repo: MountedRepo,
    *,
    semaphore: asyncio.Semaphore | None = None,
) -> str:
    """Resolve current branch name, `detached@<short-sha>`, or `none` for non-git repos."""
    git_ctx = await asyncio.to_thread(resolve_git_context, settings, repo)
    if git_ctx is None:
        return "none"

    try:
        sym = await run_git_readonly(
            settings,
            git_ctx,
            ["symbolic-ref", "--short", "-q", "HEAD"],
            semaphore=semaphore,
        )
    except WorkspaceError:
        return "none"

    if sym.returncode == 0 and sym.stdout.strip():
        return sym.stdout.strip().splitlines()[0]

    try:
        rev = await run_git_readonly(
            settings,
            git_ctx,
            ["rev-parse", "--short", "HEAD"],
            semaphore=semaphore,
        )
    except WorkspaceError:
        return "none"

    if rev.returncode == 0 and rev.stdout.strip():
        return f"detached@{rev.stdout.strip().splitlines()[0]}"

    return "none"


def _sanitize_stamp_token(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[\r\n\t\[\]\x00-\x1f\x7f]+", "", raw).strip()
    return cleaned or fallback


def format_stamped_output(project: str, branch: str, body: str) -> str:
    """Format the deterministic Line-1 stamp and apply uniform output secret redaction."""
    safe_project = _sanitize_stamp_token(project, "workspace")
    safe_branch = _sanitize_stamp_token(
        redact_secrets(_sanitize_stamp_token(branch, "none")), "none"
    )
    stamp = f"[apex-eyes · repo: {safe_project} · branch: {safe_branch}]"
    redacted_body = redact_secrets(body)
    if not redacted_body:
        return stamp
    return f"{stamp}\n{redacted_body}"
