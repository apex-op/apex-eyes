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


class WorkspaceError(RuntimeError):
    """Raised when repository discovery, selection, or git execution fails."""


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


async def _run_git_readonly_unlocked(
    settings: Settings,
    git_ctx: GitContext,
    args: Sequence[str],
    *,
    timeout_seconds: float,
    max_stdout_bytes: int,
) -> GitCommandResult:
    """Spawn and collect a lock-free read-only git command without semaphore acquisition."""
    cmd: list[str] = [
        settings.git_bin,
        "--no-optional-locks",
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
    for safe_dir in git_ctx.safe_dirs:
        cmd.extend(["-c", f"safe.directory={safe_dir}"])
    cmd.extend(args)

    env: dict[str, str] = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "HOME": "/nonexistent",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ALLOW_PROTOCOL": "",
    }
    if git_ctx.git_dir is not None:
        env["GIT_DIR"] = str(git_ctx.git_dir)
    if git_ctx.work_tree is not None:
        env["GIT_WORK_TREE"] = str(git_ctx.work_tree)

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
        raise WorkspaceError(f"git command timed out after {timeout_seconds:.1f}s.") from exc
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
    safe_branch = _sanitize_stamp_token(branch, "none")
    stamp = f"[apex-eyes · repo: {safe_project} · branch: {safe_branch}]"
    redacted_body = redact_secrets(body)
    if not redacted_body:
        return stamp
    return f"{stamp}\n{redacted_body}"
