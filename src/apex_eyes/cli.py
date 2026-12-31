"""Admin lifecycle CLI, transient systemd drop-in manager, and OAuth DB commands."""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import pwd
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, TextIO

from apex_eyes.config import validate_public_origin
from apex_eyes.storage import ClientRecord, OAuthStore, TokenKind, TokenRecord
from apex_eyes.workspace import WorkspaceError, validate_slug

SERVICE_UNIT = "apex-eyes.service"
FUNNEL_UNIT = "apex-eyes-funnel.service"

DEFAULT_DEV_ROOT = Path("/home/apexdev/dev")
DEFAULT_DROPIN_PATH = Path("/run/systemd/system/apex-eyes.service.d/mounts.conf")
DEFAULT_DB_PATH = Path("/var/lib/apex-eyes/oauth.sqlite3")
DEFAULT_ENV_FILE = Path("/etc/apex-eyes/apex-eyes.env")
DEFAULT_SERVICE_USER = "apexeyes"
DEFAULT_SYSTEMCTL_BIN = "/usr/bin/systemctl"

WORKSPACE_PREFIX = "/workspace"
WORKSPACE_GIT_PREFIX = "/workspace-git"

_GITDIR_FILE_MAX_BYTES = 4_096
_SYSTEMCTL_NOT_FOUND_RC = 5
_SYSTEMD_FORBIDDEN_CHARS: frozenset[str] = frozenset({":", "'", '"', "\\", "%"})
_STATUS_PROPERTIES = "ActiveState,SubState,ActiveEnterTimestamp,RuntimeMaxUSec"
_DIR_NOFOLLOW_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

ProcRootResolver = Callable[[int], Path]


def _default_proc_root(pid: int) -> Path:
    return Path("/proc") / str(pid) / "root"


class CliError(RuntimeError):
    """Raised on invalid CLI arguments, host mount validation errors, or systemctl failures."""


@dataclass(frozen=True, slots=True)
class RepoMountSpec:
    """Validated host-to-sandbox read-only bind-mount specification for one repository."""

    slug: str
    host_repo: Path
    host_git_dir: Path | None = None
    host_repo_id: tuple[int, int] | None = None
    host_git_dir_id: tuple[int, int] | None = None


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Subprocess execution result returned by a SystemctlRunner."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


class SystemctlRunner(Protocol):
    """Injectable interface for running systemd lifecycle commands."""

    def run(self, args: Sequence[str]) -> CommandResult: ...


class SubprocessSystemctl:
    """Default SystemctlRunner invoking `/usr/bin/systemctl` directly with `shell=False`."""

    def __init__(self, systemctl_bin: str = DEFAULT_SYSTEMCTL_BIN) -> None:
        self._systemctl_bin = systemctl_bin

    def run(self, args: Sequence[str]) -> CommandResult:
        cmd = [self._systemctl_bin, *args]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
        except OSError as exc:
            raise CliError(
                f"Failed to execute {self._systemctl_bin!r}: {exc.strerror or exc}"
            ) from exc
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )


def _validate_slug_cli(slug: str) -> str:
    try:
        return validate_slug(slug)
    except WorkspaceError as exc:
        raise CliError(str(exc)) from exc


def _validate_systemd_bind_path(path: Path, label: str) -> None:
    """Ensure a host path cannot break or inject options into `BindReadOnlyPaths=`."""
    if not path.is_absolute():
        raise CliError(f"{label} must be an absolute path: {path}")
    raw = str(path)
    if not raw or any(
        ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _SYSTEMD_FORBIDDEN_CHARS
        for ch in raw
    ):
        raise CliError(
            f"{label} contains characters unsupported by systemd BindReadOnlyPaths=: {raw!r}"
        )


def _open_child_dir_nofollow(parent_fd: int, name: str, label: str) -> int:
    """Open a direct child directory of `parent_fd` with `O_NOFOLLOW | O_DIRECTORY`."""
    if name in {"", ".", ".."} or "/" in name:
        raise CliError(f"Invalid path component {name!r} in {label}")
    try:
        return os.open(name, _DIR_NOFOLLOW_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CliError(f"Refusing symlink component in {label}: {name!r}") from exc
        if exc.errno == errno.ENOTDIR:
            # Linux returns ENOTDIR (not ELOOP) when O_DIRECTORY|O_NOFOLLOW hits a symlink.
            with contextlib.suppress(OSError):
                if stat.S_ISLNK(os.lstat(name, dir_fd=parent_fd).st_mode):
                    raise CliError(f"Refusing symlink component in {label}: {name!r}") from exc
            raise CliError(f"{label} is not a real directory: {name!r}") from exc
        raise CliError(f"Unable to open {label} ({name!r}): {exc.strerror or exc}") from exc


def _open_rel_dir_nofollow(root: Path, rel_parts: Sequence[str], label: str) -> int:
    """Walk `rel_parts` anchored at `root` via `dir_fd` with `O_NOFOLLOW | O_DIRECTORY`."""
    if not rel_parts:
        raise CliError(f"{label} must be strictly inside dev root {root}")
    try:
        cur_fd = os.open(root, _DIR_NOFOLLOW_FLAGS)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CliError(f"Refusing symlink dev root: {root}") from exc
        if exc.errno == errno.ENOTDIR:
            with contextlib.suppress(OSError):
                if stat.S_ISLNK(os.lstat(root).st_mode):
                    raise CliError(f"Refusing symlink dev root: {root}") from exc
        raise CliError(f"Unable to open dev root {root}: {exc.strerror or exc}") from exc

    for part in rel_parts:
        try:
            next_fd = _open_child_dir_nofollow(cur_fd, part, label)
        except CliError:
            os.close(cur_fd)
            raise
        os.close(cur_fd)
        cur_fd = next_fd
    return cur_fd


def _require_regular_file_at(dir_fd: int, name: str, message: str) -> None:
    """Verify `name` inside `dir_fd` is a real regular file (never a symlink)."""
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except OSError as exc:
        raise CliError(message) from exc
    if not stat.S_ISREG(st.st_mode):
        raise CliError(message)


def _ensure_strictly_within(target: Path, root: Path, label: str) -> None:
    try:
        rel = target.relative_to(root)
    except ValueError as exc:
        raise CliError(f"{label} escapes allowed dev root {root}: {target}") from exc
    if not rel.parts:
        raise CliError(f"{label} must be strictly inside dev root {root}: {target}")


def _read_gitdir_pointer_strict(repo_path: Path) -> str:
    """Read `<repo_path>/.git` regular file using `O_NOFOLLOW` and extract `gitdir: <target>`."""
    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        root_fd = os.open(repo_path, dir_flags)
    except OSError as exc:
        raise CliError(f"Unable to open repository directory {repo_path}: {exc.strerror}") from exc
    try:
        file_fd = os.open(".git", file_flags, dir_fd=root_fd)
    except OSError as exc:
        raise CliError(f"Unable to open .git file in {repo_path}: {exc.strerror}") from exc
    finally:
        os.close(root_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise CliError(f"Refusing non-regular .git file in {repo_path}")
        raw = os.read(file_fd, _GITDIR_FILE_MAX_BYTES + 1)
    except OSError as exc:
        raise CliError(f"Unable to read .git file in {repo_path}: {exc.strerror}") from exc
    finally:
        os.close(file_fd)

    if len(raw) > _GITDIR_FILE_MAX_BYTES:
        raise CliError(f".git file in {repo_path} exceeds {_GITDIR_FILE_MAX_BYTES} bytes")
    if b"\x00" in raw:
        raise CliError(f".git file in {repo_path} contains NUL bytes")

    lines = raw.decode("utf-8", errors="strict").splitlines()
    if not lines:
        raise CliError(f".git file in {repo_path} is empty")
    first_line = lines[0].strip()
    if not first_line.lower().startswith("gitdir:"):
        raise CliError(f".git file in {repo_path} does not start with 'gitdir:'")
    target = first_line.split(":", 1)[1].strip()
    if not target:
        raise CliError(f".git file in {repo_path} has an empty gitdir target")
    return target


def resolve_host_repo_mount(dev_root: Path, slug: str) -> RepoMountSpec:
    """Validate a host repository directory and optional linked worktree `.git` mount."""
    clean_slug = _validate_slug_cli(slug)
    try:
        canonical_dev_root = dev_root.resolve(strict=True)
    except OSError as exc:
        raise CliError(f"Dev root does not exist: {dev_root}") from exc
    if not canonical_dev_root.is_dir():
        raise CliError(f"Dev root is not a directory: {canonical_dev_root}")

    repo_path = canonical_dev_root / clean_slug
    try:
        repo_st = os.lstat(repo_path)
    except OSError as exc:
        raise CliError(f"Repository {clean_slug!r} does not exist under {dev_root}") from exc

    if stat.S_ISLNK(repo_st.st_mode):
        raise CliError(f"Refusing symlink repository path: {repo_path}")
    if not stat.S_ISDIR(repo_st.st_mode):
        raise CliError(f"Repository path is not a directory: {repo_path}")

    resolved_repo = repo_path.resolve(strict=True)
    if resolved_repo.parent != canonical_dev_root or resolved_repo != repo_path:
        raise CliError(f"Repository path escaped dev root: {repo_path}")
    _validate_systemd_bind_path(resolved_repo, "host repository path")
    host_repo_id = (repo_st.st_dev, repo_st.st_ino)

    git_entry = resolved_repo / ".git"
    try:
        git_st = os.lstat(git_entry)
    except FileNotFoundError:
        return RepoMountSpec(
            slug=clean_slug,
            host_repo=resolved_repo,
            host_git_dir=None,
            host_repo_id=host_repo_id,
            host_git_dir_id=None,
        )
    except OSError as exc:
        raise CliError(f"Unable to inspect {git_entry}: {exc.strerror}") from exc

    if stat.S_ISLNK(git_st.st_mode):
        raise CliError(f"Refusing symlinked .git entry in {resolved_repo}")
    if stat.S_ISDIR(git_st.st_mode):
        return RepoMountSpec(
            slug=clean_slug,
            host_repo=resolved_repo,
            host_git_dir=None,
            host_repo_id=host_repo_id,
            host_git_dir_id=None,
        )
    if not stat.S_ISREG(git_st.st_mode):
        raise CliError(f"Unsupported .git entry type in {resolved_repo}")

    raw_target = _read_gitdir_pointer_strict(resolved_repo)
    target_path = Path(raw_target)
    candidate = target_path if target_path.is_absolute() else (resolved_repo / target_path)
    try:
        resolved_gitdir = candidate.resolve(strict=True)
    except OSError as exc:
        raise CliError(
            f"Linked gitdir target for {clean_slug!r} does not exist: {raw_target!r}"
        ) from exc

    _ensure_strictly_within(resolved_gitdir, canonical_dev_root, "resolved gitdir")

    wt_name: str | None = None
    if resolved_gitdir.parent.name == "worktrees":
        wt_name = _validate_slug_cli(resolved_gitdir.name)
        common_git_dir = resolved_gitdir.parent.parent
        _ensure_strictly_within(common_git_dir, canonical_dev_root, "common git directory")
        host_git_dir = common_git_dir
    else:
        host_git_dir = resolved_gitdir

    _validate_systemd_bind_path(resolved_gitdir, "resolved gitdir")
    _validate_systemd_bind_path(host_git_dir, "host git directory")

    rel_git_parts = host_git_dir.relative_to(canonical_dev_root).parts
    host_git_fd = _open_rel_dir_nofollow(
        canonical_dev_root,
        rel_git_parts,
        f"host git directory for {clean_slug!r}",
    )
    try:
        if wt_name is not None:
            _require_regular_file_at(
                host_git_fd,
                "HEAD",
                f"Linked worktree parent git dir for {clean_slug!r} is missing a regular HEAD file",
            )
            worktrees_fd = _open_child_dir_nofollow(
                host_git_fd,
                "worktrees",
                f"linked worktrees directory for {clean_slug!r}",
            )
            try:
                wt_fd = _open_child_dir_nofollow(
                    worktrees_fd,
                    wt_name,
                    f"linked worktree entry for {clean_slug!r}",
                )
                try:
                    _require_regular_file_at(
                        wt_fd,
                        "HEAD",
                        f"Resolved gitdir for {clean_slug!r} is missing a regular HEAD file",
                    )
                finally:
                    os.close(wt_fd)
            finally:
                os.close(worktrees_fd)
        else:
            _require_regular_file_at(
                host_git_fd,
                "HEAD",
                f"Resolved gitdir for {clean_slug!r} is missing a regular HEAD file",
            )

        try:
            host_git_dir_st = os.fstat(host_git_fd)
        except OSError as exc:
            raise CliError(
                f"Unable to inspect host git directory {host_git_dir}: {exc.strerror or exc}"
            ) from exc
        if not stat.S_ISDIR(host_git_dir_st.st_mode):
            raise CliError(f"Host git directory for {clean_slug!r} is not a real directory")
        host_git_dir_id = (host_git_dir_st.st_dev, host_git_dir_st.st_ino)
    finally:
        os.close(host_git_fd)

    return RepoMountSpec(
        slug=clean_slug,
        host_repo=resolved_repo,
        host_git_dir=host_git_dir,
        host_repo_id=host_repo_id,
        host_git_dir_id=host_git_dir_id,
    )


def render_mounts_dropin(mounts: Sequence[RepoMountSpec]) -> str:
    """Render deterministic transient `/run` systemd `mounts.conf` drop-in content."""
    if not mounts:
        raise CliError("At least one repository mount is required to render mounts.conf")

    seen: set[str] = set()
    ordered = sorted(mounts, key=lambda item: item.slug)
    lines: list[str] = [
        "# Managed by apex-eyes CLI (transient runtime drop-in). Do not edit manually.",
        "[Service]",
    ]
    for item in ordered:
        slug = _validate_slug_cli(item.slug)
        if slug in seen:
            raise CliError(f"Duplicate repository slug in mount list: {slug!r}")
        seen.add(slug)
        _validate_systemd_bind_path(item.host_repo, "host repository path")
        lines.append(f"BindReadOnlyPaths={item.host_repo}:{WORKSPACE_PREFIX}/{slug}:norbind")
        if item.host_git_dir is not None:
            _validate_systemd_bind_path(item.host_git_dir, "host git directory")
            lines.append(
                f"BindReadOnlyPaths={item.host_git_dir}:{WORKSPACE_GIT_PREFIX}/{slug}:norbind"
            )

    return "\n".join(lines) + "\n"


def parse_mounts_dropin(content: str) -> list[RepoMountSpec]:
    """Parse active repository and git mounts from a `mounts.conf` drop-in."""
    repo_map: dict[str, Path] = {}
    git_map: dict[str, Path] = {}

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";") or line.startswith("["):
            continue
        if not line.startswith("BindReadOnlyPaths="):
            continue
        spec = line.split("=", 1)[1].strip()
        parts = spec.split(":")
        if len(parts) not in {2, 3}:
            raise CliError(f"Malformed BindReadOnlyPaths entry: {spec!r}")
        src_str, dst_str = parts[0], parts[1]
        if len(parts) == 3 and parts[2] != "norbind":
            raise CliError(f"Unsupported BindReadOnlyPaths mount option: {spec!r}")

        src_path = Path(src_str)
        _validate_systemd_bind_path(src_path, "mounted host path")
        dst_parts = PurePosixPath(dst_str).parts
        if len(dst_parts) != 3 or dst_parts[0] != "/":
            raise CliError(f"Unexpected BindReadOnlyPaths destination: {dst_str!r}")
        prefix = f"/{dst_parts[1]}"
        slug = _validate_slug_cli(dst_parts[2])

        if prefix == WORKSPACE_PREFIX:
            repo_map[slug] = src_path
        elif prefix == WORKSPACE_GIT_PREFIX:
            git_map[slug] = src_path
        else:
            raise CliError(f"Unexpected BindReadOnlyPaths mount prefix: {dst_str!r}")

    orphans = sorted(set(git_map) - set(repo_map))
    if orphans:
        raise CliError(f"Orphaned git mount(s) without workspace mount: {', '.join(orphans)}")

    return [
        RepoMountSpec(slug=slug, host_repo=repo_map[slug], host_git_dir=git_map.get(slug))
        for slug in sorted(repo_map)
    ]


def read_active_mounts(dropin_path: Path) -> list[RepoMountSpec]:
    """Read active mounts from `dropin_path`, returning `[]` when absent."""
    if not dropin_path.exists():
        return []
    try:
        content = dropin_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(f"Failed to read {dropin_path}: {exc.strerror or exc}") from exc
    return parse_mounts_dropin(content)


def write_dropin_atomic(dropin_path: Path, content: str) -> None:
    """Atomically write `mounts.conf` with mode `0644` inside its parent directory."""
    parent = dropin_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".mounts.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dropin_path)
        tmp_path = None
    except OSError as exc:
        raise CliError(f"Failed to write {dropin_path}: {exc.strerror or exc}") from exc
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def remove_dropin(dropin_path: Path) -> None:
    """Remove transient `mounts.conf` and its parent directory if empty."""
    try:
        dropin_path.unlink(missing_ok=True)
    except OSError as exc:
        raise CliError(f"Failed to remove {dropin_path}: {exc.strerror or exc}") from exc
    with contextlib.suppress(OSError):
        # Directory missing or contains other drop-in files; leave intact.
        dropin_path.parent.rmdir()


def _drop_privileges_for_db(service_user: str) -> None:
    """Drop root privileges to the service user before opening SQLite in `/var/lib/apex-eyes`."""
    if os.geteuid() != 0 or not service_user:
        return
    try:
        entry = pwd.getpwnam(service_user)
    except KeyError as exc:
        raise CliError(
            f"Service user {service_user!r} does not exist; cannot drop privileges safely"
        ) from exc
    try:
        os.setgroups([])
        os.setgid(entry.pw_gid)
        os.setuid(entry.pw_uid)
        os.umask(0o077)
    except OSError as exc:
        raise CliError(
            f"Failed to drop privileges to {service_user!r}: {exc.strerror or exc}"
        ) from exc


def _run_systemctl_checked(
    systemctl: SystemctlRunner,
    args: Sequence[str],
    *,
    allowed_rcs: frozenset[int] = frozenset({0}),
) -> CommandResult:
    result = systemctl.run(args)
    if result.returncode not in allowed_rcs:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise CliError(f"systemctl {' '.join(args)} failed: {detail}")
    return result


def _is_unit_active(systemctl: SystemctlRunner, unit: str) -> bool:
    result = systemctl.run(["is-active", unit])
    return result.returncode == 0 and result.stdout.strip() == "active"


def _query_service_main_pid(systemctl: SystemctlRunner) -> int:
    result = _run_systemctl_checked(
        systemctl,
        ["show", "--property=MainPID", "--value", SERVICE_UNIT],
    )
    raw = result.stdout.strip()
    try:
        pid = int(raw)
    except ValueError as exc:
        raise CliError(f"Unable to parse MainPID for {SERVICE_UNIT}: {raw!r}") from exc
    if pid <= 0:
        raise CliError(f"Service {SERVICE_UNIT} does not have an active MainPID (got {pid})")
    return pid


def _verify_mounted_identities(
    mounts: Sequence[RepoMountSpec],
    main_pid: int,
    *,
    proc_root_resolver: ProcRootResolver,
) -> None:
    """Verify mounted sandbox directories match pre-validated host `(st_dev, st_ino)`."""
    proc_root = proc_root_resolver(main_pid)
    for mount in mounts:
        if mount.host_repo_id is None:
            raise CliError(
                f"Missing pre-validated host inode identity for repository {mount.slug!r}"
            )
        mounted_repo = proc_root / "workspace" / mount.slug
        try:
            repo_st = os.lstat(mounted_repo)
        except OSError as exc:
            raise CliError(
                f"Mounted repository verification failed for {mount.slug!r} "
                f"({mounted_repo}): {exc.strerror or exc}"
            ) from exc
        if not stat.S_ISDIR(repo_st.st_mode):
            raise CliError(
                f"Mounted repository path for {mount.slug!r} is not a real directory: "
                f"{mounted_repo}"
            )
        actual_repo_id = (repo_st.st_dev, repo_st.st_ino)
        if actual_repo_id != mount.host_repo_id:
            raise CliError(
                f"Mounted repository inode mismatch for {mount.slug!r}: "
                f"expected {mount.host_repo_id}, got {actual_repo_id}"
            )

        if mount.host_git_dir is not None:
            if mount.host_git_dir_id is None:
                raise CliError(
                    f"Missing pre-validated host git dir inode identity for {mount.slug!r}"
                )
            mounted_git = proc_root / "workspace-git" / mount.slug
            try:
                git_st = os.lstat(mounted_git)
            except OSError as exc:
                raise CliError(
                    f"Mounted git directory verification failed for {mount.slug!r} "
                    f"({mounted_git}): {exc.strerror or exc}"
                ) from exc
            if not stat.S_ISDIR(git_st.st_mode):
                raise CliError(
                    f"Mounted git directory path for {mount.slug!r} is not a real directory: "
                    f"{mounted_git}"
                )
            actual_git_id = (git_st.st_dev, git_st.st_ino)
            if actual_git_id != mount.host_git_dir_id:
                raise CliError(
                    f"Mounted git directory inode mismatch for {mount.slug!r}: "
                    f"expected {mount.host_git_dir_id}, got {actual_git_id}"
                )


def _rollback_session(dropin_path: Path, systemctl: SystemctlRunner) -> None:
    """Fail-closed cleanup after a post-dropin lifecycle or mount-verification failure."""
    for unit in (FUNNEL_UNIT, SERVICE_UNIT):
        with contextlib.suppress(CliError):
            _run_systemctl_checked(
                systemctl,
                ["stop", unit],
                allowed_rcs=frozenset({0, _SYSTEMCTL_NOT_FOUND_RC}),
            )
    with contextlib.suppress(CliError):
        remove_dropin(dropin_path)
    with contextlib.suppress(CliError):
        _run_systemctl_checked(systemctl, ["daemon-reload"])


def _query_unit_status(systemctl: SystemctlRunner, unit: str) -> dict[str, str]:
    result = _run_systemctl_checked(
        systemctl,
        ["show", f"--property={_STATUS_PROPERTIES}", unit],
    )
    props: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            props[key.strip()] = value.strip()
    return {
        "unit": unit,
        "active_state": props.get("ActiveState", "unknown"),
        "sub_state": props.get("SubState", "unknown"),
        "active_enter_timestamp": props.get("ActiveEnterTimestamp", ""),
        "runtime_max_usec": props.get("RuntimeMaxUSec", ""),
    }


def _format_ts(ts: float | None) -> str:
    if ts is None:
        return "never"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _client_to_dict(client: ClientRecord) -> dict[str, Any]:
    """Serialize client metadata without ever exposing `secret_hash`."""
    return {
        "client_id": client.client_id,
        "name": client.name,
        "redirect_uris": list(client.redirect_uris),
        "rotate_refresh_tokens": client.rotate_refresh_tokens,
        "created_at": client.created_at,
        "revoked_at": client.revoked_at,
        "active": client.is_active,
    }


def _token_to_dict(token: TokenRecord) -> dict[str, Any]:
    return {
        "token_hash": token.token_hash,
        "token_hash_prefix": token.token_hash[:12],
        "token_type": token.token_type.value,
        "label": token.label,
        "created_at": token.created_at,
        "expires_at": token.expires_at,
        "revoked_at": token.revoked_at,
        "active": token.revoked_at is None,
    }


def _mount_to_dict(mount: RepoMountSpec) -> dict[str, Any]:
    return {
        "slug": mount.slug,
        "host_repo": str(mount.host_repo),
        "host_git_dir": None if mount.host_git_dir is None else str(mount.host_git_dir),
    }


def cmd_on(
    slugs: Sequence[str],
    *,
    no_funnel: bool,
    dev_root: Path,
    dropin_path: Path,
    systemctl: SystemctlRunner,
    out: TextIO,
    proc_root_resolver: ProcRootResolver = _default_proc_root,
) -> int:
    if not slugs:
        raise CliError("At least one repository slug is required")
    unique_slugs = sorted({_validate_slug_cli(s) for s in slugs})
    mounts = [resolve_host_repo_mount(dev_root, slug) for slug in unique_slugs]
    dropin_content = render_mounts_dropin(mounts)
    write_dropin_atomic(dropin_path, dropin_content)

    try:
        _run_systemctl_checked(systemctl, ["daemon-reload"])
        _run_systemctl_checked(systemctl, ["restart", SERVICE_UNIT])
        main_pid = _query_service_main_pid(systemctl)
        _verify_mounted_identities(mounts, main_pid, proc_root_resolver=proc_root_resolver)
        if no_funnel:
            _run_systemctl_checked(
                systemctl,
                ["stop", FUNNEL_UNIT],
                allowed_rcs=frozenset({0, _SYSTEMCTL_NOT_FOUND_RC}),
            )
            funnel_desc = "off (loopback only)"
        else:
            _run_systemctl_checked(systemctl, ["start", FUNNEL_UNIT])
            funnel_desc = "active"
    except CliError:
        _rollback_session(dropin_path, systemctl)
        raise

    mounted_list = ", ".join(m.slug for m in mounts)
    git_slugs = [m.slug for m in mounts if m.host_git_dir is not None]
    out.write(f"apex-eyes started: repos=[{mounted_list}] funnel={funnel_desc}\n")
    if git_slugs:
        out.write(f"linked git mounts: {', '.join(git_slugs)}\n")
    return 0


def cmd_off(
    *,
    dropin_path: Path,
    systemctl: SystemctlRunner,
    out: TextIO,
) -> int:
    errors: list[str] = []
    for unit in (FUNNEL_UNIT, SERVICE_UNIT):
        try:
            _run_systemctl_checked(
                systemctl,
                ["stop", unit],
                allowed_rcs=frozenset({0, _SYSTEMCTL_NOT_FOUND_RC}),
            )
        except CliError as exc:
            errors.append(str(exc))

    try:
        remove_dropin(dropin_path)
    except CliError as exc:
        errors.append(str(exc))

    try:
        _run_systemctl_checked(systemctl, ["daemon-reload"])
    except CliError as exc:
        errors.append(str(exc))

    if errors:
        raise CliError("; ".join(errors))

    out.write("apex-eyes stopped and transient mounts cleared.\n")
    return 0


def cmd_drop(
    slug: str,
    *,
    dev_root: Path,
    dropin_path: Path,
    systemctl: SystemctlRunner,
    out: TextIO,
    proc_root_resolver: ProcRootResolver = _default_proc_root,
) -> int:
    clean_slug = _validate_slug_cli(slug)
    if not _is_unit_active(systemctl, SERVICE_UNIT):
        raise CliError(
            f"{SERVICE_UNIT} is not active; run 'apex-eyes off' to clear stale mount config."
        )
    active = read_active_mounts(dropin_path)
    active_slugs = [m.slug for m in active]
    if clean_slug not in active_slugs:
        raise CliError(f"Repository {clean_slug!r} is not currently mounted")

    remaining_slugs = [s for s in active_slugs if s != clean_slug]
    if not remaining_slugs:
        return cmd_off(dropin_path=dropin_path, systemctl=systemctl, out=out)

    funnel_was_active = _is_unit_active(systemctl, FUNNEL_UNIT)
    remaining_mounts = [resolve_host_repo_mount(dev_root, s) for s in remaining_slugs]
    write_dropin_atomic(dropin_path, render_mounts_dropin(remaining_mounts))

    try:
        _run_systemctl_checked(systemctl, ["daemon-reload"])
        _run_systemctl_checked(systemctl, ["restart", SERVICE_UNIT])
        main_pid = _query_service_main_pid(systemctl)
        _verify_mounted_identities(
            remaining_mounts, main_pid, proc_root_resolver=proc_root_resolver
        )
        if funnel_was_active:
            _run_systemctl_checked(systemctl, ["start", FUNNEL_UNIT])
    except CliError:
        _rollback_session(dropin_path, systemctl)
        raise

    out.write(
        f"Dropped {clean_slug!r}; active repos=[{', '.join(remaining_slugs)}] "
        f"funnel={'active' if funnel_was_active else 'off'}\n"
    )
    return 0


def cmd_status(
    *,
    dropin_path: Path,
    systemctl: SystemctlRunner,
    as_json: bool,
    out: TextIO,
) -> int:
    service_info = _query_unit_status(systemctl, SERVICE_UNIT)
    funnel_info = _query_unit_status(systemctl, FUNNEL_UNIT)
    configured_mounts = read_active_mounts(dropin_path)
    service_active = service_info["active_state"] == "active"
    active_mounts = configured_mounts if service_active else []
    stale_mounts = [] if service_active else configured_mounts

    payload: dict[str, Any] = {
        "service": service_info,
        "funnel": funnel_info,
        "mounts": [_mount_to_dict(m) for m in active_mounts],
        "stale_mounts": [_mount_to_dict(m) for m in stale_mounts],
    }
    if as_json:
        out.write(json.dumps(payload, indent=2) + "\n")
        return 0

    out.write(
        f"service: {service_info['active_state']} ({service_info['sub_state']}) "
        f"since={service_info['active_enter_timestamp'] or 'n/a'} "
        f"max={service_info['runtime_max_usec'] or 'n/a'}\n"
    )
    out.write(
        f"funnel:  {funnel_info['active_state']} ({funnel_info['sub_state']}) "
        f"since={funnel_info['active_enter_timestamp'] or 'n/a'} "
        f"max={funnel_info['runtime_max_usec'] or 'n/a'}\n"
    )
    if not active_mounts:
        out.write("mounts:  (none)\n")
    else:
        out.write("mounts:\n")
        for mount in active_mounts:
            git_note = "" if mount.host_git_dir is None else f" [git: {mount.host_git_dir}]"
            out.write(f"  - {mount.slug}: {mount.host_repo}{git_note}\n")
    if stale_mounts:
        out.write("stale mounts (service inactive; run 'apex-eyes off' to clear):\n")
        for mount in stale_mounts:
            git_note = "" if mount.host_git_dir is None else f" [git: {mount.host_git_dir}]"
            out.write(f"  - {mount.slug}: {mount.host_repo}{git_note}\n")
    return 0


def _read_env_file_value(env_file: Path, key: str) -> str | None:
    """Read a KEY=VALUE assignment from a systemd/env file (last assignment wins)."""
    if not env_file.exists():
        return None
    try:
        content = env_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(f"Failed to read {env_file}: {exc.strerror or exc}") from exc

    found: str | None = None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        k, raw_val = line.split("=", 1)
        if k.strip() != key:
            continue
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        found = val
    return found


def _resolve_public_origin(
    explicit_origin: str | None,
    env_file: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve and validate the daemon public origin with explicit > env > env-file precedence."""
    source_env = os.environ if env is None else env
    if explicit_origin is not None:
        raw_origin = explicit_origin.strip()
    else:
        env_origin = source_env.get("APEX_EYES_PUBLIC_ORIGIN", "").strip()
        if env_origin:
            raw_origin = env_origin
        else:
            raw_origin = (_read_env_file_value(env_file, "APEX_EYES_PUBLIC_ORIGIN") or "").strip()

    if not raw_origin:
        raise CliError(
            "Public origin is not configured; pass --public-origin, set "
            f"APEX_EYES_PUBLIC_ORIGIN, or configure {env_file}"
        )
    if "<" in raw_origin or ">" in raw_origin:
        raise CliError(
            f"Public origin contains an unconfigured placeholder ({raw_origin!r}); "
            f"pass --public-origin or update {env_file}"
        )
    try:
        return validate_public_origin(raw_origin)
    except ValueError as exc:
        raise CliError(f"Invalid public origin {raw_origin!r}: {exc}") from exc


def _open_store_with_privilege_drop(
    db_path: Path,
    service_user: str,
    clock: Callable[[], float],
) -> OAuthStore:
    _drop_privileges_for_db(service_user)
    return OAuthStore(db_path, clock=clock)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apex-eyes",
        description="Admin lifecycle and OAuth 2.1 registry CLI for apex-eyes.",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=Path(os.environ.get("APEX_EYES_DB_PATH", str(DEFAULT_DB_PATH))),
        help=f"SQLite OAuth database path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--dev-root",
        type=Path,
        default=Path(os.environ.get("APEX_EYES_DEV_ROOT", str(DEFAULT_DEV_ROOT))),
        help=f"Host repository root directory (default: {DEFAULT_DEV_ROOT})",
    )
    parser.add_argument(
        "--dropin-path",
        type=Path,
        default=Path(os.environ.get("APEX_EYES_DROPIN_PATH", str(DEFAULT_DROPIN_PATH))),
        help=f"Transient systemd drop-in file path (default: {DEFAULT_DROPIN_PATH})",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(os.environ.get("APEX_EYES_ENV_FILE", str(DEFAULT_ENV_FILE))),
        help=f"Daemon environment file for public origin lookup (default: {DEFAULT_ENV_FILE})",
    )
    parser.add_argument(
        "--service-user",
        default=os.environ.get("APEX_EYES_SERVICE_USER", DEFAULT_SERVICE_USER),
        help=(
            "Unprivileged service user to drop to before opening SQLite when running as root "
            f"(default: {DEFAULT_SERVICE_USER})"
        ),
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Lifecycle subcommands
    p_on = subparsers.add_parser("on", help="Mount selected repo(s) read-only and start daemon.")
    p_on.add_argument("slugs", nargs="+", metavar="slug", help="Repository slug(s) under dev root")
    p_on.add_argument(
        "--no-funnel",
        action="store_true",
        help="Start daemon on loopback only and ensure Tailscale Funnel is stopped",
    )

    p_drop = subparsers.add_parser(
        "drop", help="Remove one mounted repository from active session."
    )
    p_drop.add_argument("slug", help="Mounted repository slug to remove")

    subparsers.add_parser("off", help="Stop Funnel and daemon and remove transient mounts.")

    p_status = subparsers.add_parser("status", help="Show daemon, Funnel, and active mount status.")
    p_status.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # Client management subcommands
    p_client = subparsers.add_parser("client", help="Manage static OAuth 2.1 clients.")
    client_sub = p_client.add_subparsers(dest="client_command", required=True)

    p_client_add = client_sub.add_parser("add", help="Register a static OAuth 2.1 client.")
    p_client_add.add_argument("name", help="Human-readable client label")
    p_client_add.add_argument(
        "--redirect-uri",
        action="append",
        required=True,
        dest="redirect_uris",
        help="Exact allow-listed OAuth redirect URI (may be passed multiple times)",
    )
    p_client_add.add_argument("--client-id", default=None, help="Optional explicit client_id")
    p_client_add.add_argument(
        "--rotate-refresh-tokens",
        action="store_true",
        help="Enable refresh token rotation for this client",
    )
    p_client_add.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    p_client_add_redir = client_sub.add_parser(
        "add-redirect",
        help="Add an exact allow-listed redirect_uri to an existing active client.",
    )
    p_client_add_redir.add_argument("client_id", help="Registered client_id")
    p_client_add_redir.add_argument("redirect_uri", help="Exact redirect_uri to allow-list")
    p_client_add_redir.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    p_client_list = client_sub.add_parser("list", help="List registered OAuth clients.")
    p_client_list.add_argument(
        "--include-revoked", action="store_true", help="Include revoked clients"
    )
    p_client_list.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    p_client_revoke = client_sub.add_parser(
        "revoke", help="Revoke a client and all of its active tokens/codes."
    )
    p_client_revoke.add_argument("client_id", help="Client ID to revoke")
    p_client_revoke.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    # Pairing code subcommand
    p_pair = subparsers.add_parser("pair", help="Mint a single-use OAuth pairing code.")
    p_pair.add_argument(
        "--ttl",
        type=int,
        default=120,
        help="Pairing code lifetime in seconds (default: 120)",
    )
    p_pair.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    # Kill-token management subcommands
    p_kill = subparsers.add_parser("kill-token", help="Manage dedicated kill-only shutdown tokens.")
    kill_sub = p_kill.add_subparsers(dest="kill_command", required=True)

    p_kill_issue = kill_sub.add_parser("issue", help="Mint a dedicated kill-only token.")
    p_kill_issue.add_argument("--label", default="", help="Optional label (e.g. browser-badge)")
    p_kill_issue.add_argument(
        "--ttl",
        type=int,
        default=None,
        help="Optional lifetime in seconds (omit for non-expiring until revoked)",
    )
    p_kill_issue.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    p_kill_list = kill_sub.add_parser("list", help="List kill-only token metadata (hashes only).")
    p_kill_list.add_argument(
        "--include-revoked", action="store_true", help="Include revoked kill tokens"
    )
    p_kill_list.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_kill_revoke = kill_sub.add_parser(
        "revoke", help="Revoke a kill token by >=8 hex hash prefix or --all."
    )
    p_kill_revoke.add_argument(
        "hash_prefix",
        nargs="?",
        default=None,
        help="At least 8 lowercase hex characters of the token SHA-256 hash",
    )
    p_kill_revoke.add_argument(
        "--all",
        action="store_true",
        dest="revoke_all",
        help="Revoke all active kill tokens",
    )
    p_kill_revoke.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    # 1-command onboarding setup helpers
    p_setup = subparsers.add_parser(
        "setup",
        help="1-command onboarding helpers printing ready-to-paste client or widget setup blocks.",
    )
    setup_sub = p_setup.add_subparsers(dest="setup_command", required=True)

    p_setup_client = setup_sub.add_parser(
        "client",
        help="Register a static OAuth client and mint a pairing code in one command.",
    )
    p_setup_client.add_argument("name", help="Human-readable client label")
    p_setup_client.add_argument(
        "--redirect-uri",
        action="append",
        required=True,
        dest="redirect_uris",
        help="Exact allow-listed OAuth redirect URI (may be passed multiple times)",
    )
    p_setup_client.add_argument("--client-id", default=None, help="Optional explicit client_id")
    p_setup_client.add_argument(
        "--rotate-refresh-tokens",
        action="store_true",
        help="Enable refresh token rotation for this client",
    )
    p_setup_client.add_argument(
        "--ttl",
        type=int,
        default=120,
        help="Pairing code lifetime in seconds (default: 120)",
    )
    p_setup_client.add_argument(
        "--public-origin",
        default=None,
        help="Public daemon origin (overrides APEX_EYES_PUBLIC_ORIGIN and --env-file)",
    )
    p_setup_client.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    p_setup_widget = setup_sub.add_parser(
        "widget",
        help="Mint a dedicated kill-only token and print ready-to-paste Brave widget setup values.",
    )
    p_setup_widget.add_argument(
        "--label",
        default="browser-badge",
        help="Kill token label (default: browser-badge)",
    )
    p_setup_widget.add_argument(
        "--ttl",
        type=int,
        default=None,
        help="Optional lifetime in seconds (omit for non-expiring until revoked)",
    )
    p_setup_widget.add_argument(
        "--public-origin",
        default=None,
        help="Public daemon origin (overrides APEX_EYES_PUBLIC_ORIGIN and --env-file)",
    )
    p_setup_widget.add_argument(
        "--json", action="store_true", dest="as_json", help="Emit JSON output"
    )

    return parser


def _handle_client_command(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float],
    out: TextIO,
) -> int:
    with _open_store_with_privilege_drop(args.db_path, args.service_user, clock) as store:
        if args.client_command == "add":
            created = store.create_client(
                args.name,
                args.redirect_uris,
                client_id=args.client_id,
                rotate_refresh_tokens=args.rotate_refresh_tokens,
            )
            payload = {
                **_client_to_dict(created.client),
                "client_secret": created.client_secret,
            }
            if args.as_json:
                out.write(json.dumps(payload, indent=2) + "\n")
            else:
                out.write(f"client_id:     {created.client.client_id}\n")
                out.write(f"client_secret: {created.client_secret}\n")
                out.write(f"name:          {created.client.name}\n")
                out.write(f"redirect_uris: {', '.join(created.client.redirect_uris)}\n")
                out.write(
                    f"rotate_refresh_tokens: {str(created.client.rotate_refresh_tokens).lower()}\n"
                )
                out.write("Note: store client_secret now; it will not be shown again.\n")
            return 0

        if args.client_command == "add-redirect":
            updated = store.add_redirect_uri(args.client_id, args.redirect_uri)
            if args.as_json:
                out.write(json.dumps(_client_to_dict(updated), indent=2) + "\n")
            else:
                out.write(
                    f"Updated {updated.client_id}: redirect_uris="
                    f"{', '.join(updated.redirect_uris)}\n"
                )
            return 0

        if args.client_command == "list":
            clients = store.list_clients(include_revoked=args.include_revoked)
            if args.as_json:
                out.write(json.dumps([_client_to_dict(c) for c in clients], indent=2) + "\n")
            elif not clients:
                out.write("(no clients)\n")
            else:
                for client in clients:
                    status = (
                        "active"
                        if client.is_active
                        else f"revoked({_format_ts(client.revoked_at)})"
                    )
                    rotate = "rotating" if client.rotate_refresh_tokens else "static"
                    out.write(
                        f"{client.client_id}  name={client.name!r}  status={status}  "
                        f"refresh={rotate}  redirects={', '.join(client.redirect_uris)}\n"
                    )
            return 0

        if args.client_command == "revoke":
            revoked = store.revoke_client(args.client_id)
            if not revoked:
                raise CliError(f"Client {args.client_id!r} not found or already revoked")
            if args.as_json:
                out.write(json.dumps({"client_id": args.client_id, "revoked": True}) + "\n")
            else:
                out.write(f"Revoked client {args.client_id}\n")
            return 0

    raise CliError(f"Unknown client subcommand: {args.client_command!r}")


def _handle_pair_command(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float],
    out: TextIO,
) -> int:
    with _open_store_with_privilege_drop(args.db_path, args.service_user, clock) as store:
        code = store.create_pairing_code(ttl_seconds=args.ttl)
    if args.as_json:
        out.write(json.dumps({"pairing_code": code, "ttl_seconds": args.ttl}) + "\n")
    else:
        out.write(f"pairing_code: {code}\n")
        out.write(f"ttl_seconds:  {args.ttl}\n")
    return 0


def _handle_kill_token_command(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float],
    out: TextIO,
) -> int:
    with _open_store_with_privilege_drop(args.db_path, args.service_user, clock) as store:
        if args.kill_command == "issue":
            plaintext, record = store.issue_token(
                token_type=TokenKind.KILL,
                client_id=None,
                ttl_seconds=args.ttl,
                label=args.label,
            )
            payload = {
                **_token_to_dict(record),
                "kill_token": plaintext,
            }
            if args.as_json:
                out.write(json.dumps(payload, indent=2) + "\n")
            else:
                out.write(f"kill_token:  {plaintext}\n")
                out.write(f"hash_prefix: {record.token_hash[:12]}\n")
                out.write(f"label:       {record.label or '(none)'}\n")
                out.write(f"expires_at:  {_format_ts(record.expires_at)}\n")
                out.write("Note: store kill_token now; it will not be shown again.\n")
            return 0

        if args.kill_command == "list":
            tokens = store.list_tokens(
                token_type=TokenKind.KILL,
                include_revoked=args.include_revoked,
            )
            if args.as_json:
                out.write(json.dumps([_token_to_dict(t) for t in tokens], indent=2) + "\n")
            elif not tokens:
                out.write("(no kill tokens)\n")
            else:
                for token in tokens:
                    status = (
                        "active"
                        if token.revoked_at is None
                        else f"revoked({_format_ts(token.revoked_at)})"
                    )
                    out.write(
                        f"{token.token_hash[:12]}  status={status}  "
                        f"label={token.label!r}  created={_format_ts(token.created_at)}  "
                        f"expires={_format_ts(token.expires_at)}\n"
                    )
            return 0

        if args.kill_command == "revoke":
            if bool(args.revoke_all) == (args.hash_prefix is not None):
                raise CliError("Specify either a <hash_prefix> or --all (not both)")
            if args.revoke_all:
                count = store.revoke_all_tokens(token_type=TokenKind.KILL)
                if args.as_json:
                    out.write(json.dumps({"revoked_count": count}) + "\n")
                else:
                    out.write(f"Revoked {count} active kill token(s).\n")
                return 0
            full_hash = store.revoke_token_by_prefix(args.hash_prefix, token_type=TokenKind.KILL)
            if args.as_json:
                out.write(json.dumps({"token_hash": full_hash, "revoked": True}) + "\n")
            else:
                out.write(f"Revoked kill token {full_hash[:12]} ({full_hash})\n")
            return 0

    raise CliError(f"Unknown kill-token subcommand: {args.kill_command!r}")


def _handle_setup_command(
    args: argparse.Namespace,
    *,
    clock: Callable[[], float],
    out: TextIO,
) -> int:
    if args.setup_command == "client":
        origin = _resolve_public_origin(args.public_origin, args.env_file)
        if args.ttl <= 0:
            raise CliError("--ttl must be a positive integer")
        with _open_store_with_privilege_drop(args.db_path, args.service_user, clock) as store:
            created = store.create_client(
                args.name,
                args.redirect_uris,
                client_id=args.client_id,
                rotate_refresh_tokens=args.rotate_refresh_tokens,
            )
            pairing_code = store.create_pairing_code(ttl_seconds=args.ttl)

        mcp_server_url = f"{origin}/mcp"
        payload = {
            "public_origin": origin,
            "mcp_server_url": mcp_server_url,
            **_client_to_dict(created.client),
            "client_secret": created.client_secret,
            "pairing_code": pairing_code,
            "pairing_ttl_seconds": args.ttl,
        }
        if args.as_json:
            out.write(json.dumps(payload, indent=2) + "\n")
        else:
            out.write(f"MCP Client Setup ({created.client.name})\n")
            out.write(f"MCP Server URL: {mcp_server_url}\n")
            out.write(f"Client ID:      {created.client.client_id}\n")
            out.write(f"Client Secret:  {created.client_secret}\n")
            out.write(f"Pairing Code:   {pairing_code} (valid for {args.ttl}s)\n")
            out.write(f"Redirect URIs:  {', '.join(created.client.redirect_uris)}\n")
            out.write("Note: store Client Secret now; it will not be shown again.\n")
        return 0

    if args.setup_command == "widget":
        origin = _resolve_public_origin(args.public_origin, args.env_file)
        if args.ttl is not None and args.ttl <= 0:
            raise CliError("--ttl must be a positive integer")
        with _open_store_with_privilege_drop(args.db_path, args.service_user, clock) as store:
            plaintext, record = store.issue_token(
                token_type=TokenKind.KILL,
                client_id=None,
                ttl_seconds=args.ttl,
                label=args.label,
            )

        payload = {
            "origin": origin,
            "status_url": f"{origin}/status",
            "shutdown_url": f"{origin}/shutdown",
            **_token_to_dict(record),
            "kill_token": plaintext,
        }
        if args.as_json:
            out.write(json.dumps(payload, indent=2) + "\n")
        else:
            out.write("Brave Widget Setup\n")
            out.write(f"Origin:      {origin}\n")
            out.write(f"Kill Token:  {plaintext}\n")
            out.write(f"Hash Prefix: {record.token_hash[:12]}\n")
            out.write(f"Label:       {record.label or '(none)'}\n")
            out.write(f"Expires At:  {_format_ts(record.expires_at)}\n")
            out.write("Note: store Kill Token now; it will not be shown again.\n")
        return 0

    raise CliError(f"Unknown setup subcommand: {args.setup_command!r}")


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    systemctl: SystemctlRunner | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    clock: Callable[[], float] | None = None,
    proc_root_resolver: ProcRootResolver | None = None,
) -> int:
    """Parse arguments and execute an apex-eyes CLI command."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    runner = SubprocessSystemctl() if systemctl is None else systemctl
    clock_fn = time.time if clock is None else clock
    proc_resolver = _default_proc_root if proc_root_resolver is None else proc_root_resolver

    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        if args.command == "on":
            return cmd_on(
                args.slugs,
                no_funnel=args.no_funnel,
                dev_root=args.dev_root,
                dropin_path=args.dropin_path,
                systemctl=runner,
                out=out,
                proc_root_resolver=proc_resolver,
            )
        if args.command == "drop":
            return cmd_drop(
                args.slug,
                dev_root=args.dev_root,
                dropin_path=args.dropin_path,
                systemctl=runner,
                out=out,
                proc_root_resolver=proc_resolver,
            )
        if args.command == "off":
            return cmd_off(
                dropin_path=args.dropin_path,
                systemctl=runner,
                out=out,
            )
        if args.command == "status":
            return cmd_status(
                dropin_path=args.dropin_path,
                systemctl=runner,
                as_json=args.as_json,
                out=out,
            )
        if args.command == "client":
            return _handle_client_command(args, clock=clock_fn, out=out)
        if args.command == "pair":
            return _handle_pair_command(args, clock=clock_fn, out=out)
        if args.command == "kill-token":
            return _handle_kill_token_command(args, clock=clock_fn, out=out)
        if args.command == "setup":
            return _handle_setup_command(args, clock=clock_fn, out=out)
        raise CliError(f"Unknown command: {args.command!r}")
    except (CliError, ValueError, sqlite3.Error) as exc:
        err.write(f"apex-eyes: error: {exc}\n")
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Console script entrypoint for `/usr/local/sbin/apex-eyes`."""
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
