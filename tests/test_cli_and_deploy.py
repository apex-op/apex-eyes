"""Deterministic offline tests for admin CLI, mount resolution, OAuth helpers, and deploy assets."""

from __future__ import annotations

import io
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from apex_eyes.cli import (
    FUNNEL_UNIT,
    SERVICE_UNIT,
    CliError,
    CommandResult,
    RepoMountSpec,
    _drop_privileges_for_db,
    parse_mounts_dropin,
    remove_dropin,
    render_mounts_dropin,
    resolve_host_repo_mount,
    run_cli,
    write_dropin_atomic,
)
from apex_eyes.config import Settings
from apex_eyes.storage import OAuthStore, TokenKind
from apex_eyes.workspace import MountedRepo, resolve_git_context

REPO_ROOT = Path(__file__).resolve().parent.parent


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSystemctl:
    """In-memory SystemctlRunner recording invocations and modeling unit state."""

    def __init__(
        self,
        *,
        service_active: bool = False,
        funnel_active: bool = False,
        stop_rc: int = 0,
        stop_funnel_rc: int | None = None,
        stop_service_rc: int | None = None,
        main_pid: str = "4242",
        main_pid_rc: int = 0,
        restart_rc: int = 0,
        start_funnel_rc: int = 0,
        daemon_reload_rc: int = 0,
    ) -> None:
        self.calls: list[list[str]] = []
        self.service_active = service_active
        self.funnel_active = funnel_active
        self.stop_rc = stop_rc
        self.stop_funnel_rc = stop_funnel_rc
        self.stop_service_rc = stop_service_rc
        self.main_pid = main_pid
        self.main_pid_rc = main_pid_rc
        self.restart_rc = restart_rc
        self.start_funnel_rc = start_funnel_rc
        self.daemon_reload_rc = daemon_reload_rc

    def run(self, args: Sequence[str]) -> CommandResult:
        cmd = list(args)
        self.calls.append(cmd)
        if not cmd:
            return CommandResult(returncode=1, stderr="empty command")

        verb = cmd[0]
        if verb == "daemon-reload":
            if self.daemon_reload_rc != 0:
                return CommandResult(returncode=self.daemon_reload_rc, stderr="daemon-reload fail")
            return CommandResult(returncode=0)
        if verb == "restart" and len(cmd) == 2:
            if cmd[1] == SERVICE_UNIT:
                if self.restart_rc != 0:
                    return CommandResult(returncode=self.restart_rc, stderr="restart failed")
                self.service_active = True
                # Mirror BindsTo=apex-eyes.service stopping Funnel on service restart.
                self.funnel_active = False
            elif cmd[1] == FUNNEL_UNIT:
                self.funnel_active = True
            return CommandResult(returncode=0)
        if verb == "start" and len(cmd) == 2:
            if cmd[1] == SERVICE_UNIT:
                self.service_active = True
            elif cmd[1] == FUNNEL_UNIT:
                if self.start_funnel_rc != 0:
                    return CommandResult(
                        returncode=self.start_funnel_rc, stderr="funnel start failed"
                    )
                self.funnel_active = True
            return CommandResult(returncode=0)
        if verb == "stop" and len(cmd) == 2:
            if cmd[1] == SERVICE_UNIT:
                rc = self.stop_rc if self.stop_service_rc is None else self.stop_service_rc
                if rc == 0:
                    self.service_active = False
                    self.funnel_active = False
                return CommandResult(
                    returncode=rc,
                    stderr="stop service failed" if rc not in {0, 5} else "",
                )
            if cmd[1] == FUNNEL_UNIT:
                rc = self.stop_rc if self.stop_funnel_rc is None else self.stop_funnel_rc
                if rc == 0:
                    self.funnel_active = False
                return CommandResult(
                    returncode=rc,
                    stderr="stop funnel failed" if rc not in {0, 5} else "",
                )
            return CommandResult(returncode=self.stop_rc)
        if verb == "is-active" and len(cmd) == 2:
            active = (
                self.service_active
                if cmd[1] == SERVICE_UNIT
                else self.funnel_active
                if cmd[1] == FUNNEL_UNIT
                else False
            )
            return CommandResult(
                returncode=0 if active else 3,
                stdout="active\n" if active else "inactive\n",
            )
        if verb == "show" and cmd == ["show", "--property=MainPID", "--value", SERVICE_UNIT]:
            if self.main_pid_rc != 0:
                return CommandResult(returncode=self.main_pid_rc, stderr="show MainPID failed")
            return CommandResult(returncode=0, stdout=f"{self.main_pid}\n")
        if verb == "show" and len(cmd) == 3:
            unit = cmd[2]
            active = (
                self.service_active
                if unit == SERVICE_UNIT
                else self.funnel_active
                if unit == FUNNEL_UNIT
                else False
            )
            state = "active" if active else "inactive"
            sub = "running" if active else "dead"
            ts = "Mon 2026-12-28 04:00:00 UTC" if active else ""
            return CommandResult(
                returncode=0,
                stdout=(
                    f"ActiveState={state}\n"
                    f"SubState={sub}\n"
                    f"ActiveEnterTimestamp={ts}\n"
                    "RuntimeMaxUSec=2h\n"
                ),
            )
        return CommandResult(returncode=1, stderr=f"unexpected command: {cmd}")


def _git_env() -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }


def _run_git(cwd: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["/usr/bin/git", *args],
        cwd=str(cwd),
        env=_git_env(),
        check=True,
        capture_output=True,
        text=True,
    )


# ---------------------------------------------------------------------------
# 1. OAuthStore CLI helper methods
# ---------------------------------------------------------------------------


def test_storage_add_redirect_uri_and_token_helpers(tmp_path: Path) -> None:
    clock = FakeClock()
    with OAuthStore(tmp_path / "oauth.sqlite3", clock=clock) as store:
        created = store.create_client("Gemini", ["https://client.example/cb1"])
        cid = created.client.client_id

        # Add a new redirect_uri and verify idempotency.
        updated = store.add_redirect_uri(cid, "https://client.example/cb2")
        assert updated.redirect_uris == (
            "https://client.example/cb1",
            "https://client.example/cb2",
        )
        updated_again = store.add_redirect_uri(cid, "https://client.example/cb2")
        assert updated_again.redirect_uris == updated.redirect_uris
        assert store.is_redirect_uri_allowed(cid, "https://client.example/cb2") is True

        # Reject invalid URI, missing client, and revoked client.
        with pytest.raises(ValueError, match="http or https"):
            store.add_redirect_uri(cid, "javascript:alert(1)")
        with pytest.raises(ValueError, match="not found"):
            store.add_redirect_uri("missing-client", "https://client.example/cb3")

        # Token listing and prefix/all revocation.
        _, access_rec = store.issue_token(
            token_type=TokenKind.ACCESS, client_id=cid, ttl_seconds=60
        )
        clock.advance(1.0)
        _, kill_rec1 = store.issue_token(token_type=TokenKind.KILL, label="badge-1")
        clock.advance(1.0)
        _, kill_rec2 = store.issue_token(token_type=TokenKind.KILL, label="badge-2")

        kills = store.list_tokens(token_type=TokenKind.KILL)
        assert [t.token_hash for t in kills] == [kill_rec1.token_hash, kill_rec2.token_hash]
        assert len(store.list_tokens()) == 3

        # Reject malformed/too-short/uppercase prefix and non-existent prefix.
        with pytest.raises(ValueError, match="8 to 64"):
            store.revoke_token_by_prefix(kill_rec1.token_hash[:7], token_type=TokenKind.KILL)
        with pytest.raises(ValueError, match="8 to 64"):
            store.revoke_token_by_prefix("ABCDEF01", token_type=TokenKind.KILL)
        with pytest.raises(ValueError, match="No active token"):
            store.revoke_token_by_prefix("00000000", token_type=TokenKind.KILL)
        # Access token hash prefix must not match when filtering to TokenKind.KILL.
        with pytest.raises(ValueError, match="No active token"):
            store.revoke_token_by_prefix(access_rec.token_hash[:12], token_type=TokenKind.KILL)

        # Prefix revocation succeeds and hides from active list unless include_revoked=True.
        revoked_hash = store.revoke_token_by_prefix(
            kill_rec1.token_hash[:10], token_type=TokenKind.KILL
        )
        assert revoked_hash == kill_rec1.token_hash
        assert [t.token_hash for t in store.list_tokens(token_type=TokenKind.KILL)] == [
            kill_rec2.token_hash
        ]
        all_kills = store.list_tokens(token_type=TokenKind.KILL, include_revoked=True)
        assert len(all_kills) == 2
        assert all_kills[0].revoked_at is not None

        # Ambiguous prefix test: insert two active kill tokens sharing an 8-char prefix.
        with store._transaction() as conn:
            conn.execute(
                """
                INSERT INTO tokens (
                    token_hash, token_type, client_id, label, created_at, expires_at, revoked_at
                ) VALUES (?, 'kill', NULL, 'dup1', ?, NULL, NULL),
                         (?, 'kill', NULL, 'dup2', ?, NULL, NULL)
                """,
                ("abcdef01" + "1" * 56, clock(), "abcdef01" + "2" * 56, clock()),
            )
        with pytest.raises(ValueError, match="ambiguous"):
            store.revoke_token_by_prefix("abcdef01", token_type=TokenKind.KILL)

        # revoke_all_tokens(KILL) revokes all remaining active kill tokens without touching access.
        revoked_count = store.revoke_all_tokens(token_type=TokenKind.KILL)
        assert revoked_count == 3  # kill_rec2 + 2 synthetic ambiguous tokens
        assert store.list_tokens(token_type=TokenKind.KILL) == []
        assert len(store.list_tokens(token_type=TokenKind.ACCESS)) == 1

        # Revoked client cannot accept new redirect URIs.
        assert store.revoke_client(cid) is True
        with pytest.raises(ValueError, match="revoked"):
            store.add_redirect_uri(cid, "https://client.example/cb3")


# ---------------------------------------------------------------------------
# 2. Host repo & linked worktree mount resolution
# ---------------------------------------------------------------------------


def test_resolve_host_repo_mount_normal_symlink_and_invalid_slugs(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # Non-git directory and regular .git directory both produce repo-only mount with inode IDs.
    plain = dev_root / "plain-repo"
    plain.mkdir()
    plain_st = os.lstat(plain)
    assert resolve_host_repo_mount(dev_root, "plain-repo") == RepoMountSpec(
        slug="plain-repo",
        host_repo=plain.resolve(),
        host_git_dir=None,
        host_repo_id=(plain_st.st_dev, plain_st.st_ino),
        host_git_dir_id=None,
    )

    normal_git = dev_root / "normal-git"
    (normal_git / ".git").mkdir(parents=True)
    normal_st = os.lstat(normal_git)
    assert resolve_host_repo_mount(dev_root, "normal-git") == RepoMountSpec(
        slug="normal-git",
        host_repo=normal_git.resolve(),
        host_git_dir=None,
        host_repo_id=(normal_st.st_dev, normal_st.st_ino),
        host_git_dir_id=None,
    )

    # Reject invalid slugs, missing repos, non-directories, symlinked repos, symlinked .git.
    for bad_slug in ("", ".", "..", "../etc", "a/b", "bad slug", "a:b"):
        with pytest.raises(CliError):
            resolve_host_repo_mount(dev_root, bad_slug)

    with pytest.raises(CliError, match="does not exist"):
        resolve_host_repo_mount(dev_root, "missing")

    not_a_dir = dev_root / "file-not-dir"
    not_a_dir.write_text("hi", encoding="utf-8")
    with pytest.raises(CliError, match="not a directory"):
        resolve_host_repo_mount(dev_root, "file-not-dir")

    sym_repo = dev_root / "sym-repo"
    sym_repo.symlink_to(outside)
    with pytest.raises(CliError, match="Refusing symlink"):
        resolve_host_repo_mount(dev_root, "sym-repo")

    sym_git_repo = dev_root / "sym-git"
    sym_git_repo.mkdir()
    (sym_git_repo / ".git").symlink_to(normal_git / ".git")
    with pytest.raises(CliError, match="symlinked .git"):
        resolve_host_repo_mount(dev_root, "sym-git")


def test_resolve_host_repo_mount_linked_worktree_direct_gitdir_and_escapes(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()

    # Create a real git repo and a linked worktree inside dev_root.
    main_repo = dev_root / "main-repo"
    main_repo.mkdir()
    _run_git(main_repo, "init", "-b", "main")
    (main_repo / "hello.txt").write_text("hello\n", encoding="utf-8")
    _run_git(main_repo, "add", "hello.txt")
    _run_git(main_repo, "commit", "-m", "init")

    wt_repo = dev_root / "wt-feature"
    _run_git(main_repo, "worktree", "add", "-b", "feat/test", str(wt_repo))

    spec = resolve_host_repo_mount(dev_root, "wt-feature")
    wt_st = os.lstat(wt_repo)
    main_git_st = os.lstat(main_repo / ".git")
    assert spec.slug == "wt-feature"
    assert spec.host_repo == wt_repo.resolve()
    assert spec.host_git_dir == (main_repo / ".git").resolve()
    assert spec.host_repo_id == (wt_st.st_dev, wt_st.st_ino)
    assert spec.host_git_dir_id == (main_git_st.st_dev, main_git_st.st_ino)

    # Verify compatibility with workspace.resolve_git_context (Case 1).
    ws_root = tmp_path / "workspace"
    ws_git_root = tmp_path / "workspace-git"
    ws_root.mkdir()
    ws_git_root.mkdir()
    # Mirror the systemd bind mounts by copying real dirs into a simulated workspace.
    shutil.copytree(spec.host_repo, ws_root / spec.slug)
    assert spec.host_git_dir is not None
    shutil.copytree(spec.host_git_dir, ws_git_root / spec.slug)
    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws_root,
        workspace_git_root=ws_git_root,
    )
    git_ctx = resolve_git_context(settings, MountedRepo(slug=spec.slug, root=ws_root / spec.slug))
    assert git_ctx is not None
    assert git_ctx.git_dir == ws_git_root / "wt-feature" / "worktrees" / "wt-feature"
    assert git_ctx.work_tree == ws_root / "wt-feature"

    # Case 2: direct gitdir (non-worktrees parent, e.g., bare/detached gitdir inside dev_root).
    bare_git = dev_root / "bare.git"
    bare_git.mkdir()
    (bare_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    direct_repo = dev_root / "direct-repo"
    direct_repo.mkdir()
    (direct_repo / ".git").write_text("gitdir: ../bare.git\n", encoding="utf-8")
    direct_spec = resolve_host_repo_mount(dev_root, "direct-repo")
    direct_st = os.lstat(direct_repo)
    bare_st = os.lstat(bare_git)
    assert direct_spec.host_git_dir == bare_git.resolve()
    assert direct_spec.host_repo_id == (direct_st.st_dev, direct_st.st_ino)
    assert direct_spec.host_git_dir_id == (bare_st.st_dev, bare_st.st_ino)

    # Security escapes:
    # 1. gitdir escaping outside dev_root.
    outside_git = tmp_path / "outside.git"
    outside_git.mkdir()
    (outside_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    escape_repo = dev_root / "escape-repo"
    escape_repo.mkdir()
    (escape_repo / ".git").write_text(f"gitdir: {outside_git}\n", encoding="utf-8")
    with pytest.raises(CliError, match="escapes allowed dev root"):
        resolve_host_repo_mount(dev_root, "escape-repo")

    # 2. Sneaky worktrees directly under dev_root/worktrees/x must NOT mount dev_root itself!
    sneaky_wt_meta = dev_root / "worktrees" / "sneaky"
    sneaky_wt_meta.mkdir(parents=True)
    (sneaky_wt_meta / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (dev_root / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    sneaky_repo = dev_root / "sneaky-repo"
    sneaky_repo.mkdir()
    (sneaky_repo / ".git").write_text("gitdir: ../worktrees/sneaky\n", encoding="utf-8")
    with pytest.raises(CliError, match="strictly inside dev root"):
        resolve_host_repo_mount(dev_root, "sneaky-repo")

    # 3. Missing HEAD file or symlinked HEAD file rejected.
    no_head_git = dev_root / "nohead.git"
    no_head_git.mkdir()
    no_head_repo = dev_root / "nohead-repo"
    no_head_repo.mkdir()
    (no_head_repo / ".git").write_text("gitdir: ../nohead.git\n", encoding="utf-8")
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "nohead-repo")

    (no_head_git / "HEAD").symlink_to(bare_git / "HEAD")
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "nohead-repo")

    # 4. Forbidden character (colon / whitespace) in gitdir path rejected.
    bad_colon_dir = dev_root / "bad:colon.git"
    bad_colon_dir.mkdir()
    (bad_colon_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    bad_colon_repo = dev_root / "bad-colon-repo"
    bad_colon_repo.mkdir()
    (bad_colon_repo / ".git").write_text("gitdir: ../bad:colon.git\n", encoding="utf-8")
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        resolve_host_repo_mount(dev_root, "bad-colon-repo")


# ---------------------------------------------------------------------------
# 3. Drop-in rendering, parsing, atomic write, and removal
# ---------------------------------------------------------------------------


def test_mounts_dropin_roundtrip_atomic_write_and_remove(tmp_path: Path) -> None:
    mounts = [
        RepoMountSpec(
            slug="zeta",
            host_repo=Path("/home/apexdev/dev/zeta"),
            host_git_dir=Path("/home/apexdev/dev/main/.git"),
        ),
        RepoMountSpec(slug="alpha", host_repo=Path("/home/apexdev/dev/alpha")),
    ]
    rendered = render_mounts_dropin(mounts)
    assert "[Service]\n" in rendered
    lines = [ln for ln in rendered.splitlines() if ln.startswith("BindReadOnlyPaths=")]
    assert lines == [
        "BindReadOnlyPaths=/home/apexdev/dev/alpha:/workspace/alpha:norbind",
        "BindReadOnlyPaths=/home/apexdev/dev/zeta:/workspace/zeta:norbind",
        "BindReadOnlyPaths=/home/apexdev/dev/main/.git:/workspace-git/zeta:norbind",
    ]

    parsed = parse_mounts_dropin(rendered)
    assert parsed == [
        RepoMountSpec(slug="alpha", host_repo=Path("/home/apexdev/dev/alpha")),
        RepoMountSpec(
            slug="zeta",
            host_repo=Path("/home/apexdev/dev/zeta"),
            host_git_dir=Path("/home/apexdev/dev/main/.git"),
        ),
    ]

    dropin_path = tmp_path / "apex-eyes.service.d" / "mounts.conf"
    write_dropin_atomic(dropin_path, rendered)
    assert dropin_path.exists()
    mode = stat.S_IMODE(os.stat(dropin_path).st_mode)
    assert mode == 0o644

    remove_dropin(dropin_path)
    assert not dropin_path.exists()
    assert not dropin_path.parent.exists()

    with pytest.raises(CliError, match="Orphaned git mount"):
        parse_mounts_dropin(
            "[Service]\nBindReadOnlyPaths=/home/apexdev/dev/m/.git:/workspace-git/orphan:norbind\n"
        )


# ---------------------------------------------------------------------------
# 4. Lifecycle CLI subcommands (on / drop / off / status)
# ---------------------------------------------------------------------------


def test_cli_lifecycle_on_drop_off_status(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    (dev_root / "alpha").mkdir()
    (dev_root / "beta").mkdir()
    proc_root = tmp_path / "proc_root"
    proc_root.mkdir()
    # Parent-level symlink exposes real (st_dev, st_ino) for leaf directories under lstat.
    (proc_root / "workspace").symlink_to(dev_root)
    dropin_path = tmp_path / "run" / "apex-eyes.service.d" / "mounts.conf"
    db_path = tmp_path / "oauth.sqlite3"
    fake_ctl = FakeSystemctl()

    def invoke(*argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            [
                "--dev-root",
                str(dev_root),
                "--dropin-path",
                str(dropin_path),
                "--db-path",
                str(db_path),
                "--service-user",
                "",
                *argv,
            ],
            systemctl=fake_ctl,
            stdout=out,
            stderr=err,
            proc_root_resolver=lambda _pid: proc_root,
        )
        return rc, out.getvalue(), err.getvalue()

    # 1. `on beta alpha alpha` deduplicates, sorts, verifies mounts, starts daemon + Funnel.
    rc, out, err = invoke("on", "beta", "alpha", "alpha")
    assert rc == 0, err
    assert "alpha, beta" in out
    assert "funnel=active" in out
    assert fake_ctl.calls == [
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["show", "--property=MainPID", "--value", SERVICE_UNIT],
        ["start", FUNNEL_UNIT],
    ]
    assert fake_ctl.service_active is True
    assert fake_ctl.funnel_active is True

    # 2. `status --json` reports active units, active mounts, and empty stale_mounts.
    fake_ctl.calls.clear()
    rc, out, err = invoke("status", "--json")
    assert rc == 0, err
    status_data = json.loads(out)
    assert status_data["service"]["active_state"] == "active"
    assert status_data["funnel"]["active_state"] == "active"
    assert [m["slug"] for m in status_data["mounts"]] == ["alpha", "beta"]
    assert status_data["stale_mounts"] == []

    # 3. `drop beta` while Funnel is active re-verifies mounts and re-starts Funnel.
    fake_ctl.calls.clear()
    rc, out, err = invoke("drop", "beta")
    assert rc == 0, err
    assert fake_ctl.calls == [
        ["is-active", SERVICE_UNIT],
        ["is-active", FUNNEL_UNIT],
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["show", "--property=MainPID", "--value", SERVICE_UNIT],
        ["start", FUNNEL_UNIT],
    ]
    assert [m.slug for m in parse_mounts_dropin(dropin_path.read_text(encoding="utf-8"))] == [
        "alpha"
    ]

    # 4. `on alpha beta --no-funnel` starts daemon, verifies mounts, and stops Funnel.
    fake_ctl.calls.clear()
    rc, out, err = invoke("on", "alpha", "beta", "--no-funnel")
    assert rc == 0, err
    assert "loopback only" in out
    assert fake_ctl.calls == [
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["show", "--property=MainPID", "--value", SERVICE_UNIT],
        ["stop", FUNNEL_UNIT],
    ]
    assert fake_ctl.service_active is True
    assert fake_ctl.funnel_active is False

    # 5. `drop beta` while Funnel is inactive does NOT start Funnel.
    fake_ctl.calls.clear()
    rc, out, err = invoke("drop", "beta")
    assert rc == 0, err
    assert fake_ctl.calls == [
        ["is-active", SERVICE_UNIT],
        ["is-active", FUNNEL_UNIT],
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["show", "--property=MainPID", "--value", SERVICE_UNIT],
    ]
    assert fake_ctl.funnel_active is False

    # 6. `drop missing` returns error without mutating mounts.
    rc, _, err = invoke("drop", "missing")
    assert rc == 1
    assert "not currently mounted" in err

    # 7. `drop alpha` (last remaining repo) performs full `off`.
    fake_ctl.calls.clear()
    rc, out, err = invoke("drop", "alpha")
    assert rc == 0, err
    assert fake_ctl.calls == [
        ["is-active", SERVICE_UNIT],
        ["stop", FUNNEL_UNIT],
        ["stop", SERVICE_UNIT],
        ["daemon-reload"],
    ]
    assert not dropin_path.exists()
    assert not dropin_path.parent.exists()

    # 8. `off` tolerates systemd exit code 5 (unit not loaded) cleanly.
    fake_ctl_not_loaded = FakeSystemctl(stop_rc=5)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "off"],
        systemctl=fake_ctl_not_loaded,
        stdout=out_buf,
        stderr=err_buf,
    )
    assert rc == 0, err_buf.getvalue()


# ---------------------------------------------------------------------------
# 5. OAuth DB CLI subcommands (client / pair / kill-token) & privilege drop
# ---------------------------------------------------------------------------


def test_cli_oauth_db_subcommands(tmp_path: Path) -> None:
    db_path = tmp_path / "oauth.sqlite3"
    clock = FakeClock()

    def invoke(*argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            ["--db-path", str(db_path), "--service-user", "", *argv],
            stdout=out,
            stderr=err,
            clock=clock,
        )
        return rc, out.getvalue(), err.getvalue()

    # client add
    rc, out, err = invoke(
        "client",
        "add",
        "Gemini",
        "--redirect-uri",
        "https://client.example/cb1",
        "--rotate-refresh-tokens",
        "--json",
    )
    assert rc == 0, err
    added = json.loads(out)
    cid = added["client_id"]
    assert added["client_secret"].startswith("ae_sec_")
    assert added["rotate_refresh_tokens"] is True
    assert "secret_hash" not in added

    # client add-redirect
    rc, out, err = invoke("client", "add-redirect", cid, "https://client.example/cb2", "--json")
    assert rc == 0, err
    updated = json.loads(out)
    assert updated["redirect_uris"] == [
        "https://client.example/cb1",
        "https://client.example/cb2",
    ]

    # client list (JSON and text) must NEVER expose secret_hash or plaintext secret.
    rc, out, err = invoke("client", "list", "--json")
    assert rc == 0, err
    listed = json.loads(out)
    assert len(listed) == 1
    assert "secret_hash" not in listed[0]
    assert added["client_secret"] not in out

    rc, text_out, err = invoke("client", "list")
    assert rc == 0, err
    assert cid in text_out
    assert "scrypt$" not in text_out
    assert added["client_secret"] not in text_out

    # pair
    rc, out, err = invoke("pair", "--ttl", "180", "--json")
    assert rc == 0, err
    pair_data = json.loads(out)
    assert pair_data["ttl_seconds"] == 180
    assert pair_data["pairing_code"].startswith("ae_pair_")
    with OAuthStore(db_path, clock=clock) as store:
        assert store.consume_pairing_code(pair_data["pairing_code"]).status == "ok"

    # kill-token issue / list / revoke prefix / revoke --all
    rc, out, err = invoke("kill-token", "issue", "--label", "badge-a", "--json")
    assert rc == 0, err
    k1 = json.loads(out)
    assert k1["kill_token"].startswith("ae_kill_")

    rc, out, err = invoke("kill-token", "issue", "--label", "badge-b", "--ttl", "3600", "--json")
    assert rc == 0, err
    k2 = json.loads(out)

    rc, out, err = invoke("kill-token", "list", "--json")
    assert rc == 0, err
    klist = json.loads(out)
    assert len(klist) == 2
    assert k1["kill_token"] not in out
    assert k2["kill_token"] not in out

    # Invalid revoke invocations (neither / both).
    assert invoke("kill-token", "revoke")[0] == 1
    assert invoke("kill-token", "revoke", k1["token_hash"][:10], "--all")[0] == 1

    # Revoke k1 by prefix.
    rc, out, err = invoke("kill-token", "revoke", k1["token_hash"][:10], "--json")
    assert rc == 0, err
    assert json.loads(out)["token_hash"] == k1["token_hash"]

    # Revoke remaining via --all.
    rc, out, err = invoke("kill-token", "revoke", "--all", "--json")
    assert rc == 0, err
    assert json.loads(out)["revoked_count"] == 1

    # client revoke
    rc, out, err = invoke("client", "revoke", cid, "--json")
    assert rc == 0, err
    assert json.loads(out) == {"client_id": cid, "revoked": True}
    # Revoking again fails loudly.
    assert invoke("client", "revoke", cid)[0] == 1


def test_drop_privileges_for_db_behavior(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, Any]] = []

    # Unprivileged caller -> no-op.
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "setgroups", lambda g: events.append(("setgroups", g)))
    monkeypatch.setattr(os, "setgid", lambda g: events.append(("setgid", g)))
    monkeypatch.setattr(os, "setuid", lambda u: events.append(("setuid", u)))
    monkeypatch.setattr(os, "umask", lambda m: events.append(("umask", m)))
    _drop_privileges_for_db("apexeyes")
    assert events == []

    # Root caller -> drops groups, gid, uid, sets 0077 umask in strict order.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    fake_pw = pwd.struct_passwd(
        ("apexeyes", "x", 991, 992, "", "/var/lib/apex-eyes", "/sbin/nologin")
    )

    def fake_getpwnam(name: str) -> pwd.struct_passwd:
        if name == "apexeyes":
            return fake_pw
        raise KeyError(name)

    monkeypatch.setattr(pwd, "getpwnam", fake_getpwnam)
    _drop_privileges_for_db("apexeyes")
    assert events == [
        ("setgroups", []),
        ("setgid", 992),
        ("setuid", 991),
        ("umask", 0o077),
    ]

    # Unknown user as root -> raises CliError loudly.
    with pytest.raises(CliError, match="does not exist"):
        _drop_privileges_for_db("nonexistent-user")


# ---------------------------------------------------------------------------
# 6. Deploy templates, scripts, and apex-air wrapper static invariants
# ---------------------------------------------------------------------------


def test_systemd_unit_templates_hardening_invariants() -> None:
    service_text = (REPO_ROOT / "deploy/systemd/apex-eyes.service").read_text(encoding="utf-8")
    funnel_text = (REPO_ROOT / "deploy/systemd/apex-eyes-funnel.service").read_text(
        encoding="utf-8"
    )
    env_example = (REPO_ROOT / "deploy/apex-eyes.env.example").read_text(encoding="utf-8")

    # Neither unit may have an [Install] section (cannot be enabled at boot).
    for unit_text in (service_text, funnel_text):
        non_comment_lines = [
            line.strip()
            for line in unit_text.splitlines()
            if line.strip() and not line.strip().startswith(("#", ";"))
        ]
        assert "[Install]" not in non_comment_lines

    for directive in (
        "Type=notify",
        "NotifyAccess=main",
        "TimeoutStartSec=30",
        "User=apexeyes",
        "Group=apexeyes",
        "SupplementaryGroups=apexdev",
        "EnvironmentFile=/etc/apex-eyes/apex-eyes.env",
        "WorkingDirectory=/opt/apex-eyes",
        "ExecStart=/opt/apex-eyes/.venv/bin/python -I -m apex_eyes",
        "Restart=no",
        "RuntimeMaxSec=7200",
        "MemoryMax=512M",
        "CPUQuota=50%",
        "StateDirectory=apex-eyes",
        "StateDirectoryMode=0700",
        "TemporaryFileSystem=/workspace:mode=0755,size=1m /workspace-git:mode=0755,size=1m",
        "ProtectHome=tmpfs",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "IPAddressDeny=any",
        "IPAddressAllow=localhost",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "LockPersonality=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "UMask=0077",
    ):
        assert directive in service_text, f"Missing directive in apex-eyes.service: {directive}"
    assert "Type=simple" not in service_text
    assert "EnvironmentFile=-/etc/apex-eyes/apex-eyes.env" not in service_text

    for directive in (
        "BindsTo=apex-eyes.service",
        "After=apex-eyes.service tailscaled.service",
        "Requires=tailscaled.service",
        "Type=exec",
        "ExecStart=/usr/bin/tailscale funnel --https=443 8788",
        "ExecStopPost=-/usr/bin/tailscale funnel --https=443 off",
        "Restart=no",
        "RuntimeMaxSec=7200",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectHome=yes",
        "ProtectSystem=full",
    ):
        assert directive in funnel_text, (
            f"Missing directive in apex-eyes-funnel.service: {directive}"
        )
    assert "Type=simple" not in funnel_text
    assert "--bg" not in funnel_text

    assert "APEX_EYES_PUBLIC_ORIGIN=https://<APEX_MINI_TS_FQDN>" in env_example
    assert "APEX_EYES_HOST=127.0.0.1" in env_example


def test_deploy_scripts_syntax_permissions_and_invariants() -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"
    uninstall_sh = REPO_ROOT / "deploy/uninstall.sh"
    zsh_wrapper = REPO_ROOT / "deploy/apex-air/apex-eyes.zsh"

    for script in (install_sh, uninstall_sh):
        assert os.access(script, os.X_OK), f"{script} must be executable"
        res = subprocess.run(  # noqa: S603
            ["/usr/bin/bash", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"bash -n failed for {script}: {res.stderr}"

    install_text = install_sh.read_text(encoding="utf-8")
    uninstall_text = uninstall_sh.read_text(encoding="utf-8")
    zsh_text = zsh_wrapper.read_text(encoding="utf-8")

    # Root-only enforcement and zero Core Bus / /home/apexdev privilege weakening.
    for text in (install_text, uninstall_text):
        assert '"$EUID" -ne 0' in text
        assert "--operator" not in text
        assert ".tmux.conf" not in text
        assert "apex-tty" not in text
        assert "apex-mux" not in text
        assert "apex-probe" not in text
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                assert "/home/apexdev" not in stripped

    assert "UV_PYTHON_DOWNLOADS=never" in install_text
    assert "--no-editable" in install_text
    assert "/usr/bin/python3" in install_text
    assert "/usr/local/sbin/apex-eyes" in install_text
    assert "/opt/apex-eyes/.venv/bin/python -I -m apex_eyes.cli" in install_text
    assert "validate_uv_bin" in install_text
    assert "validate_public_origin_arg" in install_text
    assert "stage_source_tree" in install_text
    assert "swap_and_verify_install_dir" in install_text
    assert "cleanup_install_artifacts" in install_text
    assert "mv -T" in install_text
    assert "cp -a" not in install_text
    assert "systemctl enable" not in install_text

    # Uninstall must only rmdir /workspace and /workspace-git (never rm -rf /workspace).
    assert "rmdir /workspace" in uninstall_text
    assert "rmdir /workspace-git" in uninstall_text
    assert "rm -rf /workspace" not in uninstall_text
    assert "--purge" in uninstall_text
    assert "remove_service_user_and_group" in uninstall_text
    assert "userdel" in uninstall_text
    assert "groupdel" in uninstall_text
    for line in uninstall_text.splitlines():
        if "userdel" in line or "groupdel" in line:
            assert "|| true" not in line

    # apex-air zsh wrappers: expected functions, safe zsh quoting, zero inbound listeners.
    for fn in ("apex-eyes-on()", "apex-eyes-drop()", "apex-eyes-off()", "apex-eyes-status()"):
        assert fn in zsh_text
    assert "${APEX_EYES_ADMIN_HOST:-apex-mini-admin}" in zsh_text
    assert "${(q)arg}" in zsh_text
    assert "[[ -t 0 ]]" in zsh_text
    zsh_code_lines = "\n".join(
        line for line in zsh_text.splitlines() if line.strip() and not line.strip().startswith("#")
    )
    for forbidden in ("python", "nc ", "socat", "listen", "0.0.0.0"):  # noqa: S104
        assert forbidden not in zsh_code_lines


def test_install_sh_tailscale_dns_auto_detect(tmp_path: Path) -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"

    def run_detect(fake_tailscale_body: str | None) -> subprocess.CompletedProcess[str]:
        bin_dir = tmp_path / "fake-bin"
        if bin_dir.exists():
            shutil.rmtree(bin_dir)
        bin_dir.mkdir()
        if fake_tailscale_body is not None:
            ts_bin = bin_dir / "tailscale"
            ts_bin.write_text(f"#!/usr/bin/env bash\n{fake_tailscale_body}\n", encoding="utf-8")
            ts_bin.chmod(0o755)
            path_env = f"{bin_dir}:/usr/bin:/bin"
        else:
            # Restrict PATH so `command -v tailscale` cannot find any real host binary.
            path_env = str(bin_dir)

        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'source "{install_sh}" && detect_tailscale_dns',
            ],
            env={"PATH": path_env},
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Valid JSON with trailing dot -> stripped hostname (placeholder-safe, no .ts.net).
    ok = run_detect('printf \'%s\' \'{"Self":{"DNSName":"apex-mini.example.internal."}}\'')
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() == "apex-mini.example.internal"

    # 2. Valid JSON with surrounding whitespace and trailing dot.
    ws_ok = run_detect('printf \'%s\' \'{"Self":{"DNSName":"  apex-mini.example.internal.  "}}\'')
    assert ws_ok.returncode == 0, ws_ok.stderr
    assert ws_ok.stdout.strip() == "apex-mini.example.internal"

    # 3. Failing tailscale exit code (both silent and with stdout) -> empty output, exit 0.
    for body in (
        "exit 1",
        'printf \'%s\' \'{"Self":{"DNSName":"apex-mini.example.internal."}}\'; exit 1',
    ):
        fail_res = run_detect(body)
        assert fail_res.returncode == 0, fail_res.stderr
        assert fail_res.stdout == ""

    # 4. Malformed JSON, unexpected types, Self: null, whitespace DNSName, dots-only -> empty.
    for bad_payload in (
        "not-json",
        "[]",
        '{"Self":null}',
        '{"Self":"not-a-dict"}',
        '{"Self":{"DNSName":123}}',
        '{"Self":{"DNSName":"apex mini.example.internal."}}',
        '{"Self":{"DNSName":"..."}}',
    ):
        bad_res = run_detect(f"printf '%s' '{bad_payload}'")
        assert bad_res.returncode == 0, bad_res.stderr
        assert bad_res.stdout == ""

    # 5. Missing tailscale binary -> empty output, exit 0.
    missing = run_detect(None)
    assert missing.returncode == 0, missing.stderr
    assert missing.stdout == ""


def test_cli_setup_client_and_widget_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("APEX_EYES_PUBLIC_ORIGIN", raising=False)
    monkeypatch.delenv("APEX_EYES_ENV_FILE", raising=False)

    db_path = tmp_path / "oauth.sqlite3"
    missing_env = tmp_path / "missing.env"
    env_file = tmp_path / "apex-eyes.env"
    clock = FakeClock()

    def invoke(*argv: str, env_path: Path = env_file) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            [
                "--db-path",
                str(db_path),
                "--env-file",
                str(env_path),
                "--service-user",
                "",
                *argv,
            ],
            stdout=out,
            stderr=err,
            clock=clock,
        )
        return rc, out.getvalue(), err.getvalue()

    # 1. Fast failures before opening SQLite (DB file must not be created).
    rc, _, err = invoke(
        "setup",
        "client",
        "Gemini",
        "--redirect-uri",
        "https://client.example/cb",
        env_path=missing_env,
    )
    assert rc == 1
    assert "not configured" in err
    assert not db_path.exists()

    env_file.write_text(
        "# comment\nAPEX_EYES_PUBLIC_ORIGIN=https://<APEX_MINI_TS_FQDN>\n",
        encoding="utf-8",
    )
    rc, _, err = invoke("setup", "widget")
    assert rc == 1
    assert "placeholder" in err
    assert not db_path.exists()

    for bad_origin in (
        "https://apex-eyes.example/",
        "https://apex-eyes.example/mcp",
        "ftp://apex-eyes.example",
        "https://apex-eyes.example bad",
        "",
    ):
        rc, _, err = invoke("setup", "widget", "--public-origin", bad_origin)
        assert rc == 1
        assert not db_path.exists()

    # 2. --env-file parsing (quoted value + last assignment wins) for setup client text mode.
    env_file.write_text(
        "# daemon env\n"
        "APEX_EYES_PUBLIC_ORIGIN='https://first.example'\n"
        'APEX_EYES_PUBLIC_ORIGIN="https://from-file.example"\n',
        encoding="utf-8",
    )
    rc, out, err = invoke(
        "setup",
        "client",
        "Gemini",
        "--redirect-uri",
        "https://client.example/cb1",
        "--redirect-uri",
        "https://client.example/cb2",
        "--ttl",
        "180",
    )
    assert rc == 0, err
    assert "MCP Server URL: https://from-file.example/mcp" in out
    assert "Client ID:" in out
    assert "Client Secret:" in out
    assert "Pairing Code:" in out
    assert "(valid for 180s)" in out
    assert "https://client.example/cb1, https://client.example/cb2" in out
    assert "secret_hash" not in out
    assert "scrypt$" not in out

    # 3. APEX_EYES_PUBLIC_ORIGIN env var overrides --env-file; --json mode verified end-to-end.
    monkeypatch.setenv("APEX_EYES_PUBLIC_ORIGIN", "https://from-env.example")
    rc, out, err = invoke(
        "setup",
        "client",
        "Claude",
        "--redirect-uri",
        "https://claude.example/cb",
        "--client-id",
        "custom-claude-id",
        "--rotate-refresh-tokens",
        "--ttl",
        "90",
        "--json",
    )
    assert rc == 0, err
    client_data = json.loads(out)
    assert client_data["public_origin"] == "https://from-env.example"
    assert client_data["mcp_server_url"] == "https://from-env.example/mcp"
    assert client_data["client_id"] == "custom-claude-id"
    assert client_data["client_secret"].startswith("ae_sec_")
    assert client_data["pairing_code"].startswith("ae_pair_")
    assert client_data["pairing_ttl_seconds"] == 90
    assert client_data["rotate_refresh_tokens"] is True
    assert client_data["redirect_uris"] == ["https://claude.example/cb"]
    assert "secret_hash" not in client_data

    with OAuthStore(db_path, clock=clock) as store:
        verified_client = store.verify_client_credentials(
            client_data["client_id"], client_data["client_secret"]
        )
        assert verified_client is not None
        assert store.is_redirect_uri_allowed(client_data["client_id"], "https://claude.example/cb")
        assert store.consume_pairing_code(client_data["pairing_code"]).status == "ok"

    # 4. --public-origin overrides both env var and --env-file for setup widget (text + json).
    rc, out, err = invoke(
        "setup",
        "widget",
        "--public-origin",
        "https://from-flag.example",
    )
    assert rc == 0, err
    assert "Origin:      https://from-flag.example" in out
    assert "Kill Token:  ae_kill_" in out
    assert "Hash Prefix:" in out
    assert "Label:       browser-badge" in out
    assert "Expires At:  never" in out

    rc, out, err = invoke(
        "setup",
        "widget",
        "--label",
        "brave-air",
        "--ttl",
        "3600",
        "--public-origin",
        "http://127.0.0.1:8788",
        "--json",
    )
    assert rc == 0, err
    widget_data = json.loads(out)
    assert widget_data["origin"] == "http://127.0.0.1:8788"
    assert widget_data["status_url"] == "http://127.0.0.1:8788/status"
    assert widget_data["shutdown_url"] == "http://127.0.0.1:8788/shutdown"
    assert widget_data["kill_token"].startswith("ae_kill_")
    assert widget_data["label"] == "brave-air"
    assert widget_data["token_type"] == "kill"
    assert widget_data["expires_at"] == clock() + 3600

    with OAuthStore(db_path, clock=clock) as store:
        verified_kill = store.verify_token(widget_data["kill_token"])
        assert verified_kill is not None
        assert verified_kill.token_type is TokenKind.KILL
        clients_before = len(store.list_clients(include_revoked=True))
        tokens_before = len(store.list_tokens(include_revoked=True))

    # 5. Invalid --ttl fails fast without mutating existing SQLite rows.
    for bad_argv in (
        ("setup", "client", "BadTTL", "--redirect-uri", "https://client.example/cb", "--ttl", "0"),
        (
            "setup",
            "client",
            "NegTTL",
            "--redirect-uri",
            "https://client.example/cb",
            "--ttl",
            "-10",
        ),
        ("setup", "widget", "--ttl", "0"),
        ("setup", "widget", "--ttl", "-5"),
    ):
        rc, _, err = invoke(*bad_argv)
        assert rc == 1
        assert "--ttl" in err

    with OAuthStore(db_path, clock=clock) as store:
        assert len(store.list_clients(include_revoked=True)) == clients_before
        assert len(store.list_tokens(include_revoked=True)) == tokens_before


# ---------------------------------------------------------------------------
# 7. UNIT-10 Hardening Tests: specifiers, mount identity + rollback, status, deploy helpers
# ---------------------------------------------------------------------------


def test_systemd_specifier_percent_rejected(tmp_path: Path) -> None:
    # 1. Host dev_root containing '%' rejected by resolve_host_repo_mount.
    pct_root = tmp_path / "dev%u"
    pct_root.mkdir()
    (pct_root / "repo").mkdir()
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        resolve_host_repo_mount(pct_root, "repo")

    # 2. Linked gitdir containing '%' rejected by resolve_host_repo_mount.
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    pct_git = dev_root / "bad%n.git"
    pct_git.mkdir()
    (pct_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    repo = dev_root / "my-repo"
    repo.mkdir()
    (repo / ".git").write_text("gitdir: ../bad%n.git\n", encoding="utf-8")
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        resolve_host_repo_mount(dev_root, "my-repo")

    # 3. render_mounts_dropin and parse_mounts_dropin reject '%' in repo or git dir paths.
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        render_mounts_dropin([RepoMountSpec(slug="r", host_repo=Path("/srv/dev%n/r"))])
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        render_mounts_dropin(
            [
                RepoMountSpec(
                    slug="r",
                    host_repo=Path("/srv/dev/r"),
                    host_git_dir=Path("/srv/dev/git%p"),
                )
            ]
        )
    with pytest.raises(CliError, match="BindReadOnlyPaths"):
        parse_mounts_dropin("[Service]\nBindReadOnlyPaths=/srv/dev%n/r:/workspace/r:norbind\n")


def test_cli_on_and_drop_mount_verification_and_fail_closed_rollback(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    alpha = dev_root / "alpha"
    alpha.mkdir()

    # Beta uses a direct gitdir named "beta" under dev_root/gitdirs so parent symlink works cleanly.
    gitdirs = dev_root / "gitdirs"
    gitdirs.mkdir()
    beta_git = gitdirs / "beta"
    beta_git.mkdir()
    (beta_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    beta = dev_root / "beta"
    beta.mkdir()
    (beta / ".git").write_text("gitdir: ../gitdirs/beta\n", encoding="utf-8")

    # Good proc_root: parent symlinks expose real (st_dev, st_ino) for both workspace & git dirs.
    good_proc = tmp_path / "proc_good"
    good_proc.mkdir()
    (good_proc / "workspace").symlink_to(dev_root)
    (good_proc / "workspace-git").symlink_to(gitdirs)

    dropin_path = tmp_path / "run" / "apex-eyes.service.d" / "mounts.conf"
    db_path = tmp_path / "oauth.sqlite3"

    def run_with(
        ctl: FakeSystemctl,
        proc_dir: Path,
        *argv: str,
    ) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            [
                "--dev-root",
                str(dev_root),
                "--dropin-path",
                str(dropin_path),
                "--db-path",
                str(db_path),
                "--service-user",
                "",
                *argv,
            ],
            systemctl=ctl,
            stdout=out,
            stderr=err,
            proc_root_resolver=lambda _pid: proc_dir,
        )
        return rc, out.getvalue(), err.getvalue()

    def assert_rolled_back(ctl: FakeSystemctl) -> None:
        assert not dropin_path.exists()
        assert not dropin_path.parent.exists()
        assert ctl.service_active is False
        assert ctl.funnel_active is False
        assert ctl.calls[-3:] == [
            ["stop", FUNNEL_UNIT],
            ["stop", SERVICE_UNIT],
            ["daemon-reload"],
        ]

    # 1. Positive `on alpha beta` and `drop alpha` with both workspace and workspace-git verified.
    ctl_ok = FakeSystemctl()
    rc, out, err = run_with(ctl_ok, good_proc, "on", "alpha", "beta")
    assert rc == 0, err
    assert "linked git mounts: beta" in out
    rc, out, err = run_with(ctl_ok, good_proc, "drop", "alpha")
    assert rc == 0, err
    assert "active repos=[beta]" in out

    # Prepare failure proc_root variants.
    missing_proc = tmp_path / "proc_missing"
    (missing_proc / "workspace").mkdir(parents=True)

    leaf_symlink_proc = tmp_path / "proc_leaf_symlink"
    (leaf_symlink_proc / "workspace").mkdir(parents=True)
    (leaf_symlink_proc / "workspace" / "alpha").symlink_to(alpha)

    wrong_inode_proc = tmp_path / "proc_wrong_inode"
    (wrong_inode_proc / "workspace" / "alpha").mkdir(parents=True)

    missing_git_proc = tmp_path / "proc_missing_git"
    missing_git_proc.mkdir()
    (missing_git_proc / "workspace").symlink_to(dev_root)
    (missing_git_proc / "workspace-git").mkdir()

    symlink_git_proc = tmp_path / "proc_symlink_git"
    symlink_git_proc.mkdir()
    (symlink_git_proc / "workspace").symlink_to(dev_root)
    (symlink_git_proc / "workspace-git").mkdir()
    (symlink_git_proc / "workspace-git" / "beta").symlink_to(beta_git)

    wrong_git_inode_proc = tmp_path / "proc_wrong_git_inode"
    wrong_git_inode_proc.mkdir()
    (wrong_git_inode_proc / "workspace").symlink_to(dev_root)
    (wrong_git_inode_proc / "workspace-git" / "beta").mkdir(parents=True)

    # 2. Fail-closed rollback cases for `cmd_on`:
    on_failure_cases: list[tuple[FakeSystemctl, Path, tuple[str, ...], str]] = [
        (FakeSystemctl(restart_rc=1), good_proc, ("on", "alpha"), "restart"),
        (FakeSystemctl(start_funnel_rc=1), good_proc, ("on", "alpha"), "funnel start"),
        (FakeSystemctl(main_pid="0"), good_proc, ("on", "alpha"), "MainPID"),
        (FakeSystemctl(main_pid="not-a-pid"), good_proc, ("on", "alpha"), "MainPID"),
        (FakeSystemctl(main_pid_rc=1), good_proc, ("on", "alpha"), "MainPID"),
        (FakeSystemctl(), missing_proc, ("on", "alpha"), "verification failed"),
        (FakeSystemctl(), leaf_symlink_proc, ("on", "alpha"), "not a real directory"),
        (FakeSystemctl(), wrong_inode_proc, ("on", "alpha"), "inode mismatch"),
        (FakeSystemctl(), missing_git_proc, ("on", "beta"), "git directory verification failed"),
        (FakeSystemctl(), symlink_git_proc, ("on", "beta"), "not a real directory"),
        (FakeSystemctl(), wrong_git_inode_proc, ("on", "beta"), "git directory inode mismatch"),
    ]
    for ctl, proc_dir, argv, expected_err in on_failure_cases:
        rc, _, err = run_with(ctl, proc_dir, *argv)
        assert rc == 1
        assert expected_err in err
        assert_rolled_back(ctl)

    # 3. Fail-closed rollback cases for `cmd_drop`:
    drop_failure_cases: list[tuple[FakeSystemctl, Path, str, str]] = [
        (
            FakeSystemctl(service_active=True, funnel_active=True, restart_rc=1),
            good_proc,
            "beta",
            "restart",
        ),
        (
            FakeSystemctl(service_active=True, funnel_active=True, start_funnel_rc=1),
            good_proc,
            "beta",
            "funnel start",
        ),
        (
            FakeSystemctl(service_active=True, funnel_active=True, main_pid="0"),
            good_proc,
            "beta",
            "MainPID",
        ),
        (
            FakeSystemctl(service_active=True, funnel_active=True),
            wrong_inode_proc,
            "beta",
            "inode mismatch",
        ),
        (
            FakeSystemctl(service_active=True, funnel_active=True),
            wrong_git_inode_proc,
            "alpha",
            "git directory inode mismatch",
        ),
    ]
    for ctl, proc_dir, slug_to_drop, expected_err in drop_failure_cases:
        write_dropin_atomic(
            dropin_path,
            render_mounts_dropin(
                [
                    resolve_host_repo_mount(dev_root, "alpha"),
                    resolve_host_repo_mount(dev_root, "beta"),
                ]
            ),
        )
        rc, _, err = run_with(ctl, proc_dir, "drop", slug_to_drop)
        assert rc == 1
        assert expected_err in err
        assert_rolled_back(ctl)


def test_cli_drop_inactive_service_fails_loudly_without_mutation(tmp_path: Path) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    (dev_root / "alpha").mkdir()
    (dev_root / "beta").mkdir()
    dropin_path = tmp_path / "run" / "apex-eyes.service.d" / "mounts.conf"
    original_content = render_mounts_dropin(
        [
            resolve_host_repo_mount(dev_root, "alpha"),
            resolve_host_repo_mount(dev_root, "beta"),
        ]
    )
    write_dropin_atomic(dropin_path, original_content)

    fake_ctl = FakeSystemctl(service_active=False, funnel_active=False)
    out = io.StringIO()
    err = io.StringIO()
    rc = run_cli(
        [
            "--dev-root",
            str(dev_root),
            "--dropin-path",
            str(dropin_path),
            "drop",
            "alpha",
        ],
        systemctl=fake_ctl,
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert "not active" in err.getvalue()
    assert "apex-eyes off" in err.getvalue()
    assert dropin_path.read_text(encoding="utf-8") == original_content
    assert fake_ctl.calls == [["is-active", SERVICE_UNIT]]


def test_cli_status_stale_mounts_when_service_inactive(tmp_path: Path) -> None:
    dropin_path = tmp_path / "run" / "apex-eyes.service.d" / "mounts.conf"
    write_dropin_atomic(
        dropin_path,
        render_mounts_dropin(
            [
                RepoMountSpec(slug="alpha", host_repo=Path("/srv/dev/alpha")),
                RepoMountSpec(
                    slug="beta",
                    host_repo=Path("/srv/dev/beta"),
                    host_git_dir=Path("/srv/dev/main/.git"),
                ),
            ]
        ),
    )

    # Inactive service -> empty mounts, populated stale_mounts (JSON + text).
    inactive_ctl = FakeSystemctl(service_active=False, funnel_active=False)
    out_json = io.StringIO()
    err_json = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "status", "--json"],
        systemctl=inactive_ctl,
        stdout=out_json,
        stderr=err_json,
    )
    assert rc == 0, err_json.getvalue()
    payload = json.loads(out_json.getvalue())
    assert payload["mounts"] == []
    assert [m["slug"] for m in payload["stale_mounts"]] == ["alpha", "beta"]
    assert payload["stale_mounts"][1]["host_git_dir"] == "/srv/dev/main/.git"

    out_text = io.StringIO()
    err_text = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "status"],
        systemctl=inactive_ctl,
        stdout=out_text,
        stderr=err_text,
    )
    assert rc == 0, err_text.getvalue()
    text = out_text.getvalue()
    assert "mounts:  (none)\n" in text
    assert "stale mounts (service inactive; run 'apex-eyes off' to clear):" in text
    assert "- alpha: /srv/dev/alpha" in text
    assert "- beta: /srv/dev/beta [git: /srv/dev/main/.git]" in text

    # Active service -> populated mounts, empty stale_mounts (JSON + text).
    active_ctl = FakeSystemctl(service_active=True, funnel_active=False)
    out_active = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "status", "--json"],
        systemctl=active_ctl,
        stdout=out_active,
        stderr=io.StringIO(),
    )
    assert rc == 0
    active_payload = json.loads(out_active.getvalue())
    assert [m["slug"] for m in active_payload["mounts"]] == ["alpha", "beta"]
    assert active_payload["stale_mounts"] == []


def test_install_sh_validate_uv_bin(tmp_path: Path) -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"

    def run_validate(
        target: str,
        *,
        python_bin: str = "/usr/bin/python3",
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {"PATH": "/usr/bin:/bin", **(extra_env or {})}
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'source "{install_sh}" && PYTHON_BIN="$1" validate_uv_bin "$2"',
                "bash",
                python_bin,
                target,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Real /usr/bin/python3 rejections (non-root, symlink, relative, bad segments, missing).
    real_file = tmp_path / "uv-real"
    real_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    real_file.chmod(0o755)
    real_symlink = tmp_path / "uv-link"
    real_symlink.symlink_to(real_file)

    for bad_path in (
        "",
        "uv",
        "./uv",
        "/usr/local/bin/",
        "/usr/local/../bin/uv",
        str(tmp_path / "missing-uv"),
        str(real_file),
        str(real_symlink),
    ):
        res = run_validate(bad_path)
        assert res.returncode != 0, f"expected failure for {bad_path!r}"
        assert res.stderr.strip()

    # On a non-userns host where /usr/bin/true is visibly uid 0, verify real acceptance too.
    if os.lstat("/usr/bin/true").st_uid == 0:
        ok_real = run_validate("/usr/bin/true")
        assert ok_real.returncode == 0, ok_real.stderr

    # 2. Test-only PYTHON_BIN wrapper (no bypass in install.sh) simulating uid 0 in os.lstat
    #    for tmp_path so every positive and negative root-owned branch is verified offline.
    sim_root = tmp_path / "sim"
    sim_root.mkdir()
    sim_root.chmod(0o755)
    good_dir = sim_root / "usr" / "local" / "bin"
    good_dir.mkdir(parents=True)
    for anc in (sim_root / "usr", sim_root / "usr" / "local", good_dir):
        anc.chmod(0o755)
    good_uv = good_dir / "uv"
    good_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    good_uv.chmod(0o755)

    # Debian usrmerge-style root-owned ancestor symlink: sim/bin -> usr/local/bin
    usrmerge_link = sim_root / "bin"
    usrmerge_link.symlink_to("usr/local/bin")

    # Root-owned leaf symlink -> must be rejected.
    leaf_link = good_dir / "uv-symlink"
    leaf_link.symlink_to(good_uv)

    # Root-owned non-executable, group-writable, world-writable leaf files -> rejected.
    non_exec = good_dir / "uv-noexec"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o644)

    group_w = good_dir / "uv-gw"
    group_w.write_text("#!/bin/sh\n", encoding="utf-8")
    group_w.chmod(0o775)

    world_w = good_dir / "uv-ww"
    world_w.write_text("#!/bin/sh\n", encoding="utf-8")
    world_w.chmod(0o757)

    # Group-writable ancestor dir + root symlink pointing to writable dir -> rejected.
    writable_anc = sim_root / "writable-dir"
    writable_anc.mkdir()
    writable_anc.chmod(0o775)
    uv_in_writable = writable_anc / "uv"
    uv_in_writable.write_text("#!/bin/sh\n", encoding="utf-8")
    uv_in_writable.chmod(0o755)

    link_to_writable = sim_root / "bad-link"
    link_to_writable.symlink_to("writable-dir")

    # Non-root ancestor dir -> rejected.
    nonroot_anc = sim_root / "user-dir"
    nonroot_anc.mkdir()
    nonroot_anc.chmod(0o755)
    uv_in_nonroot = nonroot_anc / "uv"
    uv_in_nonroot.write_text("#!/bin/sh\n", encoding="utf-8")
    uv_in_nonroot.chmod(0o755)

    py_wrapper = tmp_path / "sim_python.py"
    py_wrapper.write_text(
        "#!/usr/bin/python3\n"
        "import os, stat, sys\n"
        "sim_root = os.environ['SIM_ROOT']\n"
        "nonroot = {p for p in os.environ.get('SIM_NONROOT', '').split(':') if p}\n"
        "real_lstat = os.lstat\n"
        "def fake_lstat(path, *args, **kwargs):\n"
        "    st = real_lstat(path, *args, **kwargs)\n"
        "    p = os.fspath(path)\n"
        "    if p in nonroot:\n"
        "        uid = 1000\n"
        "        mode = st.st_mode\n"
        "    elif p == sim_root or p.startswith(sim_root + '/'):\n"
        "        uid = 0\n"
        "        mode = st.st_mode\n"
        "    else:\n"
        "        # Ancestors above sim_root (e.g. /tmp) treated as safe root-owned 0755 dirs.\n"
        "        uid = 0\n"
        "        mode = (stat.S_IFDIR | 0o755) if stat.S_ISDIR(st.st_mode) else st.st_mode\n"
        "    return os.stat_result((\n"
        "        mode, st.st_ino, st.st_dev, st.st_nlink, uid, 0,\n"
        "        st.st_size, st.st_atime, st.st_mtime, st.st_ctime,\n"
        "    ))\n"
        "os.lstat = fake_lstat\n"
        "argv = sys.argv[1:]\n"
        "if argv and argv[0] == '-I':\n"
        "    argv = argv[1:]\n"
        "if argv and argv[0] == '-':\n"
        "    code = sys.stdin.read()\n"
        "    sys.argv = ['-', *argv[1:]]\n"
        "    exec(compile(code, '<stdin>', 'exec'), {'__name__': '__main__'})\n"
        "else:\n"
        "    sys.exit('unexpected invocation')\n",
        encoding="utf-8",
    )
    py_wrapper.chmod(0o755)

    sim_env = {"SIM_ROOT": str(sim_root), "SIM_NONROOT": str(nonroot_anc)}

    # Positive cases: direct root-owned 0755 file and via root-owned ancestor symlink.
    for valid_path in (str(good_uv), str(usrmerge_link / "uv")):
        ok_sim = run_validate(valid_path, python_bin=str(py_wrapper), extra_env=sim_env)
        assert ok_sim.returncode == 0, f"{valid_path}: {ok_sim.stderr}"

    # Negative cases under simulated root ownership:
    for bad_path, expected_msg in (
        (str(leaf_link), "not a symlink"),
        (str(non_exec), "owner-executable"),
        (str(group_w), "group- or world-writable"),
        (str(world_w), "group- or world-writable"),
        (str(uv_in_writable), "ancestor directory"),
        (str(link_to_writable / "uv"), "ancestor directory"),
        (str(uv_in_nonroot), "owned by root"),
    ):
        bad_sim = run_validate(bad_path, python_bin=str(py_wrapper), extra_env=sim_env)
        assert bad_sim.returncode != 0, f"expected failure for {bad_path!r}"
        assert expected_msg in bad_sim.stderr, f"{bad_path}: {bad_sim.stderr}"


def test_install_sh_stage_source_tree(tmp_path: Path) -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"

    def make_clean_source(root: Path) -> None:
        (root / "deploy" / "systemd").mkdir(parents=True)
        (root / "src" / "apex_eyes" / "__pycache__").mkdir(parents=True)
        (root / "pyproject.toml").write_text("[project]\nname = 'apex-eyes'\n", encoding="utf-8")
        (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (root / "README.md").write_text("# apex-eyes\n", encoding="utf-8")
        (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
        (root / "deploy" / "apex-eyes.env.example").write_text("A=1\n", encoding="utf-8")
        (root / "deploy" / "systemd" / "apex-eyes.service").write_text(
            "[Service]\n", encoding="utf-8"
        )
        (root / "deploy" / "systemd" / "apex-eyes-funnel.service").write_text(
            "[Service]\n", encoding="utf-8"
        )
        (root / "src" / "apex_eyes" / "__init__.py").write_text(
            "__version__='0'\n", encoding="utf-8"
        )
        (root / "src" / "apex_eyes" / "__pycache__" / "x.pyc").write_bytes(b"pyc")
        (root / "src" / "apex_eyes" / "junk.pyc").write_bytes(b"pyc")
        (root / "src" / "apex_eyes" / "junk.pyo").write_bytes(b"pyo")

    def run_stage(src: Path, dst: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'source "{install_sh}" && stage_source_tree "$1" "$2"',
                "bash",
                str(src),
                str(dst),
            ],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Clean tree copies required artifacts and skips __pycache__, *.pyc, *.pyo.
    clean_src = tmp_path / "clean-src"
    clean_dst = tmp_path / "clean-stage"
    make_clean_source(clean_src)
    clean_dst.mkdir()
    ok = run_stage(clean_src, clean_dst)
    assert ok.returncode == 0, ok.stderr
    assert (clean_dst / "pyproject.toml").is_file()
    assert (clean_dst / "uv.lock").is_file()
    assert (clean_dst / "README.md").is_file()
    assert (clean_dst / "LICENSE").is_file()
    assert (clean_dst / "deploy" / "apex-eyes.env.example").is_file()
    assert (clean_dst / "deploy" / "systemd" / "apex-eyes.service").is_file()
    assert (clean_dst / "deploy" / "systemd" / "apex-eyes-funnel.service").is_file()
    assert (clean_dst / "src" / "apex_eyes" / "__init__.py").is_file()
    assert not (clean_dst / "src" / "apex_eyes" / "__pycache__").exists()
    assert not (clean_dst / "src" / "apex_eyes" / "junk.pyc").exists()
    assert not (clean_dst / "src" / "apex_eyes" / "junk.pyo").exists()

    # 2. Symlink at SOURCE_DIR root rejected.
    sym_root = tmp_path / "sym-root"
    sym_root.symlink_to(clean_src)
    dst_root = tmp_path / "stage-root"
    dst_root.mkdir()
    res = run_stage(sym_root, dst_root)
    assert res.returncode != 0
    assert "symlink" in res.stderr

    # 3. Symlink at top-level file, deploy unit file, nested src file, and FIFO in src rejected.
    secret_file = tmp_path / "host-secret.txt"
    secret_file.write_text("SECRET\n", encoding="utf-8")

    for name, rel_target, kind in (
        ("top-symlink", "pyproject.toml", "symlink"),
        ("license-symlink", "LICENSE", "symlink"),
        ("unit-symlink", "deploy/systemd/apex-eyes.service", "symlink"),
        ("src-symlink", "src/apex_eyes/evil.py", "symlink"),
        ("src-fifo", "src/apex_eyes/pipe", "fifo"),
    ):
        bad_src = tmp_path / f"src-{name}"
        bad_dst = tmp_path / f"dst-{name}"
        make_clean_source(bad_src)
        bad_dst.mkdir()
        target = bad_src / rel_target
        if target.exists():
            target.unlink()
        if kind == "symlink":
            target.symlink_to(secret_file)
        else:
            os.mkfifo(target)
        res = run_stage(bad_src, bad_dst)
        assert res.returncode != 0, f"expected failure for {name}"
        assert res.stderr.strip()

    # 4. Real repo stages cleanly and includes metadata files referenced by pyproject.toml.
    real_dst = tmp_path / "real-stage"
    real_dst.mkdir()
    real_res = run_stage(REPO_ROOT, real_dst)
    assert real_res.returncode == 0, real_res.stderr
    for required in ("LICENSE", "README.md", "pyproject.toml", "uv.lock"):
        staged_path = real_dst / required
        assert staged_path.is_file() and not staged_path.is_symlink(), required

    pyproject = tomllib.loads((real_dst / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert isinstance(project, dict)

    readme = project["readme"]
    readme_rel = readme["file"] if isinstance(readme, dict) else readme
    assert isinstance(readme_rel, str)
    readme_path = real_dst / readme_rel
    assert readme_path.is_file() and not readme_path.is_symlink(), readme_rel

    license_files = project["license-files"]
    assert isinstance(license_files, list) and license_files
    for entry in license_files:
        assert isinstance(entry, str)
        matches = [p for p in real_dst.glob(entry) if p.is_file() and not p.is_symlink()]
        assert matches, f"staged tree missing regular file for license-files entry {entry!r}"


def test_install_sh_validate_public_origin_arg() -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"

    def run_origin(origin: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'source "{install_sh}" && validate_public_origin_arg "$1"',
                "bash",
                origin,
            ],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )

    for valid in (
        "https://apex-mini.example.internal",
        "http://127.0.0.1:8788",
        "http://localhost:8788",
        "http://[::1]:8788",
    ):
        ok = run_origin(valid)
        assert ok.returncode == 0, f"{valid}: {ok.stderr}"

    for invalid in (
        "",
        "https://<APEX_MINI_TS_FQDN>",
        "https://example.com/",
        "https://example.com:",
        "https://example.com:080",
        "https://example.com?",
        "https://example.com#",
        "HTTPS://example.com",
        "https://exämple.com",
        "https://bad_host.example",
        "https://[fe80::1%eth0]",
    ):
        bad = run_origin(invalid)
        assert bad.returncode != 0, f"expected failure for {invalid!r}"
        assert bad.stderr.strip()


def test_uninstall_sh_remove_service_user_and_group(tmp_path: Path) -> None:
    uninstall_sh = REPO_ROOT / "deploy/uninstall.sh"

    def run_remove(
        *,
        id_rc: int = 0,
        getent_rc: int = 0,
        userdel_rc: int = 0,
        groupdel_rc: int = 0,
    ) -> subprocess.CompletedProcess[str]:
        bin_dir = tmp_path / f"bin-{id_rc}-{getent_rc}-{userdel_rc}-{groupdel_rc}"
        if bin_dir.exists():
            shutil.rmtree(bin_dir)
        bin_dir.mkdir()
        for name, rc in (
            ("id", id_rc),
            ("getent", getent_rc),
            ("userdel", userdel_rc),
            ("groupdel", groupdel_rc),
        ):
            script = bin_dir / name
            script.write_text(f"#!/usr/bin/env bash\nexit {rc}\n", encoding="utf-8")
            script.chmod(0o755)
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'source "{uninstall_sh}" && remove_service_user_and_group apexeyes',
            ],
            env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )

    # Succeeds on rc 0 (removed), rc 6 (already absent), and when id/getent report absent.
    assert run_remove(userdel_rc=0, groupdel_rc=0).returncode == 0
    assert run_remove(userdel_rc=6, groupdel_rc=6).returncode == 0
    assert run_remove(id_rc=1, getent_rc=2, userdel_rc=99, groupdel_rc=99).returncode == 0

    # Fails loudly on non-0/non-6 exit codes (e.g. rc 8: user currently used by running process).
    fail_user = run_remove(userdel_rc=8, groupdel_rc=0)
    assert fail_user.returncode == 8
    assert "userdel exit code 8" in fail_user.stderr

    fail_group = run_remove(userdel_rc=0, groupdel_rc=8)
    assert fail_group.returncode == 8
    assert "groupdel exit code 8" in fail_group.stderr


# ---------------------------------------------------------------------------
# 8. UNIT-21 Hardening Tests: dir_fd TOCTOU, fail-closed cmd_off, installer rollback
# ---------------------------------------------------------------------------


def test_resolve_host_repo_mount_dir_fd_toctou_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # 1. Intermediate directory swapped to a symlink right after candidate.resolve(strict=True)
    #    must fail closed with ELOOP rather than following the symlink.
    nested = dev_root / "nested"
    sub_git = nested / "sub.git"
    sub_git.mkdir(parents=True)
    (sub_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    repo_direct = dev_root / "repo-direct"
    repo_direct.mkdir()
    (repo_direct / ".git").write_text("gitdir: ../nested/sub.git\n", encoding="utf-8")

    real_resolve = Path.resolve
    expected_sub_git = real_resolve(sub_git, strict=True)
    swapped_nested = outside / "swapped-nested"

    def swap_intermediate_resolve(self: Path, strict: bool = False) -> Path:
        resolved = real_resolve(self, strict=strict)
        if resolved == expected_sub_git and not nested.is_symlink():
            nested.rename(swapped_nested)
            nested.symlink_to(swapped_nested)
        return resolved

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", swap_intermediate_resolve)
        with pytest.raises(CliError, match="Refusing symlink component"):
            resolve_host_repo_mount(dev_root, "repo-direct")

    # Restore nested as a real directory for clean state.
    nested.unlink()
    swapped_nested.rename(nested)

    # 2. Linked worktree: symlinked `worktrees` dir swapped after resolve() fails closed (ELOOP).
    main_git = dev_root / "main" / ".git"
    wt_meta = main_git / "worktrees" / "feat"
    wt_meta.mkdir(parents=True)
    (main_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (wt_meta / "HEAD").write_text("ref: refs/heads/feat\n", encoding="utf-8")
    wt_repo = dev_root / "wt-feat"
    wt_repo.mkdir()
    (wt_repo / ".git").write_text("gitdir: ../main/.git/worktrees/feat\n", encoding="utf-8")

    worktrees_dir = main_git / "worktrees"
    expected_wt_meta = real_resolve(wt_meta, strict=True)
    moved_worktrees = outside / "moved-worktrees"

    def swap_worktrees_resolve(self: Path, strict: bool = False) -> Path:
        resolved = real_resolve(self, strict=strict)
        if resolved == expected_wt_meta and not worktrees_dir.is_symlink():
            worktrees_dir.rename(moved_worktrees)
            worktrees_dir.symlink_to(moved_worktrees)
        return resolved

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", swap_worktrees_resolve)
        with pytest.raises(CliError, match="Refusing symlink component"):
            resolve_host_repo_mount(dev_root, "wt-feat")

    worktrees_dir.unlink()
    moved_worktrees.rename(worktrees_dir)

    # 3. Linked worktree: symlinked `worktrees/<wt_name>` swapped after resolve() fails closed.
    moved_entry = outside / "moved-entry"

    def swap_entry_resolve(self: Path, strict: bool = False) -> Path:
        resolved = real_resolve(self, strict=strict)
        if resolved == expected_wt_meta and not wt_meta.is_symlink():
            wt_meta.rename(moved_entry)
            wt_meta.symlink_to(moved_entry)
        return resolved

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", swap_entry_resolve)
        with pytest.raises(CliError, match="Refusing symlink component"):
            resolve_host_repo_mount(dev_root, "wt-feat")

    wt_meta.unlink()
    moved_entry.rename(wt_meta)

    # 4. Symlinked or missing HEAD inside common git dir or worktrees/<wt_name> rejected.
    external_head = outside / "HEAD"
    external_head.write_text("ref: refs/heads/main\n", encoding="utf-8")

    (wt_meta / "HEAD").unlink()
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "wt-feat")
    (wt_meta / "HEAD").symlink_to(external_head)
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "wt-feat")
    (wt_meta / "HEAD").unlink()
    (wt_meta / "HEAD").write_text("ref: refs/heads/feat\n", encoding="utf-8")

    (main_git / "HEAD").unlink()
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "wt-feat")
    (main_git / "HEAD").symlink_to(external_head)
    with pytest.raises(CliError, match="regular HEAD file"):
        resolve_host_repo_mount(dev_root, "wt-feat")
    (main_git / "HEAD").unlink()
    (main_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    # 5. Non-directory gitdir target rejected with ENOTDIR.
    not_a_dir_target = dev_root / "not-a-dir.git"
    not_a_dir_target.write_text("plain file\n", encoding="utf-8")
    file_git_repo = dev_root / "file-git-repo"
    file_git_repo.mkdir()
    (file_git_repo / ".git").write_text("gitdir: ../not-a-dir.git\n", encoding="utf-8")
    with pytest.raises(CliError, match="not a real directory"):
        resolve_host_repo_mount(dev_root, "file-git-repo")

    # 6. host_git_dir_id comes from os.fstat(host_git_fd) of the opened real directory,
    #    unaffected even if the path is replaced after the FD is opened.
    fd = os.open(main_git, os.O_RDONLY | os.O_DIRECTORY)
    try:
        expected_st = os.fstat(fd)
    finally:
        os.close(fd)
    expected_id = (expected_st.st_dev, expected_st.st_ino)

    spec = resolve_host_repo_mount(dev_root, "wt-feat")
    assert spec.host_git_dir == main_git.resolve()
    assert spec.host_git_dir_id == expected_id

    real_lstat = os.lstat
    replaced_once = False
    moved_main_git = outside / "moved-main-git"

    def swap_after_open_lstat(
        path: Any,
        *,
        dir_fd: int | None = None,
    ) -> os.stat_result:
        nonlocal replaced_once
        st = real_lstat(path, dir_fd=dir_fd)
        if dir_fd is not None and path == "HEAD" and not replaced_once:
            replaced_once = True
            # Move original main/.git aside and put a fresh directory at the same path.
            main_git.rename(moved_main_git)
            main_git.mkdir()
        return st

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", swap_after_open_lstat)
        spec_after_swap = resolve_host_repo_mount(dev_root, "wt-feat")
    assert replaced_once is True
    assert spec_after_swap.host_git_dir_id == expected_id
    # New directory at main_git has a different inode, confirming os.fstat(host_git_fd) was used.
    new_st = os.lstat(main_git)
    assert (new_st.st_dev, new_st.st_ino) != expected_id


def test_cmd_off_and_last_drop_fail_closed_teardown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    (dev_root / "alpha").mkdir()
    dropin_path = tmp_path / "run" / "apex-eyes.service.d" / "mounts.conf"

    def seed_dropin() -> None:
        write_dropin_atomic(
            dropin_path,
            render_mounts_dropin([resolve_host_repo_mount(dev_root, "alpha")]),
        )

    # 1. Funnel stop failure still stops service, removes drop-in, runs daemon-reload, exits 1.
    seed_dropin()
    ctl_funnel_fail = FakeSystemctl(service_active=True, funnel_active=True, stop_funnel_rc=1)
    out = io.StringIO()
    err = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "off"],
        systemctl=ctl_funnel_fail,
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert out.getvalue() == ""
    assert "stop apex-eyes-funnel.service failed" in err.getvalue()
    assert ctl_funnel_fail.calls == [
        ["stop", FUNNEL_UNIT],
        ["stop", SERVICE_UNIT],
        ["daemon-reload"],
    ]
    assert ctl_funnel_fail.service_active is False
    assert not dropin_path.exists()
    assert not dropin_path.parent.exists()

    # 2. Multi-step failure attempts all 4 steps and combines every error in stderr.
    seed_dropin()
    ctl_multi_fail = FakeSystemctl(
        service_active=True,
        funnel_active=True,
        stop_funnel_rc=1,
        stop_service_rc=1,
        daemon_reload_rc=1,
    )
    remove_called = False

    def failing_remove_dropin(_path: Path) -> None:
        nonlocal remove_called
        remove_called = True
        raise CliError("Failed to remove drop-in: permission denied")

    out = io.StringIO()
    err = io.StringIO()
    with monkeypatch.context() as mp:
        mp.setattr("apex_eyes.cli.remove_dropin", failing_remove_dropin)
        rc = run_cli(
            ["--dropin-path", str(dropin_path), "off"],
            systemctl=ctl_multi_fail,
            stdout=out,
            stderr=err,
        )
    assert rc == 1
    assert out.getvalue() == ""
    assert remove_called is True
    assert ctl_multi_fail.calls == [
        ["stop", FUNNEL_UNIT],
        ["stop", SERVICE_UNIT],
        ["daemon-reload"],
    ]
    err_text = err.getvalue()
    assert "stop apex-eyes-funnel.service failed" in err_text
    assert "stop apex-eyes.service failed" in err_text
    assert "Failed to remove drop-in: permission denied" in err_text
    assert "daemon-reload failed" in err_text

    # 3. Last-repo `drop` delegates to `cmd_off` and preserves fail-closed teardown.
    seed_dropin()
    ctl_drop_fail = FakeSystemctl(service_active=True, funnel_active=True, stop_funnel_rc=1)
    out = io.StringIO()
    err = io.StringIO()
    rc = run_cli(
        [
            "--dev-root",
            str(dev_root),
            "--dropin-path",
            str(dropin_path),
            "drop",
            "alpha",
        ],
        systemctl=ctl_drop_fail,
        stdout=out,
        stderr=err,
    )
    assert rc == 1
    assert out.getvalue() == ""
    assert "stop apex-eyes-funnel.service failed" in err.getvalue()
    assert ctl_drop_fail.calls == [
        ["is-active", SERVICE_UNIT],
        ["stop", FUNNEL_UNIT],
        ["stop", SERVICE_UNIT],
        ["daemon-reload"],
    ]
    assert ctl_drop_fail.service_active is False
    assert not dropin_path.exists()

    # 4. Exit code 5 (unit not loaded) on stop still succeeds cleanly.
    seed_dropin()
    ctl_rc5 = FakeSystemctl(stop_funnel_rc=5, stop_service_rc=5)
    out = io.StringIO()
    err = io.StringIO()
    rc = run_cli(
        ["--dropin-path", str(dropin_path), "off"],
        systemctl=ctl_rc5,
        stdout=out,
        stderr=err,
    )
    assert rc == 0, err.getvalue()
    assert "apex-eyes stopped" in out.getvalue()
    assert not dropin_path.exists()


def test_install_sh_swap_and_verify_and_cleanup_artifacts(tmp_path: Path) -> None:
    install_sh = REPO_ROOT / "deploy/install.sh"

    def make_runtime_dir(path: Path, version_tag: str, *, smoke_rc: int) -> None:
        bin_dir = path / ".venv" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        (path / "VERSION").write_text(version_tag, encoding="utf-8")
        py_stub = bin_dir / "python"
        py_stub.write_text(
            "#!/usr/bin/env bash\n"
            f'if [[ "$*" != "-I -c import apex_eyes" ]]; then exit 99; fi\n'
            f"exit {smoke_rc}\n",
            encoding="utf-8",
        )
        py_stub.chmod(0o755)

    def run_bash(snippet: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'set -euo pipefail; source "{install_sh}"; trap cleanup_install_artifacts EXIT; '
                + snippet,
                "bash",
                *args,
            ],
            env={"PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Upgrade pass: swaps stage -> install, passes smoke check, removes BACKUP_DIR.
    case1 = tmp_path / "case1-upgrade-pass"
    case1.mkdir()
    install1 = case1 / "apex-eyes"
    stage1 = case1 / "apex-eyes.stage.111111"
    make_runtime_dir(install1, "v1-old", smoke_rc=0)
    make_runtime_dir(stage1, "v2-new", smoke_rc=0)
    res1 = run_bash('swap_and_verify_install_dir "$1" "$2"', str(stage1), str(install1))
    assert res1.returncode == 0, res1.stderr
    assert (install1 / "VERSION").read_text(encoding="utf-8") == "v2-new"
    assert sorted(p.name for p in case1.iterdir()) == ["apex-eyes"]

    # 2. Upgrade post-swap smoke-check failure: rolls back BACKUP_DIR -> INSTALL_DIR cleanly.
    case2 = tmp_path / "case2-upgrade-rollback"
    case2.mkdir()
    install2 = case2 / "apex-eyes"
    stage2 = case2 / "apex-eyes.stage.222222"
    make_runtime_dir(install2, "v1-good", smoke_rc=0)
    make_runtime_dir(stage2, "v2-broken", smoke_rc=1)
    res2 = run_bash('swap_and_verify_install_dir "$1" "$2"', str(stage2), str(install2))
    assert res2.returncode != 0
    assert "smoke check failed" in res2.stderr
    assert (install2 / "VERSION").read_text(encoding="utf-8") == "v1-good"
    assert sorted(p.name for p in case2.iterdir()) == ["apex-eyes"]

    # 3. Fresh-install post-swap smoke-check failure: removes broken INSTALL_DIR, zero leftovers.
    case3 = tmp_path / "case3-fresh-fail"
    case3.mkdir()
    install3 = case3 / "apex-eyes"
    stage3 = case3 / "apex-eyes.stage.333333"
    make_runtime_dir(stage3, "v1-broken", smoke_rc=1)
    res3 = run_bash('swap_and_verify_install_dir "$1" "$2"', str(stage3), str(install3))
    assert res3.returncode != 0
    assert "smoke check failed" in res3.stderr
    assert not install3.exists()
    assert list(case3.iterdir()) == []

    # 4. cleanup_install_artifacts restores BACKUP_DIR when INSTALL_DIR is missing and cleans temps.
    case4 = tmp_path / "case4-cleanup-restore"
    case4.mkdir()
    install4 = case4 / "apex-eyes"
    backup4 = case4 / "apex-eyes.prev.444444"
    stage4 = case4 / "apex-eyes.stage.444444"
    failed4 = case4 / "apex-eyes.failed.444444"
    tmp_wrap4 = case4 / ".apex-eyes.wrap"
    tmp_env4 = case4 / ".apex-eyes.env"
    make_runtime_dir(backup4, "v1-backup", smoke_rc=0)
    stage4.mkdir()
    failed4.mkdir()
    tmp_wrap4.write_text("w", encoding="utf-8")
    tmp_env4.write_text("e", encoding="utf-8")
    res4 = run_bash(
        'INSTALL_DIR="$1"; BACKUP_DIR="$2"; STAGE_DIR="$3"; FAILED_DIR="$4"; '
        'TMP_WRAPPER="$5"; TMP_ENV="$6"; cleanup_install_artifacts',
        str(install4),
        str(backup4),
        str(stage4),
        str(failed4),
        str(tmp_wrap4),
        str(tmp_env4),
    )
    assert res4.returncode == 0, res4.stderr
    assert (install4 / "VERSION").read_text(encoding="utf-8") == "v1-backup"
    assert sorted(p.name for p in case4.iterdir()) == ["apex-eyes"]

    # 5. cleanup_install_artifacts removes orphaned BACKUP_DIR when INSTALL_DIR already exists.
    case5 = tmp_path / "case5-cleanup-orphan"
    case5.mkdir()
    install5 = case5 / "apex-eyes"
    backup5 = case5 / "apex-eyes.prev.555555"
    make_runtime_dir(install5, "v2-active", smoke_rc=0)
    make_runtime_dir(backup5, "v1-orphan", smoke_rc=0)
    res5 = run_bash(
        'INSTALL_DIR="$1"; BACKUP_DIR="$2"; cleanup_install_artifacts',
        str(install5),
        str(backup5),
    )
    assert res5.returncode == 0, res5.stderr
    assert (install5 / "VERSION").read_text(encoding="utf-8") == "v2-active"
    assert sorted(p.name for p in case5.iterdir()) == ["apex-eyes"]

    # 6. Swap failure when STAGE_DIR cannot be moved into INSTALL_DIR restores BACKUP_DIR.
    case6 = tmp_path / "case6-swap-mv-fail"
    case6.mkdir()
    install6 = case6 / "apex-eyes"
    missing_stage6 = case6 / "apex-eyes.stage.missing"
    make_runtime_dir(install6, "v1-safe", smoke_rc=0)
    res6 = run_bash('swap_and_verify_install_dir "$1" "$2"', str(missing_stage6), str(install6))
    assert res6.returncode != 0
    assert "failed to swap staged runtime" in res6.stderr
    assert (install6 / "VERSION").read_text(encoding="utf-8") == "v1-safe"
    assert sorted(p.name for p in case6.iterdir()) == ["apex-eyes"]


# ---------------------------------------------------------------------------
# 9. UNIT-22 Public-Repo Verification & Leak-Scan Hardening Tests
# ---------------------------------------------------------------------------


def test_check_sh_run_leak_scan_patterns_and_docs_portability(tmp_path: Path) -> None:
    check_sh = REPO_ROOT / "scripts/check.sh"
    check_text = check_sh.read_text(encoding="utf-8")
    assert "uv run --offline --frozen python" in check_text
    assert "/usr/bin/python3" not in check_text

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "uv sync --frozen" in readme_text
    assert "uv sync --offline --python /usr/bin/python3" in readme_text

    def run_scan_in(repo_dir: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [
                "/usr/bin/bash",
                "-c",
                f'set -euo pipefail; source "{check_sh}"; cd "$1"; run_leak_scan "$2"',
                "bash",
                str(repo_dir),
                sys.executable,
            ],
            env=_git_env(),
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Clean repo passes (including loopback IPv4, placeholders, and bare ULA prefix mention).
    clean_repo = tmp_path / "clean-repo"
    clean_repo.mkdir()
    _run_git(clean_repo, "init", "-b", "main")
    ula_prefix_only = "fd7a:" + "115c:" + "a1e0:"
    (clean_repo / "notes.md").write_text(
        f"Loopback 127.0.0.1 and 0.0.0.0 only.\n"
        f"Host placeholder: <APEX_MINI_TS_FQDN>\n"
        f"Prefix note without address suffix: `{ula_prefix_only}`\n",
        encoding="utf-8",
    )
    _run_git(clean_repo, "add", "notes.md")
    clean_res = run_scan_in(clean_repo)
    assert clean_res.returncode == 0, clean_res.stderr
    assert "Sensitive-data leak scan passed." in clean_res.stdout

    # 2. Each disallowed pattern fails the scan (constructed programmatically so this test file
    #    never contains a literal match itself).
    leak_cases = [
        (
            "hyphenated-sk-key",
            "TOKEN=" + "sk" + "-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx_1234\n",
            "disallowed secret/token literal",
        ),
        (
            "pgp-private-key-block",
            "-----" + "BEGIN PGP PRIVATE KEY BLOCK" + "-----\n",
            "disallowed PEM/PGP private key header",
        ),
        (
            "pem-private-key",
            "-----" + "BEGIN PRIVATE KEY" + "-----\n",
            "disallowed PEM/PGP private key header",
        ),
        (
            "tailscale-ipv6-ula-lower",
            "addr = " + "fd7a:" + "115c:" + "a1e0:" + ":1\n",
            "disallowed Tailscale IPv6 ULA literal",
        ),
        (
            "tailscale-ipv6-ula-upper",
            "addr = [" + "FD7A:" + "115C:" + "A1E0:" + "ab12::34]:443\n",
            "disallowed Tailscale IPv6 ULA literal",
        ),
    ]
    for case_name, content, expected_msg in leak_cases:
        leak_repo = tmp_path / f"leak-{case_name}"
        leak_repo.mkdir()
        _run_git(leak_repo, "init", "-b", "main")
        (leak_repo / "sample.txt").write_text(content, encoding="utf-8")
        _run_git(leak_repo, "add", "sample.txt")
        res = run_scan_in(leak_repo)
        assert res.returncode != 0, f"Expected leak scan failure for {case_name}"
        assert expected_msg in res.stderr, (
            f"Expected {expected_msg!r} in stderr for {case_name}, got: {res.stderr!r}"
        )
