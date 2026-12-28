"""Deterministic offline tests for admin CLI, mount resolution, OAuth helpers, and deploy assets."""

from __future__ import annotations

import io
import json
import os
import pwd
import shutil
import stat
import subprocess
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
    ) -> None:
        self.calls: list[list[str]] = []
        self.service_active = service_active
        self.funnel_active = funnel_active
        self.stop_rc = stop_rc

    def run(self, args: Sequence[str]) -> CommandResult:
        cmd = list(args)
        self.calls.append(cmd)
        if not cmd:
            return CommandResult(returncode=1, stderr="empty command")

        verb = cmd[0]
        if verb == "daemon-reload":
            return CommandResult(returncode=0)
        if verb == "restart" and len(cmd) == 2:
            if cmd[1] == SERVICE_UNIT:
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
                self.funnel_active = True
            return CommandResult(returncode=0)
        if verb == "stop" and len(cmd) == 2:
            if cmd[1] == SERVICE_UNIT:
                self.service_active = False
                self.funnel_active = False
            elif cmd[1] == FUNNEL_UNIT:
                self.funnel_active = False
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

    # Non-git directory and regular .git directory both produce repo-only mount.
    plain = dev_root / "plain-repo"
    plain.mkdir()
    assert resolve_host_repo_mount(dev_root, "plain-repo") == RepoMountSpec(
        slug="plain-repo", host_repo=plain.resolve(), host_git_dir=None
    )

    normal_git = dev_root / "normal-git"
    (normal_git / ".git").mkdir(parents=True)
    assert resolve_host_repo_mount(dev_root, "normal-git") == RepoMountSpec(
        slug="normal-git", host_repo=normal_git.resolve(), host_git_dir=None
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
    assert spec.slug == "wt-feature"
    assert spec.host_repo == wt_repo.resolve()
    assert spec.host_git_dir == (main_repo / ".git").resolve()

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
    assert direct_spec.host_git_dir == bare_git.resolve()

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
        )
        return rc, out.getvalue(), err.getvalue()

    # 1. `on beta alpha alpha` deduplicates, sorts, starts daemon + Funnel.
    rc, out, err = invoke("on", "beta", "alpha", "alpha")
    assert rc == 0, err
    assert "alpha, beta" in out
    assert "funnel=active" in out
    assert fake_ctl.calls == [
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["start", FUNNEL_UNIT],
    ]
    assert fake_ctl.service_active is True
    assert fake_ctl.funnel_active is True

    # 2. `status --json` reports active units and both mounts.
    fake_ctl.calls.clear()
    rc, out, err = invoke("status", "--json")
    assert rc == 0, err
    status_data = json.loads(out)
    assert status_data["service"]["active_state"] == "active"
    assert status_data["funnel"]["active_state"] == "active"
    assert [m["slug"] for m in status_data["mounts"]] == ["alpha", "beta"]

    # 3. `drop beta` while Funnel is active re-starts Funnel after service restart.
    fake_ctl.calls.clear()
    rc, out, err = invoke("drop", "beta")
    assert rc == 0, err
    assert fake_ctl.calls == [
        ["is-active", FUNNEL_UNIT],
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["start", FUNNEL_UNIT],
    ]
    assert [m.slug for m in parse_mounts_dropin(dropin_path.read_text(encoding="utf-8"))] == [
        "alpha"
    ]

    # 4. `on alpha beta --no-funnel` starts daemon and stops Funnel.
    fake_ctl.calls.clear()
    rc, out, err = invoke("on", "alpha", "beta", "--no-funnel")
    assert rc == 0, err
    assert "loopback only" in out
    assert fake_ctl.calls == [
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
        ["stop", FUNNEL_UNIT],
    ]
    assert fake_ctl.service_active is True
    assert fake_ctl.funnel_active is False

    # 5. `drop beta` while Funnel is inactive does NOT start Funnel.
    fake_ctl.calls.clear()
    rc, out, err = invoke("drop", "beta")
    assert rc == 0, err
    assert fake_ctl.calls == [
        ["is-active", FUNNEL_UNIT],
        ["daemon-reload"],
        ["restart", SERVICE_UNIT],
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
        "User=apexeyes",
        "Group=apexeyes",
        "SupplementaryGroups=apexdev",
        "EnvironmentFile=-/etc/apex-eyes/apex-eyes.env",
        "WorkingDirectory=/opt/apex-eyes",
        "ExecStart=/opt/apex-eyes/.venv/bin/python -m apex_eyes",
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

    for directive in (
        "BindsTo=apex-eyes.service",
        "After=apex-eyes.service tailscaled.service",
        "Requires=tailscaled.service",
        "Type=simple",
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
    assert "/usr/bin/python3" in install_text
    assert "/usr/local/sbin/apex-eyes" in install_text
    assert "systemctl enable" not in install_text

    # Uninstall must only rmdir /workspace and /workspace-git (never rm -rf /workspace).
    assert "rmdir /workspace" in uninstall_text
    assert "rmdir /workspace-git" in uninstall_text
    assert "rm -rf /workspace" not in uninstall_text
    assert "--purge" in uninstall_text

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
