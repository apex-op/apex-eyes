"""Concurrency tests verifying lock-free reads alongside live git commits and file writes."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path

import pytest

from apex_eyes.config import Settings
from apex_eyes.tools import ReadOnlyToolset


def _git_sync(cwd: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Live Agent",
        "GIT_AUTHOR_EMAIL": "agent@example.local",
        "GIT_COMMITTER_NAME": "Live Agent",
        "GIT_COMMITTER_EMAIL": "agent@example.local",
    }
    subprocess.run(  # noqa: S603
        ["/usr/bin/git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.anyio
async def test_lock_free_reads_concurrent_with_live_git_commits_and_writes(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "active-repo"
    repo.mkdir()

    _git_sync(repo, "init", "-q", "-b", "main")
    (repo / "stable.py").write_text(
        "CONCURRENT_NEEDLE = 'steady'\n" + ("# filler\n" * 20),
        encoding="utf-8",
    )
    (repo / "mutating.txt").write_text("iteration 0\n", encoding="utf-8")
    _git_sync(repo, "add", "-A")
    _git_sync(repo, "commit", "-q", "-m", "initial")

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
    )
    toolset = ReadOnlyToolset(settings)

    writer_done = asyncio.Event()
    writer_errors: list[str] = []

    def _live_writer_loop() -> None:
        try:
            for idx in range(1, 16):
                # Continuously mutate working tree and commit (acquiring index.lock).
                (repo / "mutating.txt").write_text(
                    f"iteration {idx}\nCONCURRENT_NEEDLE = {idx}\n",
                    encoding="utf-8",
                )
                (repo / "scratch.txt").write_text(f"scratch {idx}\n", encoding="utf-8")
                _git_sync(repo, "add", "mutating.txt")
                _git_sync(repo, "commit", "-q", "-m", f"live commit {idx}")
        except subprocess.CalledProcessError as exc:
            writer_errors.append(f"git writer failed: {exc.stderr or exc.stdout}")
        except Exception as exc:  # pragma: no cover - defensive capture
            writer_errors.append(repr(exc))

    async def _run_writer() -> None:
        try:
            await asyncio.to_thread(_live_writer_loop)
        finally:
            writer_done.set()

    read_counts = {"list": 0, "read": 0, "search": 0, "status": 0, "diff": 0}
    reader_errors: list[str] = []

    async def _reader_worker(worker_id: int) -> None:
        expected_stamp = "[apex-eyes · repo: active-repo · branch: main]"
        step = 0
        while not writer_done.is_set() or step < 3:
            step += 1
            try:
                mode = (worker_id + step) % 5
                if mode == 0:
                    out = await toolset.list_workspace(repo="active-repo")
                    assert out.splitlines()[0] == expected_stamp
                    assert "stable.py" in out
                    read_counts["list"] += 1
                elif mode == 1:
                    out = await toolset.read_file("stable.py", repo="active-repo")
                    assert out.splitlines()[0] == expected_stamp
                    assert "CONCURRENT_NEEDLE" in out
                    read_counts["read"] += 1
                elif mode == 2:
                    out = await toolset.search_code("CONCURRENT_NEEDLE", repo="active-repo")
                    assert out.splitlines()[0] == expected_stamp
                    assert "stable.py:1:" in out
                    read_counts["search"] += 1
                elif mode == 3:
                    out = await toolset.git_status(repo="active-repo")
                    assert out.splitlines()[0] == expected_stamp
                    assert "index.lock" not in out
                    read_counts["status"] += 1
                else:
                    out = await toolset.git_diff(repo="active-repo")
                    assert out.splitlines()[0] == expected_stamp
                    assert "index.lock" not in out
                    read_counts["diff"] += 1
            except Exception as exc:
                reader_errors.append(f"worker {worker_id} step {step}: {exc!r}")
                break

    await asyncio.gather(
        _run_writer(),
        *(_reader_worker(i) for i in range(5)),
    )

    assert writer_errors == []
    assert reader_errors == []
    assert all(count >= 2 for count in read_counts.values())
    # Verify no stray index.lock remained after concurrent execution.
    assert not (repo / ".git" / "index.lock").exists()
