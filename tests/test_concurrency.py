"""Concurrency tests verifying lock-free reads alongside live git commits and file writes."""

from __future__ import annotations

import asyncio
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path, PurePosixPath

import pytest

import apex_eyes.tools as tools_mod
from apex_eyes.config import Settings
from apex_eyes.security import open_dir_nofollow, open_file_nofollow
from apex_eyes.tools import ReadOnlyToolset
from apex_eyes.workspace import (
    DEFAULT_GIT_MAX_STDERR_BYTES,
    resolve_git_context,
    resolve_repo,
    run_git_readonly,
)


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


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(stat.S_IRWXU)
    return path


@pytest.mark.anyio
async def test_stderr_over_128kib_drains_without_pipe_deadlock(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "noisy-repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "sample.py").write_text("NEEDLE = 1\n", encoding="utf-8")

    # Fake git writing >128 KiB to stderr before writing stdout (exceeds 64 KiB pipe buffer).
    noisy_git = _write_exec_script(
        tmp_path / "fake_git.py",
        (
            "import sys\n"
            "sys.stderr.write('E' * 200_000)\n"
            "sys.stderr.flush()\n"
            "sys.stdout.write('main\\n')\n"
            "sys.stdout.flush()\n"
        ),
    )
    noisy_rg = _write_exec_script(
        tmp_path / "fake_rg.py",
        (
            "import sys\n"
            "sys.stderr.write('W' * 200_000)\n"
            "sys.stderr.flush()\n"
            "sys.stdout.write('sample.py\\x001:NEEDLE = 1\\n')\n"
            "sys.stdout.flush()\n"
        ),
    )

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
        git_bin=str(noisy_git),
        rg_bin=str(noisy_rg),
    )
    mounted = resolve_repo(settings, "noisy-repo")
    git_ctx = resolve_git_context(settings, mounted)
    assert git_ctx is not None

    git_res = await asyncio.wait_for(
        run_git_readonly(settings, git_ctx, ["status"]),
        timeout=5.0,
    )
    assert git_res.returncode == 0
    assert git_res.stdout == "main\n"
    assert len(git_res.stderr.encode("utf-8")) == DEFAULT_GIT_MAX_STDERR_BYTES

    toolset = ReadOnlyToolset(settings)
    search_out = await asyncio.wait_for(
        toolset.search_code("NEEDLE", repo="noisy-repo"),
        timeout=5.0,
    )
    assert search_out.splitlines()[0] == "[apex-eyes · repo: noisy-repo · branch: main]"
    assert "sample.py:1:NEEDLE = 1" in search_out


@pytest.mark.anyio
async def test_shared_subprocess_semaphore_and_rg_threads_flag(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "capped-repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "sample.py").write_text("TARGET = 42\n", encoding="utf-8")

    state_file = tmp_path / "concurrency_state.txt"
    lock_file = tmp_path / "concurrency.lock"
    rg_args_file = tmp_path / "rg_args.txt"
    state_file.write_text("0 0\n", encoding="utf-8")

    tracker_prefix = (
        "import fcntl, sys, time\n"
        f"lock_path = {str(lock_file)!r}\n"
        f"state_path = {str(state_file)!r}\n"
        "def bump(delta):\n"
        "    with open(lock_path, 'a+') as lf:\n"
        "        fcntl.flock(lf, fcntl.LOCK_EX)\n"
        "        cur, peak = map(int, open(state_path).read().split())\n"
        "        cur += delta\n"
        "        if cur > peak:\n"
        "            peak = cur\n"
        "        with open(state_path, 'w') as sf:\n"
        "            sf.write(f'{cur} {peak}\\n')\n"
        "bump(1)\n"
        "try:\n"
        "    time.sleep(0.08)\n"
    )
    tracker_suffix = "finally:\n    bump(-1)\n"

    fake_git = _write_exec_script(
        tmp_path / "tracked_git.py",
        tracker_prefix
        + "    args = sys.argv[1:]\n"
        + "    if 'symbolic-ref' in args:\n"
        + "        sys.stdout.write('main\\n')\n"
        + "    elif 'status' in args:\n"
        + "        sys.stdout.write('# branch.head main\\n')\n"
        + "    elif 'log' in args:\n"
        + "        sys.stdout.write('abc1234 initial\\n')\n"
        + "    else:\n"
        + "        sys.stdout.write('')\n"
        + tracker_suffix,
    )
    fake_rg = _write_exec_script(
        tmp_path / "tracked_rg.py",
        tracker_prefix
        + f"    with open({str(rg_args_file)!r}, 'a') as af:\n"
        + "        af.write('\\n'.join(sys.argv[1:]) + '\\n---\\n')\n"
        + "    sys.stdout.write('sample.py\\x001:TARGET = 42\\n')\n"
        + tracker_suffix,
    )

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
        git_bin=str(fake_git),
        rg_bin=str(fake_rg),
        max_concurrent_subprocesses=2,
    )
    toolset = ReadOnlyToolset(settings)

    results = await asyncio.gather(
        toolset.search_code("TARGET", repo="capped-repo"),
        toolset.search_code("TARGET", repo="capped-repo"),
        toolset.git_status(repo="capped-repo"),
        toolset.git_status(repo="capped-repo"),
        toolset.git_diff(repo="capped-repo"),
        toolset.git_diff(repo="capped-repo"),
    )
    assert len(results) == 6
    expected_stamp = "[apex-eyes · repo: capped-repo · branch: main]"
    assert all(r.splitlines()[0] == expected_stamp for r in results)

    cur, peak = map(int, state_file.read_text(encoding="utf-8").split())
    assert cur == 0
    assert peak == 2

    recorded_rg_args = rg_args_file.read_text(encoding="utf-8").splitlines()
    assert "--threads=2" in recorded_rg_args


@pytest.mark.anyio
async def test_event_loop_remains_responsive_during_read_file_and_list_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "fs-repo"
    repo.mkdir()
    (repo / "hello.txt").write_text("hello world\n", encoding="utf-8")

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
    )
    toolset = ReadOnlyToolset(settings)

    main_tid = threading.get_ident()
    seen_tids: dict[str, int] = {}

    real_open_dir = open_dir_nofollow
    real_open_file = open_file_nofollow

    def slow_open_dir(root: Path, rel: PurePosixPath) -> int:
        seen_tids["list"] = threading.get_ident()
        time.sleep(0.08)
        return real_open_dir(root, rel)

    def slow_open_file(root: Path, rel: PurePosixPath) -> tuple[int, os.stat_result]:
        seen_tids["read"] = threading.get_ident()
        time.sleep(0.08)
        return real_open_file(root, rel)

    monkeypatch.setattr(tools_mod, "open_dir_nofollow", slow_open_dir)
    monkeypatch.setattr(tools_mod, "open_file_nofollow", slow_open_file)

    ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            ticks += 1
            await asyncio.sleep(0.01)

    hb = asyncio.create_task(heartbeat())
    try:
        listed, content = await asyncio.gather(
            toolset.list_workspace(repo="fs-repo"),
            toolset.read_file("hello.txt", repo="fs-repo"),
        )
    finally:
        stop.set()
        await hb

    assert "hello.txt" in listed
    assert "1: hello world" in content
    assert seen_tids["list"] != main_tid
    assert seen_tids["read"] != main_tid
    assert ticks >= 4
