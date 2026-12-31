"""Functional & Streamable HTTP tests for the 5 strictly read-only MCP tools."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from starlette.types import ASGIApp, Message

from apex_eyes.app import create_app
from apex_eyes.config import Settings
from apex_eyes.storage import OAuthStore
from apex_eyes.tools import (
    DIFF_MAX_BYTES,
    GIT_STATUS_MAX_LOCAL_BRANCHES,
    LIST_COLLAPSED_DIRS,
    LIST_HARD_MAX_DEPTH,
    LIST_MAX_PATHS,
    LIST_MAX_VISITED_ENTRIES,
    LIST_WALL_CLOCK_BUDGET_SECONDS,
    READ_MAX_BYTES,
    READ_MAX_LINES,
    SEARCH_MAX_BYTES,
    SEARCH_MAX_MATCHES,
    ReadOnlyToolset,
)


@asynccontextmanager
async def _run_lifespan(app: ASGIApp) -> AsyncIterator[None]:
    startup_complete = asyncio.Event()
    shutdown_trigger = asyncio.Event()
    shutdown_complete = asyncio.Event()
    lifespan_error: list[BaseException] = []

    async def receive() -> Message:
        if not startup_complete.is_set():
            return {"type": "lifespan.startup"}
        await shutdown_trigger.wait()
        return {"type": "lifespan.shutdown"}

    async def send(message: Message) -> None:
        msg_type = message["type"]
        if msg_type == "lifespan.startup.complete":
            startup_complete.set()
        elif msg_type == "lifespan.shutdown.complete":
            shutdown_complete.set()
        elif msg_type in {"lifespan.startup.failed", "lifespan.shutdown.failed"}:
            lifespan_error.append(RuntimeError(str(message.get("message", msg_type))))
            startup_complete.set()
            shutdown_complete.set()

    async def _run_app() -> None:
        await app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send)

    task: asyncio.Task[None] = asyncio.create_task(_run_app())
    await startup_complete.wait()
    if lifespan_error:
        await task
        raise lifespan_error[0]
    try:
        yield
    finally:
        shutdown_trigger.set()
        await shutdown_complete.wait()
        await task
        if lifespan_error:
            raise lifespan_error[0]


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.local",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.local",
    }
    res = subprocess.run(  # noqa: S603
        ["/usr/bin/git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout


def _init_repo(repo_dir: Path, *, branch: str = "main", commit: bool = True) -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-q", "-b", branch)
    if commit:
        (repo_dir / "README.md").write_text("# Demo Repo\nLine two\n", encoding="utf-8")
        (repo_dir / "src").mkdir(exist_ok=True)
        (repo_dir / "src" / "app.py").write_text(
            'def greet(name: str) -> str:\n    return f"hello {name}"\n',
            encoding="utf-8",
        )
        _git(repo_dir, "add", "-A")
        _git(repo_dir, "commit", "-q", "-m", "initial commit")
    return repo_dir


def _make_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir(exist_ok=True)
    ws_git.mkdir(exist_ok=True)
    return Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
    )


def _parse_mcp_response(resp: httpx.Response) -> dict[str, Any]:
    content_type = resp.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        data: dict[str, Any] = resp.json()
        return data
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            parsed: dict[str, Any] = json.loads(line[len("data:") :].strip())
            return parsed
    raise AssertionError(f"No JSON/SSE payload in response: {resp.text!r}")


@pytest.mark.anyio
async def test_list_workspace_depth_collapse_cap_and_multi_repo(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "alpha", branch="main")
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n")
    (repo / "a" / "b" / "c" / "d" / "e").mkdir(parents=True)
    (repo / "a" / "b" / "c" / "d" / "deep.txt").write_text("deep\n")
    (repo / "a" / "b" / "c" / "d" / "e" / "too_deep.txt").write_text("too deep\n")

    toolset = ReadOnlyToolset(settings)

    # Single repo auto-selected, root ("", ".") defaults to max_depth=1, node_modules collapsed.
    for root_path in ("", "."):
        out = await toolset.list_workspace(path=root_path)
        lines = out.splitlines()
        assert lines[0] == "[apex-eyes · repo: alpha · branch: main]"
        assert "README.md" in lines
        assert "src/" in lines
        assert "src/app.py" not in out
        assert "node_modules/ (collapsed)" in lines
        assert "node_modules/pkg/index.js" not in out
        assert "a/" in lines
        assert "a/b/" not in out

    # Non-empty subpath defaults to max_depth=2.
    sub_out = await toolset.list_workspace(path="a")
    assert "a/b/" in sub_out
    assert "a/b/c/" in sub_out
    assert "a/b/c/d/" not in sub_out

    # Explicit max_depth=5 reveals depth-5 file, while depth-6 stays hidden.
    deep_out = await toolset.list_workspace(max_depth=5)
    assert "a/b/c/d/deep.txt" in deep_out
    assert "a/b/c/d/e/too_deep.txt" not in deep_out

    # Explicit max_depth > 5 clamps to LIST_HARD_MAX_DEPTH (5).
    assert LIST_HARD_MAX_DEPTH == 5
    clamped_out = await toolset.list_workspace(max_depth=10)
    assert "a/b/c/d/deep.txt" in clamped_out
    assert "a/b/c/d/e/too_deep.txt" not in clamped_out

    # Explicitly targeting collapsed dir lists its children (with subpath default depth=2).
    nm_out = await toolset.list_workspace(path="node_modules")
    assert "node_modules/pkg/index.js" in nm_out

    # Invalid max_depth rejected.
    with pytest.raises(ToolError, match="max_depth"):
        await toolset.list_workspace(max_depth=0)

    # Multi-repo index when >1 repos mounted and repo omitted.
    _init_repo(settings.workspace_root / "beta", branch="dev")
    multi_out = await toolset.list_workspace()
    assert multi_out.splitlines()[0] == "[apex-eyes · repo: workspace · branch: multi]"
    assert "- alpha (branch: main)" in multi_out
    assert "- beta (branch: dev)" in multi_out

    # Non-list tool requires explicit repo when >1 mounted.
    with pytest.raises(ToolError, match="alpha, beta"):
        await toolset.read_file("README.md")

    # Explicit repo succeeds.
    beta_read = await toolset.read_file("README.md", repo="beta")
    assert beta_read.splitlines()[0] == "[apex-eyes · repo: beta · branch: dev]"

    # Hard cap of 500 paths returns sorted partial output + explicit footer.
    many_dir = repo / "many"
    many_dir.mkdir()
    for i in range(LIST_MAX_PATHS + 35):
        (many_dir / f"f_{i:04d}.txt").write_text("x\n")
    capped = await toolset.list_workspace(repo="alpha", path="many")
    assert f"limit of {LIST_MAX_PATHS} paths" in capped
    listed_files = [ln for ln in capped.splitlines() if ln.startswith("many/f_")]
    assert len(listed_files) == LIST_MAX_PATHS
    assert listed_files == sorted(listed_files)


@pytest.mark.anyio
async def test_list_workspace_expanded_collapsed_dirs_vs_normal_dirs(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "web", branch="main")

    expected_new_collapsed = (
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
    )
    assert ".git" not in LIST_COLLAPSED_DIRS
    for dirname in expected_new_collapsed:
        assert dirname in LIST_COLLAPSED_DIRS
        (repo / dirname / "nested").mkdir(parents=True)
        (repo / dirname / "nested" / "artifact.js").write_text("built\n")

    for normal_dir in ("src", "out", "tests", "docs"):
        assert normal_dir not in LIST_COLLAPSED_DIRS
        (repo / normal_dir).mkdir(exist_ok=True)
        (repo / normal_dir / "keep.txt").write_text("keep\n")

    toolset = ReadOnlyToolset(settings)

    # Walk at max_depth=3 collapses heavy dirs while traversing normal project dirs.
    walk = await toolset.list_workspace(max_depth=3)
    walk_lines = set(walk.splitlines())
    for dirname in expected_new_collapsed:
        assert f"{dirname}/ (collapsed)" in walk_lines
        assert f"{dirname}/nested/artifact.js" not in walk
    for normal_dir in ("src", "out", "tests", "docs"):
        assert f"{normal_dir}/" in walk_lines
        assert f"{normal_dir}/ (collapsed)" not in walk_lines
        assert f"{normal_dir}/keep.txt" in walk_lines

    # Explicitly targeting a collapsed directory lists its children.
    for target in (".next", "dist", "target", ".remotion"):
        targeted = await toolset.list_workspace(path=target)
        assert f"{target}/nested/" in targeted
        assert f"{target}/nested/artifact.js" in targeted


@pytest.mark.anyio
async def test_list_workspace_bfs_order_visited_cap_and_wall_clock_budget(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "large", branch="main")

    # 1. Level-order BFS visits depth-1 siblings before depth-2 entries under path cap.
    bfs_root = repo / "bfs"
    (bfs_root / "a_first").mkdir(parents=True)
    for i in range(LIST_MAX_PATHS + 10):
        (bfs_root / "a_first" / f"child_{i:04d}.txt").write_text("x\n")
    (bfs_root / "z_sibling.txt").write_text("top-level sibling\n")

    toolset = ReadOnlyToolset(settings)
    bfs_out = await toolset.list_workspace(path="bfs", max_depth=2)
    assert "bfs/z_sibling.txt" in bfs_out
    assert f"limit of {LIST_MAX_PATHS} paths" in bfs_out
    body_entries = [ln for ln in bfs_out.splitlines()[1:] if not ln.startswith("[")]
    assert body_entries == sorted(body_entries)
    assert len(body_entries) == LIST_MAX_PATHS

    # 2. 2,500 visited-entry cap fires even when emitted paths stay well below 500.
    blocked_flood = repo / "blocked_flood"
    blocked_flood.mkdir()
    (blocked_flood / "visible_a.txt").write_text("ok\n")
    (blocked_flood / "visible_b.txt").write_text("ok\n")
    for i in range(LIST_MAX_VISITED_ENTRIES + 25):
        (blocked_flood / f".env.item_{i:04d}").write_text("SECRET=1\n")

    visited_out = await toolset.list_workspace(path="blocked_flood", max_depth=1)
    assert f"scan limit of {LIST_MAX_VISITED_ENTRIES} visited entries" in visited_out
    assert "[omitted " in visited_out
    assert ".env.item_" not in visited_out

    # Truncated-empty output (all visited entries blocked) must NOT say "(empty directory)".
    all_blocked = repo / "all_blocked"
    all_blocked.mkdir()
    for i in range(LIST_MAX_VISITED_ENTRIES + 10):
        (all_blocked / f".env.only_{i:04d}").write_text("SECRET=1\n")
    all_blocked_out = await toolset.list_workspace(path="all_blocked", max_depth=1)
    assert f"scan limit of {LIST_MAX_VISITED_ENTRIES} visited entries" in all_blocked_out
    assert "(empty directory)" not in all_blocked_out

    # 3. 4,000ms monotonic wall-clock budget returns sorted partial output + explicit footer.
    timed_dir = repo / "timed"
    timed_dir.mkdir()
    for i in range(20):
        (timed_dir / f"item_{i:02d}.txt").write_text("x\n")

    ticks = [0.0, 0.5, 1.0, 1.5, 2.0, 2.5, LIST_WALL_CLOCK_BUDGET_SECONDS + 0.1]
    tick_idx = 0

    def fake_monotonic() -> float:
        nonlocal tick_idx
        val = ticks[min(tick_idx, len(ticks) - 1)]
        tick_idx += 1
        return val

    timed_toolset = ReadOnlyToolset(settings, monotonic_clock=fake_monotonic)
    timed_out = await timed_toolset.list_workspace(path="timed", max_depth=1)
    assert f"exceeded {int(LIST_WALL_CLOCK_BUDGET_SECONDS * 1000)}ms wall-clock budget" in timed_out
    timed_entries = [ln for ln in timed_out.splitlines()[1:] if not ln.startswith("[")]
    assert len(timed_entries) > 0
    assert timed_entries == sorted(timed_entries)

    # Immediate timeout (0 entries emitted) must NOT mislabel as "(empty directory)".
    immediate_ticks = [10.0, 10.0 + LIST_WALL_CLOCK_BUDGET_SECONDS + 1.0]
    imm_idx = 0

    def immediate_timeout_clock() -> float:
        nonlocal imm_idx
        val = immediate_ticks[min(imm_idx, len(immediate_ticks) - 1)]
        imm_idx += 1
        return val

    imm_toolset = ReadOnlyToolset(settings, monotonic_clock=immediate_timeout_clock)
    imm_out = await imm_toolset.list_workspace(path="timed", max_depth=1)
    assert f"exceeded {int(LIST_WALL_CLOCK_BUDGET_SECONDS * 1000)}ms wall-clock budget" in imm_out
    assert "(empty directory)" not in imm_out


@pytest.mark.anyio
async def test_read_file_ranges_caps_and_mtime_drift(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "demo", branch="main")

    now = 1_700_000_000.0
    toolset = ReadOnlyToolset(settings, clock=lambda: now)

    # Fresh file (<2s mtime drift) emits concurrency note.
    fresh_file = repo / "fresh.txt"
    fresh_file.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
    os.utime(fresh_file, (now - 0.5, now - 0.5))

    fresh_out = await toolset.read_file("fresh.txt", start_line=2, end_line=3)
    assert fresh_out.splitlines()[0] == "[apex-eyes · repo: demo · branch: main]"
    assert "<2s ago" in fresh_out
    assert "2: beta" in fresh_out
    assert "3: gamma" in fresh_out
    assert "1: alpha" not in fresh_out

    # Backdated file does NOT emit drift note.
    old_file = repo / "old.txt"
    old_file.write_text("line1\nline2\n", encoding="utf-8")
    os.utime(old_file, (now - 60.0, now - 60.0))
    old_out = await toolset.read_file("old.txt")
    assert "<2s ago" not in old_out
    assert "1: line1" in old_out

    # 400-line hard cap.
    long_file = repo / "long.txt"
    long_file.write_text("\n".join(f"row-{i}" for i in range(1, 550)) + "\n", encoding="utf-8")
    os.utime(long_file, (now - 60.0, now - 60.0))
    long_out = await toolset.read_file("long.txt")
    assert f"limit of {READ_MAX_LINES} lines" in long_out
    assert "400: row-400" in long_out
    assert "401: row-401" not in long_out
    assert len(long_out.encode("utf-8")) <= READ_MAX_BYTES

    # 48 KiB byte cap (even under 400 lines).
    wide_file = repo / "wide.txt"
    wide_file.write_text("\n".join("A" * 500 for _ in range(200)) + "\n", encoding="utf-8")
    os.utime(wide_file, (now - 60.0, now - 60.0))
    wide_out = await toolset.read_file("wide.txt")
    assert "limit of 48 KiB" in wide_out
    assert len(wide_out.encode("utf-8")) <= READ_MAX_BYTES

    # Invalid line ranges rejected.
    with pytest.raises(ToolError, match="start_line"):
        await toolset.read_file("old.txt", start_line=0)
    with pytest.raises(ToolError, match="end_line"):
        await toolset.read_file("old.txt", start_line=5, end_line=3)


@pytest.mark.anyio
async def test_read_file_large_newline_free_bounds(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "minified", branch="main")
    now = 1_700_000_000.0
    toolset = ReadOnlyToolset(settings, clock=lambda: now)

    # Medium newline-free file (~128 KiB): start_line=1 clips cleanly to <=48 KiB;
    # start_line=2 scans cleanly without buffering and reports 1 line.
    med_file = repo / "bundle.min.js"
    med_file.write_bytes(b"X" * (128 * 1024))
    os.utime(med_file, (now - 60.0, now - 60.0))

    med_out = await toolset.read_file("bundle.min.js", start_line=1)
    assert med_out.splitlines()[0] == "[apex-eyes · repo: minified · branch: main]"
    assert "limit of 48 KiB" in med_out
    assert "1: XXXXX" in med_out
    assert len(med_out.encode("utf-8")) <= READ_MAX_BYTES

    past_eof = await toolset.read_file("bundle.min.js", start_line=2)
    assert "beyond end of file: 1 lines" in past_eof

    # Oversized newline-free file (11 MiB > READ_MAX_SCAN_BYTES):
    # start_line=1 stops at ~48 KiB cleanly; start_line=2 triggers the 10 MiB scan limit.
    huge_file = repo / "huge.min.js"
    huge_file.write_bytes(b"Z" * (11 * 1024 * 1024))
    os.utime(huge_file, (now - 60.0, now - 60.0))

    huge_start1 = await toolset.read_file("huge.min.js", start_line=1)
    assert "limit of 48 KiB" in huge_start1
    assert len(huge_start1.encode("utf-8")) <= READ_MAX_BYTES

    with pytest.raises(ToolError, match="10 MiB scan limit"):
        await toolset.read_file("huge.min.js", start_line=2)


@pytest.mark.anyio
async def test_search_code_literal_regex_case_glob_and_caps(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "code", branch="main")
    (repo / "src" / "expr.py").write_text(
        "val = arr[0].calc(a+b)\nOTHER = 42\nitem_123 = True\n",
        encoding="utf-8",
    )
    (repo / "notes.md").write_text("val = arr[0].calc(a+b)\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # Literal fixed-string (-F) default handles regex metacharacters cleanly.
    lit_out = await toolset.search_code("arr[0].calc(a+b)")
    assert lit_out.splitlines()[0] == "[apex-eyes · repo: code · branch: main]"
    assert "src/expr.py:1:" in lit_out
    assert "notes.md:1:" in lit_out

    # Glob filter scopes to .py only.
    glob_out = await toolset.search_code("arr[0].calc(a+b)", glob="*.py")
    assert "src/expr.py:1:" in glob_out
    assert "notes.md" not in glob_out

    # Regex mode.
    rx_out = await toolset.search_code(r"item_\d+", regex=True)
    assert "src/expr.py:3:" in rx_out

    # Case sensitivity.
    ci_out = await toolset.search_code("other", case_sensitive=False)
    assert "OTHER = 42" in ci_out
    cs_out = await toolset.search_code("other", case_sensitive=True)
    assert "(no matches)" in cs_out

    # 60-match hard cap.
    many_matches = repo / "src" / "many.txt"
    many_matches.write_text("\n".join(f"NEEDLE_TOKEN line {i}" for i in range(120)) + "\n")
    capped_matches = await toolset.search_code("NEEDLE_TOKEN", path="src/many.txt")
    assert f"limit of {SEARCH_MAX_MATCHES} matches" in capped_matches
    assert len(capped_matches.encode("utf-8")) <= SEARCH_MAX_BYTES
    hit_lines = [ln for ln in capped_matches.splitlines() if ln.startswith("src/many.txt:")]
    assert len(hit_lines) == SEARCH_MAX_MATCHES

    # 32 KiB byte cap (long nested path + 220-char lines hit 32 KiB before 60 matches).
    deep_dir = repo / ("a" * 80) / ("b" * 80) / ("c" * 80) / ("d" * 80) / ("e" * 80) / ("f" * 80)
    deep_dir.mkdir(parents=True)
    wide_search = deep_dir / ("long_filename_" + ("z" * 120) + ".txt")
    wide_search.write_text(
        "\n".join(f"BYTECAP_NEEDLE_{i:02d}_" + ("Q" * 190) for i in range(55)) + "\n",
        encoding="utf-8",
    )
    byte_capped = await toolset.search_code("BYTECAP_NEEDLE_")
    assert "limit of 32 KiB" in byte_capped
    assert len(byte_capped.encode("utf-8")) <= SEARCH_MAX_BYTES


@pytest.mark.anyio
async def test_git_status_and_git_diff_lockfiles_cap_and_detached_head(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "proj", branch="main")
    (repo / "uv.lock").write_text("version = 1\n")
    (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add lockfiles")

    # Modify tracked code + lockfiles, plus add an untracked file.
    (repo / "src" / "app.py").write_text(
        'def greet(name: str) -> str:\n    return f"hi {name}!"\n',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text("version = 2\n")
    (repo / "package-lock.json").write_text('{"lockfileVersion": 4}\n')
    (repo / "untracked.txt").write_text("hello\n")

    toolset = ReadOnlyToolset(settings)

    # git_status shows porcelain v2 + recent commits.
    status_out = await toolset.git_status()
    assert status_out.splitlines()[0] == "[apex-eyes · repo: proj · branch: main]"
    assert "# branch.head main" in status_out
    assert "src/app.py" in status_out
    assert "? untracked.txt" in status_out
    assert "add lockfiles" in status_out
    assert "initial commit" in status_out

    # git_diff excludes lockfiles by default and prepends --stat.
    diff_default = await toolset.git_diff()
    assert diff_default.splitlines()[0] == "[apex-eyes · repo: proj · branch: main]"
    assert "Diff summary:" in diff_default
    assert "src/app.py" in diff_default
    assert "uv.lock" not in diff_default
    assert "package-lock.json" not in diff_default

    # include_lockfiles=True includes lockfiles.
    diff_with_locks = await toolset.git_diff(include_lockfiles=True)
    assert "uv.lock" in diff_with_locks
    assert "package-lock.json" in diff_with_locks

    # staged=True shows staged diff only.
    _git(repo, "add", "src/app.py")
    diff_staged = await toolset.git_diff(staged=True)
    assert "hi {name}!" in diff_staged

    # base ref comparison.
    diff_base = await toolset.git_diff(base="HEAD~1", path="src/app.py")
    assert "hi {name}!" in diff_base

    # 64 KiB diff cap.
    (repo / "huge.txt").write_text("\n".join(f"line-{i:05d}-" + ("X" * 90) for i in range(1200)))
    _git(repo, "add", "huge.txt")
    huge_diff = await toolset.git_diff(staged=True)
    assert "exceeded 64 KiB limit" in huge_diff
    assert len(huge_diff.encode("utf-8")) <= DIFF_MAX_BYTES

    # Detached HEAD branch stamp.
    _git(repo, "commit", "-q", "-m", "commit changes")
    sha = _git(repo, "rev-parse", "--short", "HEAD").strip()
    _git(repo, "checkout", "-q", "--detach", "HEAD")
    detached_status = await toolset.git_status()
    assert detached_status.splitlines()[0] == f"[apex-eyes · repo: proj · branch: detached@{sha}]"

    # Unborn HEAD repo handled cleanly.
    unborn = _init_repo(settings.workspace_root / "fresh-git", branch="main", commit=False)
    (unborn / "first.txt").write_text("hi\n")
    unborn_status = await toolset.git_status(repo="fresh-git")
    assert unborn_status.splitlines()[0] == "[apex-eyes · repo: fresh-git · branch: main]"
    assert "(no commits yet)" in unborn_status
    assert "Local branches (most recent, max 8):\n(none)" in unborn_status

    # Non-git dir handled cleanly.
    plain = settings.workspace_root / "plain-dir"
    plain.mkdir()
    (plain / "doc.txt").write_text("hello\n")
    plain_list = await toolset.list_workspace(repo="plain-dir")
    assert plain_list.splitlines()[0] == "[apex-eyes · repo: plain-dir · branch: none]"
    with pytest.raises(ToolError, match="not a git repository"):
        await toolset.git_status(repo="plain-dir")


@pytest.mark.anyio
async def test_linked_worktree_resolution_via_workspace_git(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)

    # Create a real repo + linked worktree outside workspace_root, then simulate bind-mounts:
    # /workspace/<slug> -> worktree working dir
    # /workspace-git/<slug> -> parent repo .git directory
    host_area = tmp_path / "host"
    main_repo = _init_repo(host_area / "main-repo", branch="main")
    worktree_dir = host_area / "wt-feature"
    _git(main_repo, "worktree", "add", "-q", "-b", "feat/worktree-test", str(worktree_dir))
    (worktree_dir / "src" / "app.py").write_text(
        'def greet(name: str) -> str:\n    return f"worktree {name}"\n',
        encoding="utf-8",
    )

    shutil.copytree(worktree_dir, settings.workspace_root / "wt-feature")
    shutil.copytree(main_repo / ".git", settings.workspace_git_root / "wt-feature")
    # Remove original host paths to prove git never falls back outside /workspace & /workspace-git.
    shutil.rmtree(host_area)

    toolset = ReadOnlyToolset(settings)

    list_out = await toolset.list_workspace(repo="wt-feature")
    assert list_out.splitlines()[0] == "[apex-eyes · repo: wt-feature · branch: feat/worktree-test]"

    status_out = await toolset.git_status(repo="wt-feature")
    assert (
        status_out.splitlines()[0] == "[apex-eyes · repo: wt-feature · branch: feat/worktree-test]"
    )
    assert "src/app.py" in status_out

    diff_out = await toolset.git_diff(repo="wt-feature")
    assert diff_out.splitlines()[0] == "[apex-eyes · repo: wt-feature · branch: feat/worktree-test]"
    assert "worktree {name}" in diff_out


@pytest.mark.anyio
async def test_git_status_truncated_stdout_drops_partial_line_and_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apex_eyes.tools as tools_mod
    from apex_eyes.workspace import GitCommandResult, GitContext, run_git_readonly

    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "busy", branch="main")
    (repo / "a_safe.txt").write_text("ok\n", encoding="utf-8")
    (repo / "b_secret.pem").write_text("key\n", encoding="utf-8")
    # Many untracked files so real git status exceeds a small stdout cap and gets SIGKILL (-9).
    for i in range(40):
        (repo / f"z_untracked_{i:03d}_long_filename_padding.txt").write_text(
            "x\n", encoding="utf-8"
        )

    real_runner = run_git_readonly

    async def _capped_runner(
        s: Settings,
        ctx: GitContext,
        args: list[str],
        *,
        timeout_seconds: float = 5.0,
        max_stdout_bytes: int = 262_144,
        semaphore: asyncio.Semaphore | None = None,
    ) -> GitCommandResult:
        if args and args[0] == "status":
            return await real_runner(
                s,
                ctx,
                args,
                timeout_seconds=timeout_seconds,
                max_stdout_bytes=220,
                semaphore=semaphore,
            )
        return await real_runner(
            s,
            ctx,
            args,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            semaphore=semaphore,
        )

    monkeypatch.setattr(tools_mod, "run_git_readonly", _capped_runner)

    toolset = ReadOnlyToolset(settings)
    out = await toolset.git_status(repo="busy")
    assert out.splitlines()[0] == "[apex-eyes · repo: busy · branch: main]"
    assert "[truncated: git status output exceeded output limit]" in out
    assert "b_secret.pem" not in out
    assert "initial commit" in out

    # Also verify a mid-filename cut on a blocked path is dropped cleanly without leaking it.
    async def _midline_blocked_runner(
        s: Settings,
        ctx: GitContext,
        args: list[str],
        *,
        timeout_seconds: float = 5.0,
        max_stdout_bytes: int = 262_144,
        semaphore: asyncio.Semaphore | None = None,
    ) -> GitCommandResult:
        if args and args[0] == "status":
            return GitCommandResult(
                returncode=-9,
                stdout="# branch.head main\n? a_safe.txt\n? .env.prod\n? certs/very_sensit",
                stderr="",
                truncated=True,
            )
        if args and args[0] == "for-each-ref":
            return GitCommandResult(
                returncode=-9,
                stdout="* main abc1234 2026-12-30 initial\n  feat/cut_off_branc",
                stderr="",
                truncated=True,
            )
        return await real_runner(
            s,
            ctx,
            args,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            semaphore=semaphore,
        )

    monkeypatch.setattr(tools_mod, "run_git_readonly", _midline_blocked_runner)
    mid_out = await toolset.git_status(repo="busy")
    assert "? a_safe.txt" in mid_out
    assert ".env.prod" not in mid_out
    assert "certs/very_sensit" not in mid_out
    assert "[omitted 1 blocked sensitive path(s)]" in mid_out
    assert "[truncated: git status output exceeded output limit]" in mid_out
    assert "* main abc1234 2026-12-30 initial" in mid_out
    assert "feat/cut_off_branc" not in mid_out
    assert "[truncated: git for-each-ref output exceeded output limit]" in mid_out


@pytest.mark.anyio
async def test_git_diff_overrides_repo_noprefix_and_mnemonic_prefix(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "prefixed", branch="main")
    _git(repo, "config", "diff.noprefix", "true")
    _git(repo, "config", "diff.mnemonicPrefix", "true")

    # Mode-only change (has no --- / +++ hunk headers, relies solely on diff --git a/ b/).
    app_file = repo / "src" / "app.py"
    app_file.chmod(0o755)

    toolset = ReadOnlyToolset(settings)
    diff_out = await toolset.git_diff(repo="prefixed")
    assert diff_out.splitlines()[0] == "[apex-eyes · repo: prefixed · branch: main]"
    assert "diff --git a/src/app.py b/src/app.py" in diff_out
    assert "new mode 100755" in diff_out
    assert "blocked sensitive path" not in diff_out


@pytest.mark.anyio
async def test_git_diff_literal_pathspec_blocks_magic_and_wildcards(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "lit", branch="main")
    (repo / "README.md").write_text("# Updated README\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # Pathspec magic and glob wildcards must NOT match modified files.
    for magic in (":(glob)*", ":!README.md", "src/*"):
        res = await toolset.git_diff(repo="lit", path=magic)
        assert "(no diff)" in res
        assert "Updated README" not in res
        assert "x = 2" not in res

    # Literal file and directory targets still work.
    file_diff = await toolset.git_diff(repo="lit", path="src/app.py")
    assert "x = 2" in file_diff
    assert "Updated README" not in file_diff

    dir_diff = await toolset.git_diff(repo="lit", path="src")
    assert "x = 2" in dir_diff
    assert "Updated README" not in dir_diff


@pytest.mark.anyio
async def test_branch_secret_redacted_in_line1_stamp_across_tools(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    secret_tok = "ghp_" + ("ZyXwVu9876543210" * 2)
    repo = _init_repo(settings.workspace_root / "stamped", branch=f"feat/{secret_tok}")
    (repo / "README.md").write_text("# Demo Repo\nModified line\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)
    outputs = [
        await toolset.list_workspace(repo="stamped"),
        await toolset.read_file("README.md", repo="stamped"),
        await toolset.search_code("Demo", repo="stamped"),
        await toolset.git_status(repo="stamped"),
        await toolset.git_diff(repo="stamped"),
    ]
    for out in outputs:
        assert secret_tok not in out
        assert out.splitlines()[0] == "[apex-eyes · repo: stamped · branch: feat/REDACTED]"


@pytest.mark.anyio
async def test_git_status_local_branches_order_cap_and_detached_alignment(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "branches", branch="main")

    def _run_git_dated(iso_date: str, *args: str) -> None:
        env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.local",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.local",
            "GIT_AUTHOR_DATE": iso_date,
            "GIT_COMMITTER_DATE": iso_date,
        }
        subprocess.run(["/usr/bin/git", *args], cwd=repo, env=env, check=True)  # noqa: S603

    # Backdate initial main commit so feat/b01..b10 are deterministically newer regardless of clock.
    _run_git_dated(
        "2025-01-01T00:00:00Z",
        "commit",
        "-q",
        "--amend",
        "--no-edit",
        "--date=2025-01-01T00:00:00Z",
    )

    def _commit_on_branch(branch_name: str, day: int, msg: str) -> None:
        iso_date = f"2026-01-{day:02d}T12:00:00Z"
        _run_git_dated(iso_date, "checkout", "-q", "-B", branch_name, "main")
        (repo / f"{branch_name.replace('/', '_')}.txt").write_text(f"{msg}\n", encoding="utf-8")
        _run_git_dated(iso_date, "add", "-A")
        _run_git_dated(iso_date, "commit", "-q", "-m", msg)

    # Create 10 branches with strictly increasing committer dates (days 1..10).
    for idx in range(1, 11):
        _commit_on_branch(f"feat/b{idx:02d}", idx, f"branch commit {idx:02d}")
    # Check out feat/b09 so the active branch is NOT the first line in committer-date order.
    _git(repo, "checkout", "-q", "feat/b09")

    toolset = ReadOnlyToolset(settings)
    status_out = await toolset.git_status(repo="branches")
    marker = f"Local branches (most recent, max {GIT_STATUS_MAX_LOCAL_BRANCHES}):"
    assert marker in status_out
    branch_lines = status_out.split(marker + "\n", 1)[1].splitlines()
    assert len(branch_lines) == GIT_STATUS_MAX_LOCAL_BRANCHES

    # Most recent branch (feat/b10) appears first with leading two-space alignment;
    # active branch (feat/b09) starts with '* '; oldest branches (b02, b01) are omitted.
    assert branch_lines[0].startswith("  feat/b10 ")
    assert "branch commit 10" in branch_lines[0]
    assert branch_lines[1].startswith("* feat/b09 ")
    assert "branch commit 09" in branch_lines[1]
    assert all("feat/b02" not in ln and "feat/b01" not in ln for ln in branch_lines)

    # Detached HEAD preserves leading two-space alignment on the first branch line too.
    _git(repo, "checkout", "-q", "--detach", "HEAD")
    detached_out = await toolset.git_status(repo="branches")
    detached_lines = detached_out.split(marker + "\n", 1)[1].splitlines()
    assert len(detached_lines) == GIT_STATUS_MAX_LOCAL_BRANCHES
    assert all(ln.startswith("  ") for ln in detached_lines)
    assert detached_lines[0].startswith("  feat/b10 ")


@pytest.mark.anyio
async def test_git_status_and_git_diff_parallelize_git_calls(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "slowgit"
    repo.mkdir()
    (repo / ".git").mkdir()

    # Fake git binary that sleeps 0.25s per invocation; sequential execution would take
    # ~1.0s for git_status (4 calls) and ~0.75s for git_diff (3 calls).
    fake_git = tmp_path / "slow_git.py"
    fake_git.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        "time.sleep(0.25)\n"
        "args = sys.argv[1:]\n"
        "if 'symbolic-ref' in args:\n"
        "    sys.stdout.write('main\\n')\n"
        "elif 'status' in args:\n"
        "    sys.stdout.write('# branch.head main\\n')\n"
        "elif 'log' in args:\n"
        "    sys.stdout.write('abc1234 initial\\n')\n"
        "elif 'for-each-ref' in args:\n"
        "    sys.stdout.write('* main abc1234 2026-12-30 initial\\n')\n"
        "elif 'diff' in args and '--stat' in args:\n"
        "    sys.stdout.write(' README.md | 1 +\\n 1 file changed, 1 insertion(+)\\n')\n"
        "elif 'diff' in args:\n"
        "    sys.stdout.write('diff --git a/README.md b/README.md\\n@@ -1 +1 @@\\n+hi\\n')\n",
        encoding="utf-8",
    )
    fake_git.chmod(stat.S_IRWXU)

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
        git_bin=str(fake_git),
        max_concurrent_subprocesses=4,
    )
    toolset = ReadOnlyToolset(settings)

    t0 = time.monotonic()
    status_out = await toolset.git_status(repo="slowgit")
    status_elapsed = time.monotonic() - t0
    assert status_out.splitlines()[0] == "[apex-eyes · repo: slowgit · branch: main]"
    assert "* main abc1234 2026-12-30 initial" in status_out
    assert status_elapsed < 0.65, (
        f"git_status took {status_elapsed:.2f}s (expected parallel ~0.25s)"
    )

    t1 = time.monotonic()
    diff_out = await toolset.git_diff(repo="slowgit")
    diff_elapsed = time.monotonic() - t1
    assert diff_out.splitlines()[0] == "[apex-eyes · repo: slowgit · branch: main]"
    assert "Diff summary:" in diff_out
    assert diff_elapsed < 0.60, f"git_diff took {diff_elapsed:.2f}s (expected parallel ~0.25s)"


@pytest.mark.anyio
async def test_streamable_http_tools_call_returns_plain_text_with_stamp(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    _init_repo(settings.workspace_root / "api-repo", branch="main")

    store = OAuthStore(settings.db_path)
    created = store.create_client("Client", ["https://client.example/cb"])
    access_token, _ = store.issue_token(
        token_type="access",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    app = create_app(settings, store=store)
    mcp_headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    try:
        async with (
            _run_lifespan(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=settings.public_origin,
            ) as http,
        ):
            init_resp = await http.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "1.0.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            session_id = init_resp.headers["mcp-session-id"]
            session_headers = {**mcp_headers, "mcp-session-id": session_id}

            await http.post(
                "/mcp",
                headers=session_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )

            call_resp = await http.post(
                "/mcp",
                headers=session_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "README.md"}},
                },
            )
            assert call_resp.status_code == 200
            payload = _parse_mcp_response(call_resp)
            result = payload["result"]
            assert result.get("isError", False) is False
            assert "structuredContent" not in result
            text = result["content"][0]["text"]
            assert text.splitlines()[0] == "[apex-eyes · repo: api-repo · branch: main]"
            assert "1: # Demo Repo" in text

            # Blocked path over HTTP returns MCP tool error without crashing the server.
            err_resp = await http.post(
                "/mcp",
                headers=session_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": ".git/config"}},
                },
            )
            assert err_resp.status_code == 200
            err_payload = _parse_mcp_response(err_resp)
            assert err_payload["result"]["isError"] is True
    finally:
        store.close()


@pytest.mark.anyio
async def test_ref_read_and_list_across_branch_tag_sha_worktree_and_executable(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    now = 1_700_000_000.0
    repo = _init_repo(settings.workspace_root / "alpha", branch="main")

    # Create a parked branch with distinct files, nested dirs, collapsed dir, and 100755 script.
    _git(repo, "checkout", "-q", "-b", "feat/parked")
    (repo / "README.md").write_text("# Parked Branch\nOnly on parked\nLine 3\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    script_file = repo / "scripts" / "run.sh"
    script_file.write_text("#!/bin/sh\necho parked-exec\n", encoding="utf-8")
    script_file.chmod(0o755)
    (repo / "empty.txt").write_text("", encoding="utf-8")
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "node_modules" / "pkg" / "index.js").write_text("module.exports = 42;\n")
    (repo / "a" / "b" / "c" / "d" / "e").mkdir(parents=True)
    (repo / "a" / "b" / "c" / "d" / "deep.txt").write_text("deep-parked\n")
    (repo / "a" / "b" / "c" / "d" / "e" / "too_deep.txt").write_text("too-deep\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "parked branch commit")
    parked_oid = _git(repo, "rev-parse", "HEAD").strip()
    parked_short = parked_oid[:7]
    _git(repo, "tag", "v1.0-light")
    _git(repo, "tag", "-a", "v1.0.0", "-m", "annotated release tag")

    # Switch back to main and make a fresh working-tree edit (<2s mtime).
    _git(repo, "checkout", "-q", "main")
    (repo / "README.md").write_text("# Working Tree Edit\n", encoding="utf-8")
    os.utime(repo / "README.md", (now - 0.2, now - 0.2))

    toolset = ReadOnlyToolset(settings, clock=lambda: now)

    # 1. Read from branch, lightweight tag, annotated tag, short SHA, and full 40-hex SHA.
    branch_read = await toolset.read_file("README.md", ref="feat/parked", start_line=1, end_line=2)
    assert branch_read.splitlines()[0] == (
        f"[apex-eyes · repo: alpha · branch: feat/parked@{parked_short}]"
    )
    assert "<2s ago" not in branch_read
    assert "1: # Parked Branch" in branch_read
    assert "2: Only on parked" in branch_read
    assert "3: Line 3" not in branch_read

    light_tag_read = await toolset.read_file("README.md", ref="v1.0-light")
    assert light_tag_read.splitlines()[0] == (
        f"[apex-eyes · repo: alpha · branch: v1.0-light@{parked_short}]"
    )
    assert "2: Only on parked" in light_tag_read

    ann_tag_read = await toolset.read_file("README.md", ref="v1.0.0")
    assert ann_tag_read.splitlines()[0] == (
        f"[apex-eyes · repo: alpha · branch: v1.0.0@{parked_short}]"
    )
    assert "2: Only on parked" in ann_tag_read

    for sha_ref in (parked_short, parked_oid, parked_short.upper()):
        sha_read = await toolset.read_file("README.md", ref=sha_ref)
        assert sha_read.splitlines()[0] == (
            f"[apex-eyes · repo: alpha · branch: detached@{parked_short}]"
        )
        assert "1: # Parked Branch" in sha_read

    # 2. 100755 executable blob, empty file, past-EOF start_line, and directory/missing errors.
    exec_read = await toolset.read_file("scripts/run.sh", ref="feat/parked")
    assert "2: echo parked-exec" in exec_read

    empty_read = await toolset.read_file("empty.txt", ref="feat/parked")
    assert "(empty file)" in empty_read

    past_eof = await toolset.read_file("README.md", ref="feat/parked", start_line=10)
    assert "beyond end of file: 3 lines" in past_eof

    with pytest.raises(ToolError, match="Path is a directory"):
        await toolset.read_file("scripts", ref="feat/parked")
    with pytest.raises(ToolError, match="Path not found at ref"):
        await toolset.read_file("does-not-exist.txt", ref="feat/parked")

    # 3. list_workspace with ref: depth defaults (1 root / 2 subpath), clamping, collapsed dirs.
    root_list = await toolset.list_workspace(ref="feat/parked")
    root_lines = root_list.splitlines()
    assert root_lines[0] == f"[apex-eyes · repo: alpha · branch: feat/parked@{parked_short}]"
    assert "scripts/" in root_lines
    assert "scripts/run.sh" not in root_list
    assert "node_modules/ (collapsed)" in root_lines
    assert "node_modules/pkg/index.js" not in root_list
    assert "a/" in root_lines
    assert "a/b/" not in root_list

    sub_list = await toolset.list_workspace(path="a", ref="feat/parked")
    assert "a/b/" in sub_list
    assert "a/b/c/" in sub_list
    assert "a/b/c/d/" not in sub_list

    clamped_list = await toolset.list_workspace(max_depth=10, ref="feat/parked")
    assert "a/b/c/d/deep.txt" in clamped_list
    assert "a/b/c/d/e/too_deep.txt" not in clamped_list

    nm_list = await toolset.list_workspace(path="node_modules", ref="feat/parked")
    assert "node_modules/pkg/index.js" in nm_list

    scripts_list = await toolset.list_workspace(path="scripts", ref=parked_short)
    assert scripts_list.splitlines()[0] == (
        f"[apex-eyes · repo: alpha · branch: detached@{parked_short}]"
    )
    assert "scripts/run.sh" in scripts_list

    with pytest.raises(ToolError, match="not a directory"):
        await toolset.list_workspace(path="README.md", ref="feat/parked")

    # Working tree HEAD and uncommitted edits were NEVER mutated.
    assert _git(repo, "symbolic-ref", "--short", "HEAD").strip() == "main"
    assert (repo / "README.md").read_text(encoding="utf-8") == "# Working Tree Edit\n"

    # 4. Linked worktree ref inspection (with original host repo removed).
    host_area = tmp_path / "wt_host"
    main_host = _init_repo(host_area / "main-host", branch="main")
    _git(main_host, "checkout", "-q", "-b", "feat/other")
    (main_host / "parked_wt.txt").write_text("from other branch\n", encoding="utf-8")
    _git(main_host, "add", "parked_wt.txt")
    _git(main_host, "commit", "-q", "-m", "other branch")
    other_short = _git(main_host, "rev-parse", "HEAD").strip()[:7]
    _git(main_host, "checkout", "-q", "main")
    wt_dir = host_area / "wt-ref"
    _git(main_host, "worktree", "add", "-q", "-b", "feat/active-wt", str(wt_dir))

    shutil.copytree(wt_dir, settings.workspace_root / "wt-ref")
    shutil.copytree(main_host / ".git", settings.workspace_git_root / "wt-ref")
    shutil.rmtree(host_area)

    wt_read = await toolset.read_file("parked_wt.txt", repo="wt-ref", ref="feat/other")
    assert wt_read.splitlines()[0] == (
        f"[apex-eyes · repo: wt-ref · branch: feat/other@{other_short}]"
    )
    assert "1: from other branch" in wt_read

    wt_list = await toolset.list_workspace(repo="wt-ref", ref="feat/other")
    assert "parked_wt.txt" in wt_list

    # 5. Multi-repo error when repo omitted with ref set, and non-git repo error.
    with pytest.raises(ToolError, match="specify the 'repo' parameter"):
        await toolset.list_workspace(ref="main")
    with pytest.raises(ToolError, match="specify the 'repo' parameter"):
        await toolset.read_file("README.md", ref="main")

    plain = settings.workspace_root / "plain"
    plain.mkdir()
    (plain / "doc.txt").write_text("plain\n")
    with pytest.raises(ToolError, match="not a git repository"):
        await toolset.list_workspace(repo="plain", ref="main")
    with pytest.raises(ToolError, match="not a git repository"):
        await toolset.read_file("doc.txt", repo="plain", ref="main")


@pytest.mark.anyio
async def test_ref_read_file_and_list_workspace_bounds_and_budgets(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path)
    repo = _init_repo(settings.workspace_root / "bounds", branch="main")

    # 400-line file, 48 KiB wide file, and 11 MiB newline-free file committed on a branch.
    (repo / "long.txt").write_text(
        "\n".join(f"row-{i}" for i in range(1, 520)) + "\n", encoding="utf-8"
    )
    (repo / "wide.txt").write_text(
        "\n".join("B" * 500 for _ in range(200)) + "\n", encoding="utf-8"
    )
    (repo / "huge.min.js").write_bytes(b"Z" * (11 * 1024 * 1024))

    # 535 files for 500-path cap.
    many_dir = repo / "many"
    many_dir.mkdir()
    for i in range(LIST_MAX_PATHS + 35):
        (many_dir / f"f_{i:04d}.txt").write_text("x\n")

    # 2,520 blocked files for 2,500 visited-entry cap.
    blocked_dir = repo / "blocked_flood"
    blocked_dir.mkdir()
    for i in range(LIST_MAX_VISITED_ENTRIES + 20):
        (blocked_dir / f".env.item_{i:04d}").write_text("SECRET=1\n")

    # 20 normal files for wall-clock budget test.
    timed_dir = repo / "timed"
    timed_dir.mkdir()
    for i in range(20):
        (timed_dir / f"item_{i:02d}.txt").write_text("x\n")

    _git(repo, "add", "-f", "-A")
    _git(repo, "commit", "-q", "-m", "add bounded files")

    toolset = ReadOnlyToolset(settings)

    # read_file ref: 400-line cap, 48 KiB byte cap, and 10 MiB pre-start scan cap.
    long_out = await toolset.read_file("long.txt", ref="main")
    assert f"limit of {READ_MAX_LINES} lines" in long_out
    assert "400: row-400" in long_out
    assert "401: row-401" not in long_out
    assert len(long_out.encode("utf-8")) <= READ_MAX_BYTES

    wide_out = await toolset.read_file("wide.txt", ref="main")
    assert "limit of 48 KiB" in wide_out
    assert len(wide_out.encode("utf-8")) <= READ_MAX_BYTES

    huge_start1 = await toolset.read_file("huge.min.js", ref="main", start_line=1)
    assert "limit of 48 KiB" in huge_start1
    assert len(huge_start1.encode("utf-8")) <= READ_MAX_BYTES

    with pytest.raises(ToolError, match="10 MiB scan limit"):
        await toolset.read_file("huge.min.js", ref="main", start_line=2)

    # list_workspace ref: 500-path cap returns sorted partial output + footer.
    capped = await toolset.list_workspace(path="many", ref="main")
    assert f"limit of {LIST_MAX_PATHS} paths" in capped
    listed_files = [ln for ln in capped.splitlines() if ln.startswith("many/f_")]
    assert len(listed_files) == LIST_MAX_PATHS
    assert listed_files == sorted(listed_files)

    # list_workspace ref: 2,500 visited-entry cap fires without emitting "(empty directory)".
    visited_out = await toolset.list_workspace(path="blocked_flood", ref="main", max_depth=1)
    assert f"scan limit of {LIST_MAX_VISITED_ENTRIES} visited entries" in visited_out
    assert "[omitted " in visited_out
    assert "(empty directory)" not in visited_out
    assert ".env.item_" not in visited_out

    # list_workspace ref: 4,000ms monotonic wall-clock budget returns sorted partial output.
    ticks = [0.0, 0.5, 1.0, 1.5, 2.0, 2.5, LIST_WALL_CLOCK_BUDGET_SECONDS + 0.1]
    tick_idx = 0

    def fake_monotonic() -> float:
        nonlocal tick_idx
        val = ticks[min(tick_idx, len(ticks) - 1)]
        tick_idx += 1
        return val

    timed_toolset = ReadOnlyToolset(settings, monotonic_clock=fake_monotonic)
    timed_out = await timed_toolset.list_workspace(path="timed", ref="main", max_depth=1)
    assert f"exceeded {int(LIST_WALL_CLOCK_BUDGET_SECONDS * 1000)}ms wall-clock budget" in timed_out
    timed_entries = [ln for ln in timed_out.splitlines()[1:] if not ln.startswith("[")]
    assert len(timed_entries) > 0
    assert timed_entries == sorted(timed_entries)

    # Immediate timeout (0 entries emitted) must NOT say "(empty directory)".
    imm_ticks = [10.0, 10.0 + LIST_WALL_CLOCK_BUDGET_SECONDS + 1.0]
    imm_idx = 0

    def immediate_clock() -> float:
        nonlocal imm_idx
        val = imm_ticks[min(imm_idx, len(imm_ticks) - 1)]
        imm_idx += 1
        return val

    imm_toolset = ReadOnlyToolset(settings, monotonic_clock=immediate_clock)
    imm_out = await imm_toolset.list_workspace(path="timed", ref="main", max_depth=1)
    assert f"exceeded {int(LIST_WALL_CLOCK_BUDGET_SECONDS * 1000)}ms wall-clock budget" in imm_out
    assert "(empty directory)" not in imm_out


@pytest.mark.anyio
async def test_ref_list_workspace_truncated_ls_tree_drops_partial_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apex_eyes.tools as tools_mod
    from apex_eyes.workspace import GitCommandResult, GitContext, run_git_readonly

    settings = _make_settings(tmp_path)
    _init_repo(settings.workspace_root / "trunc", branch="main")
    real_runner = run_git_readonly
    oid_a = "1" * 40
    oid_b = "2" * 40
    oid_c = "3" * 40

    async def _truncated_ls_tree(
        s: Settings,
        ctx: GitContext,
        args: list[str],
        *,
        timeout_seconds: float = 5.0,
        max_stdout_bytes: int = 262_144,
        semaphore: asyncio.Semaphore | None = None,
    ) -> GitCommandResult:
        if args and args[0] == "ls-tree" and "--" not in args:
            return GitCommandResult(
                returncode=-9,
                stdout=(
                    f"100644 blob {oid_a}\tsafe.txt\x00"
                    f"100644 blob {oid_b}\t.env.prod\x00"
                    f"100644 blob {oid_c}\tpartial_cut_off_secret"
                ),
                stderr="",
                truncated=True,
            )
        return await real_runner(
            s,
            ctx,
            args,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            semaphore=semaphore,
        )

    monkeypatch.setattr(tools_mod, "run_git_readonly", _truncated_ls_tree)
    toolset = ReadOnlyToolset(settings)
    out = await toolset.list_workspace(repo="trunc", ref="main")
    assert "safe.txt" in out
    assert ".env.prod" not in out
    assert "partial_cut_off_secret" not in out
    assert "[omitted 1 blocked sensitive path(s)]" in out
    assert "[truncated: git tree listing exceeded output limit" in out


@pytest.mark.anyio
async def test_git_cmd_env_pins_worktree_submodule_guards_and_diff_base_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apex_eyes.tools as tools_mod
    from apex_eyes.workspace import (
        GitCommandResult,
        GitContext,
        _build_git_readonly_cmd_and_env,
        resolve_git_context,
        resolve_repo,
        run_git_readonly,
    )

    settings = _make_settings(tmp_path)
    normal_repo = _init_repo(settings.workspace_root / "normal", branch="main")

    # 1. Normal repo: pins GIT_DIR, GIT_WORK_TREE, core.bare=false, submodule guards, safe.dir.
    normal_ctx = resolve_git_context(settings, resolve_repo(settings, "normal"))
    assert normal_ctx is not None
    cmd, env = await _build_git_readonly_cmd_and_env(settings, normal_ctx, ["status"])
    assert env["GIT_DIR"] == str(normal_repo / ".git")
    assert env["GIT_WORK_TREE"] == str(normal_repo)
    assert "core.bare=false" in cmd
    assert "status.submoduleSummary=false" in cmd
    assert "diff.submodule=short" in cmd
    assert f"safe.directory={normal_repo}" in cmd
    assert f"safe.directory={normal_repo / '.git'}" in cmd

    # 2. Linked worktree: preserves mounted GIT_DIR, GIT_WORK_TREE, and guards.
    host_area = tmp_path / "wt_host"
    main_host = _init_repo(host_area / "main-host", branch="main")
    wt_dir = host_area / "wt-pin"
    _git(main_host, "worktree", "add", "-q", "-b", "feat/pin", str(wt_dir))
    shutil.copytree(wt_dir, settings.workspace_root / "wt-pin")
    shutil.copytree(main_host / ".git", settings.workspace_git_root / "wt-pin")
    shutil.rmtree(host_area)

    wt_ctx = resolve_git_context(settings, resolve_repo(settings, "wt-pin"))
    assert wt_ctx is not None
    wt_cmd, wt_env = await _build_git_readonly_cmd_and_env(settings, wt_ctx, ["status"])
    expected_wt_git_dir = settings.workspace_git_root / "wt-pin" / "worktrees" / "wt-pin"
    assert wt_env["GIT_DIR"] == str(expected_wt_git_dir)
    assert wt_env["GIT_WORK_TREE"] == str(settings.workspace_root / "wt-pin")
    assert "core.bare=false" in wt_cmd
    assert "status.submoduleSummary=false" in wt_cmd
    assert "diff.submodule=short" in wt_cmd
    assert f"safe.directory={expected_wt_git_dir}" in wt_cmd

    # 3. git_status and git_diff (both --stat and full diff) pass --ignore-submodules=all.
    recorded_args: list[list[str]] = []
    real_runner = run_git_readonly

    async def _recording_runner(
        s: Settings,
        ctx: GitContext,
        args: list[str],
        *,
        timeout_seconds: float = 5.0,
        max_stdout_bytes: int = 262_144,
        semaphore: asyncio.Semaphore | None = None,
    ) -> GitCommandResult:
        recorded_args.append(list(args))
        return await real_runner(
            s,
            ctx,
            args,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            semaphore=semaphore,
        )

    monkeypatch.setattr(tools_mod, "run_git_readonly", _recording_runner)
    toolset = ReadOnlyToolset(settings)

    await toolset.git_status(repo="normal")
    status_calls = [a for a in recorded_args if a and a[0] == "status"]
    assert len(status_calls) == 1
    assert "--ignore-submodules=all" in status_calls[0]

    recorded_args.clear()
    await toolset.git_diff(repo="normal")
    diff_calls = [a for a in recorded_args if a and a[0] == "diff"]
    assert len(diff_calls) == 2
    assert all("--ignore-submodules=all" in call for call in diff_calls)
    assert sum("--stat" in call for call in diff_calls) == 1

    # 4. git_diff rejects >256-char base ref before spawning git.
    recorded_args.clear()
    with pytest.raises(ToolError, match="exceeds maximum length of 256"):
        await toolset.git_diff(repo="normal", base="a" * 257)
    assert recorded_args == []
