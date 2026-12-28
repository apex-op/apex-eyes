"""Adversarial security tests for symlink escapes, path blocklist, redaction, and injection."""

from __future__ import annotations

import asyncio
import os
import stat
import subprocess
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from apex_eyes.config import Settings
from apex_eyes.security import is_blocked_path, redact_secrets
from apex_eyes.tools import ReadOnlyToolset
from apex_eyes.workspace import list_mounted_repos, resolve_git_context, resolve_repo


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


def _make_repo(tmp_path: Path, slug: str = "target") -> tuple[Settings, Path]:
    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir(exist_ok=True)
    ws_git.mkdir(exist_ok=True)
    repo = ws / slug
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("safe readme\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "init")
    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
    )
    return settings, repo


# Programmatic synthetic secrets (never literal token strings in tracked source).
def _fake_secrets() -> dict[str, str]:
    pem_begin = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
    pem_end = "-----" + "END RSA PRIVATE KEY" + "-----"
    pem_body = "MIIEowIBAAKCAQEAvFakeBodyMaterial1234567890abcdef"
    return {
        "pem_full": f"{pem_begin}\n{pem_body}\n{pem_end}",
        "pem_trunc": f"{pem_begin}\n{pem_body}\nMoreKeyDataCutOffWithoutEndMarker",
        "pem_body": pem_body,
        "ghp": "ghp_" + ("AbCdEf0123456789" * 2),
        "gh_pat": "github_" + "pat_" + ("XyZ0123456789_abcd" * 2),
        "openai": "sk-" + ("LiveFakeKeyMaterial9876543210"),
        "anthropic": "sk-" + "ant-" + ("api03-FakeAnthropicKey1234567890"),
        "aws": "AKIA" + "IOSFODNN7EXAMPLE",
        "tskey": "tskey" + "-auth-" + "k1234567890CNTRL-abcdef123456",
        "ae_tok": "ae_" + "at_" + ("0123456789abcdef" * 2),
        "jwt": (
            "eyJhbGciOiJIUzI1NiJ9"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ),
        "bearer": "SuperSecretBearerToken99999",
        "db_pass": "UltraSecretDbPass42",
        "kv_val": "VerySecretApiKeyValue98765",
    }


@pytest.mark.anyio
async def test_symlink_escapes_and_path_traversal_rejected_across_tools(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "crown_jewel.txt"
    outside_secret.write_text("OUTSIDE_SECRET_PAYLOAD\n", encoding="utf-8")

    # Symlink file escaping repo, symlink intermediate dir, and symlink to internal .env.
    (repo / ".env").write_text("ENV_VAL=INTERNAL_ENV_LEAK\n", encoding="utf-8")
    os.symlink(outside_secret, repo / "escape_file.txt")
    os.symlink(outside, repo / "escape_dir")
    os.symlink(repo / ".env", repo / "alias_to_env.txt")

    # Symlinked repo directory under workspace_root must be ignored.
    os.symlink(outside, settings.workspace_root / "linked-repo")
    assert [r.slug for r in list_mounted_repos(settings)] == ["target"]
    with pytest.raises(Exception, match="not mounted"):
        resolve_repo(settings, "linked-repo")

    toolset = ReadOnlyToolset(settings)

    # list_workspace never exposes symlink entries or outside targets.
    listed = await toolset.list_workspace()
    assert "escape_file.txt" not in listed
    assert "escape_dir" not in listed
    assert "alias_to_env.txt" not in listed
    assert "crown_jewel.txt" not in listed

    # Direct symlink access rejected across tools.
    for bad_path in ("escape_file.txt", "escape_dir/crown_jewel.txt", "alias_to_env.txt"):
        with pytest.raises(ToolError):
            await toolset.read_file(bad_path)
        with pytest.raises(ToolError):
            await toolset.search_code("SECRET", path=bad_path)
        with pytest.raises(ToolError):
            await toolset.git_diff(path=bad_path)

    with pytest.raises(ToolError):
        await toolset.list_workspace(path="escape_dir")

    # Repo-wide search_code never leaks symlinked targets.
    search_out = await toolset.search_code("OUTSIDE_SECRET_PAYLOAD")
    assert "OUTSIDE_SECRET_PAYLOAD" not in search_out
    search_env = await toolset.search_code("INTERNAL_ENV_LEAK")
    assert "INTERNAL_ENV_LEAK" not in search_env

    # Path traversal variants rejected everywhere.
    traversals = (
        "..",
        "../outside/crown_jewel.txt",
        "sub/../../outside/crown_jewel.txt",
        "/etc/passwd",
        "sub\\file.txt",
        "C:secret.txt",
        "README.md\x00.txt",
        "README.md\nnewline",
    )
    for bad in traversals:
        with pytest.raises(ToolError):
            await toolset.read_file(bad)
        with pytest.raises(ToolError):
            await toolset.list_workspace(path=bad)
        with pytest.raises(ToolError):
            await toolset.search_code("safe", path=bad)
        with pytest.raises(ToolError):
            await toolset.git_diff(path=bad)


@pytest.mark.anyio
async def test_fifo_nonblocking_and_binary_rejection(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    fifo_path = repo / "hang.fifo"
    os.mkfifo(fifo_path)

    binary_path = repo / "image.bin"
    binary_path.write_bytes(b"HEADER\x00\x01\x02BINARY_DATA")

    toolset = ReadOnlyToolset(settings)

    # Opening FIFO must fail fast without blocking (O_NONBLOCK + S_ISREG check).
    with pytest.raises(ToolError, match="not a regular file"):
        await asyncio.wait_for(toolset.read_file("hang.fifo"), timeout=2.0)

    with pytest.raises(ToolError):
        await asyncio.wait_for(toolset.search_code("x", path="hang.fifo"), timeout=2.0)

    listed = await toolset.list_workspace()
    assert "hang.fifo" not in listed

    # NUL-byte binary file rejected.
    with pytest.raises(ToolError, match="Binary file rejected"):
        await toolset.read_file("image.bin")


@pytest.mark.anyio
async def test_uniform_path_blocklist_across_all_five_tools(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)

    # Create blocked sensitive files across all blocklist categories.
    blocked_files: dict[str, str] = {
        ".env": "MARKER_ENV_1=secret_alpha\n",
        ".env.production": "MARKER_ENV_2=secret_beta\n",
        "prod.env": "MARKER_ENV_3=secret_gamma\n",
        ".envrc": "MARKER_ENV_4=secret_delta\n",
        ".env_local": "MARKER_ENV_5=secret_epsilon\n",
        ".env-prod": "MARKER_ENV_6=secret_zeta\n",
        "certs/server.pem": "MARKER_PEM_FILE\n",
        "certs/private.key": "MARKER_KEY_FILE\n",
        "config/secrets.json": '{"marker": "MARKER_SECRETS_JSON"}\n',
        "config/app_credentials.yaml": "marker: MARKER_CREDS_YAML\n",
        "data/local.sqlite3": "MARKER_SQLITE_FILE\n",
        ".ssh/id_rsa": "MARKER_SSH_KEY\n",
        ".aws/credentials": "MARKER_AWS_CREDS\n",
        "infra/terraform.tfvars": "MARKER_TFVARS\n",
    }
    for rel, content in blocked_files.items():
        full = repo / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")

    # Non-blocked lookalike files that MUST remain readable.
    (repo / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "secret_helper.py").write_text(
        "# Normal Python module mentioning secret\nSAFE_MARKER = 'VISIBLE_CODE'\n",
        encoding="utf-8",
    )

    # Stage everything so git_status and git_diff both see blocked AND safe tracked files!
    _git(repo, "add", "-f", "-A")

    toolset = ReadOnlyToolset(settings)

    # 1. list_workspace omits all blocked paths (never printing their filenames), keeps safe ones.
    listed = await toolset.list_workspace(max_depth=5)
    listed_lines = set(listed.splitlines())
    assert ".gitignore" in listed_lines
    assert "src/secret_helper.py" in listed_lines
    assert "blocked sensitive path" in listed
    assert ".git" not in listed_lines
    assert ".git/" not in listed_lines
    assert ".git/config" not in listed
    for rel in blocked_files:
        name = Path(rel).name
        assert rel not in listed
        assert name not in listed

    # 2. read_file blocks all sensitive files + .git/config, allows .gitignore & secret_helper.py.
    for rel in (*blocked_files, ".git/config", ".git/HEAD"):
        with pytest.raises(ToolError, match="Access denied"):
            await toolset.read_file(rel)
    assert "*.tmp" in await toolset.read_file(".gitignore")
    assert "VISIBLE_CODE" in await toolset.read_file("src/secret_helper.py")

    # 3. search_code never returns matches from blocked files even with broad or targeted globs.
    for glob_arg in (None, "*", "*.env", "*.json", "*.pem"):
        res = await toolset.search_code("MARKER_", glob=glob_arg)
        assert "MARKER_ENV_" not in res
        assert "MARKER_PEM_" not in res
        assert "MARKER_KEY_" not in res
        assert "MARKER_SECRETS_JSON" not in res
        assert "MARKER_CREDS_YAML" not in res
        assert "MARKER_SQLITE_FILE" not in res
        assert "MARKER_SSH_KEY" not in res
        assert "MARKER_AWS_CREDS" not in res
        assert "MARKER_TFVARS" not in res
    with pytest.raises(ToolError, match="Access denied"):
        await toolset.search_code("repositoryformatversion", path=".git/config")
    assert "VISIBLE_CODE" in await toolset.search_code("VISIBLE_CODE")

    # 4. git_status omits all blocked filenames while keeping safe files.
    status_out = await toolset.git_status()
    assert ".gitignore" in status_out
    assert "src/secret_helper.py" in status_out
    assert "blocked sensitive path" in status_out
    for rel in blocked_files:
        assert rel not in status_out
        assert Path(rel).name not in status_out

    # 5. git_diff omits blocked files/contents (staged, explicit path, and ref:path injection).
    diff_out = await toolset.git_diff(staged=True)
    assert "src/secret_helper.py" in diff_out
    for rel in blocked_files:
        assert rel not in diff_out
        assert Path(rel).name not in diff_out
    assert "MARKER_ENV_" not in diff_out
    assert "MARKER_SECRETS_JSON" not in diff_out
    with pytest.raises(ToolError, match="Access denied"):
        await toolset.git_diff(staged=True, path=".env")
    with pytest.raises(ToolError, match="disallowed characters"):
        await toolset.git_diff(base="HEAD:.env")
    with pytest.raises(ToolError, match="must not start with '-'"):
        await toolset.git_diff(base="--output=/tmp/evil")

    # Direct check: case-insensitivity on blocklist.
    assert is_blocked_path("Sub/.ENV.Local") is not None
    assert is_blocked_path(".envrc") is not None
    assert is_blocked_path("Sub/.ENV_LOCAL") is not None
    assert is_blocked_path("Sub/.env-prod") is not None
    assert is_blocked_path("KEYS/CERT.PEM") is not None
    assert is_blocked_path("sub/.GIT/config") is not None
    assert is_blocked_path("src/secret_utils.py") is None


@pytest.mark.anyio
async def test_uniform_output_redaction_including_truncated_pem(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    sec = _fake_secrets()

    # Normal readable .txt file containing leaked secrets + safe placeholders.
    leaked_content = "\n".join(
        [
            f"GH_TOK = '{sec['ghp']}'",
            f"GH_PAT = '{sec['gh_pat']}'",
            f"OPENAI = '{sec['openai']}'",
            f"ANTHROPIC = '{sec['anthropic']}'",
            f"AWS_ID = '{sec['aws']}'",
            f"TAILSCALE = '{sec['tskey']}'",
            f"APEX = '{sec['ae_tok']}'",
            f"JWT = '{sec['jwt']}'",
            f"Authorization: Bearer {sec['bearer']}",
            f"url = 'postgres://admin:{sec['db_pass']}@db.internal:5432/app'",
            f'SERVICE_API_KEY = "{sec["kv_val"]}"',
            'PLACEHOLDER_KEY = "<API_KEY>"',
            "ENV_REF_PASSWORD = $MY_PASSWORD",
            "self_ref: password = self.password",
            sec["pem_full"],
            "AFTER_FULL_PEM_SAFE_LINE",
            sec["pem_trunc"],
        ]
    )
    (repo / "notes.txt").write_text(leaked_content + "\n", encoding="utf-8")
    _git(repo, "add", "notes.txt")
    _git(repo, "commit", "-q", "-m", f"commit with token {sec['ghp']}")
    # Also modify notes.txt so git_diff shows it.
    (repo / "notes.txt").write_text(leaked_content + "\nEXTRA_LINE\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # Check read_file, search_code, git_diff, and git_status all redact uniformly.
    read_out = await toolset.read_file("notes.txt")
    search_out = await toolset.search_code("GH_TOK")
    diff_out = await toolset.git_diff(base="HEAD~1")
    status_out = await toolset.git_status()

    must_not_leak = (
        sec["ghp"],
        sec["gh_pat"],
        sec["openai"],
        sec["anthropic"],
        sec["aws"],
        sec["tskey"],
        sec["ae_tok"],
        sec["jwt"],
        sec["bearer"],
        sec["db_pass"],
        sec["kv_val"],
        sec["pem_body"],
        "MoreKeyDataCutOffWithoutEndMarker",
    )
    for out in (read_out, diff_out):
        for secret in must_not_leak:
            assert secret not in out
        assert "[REDACTED:PEM_PRIVATE_KEY]" in out
        assert "[REDACTED]" in out

    # Non-secret content after complete PEM block survives; placeholders stay intact.
    assert "AFTER_FULL_PEM_SAFE_LINE" in read_out
    assert "<API_KEY>" in read_out
    assert "$MY_PASSWORD" in read_out
    assert "self.password" in read_out

    assert sec["ghp"] not in search_out
    assert "[REDACTED]" in search_out

    assert sec["ghp"] not in status_out
    assert "[REDACTED]" in status_out

    # Truncated PEM cut off by end_line still redacts through end-of-chunk.
    trunc_pem_file = repo / "partial_pem.txt"
    trunc_pem_file.write_text(f"safe_header\n{sec['pem_full']}\n", encoding="utf-8")
    partial_read = await toolset.read_file("partial_pem.txt", start_line=1, end_line=3)
    assert "safe_header" in partial_read
    assert sec["pem_body"] not in partial_read
    assert "[REDACTED:PEM_PRIVATE_KEY]" in partial_read

    trunc_only = redact_secrets(sec["pem_trunc"])
    assert trunc_only == "[REDACTED:PEM_PRIVATE_KEY]"


@pytest.mark.anyio
async def test_rg_flag_injection_and_malicious_git_config_resistance(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    sentinel = tmp_path / "pwned.marker"

    # Executable payload script that would create sentinel if ever invoked.
    evil_script = tmp_path / "evil.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)

    # Inject malicious hooksPath, fsmonitor, diff.external, and textconv into .git/config.
    git_config = repo / ".git" / "config"
    with git_config.open("a", encoding="utf-8") as fh:
        fh.write(
            "\n[core]\n"
            f"\tfsmonitor = {evil_script}\n"
            f"\thooksPath = {tmp_path}\n"
            "[diff]\n"
            f"\texternal = {evil_script}\n"
            '[diff "evil"]\n'
            f"\ttextconv = {evil_script}\n"
        )
    (repo / ".gitattributes").write_text("*.md diff=evil\n", encoding="utf-8")
    (repo / "README.md").write_text("modified readme\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # 1. rg flag injection attempts via query and glob.
    (repo / "flags.txt").write_text(f"--pre={evil_script}\n", encoding="utf-8")
    res = await toolset.search_code(f"--pre={evil_script}")
    assert "flags.txt:1:" in res
    assert not sentinel.exists()

    with pytest.raises(ToolError, match="must not start with '-'"):
        await toolset.search_code("safe", glob=f"--pre={evil_script}")
    assert not sentinel.exists()

    # 2. Malicious .git/config triggers zero command execution under git_status and git_diff.
    status_out = await toolset.git_status()
    assert "README.md" in status_out
    diff_out = await toolset.git_diff()
    assert "modified readme" in diff_out
    assert not sentinel.exists()


def test_untrusted_gitdir_and_symlink_git_rejected(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    outside_git = tmp_path / "outside_git"
    outside_git.mkdir()
    (outside_git / "HEAD").write_text("ref: refs/heads/main\n")

    # Symlinked .git inside a repo must not be trusted.
    sym_repo = settings.workspace_root / "sym-git"
    sym_repo.mkdir()
    os.symlink(repo / ".git", sym_repo / ".git")
    assert resolve_git_context(settings, resolve_repo(settings, "sym-git")) is None

    # Regular .git pointer file pointing to an arbitrary outside path without workspace_git_root.
    ptr_repo = settings.workspace_root / "ptr-git"
    ptr_repo.mkdir()
    (ptr_repo / ".git").write_text(f"gitdir: {outside_git}\n")
    assert resolve_git_context(settings, resolve_repo(settings, "ptr-git")) is None
