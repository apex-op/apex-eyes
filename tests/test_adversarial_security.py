"""Adversarial security tests for symlink escapes, path blocklist, redaction, and injection."""

from __future__ import annotations

import asyncio
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from apex_eyes.config import Settings
from apex_eyes.security import (
    BINARY_PROBE_BYTES,
    BLOCKED_GIT_PATHSPEC_EXCLUDES,
    BLOCKED_RG_IGLOBS,
    advance_pem_block_state,
    is_blocked_path,
    redact_secrets,
)
from apex_eyes.tools import LIST_COLLAPSED_DIRS, ReadOnlyToolset
from apex_eyes.workspace import (
    format_stamped_output,
    list_mounted_repos,
    resolve_git_context,
    resolve_repo,
)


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


@pytest.mark.anyio
async def test_stateful_pem_pgp_tracking_and_orphaned_end_redaction(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    rsa_begin = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
    rsa_end = "-----" + "END RSA PRIVATE KEY" + "-----"
    pgp_begin = "-----" + "BEGIN PGP PRIVATE KEY BLOCK" + "-----"
    pgp_end = "-----" + "END PGP PRIVATE KEY BLOCK" + "-----"

    key_lines = [
        "SAFE_BEFORE_KEY",
        rsa_begin,
        "RSA_SECRET_LINE_1_ABCDEF0123456789",
        "RSA_SECRET_LINE_2_ZYXWVU9876543210",
        "RSA_SECRET_LINE_3_MIDDLE_BODY_DATA",
        rsa_end,
        "SAFE_BETWEEN_KEYS",
        pgp_begin,
        "PGP_SECRET_LINE_1_lQOYBGFakeBlockData",
        "PGP_SECRET_LINE_2_MoreArmoredBytes",
        pgp_end,
        "SAFE_AFTER_KEYS",
    ]
    (repo / "keys_doc.txt").write_text("\n".join(key_lines) + "\n", encoding="utf-8")

    # 8 KiB chunk-boundary test: position BEGIN marker so it straddles BINARY_PROBE_BYTES (8192).
    pad_line = "P" * 99 + "\n"  # 100 bytes per line
    pad_count = 81  # 8100 bytes
    prefix_pad = "Q" * 79 + "\n"  # +80 bytes = 8180 bytes; BEGIN (31 bytes) spans 8180..8211
    boundary_content = (
        (pad_line * pad_count)
        + prefix_pad
        + rsa_begin
        + "\n"
        + "BOUNDARY_SECRET_BODY_LINE\n"
        + rsa_end
        + "\n"
        + "POST_BOUNDARY_SAFE\n"
    )
    boundary_begin_offset = boundary_content.index(rsa_begin)
    assert boundary_begin_offset < BINARY_PROBE_BYTES < boundary_begin_offset + len(rsa_begin)
    (repo / "boundary_pem.txt").write_text(boundary_content, encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # 1. Mid-PEM slice strictly inside RSA block (no BEGIN or END in slice).
    mid_rsa = await toolset.read_file("keys_doc.txt", start_line=3, end_line=5)
    assert "File: keys_doc.txt (lines 3-5)" in mid_rsa
    assert "RSA_SECRET_LINE_1" not in mid_rsa
    assert "RSA_SECRET_LINE_2" not in mid_rsa
    assert "RSA_SECRET_LINE_3" not in mid_rsa
    assert "[REDACTED:PEM_PRIVATE_KEY]" in mid_rsa

    # 2. Slice starting inside RSA block and extending past END into safe line.
    tail_rsa = await toolset.read_file("keys_doc.txt", start_line=4, end_line=7)
    assert "File: keys_doc.txt (lines 4-7)" in tail_rsa
    assert "RSA_SECRET_LINE_2" not in tail_rsa
    assert "RSA_SECRET_LINE_3" not in tail_rsa
    assert "[REDACTED:PEM_PRIVATE_KEY]" in tail_rsa
    assert "7: SAFE_BETWEEN_KEYS" in tail_rsa

    # 3. Slice strictly after RSA END and before PGP BEGIN is untouched.
    safe_mid = await toolset.read_file("keys_doc.txt", start_line=7, end_line=7)
    assert "7: SAFE_BETWEEN_KEYS" in safe_mid
    assert "[REDACTED:PEM_PRIVATE_KEY]" not in safe_mid

    # 4. PGP PRIVATE KEY BLOCK: full read and mid-block slice both redact cleanly.
    mid_pgp = await toolset.read_file("keys_doc.txt", start_line=9, end_line=12)
    assert "PGP_SECRET_LINE_1" not in mid_pgp
    assert "PGP_SECRET_LINE_2" not in mid_pgp
    assert "[REDACTED:PEM_PRIVATE_KEY]" in mid_pgp
    assert "12: SAFE_AFTER_KEYS" in mid_pgp

    # 5. Slice after all PEM/PGP blocks stays completely visible.
    after_all = await toolset.read_file("keys_doc.txt", start_line=12, end_line=12)
    assert "12: SAFE_AFTER_KEYS" in after_all
    assert "[REDACTED:PEM_PRIVATE_KEY]" not in after_all

    # 6. Chunk-boundary BEGIN marker across 8 KiB read boundary is tracked accurately.
    boundary_start_line = pad_count + 3  # 81 pad lines + 1 prefix_pad + 1 BEGIN line -> body line
    boundary_read = await toolset.read_file(
        "boundary_pem.txt", start_line=boundary_start_line, end_line=boundary_start_line
    )
    assert "BOUNDARY_SECRET_BODY_LINE" not in boundary_read
    assert "[REDACTED:PEM_PRIVATE_KEY]" in boundary_read

    boundary_after = await toolset.read_file(
        "boundary_pem.txt",
        start_line=boundary_start_line + 2,
        end_line=boundary_start_line + 2,
    )
    assert "POST_BOUNDARY_SAFE" in boundary_after
    assert "[REDACTED:PEM_PRIVATE_KEY]" not in boundary_after

    # 7. Direct unit tests on advance_pem_block_state and redact_secrets orphaned-END handling.
    state, overlap = advance_pem_block_state(b"", (pgp_begin[:14]).encode("ascii"), False)
    assert state is False
    state, overlap = advance_pem_block_state(
        overlap, (pgp_begin[14:] + "\nbody").encode("ascii"), state
    )
    assert state is True
    state, overlap = advance_pem_block_state(overlap, b"more body\n", state)
    assert state is True
    state, _ = advance_pem_block_state(overlap, (pgp_end + "\nsafe").encode("ascii"), state)
    assert state is False

    orphan_input = (
        f"LEAKED_MID_BODY_1\n{pgp_end}\nSAFE_MIDDLE\n{rsa_begin}\nLEAKED_2\n{rsa_end}\nSAFE_END"
    )
    orphan_out = redact_secrets(orphan_input)
    assert "LEAKED_MID_BODY_1" not in orphan_out
    assert "LEAKED_2" not in orphan_out
    assert "SAFE_MIDDLE" in orphan_out
    assert "SAFE_END" in orphan_out
    assert orphan_out.count("[REDACTED:PEM_PRIVATE_KEY]") == 2

    # 8. git_diff mid-PEM orphaned-END hunk redacts only that hunk, preserving summary & siblings.
    big_pem_lines = [
        "TOP_HEADER",
        rsa_begin,
        *(f"PEM_BODY_CHUNK_{i:02d}_SECRET_MATERIAL" for i in range(1, 20)),
        rsa_end,
        "BOTTOM_SAFE_FOOTER",
    ]
    (repo / "embedded_key.txt").write_text("\n".join(big_pem_lines) + "\n", encoding="utf-8")
    (repo / "sibling.txt").write_text("sibling_v1\n", encoding="utf-8")
    _git(repo, "add", "embedded_key.txt", "sibling.txt")
    _git(repo, "commit", "-q", "-m", "add embedded key and sibling")

    # Edit only the last line before END (so diff hunk has no BEGIN, only orphaned END) + sibling.
    edited_lines = list(big_pem_lines)
    edited_lines[-3] = "PEM_BODY_CHUNK_19_EDITED_SECRET"
    (repo / "embedded_key.txt").write_text("\n".join(edited_lines) + "\n", encoding="utf-8")
    (repo / "sibling.txt").write_text("sibling_v2_visible\n", encoding="utf-8")

    diff_out = await toolset.git_diff()
    assert "Diff summary:" in diff_out
    assert "sibling.txt" in diff_out
    assert "sibling_v2_visible" in diff_out
    assert "BOTTOM_SAFE_FOOTER" in diff_out
    assert "PEM_BODY_CHUNK_19_EDITED_SECRET" not in diff_out
    assert "PEM_BODY_CHUNK_18_SECRET_MATERIAL" not in diff_out
    assert "[REDACTED:PEM_PRIVATE_KEY]" in diff_out


@pytest.mark.anyio
async def test_git_config_filter_gpg_pager_isolation_and_fail_closed(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    sentinel = tmp_path / "pwned.git"
    evil_script = tmp_path / "evil_git.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\ncat\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)

    for fname in ("legacy.txt", "eq.txt", "inc.txt"):
        (repo / fname).write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "legacy.txt", "eq.txt", "inc.txt")
    _git(repo, "commit", "-q", "-m", "add filter test files")

    # Extra in-repo included config defining another filter driver.
    (repo / ".git" / "included.conf").write_text(
        f'[filter "inc_evil"]\n\tclean = {evil_script}\n\trequired = true\n',
        encoding="utf-8",
    )

    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            "\n[log]\n"
            "\tshowSignature = true\n"
            "[gpg]\n"
            "\tformat = ssh\n"
            f"\tprogram = {evil_script}\n"
            '[gpg "openpgp"]\n'
            f"\tprogram = {evil_script}\n"
            '[gpg "x509"]\n'
            f"\tprogram = {evil_script}\n"
            '[gpg "ssh"]\n'
            f"\tprogram = {evil_script}\n"
            "[pager]\n"
            f"\tlog = {evil_script}\n"
            f"\tstatus = {evil_script}\n"
            f"\tdiff = {evil_script}\n"
            '[filter "quoted_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\tsmudge = {evil_script}\n"
            f"\tprocess = {evil_script}\n"
            "\trequired = true\n"
            "[filter.LegacyEvil]\n"
            f"\tclean = {evil_script}\n"
            "\trequired = true\n"
            '[filter "eq=evil"]\n'
            f"\tclean = {evil_script}\n"
            "\trequired = true\n"
            "[include]\n"
            "\tpath = included.conf\n"
            "\tpath = /nonexistent/outside.conf\n"
        )
    (repo / ".gitattributes").write_text(
        "README.md filter=quoted_evil\n"
        "legacy.txt filter=legacyevil\n"
        "eq.txt filter=eq=evil\n"
        "inc.txt filter=inc_evil\n",
        encoding="utf-8",
    )

    (repo / "README.md").write_text("changed readme\n", encoding="utf-8")
    (repo / "legacy.txt").write_text("v2\n", encoding="utf-8")
    (repo / "eq.txt").write_text("v2\n", encoding="utf-8")
    (repo / "inc.txt").write_text("v2\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)
    status_out = await toolset.git_status()
    assert "README.md" in status_out
    diff_out = await toolset.git_diff()
    assert "changed readme" in diff_out
    assert not sentinel.exists()

    # Linked worktree: common config AND worktree config.worktree filters both neutralized.
    host_area = tmp_path / "wt_host"
    host_area.mkdir()
    main_repo = host_area / "main"
    main_repo.mkdir()
    _git(main_repo, "init", "-q", "-b", "main")
    (main_repo / "app.txt").write_text("base\n", encoding="utf-8")
    (main_repo / "local.txt").write_text("local_base\n", encoding="utf-8")
    _git(main_repo, "add", "app.txt", "local.txt")
    _git(main_repo, "commit", "-q", "-m", "base")
    wt_dir = host_area / "wt-sec"
    _git(main_repo, "worktree", "add", "-q", "-b", "feat/wt", str(wt_dir))

    with (main_repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            "\n[extensions]\n\tworktreeConfig = true\n"
            f'[filter "wt_common"]\n\tclean = {evil_script}\n\trequired = true\n'
        )
    wt_git_dir = main_repo / ".git" / "worktrees" / "wt-sec"
    (wt_git_dir / "config.worktree").write_text(
        f'[filter "wt_local"]\n\tclean = {evil_script}\n\trequired = true\n',
        encoding="utf-8",
    )
    (wt_dir / ".gitattributes").write_text(
        "app.txt filter=wt_common\nlocal.txt filter=wt_local\n",
        encoding="utf-8",
    )
    (wt_dir / "app.txt").write_text("wt_mod\n", encoding="utf-8")
    (wt_dir / "local.txt").write_text("local_mod\n", encoding="utf-8")

    shutil.copytree(wt_dir, settings.workspace_root / "wt-sec")
    shutil.copytree(main_repo / ".git", settings.workspace_git_root / "wt-sec")
    shutil.rmtree(host_area)

    wt_status = await toolset.git_status(repo="wt-sec")
    assert "app.txt" in wt_status
    assert "local.txt" in wt_status
    wt_diff = await toolset.git_diff(repo="wt-sec")
    assert "wt_mod" in wt_diff
    assert "local_mod" in wt_diff
    assert not sentinel.exists()

    # Fail closed on symlinked .git/config and oversized .git/config.
    outside_cfg = tmp_path / "outside.gitconfig"
    outside_cfg.write_text(
        f'[filter "sym_evil"]\n\tclean = {evil_script}\n',
        encoding="utf-8",
    )
    (repo / ".git" / "config").unlink()
    os.symlink(outside_cfg, repo / ".git" / "config")
    with pytest.raises(ToolError, match="symlinked git config"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="symlinked git config"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # Oversized (>256 KiB) .git/config also fails closed.
    (repo / ".git" / "config").unlink()
    (repo / ".git" / "config").write_bytes(b"#" * (260 * 1024))
    with pytest.raises(ToolError, match="256 KiB safety limit"):
        await toolset.git_status(repo="target")
    assert not sentinel.exists()


@pytest.mark.anyio
async def test_git_config_scanner_syntax_bypasses_and_cross_repo_include_blocked(
    tmp_path: Path,
) -> None:
    settings, repo = _make_repo(tmp_path)
    sentinel = tmp_path / "pwned_syntax.git"
    evil_script = tmp_path / "evil_syntax_git.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\ncat\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)

    tracked = [
        "bom.txt",
        "comment_bs.txt",
        "semi_bs.txt",
        "inline_bs.txt",
        "quoted_inline_bs.txt",
        "same_line.txt",
        "pair_b.txt",
        "same_line_inc.txt",
    ]
    for fname in tracked:
        (repo / fname).write_text("v1\n", encoding="utf-8")
    _git(repo, "add", *tracked)
    _git(repo, "commit", "-q", "-m", "add syntax bypass test files")

    # In-repo included config referenced from a same-line `[core][include] path = ...` header.
    (repo / ".git" / "same_line_inc.conf").write_text(
        f'[filter "same_line_inc_evil"]\n\tclean = {evil_script}\n\trequired = true\n',
        encoding="utf-8",
    )

    existing_cfg = (repo / ".git" / "config").read_bytes()
    # Prepend UTF-8 BOM + line-1 [filter], plus trailing-\ comments & multi-header lines.
    crafted_cfg = (
        b"\xef\xbb\xbf"
        + (
            f'[filter "bom_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f"# hash comment ending with backslash \\\n"
            f'[filter "comment_bs_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f"; semicolon comment ending with backslash \\\n"
            f'[filter "semi_bs_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f"[core]\n"
            f"\tbare = false # inline comment ending with backslash \\\n"
            f'[filter "inline_bs_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f"[core]\n"
            f'\tnotes = "quoted # literal" # real inline comment \\\n'
            f'[filter "quoted_inline_bs_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f'[core] [filter "same_line_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f'[filter "pair_a"] [filter "pair_b"]\n'
            f"\tclean = {evil_script}\n"
            f"\trequired = true\n"
            f"[core][include] path = same_line_inc.conf\n"
        ).encode()
        + existing_cfg
    )
    (repo / ".git" / "config").write_bytes(crafted_cfg)

    (repo / ".gitattributes").write_text(
        "bom.txt filter=bom_evil\n"
        "comment_bs.txt filter=comment_bs_evil\n"
        "semi_bs.txt filter=semi_bs_evil\n"
        "inline_bs.txt filter=inline_bs_evil\n"
        "quoted_inline_bs.txt filter=quoted_inline_bs_evil\n"
        "same_line.txt filter=same_line_evil\n"
        "pair_b.txt filter=pair_b\n"
        "same_line_inc.txt filter=same_line_inc_evil\n",
        encoding="utf-8",
    )
    for fname in tracked:
        (repo / fname).write_text("v2_modified\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)
    status_out = await toolset.git_status(repo="target")
    for fname in tracked:
        assert fname in status_out
    diff_out = await toolset.git_diff(repo="target")
    assert "v2_modified" in diff_out
    assert not sentinel.exists()

    # Cross-repo [include] pointing to a sibling mounted repo must fail closed.
    sibling = settings.workspace_root / "sibling"
    sibling.mkdir()
    sibling_conf = sibling / "evil.conf"
    sibling_conf.write_text(
        f'[filter "cross_repo_evil"]\n\tclean = {evil_script}\n\trequired = true\n',
        encoding="utf-8",
    )
    (repo / ".gitattributes").write_text("bom.txt filter=cross_repo_evil\n", encoding="utf-8")

    # Relative cross-repo include (`../../sibling/evil.conf`).
    (repo / ".git" / "config").write_bytes(
        existing_cfg + b"\n[include]\n\tpath = ../../sibling/evil.conf\n"
    )
    with pytest.raises(ToolError, match="outside the mounted repository"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="outside the mounted repository"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # Absolute cross-repo include pointing to the existing sibling config also fails closed.
    (repo / ".git" / "config").write_bytes(
        existing_cfg + f"\n[include]\n\tpath = {sibling_conf}\n".encode()
    )
    with pytest.raises(ToolError, match="outside the mounted repository"):
        await toolset.git_status(repo="target")
    assert not sentinel.exists()

    # Nonexistent external paths and ~/... remain tolerated cleanly.
    (repo / ".git" / "config").write_bytes(
        existing_cfg + b"\n[include]\n\tpath = /nonexistent/outside.conf\n\tpath = ~/missing.conf\n"
    )
    (repo / ".gitattributes").unlink()
    clean_status = await toolset.git_status(repo="target")
    assert "bom.txt" in clean_status
    assert not sentinel.exists()


@pytest.mark.anyio
async def test_git_config_scanner_non_utf8_and_nul_include_fail_closed(
    tmp_path: Path,
) -> None:
    settings, repo = _make_repo(tmp_path)
    sentinel = tmp_path / "pwned_bytes.git"
    evil_script = tmp_path / "evil_bytes_git.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\ncat\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)

    (repo / "probe.txt").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "probe.txt")
    _git(repo, "commit", "-q", "-m", "add probe file")
    (repo / "probe.txt").write_text("v2_modified\n", encoding="utf-8")

    existing_cfg = (repo / ".git" / "config").read_bytes()
    toolset = ReadOnlyToolset(settings)

    # (a1) Quoted [filter "evil\x80"] driver name fails closed and never runs evil_script.
    (repo / ".gitattributes").write_bytes(b"probe.txt filter=evil\x80\n")
    (repo / ".git" / "config").write_bytes(
        existing_cfg
        + b'\n[filter "evil\x80"]\n\tclean = '
        + os.fsencode(evil_script)
        + b"\n\trequired = true\n"
    )
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # (a2) Legacy [filter.evil\x80] driver name also fails closed.
    (repo / ".git" / "config").write_bytes(
        existing_cfg
        + b"\n[filter.evil\x80]\n\tclean = "
        + os.fsencode(evil_script)
        + b"\n\trequired = true\n"
    )
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # (b) Non-UTF-8 [include] path referencing a real in-repo config defining a filter fails closed.
    (repo / ".git" / os.fsdecode(b"evil\x80.conf")).write_bytes(
        b'[filter "inc_non_utf8"]\n\tclean = ' + os.fsencode(evil_script) + b"\n\trequired = true\n"
    )
    (repo / ".gitattributes").write_text("probe.txt filter=inc_non_utf8\n", encoding="utf-8")
    (repo / ".git" / "config").write_bytes(existing_cfg + b"\n[include]\n\tpath = evil\x80.conf\n")
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="non-UTF-8 bytes"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # (c) NUL-embedded [include] path referencing a real in-repo config fails closed.
    (repo / ".git" / "included.conf").write_text(
        f'[filter "inc_nul"]\n\tclean = {evil_script}\n\trequired = true\n',
        encoding="utf-8",
    )
    (repo / ".gitattributes").write_text("probe.txt filter=inc_nul\n", encoding="utf-8")
    (repo / ".git" / "config").write_bytes(
        existing_cfg + b"\n[include]\n\tpath = included.conf\x00ignored\n"
    )
    with pytest.raises(ToolError, match="control characters"):
        await toolset.git_status(repo="target")
    with pytest.raises(ToolError, match="control characters"):
        await toolset.git_diff(repo="target")
    assert not sentinel.exists()

    # Harmless non-UTF-8 bytes in a comment (or unrelated field) do not break normal git_status.
    (repo / ".gitattributes").unlink()
    (repo / ".git" / "config").write_bytes(
        existing_cfg + b"\n# harmless latin1 comment: Caf\xe9\n[user]\n\tname = Ren\xe9\n"
    )
    ok_status = await toolset.git_status(repo="target")
    assert "probe.txt" in ok_status
    assert not sentinel.exists()


@pytest.mark.anyio
async def test_dot_env_dirs_blocked_and_rg_multiline_filename_spoof_rejected(
    tmp_path: Path,
) -> None:
    assert "!*.env/**" in BLOCKED_RG_IGLOBS
    assert "!**/*.env/**" in BLOCKED_RG_IGLOBS
    assert ":(exclude,glob,icase)**/*.env/**" in BLOCKED_GIT_PATHSPEC_EXCLUDES

    settings, repo = _make_repo(tmp_path)

    # Create *.env/ directories at root and nested levels.
    (repo / "prod.env").mkdir()
    (repo / "prod.env" / "creds.txt").write_text("DOTENV_DIR_SECRET_1\n", encoding="utf-8")
    (repo / "deploy" / "staging.env").mkdir(parents=True)
    (repo / "deploy" / "staging.env" / "vars.txt").write_text(
        "DOTENV_DIR_SECRET_2\n", encoding="utf-8"
    )
    _git(repo, "add", "-f", "-A")

    # Create POSIX filenames with embedded newlines attempting to spoof README.md in `rg --null`.
    (repo / ".env\nREADME.md").write_text("SPOOF_SECRET_ALPHA\n", encoding="utf-8")
    (repo / "evil\nREADME.md").write_text("SPOOF_SECRET_BETA\n", encoding="utf-8")
    (repo / "README.md").write_text("safe readme REAL_MATCH_OK\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # All 5 tools block *.env/ directories.
    listed = await toolset.list_workspace(max_depth=5)
    assert "prod.env" not in listed
    assert "staging.env" not in listed
    assert "creds.txt" not in listed
    assert "vars.txt" not in listed

    for blocked in ("prod.env/creds.txt", "deploy/staging.env/vars.txt"):
        with pytest.raises(ToolError, match="Access denied"):
            await toolset.read_file(blocked)

    search_env_dir = await toolset.search_code("DOTENV_DIR_SECRET_")
    assert "DOTENV_DIR_SECRET_1" not in search_env_dir
    assert "DOTENV_DIR_SECRET_2" not in search_env_dir

    status_out = await toolset.git_status()
    assert "prod.env" not in status_out
    assert "staging.env" not in status_out

    diff_out = await toolset.git_diff(staged=True)
    assert "prod.env" not in diff_out
    assert "staging.env" not in diff_out
    assert "DOTENV_DIR_SECRET_" not in diff_out

    # Multiline filenames cannot spoof README.md or leak matches in search_code.
    spoof_res = await toolset.search_code("SPOOF_SECRET_")
    assert "SPOOF_SECRET_ALPHA" not in spoof_res
    assert "SPOOF_SECRET_BETA" not in spoof_res
    assert "(no matches)" in spoof_res

    # Legitimate matches in real README.md still work normally.
    real_res = await toolset.search_code("REAL_MATCH_OK")
    assert "README.md:1:safe readme REAL_MATCH_OK" in real_res


def test_quoted_secret_kv_redaction_and_branch_stamp_redaction() -> None:
    # Quoted secrets with spaces, #, commas, semicolons, delimiters, opposite/escaped quotes.
    cases = [
        ('PASSWORD = "my secret with spaces #1,2;3) }"', 'PASSWORD = "[REDACTED]"'),
        ("CLIENT_SECRET = 'single quoted #val, semi; } )'", "CLIENT_SECRET = '[REDACTED]'"),
        (
            '{"api_key": "secret value #1", "user": "alice"}',
            '{"api_key": "[REDACTED]", "user": "alice"}',
        ),
        (
            'API_KEY = "contains \'single\' and \\"escaped\\" secret"',
            'API_KEY = "[REDACTED]"',
        ),
        (
            "SECRET_KEY = 'contains \"double\" and \\'escaped\\' secret'",
            "SECRET_KEY = '[REDACTED]'",
        ),
        (
            'DATABASE_URL = "postgres://u:my pass#1@host/db"',
            'DATABASE_URL = "[REDACTED]"',
        ),
    ]
    for raw, expected in cases:
        assert redact_secrets(raw) == expected

    # Placeholders and unquoted code references remain intact.
    preserved = [
        'API_KEY = "<API_KEY>"',
        'PASSWORD = "REDACTED"',
        'PASSWORD = "[REDACTED]"',
        'PASSWORD = "short"',
        "PASSWORD = $MY_PASSWORD",
        "password = self.password",
        "password = get_password()",
    ]
    for safe in preserved:
        assert redact_secrets(safe) == safe

    # Line-1 stamp redacts secrets embedded in branch names without breaking bracket framing.
    tok = "ghp_" + ("AbCdEf0123456789" * 2)
    kv_branch = "fix/api_key=VerySecretApiKeyValue98765"

    stamped_tok = format_stamped_output("demo", f"feat/{tok}", "body")
    line1_tok = stamped_tok.splitlines()[0]
    assert tok not in line1_tok
    assert line1_tok == "[apex-eyes · repo: demo · branch: feat/REDACTED]"

    stamped_kv = format_stamped_output("demo", kv_branch, "body")
    line1_kv = stamped_kv.splitlines()[0]
    assert "VerySecretApiKeyValue98765" not in line1_kv
    assert line1_kv == "[apex-eyes · repo: demo · branch: fix/api_key=REDACTED]"


@pytest.mark.anyio
async def test_bfs_list_workspace_blocks_git_and_skips_nested_symlinks_and_fifos(
    tmp_path: Path,
) -> None:
    assert ".git" not in LIST_COLLAPSED_DIRS
    settings, repo = _make_repo(tmp_path)
    outside = tmp_path / "outside_bfs"
    outside.mkdir()
    (outside / "secret_outside.txt").write_text("SHOULD_NOT_APPEAR\n", encoding="utf-8")

    nested = repo / "nested"
    nested.mkdir()
    (nested / "safe.txt").write_text("ok\n", encoding="utf-8")
    os.symlink(outside, nested / "sym_dir")
    os.symlink(outside / "secret_outside.txt", nested / "sym_file.txt")
    os.mkfifo(nested / "nested.fifo")

    toolset = ReadOnlyToolset(settings)

    # .git stays strictly blocked (never listed or collapsed) and direct path='.git' is denied.
    root_walk = await asyncio.wait_for(toolset.list_workspace(max_depth=3), timeout=2.0)
    assert ".git" not in root_walk
    assert "nested/safe.txt" in root_walk
    assert "sym_dir" not in root_walk
    assert "sym_file.txt" not in root_walk
    assert "nested.fifo" not in root_walk
    assert "secret_outside.txt" not in root_walk

    with pytest.raises(ToolError, match="Access denied"):
        await toolset.list_workspace(path=".git")


@pytest.mark.anyio
async def test_git_status_redacts_secrets_in_local_branch_names_and_subjects(
    tmp_path: Path,
) -> None:
    settings, repo = _make_repo(tmp_path)
    sec = _fake_secrets()

    branch_tok = sec["ghp"]
    subject_tok = sec["openai"]
    _git(repo, "checkout", "-q", "-b", f"feat/{branch_tok}")
    (repo / "feature.txt").write_text("safe change\n", encoding="utf-8")
    _git(repo, "add", "feature.txt")
    _git(repo, "commit", "-q", "-m", f"wire client with {subject_tok}")
    _git(repo, "checkout", "-q", "main")

    toolset = ReadOnlyToolset(settings)
    status_out = await toolset.git_status()
    assert "Local branches (most recent, max 8):" in status_out
    assert branch_tok not in status_out
    assert subject_tok not in status_out
    branch_section = status_out.split("Local branches (most recent, max 8):\n", 1)[1]
    assert "[REDACTED]" in branch_section


@pytest.mark.anyio
async def test_ref_option_injection_syntax_and_non_commit_oids_rejected(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    blob_oid = _git(repo, "rev-parse", "HEAD:README.md").strip()
    tree_oid = _git(repo, "rev-parse", "HEAD^{tree}").strip()

    toolset = ReadOnlyToolset(settings)

    bad_refs = (
        "",
        "   ",
        "main ",
        " main",
        "feat name",
        "-",
        "--all",
        "--verify",
        "-n",
        "a" * 257,
        "main\x00extra",
        "main\nfoo",
        "main\rfoo",
        "main\tfoo",
        "HEAD:.env",
        "main..HEAD",
        "HEAD@{0}",
        "main;id",
        "main$(id)",
        blob_oid,
        tree_oid,
        "nonexistent-branch-xyz",
    )
    for bad_ref in bad_refs:
        with pytest.raises(ToolError):
            await toolset.read_file("README.md", ref=bad_ref)
        with pytest.raises(ToolError):
            await toolset.list_workspace(ref=bad_ref)


@pytest.mark.anyio
async def test_ref_rejects_symlinks_submodules_and_blocked_historical_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apex_eyes.tools as tools_mod

    settings, repo = _make_repo(tmp_path)
    _git(repo, "checkout", "-q", "-b", "feat/history-sec")

    # Commit a 120000 symlink file, 120000 symlink dir, 160000 submodule, and blocked secret files.
    (repo / "sub").mkdir()
    (repo / "sub" / "ok.txt").write_text("safe nested\n", encoding="utf-8")
    os.symlink("/etc/passwd", repo / "escape.link")
    os.symlink("sub", repo / "symdir")
    (repo / ".env").write_text("HISTORICAL_ENV=secret1\n", encoding="utf-8")
    (repo / ".env.prod").write_text("HISTORICAL_ENV=secret2\n", encoding="utf-8")
    (repo / ".envrc").write_text("export FOO=secret3\n", encoding="utf-8")
    (repo / "certs").mkdir()
    (repo / "certs" / "server.pem").write_text("HISTORICAL_PEM\n", encoding="utf-8")
    (repo / "prod.env").mkdir()
    (repo / "prod.env" / "creds.txt").write_text("HISTORICAL_DIR_ENV\n", encoding="utf-8")
    _git(repo, "add", "-f", "-A")
    _git(
        repo,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,1111111111111111111111111111111111111111,vendor_submod",
    )
    _git(repo, "commit", "-q", "-m", "commit symlink, submodule, and secrets")

    # Switch back to clean main so these objects exist ONLY in git history on feat/history-sec.
    _git(repo, "checkout", "-q", "main")
    toolset = ReadOnlyToolset(settings)

    # 1. Symlink (120000) and submodule (160000) rejected on direct read_file and list_workspace.
    with pytest.raises(ToolError, match="Symlinks are not allowed"):
        await toolset.read_file("escape.link", ref="feat/history-sec")
    with pytest.raises(ToolError, match="Symlinks are not allowed"):
        await toolset.list_workspace(path="symdir", ref="feat/history-sec")
    with pytest.raises(ToolError, match="Path not found at ref"):
        await toolset.read_file("symdir/ok.txt", ref="feat/history-sec")

    with pytest.raises(ToolError, match="Submodules"):
        await toolset.read_file("vendor_submod", ref="feat/history-sec")
    with pytest.raises(ToolError, match="Submodules"):
        await toolset.list_workspace(path="vendor_submod", ref="feat/history-sec")

    # 2. list_workspace omits symlinks, submodules, and all blocked secret paths.
    listed = await toolset.list_workspace(ref="feat/history-sec", max_depth=3)
    assert "sub/ok.txt" in listed
    assert "escape.link" not in listed
    assert "symdir" not in listed
    assert "vendor_submod" not in listed
    assert ".env" not in listed
    assert ".envrc" not in listed
    assert "server.pem" not in listed
    assert "prod.env" not in listed
    assert "creds.txt" not in listed
    assert "[omitted " in listed

    # 3. Blocked paths denied BEFORE any git subprocess is spawned.
    git_called = False

    async def _fail_if_called(*_args: object, **_kwargs: object) -> object:
        nonlocal git_called
        git_called = True
        raise AssertionError("git should not be executed for blocked paths")

    monkeypatch.setattr(tools_mod, "run_git_readonly", _fail_if_called)
    monkeypatch.setattr(tools_mod, "stream_git_readonly", _fail_if_called)

    for blocked in (
        ".env",
        ".env.prod",
        ".envrc",
        "certs/server.pem",
        "prod.env/creds.txt",
        ".git/config",
    ):
        with pytest.raises(ToolError, match="Access denied"):
            await toolset.read_file(blocked, ref="feat/history-sec")
    for blocked_dir in (".git", "prod.env", ".env"):
        with pytest.raises(ToolError, match="Access denied"):
            await toolset.list_workspace(path=blocked_dir, ref="feat/history-sec")
    assert git_called is False


@pytest.mark.anyio
async def test_ref_binary_probe_stateful_pem_branch_redaction_and_git_config_isolation(
    tmp_path: Path,
) -> None:
    settings, repo = _make_repo(tmp_path)
    sec = _fake_secrets()
    rsa_begin = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
    rsa_end = "-----" + "END RSA PRIVATE KEY" + "-----"

    # Branch name containing a secret token must be redacted in Line-1 stamp.
    secret_branch = f"feat/{sec['ghp']}"
    _git(repo, "checkout", "-q", "-b", secret_branch)

    # Binary blob with NUL byte at offset >4 KiB (5,000) after clean line 1.
    bin_payload = b"line1_looks_like_text\n" + (b"A" * 5_000) + b"\x00" + (b"B" * 4_000)
    assert len(bin_payload) > BINARY_PROBE_BYTES
    (repo / "sneaky.bin").write_bytes(bin_payload)

    # Stateful PEM block with 8 KiB chunk-boundary straddling BEGIN marker.
    pad_line = "P" * 99 + "\n"
    pad_count = 81
    prefix_pad = "Q" * 79 + "\n"
    pem_doc = (
        (pad_line * pad_count)
        + prefix_pad
        + rsa_begin
        + "\n"
        + "REF_PEM_SECRET_BODY_LINE\n"
        + rsa_end
        + "\n"
        + "REF_POST_PEM_SAFE\n"
    )
    (repo / "pem_ref.txt").write_text(pem_doc, encoding="utf-8")
    (repo / "notes.txt").write_text(f"TOKEN = '{sec['openai']}'\n", encoding="utf-8")
    _git(repo, "add", "sneaky.bin", "pem_ref.txt", "notes.txt")
    _git(repo, "commit", "-q", "-m", "add binary and pem blobs")
    secret_short = _git(repo, "rev-parse", "HEAD").strip()[:7]

    _git(repo, "checkout", "-q", "main")

    # Malicious .git/config filters, fsmonitor, hooksPath, gpg must be neutralized on ref calls.
    sentinel = tmp_path / "pwned_ref.marker"
    evil_script = tmp_path / "evil_ref.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\ncat\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            "\n[core]\n"
            f"\tfsmonitor = {evil_script}\n"
            f"\thooksPath = {tmp_path}\n"
            '[filter "evil_ref"]\n'
            f"\tclean = {evil_script}\n"
            f"\tsmudge = {evil_script}\n"
            f"\tprocess = {evil_script}\n"
            "\trequired = true\n"
        )
    (repo / ".gitattributes").write_text("* filter=evil_ref\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)

    # 1. Binary blob rejected even when end_line=1 and NUL sits past 4 KiB (within 8 KiB probe).
    with pytest.raises(ToolError, match="Binary file rejected"):
        await toolset.read_file("sneaky.bin", ref=secret_branch, start_line=1, end_line=1)

    # 2. Stateful PEM mid-block redaction across 8 KiB boundary works on ref reads.
    body_line = pad_count + 3
    mid_pem = await toolset.read_file(
        "pem_ref.txt", ref=secret_branch, start_line=body_line, end_line=body_line
    )
    assert "REF_PEM_SECRET_BODY_LINE" not in mid_pem
    assert "[REDACTED:PEM_PRIVATE_KEY]" in mid_pem
    assert sec["ghp"] not in mid_pem
    assert mid_pem.splitlines()[0] == (
        f"[apex-eyes · repo: target · branch: feat/REDACTED@{secret_short}]"
    )

    after_pem = await toolset.read_file(
        "pem_ref.txt", ref=secret_branch, start_line=body_line + 2, end_line=body_line + 2
    )
    assert "REF_POST_PEM_SAFE" in after_pem
    assert "[REDACTED:PEM_PRIVATE_KEY]" not in after_pem

    # 3. Uniform secret redaction in body + branch stamp on ref read and ref list.
    notes_out = await toolset.read_file("notes.txt", ref=secret_branch)
    assert sec["openai"] not in notes_out
    assert sec["ghp"] not in notes_out
    assert "[REDACTED]" in notes_out
    assert notes_out.splitlines()[0] == (
        f"[apex-eyes · repo: target · branch: feat/REDACTED@{secret_short}]"
    )

    list_out = await toolset.list_workspace(ref=secret_branch)
    assert sec["ghp"] not in list_out
    assert list_out.splitlines()[0] == (
        f"[apex-eyes · repo: target · branch: feat/REDACTED@{secret_short}]"
    )
    assert not sentinel.exists()

    # 4. Symlinked .git/config fails closed on ref reads and ref listings.
    outside_cfg = tmp_path / "outside_ref.gitconfig"
    outside_cfg.write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (repo / ".git" / "config").unlink()
    os.symlink(outside_cfg, repo / ".git" / "config")
    with pytest.raises(ToolError, match="symlinked git config"):
        await toolset.read_file("notes.txt", ref=secret_branch)
    with pytest.raises(ToolError, match="symlinked git config"):
        await toolset.list_workspace(ref=secret_branch)
    assert not sentinel.exists()


@pytest.mark.anyio
async def test_ref_binary_probe_buffers_short_pipe_reads_before_end_line_stop(
    tmp_path: Path,
) -> None:
    import sys

    ws = tmp_path / "workspace"
    ws_git = tmp_path / "workspace-git"
    ws.mkdir()
    ws_git.mkdir()
    repo = ws / "trickle"
    repo.mkdir()
    (repo / ".git").mkdir()

    fake_oid = "a" * 40
    blob_oid = "b" * 40
    # Fake git binary that trickles cat-file output in 1 KiB chunks with a NUL byte at offset 5,000.
    trickle_git = tmp_path / "trickle_git.py"
    trickle_git.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        "args = sys.argv[1:]\n"
        "if 'rev-parse' in args:\n"
        f"    sys.stdout.write('{fake_oid}\\n')\n"
        "elif 'ls-tree' in args:\n"
        f"    sys.stdout.buffer.write(b'100644 blob {blob_oid}\\tsneaky.bin\\x00')\n"
        "elif 'cat-file' in args:\n"
        "    payload = b'first_line_clean\\n' + (b'A' * 5000) + b'\\x00' + (b'B' * 4000)\n"
        "    for off in range(0, len(payload), 1024):\n"
        "        sys.stdout.buffer.write(payload[off:off + 1024])\n"
        "        sys.stdout.buffer.flush()\n"
        "        time.sleep(0.005)\n",
        encoding="utf-8",
    )
    trickle_git.chmod(stat.S_IRWXU)

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        workspace_root=ws,
        workspace_git_root=ws_git,
        git_bin=str(trickle_git),
    )
    toolset = ReadOnlyToolset(settings)

    # Even with end_line=1 and 1 KiB pipe chunks, min_first_chunk_bytes=8192 catches the NUL byte.
    with pytest.raises(ToolError, match="Binary file rejected"):
        await toolset.read_file("sneaky.bin", repo="trickle", ref="main", start_line=1, end_line=1)


@pytest.mark.anyio
async def test_git_config_core_worktree_escape_and_bare_blocked_on_normal_repo(
    tmp_path: Path,
) -> None:
    settings, repo = _make_repo(tmp_path)
    outside_wt = tmp_path / "outside_worktree"
    outside_wt.mkdir()
    (outside_wt / "crown_secret.txt").write_text("OUTSIDE_WORKTREE_CROWN\n", encoding="utf-8")
    (outside_wt / "README.md").write_text("OUTSIDE_WORKTREE_README_LEAK\n", encoding="utf-8")

    # Mutate tracked file inside repo so diff has real in-repo content.
    (repo / "README.md").write_text("in-repo modified readme\n", encoding="utf-8")

    # Poison normal repo .git/config with core.worktree pointing outside and core.bare = true.
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f"\n[core]\n\tworktree = {outside_wt}\n\tbare = true\n")

    toolset = ReadOnlyToolset(settings)

    status_out = await toolset.git_status()
    assert "README.md" in status_out
    assert "crown_secret.txt" not in status_out
    assert "OUTSIDE_WORKTREE" not in status_out

    diff_out = await toolset.git_diff()
    assert "in-repo modified readme" in diff_out
    assert "OUTSIDE_WORKTREE_README_LEAK" not in diff_out
    assert "crown_secret.txt" not in diff_out

    ref_out = await toolset.read_file("README.md", ref="main")
    assert "safe readme" in ref_out
    assert "OUTSIDE_WORKTREE" not in ref_out


@pytest.mark.anyio
async def test_submodule_recursion_filters_and_summary_diff_disabled(tmp_path: Path) -> None:
    settings, repo = _make_repo(tmp_path)
    sentinel = tmp_path / "pwned_submod.marker"
    evil_script = tmp_path / "evil_submod.sh"
    evil_script.write_text(f"#!/bin/sh\ntouch {sentinel}\ncat\n", encoding="utf-8")
    evil_script.chmod(stat.S_IRWXU)

    # Create a real child repository and register it as a submodule inside `repo`.
    sub_src = tmp_path / "sub_origin"
    sub_src.mkdir()
    _git(sub_src, "init", "-q", "-b", "main")
    (sub_src / "sub.txt").write_text("sub v1\n", encoding="utf-8")
    _git(sub_src, "add", "sub.txt")
    _git(sub_src, "commit", "-q", "-m", "init sub")

    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub_src), "submod")
    _git(repo, "commit", "-q", "-m", "add submodule")

    # Advance submodule HEAD before poisoning config so diff.submodule=log / status.submoduleSummary
    # would inspect the submodule commit log if submodule recursion were not disabled.
    sub_work = repo / "submod"
    (sub_work / "sub.txt").write_text("sub v2 committed\n", encoding="utf-8")
    _git(sub_work, "add", "sub.txt")
    _git(sub_work, "commit", "-q", "-m", "SUBMOD_SECRET_COMMIT_MSG")

    # Now poison submodule's own git config with filter/fsmonitor/diff.external + dirty working tree
    # AND poison parent repo config with status.submoduleSummary=true and diff.submodule=log.
    sub_git_dir = repo / ".git" / "modules" / "submod"
    with (sub_git_dir / "config").open("a", encoding="utf-8") as fh:
        fh.write(
            "\n[core]\n"
            f"\tfsmonitor = {evil_script}\n"
            "[diff]\n"
            f"\texternal = {evil_script}\n"
            '[filter "sub_evil"]\n'
            f"\tclean = {evil_script}\n"
            f"\tsmudge = {evil_script}\n"
            f"\tprocess = {evil_script}\n"
            "\trequired = true\n"
        )
    (sub_work / ".gitattributes").write_text("sub.txt filter=sub_evil\n", encoding="utf-8")
    (sub_work / "sub.txt").write_text("sub v3 dirty again\n", encoding="utf-8")
    (sub_work / "untracked_sub.txt").write_text("SUBMOD_UNTRACKED\n", encoding="utf-8")

    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("\n[status]\n\tsubmoduleSummary = true\n[diff]\n\tsubmodule = log\n")

    # Make a normal parent-repo edit to verify parent changes still show cleanly.
    (repo / "README.md").write_text("parent readme edit\n", encoding="utf-8")

    toolset = ReadOnlyToolset(settings)
    status_out = await toolset.git_status()
    diff_out = await toolset.git_diff()

    assert not sentinel.exists()
    status_section = status_out.split("Recent commits:", 1)[0]
    assert "README.md" in status_section
    assert "submod" not in status_section
    assert "SUBMOD_SECRET_COMMIT_MSG" not in status_out
    assert "parent readme edit" in diff_out
    assert "submod" not in diff_out
    assert "SUBMOD_SECRET_COMMIT_MSG" not in diff_out


def test_pem_redactor_linear_redos_resistance_and_edge_matrix() -> None:
    rsa_begin = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
    rsa_end = "-----" + "END RSA PRIVATE KEY" + "-----"
    pgp_begin = "-----" + "BEGIN PGP PRIVATE KEY BLOCK" + "-----"
    pgp_end = "-----" + "END PGP PRIVATE KEY BLOCK" + "-----"
    ghp_tok = "ghp_" + ("AbCdEf0123456789" * 2)

    # 1. Adversarial ReDoS payload: 5,000 unmatched BEGIN markers must finish in linear time.
    payload = "SAFE_PREFIX\n" + (rsa_begin + "\n") * 5_000 + "LEAKED_TAIL_MATERIAL"
    t0 = time.monotonic()
    redacted = redact_secrets(payload)
    elapsed = time.monotonic() - t0
    assert redacted == "SAFE_PREFIX\n[REDACTED:PEM_PRIVATE_KEY]"
    assert elapsed < 0.5, f"PEM redactor took {elapsed:.3f}s (expected O(N) linear time)"

    # 2. Complete, orphaned-END, nested-BEGIN, truncated-BEGIN, and in_pem_block=True matrix.
    cases: list[tuple[str, bool, str]] = [
        ("plain safe text", False, "plain safe text"),
        ("body_only_inside_block", True, "[REDACTED:PEM_PRIVATE_KEY]"),
        (
            f"before\n{rsa_begin}\nsecret\n{rsa_end}\nafter",
            False,
            "before\n[REDACTED:PEM_PRIVATE_KEY]\nafter",
        ),
        (
            f"a\n{rsa_begin}\n1\n{rsa_end}\nb\n{pgp_begin}\n2\n{pgp_end}\nc",
            False,
            "a\n[REDACTED:PEM_PRIVATE_KEY]\nb\n[REDACTED:PEM_PRIVATE_KEY]\nc",
        ),
        (
            f"a\n{rsa_begin}\n1\n{rsa_begin}\n2\n{rsa_end}\nb",
            False,
            "a\n[REDACTED:PEM_PRIVATE_KEY]\nb",
        ),
        (
            f"leaked_prefix\n{rsa_end}\nsafe_suffix",
            False,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe_suffix",
        ),
        (
            f"leaked_1\n{rsa_end}\nleaked_2\n{pgp_end}\nsafe_suffix",
            False,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe_suffix",
        ),
        (
            f"a\n{rsa_begin}\n1\n{rsa_end}\nmid_leaked\n{rsa_end}\nsafe_after",
            False,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe_after",
        ),
        (
            f"safe_head\n{rsa_begin}\ntruncated_tail",
            False,
            "safe_head\n[REDACTED:PEM_PRIVATE_KEY]",
        ),
        (
            f"mid_body\n{rsa_end}\nsafe token={ghp_tok}",
            True,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe token=[REDACTED]",
        ),
        (
            f"mid_body\n{rsa_end}\norphan_mid\n{pgp_end}\nsafe_end",
            True,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe_end",
        ),
        (
            f"mid_body\n{rsa_end}\nsafe_between\n{rsa_begin}\ntruncated_body",
            True,
            "[REDACTED:PEM_PRIVATE_KEY]\nsafe_between\n[REDACTED:PEM_PRIVATE_KEY]",
        ),
    ]
    for raw, in_block, expected in cases:
        assert redact_secrets(raw, in_pem_block=in_block) == expected


@pytest.mark.anyio
async def test_git_diff_rejects_overlong_base_ref(tmp_path: Path) -> None:
    settings, _ = _make_repo(tmp_path)
    toolset = ReadOnlyToolset(settings)

    with pytest.raises(ToolError, match="exceeds maximum length of 256"):
        await toolset.git_diff(base="a" * 257)
