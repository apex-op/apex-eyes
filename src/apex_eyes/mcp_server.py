"""Streamable HTTP MCP server wiring for the 5 strictly read-only apex-eyes tools."""

from __future__ import annotations

from collections.abc import Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette

from apex_eyes import __version__
from apex_eyes.config import Settings
from apex_eyes.tools import ReadOnlyToolset

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def register_tools(
    server: MCPServer,
    settings: Settings,
    *,
    clock: Callable[[], float] | None = None,
) -> ReadOnlyToolset:
    """Register the 5 strictly read-only MCP tools on `server`."""
    toolset = ReadOnlyToolset(settings, clock=clock)

    server.add_tool(
        toolset.list_workspace,
        name="list_workspace",
        description=(
            "[Apex Eyes] List mounted local Git repositories or browse directories inside "
            "the user's mounted codebase (read-only, level-order BFS; defaults to "
            "max_depth=1 at root and max_depth=2 on subpaths, clamped to 1..5; optional "
            "ref inspects any branch, tag, or commit SHA read-only without switching "
            "HEAD; collapses heavy vendor/build/cache dirs unless explicitly targeted via "
            "path; skips symlinks, submodules, and blocked secret paths; bounded by "
            "4,000ms wall-clock, 2,500 visited entries, and 500 emitted paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.read_file,
        name="read_file",
        description=(
            "[Apex Eyes] Read a line range from a UTF-8 text file in the user's mounted "
            "local Git codebase (read-only, max 400 lines / 48 KiB; optional ref reads "
            "from any branch, tag, or commit SHA without switching HEAD; rejects binaries, "
            "symlinks, submodules, and blocked secret paths; notes working-tree files "
            "modified <2s ago)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.search_code,
        name="search_code",
        description=(
            "[Apex Eyes] Search the user's mounted local Git codebase with ripgrep "
            "(read-only, literal fixed-string matching by default, 3s timeout, max 60 "
            "matches / 32 KiB, skips symlinks and blocked secret paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.git_status,
        name="git_status",
        description=(
            "[Apex Eyes] Inspect lock-free git status (porcelain v2 working-tree state), "
            "the 5 most recent commits, and up to 8 most-recently-committed local branches "
            "in the user's mounted local Git codebase (read-only, filters blocked secret paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.git_diff,
        name="git_diff",
        description=(
            "[Apex Eyes] Inspect lock-free git diff with a prepended --stat summary in the "
            "user's mounted local Git codebase (read-only, excludes common lockfiles by "
            "default, supports staged/base/path filtering, filters blocked secret paths, "
            "max 64 KiB)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    return toolset


def build_mcp_server(
    settings: Settings,
    *,
    clock: Callable[[], float] | None = None,
) -> MCPServer:
    """Construct the apex-eyes MCPServer instance with the 5 read-only tools registered."""
    server = MCPServer(
        name="apex-eyes",
        version=__version__,
        instructions=(
            "Apex Eyes provides strictly read-only access to the user's mounted local Git "
            "codebase(s). Start with list_workspace or git_status to inspect mounted "
            "repositories, current branch, recent local branches, and recent commits; "
            "narrow list_workspace with a subdirectory path rather than deep root walks; "
            "pass optional ref (branch, tag, or commit SHA) to list_workspace or read_file "
            "to inspect parked branches or commits read-only without switching local HEAD; "
            "and use search_code, read_file, and git_diff for targeted inspection. "
            "Every tool response begins with a Line-1 stamp "
            "('[apex-eyes · repo: <slug> · branch: <branch>]') identifying the exact "
            "repository and branch or ref. Secret files are blocked and residual secrets redacted."
        ),
    )
    register_tools(server, settings, clock=clock)
    return server


def build_mcp_http_app(server: MCPServer, *, max_body_bytes: int) -> Starlette:
    """Create the Streamable HTTP ASGI sub-app and initialize server.session_manager.

    DNS rebinding checks inside the SDK are disabled so the outer pure-ASGI Host
    allow-list middleware in app.py acts as the single authoritative Host gate
    across all routes (including behind Tailscale Funnel).
    """
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        max_request_body_size=max_body_bytes,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
