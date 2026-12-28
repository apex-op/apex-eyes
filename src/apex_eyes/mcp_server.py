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
            "List mounted repositories or directory entries inside a repository "
            "(read-only, skips symlinks and blocked secret paths, max 500 paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.read_file,
        name="read_file",
        description=(
            "Read a line range from a UTF-8 text file inside a mounted repository "
            "(read-only, max 400 lines / 48 KiB, rejects binaries and blocked secret paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.search_code,
        name="search_code",
        description=(
            "Search repository code using ripgrep with literal fixed-string matching by default "
            "(read-only, 3s timeout, max 60 matches / 32 KiB, excludes blocked secret paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.git_status,
        name="git_status",
        description=(
            "Inspect lock-free git status (porcelain v2) and the last 5 commits "
            "for a mounted repository (read-only, filters blocked secret paths)."
        ),
        annotations=READ_ONLY_ANNOTATIONS,
        structured_output=False,
    )
    server.add_tool(
        toolset.git_diff,
        name="git_diff",
        description=(
            "Inspect lock-free git diff with a prepended --stat summary "
            "(read-only, excludes common lockfiles by default, filters blocked secret paths, "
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
        instructions="Strictly read-only repository inspection server.",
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
