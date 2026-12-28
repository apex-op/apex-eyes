"""Streamable HTTP MCP server stub with a clean read-only tool registration seam."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette

from apex_eyes import __version__


def register_tools(server: MCPServer) -> None:
    """Register strictly read-only MCP tools on the server.

    Populated in UNIT-2. In UNIT-1 this remains an intentional empty seam with
    zero write, edit, shell-execution, or git-mutating code paths.
    """
    _ = server


def build_mcp_server() -> MCPServer:
    """Construct the apex-eyes MCPServer instance."""
    server = MCPServer(
        name="apex-eyes",
        version=__version__,
        instructions="Strictly read-only repository inspection server.",
    )
    register_tools(server)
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
