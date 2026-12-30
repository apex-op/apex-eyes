"""HTTP hardening, token-type isolation, /shutdown, and Streamable HTTP MCP stub tests."""

from __future__ import annotations

import asyncio
import json
import math
import socket
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from apex_eyes.__main__ import (
    DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS,
    NotifyUvicornServer,
    build_uvicorn_config,
    sd_notify,
)
from apex_eyes.app import SecurityHardeningMiddleware, create_app
from apex_eyes.config import Settings, validate_public_origin
from apex_eyes.storage import OAuthStore


@asynccontextmanager
async def run_lifespan(app: ASGIApp) -> AsyncIterator[None]:
    """Drive ASGI lifespan startup/shutdown cleanly for httpx.ASGITransport tests."""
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


def _parse_mcp_response(resp: httpx.Response) -> dict[str, Any]:
    """Parse either direct JSON or SSE `data:` frame returned by Streamable HTTP MCP."""
    content_type = resp.headers.get("content-type", "")
    if content_type.startswith("application/json"):
        data: dict[str, Any] = resp.json()
        return data
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            parsed: dict[str, Any] = json.loads(line[len("data:") :].strip())
            return parsed
    raise AssertionError(f"No JSON/SSE payload found in MCP response: {resp.text!r}")


def test_settings_rejects_non_loopback_and_invalid_values() -> None:
    for bad_host in ("0.0.0.0", "not-loopback.example", "example.com"):  # noqa: S104
        with pytest.raises(ValueError, match="loopback"):
            Settings(host=bad_host)

    with pytest.raises(ValueError, match="port"):
        Settings(port=0)
    with pytest.raises(ValueError, match="trailing slash"):
        Settings(public_origin="https://apex-eyes.example/")
    with pytest.raises(ValueError, match="wildcards"):
        Settings(allowed_hosts=frozenset({"*.example"}))
    with pytest.raises(ValueError, match="rg_bin"):
        Settings(rg_bin="   ")
    with pytest.raises(ValueError, match="git_bin"):
        Settings(git_bin="")
    with pytest.raises(ValueError, match="body_read_timeout_seconds"):
        Settings(body_read_timeout_seconds=0.0)
    with pytest.raises(ValueError, match="body_read_timeout_seconds"):
        Settings(body_read_timeout_seconds=math.nan)
    with pytest.raises(ValueError, match="body_read_timeout_seconds"):
        Settings(body_read_timeout_seconds=math.inf)
    with pytest.raises(ValueError, match="auth_code_idempotency_seconds"):
        Settings(auth_code_idempotency_seconds=-0.5)
    with pytest.raises(ValueError, match="max_concurrent_shutdown_requests"):
        Settings(max_concurrent_shutdown_requests=0)
    with pytest.raises(ValueError, match="max_concurrent_subprocesses"):
        Settings(max_concurrent_subprocesses=0)

    env_settings = Settings.from_env(
        {
            "APEX_EYES_HOST": "127.0.0.1",
            "APEX_EYES_PORT": "8788",
            "APEX_EYES_PUBLIC_ORIGIN": "https://apex-eyes.example",
            "APEX_EYES_BODY_READ_TIMEOUT_SECONDS": "3.5",
            "APEX_EYES_MAX_CONCURRENT_SHUTDOWN_REQUESTS": "6",
            "APEX_EYES_MAX_CONCURRENT_SUBPROCESSES": "3",
            "APEX_EYES_WORKSPACE_ROOT": "/workspace-test",
            "APEX_EYES_WORKSPACE_GIT_ROOT": "/workspace-git-test",
            "APEX_EYES_RG_BIN": "/usr/bin/rg",
            "APEX_EYES_GIT_BIN": "/usr/bin/git",
        }
    )
    assert "apex-eyes.example" in env_settings.allowed_hosts
    assert "127.0.0.1:8788" in env_settings.allowed_hosts
    assert env_settings.body_read_timeout_seconds == 3.5
    assert env_settings.max_concurrent_shutdown_requests == 6
    assert env_settings.max_concurrent_subprocesses == 3
    assert env_settings.workspace_root == Path("/workspace-test")
    assert env_settings.workspace_git_root == Path("/workspace-git-test")
    assert env_settings.rg_bin == "/usr/bin/rg"
    assert env_settings.git_bin == "/usr/bin/git"

    with pytest.raises(ValueError, match="APEX_EYES_BODY_READ_TIMEOUT_SECONDS"):
        Settings.from_env({"APEX_EYES_BODY_READ_TIMEOUT_SECONDS": "nan"})

    override_settings = Settings.from_env(
        {
            "APEX_EYES_PUBLIC_ORIGIN": "https://apex-eyes.example",
            "APEX_EYES_ALLOWED_HOSTS": " Custom.Example , 127.0.0.1:8788 ",
        }
    )
    assert override_settings.allowed_hosts == frozenset({"custom.example", "127.0.0.1:8788"})

    with pytest.raises(ValueError, match="wildcards"):
        Settings.from_env({"APEX_EYES_ALLOWED_HOSTS": "*.example"})


@pytest.mark.anyio
async def test_host_header_validation_body_caps_and_no_wildcard_cors(tmp_path: Path) -> None:
    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        public_origin="https://apex-eyes.example",
    )
    store = OAuthStore(settings.db_path)
    app = create_app(settings, store=store)

    try:
        # 1. Missing Host, duplicate Host, and duplicate Content-Length -> 400 (raw ASGI scope).
        async def raw_http_status(
            headers: list[tuple[bytes, bytes]],
            *,
            method: str = "GET",
            path: str = "/healthz",
        ) -> int:
            sent_messages: list[Message] = []

            async def empty_receive() -> Message:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def capture_send(msg: Message) -> None:
                sent_messages.append(msg)

            await app(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": method,
                    "scheme": "http",
                    "path": path,
                    "raw_path": path.encode("ascii"),
                    "query_string": b"",
                    "headers": headers,
                },
                empty_receive,
                capture_send,
            )
            return int(sent_messages[0]["status"])

        assert await raw_http_status([]) == 400
        assert (
            await raw_http_status(
                [
                    (b"host", b"127.0.0.1:8788"),
                    (b"host", b"127.0.0.1:8788"),
                ]
            )
            == 400
        )
        assert (
            await raw_http_status(
                [
                    (b"host", b"127.0.0.1:8788"),
                    (b"content-length", b"0"),
                    (b"content-length", b"0"),
                ],
                method="POST",
                path="/oauth/token",
            )
            == 400
        )
        assert (
            await raw_http_status(
                [
                    (b"host", b"127.0.0.1:8788"),
                    (b"content-length", b"-1"),
                ],
                method="POST",
                path="/oauth/token",
            )
            == 400
        )
        assert (
            await raw_http_status(
                [
                    (b"host", b"127.0.0.1:8788"),
                    (b"content-length", b"not-an-int"),
                ],
                method="POST",
                path="/oauth/token",
            )
            == 400
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8788",
        ) as http:
            # 2. Disallowed Host header -> 421.
            bad_host = await http.get("/healthz", headers={"Host": "attacker.example"})
            assert bad_host.status_code == 421

            # 3. Valid /healthz -> 200 and zero wildcard CORS.
            ok = await http.get("/healthz")
            assert ok.status_code == 200
            assert ok.json() == {"status": "ok"}
            assert ok.headers.get("access-control-allow-origin") != "*"

            # 4. >64 KiB Content-Length body -> 413.
            oversized = b"x" * (settings.max_body_bytes + 1)
            cl_resp = await http.post("/oauth/token", content=oversized)
            assert cl_resp.status_code == 413

            # 5. >64 KiB chunked/streamed body (no Content-Length) -> 413.
            async def chunked_body() -> AsyncIterator[bytes]:
                chunk = b"y" * 8192
                for _ in range(9):  # 72 KiB > 64 KiB
                    yield chunk

            stream_resp = await http.post("/oauth/token", content=chunked_body())
            assert stream_resp.status_code == 413
    finally:
        store.close()


@pytest.mark.anyio
async def test_concurrency_cap_returns_503_when_saturated(tmp_path: Path) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    async def slow_inner(scope: Scope, receive: Receive, send: Send) -> None:
        _ = receive
        if scope.get("method") == "POST" and scope.get("path") == "/shutdown":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"status":"shutting_down"}',
                    "more_body": False,
                }
            )
            return
        entered.set()
        await release.wait()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"access-control-allow-origin", b"*"),  # Middleware must strip wildcard CORS.
                ],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        max_concurrent_requests=1,
    )
    wrapped = SecurityHardeningMiddleware(slow_inner, settings=settings)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped),
        base_url="http://127.0.0.1:8788",
    ) as http:
        first_task = asyncio.create_task(http.get("/slow"))
        await entered.wait()

        second_resp = await http.get("/slow")
        assert second_resp.status_code == 503

        # Emergency kill switch (POST /shutdown) bypasses the shared concurrency cap.
        shutdown_resp = await http.post("/shutdown")
        assert shutdown_resp.status_code == 200
        assert shutdown_resp.json() == {"status": "shutting_down"}

        release.set()
        first_resp = await first_task
        assert first_resp.status_code == 200
        assert "access-control-allow-origin" not in first_resp.headers


@pytest.mark.anyio
async def test_token_isolation_shutdown_and_mcp_streamable_http_stub(tmp_path: Path) -> None:
    shutdown_called = False

    def on_shutdown() -> None:
        nonlocal shutdown_called
        shutdown_called = True

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        public_origin="https://apex-eyes.example",
    )
    store = OAuthStore(settings.db_path)
    created = store.create_client("Gemini", ["https://client.example/cb"])
    access_token, _ = store.issue_token(
        token_type="access",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    refresh_token, _ = store.issue_token(
        token_type="refresh",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    kill_token, _ = store.issue_token(token_type="kill", label="browser-badge")

    app = create_app(settings, store=store, on_shutdown=on_shutdown)

    expected_www_auth = (
        f'Bearer resource_metadata="{settings.public_origin}/.well-known/oauth-protected-resource"'
    )
    mcp_headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    try:
        async with (
            run_lifespan(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=settings.public_origin,
                follow_redirects=False,
            ) as http,
        ):
            # Unauthenticated /mcp -> 401 with RFC 9728 WWW-Authenticate header.
            no_auth = await http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert no_auth.status_code == 401
            assert no_auth.headers["www-authenticate"] == expected_www_auth

            # Kill token and refresh token strictly rejected on /mcp.
            for wrong_token in (kill_token, refresh_token):
                rejected = await http.post(
                    "/mcp",
                    headers={**mcp_headers, "Authorization": f"Bearer {wrong_token}"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                )
                assert rejected.status_code == 401
                assert rejected.headers["www-authenticate"] == expected_www_auth

            # Access token works on /mcp Streamable HTTP initialize + tools/list (no 307 redirect!).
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
            init_payload = _parse_mcp_response(init_resp)
            assert init_payload["result"]["serverInfo"]["name"] == "apex-eyes"
            instructions = init_payload["result"].get("instructions", "")
            assert "Apex Eyes" in instructions
            assert "mounted local Git" in instructions
            assert "list_workspace" in instructions
            assert "git_status" in instructions
            session_id = init_resp.headers.get("mcp-session-id")
            assert session_id

            session_headers = {**mcp_headers, "mcp-session-id": session_id}
            notif_resp = await http.post(
                "/mcp",
                headers=session_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code in {200, 202}

            list_resp = await http.post(
                "/mcp",
                headers=session_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert list_resp.status_code == 200
            list_payload = _parse_mcp_response(list_resp)
            tools = list_payload["result"]["tools"]
            assert [tool["name"] for tool in tools] == [
                "list_workspace",
                "read_file",
                "search_code",
                "git_status",
                "git_diff",
            ]
            expected_params = {
                "list_workspace": {"repo", "path", "max_depth", "ref"},
                "read_file": {"path", "repo", "start_line", "end_line", "ref"},
                "search_code": {"query", "repo", "path", "regex", "case_sensitive", "glob"},
                "git_status": {"repo"},
                "git_diff": {"repo", "staged", "base", "path", "include_lockfiles"},
            }
            for tool in tools:
                assert tool["description"].startswith("[Apex Eyes] ")
                annotations = tool["annotations"]
                assert annotations["readOnlyHint"] is True
                assert annotations["destructiveHint"] is False
                assert annotations["idempotentHint"] is True
                assert annotations["openWorldHint"] is False
                props = tool["inputSchema"]["properties"]
                assert set(props.keys()) == expected_params[tool["name"]]
                for param_name, schema in props.items():
                    desc = schema.get("description")
                    assert isinstance(desc, str) and desc.strip(), (
                        f"Missing description for {tool['name']}.{param_name}"
                    )

            # Access and refresh tokens strictly rejected on POST /shutdown (403).
            for wrong_token in (access_token, refresh_token):
                shut_bad = await http.post(
                    "/shutdown",
                    headers={"Authorization": f"Bearer {wrong_token}"},
                )
                assert shut_bad.status_code == 403
                assert shutdown_called is False

            # Missing/unknown token rejected on POST /shutdown (401).
            assert (await http.post("/shutdown")).status_code == 401
            assert (
                await http.post("/shutdown", headers={"Authorization": "Bearer unknown"})
            ).status_code == 401

            # Duplicate Authorization headers rejected on both /mcp and /shutdown (401).
            dup_mcp = await http.post(
                "/mcp",
                headers=[
                    ("Authorization", f"Bearer {access_token}"),
                    ("Authorization", f"Bearer {access_token}"),
                    ("Accept", "application/json, text/event-stream"),
                    ("Content-Type", "application/json"),
                ],
                json={"jsonrpc": "2.0", "id": 99, "method": "ping"},
            )
            assert dup_mcp.status_code == 401
            assert dup_mcp.headers["www-authenticate"] == expected_www_auth

            dup_shutdown = await http.post(
                "/shutdown",
                headers=[
                    ("Authorization", f"Bearer {kill_token}"),
                    ("Authorization", f"Bearer {kill_token}"),
                ],
            )
            assert dup_shutdown.status_code == 401
            assert shutdown_called is False

            # Revoked client's existing access token rejected on /mcp (401).
            assert store.revoke_client(created.client.client_id) is True
            revoked_mcp = await http.post(
                "/mcp",
                headers=session_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            assert revoked_mcp.status_code == 401

            # Dedicated kill-only token succeeds on POST /shutdown and triggers callback.
            shut_ok = await http.post(
                "/shutdown",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert shut_ok.status_code == 200
            assert shut_ok.json() == {"status": "shutting_down"}
            assert shutdown_called is True
    finally:
        store.close()


@pytest.mark.anyio
async def test_status_endpoint_auth_isolation_minimal_payload_and_host_checks(
    tmp_path: Path,
) -> None:
    now = 1_700_000_000.0

    def clock() -> float:
        return now

    ws_root = tmp_path / "workspace"
    ws_root.mkdir()
    outside = tmp_path / "outside-secret-repo"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOP_SECRET_OUTSIDE_CONTENT", encoding="utf-8")

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        public_origin="https://apex-eyes.example",
        workspace_root=ws_root,
    )
    store = OAuthStore(settings.db_path, clock=clock)
    created = store.create_client("Gemini", ["https://client.example/cb"])
    access_token, _ = store.issue_token(
        token_type="access",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    refresh_token, _ = store.issue_token(
        token_type="refresh",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    kill_token, kill_rec = store.issue_token(
        token_type="kill",
        label="browser-badge",
        ttl_seconds=60,
    )
    revoked_kill_token, revoked_kill_rec = store.issue_token(
        token_type="kill",
        label="revoked-badge",
    )
    store.revoke_token_by_prefix(revoked_kill_rec.token_hash[:12], token_type="kill")

    app = create_app(settings, store=store, clock=clock)

    try:
        # Missing and duplicate Host headers -> 400 (raw ASGI scope).
        async def raw_status_code(headers: list[tuple[bytes, bytes]]) -> int:
            sent: list[Message] = []

            async def empty_receive() -> Message:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def capture_send(msg: Message) -> None:
                sent.append(msg)

            await app(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "GET",
                    "scheme": "https",
                    "path": "/status",
                    "raw_path": b"/status",
                    "query_string": b"",
                    "headers": headers,
                },
                empty_receive,
                capture_send,
            )
            return int(sent[0]["status"])

        assert await raw_status_code([(b"authorization", f"Bearer {kill_token}".encode())]) == 400
        assert (
            await raw_status_code(
                [
                    (b"host", b"apex-eyes.example"),
                    (b"host", b"apex-eyes.example"),
                    (b"authorization", f"Bearer {kill_token}".encode()),
                ]
            )
            == 400
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=settings.public_origin,
        ) as http:
            # Disallowed Host -> 421 even with valid kill token.
            bad_host = await http.get(
                "/status",
                headers={
                    "Host": "attacker.example",
                    "Authorization": f"Bearer {kill_token}",
                },
            )
            assert bad_host.status_code == 421

            # Non-GET method -> 405.
            post_resp = await http.post(
                "/status",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert post_resp.status_code == 405

            # Missing, malformed, unknown, duplicate, and revoked bearer tokens -> 401.
            for bad_headers in (
                [],
                [("Authorization", "Basic dXNlcjpwYXNz")],
                [("Authorization", "Bearer ")],
                [("Authorization", "Bearer unknown-token")],
                [("Authorization", f"Bearer {revoked_kill_token}")],
                [
                    ("Authorization", f"Bearer {kill_token}"),
                    ("Authorization", f"Bearer {kill_token}"),
                ],
            ):
                resp = await http.get("/status", headers=bad_headers)
                assert resp.status_code == 401
                assert resp.headers.get("cache-control") == "no-store"

            # MCP access and refresh tokens strictly rejected -> 403.
            for non_kill_token in (access_token, refresh_token):
                resp = await http.get(
                    "/status",
                    headers={"Authorization": f"Bearer {non_kill_token}"},
                )
                assert resp.status_code == 403
                assert resp.json()["error"] == "forbidden"
                assert resp.headers.get("cache-control") == "no-store"

            # Valid kill-only token on empty workspace -> 200 with minimal payload.
            empty_ok = await http.get(
                "/status",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert empty_ok.status_code == 200
            assert empty_ok.headers.get("cache-control") == "no-store"
            assert empty_ok.json() == {"active": True, "repos": []}

            # Multi-repo workspace: sorted slugs only, symlinked dirs and files ignored,
            # zero host paths or file contents leaked.
            for slug in ("zeta", "alpha"):
                repo_dir = ws_root / slug
                repo_dir.mkdir()
                (repo_dir / "README.md").write_text(f"SECRET_BODY_{slug}", encoding="utf-8")
            (ws_root / "not-a-dir.txt").write_text("FILE_AT_ROOT", encoding="utf-8")
            (ws_root / "symlinked-repo").symlink_to(outside)

            multi_ok = await http.get(
                "/status",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert multi_ok.status_code == 200
            assert multi_ok.headers.get("cache-control") == "no-store"
            assert multi_ok.json() == {"active": True, "repos": ["alpha", "zeta"]}
            assert str(tmp_path) not in multi_ok.text
            assert str(ws_root) not in multi_ok.text
            assert "SECRET_BODY" not in multi_ok.text
            assert "TOP_SECRET_OUTSIDE_CONTENT" not in multi_ok.text
            assert "symlinked-repo" not in multi_ok.text

            # Expired kill-only token -> 401.
            assert kill_rec.expires_at is not None
            now = kill_rec.expires_at + 1.0
            expired_resp = await http.get(
                "/status",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert expired_resp.status_code == 401
            assert expired_resp.headers.get("cache-control") == "no-store"
    finally:
        store.close()


@pytest.mark.anyio
async def test_slow_post_body_read_timeout_returns_408_and_releases_slot(tmp_path: Path) -> None:
    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        body_read_timeout_seconds=0.1,
        max_concurrent_requests=1,
    )
    store = OAuthStore(settings.db_path)
    app = create_app(settings, store=store)

    try:
        sent_messages: list[Message] = []
        stall = asyncio.Event()
        sent_first_chunk = False

        async def slow_receive() -> Message:
            nonlocal sent_first_chunk
            if not sent_first_chunk:
                sent_first_chunk = True
                return {"type": "http.request", "body": b"partial", "more_body": True}
            await stall.wait()
            return {"type": "http.request", "body": b"", "more_body": False}

        async def capture_send(msg: Message) -> None:
            sent_messages.append(msg)

        await app(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/oauth/token",
                "raw_path": b"/oauth/token",
                "query_string": b"",
                "headers": [
                    (b"host", b"127.0.0.1:8788"),
                    (b"content-length", b"100"),
                ],
            },
            slow_receive,
            capture_send,
        )

        assert int(sent_messages[0]["status"]) == 408
        body = json.loads(bytes(sent_messages[1]["body"]).decode("utf-8"))
        assert body["error"] == "request_timeout"

        # Concurrency slot (max_concurrent_requests=1) must be released after 408 timeout.
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://127.0.0.1:8788",
        ) as http:
            health = await http.get("/healthz")
            assert health.status_code == 200
    finally:
        store.close()


@pytest.mark.anyio
async def test_shutdown_isolated_concurrency_cap_and_empty_body_enforcement(
    tmp_path: Path,
) -> None:
    normal_entered = asyncio.Event()
    normal_release = asyncio.Event()
    shutdown_entered_count = 0
    all_shutdowns_entered = asyncio.Event()
    shutdown_release = asyncio.Event()

    async def slow_inner(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal shutdown_entered_count
        _ = receive
        if scope.get("method") == "POST" and scope.get("path") == "/shutdown":
            shutdown_entered_count += 1
            if shutdown_entered_count == 4:
                all_shutdowns_entered.set()
            await shutdown_release.wait()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"status":"shutting_down"}',
                    "more_body": False,
                }
            )
            return

        normal_entered.set()
        await normal_release.wait()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        max_concurrent_requests=1,
        max_concurrent_shutdown_requests=4,
    )
    wrapped = SecurityHardeningMiddleware(slow_inner, settings=settings)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped),
        base_url="http://127.0.0.1:8788",
    ) as http:
        # 1. Non-empty body and Transfer-Encoding rejected with 400 on POST /shutdown.
        non_empty = await http.post("/shutdown", content=b"hello")
        assert non_empty.status_code == 400
        assert non_empty.json()["error"] == "bad_request"

        async def chunked_empty() -> AsyncIterator[bytes]:
            if False:
                yield b""

        chunked = await http.post("/shutdown", content=chunked_empty())
        assert chunked.status_code == 400
        assert chunked.json()["error"] == "bad_request"

        # Streamed non-empty body without Content-Length or Transfer-Encoding -> 400.
        raw_sent: list[Message] = []

        async def raw_non_empty_receive() -> Message:
            return {"type": "http.request", "body": b"x", "more_body": False}

        async def raw_capture_send(msg: Message) -> None:
            raw_sent.append(msg)

        await wrapped(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/shutdown",
                "raw_path": b"/shutdown",
                "query_string": b"",
                "headers": [(b"host", b"127.0.0.1:8788")],
            },
            raw_non_empty_receive,
            raw_capture_send,
        )
        assert int(raw_sent[0]["status"]) == 400

        # 2. Saturate normal concurrency cap (1) -> 2nd normal request gets 503.
        normal_task = asyncio.create_task(http.get("/slow"))
        await normal_entered.wait()
        assert (await http.get("/slow")).status_code == 503

        # 3. Isolated /shutdown cap allows 4 concurrent requests even while normal pool is full.
        shutdown_tasks = [asyncio.create_task(http.post("/shutdown")) for _ in range(4)]
        await asyncio.wait_for(all_shutdowns_entered.wait(), timeout=2.0)

        # 5th concurrent POST /shutdown returns 503.
        fifth_shutdown = await http.post("/shutdown")
        assert fifth_shutdown.status_code == 503

        shutdown_release.set()
        normal_release.set()

        shutdown_resps = await asyncio.gather(*shutdown_tasks)
        assert [r.status_code for r in shutdown_resps] == [200, 200, 200, 200]
        assert (await normal_task).status_code == 200


@pytest.mark.anyio
async def test_real_uvicorn_shutdown_exits_promptly_with_open_mcp_sse_stream(
    tmp_path: Path,
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = int(sock.getsockname()[1])

    settings = Settings(
        host="127.0.0.1",
        port=port,
        db_path=tmp_path / "oauth.sqlite3",
        public_origin=f"http://127.0.0.1:{port}",
    )
    store = OAuthStore(settings.db_path)
    created = store.create_client("SSE Client", ["https://client.example/cb"])
    access_token, _ = store.issue_token(
        token_type="access",
        client_id=created.client.client_id,
        ttl_seconds=3600,
    )
    kill_token, _ = store.issue_token(token_type="kill", label="sse-shutdown-test")

    server_ref: list[uvicorn.Server] = []

    def on_shutdown() -> None:
        if server_ref:
            server_ref[0].should_exit = True

    app = create_app(settings, store=store, on_shutdown=on_shutdown)
    config = build_uvicorn_config(app, settings)
    assert config.timeout_graceful_shutdown == DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS == 2
    assert config.proxy_headers is False
    assert config.server_header is False

    server = uvicorn.Server(config)
    server_ref.append(server)

    server_task = asyncio.create_task(server.serve(sockets=[sock]))
    sse_task: asyncio.Task[None] | None = None
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.02)
        assert server.started

        base_url = f"http://127.0.0.1:{port}"
        mcp_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(base_url=base_url, timeout=10.0) as http:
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
                        "clientInfo": {"name": "sse-test", "version": "1.0.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            session_id = init_resp.headers["mcp-session-id"]

            notif_resp = await http.post(
                "/mcp",
                headers={**mcp_headers, "mcp-session-id": session_id},
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code in {200, 202}

            sse_open = asyncio.Event()

            async def _hold_sse_stream() -> None:
                try:
                    async with http.stream(
                        "GET",
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "text/event-stream",
                            "mcp-session-id": session_id,
                        },
                    ) as resp:
                        assert resp.status_code == 200
                        assert "text/event-stream" in resp.headers.get("content-type", "")
                        sse_open.set()
                        async for _chunk in resp.aiter_bytes():
                            pass
                except (httpx.HTTPError, asyncio.CancelledError):
                    pass

            sse_task = asyncio.create_task(_hold_sse_stream())
            await asyncio.wait_for(sse_open.wait(), timeout=3.0)

            # With an active MCP SSE stream open, POST /shutdown must exit cleanly
            # within timeout_graceful_shutdown (2s) instead of hanging indefinitely.
            shut_resp = await http.post(
                "/shutdown",
                headers={"Authorization": f"Bearer {kill_token}"},
            )
            assert shut_resp.status_code == 200
            assert shut_resp.json() == {"status": "shutting_down"}

            await asyncio.wait_for(server_task, timeout=5.0)
    finally:
        if sse_task is not None and not sse_task.done():
            sse_task.cancel()
            await asyncio.gather(sse_task, return_exceptions=True)
        if not server_task.done():
            server.should_exit = True
            server.force_exit = True
            await asyncio.gather(server_task, return_exceptions=True)
        sock.close()
        store.close()


def test_validate_public_origin_strict_rules() -> None:
    for valid in (
        "https://apex-mini.example.internal",
        "https://Apex-Mini.Example.Internal",
        "http://127.0.0.1:8788",
        "http://127.0.0.1",
        "http://localhost:8788",
        "http://[::1]:8788",
        "https://[::1]",
        "https://a.b",
    ):
        assert validate_public_origin(valid) == valid

    overlong_host = ".".join(["a" * 50] * 6)  # 305 chars > 253
    overlong_label = "a" * 64
    for invalid in (
        "",
        "https://example.com/",
        "https://example.com/mcp",
        "https://example.com:",
        "http://[::1]:",
        "https://example.com:080",
        "http://[::1]:08788",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:abc",
        "https://example.com:+80",
        "https://example.com?",
        "https://example.com#",
        "https://example.com?a=1",
        "https://example.com#frag",
        "https://exämple.com",
        "https://example.com\n",
        "https://example.com\t",
        "https://example.com\x00",
        "https://<APEX_MINI_TS_FQDN>",
        'https://example.com"x',
        "https://example.com'x",
        "https://example.com\\x",
        "https://user@example.com",
        "https://user:pass@example.com",
        "https://-bad.example",
        "https://bad-.example",
        "https://a..b",
        "https://.example.com",
        "https://example.com.",
        "https://bad_host.example",
        f"https://{overlong_label}.example",
        f"https://{overlong_host}",
        "http://999.999.999.999",
        "http://127.1",
        "http://::1:8788",
        "https://[fe80::1%eth0]",
        "https://[fe80::1%25eth0]",
        "HTTPS://example.com",
        "Http://example.com",
        "ftp://example.com",
    ):
        with pytest.raises(ValueError):
            validate_public_origin(invalid)


def test_sd_notify_helper_validation_and_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert sd_notify("READY=1") is False

    for bad_addr in ("", "/", "@", "relative/sock", "/nonexistent/apex-eyes-notify.sock"):
        assert sd_notify("READY=1", notify_socket=bad_addr) is False

    with tempfile.TemporaryDirectory(prefix="ae-sd-") as tmpdir:
        sock_path = str(Path(tmpdir) / "n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as recv_sock:
            recv_sock.bind(sock_path)
            recv_sock.settimeout(2.0)

            assert sd_notify("READY=1", notify_socket=sock_path) is True
            assert recv_sock.recv(64) == b"READY=1"

            monkeypatch.setenv("NOTIFY_SOCKET", sock_path)
            assert sd_notify("STOPPING=1") is True
            assert recv_sock.recv(64) == b"STOPPING=1"


@pytest.mark.anyio
async def test_notify_uvicorn_server_lifecycle_and_failed_bind(tmp_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="ae-sd-") as tmpdir:
        notify_path = str(Path(tmpdir) / "n")
        recv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        recv_sock.bind(notify_path)
        recv_sock.setblocking(False)

        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_sock.bind(("127.0.0.1", 0))
        listen_sock.listen(16)
        port = int(listen_sock.getsockname()[1])

        settings = Settings(
            host="127.0.0.1",
            port=port,
            db_path=tmp_path / "oauth.sqlite3",
            public_origin=f"http://127.0.0.1:{port}",
        )
        store = OAuthStore(settings.db_path)
        app = create_app(settings, store=store)
        config = build_uvicorn_config(app, settings)
        server = NotifyUvicornServer(config, notify_socket=notify_path)

        loop = asyncio.get_running_loop()
        server_task = asyncio.create_task(server.serve(sockets=[listen_sock]))
        try:
            ready_msg = await asyncio.wait_for(loop.sock_recv(recv_sock, 64), timeout=5.0)
            assert ready_msg == b"READY=1"

            # Socket must already be accepting HTTP requests as soon as READY=1 arrives.
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=3.0) as http:
                health = await http.get("/healthz")
                assert health.status_code == 200
                assert health.json() == {"status": "ok"}

            server.should_exit = True
            stopping_msg = await asyncio.wait_for(loop.sock_recv(recv_sock, 64), timeout=5.0)
            assert stopping_msg == b"STOPPING=1"
            await asyncio.wait_for(server_task, timeout=5.0)
        finally:
            if not server_task.done():
                server.should_exit = True
                server.force_exit = True
                await asyncio.gather(server_task, return_exceptions=True)
            listen_sock.close()

        # Failed startup (already-bound port) must NEVER emit READY=1.
        busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        busy_sock.bind(("127.0.0.1", 0))
        busy_sock.listen(1)
        busy_port = int(busy_sock.getsockname()[1])
        try:
            busy_settings = Settings(
                host="127.0.0.1",
                port=busy_port,
                db_path=tmp_path / "oauth.sqlite3",
                public_origin=f"http://127.0.0.1:{busy_port}",
            )
            busy_config = build_uvicorn_config(app, busy_settings)
            busy_server = NotifyUvicornServer(busy_config, notify_socket=notify_path)
            with pytest.raises(SystemExit):
                await busy_server.serve()
            assert busy_server.started is False
            with pytest.raises(BlockingIOError):
                recv_sock.recv(64)
        finally:
            busy_sock.close()
            recv_sock.close()
            store.close()
