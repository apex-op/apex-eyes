"""Hardened ASGI application combining static OAuth 2.1, /status, /shutdown, and MCP."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from apex_eyes.config import Settings
from apex_eyes.mcp_server import build_mcp_http_app, build_mcp_server
from apex_eyes.oauth import OAuthService, create_oauth_routes
from apex_eyes.storage import OAuthStore, TokenKind
from apex_eyes.workspace import list_mounted_repos

_BODY_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH"})


def _get_header_values(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    target = name.lower()
    return [value for key, value in headers if key.lower() == target]


def _extract_bearer_token(headers: Iterable[tuple[bytes, bytes]]) -> str | None:
    values = _get_header_values(headers, b"authorization")
    if len(values) != 1:
        return None
    try:
        header = values[0].decode("latin-1").strip()
    except UnicodeDecodeError:
        return None
    parts = header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    if not token or any(ch.isspace() for ch in token):
        return None
    return token


async def _send_json(
    send: Send,
    payload: dict[str, object],
    *,
    status_code: int,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class SecurityHardeningMiddleware:
    """Pure-ASGI gate enforcing Host allow-list, body cap, concurrency, and no '*' CORS."""

    def __init__(self, app: ASGIApp, *, settings: Settings) -> None:
        self._app = app
        self._settings = settings
        self._in_flight = 0
        self._shutdown_in_flight = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", ()))

        # 1. Strict Host header validation (single authoritative gate across all routes).
        host_values = _get_header_values(headers, b"host")
        if len(host_values) != 1:
            await _send_json(
                send,
                {"error": "bad_request", "error_description": "Missing or duplicate Host header"},
                status_code=400,
            )
            return
        try:
            host = host_values[0].decode("latin-1").strip().lower()
        except UnicodeDecodeError:
            await _send_json(
                send,
                {"error": "bad_request", "error_description": "Invalid Host header"},
                status_code=400,
            )
            return
        if not host or host not in self._settings.allowed_hosts:
            await _send_json(
                send,
                {"error": "misdirected_request", "error_description": "Host not allowed"},
                status_code=421,
            )
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        is_shutdown = method == "POST" and path == "/shutdown"

        # 2. Bounded concurrency guard (fails fast with 503 when saturated).
        # POST /shutdown uses an isolated concurrency counter so the kill switch stays reachable
        # under normal traffic saturation without allowing unbounded /shutdown flooding.
        if is_shutdown:
            if self._shutdown_in_flight >= self._settings.max_concurrent_shutdown_requests:
                await _send_json(
                    send,
                    {
                        "error": "service_unavailable",
                        "error_description": "Concurrent shutdown request limit exceeded",
                    },
                    status_code=503,
                )
                return
            self._shutdown_in_flight += 1
        else:
            if self._in_flight >= self._settings.max_concurrent_requests:
                await _send_json(
                    send,
                    {
                        "error": "service_unavailable",
                        "error_description": "Concurrent request limit exceeded",
                    },
                    status_code=503,
                )
                return
            self._in_flight += 1

        try:
            # 3. Request body cap on both Content-Length and streamed/chunked payloads.
            content_lengths = _get_header_values(headers, b"content-length")
            has_content_length = len(content_lengths) > 0
            declared_length: int | None = None
            if len(content_lengths) > 1:
                await _send_json(
                    send,
                    {
                        "error": "bad_request",
                        "error_description": "Multiple Content-Length headers",
                    },
                    status_code=400,
                )
                return
            if has_content_length:
                try:
                    declared_length = int(content_lengths[0].decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    await _send_json(
                        send,
                        {
                            "error": "bad_request",
                            "error_description": "Invalid Content-Length header",
                        },
                        status_code=400,
                    )
                    return
                if declared_length < 0:
                    await _send_json(
                        send,
                        {
                            "error": "bad_request",
                            "error_description": "Negative Content-Length header",
                        },
                        status_code=400,
                    )
                    return

            has_transfer_encoding = len(_get_header_values(headers, b"transfer-encoding")) > 0

            if is_shutdown:
                if has_transfer_encoding:
                    await _send_json(
                        send,
                        {
                            "error": "bad_request",
                            "error_description": "POST /shutdown does not accept Transfer-Encoding",
                        },
                        status_code=400,
                    )
                    return
                if declared_length is not None and declared_length > 0:
                    await _send_json(
                        send,
                        {
                            "error": "bad_request",
                            "error_description": "POST /shutdown must have an empty body",
                        },
                        status_code=400,
                    )
                    return
                effective_body_limit = 0
            else:
                if declared_length is not None and declared_length > self._settings.max_body_bytes:
                    await _send_json(
                        send,
                        {
                            "error": "payload_too_large",
                            "error_description": "Request body exceeds maximum allowed size",
                        },
                        status_code=413,
                    )
                    return
                effective_body_limit = self._settings.max_body_bytes

            inner_receive = receive

            if has_content_length or has_transfer_encoding or method in _BODY_METHODS:
                chunks: list[bytes] = []
                total_bytes = 0
                try:
                    async with asyncio.timeout(self._settings.body_read_timeout_seconds):
                        while True:
                            message = await receive()
                            msg_type = message.get("type")
                            if msg_type == "http.disconnect":
                                return
                            if msg_type != "http.request":
                                continue
                            chunk = bytes(message.get("body", b""))
                            total_bytes += len(chunk)
                            if total_bytes > effective_body_limit:
                                if is_shutdown:
                                    await _send_json(
                                        send,
                                        {
                                            "error": "bad_request",
                                            "error_description": (
                                                "POST /shutdown must have an empty body"
                                            ),
                                        },
                                        status_code=400,
                                    )
                                else:
                                    await _send_json(
                                        send,
                                        {
                                            "error": "payload_too_large",
                                            "error_description": (
                                                "Request body exceeds maximum allowed size"
                                            ),
                                        },
                                        status_code=413,
                                    )
                                return
                            if chunk:
                                chunks.append(chunk)
                            if not message.get("more_body", False):
                                break
                except TimeoutError:
                    await _send_json(
                        send,
                        {
                            "error": "request_timeout",
                            "error_description": "Timed out reading request body",
                        },
                        status_code=408,
                    )
                    return

                buffered_body = b"".join(chunks)
                body_replayed = False

                async def replay_receive() -> Message:
                    nonlocal body_replayed
                    if not body_replayed:
                        body_replayed = True
                        return {
                            "type": "http.request",
                            "body": buffered_body,
                            "more_body": False,
                        }
                    return await receive()

                inner_receive = replay_receive

            # 4. Enforce zero wildcard CORS on outgoing responses.
            async def safe_send(message: Message) -> None:
                if message.get("type") == "http.response.start":
                    raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", ()))
                    filtered = [
                        (k, v)
                        for k, v in raw_headers
                        if not (k.lower() == b"access-control-allow-origin" and v.strip() == b"*")
                    ]
                    message = {**message, "headers": filtered}
                await send(message)

            await self._app(scope, inner_receive, safe_send)
        finally:
            if is_shutdown:
                self._shutdown_in_flight -= 1
            else:
                self._in_flight -= 1


class _AuthenticatedMcpEndpoint:
    """Pure-ASGI /mcp endpoint enforcing active access-token auth before delegating to MCP."""

    def __init__(self, *, mcp_app: ASGIApp, store: OAuthStore, settings: Settings) -> None:
        self._mcp_app = mcp_app
        self._store = store
        self._www_authenticate = (
            f'Bearer resource_metadata="{settings.public_origin}'
            '/.well-known/oauth-protected-resource"'
        ).encode("ascii")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", ()))
        token = _extract_bearer_token(headers)
        record = (
            await asyncio.to_thread(self._store.verify_token, token) if token is not None else None
        )
        if record is None or record.token_type is not TokenKind.ACCESS:
            await _send_json(
                send,
                {
                    "error": "unauthorized",
                    "error_description": "Valid MCP access token required",
                },
                status_code=401,
                extra_headers=[(b"www-authenticate", self._www_authenticate)],
            )
            return
        await self._mcp_app(scope, receive, send)


async def _require_kill_token(request: Request, store: OAuthStore) -> JSONResponse | None:
    """Enforce dedicated kill-only bearer auth, returning an error response on failure."""
    token = _extract_bearer_token(request.headers.raw)
    if token is None:
        return JSONResponse(
            {"error": "unauthorized", "error_description": "Bearer kill token required"},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )
    record = await asyncio.to_thread(store.verify_token, token)
    if record is None:
        return JSONResponse(
            {"error": "unauthorized", "error_description": "Invalid or revoked token"},
            status_code=401,
            headers={"Cache-Control": "no-store"},
        )
    if record.token_type is not TokenKind.KILL:
        return JSONResponse(
            {
                "error": "forbidden",
                "error_description": "Endpoint requires a dedicated kill-only token",
            },
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )
    return None


def create_app(
    settings: Settings,
    *,
    store: OAuthStore | None = None,
    on_shutdown: Callable[[], None] | None = None,
    clock: Callable[[], float] | None = None,
) -> ASGIApp:
    """Create the hardened apex-eyes ASGI application."""
    clock_fn: Callable[[], float] = time.time if clock is None else clock
    owns_store = store is None
    oauth_store = OAuthStore(settings.db_path, clock=clock_fn) if store is None else store

    oauth_service = OAuthService(settings=settings, store=oauth_store, clock=clock_fn)
    mcp_server = build_mcp_server(settings, clock=clock_fn)
    mcp_http_app = build_mcp_http_app(mcp_server, max_body_bytes=settings.max_body_bytes)
    mcp_endpoint = _AuthenticatedMcpEndpoint(
        mcp_app=mcp_http_app,
        store=oauth_store,
        settings=settings,
    )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {"status": "ok"},
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def status(request: Request) -> JSONResponse:
        auth_error = await _require_kill_token(request, oauth_store)
        if auth_error is not None:
            return auth_error
        mounted = await asyncio.to_thread(list_mounted_repos, settings)
        repos = [repo.slug for repo in mounted]
        return JSONResponse(
            {"active": True, "repos": repos},
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def shutdown(request: Request) -> JSONResponse:
        auth_error = await _require_kill_token(request, oauth_store)
        if auth_error is not None:
            return auth_error
        background = BackgroundTask(on_shutdown) if on_shutdown is not None else None
        return JSONResponse(
            {"status": "shutting_down"},
            status_code=200,
            headers={"Cache-Control": "no-store"},
            background=background,
        )

    routes: list[Route] = [
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        Route("/status", endpoint=status, methods=["GET"]),
        Route("/shutdown", endpoint=shutdown, methods=["POST"]),
        Route("/mcp", endpoint=mcp_endpoint, methods=["GET", "POST", "DELETE"]),
        *create_oauth_routes(oauth_service),
    ]

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            async with mcp_server.session_manager.run():
                yield
        finally:
            oauth_service.close()
            if owns_store:
                oauth_store.close()

    inner_app = Starlette(routes=routes, lifespan=lifespan)
    return SecurityHardeningMiddleware(inner_app, settings=settings)
