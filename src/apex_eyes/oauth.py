"""Static OAuth 2.1 protocol handlers (DCR and CIMD disabled)."""

from __future__ import annotations

import asyncio
import base64
import html
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

from starlette.datastructures import FormData
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from apex_eyes.config import Settings
from apex_eyes.crypto import (
    create_csrf_token,
    is_valid_pkce_challenge,
    sha256_hex,
    verify_csrf_token,
)
from apex_eyes.storage import ClientRecord, OAuthStore, TokenKind

logger = logging.getLogger("apex_eyes.oauth")

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_CSRF_TTL_SECONDS = 600  # 10m validity window for the pairing HTML form
DEFAULT_MAX_CONCURRENT_SCRYPT = 2  # Bound CPU/memory under scrypt verification bursts

_NO_STORE_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

_BASE_HTML_SECURITY_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

_ERROR_HTML_SECURITY_HEADERS: dict[str, str] = {
    **_BASE_HTML_SECURITY_HEADERS,
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
    ),
}

_PAIRING_FORM_SECURITY_HEADERS: dict[str, str] = {
    **_BASE_HTML_SECURITY_HEADERS,
    # Chromium/Brave enforces form-action across 302 redirect chains after POST,
    # so allow http:/https: callback targets while still blocking javascript:/data:.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "form-action 'self' https: http:; frame-ancestors 'none'; base-uri 'none'"
    ),
}


def _sanitize_for_log(value: str, max_len: int = 512) -> str:
    """Strip control characters/newlines and bound length to prevent log injection."""
    cleaned = _CONTROL_CHARS_RE.sub("?", value)
    if len(cleaned) > max_len:
        return f"{cleaned[:max_len]}...(truncated)"
    return cleaned


def _form_str(form: FormData, key: str) -> str:
    value = form.get(key)
    return value if isinstance(value, str) else ""


def _json_response(
    payload: dict[str, Any],
    *,
    status_code: int = 200,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    headers = dict(_NO_STORE_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(payload, status_code=status_code, headers=headers)


def _append_query_params(redirect_uri: str, params: list[tuple[str, str]]) -> str:
    parts = urlsplit(redirect_uri)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    combined = existing + params
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(combined), ""))


def _render_error_page(title: str, detail: str, *, status_code: int) -> HTMLResponse:
    escaped_title = html.escape(title, quote=True)
    escaped_detail = html.escape(detail, quote=True)
    body = (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>{escaped_title}</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;"
        "padding:0 1.25rem;color:#111;background:#fafafa;line-height:1.5}"
        "h1{font-size:1.25rem;margin-bottom:.5rem}"
        "p{color:#444}"
        "</style></head><body>"
        f"<h1>{escaped_title}</h1><p>{escaped_detail}</p>"
        "</body></html>"
    )
    return HTMLResponse(body, status_code=status_code, headers=_ERROR_HTML_SECURITY_HEADERS)


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def _render_pairing_form(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    csrf_token: str,
) -> HTMLResponse:
    body = (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        "<title>Authorize apex-eyes</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:30rem;margin:3rem auto;"
        "padding:0 1.25rem;color:#111;background:#fafafa;line-height:1.5}"
        "form{display:flex;flex-direction:column;gap:.75rem;margin-top:1rem}"
        "label{font-weight:600}"
        "input[type=password]{padding:.6rem;font-size:1rem;border:1px solid #bbb;border-radius:4px}"
        "button{padding:.65rem 1rem;font-size:1rem;background:#0f766e;color:#fff;"
        "border:0;border-radius:4px;cursor:pointer}"
        "code{background:#eee;padding:.1rem .3rem;border-radius:3px}"
        "</style></head><body>"
        f"<h1>Authorize {_esc(client_name)}</h1>"
        "<p>Enter the single-use pairing code generated by <code>apex-eyes pair</code> "
        "to grant strictly read-only repository access.</p>"
        '<form method="post" action="/oauth/authorize">'
        f'<input type="hidden" name="response_type" value="code">'
        f'<input type="hidden" name="client_id" value="{_esc(client_id)}">'
        f'<input type="hidden" name="redirect_uri" value="{_esc(redirect_uri)}">'
        f'<input type="hidden" name="state" value="{_esc(state)}">'
        f'<input type="hidden" name="code_challenge" value="{_esc(code_challenge)}">'
        '<input type="hidden" name="code_challenge_method" value="S256">'
        f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
        '<label for="pairing_code">Pairing code</label>'
        '<input id="pairing_code" name="pairing_code" type="password" '
        'autocomplete="off" required autofocus>'
        '<button type="submit">Approve read-only access</button>'
        "</form></body></html>"
    )
    return HTMLResponse(body, status_code=200, headers=_PAIRING_FORM_SECURITY_HEADERS)


def _parse_basic_auth(header_value: str) -> tuple[str, str] | None:
    parts = header_value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if ":" not in decoded:
        return None
    raw_id, raw_secret = decoded.split(":", 1)
    # RFC 6749 §2.3.1: client_id and client_secret are form-urlencoded before Base64.
    client_id = unquote_plus(raw_id)
    client_secret = unquote_plus(raw_secret)
    if not client_id or not client_secret:
        return None
    return client_id, client_secret


@dataclass(frozen=True, slots=True)
class _CachedTokenExchange:
    payload: dict[str, Any]
    expires_at: float


class OAuthService:
    """Static OAuth 2.1 authorization and token endpoint implementation."""

    def __init__(
        self,
        settings: Settings,
        store: OAuthStore,
        *,
        clock: Callable[[], float] = time.time,
        max_concurrent_scrypt: int = DEFAULT_MAX_CONCURRENT_SCRYPT,
    ) -> None:
        if max_concurrent_scrypt <= 0:
            raise ValueError("max_concurrent_scrypt must be positive")
        self._settings = settings
        self._store = store
        self._clock = clock
        self._scrypt_semaphore = asyncio.Semaphore(max_concurrent_scrypt)
        self._code_locks: dict[str, asyncio.Lock] = {}
        self._exchange_cache: dict[tuple[str, str, str, str], _CachedTokenExchange] = {}
        self._exchange_timers: dict[tuple[str, str, str, str], asyncio.TimerHandle] = {}

    def close(self) -> None:
        """Cancel pending exchange-cache timers and scrub cached plaintext tokens."""
        for timer in self._exchange_timers.values():
            timer.cancel()
        self._exchange_timers.clear()
        self._exchange_cache.clear()
        self._code_locks.clear()

    def _cleanup_idle_lock(self, code_hash: str, lock: asyncio.Lock) -> None:
        if (
            self._code_locks.get(code_hash) is lock
            and not lock.locked()
            and not any(k[0] == code_hash for k in self._exchange_cache)
        ):
            del self._code_locks[code_hash]

    def _evict_exchange_entry(self, cache_key: tuple[str, str, str, str]) -> None:
        self._exchange_timers.pop(cache_key, None)
        self._exchange_cache.pop(cache_key, None)
        code_hash = cache_key[0]
        lock = self._code_locks.get(code_hash)
        if lock is not None:
            self._cleanup_idle_lock(code_hash, lock)

    def _prune_exchange_cache(self, now: float) -> None:
        expired_keys = [k for k, entry in self._exchange_cache.items() if entry.expires_at <= now]
        for key in expired_keys:
            del self._exchange_cache[key]
            timer = self._exchange_timers.pop(key, None)
            if timer is not None:
                timer.cancel()
        active_code_hashes = {k[0] for k in self._exchange_cache}
        stale_locks = [
            code_hash
            for code_hash, lock in self._code_locks.items()
            if code_hash not in active_code_hashes and not lock.locked()
        ]
        for code_hash in stale_locks:
            del self._code_locks[code_hash]

    async def protected_resource_metadata(self, _request: Request) -> JSONResponse:
        origin = self._settings.public_origin
        return JSONResponse(
            {
                "resource": f"{origin}/mcp",
                "authorization_servers": [origin],
                "bearer_methods_supported": ["header"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def authorization_server_metadata(self, _request: Request) -> JSONResponse:
        origin = self._settings.public_origin
        return JSONResponse(
            {
                "issuer": origin,
                "authorization_endpoint": f"{origin}/oauth/authorize",
                "token_endpoint": f"{origin}/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                ],
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
            },
            headers={"Cache-Control": "no-store"},
        )

    async def register_disabled(self, _request: Request) -> JSONResponse:
        return _json_response(
            {
                "error": "not_found",
                "error_description": "Dynamic client registration is disabled",
            },
            status_code=404,
        )

    async def _validate_authorize_params(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        code_challenge: str,
        code_challenge_method: str,
    ) -> tuple[ClientRecord | None, HTMLResponse | None]:
        # Local static lookup only; never treat URL client_id as CIMD or make outbound calls.
        client = await asyncio.to_thread(self._store.get_client, client_id)
        if client is None or not client.is_active:
            logger.warning(
                "Rejected OAuth authorize request: reason=unknown_or_revoked_client "
                "client_id=%s redirect_uri=%s",
                _sanitize_for_log(client_id),
                _sanitize_for_log(redirect_uri),
            )
            return None, _render_error_page(
                "Invalid OAuth client",
                "invalid_request: client_id is not registered or has been revoked.",
                status_code=400,
            )

        if not redirect_uri or redirect_uri not in client.redirect_uris:
            logger.warning(
                "Rejected OAuth authorize request: reason=unregistered_redirect_uri "
                "client_id=%s redirect_uri=%s",
                _sanitize_for_log(client_id),
                _sanitize_for_log(redirect_uri),
            )
            return None, _render_error_page(
                "Invalid redirect URI",
                "invalid_request: redirect_uri is not registered for this client.",
                status_code=400,
            )

        if response_type != "code":
            return None, _render_error_page(
                "Unsupported response type",
                "unsupported_response_type: only response_type=code is supported.",
                status_code=400,
            )

        if code_challenge_method != "S256" or not is_valid_pkce_challenge(code_challenge):
            return None, _render_error_page(
                "PKCE S256 required",
                "invalid_request: PKCE with code_challenge_method=S256 and a valid "
                "code_challenge is required.",
                status_code=400,
            )

        return client, None

    async def authorize_get(self, request: Request) -> Response:
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        response_type = params.get("response_type", "")
        state = params.get("state", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")

        client, error_resp = await self._validate_authorize_params(
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )
        if error_resp is not None or client is None:
            return error_resp or _render_error_page("Invalid request", "", status_code=400)

        now = self._clock()
        csrf_token = create_csrf_token(
            secret=self._settings.csrf_secret,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            expires_at=int(now) + _CSRF_TTL_SECONDS,
        )
        return _render_pairing_form(
            client_name=client.name,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            csrf_token=csrf_token,
        )

    async def authorize_post(self, request: Request) -> Response:
        try:
            form = await request.form()
        except (MultiPartException, HTTPException):
            return _render_error_page(
                "Invalid form submission",
                "invalid_request: malformed form payload.",
                status_code=400,
            )
        client_id = _form_str(form, "client_id")
        redirect_uri = _form_str(form, "redirect_uri")
        response_type = _form_str(form, "response_type")
        state = _form_str(form, "state")
        code_challenge = _form_str(form, "code_challenge")
        code_challenge_method = _form_str(form, "code_challenge_method")
        csrf_token = _form_str(form, "csrf_token")
        pairing_code = _form_str(form, "pairing_code").strip()

        client, error_resp = await self._validate_authorize_params(
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )
        if error_resp is not None or client is None:
            return error_resp or _render_error_page("Invalid request", "", status_code=400)

        now = self._clock()
        if not verify_csrf_token(
            csrf_token,
            secret=self._settings.csrf_secret,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            now=now,
        ):
            return _render_error_page(
                "Authorization session expired",
                "CSRF validation failed. Restart the authorization flow from your client.",
                status_code=403,
            )

        pairing_result = await asyncio.to_thread(
            self._store.consume_pairing_code,
            pairing_code,
            max_failures=self._settings.pairing_max_failures,
            lockout_seconds=self._settings.pairing_lockout_seconds,
        )
        if pairing_result.status == "locked":
            resp = _render_error_page(
                "Pairing temporarily locked",
                "Too many invalid pairing attempts. Please retry later.",
                status_code=429,
            )
            resp.headers["Retry-After"] = str(pairing_result.retry_after_seconds)
            return resp
        if pairing_result.status != "ok":
            return _render_error_page(
                "Invalid pairing code",
                "The pairing code is invalid or has expired.",
                status_code=403,
            )

        auth_code = await asyncio.to_thread(
            self._store.create_auth_code,
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            ttl_seconds=self._settings.auth_code_ttl_seconds,
        )
        callback_params: list[tuple[str, str]] = [
            ("code", auth_code),
            ("iss", self._settings.public_origin),
        ]
        if state:
            callback_params.append(("state", state))
        target = _append_query_params(redirect_uri, callback_params)
        return RedirectResponse(url=target, status_code=302, headers=_NO_STORE_HEADERS)

    async def _authenticate_token_client(
        self, request: Request, form: FormData
    ) -> tuple[ClientRecord | None, JSONResponse | None]:
        auth_headers = request.headers.getlist("authorization")
        if len(auth_headers) > 1:
            return None, _json_response(
                {
                    "error": "invalid_request",
                    "error_description": "Multiple Authorization headers are not allowed",
                },
                status_code=400,
            )
        auth_header = auth_headers[0] if auth_headers else None
        form_client_id = _form_str(form, "client_id")
        form_client_secret = _form_str(form, "client_secret")

        has_basic = auth_header is not None and auth_header.strip() != ""
        has_post_secret = form_client_secret != ""

        if has_basic and has_post_secret:
            return None, _json_response(
                {
                    "error": "invalid_request",
                    "error_description": "Client must not use multiple authentication methods",
                },
                status_code=400,
            )

        if auth_header is not None and auth_header.strip() != "":
            parsed = _parse_basic_auth(auth_header)
            if parsed is None:
                return None, _json_response(
                    {
                        "error": "invalid_client",
                        "error_description": "Malformed Basic client credentials",
                    },
                    status_code=401,
                    extra_headers={"WWW-Authenticate": 'Basic realm="apex-eyes"'},
                )
            client_id, client_secret = parsed
            if form_client_id and form_client_id != client_id:
                return None, _json_response(
                    {
                        "error": "invalid_request",
                        "error_description": "Conflicting client_id values",
                    },
                    status_code=400,
                )
        elif has_post_secret and form_client_id:
            client_id = form_client_id
            client_secret = form_client_secret
        else:
            return None, _json_response(
                {
                    "error": "invalid_client",
                    "error_description": "Client authentication required",
                },
                status_code=401,
                extra_headers={"WWW-Authenticate": 'Basic realm="apex-eyes"'},
            )

        async with self._scrypt_semaphore:
            client = await asyncio.to_thread(
                self._store.verify_client_credentials, client_id, client_secret
            )
        if client is None:
            return None, _json_response(
                {
                    "error": "invalid_client",
                    "error_description": "Invalid or revoked client credentials",
                },
                status_code=401,
                extra_headers={"WWW-Authenticate": 'Basic realm="apex-eyes"'},
            )
        return client, None

    async def _handle_authorization_code_grant(
        self, client: ClientRecord, form: FormData
    ) -> JSONResponse:
        code = _form_str(form, "code")
        redirect_uri = _form_str(form, "redirect_uri")
        code_verifier = _form_str(form, "code_verifier")
        if not code or not redirect_uri or not code_verifier:
            return _json_response(
                {
                    "error": "invalid_request",
                    "error_description": "code, redirect_uri, and code_verifier are required",
                },
                status_code=400,
            )

        code_hash = sha256_hex(code)
        verifier_hash = sha256_hex(code_verifier)
        cache_key = (code_hash, client.client_id, verifier_hash, redirect_uri)
        lock = self._code_locks.setdefault(code_hash, asyncio.Lock())
        loop = asyncio.get_running_loop()
        cached_stored = False

        try:
            async with lock:
                now = self._clock()
                self._prune_exchange_cache(now)
                cached = self._exchange_cache.get(cache_key)
                if cached is not None and cached.expires_at > now:
                    cached_stored = True
                    return _json_response(dict(cached.payload), status_code=200)

                issued = await asyncio.to_thread(
                    self._store.exchange_auth_code,
                    code=code,
                    client_id=client.client_id,
                    redirect_uri=redirect_uri,
                    code_verifier=code_verifier,
                    access_ttl_seconds=self._settings.access_token_ttl_seconds,
                    refresh_ttl_seconds=self._settings.refresh_token_ttl_seconds,
                )
                if issued is None:
                    return _json_response(
                        {
                            "error": "invalid_grant",
                            "error_description": (
                                "Authorization code is invalid, expired, or mismatched"
                            ),
                        },
                        status_code=400,
                    )

                payload: dict[str, Any] = {
                    "access_token": issued.access_token,
                    "token_type": "Bearer",
                    "expires_in": self._settings.access_token_ttl_seconds,
                    "refresh_token": issued.refresh_token,
                }
                ttl = float(self._settings.auth_code_idempotency_seconds)
                self._exchange_cache[cache_key] = _CachedTokenExchange(
                    payload=payload,
                    expires_at=now + ttl,
                )
                old_timer = self._exchange_timers.pop(cache_key, None)
                if old_timer is not None:
                    old_timer.cancel()
                self._exchange_timers[cache_key] = loop.call_later(
                    ttl, self._evict_exchange_entry, cache_key
                )
                cached_stored = True
                return _json_response(dict(payload), status_code=200)
        finally:
            if not cached_stored:
                loop.call_soon(self._cleanup_idle_lock, code_hash, lock)

    async def _handle_refresh_token_grant(
        self, client: ClientRecord, form: FormData
    ) -> JSONResponse:
        refresh_token = _form_str(form, "refresh_token")
        if not refresh_token:
            return _json_response(
                {
                    "error": "invalid_request",
                    "error_description": "refresh_token is required",
                },
                status_code=400,
            )

        record = await asyncio.to_thread(self._store.verify_token, refresh_token)
        if (
            record is None
            or record.token_type is not TokenKind.REFRESH
            or record.client_id != client.client_id
        ):
            return _json_response(
                {
                    "error": "invalid_grant",
                    "error_description": "Refresh token is invalid, expired, or revoked",
                },
                status_code=400,
            )

        if client.rotate_refresh_tokens:
            rotated = await asyncio.to_thread(
                self._store.rotate_refresh_token,
                record.token_hash,
                client_id=client.client_id,
                refresh_ttl_seconds=self._settings.refresh_token_ttl_seconds,
            )
            if rotated is None:
                return _json_response(
                    {
                        "error": "invalid_grant",
                        "error_description": "Refresh token is invalid, expired, or revoked",
                    },
                    status_code=400,
                )
            returned_refresh_token = rotated[0]
        else:
            returned_refresh_token = refresh_token

        access_token, _ = await asyncio.to_thread(
            self._store.issue_token,
            token_type=TokenKind.ACCESS,
            client_id=client.client_id,
            ttl_seconds=self._settings.access_token_ttl_seconds,
        )
        return _json_response(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": self._settings.access_token_ttl_seconds,
                "refresh_token": returned_refresh_token,
            },
            status_code=200,
        )

    async def token_endpoint(self, request: Request) -> JSONResponse:
        try:
            form = await request.form()
        except (MultiPartException, HTTPException):
            return _json_response(
                {
                    "error": "invalid_request",
                    "error_description": "Malformed form payload",
                },
                status_code=400,
            )
        client, auth_error = await self._authenticate_token_client(request, form)
        if auth_error is not None or client is None:
            return auth_error or _json_response({"error": "invalid_client"}, status_code=401)

        grant_type = _form_str(form, "grant_type")
        if grant_type == "authorization_code":
            return await self._handle_authorization_code_grant(client, form)
        if grant_type == "refresh_token":
            return await self._handle_refresh_token_grant(client, form)
        return _json_response(
            {
                "error": "unsupported_grant_type",
                "error_description": (
                    "Supported grant types are authorization_code and refresh_token"
                ),
            },
            status_code=400,
        )


def create_oauth_routes(oauth: OAuthService) -> list[Route]:
    """Return Starlette routes for OAuth 2.1 metadata, pairing, token, and disabled DCR."""
    return [
        Route(
            "/.well-known/oauth-protected-resource",
            endpoint=oauth.protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-protected-resource/mcp",
            endpoint=oauth.protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-authorization-server",
            endpoint=oauth.authorization_server_metadata,
            methods=["GET"],
        ),
        Route(
            "/oauth/register",
            endpoint=oauth.register_disabled,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        ),
        Route("/oauth/authorize", endpoint=oauth.authorize_get, methods=["GET"]),
        Route("/oauth/authorize", endpoint=oauth.authorize_post, methods=["POST"]),
        Route("/oauth/token", endpoint=oauth.token_endpoint, methods=["POST"]),
    ]
