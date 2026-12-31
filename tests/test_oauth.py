"""Protocol tests for static OAuth 2.1 metadata, pairing, PKCE, and token flows."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlsplit

import httpx
import pytest
from starlette.applications import Starlette

from apex_eyes.app import create_app
from apex_eyes.config import Settings
from apex_eyes.oauth import OAuthService, create_oauth_routes
from apex_eyes.storage import ClientRecord, OAuthStore


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _pkce_pair(
    seed: str = "apex-eyes-pkce-verifier-0123456789-abcdefghijklmnopqrstuvwxyz",
) -> tuple[str, str]:
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(seed.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return seed, challenge


def _extract_csrf(html_body: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert match is not None, f"csrf_token missing from form: {html_body}"
    return match.group(1)


def _basic_header(client_id: str, client_secret: str) -> str:
    raw = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode("ascii")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _make_stack(
    tmp_path: Path,
    *,
    public_origin: str = "https://apex-eyes.example",
) -> tuple[Settings, FakeClock, OAuthStore, httpx.AsyncClient]:
    clock = FakeClock()
    settings = Settings(
        host="127.0.0.1",
        port=8788,
        db_path=tmp_path / "oauth.sqlite3",
        public_origin=public_origin,
        csrf_secret=b"test-csrf-secret-0123456789abcdef",
    )
    store = OAuthStore(settings.db_path, clock=clock)
    app = create_app(settings, store=store, clock=clock)
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport,
        base_url=public_origin,
        follow_redirects=False,
    )
    return settings, clock, store, client


@pytest.mark.anyio
async def test_well_known_discovery_and_dcr_disabled(tmp_path: Path) -> None:
    settings, _, store, http = _make_stack(tmp_path)
    async with http:
        try:
            for path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
            ):
                resp = await http.get(path)
                assert resp.status_code == 200
                data = resp.json()
                assert data == {
                    "resource": f"{settings.public_origin}/mcp",
                    "authorization_servers": [settings.public_origin],
                    "bearer_methods_supported": ["header"],
                }

            as_resp = await http.get("/.well-known/oauth-authorization-server")
            assert as_resp.status_code == 200
            as_data = as_resp.json()
            assert as_data["issuer"] == settings.public_origin
            assert as_data["authorization_endpoint"] == f"{settings.public_origin}/oauth/authorize"
            assert as_data["token_endpoint"] == f"{settings.public_origin}/oauth/token"
            assert as_data["response_types_supported"] == ["code"]
            assert as_data["grant_types_supported"] == ["authorization_code", "refresh_token"]
            assert as_data["token_endpoint_auth_methods_supported"] == [
                "client_secret_basic",
                "client_secret_post",
            ]
            assert as_data["code_challenge_methods_supported"] == ["S256"]
            assert as_data["authorization_response_iss_parameter_supported"] is True
            assert "registration_endpoint" not in as_data

            for method in ("GET", "POST", "PUT", "DELETE"):
                reg_resp = await http.request(method, "/oauth/register", json={"client_name": "x"})
                assert reg_resp.status_code == 404
                assert reg_resp.json()["error"] == "not_found"
        finally:
            store.close()


@pytest.mark.anyio
async def test_authorize_rejects_cimd_url_client_bad_redirect_and_bad_pkce(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, _, store, http = _make_stack(tmp_path)
    _, challenge = _pkce_pair()
    created = store.create_client("Gemini", ["https://client.example/callback"])

    caplog.set_level(logging.WARNING, logger="apex_eyes.oauth")
    async with http:
        try:
            # URL-shaped client_id must fail locally without CIMD fetch.
            cimd_resp = await http.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": "https://untrusted.example/client-metadata.json",
                    "redirect_uri": "https://untrusted.example/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert cimd_resp.status_code == 400
            assert "location" not in cimd_resp.headers
            error_csp = cimd_resp.headers["Content-Security-Policy"]
            assert "form-action 'none'" in error_csp
            assert "default-src 'none'" in error_csp
            assert "frame-ancestors 'none'" in error_csp
            assert "base-uri 'none'" in error_csp

            # Mismatched redirect_uri with newline injection -> 400, no redirect, sanitized WARNING.
            caplog.clear()
            bad_redirect = "https://evil.example/cb\r\nFAKE_LOG=1"
            bad_resp = await http.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": created.client.client_id,
                    "redirect_uri": bad_redirect,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert bad_resp.status_code == 400
            assert "location" not in bad_resp.headers
            assert len(caplog.records) == 1
            msg = caplog.records[0].getMessage()
            assert created.client.client_id in msg
            assert "https://evil.example/cb" in msg
            assert "\n" not in msg and "\r" not in msg

            # Missing PKCE or plain PKCE method rejected.
            for extra in (
                {},
                {"code_challenge": challenge, "code_challenge_method": "plain"},
                {"code_challenge": "too-short", "code_challenge_method": "S256"},
            ):
                resp = await http.get(
                    "/oauth/authorize",
                    params={
                        "response_type": "code",
                        "client_id": created.client.client_id,
                        "redirect_uri": "https://client.example/callback",
                        **extra,
                    },
                )
                assert resp.status_code == 400
                assert "location" not in resp.headers
        finally:
            store.close()


@pytest.mark.anyio
async def test_pairing_csrf_ttl_single_use_and_lockout_recovery(tmp_path: Path) -> None:
    settings, clock, store, http = _make_stack(tmp_path)
    _, challenge = _pkce_pair()
    created = store.create_client("Gemini", ["https://client.example/callback?mode=mcp"])
    redirect_uri = "https://client.example/callback?mode=mcp"

    async with http:
        try:
            get_resp = await http.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": created.client.client_id,
                    "redirect_uri": redirect_uri,
                    "state": "xyz-state",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert get_resp.status_code == 200
            form_csp = get_resp.headers["Content-Security-Policy"]
            assert "form-action 'self' https: http:" in form_csp
            assert "form-action 'self';" not in form_csp
            assert "default-src 'none'" in form_csp
            assert "style-src 'unsafe-inline'" in form_csp
            assert "frame-ancestors 'none'" in form_csp
            assert "base-uri 'none'" in form_csp
            assert get_resp.headers["Cache-Control"] == "no-store"
            csrf_token = _extract_csrf(get_resp.text)

            base_form = {
                "response_type": "code",
                "client_id": created.client.client_id,
                "redirect_uri": redirect_uri,
                "state": "xyz-state",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "csrf_token": csrf_token,
            }

            # CSRF mismatch -> 403 (error page retains form-action 'none').
            bad_csrf = await http.post(
                "/oauth/authorize",
                data={**base_form, "csrf_token": "tampered.token.value", "pairing_code": "any"},
            )
            assert bad_csrf.status_code == 403
            assert "form-action 'none'" in bad_csrf.headers["Content-Security-Policy"]

            # Expired pairing code -> 403 (counts as failure #1).
            expired_code = store.create_pairing_code(ttl_seconds=120)
            clock.advance(121)
            exp_resp = await http.post(
                "/oauth/authorize",
                data={**base_form, "pairing_code": expired_code},
            )
            assert exp_resp.status_code == 403

            # Failures #2, #3, #4 -> 403; failure #5 -> 429 lockout for 15m (900s).
            for _ in range(3):
                r = await http.post(
                    "/oauth/authorize",
                    data={**base_form, "pairing_code": "wrong-code"},
                )
                assert r.status_code == 403

            locked_resp = await http.post(
                "/oauth/authorize",
                data={**base_form, "pairing_code": "wrong-code-5"},
            )
            assert locked_resp.status_code == 429
            assert int(locked_resp.headers["Retry-After"]) == 900

            # Even a fresh valid pairing code is blocked during the 15m lockout.
            valid_during_lock = store.create_pairing_code(ttl_seconds=1200)
            blocked_resp = await http.post(
                "/oauth/authorize",
                data={**base_form, "pairing_code": valid_during_lock},
            )
            assert blocked_resp.status_code == 429

            # Advance past 15m lockout (and refresh CSRF token since 10m CSRF TTL elapsed).
            clock.advance(901)
            get_resp2 = await http.get(
                "/oauth/authorize",
                params={
                    "response_type": "code",
                    "client_id": created.client.client_id,
                    "redirect_uri": redirect_uri,
                    "state": "xyz-state",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            csrf2 = _extract_csrf(get_resp2.text)
            ok_resp = await http.post(
                "/oauth/authorize",
                data={**base_form, "csrf_token": csrf2, "pairing_code": valid_during_lock},
            )
            assert ok_resp.status_code == 302
            location = ok_resp.headers["location"]
            parsed = urlsplit(location)
            qs = parse_qs(parsed.query)
            assert parsed.scheme == "https"
            assert parsed.netloc == "client.example"
            assert qs["mode"] == ["mcp"]
            assert qs["iss"] == [settings.public_origin]
            assert qs["state"] == ["xyz-state"]
            assert len(qs["code"][0]) > 20

            # Single-use pairing code cannot be reused.
            reuse_resp = await http.post(
                "/oauth/authorize",
                data={**base_form, "csrf_token": csrf2, "pairing_code": valid_during_lock},
            )
            assert reuse_resp.status_code == 403
        finally:
            store.close()


@pytest.mark.anyio
async def test_token_auth_methods_and_5s_idempotent_exchange(tmp_path: Path) -> None:
    _, clock, store, http = _make_stack(tmp_path)
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://client.example/cb"
    created = store.create_client(
        "Client Basic+Special",
        [redirect_uri],
        client_id="cid+special/1",
        client_secret="sec+special/secret=123",
    )
    other = store.create_client("Other Client", [redirect_uri])

    async with http:
        try:
            # Duplicate Authorization headers rejected with 400 invalid_request.
            basic_value = _basic_header(created.client.client_id, created.client_secret)
            dup_auth_resp = await http.post(
                "/oauth/token",
                headers=[
                    ("Authorization", basic_value),
                    ("Authorization", basic_value),
                ],
                data={
                    "grant_type": "authorization_code",
                    "code": "dummy",
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert dup_auth_resp.status_code == 400
            assert dup_auth_resp.json()["error"] == "invalid_request"

            # Providing both Basic and form client_secret rejected with 400 invalid_request.
            both_resp = await http.post(
                "/oauth/token",
                headers={
                    "Authorization": _basic_header(created.client.client_id, created.client_secret)
                },
                data={
                    "grant_type": "authorization_code",
                    "client_id": created.client.client_id,
                    "client_secret": created.client_secret,
                    "code": "dummy",
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert both_resp.status_code == 400
            assert both_resp.json()["error"] == "invalid_request"

            # Bad secret -> 401 invalid_client.
            bad_auth = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": created.client.client_id,
                    "client_secret": "wrong",
                    "code": "dummy",
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert bad_auth.status_code == 401
            assert bad_auth.json()["error"] == "invalid_client"

            # Mint auth code and test concurrent + sequential 5s idempotent exchange (Basic auth).
            code = store.create_auth_code(
                client_id=created.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                ttl_seconds=120,
            )
            basic = {
                "Authorization": _basic_header(created.client.client_id, created.client_secret)
            }
            token_form = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            }

            r1, r2 = await asyncio.gather(
                http.post("/oauth/token", headers=basic, data=token_form),
                http.post("/oauth/token", headers=basic, data=token_form),
            )
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r1.headers["Cache-Control"] == "no-store"
            assert r1.headers["Pragma"] == "no-cache"
            body1 = r1.json()
            assert body1 == r2.json()
            assert body1["token_type"] == "Bearer"
            assert body1["expires_in"] == 3600

            # Sequential retry at +4s still returns identical token JSON.
            clock.advance(4.0)
            r3 = await http.post("/oauth/token", headers=basic, data=token_form)
            assert r3.status_code == 200
            assert r3.json() == body1

            # Mismatched verifier within 5s window fails with invalid_grant.
            bad_verifier = await http.post(
                "/oauth/token",
                headers=basic,
                data={**token_form, "code_verifier": "z" * 60},
            )
            assert bad_verifier.status_code == 400
            assert bad_verifier.json()["error"] == "invalid_grant"

            # Mismatched client within 5s window fails with invalid_grant.
            other_client = await http.post(
                "/oauth/token",
                data={
                    **token_form,
                    "client_id": other.client.client_id,
                    "client_secret": other.client_secret,
                },
            )
            assert other_client.status_code == 400
            assert other_client.json()["error"] == "invalid_grant"

            # Replay after 5s window fails with invalid_grant.
            clock.advance(1.5)
            after_window = await http.post("/oauth/token", headers=basic, data=token_form)
            assert after_window.status_code == 400
            assert after_window.json()["error"] == "invalid_grant"

            # client_secret_post works cleanly as well.
            code2 = store.create_auth_code(
                client_id=other.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                ttl_seconds=120,
            )
            post_auth = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": other.client.client_id,
                    "client_secret": other.client_secret,
                    "code": code2,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert post_auth.status_code == 200
        finally:
            store.close()


@pytest.mark.anyio
async def test_refresh_token_non_rotating_vs_rotating_and_revoked_client(tmp_path: Path) -> None:
    _, clock, store, http = _make_stack(tmp_path)
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://client.example/cb"

    static_client = store.create_client("Non-Rotating", [redirect_uri], rotate_refresh_tokens=False)
    rotating_client = store.create_client("Rotating", [redirect_uri], rotate_refresh_tokens=True)

    async with http:
        try:
            # Exchange for non-rotating client.
            code1 = store.create_auth_code(
                client_id=static_client.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
            )
            t1 = (
                await http.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": static_client.client.client_id,
                        "client_secret": static_client.client_secret,
                        "code": code1,
                        "redirect_uri": redirect_uri,
                        "code_verifier": verifier,
                    },
                )
            ).json()

            clock.advance(3601)
            assert store.verify_token(t1["access_token"]) is None  # 1h access expired

            ref1 = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": static_client.client.client_id,
                    "client_secret": static_client.client_secret,
                    "refresh_token": t1["refresh_token"],
                },
            )
            assert ref1.status_code == 200
            ref1_json = ref1.json()
            assert ref1_json["access_token"] != t1["access_token"]
            assert ref1_json["refresh_token"] == t1["refresh_token"]

            # Original refresh token still works on subsequent refresh.
            ref2 = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": static_client.client.client_id,
                    "client_secret": static_client.client_secret,
                    "refresh_token": t1["refresh_token"],
                },
            )
            assert ref2.status_code == 200

            # Revoked client rejected on refresh.
            assert store.revoke_client(static_client.client.client_id) is True
            revoked_ref = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": static_client.client.client_id,
                    "client_secret": static_client.client_secret,
                    "refresh_token": t1["refresh_token"],
                },
            )
            assert revoked_ref.status_code == 401
            assert revoked_ref.json()["error"] == "invalid_client"

            # Rotating client: refresh rotates token and revokes old refresh token.
            code2 = store.create_auth_code(
                client_id=rotating_client.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
            )
            t2 = (
                await http.post(
                    "/oauth/token",
                    data={
                        "grant_type": "authorization_code",
                        "client_id": rotating_client.client.client_id,
                        "client_secret": rotating_client.client_secret,
                        "code": code2,
                        "redirect_uri": redirect_uri,
                        "code_verifier": verifier,
                    },
                )
            ).json()

            rot1 = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": rotating_client.client.client_id,
                    "client_secret": rotating_client.client_secret,
                    "refresh_token": t2["refresh_token"],
                },
            )
            assert rot1.status_code == 200
            rot1_json = rot1.json()
            assert rot1_json["refresh_token"] != t2["refresh_token"]

            # Old refresh token is now revoked.
            old_retry = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": rotating_client.client.client_id,
                    "client_secret": rotating_client.client_secret,
                    "refresh_token": t2["refresh_token"],
                },
            )
            assert old_retry.status_code == 400
            assert old_retry.json()["error"] == "invalid_grant"
        finally:
            store.close()


@pytest.mark.anyio
async def test_malformed_multipart_payloads_return_400(tmp_path: Path) -> None:
    _, _, store, http = _make_stack(tmp_path)
    malformed_headers = {"Content-Type": "multipart/form-data"}  # Missing boundary parameter

    async with http:
        try:
            auth_resp = await http.post(
                "/oauth/authorize",
                headers=malformed_headers,
                content=b"--broken-multipart",
            )
            assert auth_resp.status_code == 400
            assert "text/html" in auth_resp.headers["content-type"]
            assert "form-action 'none'" in auth_resp.headers["Content-Security-Policy"]

            token_resp = await http.post(
                "/oauth/token",
                headers=malformed_headers,
                content=b"--broken-multipart",
            )
            assert token_resp.status_code == 400
            assert token_resp.json()["error"] == "invalid_request"
        finally:
            store.close()


@pytest.mark.anyio
async def test_scrypt_runs_off_event_loop_and_is_bounded_to_two_concurrent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, store, http = _make_stack(tmp_path)
    created = store.create_client("Concurrency Client", ["https://client.example/cb"])
    main_tid = threading.get_ident()

    state_lock = threading.Lock()
    active = 0
    max_active = 0
    seen_tids: set[int] = set()
    real_verify = store.verify_client_credentials

    def slow_verify(client_id: str, client_secret: str) -> ClientRecord | None:
        nonlocal active, max_active
        with state_lock:
            active += 1
            max_active = max(max_active, active)
            seen_tids.add(threading.get_ident())
        try:
            time.sleep(0.08)
            return real_verify(client_id, client_secret)
        finally:
            with state_lock:
                active -= 1

    monkeypatch.setattr(store, "verify_client_credentials", slow_verify)

    ticks = 0
    stop_heartbeat = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal ticks
        while not stop_heartbeat.is_set():
            ticks += 1
            await asyncio.sleep(0.01)

    async with http:
        try:
            hb_task = asyncio.create_task(heartbeat())
            try:
                responses = await asyncio.gather(
                    *(
                        http.post(
                            "/oauth/token",
                            data={
                                "grant_type": "unsupported_test_grant",
                                "client_id": created.client.client_id,
                                "client_secret": created.client_secret,
                            },
                        )
                        for _ in range(5)
                    )
                )
            finally:
                stop_heartbeat.set()
                await hb_task

            assert all(r.status_code == 400 for r in responses)
            assert all(r.json()["error"] == "unsupported_grant_type" for r in responses)
            assert seen_tids and main_tid not in seen_tids
            assert max_active == 2
            assert ticks >= 5
        finally:
            store.close()


@pytest.mark.anyio
async def test_exchange_cache_and_code_locks_evict_promptly_via_timer_and_close(
    tmp_path: Path,
) -> None:
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://client.example/cb"
    settings = Settings(
        db_path=tmp_path / "oauth.sqlite3",
        public_origin="https://apex-eyes.example",
        auth_code_idempotency_seconds=0.08,
    )
    store = OAuthStore(settings.db_path)
    created = store.create_client("Eviction Client", [redirect_uri])
    service = OAuthService(settings=settings, store=store)
    app = Starlette(routes=create_oauth_routes(service))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=settings.public_origin,
    ) as http:
        try:
            code1 = store.create_auth_code(
                client_id=created.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
            )
            resp1 = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": created.client.client_id,
                    "client_secret": created.client_secret,
                    "code": code1,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert resp1.status_code == 200
            assert len(service._exchange_cache) == 1
            assert len(service._exchange_timers) == 1
            assert len(service._code_locks) == 1

            # Zero subsequent requests: call_later timer must evict cache & idle lock promptly.
            await asyncio.sleep(0.2)
            assert service._exchange_cache == {}
            assert service._exchange_timers == {}
            assert service._code_locks == {}

            # close() immediately cancels timers and scrubs cached entries before TTL elapses.
            code2 = store.create_auth_code(
                client_id=created.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
            )
            resp2 = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": created.client.client_id,
                    "client_secret": created.client_secret,
                    "code": code2,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert resp2.status_code == 200
            assert len(service._exchange_cache) == 1
            timers = list(service._exchange_timers.values())
            service.close()
            assert all(t.cancelled() for t in timers)
            assert service._exchange_cache == {}
            assert service._exchange_timers == {}
            assert service._code_locks == {}
        finally:
            service.close()
            store.close()


@pytest.mark.anyio
async def test_concurrent_rotating_refresh_and_non_rotating_rejections(tmp_path: Path) -> None:
    _, _, store, http = _make_stack(tmp_path)
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://client.example/cb"

    rotating = store.create_client("Rotating", [redirect_uri], rotate_refresh_tokens=True)
    static_a = store.create_client("Static A", [redirect_uri], rotate_refresh_tokens=False)
    static_b = store.create_client("Static B", [redirect_uri], rotate_refresh_tokens=False)

    async with http:
        try:
            # 1. Rotating client: concurrent refresh race allows strictly one 200 and zero orphans.
            code = store.create_auth_code(
                client_id=rotating.client.client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
            )
            initial_resp = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": rotating.client.client_id,
                    "client_secret": rotating.client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert initial_resp.status_code == 200
            initial_tokens = initial_resp.json()
            access_before = len(store.list_tokens(token_type="access"))
            assert access_before == 1

            race_responses = await asyncio.gather(
                *(
                    http.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "client_id": rotating.client.client_id,
                            "client_secret": rotating.client_secret,
                            "refresh_token": initial_tokens["refresh_token"],
                        },
                    )
                    for _ in range(4)
                )
            )
            ok_resps = [r for r in race_responses if r.status_code == 200]
            err_resps = [r for r in race_responses if r.status_code == 400]
            assert len(ok_resps) == 1
            assert len(err_resps) == 3
            assert all(r.json()["error"] == "invalid_grant" for r in err_resps)

            # Strictly one new access token (2 total) and one active replacement refresh token.
            active_access = store.list_tokens(token_type="access")
            active_refresh = store.list_tokens(token_type="refresh")
            assert len(active_access) == access_before + 1
            assert len(active_refresh) == 1
            assert store.verify_token(initial_tokens["refresh_token"]) is None
            assert store.verify_token(ok_resps[0].json()["refresh_token"]) is not None
            assert store.verify_token(ok_resps[0].json()["access_token"]) is not None

            # 2. Non-rotating invalid, cross-client, access-as-refresh, and revoked rejections.
            a_refresh, _ = store.issue_token(
                token_type="refresh", client_id=static_a.client.client_id, ttl_seconds=3600
            )
            a_access, _ = store.issue_token(
                token_type="access", client_id=static_a.client.client_id, ttl_seconds=3600
            )
            b_refresh, _ = store.issue_token(
                token_type="refresh", client_id=static_b.client.client_id, ttl_seconds=3600
            )
            revoked_refresh, _ = store.issue_token(
                token_type="refresh", client_id=static_a.client.client_id, ttl_seconds=3600
            )
            assert store.revoke_token(revoked_refresh) is True

            access_count_before_rejects = len(store.list_tokens(token_type="access"))
            for bad_refresh in ("nonexistent-refresh-token", b_refresh, a_access, revoked_refresh):
                bad_resp = await http.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "client_id": static_a.client.client_id,
                        "client_secret": static_a.client_secret,
                        "refresh_token": bad_refresh,
                    },
                )
                assert bad_resp.status_code == 400
                assert bad_resp.json()["error"] == "invalid_grant"
            assert len(store.list_tokens(token_type="access")) == access_count_before_rejects

            # Sanity: valid non-rotating refresh token still succeeds and keeps the same token.
            ok_static = await http.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": static_a.client.client_id,
                    "client_secret": static_a.client_secret,
                    "refresh_token": a_refresh,
                },
            )
            assert ok_static.status_code == 200
            assert ok_static.json()["refresh_token"] == a_refresh
        finally:
            store.close()
