"""Unit tests for cryptographic primitives and SQLite OAuth storage."""

from __future__ import annotations

import base64
import hashlib
import sqlite3
from pathlib import Path

import pytest

from apex_eyes.crypto import (
    create_csrf_token,
    hash_client_secret,
    is_valid_pkce_challenge,
    sha256_hex,
    verify_client_secret,
    verify_csrf_token,
    verify_pkce_s256,
)
from apex_eyes.storage import SCHEMA_VERSION, OAuthStore


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _pkce_pair(verifier: str = "a" * 43 + "_0123456789-._~") -> tuple[str, str]:
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def test_scrypt_secret_hashing_and_verification() -> None:
    secret = "super-secret-client-credential"
    encoded_a = hash_client_secret(secret)
    encoded_b = hash_client_secret(secret)

    assert encoded_a != encoded_b  # Unique random salt per hash
    assert secret not in encoded_a
    assert encoded_a.startswith("scrypt$")
    assert verify_client_secret(secret, encoded_a) is True
    assert verify_client_secret(secret, encoded_b) is True
    assert verify_client_secret("wrong-secret", encoded_a) is False
    assert verify_client_secret("", encoded_a) is False
    assert verify_client_secret(secret, "not-a-valid-hash") is False


def test_pkce_s256_and_csrf_helpers() -> None:
    verifier, challenge = _pkce_pair()
    assert is_valid_pkce_challenge(challenge) is True
    assert verify_pkce_s256(verifier, challenge) is True
    assert verify_pkce_s256("wrong" + verifier[5:], challenge) is False
    assert verify_pkce_s256("too-short", challenge) is False
    assert verify_pkce_s256("!" * 43, challenge) is False

    secret = b"0123456789abcdef0123456789abcdef"
    csrf = create_csrf_token(
        secret=secret,
        client_id="cid-1",
        redirect_uri="https://client.example/cb",
        state="state-1",
        code_challenge=challenge,
        expires_at=1000,
    )
    assert verify_csrf_token(
        csrf,
        secret=secret,
        client_id="cid-1",
        redirect_uri="https://client.example/cb",
        state="state-1",
        code_challenge=challenge,
        now=999.0,
    )
    assert not verify_csrf_token(
        csrf,
        secret=secret,
        client_id="cid-1",
        redirect_uri="https://client.example/cb",
        state="tampered",
        code_challenge=challenge,
        now=999.0,
    )
    assert not verify_csrf_token(
        csrf,
        secret=secret,
        client_id="cid-1",
        redirect_uri="https://client.example/cb",
        state="state-1",
        code_challenge=challenge,
        now=1001.0,
    )


def test_sqlite_never_persists_plaintext_secrets_codes_or_tokens(tmp_path: Path) -> None:
    db_path = tmp_path / "oauth.sqlite3"
    clock = FakeClock()
    verifier, challenge = _pkce_pair()

    with OAuthStore(db_path, clock=clock) as store:
        assert store.schema_version() == SCHEMA_VERSION
        created = store.create_client(
            "Gemini Web",
            ["https://client.example/oauth/callback"],
        )
        pairing_code = store.create_pairing_code(ttl_seconds=120)
        auth_code = store.create_auth_code(
            client_id=created.client.client_id,
            redirect_uri="https://client.example/oauth/callback",
            code_challenge=challenge,
            ttl_seconds=120,
        )
        issued = store.exchange_auth_code(
            code=auth_code,
            client_id=created.client.client_id,
            redirect_uri="https://client.example/oauth/callback",
            code_verifier=verifier,
            access_ttl_seconds=3600,
            refresh_ttl_seconds=60 * 86400,
        )
        assert issued is not None
        kill_token, _ = store.issue_token(token_type="kill", label="browser-badge")

    # Flush WAL into main DB and inspect raw bytes across main + WAL files.
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        all_rows_text = "\n".join(
            str(row)
            for table in ("clients", "pairing_codes", "auth_codes", "tokens")
            for row in conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
        )
    finally:
        conn.close()

    raw_bytes = db_path.read_bytes()
    wal_path = Path(f"{db_path}-wal")
    if wal_path.exists():
        raw_bytes += wal_path.read_bytes()

    secrets_to_check = [
        created.client_secret,
        pairing_code,
        auth_code,
        issued.access_token,
        issued.refresh_token,
        kill_token,
    ]
    for plaintext in secrets_to_check:
        assert plaintext.encode("utf-8") not in raw_bytes
        assert plaintext not in all_rows_text
        assert sha256_hex(plaintext) in all_rows_text or plaintext == created.client_secret


def test_schema_version_mismatch_fails_loudly(tmp_path: Path) -> None:
    db_path = tmp_path / "future.sqlite3"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA user_version = 99")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(RuntimeError, match="Unsupported OAuth SQLite schema"):
        OAuthStore(db_path)


def test_client_revocation_cascades_to_tokens_and_auth_codes(tmp_path: Path) -> None:
    db_path = tmp_path / "oauth.sqlite3"
    clock = FakeClock()
    verifier, challenge = _pkce_pair()

    with OAuthStore(db_path, clock=clock) as store:
        created = store.create_client("Client A", ["https://client.example/cb"])
        cid = created.client.client_id

        pending_code = store.create_auth_code(
            client_id=cid,
            redirect_uri="https://client.example/cb",
            code_challenge=challenge,
            ttl_seconds=120,
        )
        access_token, _ = store.issue_token(token_type="access", client_id=cid, ttl_seconds=3600)
        refresh_token, _ = store.issue_token(token_type="refresh", client_id=cid, ttl_seconds=3600)
        kill_token, _ = store.issue_token(token_type="kill", label="global")

        assert store.verify_token(access_token) is not None
        assert store.verify_token(refresh_token) is not None
        assert store.is_redirect_uri_allowed(cid, "https://client.example/cb") is True

        assert store.revoke_client(cid) is True
        assert store.revoke_client(cid) is False  # Already revoked

        assert store.verify_client_credentials(cid, created.client_secret) is None
        assert store.is_redirect_uri_allowed(cid, "https://client.example/cb") is False
        assert store.verify_token(access_token) is None
        assert store.verify_token(refresh_token) is None
        assert (
            store.exchange_auth_code(
                code=pending_code,
                client_id=cid,
                redirect_uri="https://client.example/cb",
                code_verifier=verifier,
                access_ttl_seconds=3600,
                refresh_ttl_seconds=3600,
            )
            is None
        )
        # Global kill token is independent of client revocation.
        kill_record = store.verify_token(kill_token)
        assert kill_record is not None
        assert kill_record.token_type == "kill"


def test_token_type_structural_invariants(tmp_path: Path) -> None:
    with OAuthStore(tmp_path / "oauth.sqlite3") as store:
        created = store.create_client("Client A", ["https://client.example/cb"])
        with pytest.raises(ValueError, match="must be bound to a client_id"):
            store.issue_token(token_type="access", client_id=None, ttl_seconds=60)
        with pytest.raises(ValueError, match="must be bound to a client_id"):
            store.issue_token(token_type="refresh", client_id=None, ttl_seconds=60)
        with pytest.raises(ValueError, match="must not be bound to a client_id"):
            store.issue_token(token_type="kill", client_id=created.client.client_id)
