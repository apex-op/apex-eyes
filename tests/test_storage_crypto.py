"""Unit tests for cryptographic primitives and SQLite OAuth storage."""

from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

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
from apex_eyes.storage import SCHEMA_VERSION, OAuthStore, TokenKind, _validate_redirect_uri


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


def test_sqlite_permissions_hardening_and_symlink_rejection(tmp_path: Path) -> None:
    parent = tmp_path / "private_state"
    parent.mkdir(mode=0o755)
    os.chmod(parent, 0o755)  # noqa: S103 - intentionally permissive before OAuthStore tightens it
    db_path = parent / "oauth.sqlite3"
    db_path.write_bytes(b"")
    os.chmod(db_path, 0o644)

    with OAuthStore(db_path) as store:
        store.create_pairing_code(ttl_seconds=60)
        assert stat.S_IMODE(parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        wal_path = Path(f"{db_path}-wal")
        shm_path = Path(f"{db_path}-shm")
        assert wal_path.exists()
        assert stat.S_IMODE(wal_path.stat().st_mode) == 0o600
        if shm_path.exists():
            assert stat.S_IMODE(shm_path.stat().st_mode) == 0o600

    # Symlinked DB path must be rejected before sqlite3.connect.
    real_target = tmp_path / "target.sqlite3"
    real_target.write_bytes(b"")
    symlink_db = tmp_path / "link.sqlite3"
    symlink_db.symlink_to(real_target)
    with pytest.raises(RuntimeError, match="symlinked database path"):
        OAuthStore(symlink_db)


def test_sqlite_pragma_order_and_failed_init_closes_connection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executed_sql: list[str] = []
    closed_flags: list[bool] = []
    real_connect = sqlite3.connect

    class RecordingConnection(sqlite3.Connection):
        def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
            executed_sql.append(sql.strip())
            return super().execute(sql, parameters)

        def close(self) -> None:
            closed_flags.append(True)
            super().close()

    def patched_connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        kwargs["factory"] = RecordingConnection
        conn: sqlite3.Connection = real_connect(*args, **kwargs)
        return conn

    monkeypatch.setattr(sqlite3, "connect", patched_connect)

    # 1. Verify busy_timeout=5000 precedes journal_mode=WAL.
    ok_db = tmp_path / "ordered.sqlite3"
    with OAuthStore(ok_db):
        pass
    busy_idx = executed_sql.index("PRAGMA busy_timeout=5000")
    wal_idx = executed_sql.index("PRAGMA journal_mode=WAL")
    assert busy_idx < wal_idx

    # 2. Verify failed init (schema mismatch) closes the SQLite connection (no FD leak).
    bad_db = tmp_path / "bad_version.sqlite3"
    setup_conn = real_connect(bad_db)
    try:
        setup_conn.execute("PRAGMA user_version = 99")
        setup_conn.commit()
    finally:
        setup_conn.close()

    closed_flags.clear()
    with pytest.raises(RuntimeError, match="Unsupported OAuth SQLite schema"):
        OAuthStore(bad_db)
    assert closed_flags == [True]


def test_transaction_handles_commit_failure_and_already_rolled_back_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "tx.sqlite3"

    # 1. Already-rolled-back transaction must not mask the original exception.
    with (
        OAuthStore(db_path) as store,
        pytest.raises(ValueError, match="original failure"),
        store._transaction() as conn,
    ):
        conn.execute("ROLLBACK")
        assert conn.in_transaction is False
        raise ValueError("original failure")

    # 2. COMMIT failure inside _transaction triggers guarded ROLLBACK without masking error.
    real_connect = sqlite3.connect
    events: list[str] = []

    class FailingCommitConnection(sqlite3.Connection):
        fail_commit: bool = False
        fail_rollback: bool = False

        def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:
            normalized = sql.strip().upper()
            if normalized == "COMMIT" and self.fail_commit:
                events.append("commit_failed")
                raise sqlite3.OperationalError("simulated commit failure")
            if normalized == "ROLLBACK" and self.fail_rollback:
                events.append("rollback_failed")
                raise sqlite3.OperationalError("simulated rollback failure")
            if normalized == "ROLLBACK":
                events.append("rollback_ok")
            return super().execute(sql, parameters)

    def patched_connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        kwargs["factory"] = FailingCommitConnection
        conn: sqlite3.Connection = real_connect(*args, **kwargs)
        return conn

    monkeypatch.setattr(sqlite3, "connect", patched_connect)

    with OAuthStore(tmp_path / "tx_commit_fail.sqlite3") as store:
        conn = store._conn
        assert isinstance(conn, FailingCommitConnection)
        conn.fail_commit = True
        with (
            pytest.raises(sqlite3.OperationalError, match="simulated commit failure"),
            store._transaction() as tx_conn,
        ):
            tx_conn.execute(
                "INSERT INTO pairing_codes (code_hash, created_at, expires_at, consumed_at) "
                "VALUES ('deadbeef', 1.0, 2.0, NULL)"
            )
        assert events == ["commit_failed", "rollback_ok"]
        assert conn.in_transaction is False

        # Secondary ROLLBACK error must still preserve the original COMMIT error.
        events.clear()
        conn.fail_rollback = True
        with (
            pytest.raises(sqlite3.OperationalError, match="simulated commit failure"),
            store._transaction() as tx_conn,
        ):
            tx_conn.execute(
                "INSERT INTO pairing_codes (code_hash, created_at, expires_at, consumed_at) "
                "VALUES ('cafebabe', 1.0, 2.0, NULL)"
            )
        assert events == ["commit_failed", "rollback_failed"]
        conn.fail_commit = False
        conn.fail_rollback = False
        if conn.in_transaction:
            conn.execute("ROLLBACK")


def test_prune_expired_and_periodic_throttled_pruning(tmp_path: Path) -> None:
    db_path = tmp_path / "prune.sqlite3"
    clock = FakeClock(1_700_000_000.0)
    _, challenge = _pkce_pair()

    with OAuthStore(db_path, clock=clock) as store:
        created = store.create_client("Prune Client", ["https://client.example/cb"])
        cid = created.client.client_id

        # Seed rows at t=0.
        exp_pair = store.create_pairing_code(ttl_seconds=60)
        active_pair = store.create_pairing_code(ttl_seconds=5000)
        exp_auth = store.create_auth_code(
            client_id=cid,
            redirect_uri="https://client.example/cb",
            code_challenge=challenge,
            ttl_seconds=60,
        )
        active_auth = store.create_auth_code(
            client_id=cid,
            redirect_uri="https://client.example/cb",
            code_challenge=challenge,
            ttl_seconds=5000,
        )
        exp_access, _ = store.issue_token(token_type="access", client_id=cid, ttl_seconds=60)
        active_access, _ = store.issue_token(token_type="access", client_id=cid, ttl_seconds=5000)
        active_kill, _ = store.issue_token(token_type="kill", label="active-kill")
        old_revoked_kill, old_revoked_rec = store.issue_token(token_type="kill", label="old-rev")
        assert store.revoke_token(old_revoked_kill) is True

        # Advance 4000s: old_revoked_kill is older than 3600s retention; freshly revoked is not.
        clock.advance(4000.0)
        fresh_revoked_kill, fresh_revoked_rec = store.issue_token(
            token_type="kill", label="fresh-rev"
        )
        assert store.revoke_token(fresh_revoked_kill) is True

        # Explicit prune with 3600s retention removes old_revoked_kill + expired rows,
        # preserving active rows and freshly revoked kill token.
        store.prune_expired(revoked_retention_seconds=3600)

        remaining_pairs = {
            r["code_hash"]
            for r in store._conn.execute("SELECT code_hash FROM pairing_codes").fetchall()
        }
        remaining_auths = {
            r["code_hash"]
            for r in store._conn.execute("SELECT code_hash FROM auth_codes").fetchall()
        }
        remaining_tokens = {
            r["token_hash"] for r in store._conn.execute("SELECT token_hash FROM tokens").fetchall()
        }

        assert sha256_hex(exp_pair) not in remaining_pairs
        assert sha256_hex(active_pair) in remaining_pairs
        assert sha256_hex(exp_auth) not in remaining_auths
        assert sha256_hex(active_auth) in remaining_auths
        assert sha256_hex(exp_access) not in remaining_tokens
        assert sha256_hex(active_access) in remaining_tokens
        assert sha256_hex(active_kill) in remaining_tokens
        assert old_revoked_rec.token_hash not in remaining_tokens
        assert fresh_revoked_rec.token_hash in remaining_tokens

        # Periodic throttled pruning (300s interval): create short-lived code, advance 120s (<300s).
        short_pair = store.create_pairing_code(ttl_seconds=60)
        clock.advance(120.0)
        store.create_pairing_code(ttl_seconds=600)
        pairs_before = {
            r["code_hash"]
            for r in store._conn.execute("SELECT code_hash FROM pairing_codes").fetchall()
        }
        assert sha256_hex(short_pair) in pairs_before  # Throttled; not yet pruned

        # Advance another 200s (total 320s >= 300s): next write triggers periodic prune.
        clock.advance(200.0)
        store.create_pairing_code(ttl_seconds=600)
        pairs_after = {
            r["code_hash"]
            for r in store._conn.execute("SELECT code_hash FROM pairing_codes").fetchall()
        }
        assert sha256_hex(short_pair) not in pairs_after


def test_refresh_grant_non_rotating_rotating_and_rollback_atomicity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "refresh_grant.sqlite3"
    clock = FakeClock(1_700_000_000.0)

    with OAuthStore(db_path, clock=clock) as store:
        static_c = store.create_client(
            "Static", ["https://client.example/cb"], rotate_refresh_tokens=False
        )
        rot_c = store.create_client(
            "Rotating", ["https://client.example/cb"], rotate_refresh_tokens=True
        )

        # 1. Non-rotating refresh keeps refresh token and mints active access token.
        static_rt, static_rt_rec = store.issue_token(
            token_type="refresh", client_id=static_c.client.client_id, ttl_seconds=3600
        )
        issued_static = store.refresh_grant(
            refresh_token=static_rt,
            client_id=static_c.client.client_id,
            access_ttl_seconds=600,
            refresh_ttl_seconds=3600,
        )
        assert issued_static is not None
        assert issued_static.refresh_token == static_rt
        assert issued_static.refresh_record.token_hash == static_rt_rec.token_hash
        assert store.verify_token(issued_static.access_token) is not None
        assert store.verify_token(static_rt) is not None

        # Wrong client, wrong token type, unknown, expired, revoked all return None.
        access_tok = issued_static.access_token
        kill_tok, _ = store.issue_token(token_type="kill", label="k")
        assert (
            store.refresh_grant(
                refresh_token=static_rt,
                client_id=rot_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )
        assert (
            store.refresh_grant(
                refresh_token=access_tok,
                client_id=static_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )
        assert (
            store.refresh_grant(
                refresh_token=kill_tok,
                client_id=static_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )
        assert (
            store.refresh_grant(
                refresh_token="",
                client_id=static_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )

        # Explicit rotate=True override rotates a non-rotating client's refresh token.
        override_rot = store.refresh_grant(
            refresh_token=static_rt,
            client_id=static_c.client.client_id,
            access_ttl_seconds=600,
            refresh_ttl_seconds=3600,
            rotate=True,
        )
        assert override_rot is not None
        assert override_rot.refresh_token != static_rt
        assert store.verify_token(static_rt) is None
        assert store.verify_token(override_rot.refresh_token) is not None

        # 2. Rotating client atomically revokes old refresh token and mints replacement + access.
        rot_rt, _ = store.issue_token(
            token_type="refresh", client_id=rot_c.client.client_id, ttl_seconds=3600
        )
        rot_issued = store.refresh_grant(
            refresh_token=rot_rt,
            client_id=rot_c.client.client_id,
            access_ttl_seconds=600,
            refresh_ttl_seconds=3600,
        )
        assert rot_issued is not None
        assert rot_issued.refresh_token != rot_rt
        assert store.verify_token(rot_rt) is None
        assert store.verify_token(rot_issued.refresh_token) is not None
        assert store.verify_token(rot_issued.access_token) is not None

        # Replaying old refresh token returns None.
        assert (
            store.refresh_grant(
                refresh_token=rot_rt,
                client_id=rot_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )

        # 3. Rollback atomicity: failure inserting access token rolls back refresh revocation.
        active_rt = rot_issued.refresh_token
        tokens_before = store.list_tokens(include_revoked=True)
        real_insert = store._insert_token

        def _fail_on_access(
            conn: sqlite3.Connection,
            *,
            token_type: Any,
            client_id: str | None,
            ttl_seconds: int | None,
            label: str,
            now: float,
        ) -> Any:
            if TokenKind(token_type) is TokenKind.ACCESS:
                raise sqlite3.OperationalError("simulated access insert failure")
            return real_insert(
                conn,
                token_type=token_type,
                client_id=client_id,
                ttl_seconds=ttl_seconds,
                label=label,
                now=now,
            )

        monkeypatch.setattr(store, "_insert_token", _fail_on_access)
        with pytest.raises(sqlite3.OperationalError, match="simulated access insert failure"):
            store.refresh_grant(
                refresh_token=active_rt,
                client_id=rot_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
        monkeypatch.setattr(store, "_insert_token", real_insert)

        # Original refresh token remains active and zero orphaned rows were committed.
        assert store.verify_token(active_rt) is not None
        assert store.list_tokens(include_revoked=True) == tokens_before

        # 4. Expired refresh token returns None.
        clock.advance(3601.0)
        assert (
            store.refresh_grant(
                refresh_token=active_rt,
                client_id=rot_c.client.client_id,
                access_ttl_seconds=600,
                refresh_ttl_seconds=3600,
            )
            is None
        )


def test_validate_redirect_uri_rejects_bare_hash_fragment_and_del(tmp_path: Path) -> None:
    valid_uri = "https://client.example/oauth/callback?mode=mcp"
    assert _validate_redirect_uri(valid_uri) == valid_uri

    for bad_fragment in (
        "https://client.example/cb#",
        "https://client.example/cb#frag",
        "https://client.example/cb?x=1#",
    ):
        with pytest.raises(ValueError, match="fragment"):
            _validate_redirect_uri(bad_fragment)

    for bad_ctrl in (
        "https://client.example/cb\x7f",
        "https://client.example/cb\x00",
        "https://client.example/cb\n",
    ):
        with pytest.raises(ValueError, match="invalid characters"):
            _validate_redirect_uri(bad_ctrl)

    with OAuthStore(tmp_path / "redirect.sqlite3") as store:
        with pytest.raises(ValueError, match="fragment"):
            store.create_client("Bad Frag", ["https://client.example/cb#"])
        with pytest.raises(ValueError, match="invalid characters"):
            store.create_client("Bad Del", ["https://client.example/cb\x7f"])
