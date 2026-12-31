"""SQLite persistence layer for static OAuth 2.1 clients, codes, and tokens."""

from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from apex_eyes.crypto import (
    generate_secret,
    hash_client_secret,
    sha256_hex,
    verify_client_secret,
    verify_pkce_s256,
)

SCHEMA_VERSION = 1
PairingStatus = Literal["ok", "invalid", "locked"]
_TOKEN_PREFIX_RE = re.compile(r"^[0-9a-f]{8,64}$")
DEFAULT_REVOKED_TOKEN_RETENTION_SECONDS = 7 * 86400  # Keep revoked audit rows for 7 days
_PRUNE_INTERVAL_SECONDS = 300.0  # Throttle opportunistic pruning to once per 5 minutes


class TokenKind(StrEnum):
    """Canonical token types persisted in the OAuth SQLite store."""

    ACCESS = "access"
    REFRESH = "refresh"
    KILL = "kill"


TokenType = TokenKind | Literal["access", "refresh", "kill"]

_TOKEN_PREFIXES: dict[TokenKind, str] = {
    TokenKind.ACCESS: "ae_at_",
    TokenKind.REFRESH: "ae_rt_",
    TokenKind.KILL: "ae_kill_",
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    rotate_refresh_tokens INTEGER NOT NULL DEFAULT 0 CHECK (rotate_refresh_tokens IN (0, 1)),
    created_at REAL NOT NULL,
    revoked_at REAL
);

CREATE TABLE IF NOT EXISTS client_redirect_uris (
    client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    PRIMARY KEY (client_id, redirect_uri)
);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL
);

CREATE TABLE IF NOT EXISTS pairing_throttle (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL
);

CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL
);

CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    token_type TEXT NOT NULL CHECK (token_type IN ('access', 'refresh', 'kill')),
    client_id TEXT REFERENCES clients(client_id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL,
    revoked_at REAL
);

CREATE INDEX IF NOT EXISTS idx_tokens_client_id ON tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_auth_codes_client_id ON auth_codes(client_id);
INSERT OR IGNORE INTO pairing_throttle (id, failed_attempts, locked_until) VALUES (1, 0, NULL);
"""


def _validate_redirect_uri(uri: str) -> str:
    if not uri or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in uri):
        raise ValueError(f"redirect_uri contains invalid characters: {uri!r}")
    parsed = urlsplit(uri)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"redirect_uri must use http or https: {uri!r}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"redirect_uri must include a host: {uri!r}")
    if "#" in uri or parsed.fragment:
        raise ValueError(f"redirect_uri must not contain a fragment: {uri!r}")
    return uri


@dataclass(frozen=True, slots=True)
class ClientRecord:
    """Registered static OAuth client."""

    client_id: str
    name: str
    secret_hash: str
    rotate_refresh_tokens: bool
    redirect_uris: tuple[str, ...]
    created_at: float
    revoked_at: float | None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


@dataclass(frozen=True, slots=True)
class CreatedClient:
    """Result of registering a new client (plaintext secret returned once)."""

    client: ClientRecord
    client_secret: str


@dataclass(frozen=True, slots=True)
class TokenRecord:
    """Stored hashed token metadata."""

    token_hash: str
    token_type: TokenKind
    client_id: str | None
    label: str
    created_at: float
    expires_at: float | None
    revoked_at: float | None


@dataclass(frozen=True, slots=True)
class IssuedTokenPair:
    """Plaintext access and refresh tokens minted during an auth code or refresh token grant."""

    access_token: str
    refresh_token: str
    access_record: TokenRecord
    refresh_record: TokenRecord


@dataclass(frozen=True, slots=True)
class PairingResult:
    """Outcome of validating and consuming a single-use CLI pairing code."""

    status: PairingStatus
    retry_after_seconds: int = 0


def _ensure_private_parent_dir(parent: Path) -> None:
    """Create parent directory with 0700 permissions when owned by current user and non-sticky."""
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        st = os.lstat(parent)
    except OSError:
        return
    if (
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.geteuid()
        and not (st.st_mode & stat.S_ISVTX)
        and stat.S_IMODE(st.st_mode) != 0o700
    ):
        with contextlib.suppress(OSError):
            os.chmod(parent, 0o700)


def _precreate_private_db_file(db_path: Path) -> None:
    """Pre-create missing DB file with 0600 without following symlinks, tightening existing file."""
    flags = os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(db_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RuntimeError(f"Refusing to open symlinked database path: {db_path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Database path is not a regular file: {db_path}")
        if stat.S_IMODE(st.st_mode) != 0o600:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _enforce_private_sqlite_files(db_path: Path) -> None:
    """Apply 0600 permissions to regular non-symlink DB, -wal, and -shm files."""
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if stat.S_IMODE(st.st_mode) != 0o600:
            with contextlib.suppress(OSError):
                os.chmod(candidate, 0o600)


class OAuthStore:
    """Thread-safe SQLite store for OAuth 2.1 state (zero plaintext secrets stored)."""

    def __init__(self, db_path: Path, *, clock: Callable[[], float] = time.time) -> None:
        self._db_path = Path(db_path)
        self._clock = clock
        self._lock = threading.RLock()
        self._last_prune_at: float | None = None
        self._wal_perms_enforced = False
        if str(self._db_path) != ":memory:":
            _ensure_private_parent_dir(self._db_path.parent)
            _precreate_private_db_file(self._db_path)
        self._conn = sqlite3.connect(
            self._db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_and_migrate()
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                self._conn.close()
            raise

    def _configure_and_migrate(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA synchronous=NORMAL")

            version = self.schema_version()
            if version == 0:
                with self._transaction():
                    for stmt in _SCHEMA_SQL.strip().split(";"):
                        cleaned = stmt.strip()
                        if cleaned:
                            self._conn.execute(cleaned)
                    self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise RuntimeError(
                    f"Unsupported OAuth SQLite schema user_version={version} "
                    f"(expected {SCHEMA_VERSION})"
                )

            if str(self._db_path) != ":memory:":
                _enforce_private_sqlite_files(self._db_path)
                if Path(f"{self._db_path}-wal").exists():
                    self._wal_perms_enforced = True

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    with contextlib.suppress(sqlite3.Error):
                        self._conn.execute("ROLLBACK")
                raise
            if not self._wal_perms_enforced and str(self._db_path) != ":memory:":
                _enforce_private_sqlite_files(self._db_path)
                if Path(f"{self._db_path}-wal").exists():
                    self._wal_perms_enforced = True

    def _should_periodic_prune(self, now: float) -> bool:
        return self._last_prune_at is None or (now - self._last_prune_at) >= _PRUNE_INTERVAL_SECONDS

    def _prune_expired_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        revoked_retention_seconds: int = DEFAULT_REVOKED_TOKEN_RETENTION_SECONDS,
    ) -> int:
        revoked_cutoff = now - revoked_retention_seconds
        cur_pair = conn.execute(
            "DELETE FROM pairing_codes WHERE expires_at <= ?",
            (now,),
        )
        cur_auth = conn.execute(
            "DELETE FROM auth_codes WHERE expires_at <= ?",
            (now,),
        )
        cur_tok = conn.execute(
            """
            DELETE FROM tokens
            WHERE (expires_at IS NOT NULL AND expires_at <= ?)
               OR (revoked_at IS NOT NULL AND revoked_at <= ?)
            """,
            (now, revoked_cutoff),
        )
        return int(cur_pair.rowcount) + int(cur_auth.rowcount) + int(cur_tok.rowcount)

    def prune_expired(
        self,
        *,
        revoked_retention_seconds: int = DEFAULT_REVOKED_TOKEN_RETENTION_SECONDS,
    ) -> int:
        """Delete expired codes/tokens and retention-aged revoked tokens."""
        if revoked_retention_seconds < 0:
            raise ValueError("revoked_retention_seconds must be non-negative")
        now = self._clock()
        with self._transaction() as conn:
            deleted = self._prune_expired_in_tx(
                conn,
                now=now,
                revoked_retention_seconds=revoked_retention_seconds,
            )
        self._last_prune_at = now
        return deleted

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> OAuthStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.execute("PRAGMA user_version").fetchone()
            if row is None:
                raise RuntimeError("Failed to read SQLite PRAGMA user_version")
            return int(row[0])

    def _load_redirect_uris(self, client_id: str) -> tuple[str, ...]:
        rows = self._conn.execute(
            """
            SELECT redirect_uri
            FROM client_redirect_uris
            WHERE client_id = ?
            ORDER BY redirect_uri
            """,
            (client_id,),
        ).fetchall()
        return tuple(str(r["redirect_uri"]) for r in rows)

    def _row_to_client(self, row: sqlite3.Row) -> ClientRecord:
        client_id = str(row["client_id"])
        return ClientRecord(
            client_id=client_id,
            name=str(row["name"]),
            secret_hash=str(row["secret_hash"]),
            rotate_refresh_tokens=bool(row["rotate_refresh_tokens"]),
            redirect_uris=self._load_redirect_uris(client_id),
            created_at=float(row["created_at"]),
            revoked_at=None if row["revoked_at"] is None else float(row["revoked_at"]),
        )

    def create_client(
        self,
        name: str,
        redirect_uris: Sequence[str],
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        rotate_refresh_tokens: bool = False,
    ) -> CreatedClient:
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValueError("client name must not be empty")
        if not redirect_uris:
            raise ValueError("at least one redirect_uri is required")
        validated_uris = tuple(sorted({_validate_redirect_uri(u) for u in redirect_uris}))

        cid = client_id if client_id is not None else generate_secret("ae_cid_", 16)
        if not cid or any(ch.isspace() for ch in cid):
            raise ValueError("client_id must be a non-empty string without whitespace")

        secret = client_secret if client_secret is not None else generate_secret("ae_sec_", 32)
        secret_hash = hash_client_secret(secret)
        now = self._clock()

        with self._transaction() as conn:
            conn.execute(
                """
                INSERT INTO clients (
                    client_id, name, secret_hash, rotate_refresh_tokens, created_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, NULL)
                """,
                (cid, cleaned_name, secret_hash, int(rotate_refresh_tokens), now),
            )
            conn.executemany(
                "INSERT INTO client_redirect_uris (client_id, redirect_uri) VALUES (?, ?)",
                [(cid, uri) for uri in validated_uris],
            )

        record = ClientRecord(
            client_id=cid,
            name=cleaned_name,
            secret_hash=secret_hash,
            rotate_refresh_tokens=rotate_refresh_tokens,
            redirect_uris=validated_uris,
            created_at=now,
            revoked_at=None,
        )
        return CreatedClient(client=record, client_secret=secret)

    def get_client(self, client_id: str) -> ClientRecord | None:
        if not client_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_client(row)

    def list_clients(self, *, include_revoked: bool = False) -> list[ClientRecord]:
        with self._lock:
            if include_revoked:
                rows = self._conn.execute(
                    "SELECT * FROM clients ORDER BY created_at, client_id"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM clients WHERE revoked_at IS NULL ORDER BY created_at, client_id"
                ).fetchall()
            return [self._row_to_client(row) for row in rows]

    def add_redirect_uri(self, client_id: str, redirect_uri: str) -> ClientRecord:
        """Register an additional exact-match redirect_uri for an active client (idempotent)."""
        validated_uri = _validate_redirect_uri(redirect_uri)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Client {client_id!r} not found")
            if row["revoked_at"] is not None:
                raise ValueError(f"Client {client_id!r} is revoked")
            conn.execute(
                """
                INSERT OR IGNORE INTO client_redirect_uris (client_id, redirect_uri)
                VALUES (?, ?)
                """,
                (client_id, validated_uri),
            )
            return self._row_to_client(row)

    def verify_client_credentials(self, client_id: str, client_secret: str) -> ClientRecord | None:
        client = self.get_client(client_id)
        if client is None or not client.is_active:
            return None
        if not verify_client_secret(client_secret, client.secret_hash):
            return None
        return client

    def is_redirect_uri_allowed(self, client_id: str, redirect_uri: str) -> bool:
        if not client_id or not redirect_uri:
            return False
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1
                FROM client_redirect_uris cru
                JOIN clients c ON c.client_id = cru.client_id
                WHERE cru.client_id = ?
                  AND cru.redirect_uri = ?
                  AND c.revoked_at IS NULL
                """,
                (client_id, redirect_uri),
            ).fetchone()
            return row is not None

    def revoke_client(self, client_id: str) -> bool:
        """Revoke a client and cascade revocation to all its active tokens and auth codes."""
        now = self._clock()
        with self._transaction() as conn:
            cur = conn.execute(
                "UPDATE clients SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
                (now, client_id),
            )
            if cur.rowcount == 0:
                return False
            conn.execute(
                "UPDATE tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
                (now, client_id),
            )
            conn.execute(
                "UPDATE auth_codes SET consumed_at = ? WHERE client_id = ? AND consumed_at IS NULL",
                (now, client_id),
            )
            return True

    def create_pairing_code(self, *, ttl_seconds: int = 120) -> str:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        code = generate_secret("ae_pair_", 16)
        code_hash = sha256_hex(code)
        now = self._clock()
        did_prune = False
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            conn.execute(
                """
                INSERT INTO pairing_codes (code_hash, created_at, expires_at, consumed_at)
                VALUES (?, ?, ?, NULL)
                """,
                (code_hash, now, now + ttl_seconds),
            )
        if did_prune:
            self._last_prune_at = now
        return code

    def consume_pairing_code(
        self,
        code: str,
        *,
        max_failures: int = 5,
        lockout_seconds: int = 900,
    ) -> PairingResult:
        """Atomically consume a single-use pairing code with global failure lockout."""
        now = self._clock()
        did_prune = False
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            throttle = conn.execute(
                "SELECT failed_attempts, locked_until FROM pairing_throttle WHERE id = 1"
            ).fetchone()
            if throttle is None:
                raise RuntimeError("Missing pairing_throttle singleton row")
            failed_attempts = int(throttle["failed_attempts"])
            locked_until = (
                None if throttle["locked_until"] is None else float(throttle["locked_until"])
            )

            result: PairingResult | None = None
            if locked_until is not None:
                if locked_until > now:
                    retry_after = max(1, math.ceil(locked_until - now))
                    result = PairingResult(status="locked", retry_after_seconds=retry_after)
                else:
                    failed_attempts = 0
                    locked_until = None
                    conn.execute(
                        "UPDATE pairing_throttle "
                        "SET failed_attempts = 0, locked_until = NULL WHERE id = 1"
                    )

            if result is None and code:
                code_hash = sha256_hex(code)
                cur = conn.execute(
                    """
                    UPDATE pairing_codes
                    SET consumed_at = ?
                    WHERE code_hash = ?
                      AND consumed_at IS NULL
                      AND expires_at > ?
                    """,
                    (now, code_hash, now),
                )
                if cur.rowcount == 1:
                    conn.execute(
                        "UPDATE pairing_throttle "
                        "SET failed_attempts = 0, locked_until = NULL WHERE id = 1"
                    )
                    result = PairingResult(status="ok")

            if result is None:
                failed_attempts += 1
                if failed_attempts >= max_failures:
                    new_locked_until = now + lockout_seconds
                    conn.execute(
                        "UPDATE pairing_throttle "
                        "SET failed_attempts = 0, locked_until = ? WHERE id = 1",
                        (new_locked_until,),
                    )
                    result = PairingResult(status="locked", retry_after_seconds=lockout_seconds)
                else:
                    conn.execute(
                        "UPDATE pairing_throttle SET failed_attempts = ? WHERE id = 1",
                        (failed_attempts,),
                    )
                    result = PairingResult(status="invalid")

        if did_prune:
            self._last_prune_at = now
        return result

    def create_auth_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        ttl_seconds: int = 120,
    ) -> str:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        code = generate_secret("ae_code_", 32)
        code_hash = sha256_hex(code)
        now = self._clock()
        did_prune = False
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            conn.execute(
                """
                INSERT INTO auth_codes (
                    code_hash, client_id, redirect_uri, code_challenge,
                    created_at, expires_at, consumed_at
                ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (code_hash, client_id, redirect_uri, code_challenge, now, now + ttl_seconds),
            )
        if did_prune:
            self._last_prune_at = now
        return code

    def _insert_token(
        self,
        conn: sqlite3.Connection,
        *,
        token_type: TokenType,
        client_id: str | None,
        ttl_seconds: int | None,
        label: str,
        now: float,
    ) -> tuple[str, TokenRecord]:
        kind = TokenKind(token_type)
        if kind in {TokenKind.ACCESS, TokenKind.REFRESH} and client_id is None:
            raise ValueError(f"{kind} tokens must be bound to a client_id")
        if kind is TokenKind.KILL and client_id is not None:
            raise ValueError("kill tokens must not be bound to a client_id")
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive when set")

        plaintext = generate_secret(_TOKEN_PREFIXES[kind], 32)
        token_hash = sha256_hex(plaintext)
        expires_at = None if ttl_seconds is None else now + ttl_seconds
        conn.execute(
            """
            INSERT INTO tokens (
                token_hash, token_type, client_id, label, created_at, expires_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (token_hash, kind.value, client_id, label, now, expires_at),
        )
        record = TokenRecord(
            token_hash=token_hash,
            token_type=kind,
            client_id=client_id,
            label=label,
            created_at=now,
            expires_at=expires_at,
            revoked_at=None,
        )
        return plaintext, record

    def exchange_auth_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        access_ttl_seconds: int,
        refresh_ttl_seconds: int,
    ) -> IssuedTokenPair | None:
        """Atomically validate PKCE/redirect/client, consume auth code, and mint tokens."""
        if not code or not client_id or not redirect_uri or not code_verifier:
            return None
        code_hash = sha256_hex(code)
        now = self._clock()
        did_prune = False
        issued: IssuedTokenPair | None = None
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            row = conn.execute(
                """
                SELECT
                    ac.client_id, ac.redirect_uri, ac.code_challenge,
                    ac.expires_at, ac.consumed_at
                FROM auth_codes ac
                JOIN clients c ON c.client_id = ac.client_id
                WHERE ac.code_hash = ?
                  AND c.revoked_at IS NULL
                """,
                (code_hash,),
            ).fetchone()
            if (
                row is not None
                and row["consumed_at"] is None
                and float(row["expires_at"]) > now
                and str(row["client_id"]) == client_id
                and str(row["redirect_uri"]) == redirect_uri
                and verify_pkce_s256(code_verifier, str(row["code_challenge"]))
            ):
                cur = conn.execute(
                    "UPDATE auth_codes SET consumed_at = ? "
                    "WHERE code_hash = ? AND consumed_at IS NULL",
                    (now, code_hash),
                )
                if cur.rowcount == 1:
                    access_token, access_rec = self._insert_token(
                        conn,
                        token_type=TokenKind.ACCESS,
                        client_id=client_id,
                        ttl_seconds=access_ttl_seconds,
                        label="",
                        now=now,
                    )
                    refresh_token, refresh_rec = self._insert_token(
                        conn,
                        token_type=TokenKind.REFRESH,
                        client_id=client_id,
                        ttl_seconds=refresh_ttl_seconds,
                        label="",
                        now=now,
                    )
                    issued = IssuedTokenPair(
                        access_token=access_token,
                        refresh_token=refresh_token,
                        access_record=access_rec,
                        refresh_record=refresh_rec,
                    )
        if did_prune:
            self._last_prune_at = now
        return issued

    def issue_token(
        self,
        *,
        token_type: TokenType,
        client_id: str | None = None,
        ttl_seconds: int | None = None,
        label: str = "",
    ) -> tuple[str, TokenRecord]:
        now = self._clock()
        did_prune = False
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            result = self._insert_token(
                conn,
                token_type=token_type,
                client_id=client_id,
                ttl_seconds=ttl_seconds,
                label=label,
                now=now,
            )
        if did_prune:
            self._last_prune_at = now
        return result

    def verify_token(self, plaintext: str) -> TokenRecord | None:
        """Validate a bearer token and return its active record (or None)."""
        if not plaintext:
            return None
        token_hash = sha256_hex(plaintext)
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT t.token_hash, t.token_type, t.client_id, t.label,
                       t.created_at, t.expires_at, t.revoked_at,
                       c.client_id AS owner_client_id, c.revoked_at AS owner_revoked_at
                FROM tokens t
                LEFT JOIN clients c ON c.client_id = t.client_id
                WHERE t.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["revoked_at"] is not None:
                return None
            expires_at = None if row["expires_at"] is None else float(row["expires_at"])
            if expires_at is not None and expires_at <= now:
                return None
            try:
                token_kind = TokenKind(str(row["token_type"]))
            except ValueError:
                return None
            if token_kind in {TokenKind.ACCESS, TokenKind.REFRESH} and (
                row["owner_client_id"] is None or row["owner_revoked_at"] is not None
            ):
                return None
            return TokenRecord(
                token_hash=str(row["token_hash"]),
                token_type=token_kind,
                client_id=None if row["client_id"] is None else str(row["client_id"]),
                label=str(row["label"]),
                created_at=float(row["created_at"]),
                expires_at=expires_at,
                revoked_at=None,
            )

    def revoke_token(self, plaintext: str) -> bool:
        if not plaintext:
            return False
        return self.revoke_token_by_hash(sha256_hex(plaintext))

    def revoke_token_by_hash(self, token_hash: str) -> bool:
        now = self._clock()
        with self._transaction() as conn:
            cur = conn.execute(
                "UPDATE tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, token_hash),
            )
            return cur.rowcount == 1

    def list_tokens(
        self,
        *,
        token_type: TokenType | None = None,
        include_revoked: bool = False,
    ) -> list[TokenRecord]:
        """List stored token metadata ordered by creation time and hash (never plaintext)."""
        kind = TokenKind(token_type) if token_type is not None else None
        with self._lock:
            if kind is not None and include_revoked:
                rows = self._conn.execute(
                    """
                    SELECT token_hash, token_type, client_id, label,
                           created_at, expires_at, revoked_at
                    FROM tokens
                    WHERE token_type = ?
                    ORDER BY created_at, token_hash
                    """,
                    (kind.value,),
                ).fetchall()
            elif kind is not None:
                rows = self._conn.execute(
                    """
                    SELECT token_hash, token_type, client_id, label,
                           created_at, expires_at, revoked_at
                    FROM tokens
                    WHERE token_type = ? AND revoked_at IS NULL
                    ORDER BY created_at, token_hash
                    """,
                    (kind.value,),
                ).fetchall()
            elif include_revoked:
                rows = self._conn.execute(
                    """
                    SELECT token_hash, token_type, client_id, label,
                           created_at, expires_at, revoked_at
                    FROM tokens
                    ORDER BY created_at, token_hash
                    """
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT token_hash, token_type, client_id, label,
                           created_at, expires_at, revoked_at
                    FROM tokens
                    WHERE revoked_at IS NULL
                    ORDER BY created_at, token_hash
                    """
                ).fetchall()

            return [
                TokenRecord(
                    token_hash=str(row["token_hash"]),
                    token_type=TokenKind(str(row["token_type"])),
                    client_id=None if row["client_id"] is None else str(row["client_id"]),
                    label=str(row["label"]),
                    created_at=float(row["created_at"]),
                    expires_at=None if row["expires_at"] is None else float(row["expires_at"]),
                    revoked_at=None if row["revoked_at"] is None else float(row["revoked_at"]),
                )
                for row in rows
            ]

    def revoke_token_by_prefix(
        self,
        prefix: str,
        *,
        token_type: TokenType | None = None,
    ) -> str:
        """Revoke a single active token matching an >=8 lowercase hex hash prefix."""
        if not _TOKEN_PREFIX_RE.fullmatch(prefix):
            raise ValueError("Token hash prefix must be 8 to 64 lowercase hexadecimal characters")
        kind = TokenKind(token_type) if token_type is not None else None
        now = self._clock()
        like_pattern = f"{prefix}%"

        with self._transaction() as conn:
            if kind is not None:
                rows = conn.execute(
                    """
                    SELECT token_hash
                    FROM tokens
                    WHERE revoked_at IS NULL
                      AND token_type = ?
                      AND token_hash LIKE ?
                    ORDER BY token_hash
                    """,
                    (kind.value, like_pattern),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT token_hash
                    FROM tokens
                    WHERE revoked_at IS NULL
                      AND token_hash LIKE ?
                    ORDER BY token_hash
                    """,
                    (like_pattern,),
                ).fetchall()

            if not rows:
                raise ValueError(f"No active token matches hash prefix {prefix!r}")
            if len(rows) > 1:
                raise ValueError(
                    f"Hash prefix {prefix!r} is ambiguous ({len(rows)} active matches); "
                    "provide a longer prefix"
                )
            full_hash = str(rows[0]["token_hash"])
            conn.execute(
                "UPDATE tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, full_hash),
            )
            return full_hash

    def revoke_all_tokens(self, *, token_type: TokenType) -> int:
        """Revoke all active tokens of a given TokenKind and return the count revoked."""
        kind = TokenKind(token_type)
        now = self._clock()
        with self._transaction() as conn:
            cur = conn.execute(
                """
                UPDATE tokens
                SET revoked_at = ?
                WHERE token_type = ? AND revoked_at IS NULL
                """,
                (now, kind.value),
            )
            return int(cur.rowcount)

    def refresh_grant(
        self,
        *,
        refresh_token: str,
        client_id: str,
        access_ttl_seconds: int,
        refresh_ttl_seconds: int,
        rotate: bool | None = None,
    ) -> IssuedTokenPair | None:
        """Atomically verify refresh token, optionally rotate it, and mint a new access token."""
        if not refresh_token or not client_id:
            return None
        token_hash = sha256_hex(refresh_token)
        now = self._clock()
        did_prune = False
        issued: IssuedTokenPair | None = None
        with self._transaction() as conn:
            if self._should_periodic_prune(now):
                self._prune_expired_in_tx(conn, now=now)
                did_prune = True
            row = conn.execute(
                """
                SELECT t.token_hash, t.label, t.created_at, t.expires_at,
                       c.rotate_refresh_tokens
                FROM tokens t
                JOIN clients c ON c.client_id = t.client_id
                WHERE t.token_hash = ?
                  AND t.token_type = 'refresh'
                  AND t.client_id = ?
                  AND t.revoked_at IS NULL
                  AND c.revoked_at IS NULL
                """,
                (token_hash, client_id),
            ).fetchone()
            if row is not None and (row["expires_at"] is None or float(row["expires_at"]) > now):
                should_rotate = bool(row["rotate_refresh_tokens"]) if rotate is None else rotate
                if should_rotate:
                    cur = conn.execute(
                        "UPDATE tokens SET revoked_at = ? "
                        "WHERE token_hash = ? AND revoked_at IS NULL",
                        (now, token_hash),
                    )
                    if cur.rowcount == 1:
                        new_refresh_token, new_refresh_rec = self._insert_token(
                            conn,
                            token_type=TokenKind.REFRESH,
                            client_id=client_id,
                            ttl_seconds=refresh_ttl_seconds,
                            label="",
                            now=now,
                        )
                        access_token, access_rec = self._insert_token(
                            conn,
                            token_type=TokenKind.ACCESS,
                            client_id=client_id,
                            ttl_seconds=access_ttl_seconds,
                            label="",
                            now=now,
                        )
                        issued = IssuedTokenPair(
                            access_token=access_token,
                            refresh_token=new_refresh_token,
                            access_record=access_rec,
                            refresh_record=new_refresh_rec,
                        )
                else:
                    access_token, access_rec = self._insert_token(
                        conn,
                        token_type=TokenKind.ACCESS,
                        client_id=client_id,
                        ttl_seconds=access_ttl_seconds,
                        label="",
                        now=now,
                    )
                    existing_refresh_rec = TokenRecord(
                        token_hash=str(row["token_hash"]),
                        token_type=TokenKind.REFRESH,
                        client_id=client_id,
                        label=str(row["label"]),
                        created_at=float(row["created_at"]),
                        expires_at=(
                            None if row["expires_at"] is None else float(row["expires_at"])
                        ),
                        revoked_at=None,
                    )
                    issued = IssuedTokenPair(
                        access_token=access_token,
                        refresh_token=refresh_token,
                        access_record=access_rec,
                        refresh_record=existing_refresh_rec,
                    )
        if did_prune:
            self._last_prune_at = now
        return issued
