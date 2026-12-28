"""Cryptographic primitives for OAuth 2.1 secrets, tokens, PKCE, and CSRF."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_SALT_BYTES = 16
SCRYPT_MAXMEM = 64 * 1024 * 1024  # 64 MiB safety ceiling for scrypt verification

_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PKCE_S256_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def hash_client_secret(secret: str) -> str:
    """Hash a client secret using stdlib scrypt with a 16-byte random salt."""
    if not secret:
        raise ValueError("client secret must not be empty")
    salt = secrets.token_bytes(SCRYPT_SALT_BYTES)
    derived = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_client_secret(secret: str, encoded: str) -> bool:
    """Verify a plaintext client secret against a scrypt-encoded hash in constant time."""
    if not secret or not encoded:
        return False
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False

    if n < 2 or (n & (n - 1)) != 0 or n > 2**18 or not (1 <= r <= 32) or not (1 <= p <= 16):
        return False
    if len(salt) < 8 or len(expected) < 16:
        return False

    try:
        derived = hashlib.scrypt(
            secret.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(derived, expected)


def sha256_hex(value: str) -> str:
    """Return the lowercase SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_secret(prefix: str = "", nbytes: int = 32) -> str:
    """Generate a high-entropy URL-safe secret string with an optional prefix."""
    if nbytes < 16:
        raise ValueError("nbytes must be at least 16")
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


def is_valid_pkce_challenge(challenge: str) -> bool:
    """Return True if challenge matches an unpadded base64url SHA-256 digest."""
    return bool(_PKCE_S256_CHALLENGE_RE.fullmatch(challenge))


def verify_pkce_s256(verifier: str, challenge: str) -> bool:
    """Verify an RFC 7636 PKCE S256 verifier against its challenge in constant time."""
    if not _PKCE_VERIFIER_RE.fullmatch(verifier):
        return False
    if not is_valid_pkce_challenge(challenge):
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, challenge)


def _csrf_message(
    *,
    nonce: str,
    expires_at: int,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
) -> bytes:
    parts = (nonce, str(expires_at), client_id, redirect_uri, state, code_challenge)
    return "\x00".join(parts).encode("utf-8")


def create_csrf_token(
    *,
    secret: bytes,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    expires_at: int,
) -> str:
    """Mint an ephemeral HMAC-SHA256 CSRF token bound to the authorization request."""
    nonce = secrets.token_urlsafe(16)
    msg = _csrf_message(
        nonce=nonce,
        expires_at=expires_at,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
    )
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"{nonce}.{expires_at}.{sig}"


def verify_csrf_token(
    token: str,
    *,
    secret: bytes,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    now: float,
) -> bool:
    """Verify a CSRF token signature, binding, and expiry in constant time."""
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    nonce, exp_str, provided_sig = parts
    if not nonce or not provided_sig:
        return False
    try:
        expires_at = int(exp_str)
    except ValueError:
        return False
    if expires_at < now:
        return False
    msg = _csrf_message(
        nonce=nonce,
        expires_at=expires_at,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
    )
    expected_sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)
