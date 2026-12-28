"""Runtime configuration for apex-eyes."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})

# Justified DoS/memory caps (see SPEC.md §5).
DEFAULT_MAX_BODY_BYTES = 65_536  # 64 KiB cap on incoming HTTP payloads
DEFAULT_MAX_CONCURRENT_REQUESTS = 32  # Bounded in-flight concurrency guard
DEFAULT_BODY_READ_TIMEOUT_SECONDS = 5.0  # Bound slow-POST body reads against slot exhaustion
DEFAULT_MAX_CONCURRENT_SHUTDOWN_REQUESTS = 4  # Isolated concurrency cap for POST /shutdown
DEFAULT_MAX_CONCURRENT_SUBPROCESSES = 4  # Shared cap on concurrent git/rg subprocesses

_ORIGIN_FORBIDDEN_CHARS: frozenset[str] = frozenset({"?", "#", "@", "\\", '"', "'", "<", ">"})
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def validate_public_origin(origin: str) -> str:
    """Validate an authoritative http/https origin with no trailing slash, credentials, or path."""
    if not origin or origin.endswith("/"):
        raise ValueError("public_origin must be a valid origin without a trailing slash")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in origin):
        raise ValueError("public_origin must not contain whitespace or control characters")
    if not origin.isascii():
        raise ValueError("public_origin must contain ASCII characters only")
    if any(ch in _ORIGIN_FORBIDDEN_CHARS for ch in origin):
        raise ValueError("public_origin contains forbidden characters")
    if not (origin.startswith("http://") or origin.startswith("https://")):
        raise ValueError("public_origin scheme must be lowercase 'http://' or 'https://'")

    parsed = urlsplit(origin)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("public_origin scheme must be 'http' or 'https'")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("public_origin must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("public_origin must not include credentials")
    if parsed.path or parsed.query or parsed.fragment:
        raise ValueError("public_origin must not include a path, query, or fragment")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("public_origin port must be an integer between 1 and 65535") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("public_origin port must be between 1 and 65535")

    hostname = parsed.hostname
    if "%" in hostname:
        raise ValueError("public_origin host must not include an IPv6 zone identifier")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        if len(hostname) > 253 or hostname.startswith(".") or hostname.endswith("."):
            raise ValueError(
                "public_origin host must be a valid DNS hostname or IP address"
            ) from None
        labels = hostname.split(".")
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
            raise ValueError("public_origin host contains an invalid DNS label") from None
        if labels[-1].isdigit():
            raise ValueError(
                "public_origin host must be a valid DNS hostname or IP address"
            ) from None
        expected_host = hostname
    else:
        expected_host = f"[{hostname}]" if isinstance(ip, ipaddress.IPv6Address) else hostname

    expected_netloc = f"{expected_host}:{port}" if port is not None else expected_host
    if parsed.netloc.lower() != expected_netloc:
        raise ValueError("public_origin host/port must be in canonical form")

    return origin


def _derive_allowed_hosts(public_origin: str, port: int) -> frozenset[str]:
    parsed = urlsplit(public_origin)
    hosts: set[str] = {
        "127.0.0.1",
        f"127.0.0.1:{port}",
        "localhost",
        f"localhost:{port}",
        "[::1]",
        f"[::1]:{port}",
    }
    if parsed.netloc:
        hosts.add(parsed.netloc.lower())
    if parsed.hostname:
        hostname = parsed.hostname.lower()
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        hosts.add(hostname)
        default_port = 443 if parsed.scheme == "https" else 80
        hosts.add(f"{hostname}:{parsed.port or default_port}")
    return frozenset(hosts)


def _parse_int_env(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be an integer") from exc


def _parse_float_env(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a finite number") from exc
    if not math.isfinite(parsed):
        raise ValueError(f"{key} must be a finite number")
    return parsed


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated immutable configuration for the apex-eyes daemon."""

    host: str = "127.0.0.1"
    port: int = 8788
    db_path: Path = Path("/var/lib/apex-eyes/oauth.sqlite3")
    public_origin: str = "http://127.0.0.1:8788"
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS
    body_read_timeout_seconds: float = DEFAULT_BODY_READ_TIMEOUT_SECONDS
    max_concurrent_shutdown_requests: int = DEFAULT_MAX_CONCURRENT_SHUTDOWN_REQUESTS
    max_concurrent_subprocesses: int = DEFAULT_MAX_CONCURRENT_SUBPROCESSES
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 60 * 86400
    pairing_code_ttl_seconds: int = 120
    auth_code_ttl_seconds: int = 120
    auth_code_idempotency_seconds: float = 5.0
    pairing_max_failures: int = 5
    pairing_lockout_seconds: int = 900
    workspace_root: Path = Path("/workspace")
    workspace_git_root: Path = Path("/workspace-git")
    rg_bin: str = "/usr/bin/rg"
    git_bin: str = "/usr/bin/git"
    csrf_secret: bytes = field(
        default_factory=lambda: secrets.token_bytes(32),
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if self.host not in LOOPBACK_HOSTS:
            raise ValueError(
                f"host must be a loopback address ({sorted(LOOPBACK_HOSTS)}), got {self.host!r}"
            )
        if not (1 <= self.port <= 65535):
            raise ValueError(f"port must be between 1 and 65535, got {self.port}")
        validate_public_origin(self.public_origin)

        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        if self.max_concurrent_requests <= 0:
            raise ValueError("max_concurrent_requests must be positive")
        if self.max_concurrent_shutdown_requests <= 0:
            raise ValueError("max_concurrent_shutdown_requests must be positive")
        if self.max_concurrent_subprocesses <= 0:
            raise ValueError("max_concurrent_subprocesses must be positive")
        for float_attr in ("body_read_timeout_seconds", "auth_code_idempotency_seconds"):
            val = getattr(self, float_attr)
            if not math.isfinite(val) or val <= 0:
                raise ValueError(f"{float_attr} must be a finite positive number")
        for attr in (
            "access_token_ttl_seconds",
            "refresh_token_ttl_seconds",
            "pairing_code_ttl_seconds",
            "auth_code_ttl_seconds",
            "pairing_max_failures",
            "pairing_lockout_seconds",
        ):
            if getattr(self, attr) <= 0:
                raise ValueError(f"{attr} must be positive")
        if len(self.csrf_secret) < 16:
            raise ValueError("csrf_secret must be at least 16 bytes")
        if not self.rg_bin.strip():
            raise ValueError("rg_bin must be a non-empty path")
        if not self.git_bin.strip():
            raise ValueError("git_bin must be a non-empty path")
        if not str(self.workspace_root).strip():
            raise ValueError("workspace_root must be non-empty")
        if not str(self.workspace_git_root).strip():
            raise ValueError("workspace_git_root must be non-empty")

        if not self.allowed_hosts:
            derived = _derive_allowed_hosts(self.public_origin, self.port)
            object.__setattr__(self, "allowed_hosts", derived)
        else:
            normalized = frozenset(h.strip().lower() for h in self.allowed_hosts if h.strip())
            if not normalized:
                raise ValueError("allowed_hosts cannot be empty")
            if any("*" in h for h in normalized):
                raise ValueError("allowed_hosts must not contain wildcards")
            object.__setattr__(self, "allowed_hosts", normalized)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Build validated Settings from environment variables."""
        source = os.environ if env is None else env
        host = source.get("APEX_EYES_HOST", "127.0.0.1").strip()
        port = _parse_int_env(source, "APEX_EYES_PORT", 8788)
        db_path = Path(source.get("APEX_EYES_DB_PATH", "/var/lib/apex-eyes/oauth.sqlite3"))

        host_for_url = f"[{host}]" if ":" in host else host
        default_origin = f"http://{host_for_url}:{port}"
        public_origin = source.get("APEX_EYES_PUBLIC_ORIGIN", default_origin).strip()

        raw_hosts = source.get("APEX_EYES_ALLOWED_HOSTS", "").strip()
        allowed_hosts: frozenset[str] = (
            frozenset(h.strip().lower() for h in raw_hosts.split(",") if h.strip())
            if raw_hosts
            else frozenset()
        )

        return cls(
            host=host,
            port=port,
            db_path=db_path,
            public_origin=public_origin,
            allowed_hosts=allowed_hosts,
            max_body_bytes=_parse_int_env(
                source, "APEX_EYES_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES
            ),
            max_concurrent_requests=_parse_int_env(
                source, "APEX_EYES_MAX_CONCURRENT_REQUESTS", DEFAULT_MAX_CONCURRENT_REQUESTS
            ),
            body_read_timeout_seconds=_parse_float_env(
                source,
                "APEX_EYES_BODY_READ_TIMEOUT_SECONDS",
                DEFAULT_BODY_READ_TIMEOUT_SECONDS,
            ),
            max_concurrent_shutdown_requests=_parse_int_env(
                source,
                "APEX_EYES_MAX_CONCURRENT_SHUTDOWN_REQUESTS",
                DEFAULT_MAX_CONCURRENT_SHUTDOWN_REQUESTS,
            ),
            max_concurrent_subprocesses=_parse_int_env(
                source,
                "APEX_EYES_MAX_CONCURRENT_SUBPROCESSES",
                DEFAULT_MAX_CONCURRENT_SUBPROCESSES,
            ),
            workspace_root=Path(source.get("APEX_EYES_WORKSPACE_ROOT", "/workspace")),
            workspace_git_root=Path(source.get("APEX_EYES_WORKSPACE_GIT_ROOT", "/workspace-git")),
            rg_bin=source.get("APEX_EYES_RG_BIN", "/usr/bin/rg").strip(),
            git_bin=source.get("APEX_EYES_GIT_BIN", "/usr/bin/git").strip(),
        )
