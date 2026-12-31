"""Defense-in-depth path normalization, secret blocking, O_NOFOLLOW opens, and redaction."""

from __future__ import annotations

import errno
import os
import re
import stat
from pathlib import Path, PurePosixPath

# Binary detection probe size (SPEC.md §5: first 8 KiB NUL-byte check).
BINARY_PROBE_BYTES = 8_192

# Authoritative path blocklist definitions shared across all 5 read-only tools.
BLOCKED_DIR_NAMES: frozenset[str] = frozenset({".git", ".ssh", ".aws", ".gnupg", ".kube"})

BLOCKED_KEY_CERT_EXTENSIONS: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p8",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ppk",
    ".ovpn",
    ".gpg",
    ".pgp",
    ".crt",
    ".cer",
    ".der",
    ".priv",
    ".private",
)

BLOCKED_KEY_EXACT_NAMES: frozenset[str] = frozenset(
    {"authorized_keys", "known_hosts", "master.key"}
)

BLOCKED_KEY_PREFIXES: tuple[str, ...] = (
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
)

BLOCKED_CREDENTIAL_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".my.cnf",
        ".htpasswd",
        ".dockercfg",
        "kubeconfig",
        "cookies.txt",
        "google-services.json",
        "auth.json",
        "token.json",
        "tokens.json",
        "vault.yml",
        "vault.yaml",
    }
)

BLOCKED_SECRET_CONFIG_EXTENSIONS: frozenset[str] = frozenset(
    {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".txt", ".conf", ".xml", ".properties"}
)

BLOCKED_DB_EXTENSIONS: tuple[str, ...] = (
    ".sqlite",
    ".sqlite3",
    ".sqlite-wal",
    ".sqlite3-wal",
    ".sqlite-shm",
    ".sqlite3-shm",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sdb",
    ".ldb",
    ".mdb",
    ".rdb",
    ".dump",
)


def _build_rg_iglobs() -> tuple[str, ...]:
    globs: list[str] = []
    for dirname in sorted(BLOCKED_DIR_NAMES):
        globs.append(f"!{dirname}")
        globs.append(f"!{dirname}/**")
        globs.append(f"!**/{dirname}/**")
    globs.extend(["!.env*", "!.env*/**", "!**/.env*/**", "!*.env", "!*.env/**", "!**/*.env/**"])
    for ext in BLOCKED_KEY_CERT_EXTENSIONS:
        globs.append(f"!*{ext}")
    for prefix in BLOCKED_KEY_PREFIXES:
        globs.append(f"!{prefix}*")
    for exact in sorted(BLOCKED_KEY_EXACT_NAMES | BLOCKED_CREDENTIAL_EXACT_NAMES):
        globs.append(f"!{exact}")
    globs.extend(
        [
            "!service-account*.json",
            "!service_account*.json",
            "!terraform.tfvars*",
            "!*.tfvars",
            "!terraform.tfstate*",
            "!.vault-pass*",
        ]
    )
    for ext in sorted(BLOCKED_SECRET_CONFIG_EXTENSIONS):
        globs.append(f"!*secret*{ext}")
        globs.append(f"!*credential*{ext}")
    for ext in BLOCKED_DB_EXTENSIONS:
        globs.append(f"!*{ext}")
    return tuple(globs)


def _build_git_pathspec_excludes() -> tuple[str, ...]:
    patterns: list[str] = []
    for dirname in sorted(BLOCKED_DIR_NAMES):
        patterns.append(f":(exclude,glob,icase)**/{dirname}/**")
        patterns.append(f":(exclude,glob,icase)**/{dirname}")
    patterns.extend(
        [
            ":(exclude,glob,icase)**/.env*",
            ":(exclude,glob,icase)**/.env*/**",
            ":(exclude,glob,icase)**/*.env",
            ":(exclude,glob,icase)**/*.env/**",
        ]
    )
    for ext in BLOCKED_KEY_CERT_EXTENSIONS:
        patterns.append(f":(exclude,glob,icase)**/*{ext}")
    for prefix in BLOCKED_KEY_PREFIXES:
        patterns.append(f":(exclude,glob,icase)**/{prefix}*")
    for exact in sorted(BLOCKED_KEY_EXACT_NAMES | BLOCKED_CREDENTIAL_EXACT_NAMES):
        patterns.append(f":(exclude,glob,icase)**/{exact}")
    patterns.extend(
        [
            ":(exclude,glob,icase)**/service-account*.json",
            ":(exclude,glob,icase)**/service_account*.json",
            ":(exclude,glob,icase)**/terraform.tfvars*",
            ":(exclude,glob,icase)**/*.tfvars",
            ":(exclude,glob,icase)**/terraform.tfstate*",
            ":(exclude,glob,icase)**/.vault-pass*",
        ]
    )
    for ext in sorted(BLOCKED_SECRET_CONFIG_EXTENSIONS):
        patterns.append(f":(exclude,glob,icase)**/*secret*{ext}")
        patterns.append(f":(exclude,glob,icase)**/*credential*{ext}")
    for ext in BLOCKED_DB_EXTENSIONS:
        patterns.append(f":(exclude,glob,icase)**/*{ext}")
    return tuple(patterns)


BLOCKED_RG_IGLOBS: tuple[str, ...] = _build_rg_iglobs()
BLOCKED_GIT_PATHSPEC_EXCLUDES: tuple[str, ...] = _build_git_pathspec_excludes()


class PathSecurityError(ValueError):
    """Base error for unsafe, blocked, or traversal paths."""


class BlockedPathError(PathSecurityError):
    """Raised when a path matches the uniform sensitive-path blocklist."""


class NonRegularFileError(PathSecurityError):
    """Raised when a target path is a symlink, FIFO, socket, or device."""


def normalize_relative_path(raw: str, *, allow_empty: bool = False) -> PurePosixPath:
    """Validate and normalize a relative POSIX path inside a repository root.

    Rejects NUL bytes, control characters, leading '/' or '\\', backslashes,
    Windows-style drive prefixes, and any '..' path segment.
    """
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        raise PathSecurityError("Path contains disallowed control or NUL characters.")
    if "\\" in raw:
        raise PathSecurityError("Path must use POSIX forward slashes without backslashes.")
    if raw.startswith("/"):
        raise PathSecurityError("Absolute paths are not allowed.")
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raise PathSecurityError("Drive-prefixed paths are not allowed.")

    if raw == "":
        if allow_empty:
            return PurePosixPath(".")
        raise PathSecurityError("Path must not be empty.")

    parts: list[str] = []
    for segment in raw.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            raise PathSecurityError("Parent directory traversal ('..') is not allowed.")
        parts.append(segment)

    if not parts:
        if allow_empty:
            return PurePosixPath(".")
        raise PathSecurityError("Path must reference a file or subdirectory.")

    return PurePosixPath(*parts)


def _is_blocked_filename(name_lower: str) -> str | None:
    if name_lower.startswith(".env") or name_lower.endswith(".env"):
        return "environment file"

    if name_lower in BLOCKED_KEY_EXACT_NAMES:
        return "private key or SSH trust file"
    if name_lower.startswith(BLOCKED_KEY_PREFIXES):
        return "SSH key file"
    if name_lower.endswith(BLOCKED_KEY_CERT_EXTENSIONS):
        return "private key, keystore, or certificate file"

    if name_lower in BLOCKED_CREDENTIAL_EXACT_NAMES:
        return "credential or secret store"
    if (
        name_lower.startswith("service-account") or name_lower.startswith("service_account")
    ) and name_lower.endswith(".json"):
        return "service account credential file"
    if (
        name_lower.startswith("terraform.tfvars")
        or name_lower.endswith(".tfvars")
        or name_lower.startswith("terraform.tfstate")
        or name_lower.startswith(".vault-pass")
    ):
        return "infrastructure secret or state file"

    dot_idx = name_lower.rfind(".")
    if dot_idx > 0:
        ext = name_lower[dot_idx:]
        if ext in BLOCKED_SECRET_CONFIG_EXTENSIONS and (
            "secret" in name_lower or "credential" in name_lower
        ):
            return "secret or credential configuration file"

    if name_lower.endswith(BLOCKED_DB_EXTENSIONS):
        return "database or dump file"

    return None


def is_blocked_path(rel_path: str | PurePosixPath) -> str | None:
    """Return a block reason if `rel_path` matches any uniform sensitive-path rule, else None."""
    raw = str(rel_path).replace("\\", "/")
    segments = [seg for seg in raw.split("/") if seg not in {"", "."}]
    if not segments:
        return None

    for seg in segments:
        if seg == "..":
            return "path traversal segment"
        seg_lower = seg.lower()
        if seg_lower in BLOCKED_DIR_NAMES:
            return f"sensitive directory ({seg_lower})"
        if seg_lower.startswith(".env") or seg_lower.endswith(".env"):
            return "environment file"

    return _is_blocked_filename(segments[-1].lower())


def open_dir_nofollow(root: Path, rel: PurePosixPath) -> int:
    """Open `root / rel` as a directory FD without following symlinks at any segment."""
    if rel != PurePosixPath("."):
        reason = is_blocked_path(rel)
        if reason is not None:
            raise BlockedPathError(f"Access denied: blocked {reason}.")

    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        cur_fd = os.open(root, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NonRegularFileError("Repository root cannot be a symlink.") from exc
        raise

    if rel == PurePosixPath("."):
        return cur_fd

    for part in rel.parts:
        if part == ".":
            continue
        try:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
        except OSError as exc:
            os.close(cur_fd)
            if exc.errno == errno.ELOOP:
                raise NonRegularFileError("Symlinks are not allowed in repository paths.") from exc
            raise
        os.close(cur_fd)
        cur_fd = next_fd

    return cur_fd


def open_file_nofollow(root: Path, rel: PurePosixPath) -> tuple[int, os.stat_result]:
    """Open `root / rel` as a regular file FD without following symlinks or blocking on FIFOs."""
    if rel == PurePosixPath("."):
        raise PathSecurityError("Expected a file path, got repository root.")
    reason = is_blocked_path(rel)
    if reason is not None:
        raise BlockedPathError(f"Access denied: blocked {reason}.")

    parent_fd = open_dir_nofollow(root, rel.parent)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        file_fd = os.open(rel.name, file_flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NonRegularFileError("Symlinks are not allowed.") from exc
        raise
    finally:
        os.close(parent_fd)

    try:
        st = os.fstat(file_fd)
    except OSError:
        os.close(file_fd)
        raise

    if stat.S_ISDIR(st.st_mode):
        os.close(file_fd)
        raise IsADirectoryError("Target path is a directory, not a regular file.")
    if not stat.S_ISREG(st.st_mode):
        os.close(file_fd)
        raise NonRegularFileError("Target path is not a regular file.")

    return file_fd, st


def is_safe_regular_file_nofollow(root: Path, rel: PurePosixPath) -> bool:
    """Return True iff `root / rel` resolves without symlinks to a non-blocked regular file."""
    if rel == PurePosixPath(".") or is_blocked_path(rel) is not None:
        return False
    try:
        parent_fd = open_dir_nofollow(root, rel.parent)
    except OSError:
        return False
    except PathSecurityError:
        return False

    try:
        st = os.lstat(rel.name, dir_fd=parent_fd)
    except OSError:
        return False
    finally:
        os.close(parent_fd)

    return stat.S_ISREG(st.st_mode)


def has_symlink_component(root: Path, rel: PurePosixPath) -> bool:
    """Return True if any existing component along `root / rel` is a symlink."""
    if rel == PurePosixPath("."):
        try:
            st = os.lstat(root)
        except OSError:
            return False
        return stat.S_ISLNK(st.st_mode)

    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        cur_fd = os.open(root, dir_flags)
    except OSError as exc:
        return exc.errno == errno.ELOOP

    parts = rel.parts
    try:
        for idx, part in enumerate(parts):
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                return False
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode):
                return True
            if idx < len(parts) - 1:
                if not stat.S_ISDIR(st.st_mode):
                    return False
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    return exc.errno == errno.ELOOP
                os.close(cur_fd)
                cur_fd = next_fd
        return False
    finally:
        os.close(cur_fd)


def is_binary_sample(sample: bytes) -> bool:
    """Return True if NUL bytes appear within the first 8 KiB probe window."""
    return b"\x00" in sample[:BINARY_PROBE_BYTES]


# --- Uniform output secret redaction ---
# Assemble PEM/PGP & token regexes cleanly so source never has literal secret headers.
_PEM_LABEL_RE = r"[A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?"
_PEM_OVERLAP_BYTES = 128  # Exceeds max marker length (97 bytes) for boundary-spanning detection.

_PEM_MARKER_RE = re.compile(
    "-----" + r"(?:(?P<begin>BEGIN)|(?P<end>END)) " + _PEM_LABEL_RE + "-----"
)
_PEM_MARKER_BYTES_RE = re.compile(
    b"-----" + b"(?:(?P<begin>BEGIN)|(?P<end>END)) " + _PEM_LABEL_RE.encode("ascii") + b"-----"
)


def advance_pem_block_state(overlap: bytes, chunk: bytes, in_pem_block: bool) -> tuple[bool, bytes]:
    """Track PEM/PGP private-key block state across streamed byte chunks in O(1) memory."""
    prev = overlap[-_PEM_OVERLAP_BYTES:]
    if not chunk:
        return in_pem_block, prev
    buf = prev + chunk
    prev_len = len(prev)
    state = in_pem_block
    for match in _PEM_MARKER_BYTES_RE.finditer(buf):
        if match.end() <= prev_len:
            continue
        state = match.group("begin") is not None
    return state, buf[-_PEM_OVERLAP_BYTES:]


_HIGH_CONFIDENCE_TOKEN_RE = re.compile(
    r"\b(?:"
    + "gh"
    + r"[pousr]_[A-Za-z0-9_]{20,}|"
    + "github_"
    + "pat_"
    + r"[A-Za-z0-9_]{20,}|"
    + "sk-"
    + "ant-"
    + r"[A-Za-z0-9_-]{16,}|"
    + "sk-"
    + r"(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|"
    + r"(?:sk|rk)_live_[A-Za-z0-9]{16,}|"
    + r"AIza[0-9A-Za-z_-]{30,}|"
    + r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
    + "tskey"
    + r"-[a-z]+-[A-Za-z0-9_-]{12,}|"
    + r"xox[baprs]-[0-9A-Za-z-]{16,}|"
    + "ae_"
    + r"(?:at|rt|kill|sec|code|pair)_[A-Za-z0-9_-]{16,}|"
    + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    + r")\b"
)

_AUTH_HEADER_RE = re.compile(
    r"""(?i)(Authorization\s*[:=]\s*["']?(?:Bearer|Basic)\s+)([^\s"'<>]{8,})"""
)

_CREDENTIALED_URL_RE = re.compile(
    r"""(?i)\b([a-z][a-z0-9+.-]{1,15}://)([^/\s:@"'`]+):([^/\s@"'`]+)(@)"""
)

_SECRET_KV_RE = re.compile(
    r"""(?i)(["']?\b(?:[A-Z0-9_]*_)?(?:API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|AWS_SECRET_ACCESS_KEY|PASSWORD|DATABASE_URL)\b["']?\s*[:=]\s*)"""
    r"""(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"|'((?:[^'\\\r\n]|\\[^\r\n])+)'|([^\s"'#,;)}]+))"""
)

_PLACEHOLDER_LITERALS: frozenset[str] = frozenset(
    {
        "REDACTED",
        "[REDACTED]",
        "PLACEHOLDER",
        "CHANGEME",
        "EXAMPLE",
        "NONE",
        "NULL",
        "TRUE",
        "FALSE",
    }
)
_CODE_REF_PREFIXES: tuple[str, ...] = (
    "self.",
    "cls.",
    "settings.",
    "config.",
    "os.",
    "environ.",
    "env.",
    "record.",
    "ctx.",
    "request.",
    "params.",
    "args.",
)


def _is_placeholder(value: str, *, quoted: bool = False) -> bool:
    stripped = value.strip()
    if len(stripped) < 6:
        return True
    if stripped.startswith(("$", "<", "[REDACTED", "{")):
        return True
    upper = stripped.upper()
    if upper in _PLACEHOLDER_LITERALS:
        return True
    return not quoted and ("(" in stripped or stripped.startswith(_CODE_REF_PREFIXES))


def _replace_auth_header(match: re.Match[str]) -> str:
    prefix, cred = match.group(1), match.group(2)
    if _is_placeholder(cred):
        return match.group(0)
    return f"{prefix}[REDACTED]"


def _replace_credentialed_url(match: re.Match[str]) -> str:
    scheme, user, password, at = match.group(1), match.group(2), match.group(3), match.group(4)
    if _is_placeholder(password):
        return match.group(0)
    return f"{scheme}{user}:[REDACTED]{at}"


def _replace_secret_kv(match: re.Match[str]) -> str:
    prefix = match.group(1)
    dq_val, sq_val, uq_val = match.group(2), match.group(3), match.group(4)
    if dq_val is not None:
        quote, value = '"', dq_val
    elif sq_val is not None:
        quote, value = "'", sq_val
    else:
        quote, value = "", uq_val or ""
    if _is_placeholder(value, quoted=bool(quote)):
        return match.group(0)
    return f"{prefix}{quote}[REDACTED]{quote}"


def _redact_pem_blocks(text: str, *, in_pem_block: bool = False) -> str:
    """Redact PEM/PGP private-key blocks in one O(N) pass (complete, orphan-END, truncated)."""
    in_block = in_pem_block
    out: list[str] = []
    pos = 0
    saw_marker = False

    for match in _PEM_MARKER_RE.finditer(text):
        saw_marker = True
        if match.group("begin") is not None:
            if not in_block:
                if match.start() > pos:
                    out.append(text[pos : match.start()])
                in_block = True
        else:
            if in_block:
                out.append("[REDACTED:PEM_PRIVATE_KEY]")
                in_block = False
            else:
                out = ["[REDACTED:PEM_PRIVATE_KEY]"]
            pos = match.end()

    if not saw_marker:
        return "[REDACTED:PEM_PRIVATE_KEY]" if in_block else text

    if in_block:
        out.append("[REDACTED:PEM_PRIVATE_KEY]")
    elif pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def redact_secrets(text: str, *, in_pem_block: bool = False) -> str:
    """Uniformly redact PEM/PGP keys, tokens, auth headers, URL passwords, and secret KVs."""
    if not text:
        return text
    out = _redact_pem_blocks(text, in_pem_block=in_pem_block)
    out = _HIGH_CONFIDENCE_TOKEN_RE.sub("[REDACTED]", out)
    out = _AUTH_HEADER_RE.sub(_replace_auth_header, out)
    out = _CREDENTIALED_URL_RE.sub(_replace_credentialed_url, out)
    out = _SECRET_KV_RE.sub(_replace_secret_kv, out)
    return out
