#!/usr/bin/env bash
set -euo pipefail

# Root-only installer for apex-eyes on apex-mini (run via sudo as apexadmin).
# Preserves /home/apexdev (700) and never modifies Core Bus dotfiles or services.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="/opt/apex-eyes"
STATE_DIR="/var/lib/apex-eyes"
CONFIG_DIR="/etc/apex-eyes"
ENV_FILE="$CONFIG_DIR/apex-eyes.env"
CLI_WRAPPER="/usr/local/sbin/apex-eyes"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_USER="apexeyes"
PYTHON_BIN="/usr/bin/python3"

STAGE_DIR=""
BACKUP_DIR=""
FAILED_DIR=""
TMP_WRAPPER=""
TMP_ENV=""

usage() {
  cat <<'EOF'
Usage: sudo deploy/install.sh [options]

Options:
  --public-origin <origin>  Initial APEX_EYES_PUBLIC_ORIGIN (e.g. https://<APEX_MINI_TS_FQDN>)
  --offline                 Pass --offline to uv sync when building /opt/apex-eyes/.venv
  --uv-bin <path>           Explicit path to a root-owned uv binary (default: /usr/local/bin/uv)
  --source-dir <path>       Override apex-eyes source checkout directory
  -h, --help                Show this help message
EOF
}

detect_tailscale_dns() {
  if ! command -v tailscale >/dev/null 2>&1; then
    return 0
  fi
  if [[ ! -x "$PYTHON_BIN" ]]; then
    return 0
  fi
  local status_json
  if ! status_json="$(tailscale status --json 2>/dev/null)"; then
    return 0
  fi
  if [[ -z "$status_json" ]]; then
    return 0
  fi
  printf '%s' "$status_json" | "$PYTHON_BIN" -I -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if not isinstance(data, dict):
    sys.exit(0)
self_info = data.get("Self")
if not isinstance(self_info, dict):
    sys.exit(0)
raw_dns = self_info.get("DNSName")
if not isinstance(raw_dns, str):
    sys.exit(0)
dns = raw_dns.strip().rstrip(".")
if dns and not any(ch.isspace() for ch in dns):
    print(dns)
' || true
}

validate_public_origin_arg() {
  local origin="${1:-}"
  "$PYTHON_BIN" -I - "$origin" <<'PY'
import ipaddress
import re
import sys
from urllib.parse import urlsplit

FORBIDDEN_CHARS = frozenset({"?", "#", "@", "\\", '"', "'", "<", ">"})
DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

origin = sys.argv[1] if len(sys.argv) > 1 else ""
if not origin or origin.endswith("/"):
    sys.exit(f"error: invalid public origin {origin!r}: must be a valid origin without a trailing slash")
if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in origin):
    sys.exit(f"error: invalid public origin {origin!r}: must not contain whitespace or control characters")
if not origin.isascii():
    sys.exit(f"error: invalid public origin {origin!r}: must contain ASCII characters only")
if any(ch in FORBIDDEN_CHARS for ch in origin):
    sys.exit(f"error: invalid public origin {origin!r}: contains forbidden characters")
if not (origin.startswith("http://") or origin.startswith("https://")):
    sys.exit(f"error: invalid public origin {origin!r}: scheme must be lowercase 'http://' or 'https://'")

parsed = urlsplit(origin)
if parsed.scheme not in {"http", "https"}:
    sys.exit(f"error: invalid public origin {origin!r}: scheme must be 'http' or 'https'")
if not parsed.netloc or not parsed.hostname:
    sys.exit(f"error: invalid public origin {origin!r}: must include a host")
if parsed.username is not None or parsed.password is not None:
    sys.exit(f"error: invalid public origin {origin!r}: must not include credentials")
if parsed.path or parsed.query or parsed.fragment:
    sys.exit(f"error: invalid public origin {origin!r}: must not include a path, query, or fragment")

try:
    port = parsed.port
except ValueError:
    sys.exit(f"error: invalid public origin {origin!r}: port must be an integer between 1 and 65535")
if port is not None and not (1 <= port <= 65535):
    sys.exit(f"error: invalid public origin {origin!r}: port must be between 1 and 65535")

hostname = parsed.hostname
if "%" in hostname:
    sys.exit(f"error: invalid public origin {origin!r}: host must not include an IPv6 zone identifier")

try:
    ip = ipaddress.ip_address(hostname)
except ValueError:
    if len(hostname) > 253 or hostname.startswith(".") or hostname.endswith("."):
        sys.exit(f"error: invalid public origin {origin!r}: host must be a valid DNS hostname or IP address")
    labels = hostname.split(".")
    if any(not DNS_LABEL_RE.fullmatch(label) for label in labels):
        sys.exit(f"error: invalid public origin {origin!r}: host contains an invalid DNS label")
    if labels[-1].isdigit():
        sys.exit(f"error: invalid public origin {origin!r}: host must be a valid DNS hostname or IP address")
    expected_host = hostname
else:
    expected_host = f"[{hostname}]" if isinstance(ip, ipaddress.IPv6Address) else hostname

expected_netloc = f"{expected_host}:{port}" if port is not None else expected_host
if parsed.netloc.lower() != expected_netloc:
    sys.exit(f"error: invalid public origin {origin!r}: host/port must be in canonical form")
PY
}

validate_uv_bin() {
  local uv_path="${1:-}"
  "$PYTHON_BIN" -I - "$uv_path" <<'PY'
import os
import stat
import sys

raw = sys.argv[1] if len(sys.argv) > 1 else ""
if not raw or "\x00" in raw or not os.path.isabs(raw):
    sys.exit(f"error: uv binary must be a non-empty absolute path, got {raw!r}")
if raw.endswith("/"):
    sys.exit(f"error: uv binary path must not end with '/': {raw!r}")

parts = [p for p in raw.split("/") if p]
if not parts or any(p in {".", ".."} for p in parts):
    sys.exit(f"error: uv binary path must be canonical without '.' or '..' segments: {raw!r}")


def check_dir_chain(dir_path: str, visited: frozenset[str]) -> str:
    if len(visited) > 40:
        sys.exit(f"error: too many symlinks while validating uv ancestor path: {dir_path!r}")
    try:
        root_st = os.lstat("/")
    except OSError as exc:
        sys.exit(f"error: cannot inspect '/': {exc}")
    if (
        not stat.S_ISDIR(root_st.st_mode)
        or root_st.st_uid != 0
        or (root_st.st_mode & 0o022) != 0
    ):
        sys.exit("error: '/' must be a root-owned non-group/world-writable directory")

    dir_parts = [p for p in dir_path.split("/") if p]
    resolved = "/"
    for comp in dir_parts:
        if comp in {".", ".."}:
            sys.exit(f"error: invalid ancestor component {comp!r} in {dir_path!r}")
        cur = os.path.join(resolved, comp)
        try:
            st = os.lstat(cur)
        except OSError as exc:
            sys.exit(f"error: cannot inspect uv ancestor {cur!r}: {exc}")
        if st.st_uid != 0:
            sys.exit(
                f"error: uv ancestor {cur!r} must be owned by root (uid 0), got uid {st.st_uid}"
            )
        if stat.S_ISLNK(st.st_mode):
            if cur in visited:
                sys.exit(f"error: symlink loop detected at uv ancestor {cur!r}")
            try:
                target = os.readlink(cur)
            except OSError as exc:
                sys.exit(f"error: cannot readlink uv ancestor {cur!r}: {exc}")
            next_path = target if os.path.isabs(target) else os.path.join(resolved, target)
            resolved = check_dir_chain(os.path.normpath(next_path), visited | {cur})
        elif stat.S_ISDIR(st.st_mode):
            if (st.st_mode & 0o022) != 0:
                sys.exit(
                    f"error: uv ancestor directory {cur!r} must not be group- or world-writable "
                    f"(mode {stat.S_IMODE(st.st_mode):04o})"
                )
            resolved = cur
        else:
            sys.exit(f"error: uv ancestor {cur!r} is not a directory")
    return resolved


parent_dir = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
resolved_parent = check_dir_chain(parent_dir, frozenset())
leaf_path = os.path.join(resolved_parent, parts[-1])
try:
    leaf_st = os.lstat(leaf_path)
except OSError as exc:
    sys.exit(f"error: cannot inspect uv binary {raw!r}: {exc}")

if stat.S_ISLNK(leaf_st.st_mode):
    sys.exit(f"error: uv binary must be a regular file, not a symlink: {raw!r}")
if not stat.S_ISREG(leaf_st.st_mode):
    sys.exit(f"error: uv binary must be a regular file: {raw!r}")
if leaf_st.st_uid != 0:
    sys.exit(
        f"error: uv binary must be owned by root (uid 0), got uid {leaf_st.st_uid}: {raw!r}"
    )
if (leaf_st.st_mode & 0o022) != 0:
    sys.exit(
        f"error: uv binary must not be group- or world-writable "
        f"(mode {stat.S_IMODE(leaf_st.st_mode):04o}): {raw!r}"
    )
if (leaf_st.st_mode & 0o100) == 0:
    sys.exit(
        f"error: uv binary must be owner-executable "
        f"(mode {stat.S_IMODE(leaf_st.st_mode):04o}): {raw!r}"
    )
PY
}

stage_source_tree() {
  local src_dir="${1:-}"
  local dst_dir="${2:-}"
  "$PYTHON_BIN" -I - "$src_dir" "$dst_dir" <<'PY'
import os
import stat
import sys

if len(sys.argv) != 3 or not sys.argv[1] or not sys.argv[2]:
    sys.exit("error: stage_source_tree requires <source_dir> <stage_dir>")

source_dir, stage_dir = sys.argv[1], sys.argv[2]
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

try:
    root_fd = os.open(source_dir, DIR_FLAGS)
except OSError as exc:
    sys.exit(f"error: refusing source directory {source_dir!r} (must be a real directory, not a symlink): {exc}")


def open_dir_nofollow(parent_fd: int, name: str, rel_label: str) -> int:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except OSError as exc:
        sys.exit(f"error: missing required source directory {rel_label!r}: {exc}")
    if stat.S_ISLNK(st.st_mode):
        sys.exit(f"error: refusing symlink in source tree: {rel_label!r}")
    if not stat.S_ISDIR(st.st_mode):
        sys.exit(f"error: expected directory in source tree: {rel_label!r}")
    try:
        return os.open(name, DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        sys.exit(f"error: failed to open source directory {rel_label!r}: {exc}")


def copy_reg_file(src_dir_fd: int, name: str, dst_path: str, rel_label: str) -> None:
    try:
        st = os.lstat(name, dir_fd=src_dir_fd)
    except OSError as exc:
        sys.exit(f"error: missing required source file {rel_label!r}: {exc}")
    if stat.S_ISLNK(st.st_mode):
        sys.exit(f"error: refusing symlink in source tree: {rel_label!r}")
    if not stat.S_ISREG(st.st_mode):
        sys.exit(f"error: refusing non-regular file in source tree: {rel_label!r}")

    try:
        rfd = os.open(name, FILE_FLAGS, dir_fd=src_dir_fd)
    except OSError as exc:
        sys.exit(f"error: failed to open source file {rel_label!r}: {exc}")

    try:
        fst = os.fstat(rfd)
        if not stat.S_ISREG(fst.st_mode):
            sys.exit(f"error: refusing non-regular file in source tree: {rel_label!r}")
        os.makedirs(os.path.dirname(dst_path), mode=0o755, exist_ok=True)
        wfd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644)
        try:
            while True:
                chunk = os.read(rfd, 65536)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = os.write(wfd, view)
                    view = view[written:]
        finally:
            os.close(wfd)
    finally:
        os.close(rfd)


def copy_tree_nofollow(src_fd: int, dst_dir: str, rel_prefix: str) -> None:
    os.makedirs(dst_dir, mode=0o755, exist_ok=True)
    for entry in sorted(os.listdir(src_fd)):
        rel = f"{rel_prefix}/{entry}"
        try:
            st = os.lstat(entry, dir_fd=src_fd)
        except OSError as exc:
            sys.exit(f"error: failed to inspect source entry {rel!r}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            sys.exit(f"error: refusing symlink in source tree: {rel!r}")
        if stat.S_ISDIR(st.st_mode):
            if entry == "__pycache__":
                continue
            child_fd = open_dir_nofollow(src_fd, entry, rel)
            try:
                copy_tree_nofollow(child_fd, os.path.join(dst_dir, entry), rel)
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(st.st_mode):
            if entry.endswith((".pyc", ".pyo")):
                continue
            copy_reg_file(src_fd, entry, os.path.join(dst_dir, entry), rel)
        else:
            sys.exit(f"error: refusing unsupported file type in source tree: {rel!r}")


try:
    for top_file in ("pyproject.toml", "uv.lock", "README.md", "LICENSE"):
        copy_reg_file(root_fd, top_file, os.path.join(stage_dir, top_file), top_file)

    deploy_fd = open_dir_nofollow(root_fd, "deploy", "deploy")
    try:
        copy_reg_file(
            deploy_fd,
            "apex-eyes.env.example",
            os.path.join(stage_dir, "deploy", "apex-eyes.env.example"),
            "deploy/apex-eyes.env.example",
        )
        systemd_fd = open_dir_nofollow(deploy_fd, "systemd", "deploy/systemd")
        try:
            for unit_file in ("apex-eyes.service", "apex-eyes-funnel.service"):
                copy_reg_file(
                    systemd_fd,
                    unit_file,
                    os.path.join(stage_dir, "deploy", "systemd", unit_file),
                    f"deploy/systemd/{unit_file}",
                )
        finally:
            os.close(systemd_fd)
    finally:
        os.close(deploy_fd)

    src_fd = open_dir_nofollow(root_fd, "src", "src")
    try:
        copy_tree_nofollow(src_fd, os.path.join(stage_dir, "src"), "src")
    finally:
        os.close(src_fd)
finally:
    os.close(root_fd)

if not os.path.isdir(os.path.join(stage_dir, "src", "apex_eyes")):
    sys.exit("error: staged source tree is missing required package directory 'src/apex_eyes'")
PY
}

rewrite_venv_paths() {
  local stage_dir="${1:-}"
  local install_dir="${2:-}"
  "$PYTHON_BIN" -I - "$stage_dir" "$install_dir" <<'PY'
import os
import stat
import sys

stage_dir, install_dir = sys.argv[1], sys.argv[2]
bin_dir = os.path.join(stage_dir, ".venv", "bin")
if not os.path.isdir(bin_dir):
    sys.exit(f"error: staged venv bin directory missing: {bin_dir!r}")

old_bytes = os.path.join(stage_dir, ".venv").encode("utf-8")
new_bytes = os.path.join(install_dir, ".venv").encode("utf-8")

for name in sorted(os.listdir(bin_dir)):
    path = os.path.join(bin_dir, name)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        continue
    with open(path, "rb") as fh:
        data = fh.read()
    if b"\x00" in data or old_bytes not in data:
        continue
    updated = data.replace(old_bytes, new_bytes)
    with open(path, "wb") as fh:
        fh.write(updated)
    os.chmod(path, stat.S_IMODE(st.st_mode))
PY
}

cleanup_install_artifacts() {
  if [[ -n "${STAGE_DIR:-}" && ( -e "$STAGE_DIR" || -L "$STAGE_DIR" ) ]]; then
    rm -rf "$STAGE_DIR" || true
  fi
  if [[ -n "${FAILED_DIR:-}" && ( -e "$FAILED_DIR" || -L "$FAILED_DIR" ) ]]; then
    rm -rf "$FAILED_DIR" || true
  fi
  if [[ -n "${BACKUP_DIR:-}" && ( -e "$BACKUP_DIR" || -L "$BACKUP_DIR" ) ]]; then
    if [[ -n "${INSTALL_DIR:-}" && ! -e "$INSTALL_DIR" && ! -L "$INSTALL_DIR" ]]; then
      if mv -T "$BACKUP_DIR" "$INSTALL_DIR"; then
        BACKUP_DIR=""
      else
        echo "warning: failed to restore backup runtime $BACKUP_DIR -> $INSTALL_DIR; preserving backup" >&2
      fi
    else
      rm -rf "$BACKUP_DIR" || true
      BACKUP_DIR=""
    fi
  fi
  if [[ -n "${TMP_WRAPPER:-}" && ( -e "$TMP_WRAPPER" || -L "$TMP_WRAPPER" ) ]]; then
    rm -f "$TMP_WRAPPER" || true
  fi
  if [[ -n "${TMP_ENV:-}" && ( -e "$TMP_ENV" || -L "$TMP_ENV" ) ]]; then
    rm -f "$TMP_ENV" || true
  fi
}

swap_and_verify_install_dir() {
  if [[ $# -ge 1 ]]; then
    STAGE_DIR="$1"
  fi
  if [[ $# -ge 2 ]]; then
    INSTALL_DIR="$2"
  fi

  if [[ -z "${STAGE_DIR:-}" || -z "${INSTALL_DIR:-}" ]]; then
    echo "error: swap_and_verify_install_dir requires non-empty STAGE_DIR and INSTALL_DIR" >&2
    return 1
  fi

  local had_existing=0
  if [[ -e "$INSTALL_DIR" || -L "$INSTALL_DIR" ]]; then
    had_existing=1
    BACKUP_DIR="$(mktemp -d "${INSTALL_DIR}.prev.XXXXXX")"
    if [[ -d "$INSTALL_DIR" && ! -L "$INSTALL_DIR" ]]; then
      mv -T "$INSTALL_DIR" "$BACKUP_DIR"
    else
      rmdir "$BACKUP_DIR"
      mv -T "$INSTALL_DIR" "$BACKUP_DIR"
    fi
    if ! mv -T "$STAGE_DIR" "$INSTALL_DIR"; then
      if mv -T "$BACKUP_DIR" "$INSTALL_DIR"; then
        BACKUP_DIR=""
      else
        local preserved_backup="$BACKUP_DIR"
        BACKUP_DIR=""
        echo "error: failed to restore $preserved_backup -> $INSTALL_DIR; backup preserved at $preserved_backup" >&2
      fi
      echo "error: failed to swap staged runtime into $INSTALL_DIR" >&2
      return 1
    fi
    STAGE_DIR=""
  else
    mv -T "$STAGE_DIR" "$INSTALL_DIR"
    STAGE_DIR=""
  fi

  if ! "$INSTALL_DIR/.venv/bin/python" -I -c "import apex_eyes"; then
    echo "error: post-swap smoke check failed for $INSTALL_DIR; rolling back" >&2
    if [[ "$had_existing" -eq 1 ]]; then
      local removed_broken=0
      if FAILED_DIR="$(mktemp -d "${INSTALL_DIR}.failed.XXXXXX")"; then
        if mv -T "$INSTALL_DIR" "$FAILED_DIR"; then
          removed_broken=1
        else
          rmdir "$FAILED_DIR" 2>/dev/null || true
          FAILED_DIR=""
        fi
      fi
      if [[ "$removed_broken" -eq 0 ]]; then
        if rm -rf "$INSTALL_DIR"; then
          removed_broken=1
        fi
      fi

      if [[ "$removed_broken" -eq 1 ]]; then
        if mv -T "$BACKUP_DIR" "$INSTALL_DIR"; then
          BACKUP_DIR=""
        else
          local preserved_backup="$BACKUP_DIR"
          BACKUP_DIR=""
          echo "error: rollback failed to restore $preserved_backup -> $INSTALL_DIR; backup preserved at $preserved_backup" >&2
        fi
      else
        local preserved_backup="$BACKUP_DIR"
        BACKUP_DIR=""
        echo "error: could not remove broken $INSTALL_DIR; previous runtime preserved at $preserved_backup" >&2
      fi

      if [[ -n "${FAILED_DIR:-}" && ( -e "$FAILED_DIR" || -L "$FAILED_DIR" ) ]]; then
        rm -rf "$FAILED_DIR" || true
        FAILED_DIR=""
      fi
    else
      rm -rf "$INSTALL_DIR" || true
    fi
    return 1
  fi

  if [[ -n "${BACKUP_DIR:-}" && ( -e "$BACKUP_DIR" || -L "$BACKUP_DIR" ) ]]; then
    rm -rf "$BACKUP_DIR"
    BACKUP_DIR=""
  fi
}

main() {
  PUBLIC_ORIGIN=""
  OFFLINE=0
  UV_BIN="${UV_BIN:-}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --public-origin)
        if [[ $# -lt 2 ]]; then
          echo "error: --public-origin requires a value" >&2
          exit 2
        fi
        PUBLIC_ORIGIN="$2"
        shift 2
        ;;
      --offline)
        OFFLINE=1
        shift
        ;;
      --uv-bin)
        if [[ $# -lt 2 ]]; then
          echo "error: --uv-bin requires a path" >&2
          exit 2
        fi
        UV_BIN="$2"
        shift 2
        ;;
      --source-dir)
        if [[ $# -lt 2 ]]; then
          echo "error: --source-dir requires a path" >&2
          exit 2
        fi
        SOURCE_DIR="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        echo "error: unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
    esac
  done

  if [[ "$EUID" -ne 0 ]]; then
    echo "error: deploy/install.sh must be run as root (e.g. via sudo as apexadmin)." >&2
    exit 1
  fi

  if [[ ! -x "$PYTHON_BIN" ]]; then
    echo "error: system Python not found at $PYTHON_BIN" >&2
    exit 1
  fi

  "$PYTHON_BIN" -I - <<'PY'
import sys
if sys.version_info < (3, 13):
    sys.exit(f"error: Python >= 3.13 required at /usr/bin/python3, found {sys.version}")
PY

  if [[ -n "$PUBLIC_ORIGIN" ]]; then
    validate_public_origin_arg "$PUBLIC_ORIGIN"
  fi

  if [[ -z "$UV_BIN" ]]; then
    if [[ -x /usr/local/bin/uv ]]; then
      UV_BIN="/usr/local/bin/uv"
    elif [[ -x /usr/bin/uv ]]; then
      UV_BIN="/usr/bin/uv"
    elif command -v uv >/dev/null 2>&1; then
      UV_BIN="$(command -v uv)"
    fi
  fi

  if [[ -z "$UV_BIN" ]]; then
    echo "error: uv binary not found. Install a root-owned uv at /usr/local/bin/uv or pass --uv-bin <path>." >&2
    exit 1
  fi

  validate_uv_bin "$UV_BIN"

  STAGE_DIR=""
  BACKUP_DIR=""
  FAILED_DIR=""
  TMP_WRAPPER=""
  TMP_ENV=""

  trap cleanup_install_artifacts EXIT

  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    groupadd --system "$SERVICE_USER"
  fi

  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd \
      --system \
      --gid "$SERVICE_USER" \
      --home-dir "$STATE_DIR" \
      --no-create-home \
      --shell /usr/sbin/nologin \
      "$SERVICE_USER"
  fi

  install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_DIR"
  install -d -m 0755 -o root -g root /workspace /workspace-git "$CONFIG_DIR" "$(dirname "$INSTALL_DIR")"

  STAGE_DIR="$(mktemp -d "${INSTALL_DIR}.stage.XXXXXX")"
  stage_source_tree "$SOURCE_DIR" "$STAGE_DIR"

  uv_sync_args=(sync --frozen --no-dev --no-editable --python "$PYTHON_BIN")
  if [[ "$OFFLINE" -eq 1 ]]; then
    uv_sync_args+=(--offline)
  fi

  (
    cd "$STAGE_DIR"
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT="$STAGE_DIR/.venv" \
      "$UV_BIN" "${uv_sync_args[@]}"
  )

  "$STAGE_DIR/.venv/bin/python" -I -c "import apex_eyes"
  rewrite_venv_paths "$STAGE_DIR" "$INSTALL_DIR"

  chown -R root:root "$STAGE_DIR"
  chmod -R u=rwX,go=rX "$STAGE_DIR"

  swap_and_verify_install_dir "$STAGE_DIR" "$INSTALL_DIR"

  TMP_WRAPPER="$(mktemp "$(dirname "$CLI_WRAPPER")/.apex-eyes.XXXXXX")"
  cat > "$TMP_WRAPPER" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec /opt/apex-eyes/.venv/bin/python -I -m apex_eyes.cli "$@"
EOF
  chown root:root "$TMP_WRAPPER"
  chmod 0755 "$TMP_WRAPPER"
  mv -f "$TMP_WRAPPER" "$CLI_WRAPPER"
  TMP_WRAPPER=""

  install -m 0644 -o root -g root \
    "$INSTALL_DIR/deploy/systemd/apex-eyes.service" \
    "$SYSTEMD_DIR/apex-eyes.service"
  install -m 0644 -o root -g root \
    "$INSTALL_DIR/deploy/systemd/apex-eyes-funnel.service" \
    "$SYSTEMD_DIR/apex-eyes-funnel.service"

  systemctl daemon-reload

  if [[ ! -f "$ENV_FILE" ]]; then
    detected_origin="$PUBLIC_ORIGIN"
    if [[ -z "$detected_origin" ]]; then
      detected_dns="$(detect_tailscale_dns)"
      if [[ -n "$detected_dns" ]]; then
        candidate_origin="https://${detected_dns}"
        if validate_public_origin_arg "$candidate_origin" >/dev/null 2>&1; then
          detected_origin="$candidate_origin"
        else
          echo "warning: ignoring invalid auto-detected Tailscale DNSName '$detected_dns'; edit $ENV_FILE before starting." >&2
        fi
      fi
    fi

    used_placeholder=0
    if [[ -z "$detected_origin" ]]; then
      detected_origin="https://<APEX_MINI_TS_FQDN>"
      used_placeholder=1
    fi

    TMP_ENV="$(mktemp "$CONFIG_DIR/.apex-eyes.env.XXXXXX")"
    cat > "$TMP_ENV" <<EOF
# apex-eyes daemon environment ($ENV_FILE)
APEX_EYES_PUBLIC_ORIGIN=${detected_origin}
APEX_EYES_HOST=127.0.0.1
APEX_EYES_PORT=8788
APEX_EYES_DB_PATH=/var/lib/apex-eyes/oauth.sqlite3
APEX_EYES_WORKSPACE_ROOT=/workspace
APEX_EYES_WORKSPACE_GIT_ROOT=/workspace-git
APEX_EYES_RG_BIN=/usr/bin/rg
APEX_EYES_GIT_BIN=/usr/bin/git
EOF
    chown root:root "$TMP_ENV"
    chmod 0644 "$TMP_ENV"
    mv -f "$TMP_ENV" "$ENV_FILE"
    TMP_ENV=""

    if [[ "$used_placeholder" -eq 1 ]]; then
      echo "warning: could not auto-detect Tailscale DNSName; edit $ENV_FILE before starting." >&2
    fi
  elif [[ -n "$PUBLIC_ORIGIN" ]]; then
    echo "warning: $ENV_FILE already exists; --public-origin was not written." >&2
  fi

  echo "apex-eyes installed to $INSTALL_DIR (units installed and left disabled)."
  echo "CLI wrapper: $CLI_WRAPPER"
  echo "Config file: $ENV_FILE"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
