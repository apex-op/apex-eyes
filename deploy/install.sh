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

usage() {
  cat <<'EOF'
Usage: sudo deploy/install.sh [options]

Options:
  --public-origin <origin>  Initial APEX_EYES_PUBLIC_ORIGIN (e.g. https://<APEX_MINI_TS_FQDN>)
  --offline                 Pass --offline to uv sync when building /opt/apex-eyes/.venv
  --uv-bin <path>           Explicit path to the uv binary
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
  printf '%s' "$status_json" | "$PYTHON_BIN" -c '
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

  for required in \
    "$SOURCE_DIR/pyproject.toml" \
    "$SOURCE_DIR/uv.lock" \
    "$SOURCE_DIR/README.md" \
    "$SOURCE_DIR/src/apex_eyes" \
    "$SOURCE_DIR/deploy/systemd/apex-eyes.service" \
    "$SOURCE_DIR/deploy/systemd/apex-eyes-funnel.service"; do
    if [[ ! -e "$required" ]]; then
      echo "error: missing required source artifact: $required" >&2
      exit 1
    fi
  done

  if [[ ! -x "$PYTHON_BIN" ]]; then
    echo "error: system Python not found at $PYTHON_BIN" >&2
    exit 1
  fi

  "$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 13):
    sys.exit(f"error: Python >= 3.13 required at /usr/bin/python3, found {sys.version}")
PY

  if [[ -z "$UV_BIN" ]]; then
    if command -v uv >/dev/null 2>&1; then
      UV_BIN="$(command -v uv)"
    elif [[ -x /usr/local/bin/uv ]]; then
      UV_BIN="/usr/local/bin/uv"
    elif [[ -x /usr/bin/uv ]]; then
      UV_BIN="/usr/bin/uv"
    fi
  fi

  if [[ -z "$UV_BIN" || ! -x "$UV_BIN" ]]; then
    echo "error: uv binary not found. Pass --uv-bin <path> or set UV_BIN." >&2
    exit 1
  fi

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
  install -d -m 0755 -o root -g root /workspace /workspace-git "$CONFIG_DIR" "$INSTALL_DIR"

  rm -rf "$INSTALL_DIR/src"
  install -m 0644 -o root -g root "$SOURCE_DIR/pyproject.toml" "$INSTALL_DIR/pyproject.toml"
  install -m 0644 -o root -g root "$SOURCE_DIR/uv.lock" "$INSTALL_DIR/uv.lock"
  install -m 0644 -o root -g root "$SOURCE_DIR/README.md" "$INSTALL_DIR/README.md"
  cp -a "$SOURCE_DIR/src" "$INSTALL_DIR/src"
  find "$INSTALL_DIR/src" -type d -name '__pycache__' -exec rm -rf {} +
  find "$INSTALL_DIR/src" -type f -name '*.pyc' -delete

  uv_sync_args=(sync --frozen --no-dev --python "$PYTHON_BIN")
  if [[ "$OFFLINE" -eq 1 ]]; then
    uv_sync_args+=(--offline)
  fi

  (
    cd "$INSTALL_DIR"
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT="$INSTALL_DIR/.venv" \
      "$UV_BIN" "${uv_sync_args[@]}"
  )

  chown -R root:root "$INSTALL_DIR"
  chmod -R u=rwX,go=rX "$INSTALL_DIR"

  cat > "$CLI_WRAPPER" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec /opt/apex-eyes/.venv/bin/python -m apex_eyes.cli "$@"
EOF
  chown root:root "$CLI_WRAPPER"
  chmod 0755 "$CLI_WRAPPER"

  install -m 0644 -o root -g root \
    "$SOURCE_DIR/deploy/systemd/apex-eyes.service" \
    "$SYSTEMD_DIR/apex-eyes.service"
  install -m 0644 -o root -g root \
    "$SOURCE_DIR/deploy/systemd/apex-eyes-funnel.service" \
    "$SYSTEMD_DIR/apex-eyes-funnel.service"

  systemctl daemon-reload

  if [[ ! -f "$ENV_FILE" ]]; then
    detected_origin="$PUBLIC_ORIGIN"
    if [[ -z "$detected_origin" ]]; then
      detected_dns="$(detect_tailscale_dns)"
      if [[ -n "$detected_dns" ]]; then
        detected_origin="https://${detected_dns}"
      fi
    fi

    used_placeholder=0
    if [[ -z "$detected_origin" ]]; then
      detected_origin="https://<APEX_MINI_TS_FQDN>"
      used_placeholder=1
    fi

    tmp_env="$(mktemp "$CONFIG_DIR/.apex-eyes.env.XXXXXX")"
    cat > "$tmp_env" <<EOF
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
    chown root:root "$tmp_env"
    chmod 0644 "$tmp_env"
    mv "$tmp_env" "$ENV_FILE"

    if [[ "$used_placeholder" -eq 1 ]]; then
      echo "warning: could not auto-detect Tailscale DNSName; edit $ENV_FILE before starting." >&2
    fi
  fi

  echo "apex-eyes installed to $INSTALL_DIR (units installed and left disabled)."
  echo "CLI wrapper: $CLI_WRAPPER"
  echo "Config file: $ENV_FILE"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
