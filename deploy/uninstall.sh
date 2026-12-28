#!/usr/bin/env bash
set -euo pipefail

# Root-only clean uninstaller for apex-eyes on apex-mini (run via sudo as apexadmin).
# Leaves Core Bus dotfiles, SSH, tmux, and /home/apexdev completely untouched.

INSTALL_DIR="/opt/apex-eyes"
STATE_DIR="/var/lib/apex-eyes"
CONFIG_DIR="/etc/apex-eyes"
CLI_WRAPPER="/usr/local/sbin/apex-eyes"
SYSTEMD_DIR="/etc/systemd/system"
DROPIN_DIR="/run/systemd/system/apex-eyes.service.d"
SERVICE_USER="apexeyes"

usage() {
  cat <<'EOF'
Usage: sudo deploy/uninstall.sh [options]

Options:
  --purge     Also remove /var/lib/apex-eyes, /etc/apex-eyes, and the apexeyes system user/group
  -h, --help  Show this help message
EOF
}

remove_service_user_and_group() {
  local user="${1:-$SERVICE_USER}"
  local rc=0

  if id -u "$user" >/dev/null 2>&1; then
    rc=0
    userdel "$user" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 6 ]]; then
      echo "error: failed to remove system user '$user' (userdel exit code $rc)" >&2
      return "$rc"
    fi
  fi

  if getent group "$user" >/dev/null 2>&1; then
    rc=0
    groupdel "$user" || rc=$?
    if [[ "$rc" -ne 0 && "$rc" -ne 6 ]]; then
      echo "error: failed to remove system group '$user' (groupdel exit code $rc)" >&2
      return "$rc"
    fi
  fi

  return 0
}

main() {
  local purge=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --purge)
        purge=1
        shift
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
    echo "error: deploy/uninstall.sh must be run as root (e.g. via sudo as apexadmin)." >&2
    exit 1
  fi

  systemctl stop apex-eyes-funnel.service 2>/dev/null || true
  systemctl stop apex-eyes.service 2>/dev/null || true

  if command -v tailscale >/dev/null 2>&1; then
    tailscale funnel --https=443 off 2>/dev/null || true
  fi

  rm -f "$DROPIN_DIR/mounts.conf"
  rmdir "$DROPIN_DIR" 2>/dev/null || true

  rm -f "$SYSTEMD_DIR/apex-eyes-funnel.service" "$SYSTEMD_DIR/apex-eyes.service"
  systemctl daemon-reload
  systemctl reset-failed apex-eyes.service apex-eyes-funnel.service 2>/dev/null || true

  rm -f "$CLI_WRAPPER"
  rm -rf "$INSTALL_DIR"

  rmdir /workspace 2>/dev/null || true
  rmdir /workspace-git 2>/dev/null || true

  if [[ "$purge" -eq 1 ]]; then
    rm -rf "$STATE_DIR" "$CONFIG_DIR"
    remove_service_user_and_group "$SERVICE_USER"
    echo "apex-eyes uninstalled and purged (state, config, and $SERVICE_USER user removed)."
  else
    echo "apex-eyes uninstalled (preserved $STATE_DIR and $CONFIG_DIR; pass --purge to remove)."
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
