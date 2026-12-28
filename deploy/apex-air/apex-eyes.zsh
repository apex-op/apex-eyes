# Sourceable zsh wrappers for apex-air (macOS) to toggle apex-eyes on apex-mini over SSH.
# Add to ~/.zshrc:
#   source /path/to/apex-eyes.zsh
#
# Optional override:
#   export APEX_EYES_ADMIN_HOST="apex-mini-admin"
#
# Runs zero inbound listeners on apex-air; invokes /usr/local/sbin/apex-eyes over SSH only.

_apex_eyes_ssh() {
  local host="${APEX_EYES_ADMIN_HOST:-apex-mini-admin}"
  local -a ssh_opts=()
  if [[ -t 0 ]]; then
    ssh_opts+=(-t)
  fi

  local -a remote_cmd=(sudo /usr/local/sbin/apex-eyes "$@")
  local quoted_cmd=""
  local arg
  for arg in "${remote_cmd[@]}"; do
    quoted_cmd+="${quoted_cmd:+ }${(q)arg}"
  done

  ssh "${ssh_opts[@]}" -- "$host" "$quoted_cmd"
}

apex-eyes-on() {
  if (( $# == 0 )); then
    print -u2 "usage: apex-eyes-on <slug...> [--no-funnel]"
    return 2
  fi
  _apex_eyes_ssh on "$@"
}

apex-eyes-drop() {
  if (( $# != 1 )); then
    print -u2 "usage: apex-eyes-drop <slug>"
    return 2
  fi
  _apex_eyes_ssh drop "$1"
}

apex-eyes-off() {
  _apex_eyes_ssh off "$@"
}

apex-eyes-status() {
  _apex_eyes_ssh status "$@"
}
