#!/usr/bin/env bash
set -euo pipefail

run_leak_scan() {
  local -a py_cmd
  if [[ $# -gt 0 ]]; then
    py_cmd=("$@")
  else
    py_cmd=(uv run --offline --frozen python)
  fi

  "${py_cmd[@]}" - <<'PY'
import re
import subprocess
import sys
from pathlib import Path

ALLOWED_IPV4 = {"127.0.0.1", "0.0.0.0"}

IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
TS_NET_RE = re.compile(r"\b[a-zA-Z0-9-]+\." + "ts" + r"\." + "net\b", re.IGNORECASE)
TS_IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])" + "fd7a:" + "115c:" + "a1e0:" + r"[0-9a-fA-F:]+",
    re.IGNORECASE,
)
MACOS_USER_RE = re.compile("/" + "Users" + r"/[A-Za-z0-9][A-Za-z0-9._-]*")
PEM_KEY_RE = re.compile("-----" + "BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?" + "-----")
TOKEN_RE = re.compile(
    r"\b(?:"
    + "ghp_" + r"[A-Za-z0-9]{20,}|"
    + "github_pat_" + r"[A-Za-z0-9_]{20,}|"
    + "tskey-" + r"[a-z]+-[A-Za-z0-9-]+|"
    + "sk-" + r"[A-Za-z0-9_-]{20,}|"
    + "ae_(?:at|rt|kill|sec|code|pair)_" + r"[A-Za-z0-9_-]{16,}"
    + r")\b"
)

tracked = subprocess.check_output(
    ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
).split(b"\x00")
findings: list[str] = []

for raw_path in tracked:
    if not raw_path:
        continue
    rel = raw_path.decode("utf-8")
    path = Path(rel)
    if not path.is_file():
        continue
    data = path.read_bytes()
    if b"\x00" in data[:8192]:
        continue
    text = data.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in IPV4_RE.finditer(line):
            octets = [int(match.group(i)) for i in range(1, 5)]
            if all(0 <= o <= 255 for o in octets):
                addr = match.group(0)
                if addr not in ALLOWED_IPV4:
                    findings.append(f"{rel}:{lineno}: disallowed IPv4 literal {addr}")
        if MAC_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed MAC address pattern")
        if TS_NET_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed tailnet FQDN pattern")
        if TS_IPV6_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed Tailscale IPv6 ULA literal")
        if MACOS_USER_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed macOS user path")
        if PEM_KEY_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed PEM/PGP private key header")
        if TOKEN_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed secret/token literal")

if findings:
    print("Sensitive-data leak scan FAILED:", file=sys.stderr)
    for item in findings:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)

print("Sensitive-data leak scan passed.")
PY
}

main() {
  local repo_root
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  cd "$repo_root"

  echo "==> ruff check"
  uv run --offline --frozen ruff check src tests

  echo "==> ruff format --check"
  uv run --offline --frozen ruff format --check src tests

  echo "==> mypy"
  uv run --offline --frozen mypy src tests

  echo "==> pytest"
  uv run --offline --frozen pytest

  echo "==> sensitive-data leak scan"
  run_leak_scan

  echo "All checks passed."
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
