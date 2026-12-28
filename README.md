# apex-eyes

Near-real-time, strictly read-only MCP visibility into selected active repositories on `apex-mini` for browser-based LLM threads—paired with an unmistakable browser repository badge and two-click global kill switch.

See [SPEC.md](SPEC.md) for the V1 architecture, security invariants, scope, and verification plan.

## Current Status
- `UNIT-1`: Core Python package (`apex_eyes`), static OAuth 2.1 server (DCR/CIMD disabled, PKCE `S256`, single-use pairing code with lockout, 5-second single-flight idempotent code exchange, non-rotating/optional-rotating refresh tokens), SQLite hashed-only store, hardened ASGI middleware, `POST /shutdown` (`kill-only` token), and Streamable HTTP `/mcp` stub.
- Read-only MCP tools (`UNIT-2`), admin lifecycle CLI + `systemd` units (`UNIT-3`), and Brave MV3 `browser-badge/` (`UNIT-4`) are scheduled next.

## Development & Verification
- Sync local environment (Python 3.13+): `uv sync --offline --python /usr/bin/python3`
- Run full check gate (`ruff`, `mypy`, `pytest`, sensitive-data leak scan): `bash scripts/check.sh`
- Run daemon locally on loopback (`127.0.0.1:8788`): `uv run --offline --frozen python -m apex_eyes`
