# UNIT-19: Public GitHub readiness polish

## Goal
Prepare `apex-eyes` for direct public GitHub publication under the MIT License: add root `LICENSE` and PEP 639 package metadata in `pyproject.toml`, rewrite `README.md` for senior-engineer and hiring-manager review with a vertical portrait architecture diagram and verified 5-tool capability table, add a post-`v1.0.0` `[Unreleased]` changelog section, align `docs/PROJECT_CARD.md`, and strip private sibling-repo path references from `AGENTS.md` (`[ALLOW: AGENTS.md]`).

## Plan
1. Create root `LICENSE` (MIT, `Copyright (c) 2026 apex-op`) and add PEP 639 `license = "MIT"`, `license-files = ["LICENSE"]`, `keywords`, `classifiers`, and `[project.urls]` to `pyproject.toml` (keeping `version = "1.0.0"` and `uv.lock` untouched).
2. Rewrite `README.md` around provider-agnostic, ephemeral, OS-jailed, strictly read-only MCP access + global one-way kill switch, with a vertical `flowchart TD` Mermaid diagram, 5-tool capability table (including cross-branch `ref` reads and bounded BFS hardening), threat-model overview, offline quick verification (`bash scripts/check.sh`), portable Linux/macOS deployment framing (`--dev-root`/`APEX_EYES_DEV_ROOT`, `APEX_EYES_ADMIN_HOST`), standard `ssh -L 8788:127.0.0.1:8788 <host>`, and zero unexplained local shorthand while preserving all authoritative install/upgrade/troubleshooting/uninstall commands.
3. Add `## [Unreleased]` to `CHANGELOG.md`, align `docs/PROJECT_CARD.md` with `- **License:** MIT`, and remove private sibling-repo paths/pointers from `AGENTS.md`.
4. Remediate Round 1 packaging findings by pinning `hatchling>=1.27` in `pyproject.toml`, staging `"LICENSE"` in `deploy/install.sh` (`stage_source_tree`), and adding `LICENSE` staging/symlink-rejection and real-repo `tomllib` metadata regression checks in `tests/test_cli_and_deploy.py`.

## Changes
- Created `LICENSE` (standard MIT License, `Copyright (c) 2026 apex-op`).
- Updated `pyproject.toml` (`hatchling>=1.27`, PEP 639 `license = "MIT"` + `license-files = ["LICENSE"]`, `keywords`, `classifiers`, `[project.urls]`).
- Rewrote `README.md` with vertical `flowchart TD` Mermaid trust-boundary diagram, verified 5-tool table (including 22 collapsed directories and `ref` mode enforcement), threat model, offline verification, reference layout customization hooks, and preserved operator runbooks.
- Updated `CHANGELOG.md` (`## [Unreleased]` summarizing post-`v1.0.0` `ref` inspection, `list_workspace`/ergonomics hardening, Brave popup polish, and public readiness).
- Updated `docs/PROJECT_CARD.md` (`- **License:** MIT`).
- Cleaned `AGENTS.md` (removed `~/dev/agy-config/skills/apex-pipeline/SKILL.md`, `/home/apexdev/dev/apex-agentic-pipeline/LIVE-SETUP.md`, and `apex-pipeline` pointer text while keeping all invariants, check gate, and runbook sections).
- Updated `deploy/install.sh` (`stage_source_tree` stages `"LICENSE"`) and `tests/test_cli_and_deploy.py` (`LICENSE` staging, symlink rejection, and real `REPO_ROOT` `readme`/`license-files` validation).
- Diff summary: `7 files changed, 196 insertions(+), 37 deletions(-)` plus `LICENSE` (21 lines).

## Decisions
- DEC-050: Pin `hatchling>=1.27` for PEP 639 `license` / `license-files = ["LICENSE"]` and stage `"LICENSE"` in `deploy/install.sh` (`stage_source_tree`) so offline root installs/upgrades build wheels cleanly.

## Checks & Results
- `bash scripts/check.sh`: exit 0 (`ruff check` passed, `ruff format --check` 20 files formatted, `mypy` strict 0 issues in 20 source files, `pytest` 103 passed in 9.82s, tracked-repo sensitive-data leak scan passed).
- `uv lock --check --offline`: exit 0 (`Resolved 46 packages in 0.76ms`).
- `bash -n deploy/install.sh`: exit 0.
- Offline staging + wheel build smoke test (`stage_source_tree` on repo root + `uv build --offline --wheel` in `/tmp`, cleaned up on exit): exit 0, built `apex_eyes-1.0.0-py3-none-any.whl` with `Metadata-Version: 2.5`, `License-Expression: MIT`, `License-File: LICENSE`, and bundled `dist-info/licenses/LICENSE`.

## Review
- Round 1: REJECT (`blocker` on `deploy/install.sh` omitting `"LICENSE"` from `stage_source_tree` under `license-files = ["LICENSE"]`; `major` on `hatchling>=1.25` predating PEP 639).
- Round 2: ACCEPT (zero findings; both packaging issues fixed and verified with regression tests and offline staged wheel build).

## Follow-ups
- Cut `v1.1.0` via `gorelease` in a fresh thread (lockstep version bump, `CHANGELOG.md` release date, `docs/PROJECT_CARD.md` refresh, and tag) before flipping `apex-op/apex-eyes` public on GitHub.
