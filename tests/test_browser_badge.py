"""Deterministic offline tests for the unpacked Brave MV3 browser-badge extension."""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

from apex_eyes.workspace import format_stamped_output

REPO_ROOT = Path(__file__).resolve().parent.parent
BADGE_DIR = REPO_ROOT / "browser-badge"
NODE_BIN = shutil.which("node")

JS_FILES = (
    "shared.js",
    "adapters.js",
    "content.js",
    "service_worker.js",
    "popup.js",
)


def _require_node() -> str:
    assert NODE_BIN is not None, "node binary must be installed to validate browser-badge JS"
    return NODE_BIN


def _run_node_json(script: str, payload: dict[str, Any] | None = None) -> Any:
    """Execute a self-contained Node snippet and parse its JSON stdout."""
    node = _require_node()
    res = subprocess.run(  # noqa: S603
        [node, "-e", script],
        input=json.dumps(payload or {}),
        cwd=str(BADGE_DIR),
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res.returncode == 0, (
        f"Node test script failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    )
    return json.loads(res.stdout)


def test_manifest_v3_schema_and_least_privilege_permissions() -> None:
    manifest_path = BADGE_DIR / "manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected_version = pyproject["project"]["version"]

    assert manifest["manifest_version"] == 3
    assert manifest["version"] == expected_version
    assert manifest["permissions"] == ["storage"]
    assert "host_permissions" not in manifest
    assert manifest["optional_host_permissions"] == [
        "https://*/*",
        "http://127.0.0.1/*",
        "http://localhost/*",
    ]
    assert "<all_urls>" not in json.dumps(manifest)

    assert manifest["background"] == {"service_worker": "service_worker.js"}
    assert (BADGE_DIR / "service_worker.js").is_file()

    content_scripts = manifest["content_scripts"]
    assert len(content_scripts) == 1
    entry = content_scripts[0]
    assert entry["matches"] == [
        "https://gemini.google.com/*",
        "https://claude.ai/*",
        "https://chatgpt.com/*",
    ]
    assert entry["js"] == ["shared.js", "adapters.js", "content.js"]
    assert entry["run_at"] == "document_idle"
    for js_file in entry["js"]:
        assert (BADGE_DIR / js_file).is_file()

    assert manifest["action"]["default_popup"] == "popup.html"
    assert manifest["options_ui"]["page"] == "popup.html"
    assert (BADGE_DIR / "popup.html").is_file()

    csp = manifest["content_security_policy"]["extension_pages"]
    for directive in (
        "script-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ):
        assert directive in csp


@pytest.mark.parametrize("filename", JS_FILES)
def test_js_files_pass_node_syntax_check(filename: str) -> None:
    node = _require_node()
    target = BADGE_DIR / filename
    assert target.is_file()
    res = subprocess.run(  # noqa: S603
        [node, "--check", str(target)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert res.returncode == 0, f"node --check failed for {filename}: {res.stderr}"


def test_static_security_invariants_and_semantic_anchors() -> None:
    forbidden_patterns = (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bnew\s+Function\b"),
        re.compile(r"\.innerHTML\b"),
        re.compile(r"\.outerHTML\b"),
        re.compile(r"\.insertAdjacentHTML\b"),
        re.compile(r"\bdocument\.write\b"),
    )
    allowed_urls = {
        "https://gemini.google.com/*",
        "https://claude.ai/*",
        "https://chatgpt.com/*",
        "https://*/*",
        "http://127.0.0.1/*",
        "http://localhost/*",
    }
    url_re = re.compile(r"https?://[^\s\"'`<>]+")

    for path in sorted(BADGE_DIR.iterdir()):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            assert not pat.search(text), f"Forbidden sink {pat.pattern} found in {path.name}"
        for match in url_re.finditer(text):
            url = html.unescape(match.group(0)).rstrip(".,);")
            if url in {"https://", "http://"} or "<APEX_MINI_TS_FQDN>" in url:
                continue
            assert url in allowed_urls, f"Unexpected external URL literal {url!r} in {path.name}"

        if path.suffix == ".js" and path.name != "service_worker.js":
            assert not re.search(r"\bfetch\s*\(", text), (
                f"Outbound fetch() is only allowed in service_worker.js, found in {path.name}"
            )

    content_js = (BADGE_DIR / "content.js").read_text(encoding="utf-8")
    assert "chrome.storage" not in content_js
    assert "KILL_TOKEN" not in content_js
    assert "killToken" not in content_js

    popup_html = (BADGE_DIR / "popup.html").read_text(encoding="utf-8")
    assert not re.search(r"\son[a-z]+\s*=", popup_html, re.IGNORECASE)
    assert '<script src="shared.js"></script>' in popup_html
    assert '<script src="popup.js"></script>' in popup_html
    # No inline <script> blocks.
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", popup_html, re.IGNORECASE)

    adapters_js = (BADGE_DIR / "adapters.js").read_text(encoding="utf-8")
    assert 'button[data-testid="response-copy-button"]' in adapters_js
    assert 'button[data-testid="response-regenerate-button"]' in adapters_js
    assert "aria-label" in adapters_js


def test_shared_stamp_parsing_matches_python_formatter() -> None:
    stamps_from_python = {
        "concrete": format_stamped_output("apex-eyes", "main", "README.md\n"),
        "detached": format_stamped_output("my.repo_1", "detached@abc1234", "diff body"),
        "workspace": format_stamped_output("workspace", "none", "Available repos"),
        "combined": "\n".join(
            [
                format_stamped_output("workspace", "none", "list"),
                format_stamped_output("repo-one", "feat/badge", "first"),
                format_stamped_output("repo-two", "main", "second"),
                format_stamped_output("workspace", "none", "trailing workspace"),
            ]
        ),
        "invalid_slugs": (
            "[apex-eyes · repo: ../escape · branch: main]\n"
            "[apex-eyes · repo: .. · branch: main]\n"
            "[apex-eyes · repo: . · branch: main]\n"
            "[apex-eyes · repo: good-repo · branch: release/v1]"
        ),
    }

    result = _run_node_json(
        """
        const fs = require("fs");
        const input = JSON.parse(fs.readFileSync(0, "utf8"));
        const shared = require("./shared.js");
        const out = {
          concrete: shared.pickActiveStamp(shared.parseApexEyesStamps(input.concrete)),
          detached: shared.pickActiveStamp(shared.parseApexEyesStamps(input.detached)),
          workspace: shared.pickActiveStamp(shared.parseApexEyesStamps(input.workspace)),
          combined: shared.pickActiveStamp(shared.parseApexEyesStamps(input.combined)),
          invalidSlugs: shared.parseApexEyesStamps(input.invalid_slugs),
          empty: shared.pickActiveStamp(shared.parseApexEyesStamps("plain assistant reply")),
        };
        process.stdout.write(JSON.stringify(out));
        """,
        stamps_from_python,
    )

    assert result["concrete"]["project"] == "apex-eyes"
    assert result["concrete"]["branch"] == "main"
    assert result["detached"]["project"] == "my.repo_1"
    assert result["detached"]["branch"] == "detached@abc1234"
    assert result["workspace"]["project"] == "workspace"
    assert result["workspace"]["branch"] == "none"
    # Concrete repo stamp wins over trailing generic workspace stamp.
    assert result["combined"]["project"] == "repo-two"
    assert result["combined"]["branch"] == "main"
    assert [item["project"] for item in result["invalidSlugs"]] == ["good-repo"]
    assert result["empty"] is None


def test_shared_origin_token_lru_and_title_helpers() -> None:
    result = _run_node_json(
        """
        const shared = require("./shared.js");

        const origins = {
          httpsPlain: shared.validateOrigin("https://eyes.example.test"),
          httpsPortSlash: shared.validateOrigin("https://eyes.example.test:8443/"),
          httpLoopbackIp: shared.validateOrigin("http://127.0.0.1:8788"),
          httpLocalhost: shared.validateOrigin("http://localhost:8788/"),
          httpRemote: shared.validateOrigin("http://eyes.example.test"),
          httpZero: shared.validateOrigin("http://0.0.0.0:8788"),
          withCreds: shared.validateOrigin("https://user:pass@eyes.example.test"),
          withPath: shared.validateOrigin("https://eyes.example.test/mcp"),
          withQuery: shared.validateOrigin("https://eyes.example.test/?a=1"),
          withHash: shared.validateOrigin("https://eyes.example.test/#top"),
          jsScheme: shared.validateOrigin("javascript:alert(1)"),
          badHostLabel: shared.validateOrigin("https://bad-.example.test"),
        };

        const tokens = {
          valid: shared.validateKillToken("test-kill-token-0123456789"),
          empty: shared.validateKillToken(""),
          space: shared.validateKillToken("token with space"),
          newline: shared.validateKillToken("token\\nline"),
          nonAscii: shared.validateKillToken("tok\\u00e9n"),
          tooLong: shared.validateKillToken("a".repeat(513)),
        };

        // LRU eviction + touch-on-get + malformed JSON recovery
        const backing = new Map();
        const storage = {
          getItem: (k) => (backing.has(k) ? backing.get(k) : null),
          setItem: (k, v) => backing.set(k, String(v)),
        };
        let tick = 100;
        const store = shared.createThreadRepoStore(storage, { maxEntries: 3, now: () => ++tick });
        store.set("gemini:t1", { project: "repo-1", branch: "main" });
        store.set("gemini:t2", { project: "repo-2", branch: "main" });
        store.set("gemini:t3", { project: "repo-3", branch: "main" });
        // Touch t1 so t2 becomes least-recently-used.
        const touched = store.get("gemini:t1");
        store.set("gemini:t4", { project: "repo-4", branch: "dev" });
        const afterEvict = {
          size: store.size(),
          t1: store.get("gemini:t1"),
          t2: store.get("gemini:t2"),
          t3: store.get("gemini:t3"),
          t4: store.get("gemini:t4"),
        };

        // Corrupt JSON recovery
        backing.set(shared.THREAD_REPO_STORAGE_KEY, "{not-valid-json");
        const corruptRecovered = store.get("gemini:t1");

        // Disabled/throwing localStorage recovery
        const brokenStore = shared.createThreadRepoStore({
          getItem() { throw new Error("SecurityError"); },
          setItem() { throw new Error("QuotaExceededError"); },
        });
        const brokenResult = {
          get: brokenStore.get("gemini:t1"),
          set: brokenStore.set("gemini:t1", { project: "repo-1", branch: "main" }),
        };

        const titles = {
          add: shared.formatPrefixedTitle("Gemini", "apex-eyes"),
          idempotent: shared.formatPrefixedTitle("[apex-eyes] Gemini", "apex-eyes"),
          switchRepo: shared.formatPrefixedTitle("[apex-eyes] Gemini", "other-repo"),
          stripAny: shared.stripTitlePrefix("[other-repo] Gemini"),
          stripExpectedMatch: shared.stripTitlePrefix("[apex-eyes] Gemini", "apex-eyes"),
          stripExpectedMismatch: shared.stripTitlePrefix("[RFC] Design doc", "apex-eyes"),
        };

        process.stdout.write(JSON.stringify({
          origins,
          tokens,
          touched,
          afterEvict,
          corruptRecovered,
          brokenResult,
          titles,
        }));
        """
    )

    assert result["origins"]["httpsPlain"] == {
        "ok": True,
        "origin": "https://eyes.example.test",
        "hostname": "eyes.example.test",
        "permissionPattern": "https://eyes.example.test/*",
    }
    assert result["origins"]["httpsPortSlash"] == {
        "ok": True,
        "origin": "https://eyes.example.test:8443",
        "hostname": "eyes.example.test",
        "permissionPattern": "https://eyes.example.test/*",
    }
    assert result["origins"]["httpLoopbackIp"] == {
        "ok": True,
        "origin": "http://127.0.0.1:8788",
        "hostname": "127.0.0.1",
        "permissionPattern": "http://127.0.0.1/*",
    }
    assert result["origins"]["httpLocalhost"] == {
        "ok": True,
        "origin": "http://localhost:8788",
        "hostname": "localhost",
        "permissionPattern": "http://localhost/*",
    }
    for key in (
        "httpRemote",
        "httpZero",
        "withCreds",
        "withPath",
        "withQuery",
        "withHash",
        "jsScheme",
        "badHostLabel",
    ):
        assert result["origins"][key]["ok"] is False, f"Expected {key} to fail validation"

    assert result["tokens"]["valid"]["ok"] is True
    for key in ("empty", "space", "newline", "nonAscii", "tooLong"):
        assert result["tokens"][key]["ok"] is False, f"Expected token case {key} to fail"

    assert result["touched"]["project"] == "repo-1"
    assert result["afterEvict"]["size"] == 3
    assert result["afterEvict"]["t1"]["project"] == "repo-1"
    assert result["afterEvict"]["t2"] is None
    assert result["afterEvict"]["t3"]["project"] == "repo-3"
    assert result["afterEvict"]["t4"]["project"] == "repo-4"
    assert result["corruptRecovered"] is None
    assert result["brokenResult"] == {"get": None, "set": False}

    assert result["titles"] == {
        "add": "[apex-eyes] Gemini",
        "idempotent": "[apex-eyes] Gemini",
        "switchRepo": "[other-repo] Gemini",
        "stripAny": "Gemini",
        "stripExpectedMatch": "Gemini",
        "stripExpectedMismatch": "[RFC] Design doc",
    }


def test_adapters_thread_ids_action_rows_and_multiturn_isolation() -> None:
    result = _run_node_json(
        """
        const adapters = require("./adapters.js");
        const shared = require("./shared.js");

        // Lightweight DOM mock supporting parentElement, children, attrs, contains, closest, QSA.
        function makeEl(tag, attrs = {}, text = "") {
          const el = {
            tagName: tag.toUpperCase(),
            attrs: { ...attrs },
            children: [],
            parentElement: null,
            _text: text,
            getAttribute(name) {
              return Object.prototype.hasOwnProperty.call(this.attrs, name)
                ? this.attrs[name]
                : null;
            },
            appendChild(child) {
              child.parentElement = this;
              this.children.push(child);
              return child;
            },
            contains(other) {
              let cur = other;
              while (cur) {
                if (cur === this) return true;
                cur = cur.parentElement;
              }
              return false;
            },
            closest(sel) {
              const tagTarget = sel.toUpperCase();
              let cur = this;
              while (cur) {
                if (cur.tagName === tagTarget) return cur;
                cur = cur.parentElement;
              }
              return null;
            },
            get textContent() {
              return this._text + this.children.map((c) => c.textContent).join("\\n");
            },
            querySelectorAll(selector) {
              const parts = selector.split(",").map((s) => s.trim());
              const out = [];
              function matchesOne(node, sel) {
                const testIdMatch = /^button\\[data-testid="([^"]+)"\\]$/.exec(sel);
                if (testIdMatch) {
                  return (
                    node.tagName === "BUTTON" &&
                    node.getAttribute("data-testid") === testIdMatch[1]
                  );
                }
                if (sel === "button[aria-label]") {
                  return node.tagName === "BUTTON" && node.getAttribute("aria-label") !== null;
                }
                return false;
              }
              function walk(node) {
                for (const child of node.children) {
                  if (parts.some((p) => matchesOne(child, p))) out.push(child);
                  walk(child);
                }
              }
              walk(this);
              return out;
            },
          };
          return el;
        }

        const gemini = adapters.resolveSiteAdapter("GEMINI.GOOGLE.COM");
        const claude = adapters.resolveSiteAdapter("claude.ai");
        const chatgpt = adapters.resolveSiteAdapter("chatgpt.com");
        const unknown = adapters.resolveSiteAdapter("example.com");

        const threadIds = {
          geminiApp: gemini.getThreadId({ pathname: "/app/abc123_def" }),
          geminiUserApp: gemini.getThreadId({ pathname: "/u/1/app/abc123" }),
          geminiGem: gemini.getThreadId({ pathname: "/gem/mygem/thread99" }),
          geminiUserGem: gemini.getThreadId({ pathname: "/u/0/gem/g1/t2" }),
          geminiNewChat: gemini.getThreadId({ pathname: "/app" }),
          geminiRoot: gemini.getThreadId({ pathname: "/" }),
          claudeChat: claude.getThreadId({ pathname: "/chat/c-9876" }),
          claudeNew: claude.getThreadId({ pathname: "/new" }),
          chatgptChat: chatgpt.getThreadId({ pathname: "/c/xyz-42" }),
          chatgptGpt: chatgpt.getThreadId({ pathname: "/g/g-custom/c/xyz-99" }),
          chatgptRoot: chatgpt.getThreadId({ pathname: "/" }),
        };

        // Build multi-turn Gemini DOM with primary data-testid anchors.
        const main = makeEl("main");
        const feed = makeEl("div");
        main.appendChild(feed);

        const turn1 = makeEl("div");
        const turn1Body = makeEl("div", {}, "[apex-eyes · repo: repo-alpha · branch: main]\\nok");
        const turn1Row = makeEl("div", { id: "row-1" });
        turn1Row.appendChild(makeEl("button", { "data-testid": "response-copy-button" }));
        turn1Row.appendChild(makeEl("button", { "data-testid": "response-regenerate-button" }));
        turn1.appendChild(turn1Body);
        turn1.appendChild(turn1Row);

        const turn2 = makeEl("div");
        const turn2Body = makeEl("div", {}, "[apex-eyes · repo: repo-beta · branch: feat/x]\\nok");
        const turn2Row = makeEl("div", { id: "row-2" });
        const copyWrap = makeEl("span");
        copyWrap.appendChild(makeEl("button", { "data-testid": "response-copy-button" }));
        turn2Row.appendChild(copyWrap);
        turn2Row.appendChild(makeEl("button", { "data-testid": "response-regenerate-button" }));
        turn2.appendChild(turn2Body);
        turn2.appendChild(turn2Row);

        feed.appendChild(turn1);
        feed.appendChild(turn2);

        const rows = gemini.findActionRows(main);
        const turnStamps = rows.map((row) => {
          const container = gemini.findResponseContainer(row, rows);
          const active = shared.pickActiveStamp(shared.parseApexEyesStamps(container.textContent));
          return {
            rowId: row.getAttribute("id"),
            project: active.project,
          };
        });

        // Build Gemini aria-label fallback DOM (no data-testid attributes).
        const fallbackMain = makeEl("main");
        const fbTurn = makeEl("div");
        const fbRow = makeEl("div", { id: "fb-row" });
        fbRow.appendChild(makeEl("button", { "aria-label": "Copy response" }));
        fbRow.appendChild(makeEl("button", { "aria-label": "Regenerate draft" }));
        fbTurn.appendChild(fbRow);
        fallbackMain.appendChild(fbTurn);
        const fallbackRows = gemini.findActionRows(fallbackMain).map((r) => r.getAttribute("id"));

        // ChatGPT DOM with tooltip <span> wrappers around copy/good/bad buttons.
        const gptMain = makeEl("main");
        const gptFeed = makeEl("div");
        gptMain.appendChild(gptFeed);

        function buildGptArticle(articleId, rowId, repoName) {
          const article = makeEl("article", { id: articleId });
          article.appendChild(
            makeEl("div", {}, `[apex-eyes · repo: ${repoName} · branch: main]\\ndetails`)
          );
          const actionBar = makeEl("div", { id: rowId });
          for (const testId of [
            "copy-turn-action-button",
            "good-response-turn-action-button",
            "bad-response-turn-action-button",
          ]) {
            const tooltipSpan = makeEl("span", { class: "tooltip-wrap" });
            tooltipSpan.appendChild(makeEl("button", { "data-testid": testId }));
            actionBar.appendChild(tooltipSpan);
          }
          article.appendChild(actionBar);
          return article;
        }

        gptFeed.appendChild(buildGptArticle("art-1", "gpt-row-1", "gpt-repo-one"));
        gptFeed.appendChild(buildGptArticle("art-2", "gpt-row-2", "gpt-repo-two"));

        const gptRows = chatgpt.findActionRows(gptMain);
        const gptTurnStamps = gptRows.map((row) => {
          const container = chatgpt.findResponseContainer(row, gptRows);
          const active = shared.pickActiveStamp(shared.parseApexEyesStamps(container.textContent));
          return {
            rowId: row.getAttribute("id"),
            containerId: container.getAttribute("id"),
            project: active ? active.project : null,
          };
        });

        process.stdout.write(JSON.stringify({
          resolved: [gemini.id, claude.id, chatgpt.id, unknown],
          threadIds,
          turnStamps,
          fallbackRows,
          gptRowCount: gptRows.length,
          gptTurnStamps,
        }));
        """
    )

    assert result["resolved"] == ["gemini", "claude", "chatgpt", None]
    assert result["threadIds"] == {
        "geminiApp": "gemini:abc123_def",
        "geminiUserApp": "gemini:abc123",
        "geminiGem": "gemini:thread99",
        "geminiUserGem": "gemini:t2",
        "geminiNewChat": None,
        "geminiRoot": None,
        "claudeChat": "claude:c-9876",
        "claudeNew": None,
        "chatgptChat": "chatgpt:xyz-42",
        "chatgptGpt": "chatgpt:xyz-99",
        "chatgptRoot": None,
    }
    assert result["turnStamps"] == [
        {"rowId": "row-1", "project": "repo-alpha"},
        {"rowId": "row-2", "project": "repo-beta"},
    ]
    assert result["fallbackRows"] == ["fb-row"]
    assert result["gptRowCount"] == 2
    assert result["gptTurnStamps"] == [
        {"rowId": "gpt-row-1", "containerId": "art-1", "project": "gpt-repo-one"},
        {"rowId": "gpt-row-2", "containerId": "art-2", "project": "gpt-repo-two"},
    ]


def test_content_kill_switch_state_machine() -> None:
    result = _run_node_json(
        """
        const content = require("./content.js");
        const shared = require("./shared.js");

        (async () => {
          const timers = new Map();
          let nextTimerId = 1;
          const setTimer = (fn, ms) => {
            const id = nextTimerId++;
            timers.set(id, { fn, ms });
            return id;
          };
          const clearTimer = (id) => {
            timers.delete(id);
          };
          const fireAllTimers = () => {
            const pending = Array.from(timers.entries());
            timers.clear();
            for (const [, entry] of pending) entry.fn();
          };

          // 1. Confirm timeout returns to idle after 3000ms without calling sendKill.
          let killCalls = 0;
          const ctrl1 = content.createKillSwitchController({
            sendKill: async () => { killCalls += 1; return { ok: true, status: 200 }; },
            setTimer,
            clearTimer,
          });
          const s0 = ctrl1.getState();
          const s1 = await ctrl1.handleClick();
          const confirmMs = Array.from(timers.values())[0].ms;
          fireAllTimers();
          const s2 = ctrl1.getState();

          // 2. Escape cancels confirming immediately.
          await ctrl1.handleClick();
          const sCancel = ctrl1.cancel();

          // 3. Double click triggers sendKill once and synchronizes sibling pill.
          let siblingSynced = false;
          const sibling = content.createKillSwitchController({
            sendKill: async () => ({ ok: true }),
            setTimer,
            clearTimer,
          });
          const ctrl2 = content.createKillSwitchController({
            sendKill: async () => { killCalls += 1; return { ok: true, status: 200 }; },
            setTimer,
            clearTimer,
            onGlobalStopped: () => {
              siblingSynced = true;
              sibling.markStopped();
            },
          });
          await ctrl2.handleClick();
          const sStopped = await ctrl2.handleClick();
          // Subsequent clicks while stopped are ignored.
          await ctrl2.handleClick();

          // 4. Honest error mappings and auto-reset to Off.
          const errorCases = [
            { ok: false, code: shared.KILL_ERROR_CODES.NOT_CONFIGURED },
            { ok: false, code: shared.KILL_ERROR_CODES.PERMISSION_DENIED },
            { ok: false, code: shared.KILL_ERROR_CODES.AUTH_ERROR, status: 401 },
            { ok: false, code: shared.KILL_ERROR_CODES.HTTP_ERROR, status: 502 },
            { ok: false, code: shared.KILL_ERROR_CODES.NETWORK_ERROR },
          ];
          const errorLabels = [];
          for (const resp of errorCases) {
            const c = content.createKillSwitchController({
              sendKill: async () => resp,
              setTimer,
              clearTimer,
            });
            await c.handleClick();
            const errState = await c.handleClick();
            errorLabels.push(errState.label);
            fireAllTimers();
            if (c.getState().status !== "idle") {
              throw new Error("Expected error state to reset to idle");
            }
          }

          process.stdout.write(JSON.stringify({
            initial: s0.label,
            confirming: s1.label,
            confirmMs,
            afterTimeout: s2.label,
            afterCancel: sCancel.label,
            killCalls,
            stopped: sStopped.label,
            siblingSynced,
            siblingStatus: sibling.getState().status,
            errorLabels,
          }));
        })();
        """
    )

    assert result["initial"] == "Off"
    assert result["confirming"] == "Kill Funnel?"
    assert result["confirmMs"] == 3000
    assert result["afterTimeout"] == "Off"
    assert result["afterCancel"] == "Off"
    assert result["killCalls"] == 1
    assert result["stopped"] == "Stopped"
    assert result["siblingSynced"] is True
    assert result["siblingStatus"] == "stopped"
    assert result["errorLabels"] == [
        "Setup needed",
        "Grant host",
        "Auth error",
        "Error 502",
        "Unreachable",
    ]


def test_service_worker_sender_validation_and_shutdown_requests() -> None:
    result = _run_node_json(
        """
        const sw = require("./service_worker.js");
        const shared = require("./shared.js");

        (async () => {
          const extId = "abcdefghijklmnopabcdefghijklmnop";
          const popupSender = { id: extId, url: `chrome-extension://${extId}/popup.html` };
          const optionsUiSender = {
            id: extId,
            tab: { id: 2 },
            url: `chrome-extension://${extId}/popup.html`,
          };
          const contentNoTabUrl = {
            id: extId,
            tab: { id: 1 },
            url: "https://gemini.google.com/app/t1",
          };
          const geminiTab = { id: extId, tab: { url: "https://gemini.google.com/app/t1" } };
          const claudeTab = { id: extId, tab: { url: "https://claude.ai/chat/c1" } };
          const wrongExt = { id: "other", tab: { url: "https://gemini.google.com/app/t1" } };
          const httpGemini = { id: extId, tab: { url: "http://gemini.google.com/app/t1" } };
          const evilTab = { id: extId, tab: { url: "https://evil.example/app/t1" } };
          const evilFrameInGeminiTab = {
            id: extId,
            tab: { id: 3, url: "https://gemini.google.com/app/t1" },
            url: "https://evil.example/frame",
          };
          const tabWithUrl = {
            id: extId,
            tab: { url: "https://gemini.google.com/app/t1" },
            url: "https://gemini.google.com/app/t1",
          };
          const senderChecks = {
            popupOk: sw.isAuthorizedSender(popupSender, extId),
            optionsUiKillOk: sw.isAuthorizedSender(optionsUiSender, extId),
            optionsUiStatusOk: sw.isExtensionPageSender(optionsUiSender, extId),
            contentNoTabUrlKillOk: sw.isAuthorizedSender(contentNoTabUrl, extId),
            contentNoTabUrlStatusDenied: sw.isExtensionPageSender(contentNoTabUrl, extId),
            geminiTabOk: sw.isAuthorizedSender(geminiTab, extId),
            claudeTabOk: sw.isAuthorizedSender(claudeTab, extId),
            wrongExtId: sw.isAuthorizedSender(wrongExt, extId),
            httpGeminiBad: sw.isAuthorizedSender(httpGemini, extId),
            evilTabBad: sw.isAuthorizedSender(evilTab, extId),
            evilFrameBad: sw.isAuthorizedSender(evilFrameInGeminiTab, extId),
            statusPopupOk: sw.isExtensionPageSender(popupSender, extId),
            statusTabDenied: sw.isExtensionPageSender(tabWithUrl, extId),
          };

          function makeStorage(data) {
            return {
              async get(keys) {
                const out = {};
                for (const k of keys) {
                  if (Object.prototype.hasOwnProperty.call(data, k)) out[k] = data[k];
                }
                return out;
              },
            };
          }

          const validStorage = makeStorage({
            [shared.STORAGE_KEYS.ORIGIN]: "https://eyes.example.test:8443",
            [shared.STORAGE_KEYS.KILL_TOKEN]: "fixture-kill-token-value",
          });

          // 1. Not configured
          let fetchCount = 0;
          const notConfigured = await sw.handleKillRequest({
            storage: makeStorage({}),
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { fetchCount += 1; throw new Error("should not fetch"); },
          });

          // 2. Permission denied (never calls fetch)
          let checkedPatterns = null;
          const permDenied = await sw.handleKillRequest({
            storage: validStorage,
            permissions: {
              async contains(q) {
                checkedPatterns = q.origins;
                return false;
              },
            },
            fetchImpl: async () => { fetchCount += 1; throw new Error("should not fetch"); },
          });

          // 3. Success 200 {"status": "shutting_down"}
          let capturedUrl = null;
          let capturedInit = null;
          const success = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async (url, init) => {
              capturedUrl = url;
              capturedInit = {
                method: init.method,
                headers: init.headers,
                cache: init.cache,
                credentials: init.credentials,
                redirect: init.redirect,
                hasSignal: Boolean(init.signal),
              };
              return { status: 200, async json() { return { status: "shutting_down" }; } };
            },
          });

          // 4. Unexpected 200 JSON payload rejected honestly
          const bad200 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 200, async json() { return { status: "ok" }; } }),
          });

          // 5. 401 and 403 mapped to AUTH_ERROR
          const auth401 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 401 }),
          });
          const auth403 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 403 }),
          });

          // 6. 502 mapped to HTTP_ERROR
          const err502 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 502 }),
          });

          // 7. Timeout abort mapped to NETWORK_ERROR
          const timeoutErr = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            timeoutMs: 15,
            fetchImpl: (_url, init) => new Promise((_resolve, reject) => {
              init.signal.addEventListener("abort", () => {
                const err = new Error("Aborted");
                err.name = "AbortError";
                reject(err);
              });
            }),
          });

          // 8. handleGetStatus never leaks plaintext killToken
          const statusRes = await sw.handleGetStatus({
            storage: validStorage,
            permissions: { async contains() { return true; } },
          });

          process.stdout.write(JSON.stringify({
            senderChecks,
            fetchCount,
            notConfigured,
            permDenied,
            checkedPatterns,
            success,
            capturedUrl,
            capturedInit,
            bad200,
            auth401,
            auth403,
            err502,
            timeoutErr,
            statusRes,
          }));
        })();
        """
    )

    assert result["senderChecks"] == {
        "popupOk": True,
        "optionsUiKillOk": True,
        "optionsUiStatusOk": True,
        "contentNoTabUrlKillOk": True,
        "contentNoTabUrlStatusDenied": False,
        "geminiTabOk": True,
        "claudeTabOk": True,
        "wrongExtId": False,
        "httpGeminiBad": False,
        "evilTabBad": False,
        "evilFrameBad": False,
        "statusPopupOk": True,
        "statusTabDenied": False,
    }
    assert result["fetchCount"] == 0
    assert result["notConfigured"]["ok"] is False
    assert result["notConfigured"]["code"] == "NOT_CONFIGURED"
    assert result["permDenied"]["ok"] is False
    assert result["permDenied"]["code"] == "PERMISSION_DENIED"
    assert result["checkedPatterns"] == ["https://eyes.example.test/*"]

    assert result["success"] == {"ok": True, "status": 200}
    assert result["capturedUrl"] == "https://eyes.example.test:8443/shutdown"
    assert result["capturedInit"] == {
        "method": "POST",
        "headers": {
            "Authorization": "Bearer fixture-kill-token-value",
            "Accept": "application/json",
        },
        "cache": "no-store",
        "credentials": "omit",
        "redirect": "error",
        "hasSignal": True,
    }

    assert result["bad200"]["ok"] is False
    assert result["bad200"]["code"] == "HTTP_ERROR"
    assert result["auth401"]["ok"] is False
    assert result["auth401"]["code"] == "AUTH_ERROR"
    assert result["auth401"]["status"] == 401
    assert result["auth403"]["ok"] is False
    assert result["auth403"]["code"] == "AUTH_ERROR"
    assert result["auth403"]["status"] == 403
    assert result["err502"]["ok"] is False
    assert result["err502"]["code"] == "HTTP_ERROR"
    assert result["err502"]["status"] == 502
    assert result["timeoutErr"]["ok"] is False
    assert result["timeoutErr"]["code"] == "NETWORK_ERROR"

    assert result["statusRes"] == {
        "ok": True,
        "configured": True,
        "origin": "https://eyes.example.test:8443",
        "permissionPattern": "https://eyes.example.test/*",
        "hasToken": True,
        "hasPermission": True,
    }
    assert "fixture-kill-token-value" not in json.dumps(result["statusRes"])


def test_content_pill_reconciliation_and_fallback_lifecycle() -> None:
    result = _run_node_json(
        """
        const shared = require("./shared.js");
        const adapters = require("./adapters.js");
        const content = require("./content.js");

        function createMockDom(initialTitle) {
          function makeNode(tag, attrs = {}, text = "") {
            const node = {
              tagName: tag.toUpperCase(),
              attrs: { ...attrs },
              children: [],
              parentElement: null,
              shadowRoot: null,
              className: "",
              title: "",
              type: "",
              disabled: false,
              _text: text,
              _listeners: {},
              get parentNode() {
                return this.parentElement;
              },
              get isConnected() {
                let cur = this;
                while (cur) {
                  if (cur === doc.body) return true;
                  cur = cur.parentElement;
                }
                return false;
              },
              getAttribute(name) {
                return Object.prototype.hasOwnProperty.call(this.attrs, name)
                  ? this.attrs[name]
                  : null;
              },
              setAttribute(name, val) {
                this.attrs[name] = String(val);
              },
              appendChild(child) {
                child.parentElement = this;
                this.children.push(child);
                return child;
              },
              removeChild(child) {
                const idx = this.children.indexOf(child);
                if (idx !== -1) {
                  this.children.splice(idx, 1);
                  child.parentElement = null;
                }
                return child;
              },
              attachShadow() {
                const sr = makeNode("shadow-root");
                this.shadowRoot = sr;
                return sr;
              },
              addEventListener(type, fn) {
                if (!this._listeners[type]) this._listeners[type] = [];
                this._listeners[type].push(fn);
              },
              contains(other) {
                let cur = other;
                while (cur) {
                  if (cur === this) return true;
                  cur = cur.parentElement;
                }
                return false;
              },
              closest(sel) {
                const target = sel.toUpperCase();
                let cur = this;
                while (cur) {
                  if (cur.tagName === target) return cur;
                  cur = cur.parentElement;
                }
                return null;
              },
              get textContent() {
                return this._text + this.children.map((c) => c.textContent).join("\\n");
              },
              set textContent(val) {
                this._text = String(val);
                this.children = [];
              },
              querySelectorAll(selector) {
                const parts = selector.split(",").map((s) => s.trim());
                const out = [];
                function matchesOne(el, sel) {
                  const m = /^button\\[data-testid="([^"]+)"\\]$/.exec(sel);
                  if (m) {
                    return el.tagName === "BUTTON" && el.getAttribute("data-testid") === m[1];
                  }
                  if (sel === "button[aria-label]") {
                    return el.tagName === "BUTTON" && el.getAttribute("aria-label") !== null;
                  }
                  return false;
                }
                function walk(el) {
                  for (const child of el.children) {
                    if (parts.some((p) => matchesOne(child, p))) out.push(child);
                    walk(child);
                  }
                }
                walk(this);
                return out;
              },
            };
            return node;
          }

          const body = makeNode("body");
          const doc = {
            title: initialTitle,
            body,
            createElement(tag) {
              return makeNode(tag);
            },
            querySelectorAll(sel) {
              return body.querySelectorAll(sel);
            },
          };
          return { doc, makeNode };
        }

        function appendGeminiTurn(makeNode, feed, rowId, bodyText) {
          const turn = makeNode("div");
          const bodyEl = makeNode("div", {}, bodyText);
          const row = makeNode("div", { id: rowId });
          row.appendChild(makeNode("button", { "data-testid": "response-copy-button" }));
          row.appendChild(makeNode("button", { "data-testid": "response-regenerate-button" }));
          turn.appendChild(bodyEl);
          turn.appendChild(row);
          feed.appendChild(turn);
          return { turn, bodyEl, row };
        }

        (async () => {
          const { doc, makeNode } = createMockDom("Gemini");
          const main = makeNode("main");
          const feed = makeNode("div");
          main.appendChild(feed);
          doc.body.appendChild(main);

          const win = { location: { hostname: "gemini.google.com", pathname: "/app/thread-1" } };
          const backing = new Map();
          let setItemCalls = 0;
          const storage = {
            getItem: (k) => (backing.has(k) ? backing.get(k) : null),
            setItem: (k, v) => {
              setItemCalls += 1;
              backing.set(k, String(v));
            },
          };
          const threadStore = shared.createThreadRepoStore(storage);
          threadStore.set("gemini:thread-1", { project: "cached-repo", branch: "main" });
          const initialSetCalls = setItemCalls;

          const timers = new Map();
          let nextTimerId = 1;
          const pageCtrl = content.createPageBadgeController({
            adapter: adapters.resolveSiteAdapter("gemini.google.com"),
            doc,
            win,
            threadStore,
            sendKill: async () => ({ ok: true, status: 200 }),
            setTimer: (fn, ms) => {
              const id = nextTimerId++;
              timers.set(id, { fn, ms });
              return id;
            },
            clearTimer: (id) => timers.delete(id),
          });

          const summarize = () =>
            pageCtrl.getActiveRecords().map((r) => ({
              rowId: r.actionRow.getAttribute("id"),
              project: r.project,
              fromFallback: r.fromFallback,
              status: r.controller.getState().status,
              badgeCount: r.actionRow.children.filter(
                (c) => c.getAttribute(adapters.BADGE_ATTR) === "1"
              ).length,
            }));

          // 1. Multiple non-stamped turns under fallback -> single pill on latestRow.
          const t1 = appendGeminiTurn(makeNode, feed, "row-1", "plain response 1");
          pageCtrl.scanPage();
          const afterFb1 = summarize();

          const t2 = appendGeminiTurn(makeNode, feed, "row-2", "plain response 2");
          pageCtrl.scanPage();
          const afterFb2 = summarize();

          // Start 3s confirmation on latestRow (row-2), then rescan: controller stays confirming.
          const fb2Record = pageCtrl.getPillRecord(t2.row);
          await fb2Record.controller.handleClick();
          pageCtrl.scanPage();
          const afterRescanDuringConfirm = {
            sameRecord: pageCtrl.getPillRecord(t2.row) === fb2Record,
            status: fb2Record.controller.getState().status,
            records: summarize(),
          };

          // 2. Live stamp on row-3 -> row-2 fallback pill removed, only row-3 remains.
          const t3 = appendGeminiTurn(
            makeNode,
            feed,
            "row-3",
            "[apex-eyes · repo: live-repo · branch: feat/badge]\\nok"
          );
          pageCtrl.scanPage();
          const afterLive3 = summarize();
          const titleAfterLive3 = doc.title;
          const setCallsAfterFirstLive = setItemCalls - initialSetCalls;

          // Repeated scan with identical live stamp does not rewrite localStorage.
          pageCtrl.scanPage();
          const setCallsAfterRepeatScan = setItemCalls - initialSetCalls;

          // 3. Second live stamp on row-4, then row-3 regenerates without a stamp.
          const t4 = appendGeminiTurn(
            makeNode,
            feed,
            "row-4",
            "[apex-eyes · repo: second-repo · branch: main]\\nok"
          );
          pageCtrl.scanPage();
          t3.bodyEl.textContent = "regenerated without any stamp";
          pageCtrl.scanPage();
          const afterRow3Regen = summarize();
          const row3Badges = t3.row.children.filter(
            (c) => c.getAttribute(adapters.BADGE_ATTR) === "1"
          ).length;

          // 4. Unmapped thread (/app): sole stamped row loses stamp -> clear pill & title.
          win.location.pathname = "/app";
          t4.bodyEl.textContent = "plain text after regenerate";
          pageCtrl.scanPage();
          const afterUnmappedClear = {
            records: summarize(),
            title: doc.title,
            row4Badges: t4.row.children.filter(
              (c) => c.getAttribute(adapters.BADGE_ATTR) === "1"
            ).length,
          };

          process.stdout.write(JSON.stringify({
            afterFb1,
            afterFb2,
            afterRescanDuringConfirm,
            afterLive3,
            titleAfterLive3,
            setCallsDeltaOnRepeat: setCallsAfterRepeatScan - setCallsAfterFirstLive,
            afterRow3Regen,
            row3Badges,
            afterUnmappedClear,
          }));
        })();
        """
    )

    assert result["afterFb1"] == [
        {
            "rowId": "row-1",
            "project": "cached-repo",
            "fromFallback": True,
            "status": "idle",
            "badgeCount": 1,
        }
    ]
    assert result["afterFb2"] == [
        {
            "rowId": "row-2",
            "project": "cached-repo",
            "fromFallback": True,
            "status": "idle",
            "badgeCount": 1,
        }
    ]
    assert result["afterRescanDuringConfirm"]["sameRecord"] is True
    assert result["afterRescanDuringConfirm"]["status"] == "confirming"
    assert len(result["afterRescanDuringConfirm"]["records"]) == 1

    assert result["afterLive3"] == [
        {
            "rowId": "row-3",
            "project": "live-repo",
            "fromFallback": False,
            "status": "idle",
            "badgeCount": 1,
        }
    ]
    assert result["titleAfterLive3"] == "[live-repo] Gemini"
    assert result["setCallsDeltaOnRepeat"] == 0

    assert result["afterRow3Regen"] == [
        {
            "rowId": "row-4",
            "project": "second-repo",
            "fromFallback": False,
            "status": "idle",
            "badgeCount": 1,
        }
    ]
    assert result["row3Badges"] == 0
    assert result["afterUnmappedClear"] == {
        "records": [],
        "title": "Gemini",
        "row4Badges": 0,
    }


def test_popup_clears_confirmation_message_on_timeout() -> None:
    result = _run_node_json(
        """
        const fs = require("fs");
        const vm = require("vm");
        const sharedCode = fs.readFileSync("./shared.js", "utf8");
        const popupCode = fs.readFileSync("./popup.js", "utf8");

        function makeEl(id) {
          const attrs = {};
          const listeners = {};
          return {
            id,
            value: "",
            textContent: "",
            disabled: false,
            setAttribute(k, v) { attrs[k] = String(v); },
            getAttribute(k) {
              return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null;
            },
            removeAttribute(k) { delete attrs[k]; },
            addEventListener(type, fn) {
              if (!listeners[type]) listeners[type] = [];
              listeners[type].push(fn);
            },
            click() {
              for (const fn of listeners.click || []) fn({});
            },
          };
        }

        const elements = {
          "config-form": makeEl("config-form"),
          "origin-input": makeEl("origin-input"),
          "token-input": makeEl("token-input"),
          "token-hint": makeEl("token-hint"),
          "clear-btn": makeEl("clear-btn"),
          "status-chip": makeEl("status-chip"),
          "status-message": makeEl("status-message"),
          "kill-btn": makeEl("kill-btn"),
        };
        const docListeners = {};
        const timers = new Map();
        let nextTimerId = 1;

        const sandbox = {
          URL,
          setTimeout(fn, ms) {
            const id = nextTimerId++;
            timers.set(id, { fn, ms });
            return id;
          },
          clearTimeout(id) {
            timers.delete(id);
          },
          document: {
            getElementById: (id) => elements[id] || null,
            addEventListener(type, fn) {
              if (!docListeners[type]) docListeners[type] = [];
              docListeners[type].push(fn);
            },
          },
          chrome: {
            runtime: {
              lastError: null,
              sendMessage(payload, cb) {
                if (payload.type === sandbox.ApexEyesShared.MSG.GET_STATUS) {
                  cb({
                    ok: true,
                    configured: true,
                    origin: "https://eyes.example.test",
                    hasToken: true,
                    hasPermission: true,
                  });
                  return;
                }
                cb({ ok: true, status: 200 });
              },
            },
            storage: {
              local: { get: async () => ({}), set: async () => {}, remove: async () => {} },
            },
            permissions: { request: async () => true, remove: async () => true },
          },
        };
        sandbox.globalThis = sandbox;
        sandbox.self = sandbox;

        const ctx = vm.createContext(sandbox);
        vm.runInContext(sharedCode, ctx, { filename: "shared.js" });
        vm.runInContext(popupCode, ctx, { filename: "popup.js" });

        // Click 1 enters confirming and shows confirmation prompt.
        elements["kill-btn"].click();
        const duringConfirm = {
          btnText: elements["kill-btn"].textContent,
          msg: elements["status-message"].textContent,
        };

        // Fire 3s timer -> transitions back to idle and clears stale confirmation message.
        for (const [, entry] of Array.from(timers.entries())) {
          timers.clear();
          entry.fn();
        }
        const afterTimeout = {
          btnText: elements["kill-btn"].textContent,
          msg: elements["status-message"].textContent,
        };

        // Click 1 then Escape -> shows explicit cancel message.
        elements["kill-btn"].click();
        for (const fn of docListeners.keydown || []) fn({ key: "Escape" });
        const afterEscape = {
          btnText: elements["kill-btn"].textContent,
          msg: elements["status-message"].textContent,
        };

        process.stdout.write(JSON.stringify({ duringConfirm, afterTimeout, afterEscape }));
        """
    )

    assert result["duringConfirm"]["btnText"] == "Kill Funnel?"
    assert "Click again within 3s" in result["duringConfirm"]["msg"]
    assert result["afterTimeout"] == {"btnText": "Off", "msg": ""}
    assert result["afterEscape"] == {
        "btnText": "Off",
        "msg": "Kill switch confirmation cancelled.",
    }
