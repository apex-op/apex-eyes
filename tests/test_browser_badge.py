"""Deterministic offline tests for the unpacked Brave MV3 toolbar-first widget."""

from __future__ import annotations

import html
import json
import re
import shutil
import struct
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BADGE_DIR = REPO_ROOT / "browser-badge"
ICONS_DIR = BADGE_DIR / "icons"
NODE_BIN = shutil.which("node")

JS_FILES = (
    "shared.js",
    "service_worker.js",
    "popup.js",
)
ICON_SIZES = (16, 32, 48, 128)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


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


def test_manifest_v3_schema_icons_and_zero_content_scripts() -> None:
    manifest_path = BADGE_DIR / "manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected_version = pyproject["project"]["version"]

    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "apex-eyes"
    assert manifest["version"] == expected_version
    assert manifest["permissions"] == ["storage"]
    assert "host_permissions" not in manifest
    assert manifest["optional_host_permissions"] == [
        "https://*/*",
        "http://127.0.0.1/*",
        "http://localhost/*",
    ]
    assert "<all_urls>" not in json.dumps(manifest)

    # Zero content_scripts & legacy third-party injection files deleted (DEC-011).
    assert "content_scripts" not in manifest
    assert not (BADGE_DIR / "content.js").exists()
    assert not (BADGE_DIR / "adapters.js").exists()

    assert manifest["background"] == {"service_worker": "service_worker.js"}
    assert (BADGE_DIR / "service_worker.js").is_file()

    expected_icons = {str(size): f"icons/icon-{size}.png" for size in ICON_SIZES}
    assert manifest["icons"] == expected_icons
    assert manifest["action"]["default_icon"] == expected_icons
    assert manifest["action"]["default_popup"] == "popup.html"
    assert manifest["options_ui"]["page"] == "popup.html"
    assert (BADGE_DIR / "popup.html").is_file()

    # Verify PNG signature and exact IHDR width/height for every generated icon.
    for size in ICON_SIZES:
        icon_path = ICONS_DIR / f"icon-{size}.png"
        assert icon_path.is_file(), f"Missing icon {icon_path}"
        data = icon_path.read_bytes()
        assert data.startswith(PNG_SIGNATURE), f"{icon_path.name} missing PNG signature"
        assert data[12:16] == b"IHDR", f"{icon_path.name} missing IHDR chunk"
        width, height = struct.unpack(">II", data[16:24])
        assert (width, height) == (size, size), (
            f"{icon_path.name} expected {size}x{size}, got {width}x{height}"
        )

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


def test_static_security_invariants_and_apex_slate_theme() -> None:
    forbidden_patterns = (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bnew\s+Function\b"),
        re.compile(r"\.innerHTML\b"),
        re.compile(r"\.outerHTML\b"),
        re.compile(r"\.insertAdjacentHTML\b"),
        re.compile(r"\bdocument\.write\b"),
        re.compile(r"\bsetInterval\s*\("),
        re.compile(r"\bchrome\.alarms\b"),
    )
    forbidden_chat_domains = ("gemini.google.com", "claude.ai", "chatgpt.com")
    allowed_urls = {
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
            assert not pat.search(text), f"Forbidden pattern {pat.pattern} found in {path.name}"
        for domain in forbidden_chat_domains:
            assert domain not in text, f"Legacy third-party domain {domain!r} found in {path.name}"
        for match in url_re.finditer(text):
            url = html.unescape(match.group(0)).rstrip(".,);")
            if url in {"https://", "http://"} or "<APEX_MINI_TS_FQDN>" in url:
                continue
            assert url in allowed_urls, f"Unexpected external URL literal {url!r} in {path.name}"

        if path.suffix == ".js" and path.name != "service_worker.js":
            assert not re.search(r"\bfetch\s*\(", text), (
                f"Outbound fetch() is only allowed in service_worker.js, found in {path.name}"
            )

    popup_html = (BADGE_DIR / "popup.html").read_text(encoding="utf-8")
    assert not re.search(r"\son[a-z]+\s*=", popup_html, re.IGNORECASE)
    assert '<script src="shared.js"></script>' in popup_html
    assert '<script src="popup.js"></script>' in popup_html
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", popup_html, re.IGNORECASE)

    # Verify Apex Slate dark-first palette tokens, brand lockup, and reduced-motion rule.
    for token in (
        "#0B0F17",
        "#131A26",
        "#0E1420",
        "#F1F5F9",
        "#76B9FF",
        "#2E70EB",
        "#1D58D8",
        "#34D399",
        "#FBBF24",
        "#FB7185",
        "prefers-reduced-motion",
        'src="icons/icon-48.png"',
        "APEX-EYES",
    ):
        assert token in popup_html, f"Expected Apex Slate token/element {token!r} in popup.html"


def test_shared_validators_and_kill_switch_state_machine() -> None:
    result = _run_node_json(
        """
        const shared = require("./shared.js");

        (async () => {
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

          const slugs = {
            good: shared.isValidRepoSlug("apex-eyes"),
            dotted: shared.isValidRepoSlug("my.repo_1"),
            dot: shared.isValidRepoSlug("."),
            dotdot: shared.isValidRepoSlug(".."),
            slash: shared.isValidRepoSlug("a/b"),
            space: shared.isValidRepoSlug("a b"),
            empty: shared.isValidRepoSlug(""),
          };

          // Dead in-page helpers must be removed.
          const legacyRemoved = {
            parseApexEyesStamps: typeof shared.parseApexEyesStamps,
            createThreadRepoStore: typeof shared.createThreadRepoStore,
            formatPrefixedTitle: typeof shared.formatPrefixedTitle,
          };

          // Kill switch controller state machine.
          const timers = new Map();
          let nextTimerId = 1;
          const setTimer = (fn, ms) => {
            const id = nextTimerId++;
            timers.set(id, { fn, ms });
            return id;
          };
          const clearTimer = (id) => timers.delete(id);
          const fireAllTimers = () => {
            const pending = Array.from(timers.entries());
            timers.clear();
            for (const [, entry] of pending) entry.fn();
          };

          let killCalls = 0;
          const ctrl1 = shared.createKillSwitchController({
            sendKill: async () => { killCalls += 1; return { ok: true, status: 200 }; },
            setTimer,
            clearTimer,
          });
          const initial = ctrl1.getState().label;
          const confirming = (await ctrl1.handleClick()).label;
          const confirmMs = Array.from(timers.values())[0].ms;
          fireAllTimers();
          const afterTimeout = ctrl1.getState().label;

          await ctrl1.handleClick();
          const afterCancel = ctrl1.cancel().label;

          let stoppedCallbackFired = false;
          const ctrl2 = shared.createKillSwitchController({
            sendKill: async () => { killCalls += 1; return { ok: true, status: 200 }; },
            setTimer,
            clearTimer,
            onGlobalStopped: () => { stoppedCallbackFired = true; },
          });
          await ctrl2.handleClick();
          const stopped = (await ctrl2.handleClick()).label;
          await ctrl2.handleClick();

          const errorCases = [
            { ok: false, code: shared.KILL_ERROR_CODES.NOT_CONFIGURED },
            { ok: false, code: shared.KILL_ERROR_CODES.PERMISSION_DENIED },
            { ok: false, code: shared.KILL_ERROR_CODES.AUTH_ERROR, status: 401 },
            { ok: false, code: shared.KILL_ERROR_CODES.HTTP_ERROR, status: 502 },
            { ok: false, code: shared.KILL_ERROR_CODES.NETWORK_ERROR },
          ];
          const errorLabels = [];
          for (const resp of errorCases) {
            const c = shared.createKillSwitchController({
              sendKill: async () => resp,
              setTimer,
              clearTimer,
            });
            await c.handleClick();
            const errState = await c.handleClick();
            errorLabels.push(errState.label);
            fireAllTimers();
            if (c.getState().status !== "idle" || c.getState().label !== "Kill Switch") {
              throw new Error("Expected error state to reset to idle Kill Switch");
            }
          }

          process.stdout.write(JSON.stringify({
            origins,
            tokens,
            slugs,
            legacyRemoved,
            statusTimeoutMs: shared.STATUS_TIMEOUT_MS,
            initial,
            confirming,
            confirmMs,
            afterTimeout,
            afterCancel,
            killCalls,
            stopped,
            stoppedCallbackFired,
            errorLabels,
          }));
        })();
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
        assert result["origins"][key]["ok"] is False

    assert result["tokens"]["valid"]["ok"] is True
    for key in ("empty", "space", "newline", "nonAscii", "tooLong"):
        assert result["tokens"][key]["ok"] is False

    assert result["slugs"] == {
        "good": True,
        "dotted": True,
        "dot": False,
        "dotdot": False,
        "slash": False,
        "space": False,
        "empty": False,
    }
    assert result["legacyRemoved"] == {
        "parseApexEyesStamps": "undefined",
        "createThreadRepoStore": "undefined",
        "formatPrefixedTitle": "undefined",
    }
    assert result["statusTimeoutMs"] == 5000
    assert result["initial"] == "Kill Switch"
    assert result["confirming"] == "Confirm Kill?"
    assert result["confirmMs"] == 3000
    assert result["afterTimeout"] == "Kill Switch"
    assert result["afterCancel"] == "Kill Switch"
    assert result["killCalls"] == 1
    assert result["stopped"] == "Stopped"
    assert result["stoppedCallbackFired"] is True
    assert result["errorLabels"] == [
        "Setup needed",
        "Grant host",
        "Auth error",
        "Error 502",
        "Unreachable",
    ]


def test_service_worker_sender_isolation_live_status_and_shutdown() -> None:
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
          const webTabSender = {
            id: extId,
            tab: { id: 1, url: "https://example.test/app/t1" },
            url: "https://example.test/app/t1",
          };
          const wrongExtPopup = {
            id: "otherextensionidotherextensionid",
            url: `chrome-extension://${extId}/popup.html`,
          };
          const foreignExtUrl = {
            id: extId,
            url: "chrome-extension://otherextensionidotherextensionid/popup.html",
          };
          const senderChecks = {
            popupExtOk: sw.isExtensionPageSender(popupSender, extId),
            popupAuthOk: sw.isAuthorizedSender(popupSender, extId),
            optionsExtOk: sw.isExtensionPageSender(optionsUiSender, extId),
            webTabDeniedExt: sw.isExtensionPageSender(webTabSender, extId),
            webTabDeniedAuth: sw.isAuthorizedSender(webTabSender, extId),
            wrongExtDenied: sw.isExtensionPageSender(wrongExtPopup, extId),
            foreignUrlDenied: sw.isExtensionPageSender(foreignExtUrl, extId),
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

          // --- GET /status (handleLiveStatusRequest) ---
          let liveFetchCount = 0;
          const liveNotConfigured = await sw.handleLiveStatusRequest({
            storage: makeStorage({}),
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { liveFetchCount += 1; throw new Error("should not fetch"); },
          });
          const livePermDenied = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return false; } },
            fetchImpl: async () => { liveFetchCount += 1; throw new Error("should not fetch"); },
          });

          let liveCapturedUrl = null;
          let liveCapturedInit = null;
          const liveSuccess = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async (url, init) => {
              liveCapturedUrl = url;
              liveCapturedInit = {
                method: init.method,
                headers: init.headers,
                cache: init.cache,
                credentials: init.credentials,
                redirect: init.redirect,
                hasSignal: Boolean(init.signal),
              };
              return {
                status: 200,
                async json() {
                  return {
                    active: true,
                    repos: ["zeta-repo", "../escape", "alpha-repo", "alpha-repo", "", 42],
                  };
                },
              };
            },
          });

          const liveBad200 = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({
              status: 200,
              async json() { return { active: "yes", repos: "not-array" }; },
            }),
          });

          const liveAuth401 = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 401 }),
          });
          const liveAuth403 = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 403 }),
          });
          const liveErr502 = await sw.handleLiveStatusRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 502 }),
          });
          const liveTimeout = await sw.handleLiveStatusRequest({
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

          // --- POST /shutdown (handleKillRequest) ---
          let killFetchCount = 0;
          const killNotConfigured = await sw.handleKillRequest({
            storage: makeStorage({}),
            permissions: { async contains() { return true; } },
            fetchImpl: async () => { killFetchCount += 1; throw new Error("should not fetch"); },
          });
          const killPermDenied = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return false; } },
            fetchImpl: async () => { killFetchCount += 1; throw new Error("should not fetch"); },
          });

          let killCapturedUrl = null;
          let killCapturedInit = null;
          const killSuccess = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async (url, init) => {
              killCapturedUrl = url;
              killCapturedInit = {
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
          const killBad200 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 200, async json() { return { status: "ok" }; } }),
          });
          const killAuth403 = await sw.handleKillRequest({
            storage: validStorage,
            permissions: { async contains() { return true; } },
            fetchImpl: async () => ({ status: 403 }),
          });

          // --- handleGetStatus never echoes plaintext kill token ---
          const localStatus = await sw.handleGetStatus({
            storage: validStorage,
            permissions: { async contains() { return true; } },
          });

          process.stdout.write(JSON.stringify({
            senderChecks,
            liveFetchCount,
            liveNotConfigured,
            livePermDenied,
            liveSuccess,
            liveCapturedUrl,
            liveCapturedInit,
            liveBad200,
            liveAuth401,
            liveAuth403,
            liveErr502,
            liveTimeout,
            killFetchCount,
            killNotConfigured,
            killPermDenied,
            killSuccess,
            killCapturedUrl,
            killCapturedInit,
            killBad200,
            killAuth403,
            localStatus,
          }));
        })();
        """
    )

    assert result["senderChecks"] == {
        "popupExtOk": True,
        "popupAuthOk": True,
        "optionsExtOk": True,
        "webTabDeniedExt": False,
        "webTabDeniedAuth": False,
        "wrongExtDenied": False,
        "foreignUrlDenied": False,
    }
    assert result["liveFetchCount"] == 0
    assert result["liveNotConfigured"]["code"] == "NOT_CONFIGURED"
    assert result["livePermDenied"]["code"] == "PERMISSION_DENIED"
    assert result["liveSuccess"] == {
        "ok": True,
        "active": True,
        "repos": ["alpha-repo", "zeta-repo"],
        "status": 200,
    }
    assert result["liveCapturedUrl"] == "https://eyes.example.test:8443/status"
    assert result["liveCapturedInit"] == {
        "method": "GET",
        "headers": {
            "Authorization": "Bearer fixture-kill-token-value",
            "Accept": "application/json",
        },
        "cache": "no-store",
        "credentials": "omit",
        "redirect": "error",
        "hasSignal": True,
    }
    assert result["liveBad200"]["ok"] is False
    assert result["liveBad200"]["code"] == "HTTP_ERROR"
    assert result["liveAuth401"]["code"] == "AUTH_ERROR"
    assert result["liveAuth401"]["status"] == 401
    assert result["liveAuth403"]["code"] == "AUTH_ERROR"
    assert result["liveAuth403"]["status"] == 403
    assert result["liveErr502"]["code"] == "HTTP_ERROR"
    assert result["liveErr502"]["status"] == 502
    assert result["liveTimeout"]["code"] == "NETWORK_ERROR"

    assert result["killFetchCount"] == 0
    assert result["killNotConfigured"]["code"] == "NOT_CONFIGURED"
    assert result["killPermDenied"]["code"] == "PERMISSION_DENIED"
    assert result["killSuccess"] == {"ok": True, "status": 200}
    assert result["killCapturedUrl"] == "https://eyes.example.test:8443/shutdown"
    assert result["killCapturedInit"] == {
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
    assert result["killBad200"]["code"] == "HTTP_ERROR"
    assert result["killAuth403"]["code"] == "AUTH_ERROR"

    assert result["localStatus"] == {
        "ok": True,
        "configured": True,
        "origin": "https://eyes.example.test:8443",
        "permissionPattern": "https://eyes.example.test/*",
        "hasToken": True,
        "hasPermission": True,
    }
    assert "fixture-kill-token-value" not in json.dumps(result["localStatus"])


def test_popup_one_click_save_settings_collapse_live_status_and_kill_switch() -> None:
    result = _run_node_json(
        """
        const fs = require("fs");
        const vm = require("vm");
        const sharedCode = fs.readFileSync("./shared.js", "utf8");
        const popupCode = fs.readFileSync("./popup.js", "utf8");

        function makeEl(id, tag = "div") {
          const attrs = {};
          const listeners = {};
          const el = {
            id,
            tagName: tag.toUpperCase(),
            className: "",
            value: "",
            textContent: "",
            disabled: false,
            hidden: false,
            children: [],
            get firstChild() {
              return this.children.length > 0 ? this.children[0] : null;
            },
            appendChild(child) {
              this.children.push(child);
              return child;
            },
            removeChild(child) {
              const idx = this.children.indexOf(child);
              if (idx !== -1) this.children.splice(idx, 1);
              return child;
            },
            setAttribute(k, v) { attrs[k] = String(v); },
            getAttribute(k) {
              return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null;
            },
            removeAttribute(k) { delete attrs[k]; },
            addEventListener(type, fn) {
              if (!listeners[type]) listeners[type] = [];
              listeners[type].push(fn);
            },
            async dispatch(type, evt = {}) {
              for (const fn of listeners[type] || []) {
                await fn(evt);
              }
            },
          };
          return el;
        }

        function createPopupHarness({
          initialStorage = {},
          initialPermissions = [],
          liveResponse,
          killResponse,
          onPermRequest,
        }) {
          const storageData = { ...initialStorage };
          const grantedPerms = new Set(initialPermissions);
          const events = [];
          const timers = new Map();
          let nextTimerId = 1;
          let liveCalls = 0;

          const elements = {
            "config-form": makeEl("config-form", "form"),
            "settings-panel": makeEl("settings-panel", "section"),
            "settings-toggle": makeEl("settings-toggle", "button"),
            "origin-input": makeEl("origin-input", "input"),
            "token-input": makeEl("token-input", "input"),
            "token-hint": makeEl("token-hint", "div"),
            "clear-btn": makeEl("clear-btn", "button"),
            "refresh-btn": makeEl("refresh-btn", "button"),
            "status-chip": makeEl("status-chip", "span"),
            "status-chip-label": makeEl("status-chip-label", "span"),
            "origin-caption": makeEl("origin-caption", "p"),
            "repos-list": makeEl("repos-list", "div"),
            "repos-empty": makeEl("repos-empty", "p"),
            "status-message": makeEl("status-message", "p"),
            "kill-btn": makeEl("kill-btn", "button"),
          };
          const docListeners = {};

          const sandbox = {
            URL,
            setTimeout(fn, ms) {
              const id = nextTimerId++;
              timers.set(id, { fn, ms });
              return id;
            },
            clearTimeout(id) { timers.delete(id); },
            document: {
              getElementById: (id) => elements[id] || null,
              createElement: (tag) => makeEl("", tag),
              addEventListener(type, fn) {
                if (!docListeners[type]) docListeners[type] = [];
                docListeners[type].push(fn);
              },
            },
            chrome: {
              runtime: {
                lastError: null,
                sendMessage(payload, cb) {
                  const shared = sandbox.ApexEyesShared;
                  if (payload.type === shared.MSG.GET_STATUS) {
                    const rawOrigin = storageData[shared.STORAGE_KEYS.ORIGIN] || "";
                    const rawToken = storageData[shared.STORAGE_KEYS.KILL_TOKEN] || "";
                    const oCheck = shared.validateOrigin(rawOrigin);
                    const tCheck = shared.validateKillToken(rawToken);
                    const hasPerm = oCheck.ok && grantedPerms.has(oCheck.permissionPattern);
                    cb({
                      ok: true,
                      configured: oCheck.ok && tCheck.ok,
                      origin: oCheck.ok ? oCheck.origin : null,
                      permissionPattern: oCheck.ok ? oCheck.permissionPattern : null,
                      hasToken: tCheck.ok,
                      hasPermission: hasPerm,
                    });
                    return;
                  }
                  if (payload.type === shared.MSG.CHECK_DAEMON_STATUS) {
                    liveCalls += 1;
                    cb(typeof liveResponse === "function" ? liveResponse(liveCalls) : liveResponse);
                    return;
                  }
                  if (payload.type === shared.MSG.KILL_FUNNEL) {
                    cb(killResponse || { ok: true, status: 200 });
                    return;
                  }
                  cb({ ok: false, error: "unknown" });
                },
              },
              storage: {
                local: {
                  async get(keys) {
                    const out = {};
                    for (const k of keys) {
                      if (Object.prototype.hasOwnProperty.call(storageData, k)) {
                        out[k] = storageData[k];
                      }
                    }
                    return out;
                  },
                  async set(obj) {
                    events.push("storage.set");
                    Object.assign(storageData, obj);
                  },
                  async remove(keys) {
                    events.push("storage.remove");
                    for (const k of keys) delete storageData[k];
                  },
                },
              },
              permissions: {
                async request(req) {
                  events.push("permissions.request");
                  if (onPermRequest) return onPermRequest(req, grantedPerms, storageData);
                  for (const o of req.origins || []) grantedPerms.add(o);
                  return true;
                },
                async remove(req) {
                  events.push("permissions.remove");
                  for (const o of req.origins || []) grantedPerms.delete(o);
                  return true;
                },
              },
            },
          };
          sandbox.globalThis = sandbox;
          sandbox.self = sandbox;

          const ctx = vm.createContext(sandbox);
          vm.runInContext(sharedCode, ctx, { filename: "shared.js" });
          vm.runInContext(popupCode, ctx, { filename: "popup.js" });

          return {
            elements,
            docListeners,
            storageData,
            grantedPerms,
            events,
            timers,
            getLiveCalls: () => liveCalls,
            async flush() {
              for (let i = 0; i < 6; i += 1) {
                await Promise.resolve();
              }
            },
          };
        }

        (async () => {
          // Scenario 1: Unconfigured popup -> Settings expanded -> 1-click Save persists
          // strictly BEFORE permissions.request.
          const h1 = createPopupHarness({
            liveResponse: {
              ok: true,
              active: true,
              repos: ["apex-eyes", "demo-repo"],
              status: 200,
            },
          });
          await h1.flush();
          const s1Initial = {
            settingsHidden: h1.elements["settings-panel"].hidden,
            chipLabel: h1.elements["status-chip-label"].textContent,
            chipState: h1.elements["status-chip"].getAttribute("data-state"),
            liveCalls: h1.getLiveCalls(),
          };

          h1.elements["origin-input"].value = "https://eyes.example.test";
          h1.elements["token-input"].value = "fixture-kill-token-value";
          await h1.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await h1.flush();

          const s1AfterSave = {
            events: h1.events,
            settingsHidden: h1.elements["settings-panel"].hidden,
            chipLabel: h1.elements["status-chip-label"].textContent,
            chipState: h1.elements["status-chip"].getAttribute("data-state"),
            repos: h1.elements["repos-list"].children.map((c) => c.textContent),
            liveCalls: h1.getLiveCalls(),
          };

          // Scenario 2: Simulated Brave popup close mid-prompt leaves credentials saved.
          let storageDuringPrompt = null;
          const h2 = createPopupHarness({
            onPermRequest: async (_req, _granted, storageData) => {
              storageDuringPrompt = { ...storageData };
              // Simulate popup destroyed before promise resolves (never resolves / rejects).
              throw new Error("Popup closed during permission prompt");
            },
          });
          await h2.flush();
          h2.elements["origin-input"].value = "https://eyes.example.test";
          h2.elements["token-input"].value = "fixture-kill-token-value";
          await h2.elements["config-form"].dispatch("submit", { preventDefault() {} });
          await h2.flush();

          // Scenario 3: Configured + permitted popup opens collapsed, queries live ON/OFF,
          // toggles Settings, and exercises the Kill Switch.
          const h3 = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: (n) => {
              if (n === 1) {
                return { ok: true, active: true, repos: ["apex-eyes"], status: 200 };
              }
              if (n === 2) {
                return {
                  ok: false,
                  code: "AUTH_ERROR",
                  status: 401,
                  error: "Kill token unauthorized.",
                };
              }
              return { ok: true, active: true, repos: ["restarted-repo"], status: 200 };
            },
            killResponse: { ok: true, status: 200 },
          });
          await h3.flush();

          const s3Open = {
            settingsHidden: h3.elements["settings-panel"].hidden,
            ariaExpanded: h3.elements["settings-toggle"].getAttribute("aria-expanded"),
            chipLabel: h3.elements["status-chip-label"].textContent,
            chipState: h3.elements["status-chip"].getAttribute("data-state"),
            repos: h3.elements["repos-list"].children.map((c) => c.textContent),
          };

          // Toggle Settings open and closed manually.
          await h3.elements["settings-toggle"].dispatch("click");
          const s3ToggledOpen = {
            settingsHidden: h3.elements["settings-panel"].hidden,
            ariaExpanded: h3.elements["settings-toggle"].getAttribute("aria-expanded"),
          };
          await h3.elements["settings-toggle"].dispatch("click");

          // Kill Switch click 1 -> Confirm Kill?, then 3s timeout resets to Kill Switch.
          await h3.elements["kill-btn"].dispatch("click");
          const s3Confirming = {
            btnText: h3.elements["kill-btn"].textContent,
            msg: h3.elements["status-message"].textContent,
          };
          for (const [, entry] of Array.from(h3.timers.entries())) {
            h3.timers.clear();
            entry.fn();
          }
          const s3AfterTimeout = {
            btnText: h3.elements["kill-btn"].textContent,
            msg: h3.elements["status-message"].textContent,
          };

          // Click 1 -> Escape cancels back to Kill Switch.
          await h3.elements["kill-btn"].dispatch("click");
          for (const fn of h3.docListeners.keydown || []) fn({ key: "Escape" });
          const s3AfterEscape = {
            btnText: h3.elements["kill-btn"].textContent,
            msg: h3.elements["status-message"].textContent,
          };

          // Confirmed two-click Kill Switch -> Stopped and live status flips to OFF.
          await h3.elements["kill-btn"].dispatch("click");
          await h3.elements["kill-btn"].dispatch("click");
          await h3.flush();
          const s3AfterKill = {
            btnText: h3.elements["kill-btn"].textContent,
            chipLabel: h3.elements["status-chip-label"].textContent,
            chipState: h3.elements["status-chip"].getAttribute("data-state"),
            repoCount: h3.elements["repos-list"].children.length,
            reposHidden: h3.elements["repos-list"].hidden,
          };

          // Manual Refresh receiving 401 renders honest Auth error state.
          await h3.elements["refresh-btn"].dispatch("click");
          await h3.flush();
          const s3AfterAuthErr = {
            chipLabel: h3.elements["status-chip-label"].textContent,
            chipState: h3.elements["status-chip"].getAttribute("data-state"),
            emptyText: h3.elements["repos-empty"].textContent,
          };

          // Manual Refresh when daemon is back ON resets Stopped kill button to Kill Switch.
          await h3.elements["refresh-btn"].dispatch("click");
          await h3.flush();
          const s3AfterRestart = {
            chipLabel: h3.elements["status-chip-label"].textContent,
            chipState: h3.elements["status-chip"].getAttribute("data-state"),
            repos: h3.elements["repos-list"].children.map((c) => c.textContent),
            btnText: h3.elements["kill-btn"].textContent,
            btnDisabled: h3.elements["kill-btn"].disabled,
          };

          // Scenario 4: 502 / NETWORK_ERROR renders OFF honestly.
          const h4 = createPopupHarness({
            initialStorage: {
              apexEyesOrigin: "https://eyes.example.test",
              apexEyesKillToken: "fixture-kill-token-value",
              apexEyesPermissionOrigin: "https://eyes.example.test/*",
            },
            initialPermissions: ["https://eyes.example.test/*"],
            liveResponse: { ok: false, code: "HTTP_ERROR", status: 502, error: "Bad Gateway" },
          });
          await h4.flush();
          const s4Offline = {
            chipLabel: h4.elements["status-chip-label"].textContent,
            chipState: h4.elements["status-chip"].getAttribute("data-state"),
            reposHidden: h4.elements["repos-list"].hidden,
          };

          process.stdout.write(JSON.stringify({
            s1Initial,
            s1AfterSave,
            storageDuringPrompt,
            s2Events: h2.events,
            s2StoredOrigin: h2.storageData.apexEyesOrigin,
            s2StoredToken: h2.storageData.apexEyesKillToken,
            s3Open,
            s3ToggledOpen,
            s3Confirming,
            s3AfterTimeout,
            s3AfterEscape,
            s3AfterKill,
            s3AfterAuthErr,
            s3AfterRestart,
            s4Offline,
          }));
        })();
        """
    )

    assert result["s1Initial"] == {
        "settingsHidden": False,
        "chipLabel": "Not configured",
        "chipState": "setup",
        "liveCalls": 0,
    }
    assert result["s1AfterSave"]["events"][:2] == ["storage.set", "permissions.request"]
    assert result["s1AfterSave"]["settingsHidden"] is True
    assert result["s1AfterSave"]["chipLabel"] == "ON"
    assert result["s1AfterSave"]["chipState"] == "on"
    assert result["s1AfterSave"]["repos"] == ["apex-eyes", "demo-repo"]
    assert result["s1AfterSave"]["liveCalls"] == 1

    # Credentials were already written to storage BEFORE permissions.request ran.
    assert result["s2Events"] == ["storage.set", "permissions.request"]
    assert result["storageDuringPrompt"] == {
        "apexEyesOrigin": "https://eyes.example.test",
        "apexEyesPermissionOrigin": "https://eyes.example.test/*",
        "apexEyesKillToken": "fixture-kill-token-value",
    }
    assert result["s2StoredOrigin"] == "https://eyes.example.test"
    assert result["s2StoredToken"] == "fixture-kill-token-value"

    assert result["s3Open"] == {
        "settingsHidden": True,
        "ariaExpanded": "false",
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["apex-eyes"],
    }
    assert result["s3ToggledOpen"] == {"settingsHidden": False, "ariaExpanded": "true"}
    assert result["s3Confirming"]["btnText"] == "Confirm Kill?"
    assert "Click again within 3s" in result["s3Confirming"]["msg"]
    assert result["s3AfterTimeout"] == {"btnText": "Kill Switch", "msg": ""}
    assert result["s3AfterEscape"] == {
        "btnText": "Kill Switch",
        "msg": "Kill switch confirmation cancelled.",
    }
    assert result["s3AfterKill"] == {
        "btnText": "Stopped",
        "chipLabel": "OFF",
        "chipState": "off",
        "repoCount": 0,
        "reposHidden": True,
    }
    assert result["s3AfterAuthErr"]["chipLabel"] == "Auth error"
    assert result["s3AfterAuthErr"]["chipState"] == "auth-error"
    assert "401/403" in result["s3AfterAuthErr"]["emptyText"]
    assert result["s3AfterRestart"] == {
        "chipLabel": "ON",
        "chipState": "on",
        "repos": ["restarted-repo"],
        "btnText": "Kill Switch",
        "btnDisabled": False,
    }

    assert result["s4Offline"] == {
        "chipLabel": "OFF",
        "chipState": "off",
        "reposHidden": True,
    }
